//! The group host end to end over its whole router: accounts with real
//! keys published in a directory served here, signed service auth,
//! DPoP-bound group tokens, credentialed space reads with response MACs,
//! and membership changes made as space writes.

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::Mac;
use http_body_util::BodyExt;
use rsky_group_host::lifecycle::{plc, service_jwt, HostKey, KemKey};
use rsky_group_host::oauth::{NetworkIdentityResolver, OAuthDeps};
use rsky_group_host::policy::DefaultGroupPolicy;
use rsky_group_host::spaces::mac::{record_header, send_export, signature_base, RECORD_PROFILE};
use rsky_group_host::store::{SqliteStores, Stores};
use rsky_group_host::sync_hook::LocalSyncHook;
use rsky_group_host::{AppState, GroupHostConfig};
use rsky_oauth::jwk::{EcCurve, Jwk, JwkSet};
use rsky_oauth::types::{AUTH_METHOD_PRIVATE_KEY_JWT, CLIENT_ASSERTION_TYPE_JWT_BEARER};
use rsky_oauth::{
    generate_key, mint_client_assertion, mint_dpop_proof, ClientMetadataFetcher,
    OAuthClientMetadata, OAuthError,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const PUBLIC_URL: &str = "https://groups.test";
const APP: &str = "https://app.example.com/client-metadata.json";
const FORUM: &str = "org.atgrp.forum";
const POST: &str = "org.atgrp.post";

/// A PLC directory, served over HTTP.
#[derive(Clone, Default)]
struct Directory {
    ops: Arc<Mutex<HashMap<String, Vec<Value>>>>,
}

impl Directory {
    async fn serve(&self) -> String {
        async fn submit(
            State(d): State<Directory>,
            Path(did): Path<String>,
            Json(op): Json<Value>,
        ) -> StatusCode {
            d.ops.lock().unwrap().entry(did).or_default().push(op);
            StatusCode::OK
        }
        async fn doc(
            State(d): State<Directory>,
            Path(did): Path<String>,
        ) -> Result<Json<Value>, StatusCode> {
            let op = d.last(&did).ok_or(StatusCode::NOT_FOUND)?;
            Ok(Json(plc::document(&did, &op)))
        }
        async fn last(
            State(d): State<Directory>,
            Path(did): Path<String>,
        ) -> Result<Json<Value>, StatusCode> {
            d.last(&did).map(Json).ok_or(StatusCode::NOT_FOUND)
        }
        let app = Router::new()
            .route("/:did", post(submit).get(doc))
            .route("/:did/log/last", get(last))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    fn last(&self, did: &str) -> Option<Value> {
        self.ops.lock().unwrap().get(did)?.last().cloned()
    }

    /// The `did:key` the directory publishes for `did` under `id`.
    fn key(&self, did: &str, id: &str) -> String {
        self.last(did).unwrap()["verificationMethods"][id]
            .as_str()
            .unwrap()
            .to_string()
    }
}

#[derive(Default)]
struct Hook(Mutex<Vec<String>>);

impl Hook {
    fn saw(&self, line: &str) -> bool {
        self.0.lock().unwrap().iter().any(|l| l == line)
    }
}

#[async_trait]
impl LocalSyncHook for Hook {
    async fn on_space_commit(
        &self,
        group: &str,
        space: &str,
        _rev: &str,
    ) -> rsky_group_host::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("commit {group} {space}"));
        Ok(())
    }

    async fn on_credentials_revoked(
        &self,
        group: &str,
        space: &str,
        revoked: &[String],
    ) -> rsky_group_host::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("revoked {group} {space} {}", revoked.join(",")));
        Ok(())
    }
}

/// An account whose own server is elsewhere: its DID made by its genesis
/// operation in the directory, signed with `key`.
struct Account {
    did: String,
    key: HostKey,
}

/// Confidential app metadata, for the one app these tests sign in.
struct Apps(Jwk);

#[async_trait]
impl ClientMetadataFetcher for Apps {
    async fn fetch_client_metadata(&self, url: &str) -> Result<OAuthClientMetadata, OAuthError> {
        if url != APP {
            return Err(OAuthError::InvalidClient(format!("unknown app {url}")));
        }
        let mut metadata = OAuthClientMetadata::new(APP);
        metadata.redirect_uris = vec!["https://app.example.com/callback".into()];
        metadata.grant_types = vec!["authorization_code".into(), "refresh_token".into()];
        metadata.scope = Some("atproto transition:generic".into());
        metadata.dpop_bound_access_tokens = true;
        metadata.token_endpoint_auth_method = Some(AUTH_METHOD_PRIVATE_KEY_JWT.into());
        metadata.token_endpoint_auth_signing_alg = Some("ES256".into());
        metadata.jwks = Some(JwkSet {
            keys: vec![self.0.to_public()],
        });
        Ok(metadata)
    }

    async fn fetch_jwks(&self, _url: &str) -> Result<JwkSet, OAuthError> {
        Err(OAuthError::InvalidClient("no jwks uri".into()))
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

struct Host {
    app: Router,
    state: AppState,
    hook: Arc<Hook>,
    directory: Directory,
    app_key: Jwk,
}

fn now() -> u64 {
    chrono::Utc::now().timestamp() as u64
}

async fn host() -> Host {
    let directory = Directory::default();
    let plc_url = directory.serve().await;
    let mut config = GroupHostConfig::for_test("groups.test");
    config.plc_url = plc_url.clone();
    let stores: Stores = SqliteStores::open_in_memory().unwrap().into();
    let policy = Arc::new(DefaultGroupPolicy::new(
        stores.lifecycle.clone(),
        stores.membership.clone(),
        stores.moderation.clone(),
    ));
    let hook = Arc::new(Hook::default());
    let state = AppState::with_components(config, stores, policy, hook.clone())
        .with_identity(Arc::new(NetworkIdentityResolver::new(&plc_url)));
    let mut app_key = Jwk::from_private_key_bytes(EcCurve::P256, &[0x21; 32]).unwrap();
    app_key.kid = Some("app-key".into());
    let deps = OAuthDeps {
        fetcher: Some(Arc::new(Apps(app_key.clone()))),
        ..Default::default()
    };
    Host {
        app: rsky_group_host::http::router_with(state.clone(), deps),
        state,
        hook,
        directory,
        app_key,
    }
}

impl Host {
    fn account(&self, handle: &str) -> Account {
        let key = HostKey::generate();
        let signing = key.did_key();
        let identity = plc::Identity {
            rotation_keys: vec![signing.clone()],
            signing: &signing,
            kem: None,
            handle,
            endpoint: "https://pds.test",
        };
        let op = plc::sign(plc::unsigned_op(&identity, None), &key).unwrap();
        let did = plc::did_for(&op).unwrap();
        self.directory
            .ops
            .lock()
            .unwrap()
            .insert(did.clone(), vec![op]);
        Account { did, key }
    }

    async fn send(&self, req: Request<Body>) -> Reply {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    /// `who` calling `path` (an XRPC method and its query) by service auth
    /// their own server signed.
    async fn call(&self, who: &Account, method: &str, path: &str, body: Option<Value>) -> Reply {
        let lxm = path.split('?').next().unwrap();
        let auth = service_jwt(&who.key, &who.did, &self.state.config.service_did, lxm);
        let req = Request::builder()
            .method(method)
            .uri(format!("/xrpc/{path}"))
            .header("authorization", format!("Bearer {auth}"));
        self.send(json_body(req, body)).await
    }

    /// A group token for `who` acting as `group` in `space`, bound to a new
    /// DPoP key.
    async fn group_token(&self, who: &Account, group: &str, space: &str) -> (String, Jwk) {
        let (token, key, _) = self.group_auth(who, group, space).await;
        (token, key)
    }

    /// `getGroupAuth`'s token, its DPoP key, and the scope it grants.
    async fn group_auth(&self, who: &Account, group: &str, space: &str) -> (String, Jwk, String) {
        let key = generate_key(EcCurve::P256).unwrap();
        let nsid = "org.atgrp.internal.getGroupAuth";
        let auth = service_jwt(&who.key, &who.did, &self.state.config.service_did, nsid);
        let proof = dpop(&key, "POST", nsid, None, None);
        let req = Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{nsid}"))
            .header("authorization", format!("Bearer {auth}"))
            .header("dpop", proof);
        let reply = self
            .send(json_body(
                req,
                Some(json!({ "group": group, "space": space })),
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let token = reply.body["accessJwt"].as_str().unwrap().to_string();
        (
            token,
            key,
            reply.body["scope"].as_str().unwrap().to_string(),
        )
    }

    /// Calls `nsid` acting as the group with a DPoP-bound `token`.
    async fn acting(&self, token: &str, key: &Jwk, nsid: &str, body: Value) -> Reply {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{nsid}"))
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", dpop(key, "POST", nsid, Some(token), None));
        self.send(json_body(req, Some(body))).await
    }

    async fn create_group(&self, founder: &Account, label: &str) -> String {
        let reply = self
            .call(
                founder,
                "POST",
                "org.atgrp.internal.createGroup",
                Some(json!({ "handle": format!("{label}.groups.test"), "displayName": label })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["did"].as_str().unwrap().to_string()
    }

    /// A members-only forum space in `group`, made by `admin`.
    async fn forum(&self, admin: &Account, group: &str) -> String {
        let (token, key) = self.group_token(admin, group, &meta_space(group)).await;
        let reply = self
            .acting(
                &token,
                &key,
                "com.atproto.space.createSpace",
                json!({
                    "group": group,
                    "spaceType": FORUM,
                    "skey": "main",
                    "policy": { "$type": "com.atproto.memberspace.policy" },
                }),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["space"].as_str().unwrap().to_string()
    }
}

fn json_body(req: axum::http::request::Builder, body: Option<Value>) -> Request<Body> {
    match body {
        Some(body) => req
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap()
}

fn dpop(key: &Jwk, method: &str, nsid: &str, token: Option<&str>, nonce: Option<&str>) -> String {
    let url = format!("{PUBLIC_URL}/xrpc/{nsid}");
    mint_dpop_proof(key, method, &url, now(), token, nonce).unwrap()
}

fn meta_space(group: &str) -> String {
    format!("at://{group}/space/org.atgrp.meta/self")
}

fn members_space(group: &str) -> String {
    format!("at://{group}/space/org.atgrp.members/self")
}

fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn write(kind: &str, collection: &str, rkey: &str, value: Option<Value>) -> Value {
    let mut w = json!({
        "$type": format!("com.atproto.space.applyWrites#{kind}"),
        "collection": collection,
        "rkey": rkey,
    });
    if let Some(value) = value {
        w["value"] = value;
    }
    w
}

#[tokio::test]
async fn create_group_mints_its_identity_and_seats_the_founder() {
    let h = host().await;
    let founder = h.account("founder.test");
    let group = h.create_group(&founder, "riders").await;

    let kem = h.directory.key(&group, "atproto_kem");
    assert!(kem.starts_with("did:key:zDn"), "{kem}");
    let signing = h.directory.key(&group, "atproto");
    let op = h.directory.last(&group).unwrap();
    let rotation = op["rotationKeys"].as_array().unwrap();
    assert_eq!(rotation.len(), 1);
    assert_ne!(rotation[0], json!(signing));
    assert_ne!(rotation[0], json!(kem));

    let seated = h
        .state
        .membership_store
        .get_member(&group, &founder.did)
        .await
        .unwrap()
        .unwrap();
    assert!(seated.roles.iter().any(|r| r == "admin"), "{seated:?}");
    assert!(h
        .hook
        .saw(&format!("commit {group} {}", members_space(&group))));
}

#[tokio::test]
async fn group_tokens_are_dpop_bound_single_space_and_act_for_a_member() {
    let h = host().await;
    let founder = h.account("founder.test");
    let group = h.create_group(&founder, "riders").await;
    let space = h.forum(&founder, &group).await;

    let (token, key, scope) = h.group_auth(&founder, &group, &space).await;
    let c = claims(&token);
    assert_eq!(c["sub"], group);
    assert_eq!(c["act"]["sub"], founder.did);
    assert_eq!(
        c["exp"].as_u64().unwrap() - c["iat"].as_u64().unwrap(),
        15 * 60
    );
    assert!(c["cnf"]["jkt"].is_string());
    let spaces: Vec<&str> = scope
        .split(' ')
        .filter(|s| s.starts_with("space:"))
        .collect();
    assert!(
        !spaces.is_empty()
            && spaces
                .iter()
                .all(|s| s.starts_with(&format!("space:{space}"))),
        "{spaces:?}"
    );

    let record = json!({ "space": space, "collection": POST, "rkey": "p1", "record": { "text": "members only" } });
    let wrote = h
        .acting(
            &token,
            &key,
            "com.atproto.space.createRecord",
            record.clone(),
        )
        .await;
    assert_eq!(wrote.status, StatusCode::OK, "{}", wrote.body);
    assert!(h.hook.saw(&format!("commit {group} {space}")));

    let elsewhere = json!({ "space": meta_space(&group), "collection": "org.atgrp.rule", "rkey": "r1", "record": {} });
    let refused = h
        .acting(&token, &key, "com.atproto.space.createRecord", elsewhere)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    let bearer = Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.space.createRecord")
        .header("authorization", format!("Bearer {token}"));
    let refused = h.send(json_body(bearer, Some(record))).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
}

#[tokio::test]
async fn credentialed_reads_answer_with_a_response_mac() {
    let h = host().await;
    let founder = h.account("founder.test");
    let group = h.create_group(&founder, "riders").await;
    let space = h.forum(&founder, &group).await;
    let (token, key) = h.group_token(&founder, &group, &space).await;
    let record =
        json!({ "space": space, "collection": POST, "rkey": "p1", "record": { "text": "hi" } });
    let wrote = h
        .acting(&token, &key, "com.atproto.space.createRecord", record)
        .await;
    assert_eq!(wrote.status, StatusCode::OK, "{}", wrote.body);

    let syncer = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let credential_key = KemKey::from_bytes(&[7; 32]).unwrap().did_key();
    let delegation = delegation(&founder, &space, &group);
    let authorized = h
        .send(json_body(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync"),
            Some(json!({ "space": space, "credentialKey": credential_key, "delegationToken": delegation })),
        ))
        .await;
    assert_eq!(authorized.status, StatusCode::OK, "{}", authorized.body);
    let credential = authorized.body["credential"].as_str().unwrap();

    let signed = rsky_space::http_signature::sign_credential_use(credential, &group, &syncer);
    let share = p256::SecretKey::from_slice(&[9; 32]).unwrap();
    let keyid = KemKey::from_bytes(&[9; 32]).unwrap().did_key();
    let params = format!("(\"{RECORD_PROFILE}\";sf);keyid=\"{keyid}\";tag=\"{RECORD_PROFILE}\"");
    let read = Request::builder()
        .uri(format!(
            "/xrpc/com.atproto.space.getRecord?space={space}&repo={group}&collection={POST}&rkey=p1"
        ))
        .header("authorization", &signed.authorization)
        .header("atproto-space-audience", &signed.audience)
        .header("signature-input", &signed.signature_input)
        .header("signature", &signed.signature)
        .header("accept-signature", format!("mac={params}"))
        .body(Body::empty())
        .unwrap();
    let reply = h.send(read).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["value"]["text"], "hi");

    let header = |name: &str| reply.headers[name].to_str().unwrap().to_string();
    let covered = header(RECORD_PROFILE);
    assert_eq!(
        covered,
        record_header(
            reply.body["uri"].as_str().unwrap(),
            reply.body["cid"].as_str().unwrap()
        )
    );
    let kem = h.directory.key(&group, "atproto_kem");
    let kem = rsky_crypto::did::parse_did_key(&kem).unwrap();
    let kem = p256::PublicKey::from_sec1_bytes(&kem.key_bytes).unwrap();
    let secret = send_export(&share, &kem, rsky_group_host::spaces::mac::INFO);
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
    mac.update(&signature_base(RECORD_PROFILE, &covered, &params));
    let expected = STANDARD.encode(mac.finalize().into_bytes());
    assert_eq!(header("signature"), format!("mac=:{expected}:"));
}

/// A delegation from `user` to sync `space` of `group` for them.
fn delegation(user: &Account, space: &str, group: &str) -> String {
    let now = now();
    let head = rsky_space::credential::JwtHeader {
        typ: rsky_space::credential::DELEGATION_TYP.into(),
        alg: rsky_crypto::constants::SECP256K1_JWT_ALG.into(),
        kid: Some("#atproto".into()),
    };
    let claims = rsky_space::credential::SpaceClaims {
        iss: user.did.clone(),
        sub: space.into(),
        aud: Some(format!("{group}#atproto_pds")),
        iat: now,
        exp: now + 60,
        jti: format!("j{now}"),
        cnf: None,
    };
    rsky_space::credential::encode(&head, &claims, |i| Ok::<_, String>(user.key.sign(i))).unwrap()
}

impl Host {
    /// Sends `build(nonce)`, and again with the nonce a first refusal asks for.
    async fn with_nonce(&self, build: impl Fn(Option<&str>) -> Request<Body>) -> Reply {
        let first = self.send(build(None)).await;
        let asked = first.body["error"] == "use_dpop_nonce";
        match first.headers.get("dpop-nonce").filter(|_| asked) {
            Some(nonce) => {
                let nonce = nonce.to_str().unwrap().to_string();
                self.send(build(Some(&nonce))).await
            }
            None => first,
        }
    }

    /// The groups of `actor` that `who` is shown.
    async fn groups_of(&self, who: &Account, actor: &str) -> Vec<String> {
        let path = format!("org.atgrp.internal.getActorGroups?actor={actor}");
        let reply = self.call(who, "GET", &path, None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["did"].as_str().unwrap().to_string())
            .collect()
    }

    fn assertion(&self) -> String {
        mint_client_assertion(&self.app_key, APP, PUBLIC_URL, now()).unwrap()
    }
}

#[tokio::test]
async fn provisioned_groups_come_with_a_refreshable_session() {
    let h = host().await;
    let founder = h.account("founder.test");
    let key = generate_key(EcCurve::P256).unwrap();
    let nsid = "org.atgrp.internal.provisionGroup";
    let made = h
        .with_nonce(|nonce| {
            let auth = service_jwt(
                &founder.key,
                &founder.did,
                &h.state.config.service_did,
                nsid,
            );
            let req = Request::builder()
                .method("POST")
                .uri(format!("/xrpc/{nsid}"))
                .header("authorization", format!("Bearer {auth}"))
                .header("dpop", dpop(&key, "POST", nsid, None, nonce));
            json_body(
                req,
                Some(json!({
                    "handle": "made.groups.test",
                    "displayName": "Made",
                    "scope": "atproto transition:generic",
                    "clientId": APP,
                    "clientAssertionType": CLIENT_ASSERTION_TYPE_JWT_BEARER,
                    "clientAssertion": h.assertion(),
                })),
            )
        })
        .await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let group = made.body["did"].as_str().unwrap().to_string();
    assert_eq!(made.body["members"], members_space(&group));
    assert!(h.directory.last(&group).is_some());
    let seated = h
        .state
        .membership_store
        .get_member(&group, &founder.did)
        .await
        .unwrap();
    assert!(seated.is_some());
    let session = &made.body["session"];
    assert_eq!(session["sub"], group);
    assert_eq!(session["token_type"], "DPoP");
    let refresh = session["refresh_token"].as_str().unwrap().to_string();

    let refreshed = h
        .with_nonce(|nonce| {
            let url = format!("{PUBLIC_URL}/oauth/token");
            let proof = mint_dpop_proof(&key, "POST", &url, now(), None, nonce).unwrap();
            let form = [
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("client_id", APP),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
                ("client_assertion", &h.assertion()),
            ];
            let body = serde_urlencoded(&form);
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("dpop", proof)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap()
        })
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    assert_eq!(refreshed.body["sub"], group);
    assert_ne!(refreshed.body["refresh_token"], json!(refresh));
    assert_ne!(refreshed.body["access_token"], session["access_token"]);
}

fn serde_urlencoded(form: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse("http://x/").unwrap();
    url.query_pairs_mut().extend_pairs(form);
    url.query().unwrap_or_default().to_string()
}

#[tokio::test]
async fn approving_through_the_members_space_then_ejecting_cuts_access_at_once() {
    let h = host().await;
    let founder = h.account("founder.test");
    let alice = h.account("alice.test");
    let other = h.account("other.test");
    let group = h.create_group(&founder, "riders").await;
    let elsewhere = h.create_group(&other, "walkers").await;
    let space = h.forum(&founder, &group).await;
    let members = members_space(&group);

    let asked = h
        .call(
            &alice,
            "POST",
            "org.atgrp.requestJoin",
            Some(json!({ "group": group })),
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);

    let (admin, admin_key) = h.group_token(&founder, &group, &members).await;
    let poster = json!({
        "$type": "org.atgrp.role",
        "displayName": "Poster",
        "scopes": [format!("space:*?collection={POST}"), format!("repo:{POST}")],
    });
    let membership = json!({ "$type": "org.atgrp.membership", "roles": ["member", "poster"], "createdAt": "2026-12-01T00:00:00.000Z" });
    let approved = h
        .acting(
            &admin,
            &admin_key,
            "com.atproto.space.applyWrites",
            json!({ "space": members, "writes": [
                write("create", "org.atgrp.role", "poster", Some(poster)),
                write("create", "org.atgrp.membership", &alice.did, Some(membership)),
            ]}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let listed = h
        .call(
            &founder,
            "GET",
            &format!("org.atgrp.internal.listMembers?group={group}"),
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let dids: Vec<&str> = listed.body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["actor"]["did"].as_str().unwrap())
        .collect();
    assert!(dids.contains(&alice.did.as_str()), "{dids:?}");

    assert_eq!(h.groups_of(&alice, &alice.did).await, vec![group.clone()]);
    assert!(h.groups_of(&other, &alice.did).await.is_empty());
    assert_eq!(
        h.groups_of(&other, &other.did).await,
        vec![elsewhere.clone()]
    );
    let peeking = h
        .call(
            &founder,
            "GET",
            &format!("org.atgrp.internal.listMembers?group={elsewhere}"),
            None,
        )
        .await;
    assert_eq!(peeking.status, StatusCode::FORBIDDEN, "{}", peeking.body);

    let (token, key) = h.group_token(&alice, &group, &space).await;
    let post = |rkey: &str| json!({ "space": space, "collection": POST, "rkey": rkey, "record": { "text": "hi" } });
    let wrote = h
        .acting(&token, &key, "com.atproto.space.createRecord", post("a1"))
        .await;
    assert_eq!(wrote.status, StatusCode::OK, "{}", wrote.body);

    let ejected = h
        .acting(
            &admin,
            &admin_key,
            "com.atproto.space.applyWrites",
            json!({ "space": members, "writes": [
                write("delete", "org.atgrp.membership", &alice.did, None),
            ]}),
        )
        .await;
    assert_eq!(ejected.status, StatusCode::OK, "{}", ejected.body);
    assert!(h.hook.saw(&format!("revoked {group} * {}", alice.did)));
    let cut = h
        .acting(&token, &key, "com.atproto.space.createRecord", post("a2"))
        .await;
    assert_eq!(cut.status, StatusCode::UNAUTHORIZED, "{}", cut.body);
}

#[tokio::test]
async fn the_last_configurer_cannot_be_written_away() {
    let h = host().await;
    let founder = h.account("founder.test");
    let group = h.create_group(&founder, "riders").await;
    let members = members_space(&group);
    let (token, key) = h.group_token(&founder, &group, &members).await;
    let demoted = json!({ "$type": "org.atgrp.membership", "roles": ["member"], "createdAt": "2026-12-01T00:00:00.000Z" });
    for change in [
        write(
            "update",
            "org.atgrp.membership",
            &founder.did,
            Some(demoted),
        ),
        write("delete", "org.atgrp.membership", &founder.did, None),
    ] {
        let refused = h
            .acting(
                &token,
                &key,
                "com.atproto.space.applyWrites",
                json!({ "space": members, "writes": [change] }),
            )
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["error"], "LastConfigurer");
    }
    let still = h
        .state
        .membership_store
        .get_member(&group, &founder.did)
        .await
        .unwrap()
        .unwrap();
    assert!(still.roles.iter().any(|r| r == "admin"));
}
