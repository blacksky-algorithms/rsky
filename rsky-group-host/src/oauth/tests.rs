//! End-to-end tests of the OAuth surface over the router.

use super::console_login::{hash_secret, LOGIN_COOKIE, SESSION_COOKIE};
use super::provider::{console_jwks, PolicyScopeNarrower};
use super::*;
use crate::config::GroupHostConfig;
use crate::policy::{GroupAction, GroupPolicy, PolicyDecision};
use crate::store::lifecycle::{
    GroupRecord, GroupSpace, GroupStatus, LifecycleStore, NewGroup, RecoveryKey,
};
use crate::store::membership::{Invite, JoinRequest, Member, MembershipStore, RoleDefinition};
use crate::store::{auth::ConsoleSession, Page, SqliteStores, Stores};
use crate::sync_hook::NoopSyncHook;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rsky_oauth::jwk::{EcCurve, Jwk, JwkSet};
use rsky_oauth::jwt::{self, JwtClaims, JwtHeader};
use rsky_oauth::types::{AUTH_METHOD_PRIVATE_KEY_JWT, CLIENT_ASSERTION_TYPE_JWT_BEARER};
use rsky_oauth::{
    generate_key, mint_client_assertion, mint_dpop_proof, Client, DpopManager, DpopNonce,
    InMemoryReplayStore, OAuthClientMetadata, ScopeNarrower,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tower::ServiceExt;

const HOST: &str = "https://groups.test";
const GROUP: &str = "did:plc:group";
const NEW_GROUP: &str = "did:plc:newgroup";
const ADMIN: &str = "did:plc:admin";
const MEMBER: &str = "did:plc:member";
const BANNED: &str = "did:plc:banned";
const OUTSIDER: &str = "did:plc:outsider";
const SPACE: &str = "at://did:plc:group/space/org.atgrp.meta/self";
const OTHER_SPACE: &str = "at://did:plc:group/space/org.atgrp.members/self";
const APP: &str = "https://app.example.com/client-metadata.json";
const CONFIDENTIAL_APP: &str = "https://confidential.example.com/client-metadata.json";
const ADMIN_COOKIE: &str = "admin-cookie";
const MEMBER_COOKIE: &str = "member-cookie";
const BANNED_COOKIE: &str = "banned-cookie";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

static JTI: AtomicU64 = AtomicU64::new(0);

fn next_jti() -> String {
    format!("jti-{}", JTI.fetch_add(1, Ordering::SeqCst))
}

struct FakePolicy;

#[async_trait]
impl GroupPolicy for FakePolicy {
    async fn can_perform_action(
        &self,
        _group_did: &str,
        actor_did: &str,
        action: &GroupAction,
    ) -> Result<PolicyDecision> {
        if actor_did == BANNED {
            return Ok(PolicyDecision::deny("actor is banned"));
        }
        if actor_did != ADMIN && actor_did != MEMBER {
            return Ok(PolicyDecision::deny("actor is not a member"));
        }
        Ok(match action {
            GroupAction::ManageSettings if actor_did != ADMIN => {
                PolicyDecision::deny("missing group.configure")
            }
            GroupAction::IssueGroupToken {
                space_id: Some(space),
            } if actor_did != ADMIN && space != SPACE => {
                PolicyDecision::deny("no role of yours may write there")
            }
            _ => PolicyDecision::Allow,
        })
    }

    async fn is_banned(&self, _group_did: &str, actor_did: &str) -> Result<bool> {
        Ok(actor_did == BANNED)
    }

    async fn grantable_scopes(
        &self,
        _group_did: &str,
        actor_did: &str,
        requested: &[String],
    ) -> Result<Vec<String>> {
        Ok(match actor_did {
            ADMIN => requested.to_vec(),
            _ => vec![
                "atproto".to_string(),
                format!("space:{SPACE}?action=read&action=create&collection=app.bsky.feed.post"),
                format!("space:{OTHER_SPACE}?action=read&action=create"),
                "repo:app.bsky.feed.post?action=create".to_string(),
                "repo:app.bsky.graph.follow".to_string(),
                "blob:image/*".to_string(),
            ],
        })
    }
}

/// Groups and memberships for the methods the OAuth surface reads.
struct FakeGroups;

fn fake() -> GroupHostError {
    GroupHostError::not_implemented("fake")
}

fn group_record(did: &str) -> GroupRecord {
    GroupRecord {
        did: did.to_string(),
        handle: "group.groups.test".to_string(),
        status: GroupStatus::Active,
        created_at: rsky_common::now(),
        updated_at: rsky_common::now(),
    }
}

#[async_trait]
impl LifecycleStore for FakeGroups {
    async fn create_group(&self, _group: NewGroup) -> Result<GroupRecord> {
        Err(fake())
    }
    async fn get_group(&self, did: &str) -> Result<Option<GroupRecord>> {
        Ok((did == GROUP).then(|| group_record(did)))
    }
    async fn get_group_by_handle(&self, handle: &str) -> Result<Option<GroupRecord>> {
        Ok((handle == "group.groups.test").then(|| group_record(GROUP)))
    }
    async fn list_groups(&self, _c: Option<&str>, _l: usize) -> Result<Page<GroupRecord>> {
        Err(fake())
    }
    async fn set_status(&self, _did: &str, _status: GroupStatus) -> Result<()> {
        Err(fake())
    }
    async fn update_handle(&self, _did: &str, _handle: &str) -> Result<()> {
        Err(fake())
    }
    async fn signing_key(&self, _did: &str) -> Result<Option<Vec<u8>>> {
        Err(fake())
    }
    async fn list_recovery_keys(&self, _g: &str) -> Result<Vec<RecoveryKey>> {
        Err(fake())
    }
    async fn add_recovery_key(&self, _g: &str, _k: &str) -> Result<RecoveryKey> {
        Err(fake())
    }
    async fn remove_recovery_key(&self, _g: &str, _k: &str) -> Result<bool> {
        Err(fake())
    }
    async fn put_space(&self, _space: GroupSpace) -> Result<()> {
        Err(fake())
    }
    async fn get_space(&self, _g: &str, _t: &str, _s: &str) -> Result<Option<GroupSpace>> {
        Err(fake())
    }
    async fn list_spaces(&self, _g: &str) -> Result<Vec<GroupSpace>> {
        Err(fake())
    }
    async fn delete_space(&self, _g: &str, _t: &str, _s: &str) -> Result<bool> {
        Err(fake())
    }
}

#[async_trait]
impl MembershipStore for FakeGroups {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>> {
        let roles = match actor_did {
            ADMIN => vec!["owner".to_string()],
            MEMBER | BANNED => vec!["member".to_string()],
            _ => return Ok(None),
        };
        Ok(Some(Member {
            group_did: group_did.to_string(),
            actor_did: actor_did.to_string(),
            roles,
            joined_at: rsky_common::now(),
        }))
    }
    async fn put_member(&self, _m: Member) -> Result<()> {
        Err(fake())
    }
    async fn remove_member(&self, _g: &str, _a: &str) -> Result<bool> {
        Err(fake())
    }
    async fn list_members(&self, _g: &str, _c: Option<&str>, _l: usize) -> Result<Page<Member>> {
        Err(fake())
    }
    async fn count_members_with_role(&self, _g: &str, _r: &str) -> Result<u64> {
        Err(fake())
    }
    async fn actor_groups(&self, actor_did: &str) -> Result<Vec<String>> {
        Ok(match actor_did {
            ADMIN | MEMBER => vec![GROUP.to_string(), "did:plc:elsewhere".to_string()],
            _ => Vec::new(),
        })
    }
    async fn list_roles(&self, _g: &str) -> Result<Vec<RoleDefinition>> {
        Err(fake())
    }
    async fn put_role(&self, _r: RoleDefinition) -> Result<()> {
        Err(fake())
    }
    async fn delete_role(&self, _g: &str, _n: &str) -> Result<bool> {
        Err(fake())
    }
    async fn put_invite(&self, _i: Invite) -> Result<()> {
        Err(fake())
    }
    async fn get_invite(&self, _g: &str, _c: &str) -> Result<Option<Invite>> {
        Err(fake())
    }
    async fn list_invites(&self, _g: &str) -> Result<Vec<Invite>> {
        Err(fake())
    }
    async fn redeem_invite(&self, _g: &str, _c: &str) -> Result<Option<Invite>> {
        Err(fake())
    }
    async fn delete_invite(&self, _g: &str, _c: &str) -> Result<bool> {
        Err(fake())
    }
    async fn put_join_request(&self, _r: JoinRequest) -> Result<()> {
        Err(fake())
    }
    async fn get_join_request(&self, _g: &str, _a: &str) -> Result<Option<JoinRequest>> {
        Err(fake())
    }
    async fn list_join_requests(
        &self,
        _g: &str,
        _c: Option<&str>,
        _l: usize,
    ) -> Result<Page<JoinRequest>> {
        Err(fake())
    }
    async fn delete_join_request(&self, _g: &str, _a: &str) -> Result<bool> {
        Err(fake())
    }
}

#[derive(Default)]
struct FakeIdentity {
    handles: HashMap<String, String>,
    dids: HashMap<String, ResolvedIdentity>,
}

#[async_trait]
impl IdentityResolver for FakeIdentity {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>> {
        Ok(self.handles.get(handle).cloned())
    }
    async fn resolve_did(&self, did: &str) -> Result<Option<ResolvedIdentity>> {
        Ok(self.dids.get(did).cloned())
    }
}

struct FakeFetcher(Vec<OAuthClientMetadata>);

#[async_trait]
impl ClientMetadataFetcher for FakeFetcher {
    async fn fetch_client_metadata(
        &self,
        url: &str,
    ) -> std::result::Result<OAuthClientMetadata, OAuthError> {
        self.0
            .iter()
            .find(|m| m.client_id == url)
            .cloned()
            .ok_or_else(|| OAuthError::InvalidClient(format!("unknown client {url}")))
    }
    async fn fetch_jwks(&self, _url: &str) -> std::result::Result<JwkSet, OAuthError> {
        Err(OAuthError::InvalidClient("no jwks".into()))
    }
}

struct FakeProvisioner;

#[async_trait]
impl GroupProvisioner for FakeProvisioner {
    async fn create_group(
        &self,
        _state: &AppState,
        request: &NewGroupRequest,
    ) -> Result<ProvisionedGroup> {
        assert_eq!(request.input.handle, "new.groups.test");
        Ok(ProvisionedGroup {
            did: NEW_GROUP.to_string(),
            meta: format!("at://{NEW_GROUP}/space/org.atgrp.meta/self"),
            members: format!("at://{NEW_GROUP}/space/org.atgrp.members/self"),
        })
    }
}

/// The signing keys of the people in these tests.
fn account_key(did: &str) -> Jwk {
    let seed = match did {
        ADMIN => 0x11,
        MEMBER => 0x12,
        BANNED => 0x13,
        _ => 0x14,
    };
    Jwk::from_private_key_bytes(EcCurve::K256, &[seed; 32]).unwrap()
}

fn did_key(key: &Jwk) -> String {
    rsky_crypto::did::format_did_key("ES256K".into(), key.to_sec1_uncompressed().unwrap()).unwrap()
}

fn app_key() -> Jwk {
    let mut key = Jwk::from_private_key_bytes(EcCurve::P256, &[0x21; 32]).unwrap();
    key.kid = Some("app-key".into());
    key
}

fn client_metadata(client_id: &str, confidential: bool) -> OAuthClientMetadata {
    let mut metadata = OAuthClientMetadata::new(client_id);
    let host = reqwest::Url::parse(client_id).unwrap();
    metadata.redirect_uris = vec![format!("https://{}/callback", host.host_str().unwrap())];
    metadata.grant_types = vec!["authorization_code".into(), "refresh_token".into()];
    metadata.scope = Some("atproto transition:generic".into());
    metadata.dpop_bound_access_tokens = true;
    metadata.client_name = Some("Test App".into());
    if confidential {
        metadata.token_endpoint_auth_method = Some(AUTH_METHOD_PRIVATE_KEY_JWT.into());
        metadata.token_endpoint_auth_signing_alg = Some("ES256".into());
        metadata.jwks = Some(JwkSet {
            keys: vec![app_key().to_public()],
        });
    }
    metadata
}

struct Harness {
    state: AppState,
    deps: OAuthDeps,
    app: Router,
}

fn identity(pds: Option<String>) -> FakeIdentity {
    let mut identity = FakeIdentity::default();
    for did in [ADMIN, MEMBER, BANNED, OUTSIDER] {
        identity.dids.insert(
            did.to_string(),
            ResolvedIdentity {
                did: did.to_string(),
                handle: Some(format!("{}.test", &did[8..])),
                signing_key: Some(did_key(&account_key(did))),
                pds: pds.clone(),
            },
        );
        identity
            .handles
            .insert(format!("{}.test", &did[8..]), did.to_string());
    }
    identity
}

async fn harness_with(pds: Option<String>) -> Harness {
    let sqlite = SqliteStores::open_in_memory().unwrap();
    let mut stores: Stores = sqlite.into();
    stores.lifecycle = Arc::new(FakeGroups);
    stores.membership = Arc::new(FakeGroups);
    let state = AppState::with_components(
        GroupHostConfig::for_test("groups.test"),
        stores,
        Arc::new(FakePolicy),
        Arc::new(NoopSyncHook),
    );
    let deps = OAuthDeps {
        identity: Some(Arc::new(identity(pds))),
        provisioner: Some(Arc::new(FakeProvisioner)),
        fetcher: Some(Arc::new(FakeFetcher(vec![
            client_metadata(APP, false),
            client_metadata(CONFIDENTIAL_APP, true),
        ]))),
        outbound: Some(outbound::Outbound::loopback()),
    };
    for (cookie, did) in [
        (ADMIN_COOKIE, ADMIN),
        (MEMBER_COOKIE, MEMBER),
        (BANNED_COOKIE, BANNED),
    ] {
        state
            .auth_store
            .put_console_session(ConsoleSession {
                id_hash: hash_secret(cookie),
                did: did.to_string(),
                created_at: rsky_common::now(),
                expires_at: "9999-01-01T00:00:00.000Z".to_string(),
            })
            .await
            .unwrap();
    }
    let app = routes_with(deps.clone()).with_state(state.clone());
    Harness { state, deps, app }
}

async fn harness() -> Harness {
    harness_with(None).await
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    }

    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    Reply {
        status,
        headers,
        body,
    }
}

fn get(uri: &str, headers: &[(&str, String)]) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, v);
    }
    builder.body(Body::empty()).unwrap()
}

fn post_json(uri: &str, headers: &[(&str, String)], body: Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, v);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn post_form(uri: &str, headers: &[(&str, String)], form: &[(&str, &str)]) -> Request<Body> {
    let mut url = reqwest::Url::parse("form:").unwrap();
    url.query_pairs_mut().extend_pairs(form);
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in headers {
        builder = builder.header(*k, v);
    }
    builder
        .body(Body::from(url.query().unwrap_or_default().to_string()))
        .unwrap()
}

fn cookie(value: &str) -> (&'static str, String) {
    ("cookie", format!("{SESSION_COOKIE}={value}"))
}

/// A service-auth JWT `did`'s server would mint for `lxm`.
fn service_auth(did: &str, lxm: &str) -> String {
    service_auth_signed(did, lxm, &account_key(did), "did:web:groups.test")
}

fn service_auth_signed(did: &str, lxm: &str, key: &Jwk, aud: &str) -> String {
    let mut header = JwtHeader::new("ES256K");
    header.typ = Some("JWT".into());
    let now = now_secs();
    let mut claims = JwtClaims {
        iss: Some(did.to_string()),
        aud: Some(json!(aud)),
        exp: Some(now + 60),
        iat: Some(now),
        jti: Some(next_jti()),
        ..Default::default()
    };
    claims.extra.insert("lxm".into(), json!(lxm));
    jwt::sign(&header, &claims, key).unwrap()
}

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

fn dpop(key: &Jwk, method: &str, path: &str, ath: Option<&str>, nonce: Option<&str>) -> String {
    mint_dpop_proof(
        key,
        method,
        &format!("{HOST}{path}"),
        now_secs(),
        ath,
        nonce,
    )
    .unwrap()
}

fn nonce_now(h: &Harness) -> String {
    build_provider(&h.state, &h.deps, true)
        .next_dpop_nonce(now_secs())
        .unwrap()
}

#[tokio::test]
async fn metadata_documents_describe_this_host() {
    let h = harness().await;
    let server = send(&h.app, get("/.well-known/oauth-authorization-server", &[])).await;
    assert_eq!(server.status, StatusCode::OK);
    assert_eq!(server.body["issuer"], HOST);
    assert_eq!(
        server.body["pushed_authorization_request_endpoint"],
        format!("{HOST}/oauth/par")
    );
    let resource = send(&h.app, get("/.well-known/oauth-protected-resource", &[])).await;
    assert_eq!(resource.body["authorization_servers"], json!([HOST]));
    let jwks = send(&h.app, get("/oauth/jwks", &[])).await;
    assert_eq!(jwks.body["keys"].as_array().unwrap().len(), 1);
    assert!(jwks.body["keys"][0]["kid"].is_string());
    assert!(jwks.body["keys"][0].get("d").is_none());
    let console = send(&h.app, get("/console/client-metadata.json", &[])).await;
    assert_eq!(
        console.body["client_id"],
        format!("{HOST}/console/client-metadata.json")
    );
    assert_eq!(
        console.body["token_endpoint_auth_method"],
        "private_key_jwt"
    );
    assert_eq!(console.body["grant_types"], json!(["authorization_code"]));
    assert_eq!(console.body["jwks"]["keys"][0]["kid"], "console");
    assert!(console.body["jwks"]["keys"][0].get("d").is_none());
}

#[tokio::test]
async fn keys_are_stable_for_a_configured_service_key() {
    let h = harness().await;
    let mut config = GroupHostConfig::for_test("groups.test");
    config.service_key_hex = Some("ab".repeat(32));
    config.oauth_issuer_url = Some("https://issuer.test/".into());
    let a = AppState::new_sqlite(config.clone()).unwrap();
    let b = AppState::new_sqlite(config).unwrap();
    assert_eq!(provider::signing_key(&a), provider::signing_key(&b));
    assert_ne!(provider::signing_key(&a), provider::signing_key(&h.state));
    assert_eq!(console_jwks(&a), console_jwks(&b));
    assert_eq!(provider::issuer(&a), "https://issuer.test");
}

#[tokio::test]
async fn policy_scope_narrower_bounds_scopes_by_policy() {
    let narrower = PolicyScopeNarrower::new(Arc::new(FakePolicy));
    let asked = "atproto transition:generic repo:app.bsky.feed.post blob:*/*";
    assert_eq!(
        narrower
            .narrow_scope(GROUP, Some(ADMIN), APP, asked)
            .await
            .unwrap(),
        asked
    );
    assert_eq!(
        narrower
            .narrow_scope(GROUP, Some(MEMBER), APP, asked)
            .await
            .unwrap(),
        "atproto repo:app.bsky.feed.post?action=create blob:image/*"
    );
    assert_eq!(
        narrower
            .narrow_scope(GROUP, Some(MEMBER), APP, "transition:generic")
            .await
            .unwrap(),
        ""
    );
    for (actor, why) in [
        (Some(BANNED), "did:plc:banned is banned from the group"),
        (Some(OUTSIDER), "actor is not a member"),
        (None, "a group session needs an acting member"),
    ] {
        assert_eq!(
            narrower
                .narrow_scope(GROUP, actor, APP, asked)
                .await
                .unwrap_err(),
            OAuthError::InvalidGrant(why.to_string())
        );
    }
    let space = format!("atproto space:{OTHER_SPACE}?action=read");
    assert_eq!(
        narrower
            .narrow_scope(GROUP, Some(MEMBER), APP, &space)
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant("no role of yours may write there".to_string())
    );
}

/// PAR for `client_id` as `key`, answering the nonce challenge.
async fn par(h: &Harness, key: &Jwk, client_id: &str, login_hint: Option<&str>) -> String {
    let mut form = vec![
        ("client_id", client_id),
        ("response_type", "code"),
        ("redirect_uri", "https://app.example.com/callback"),
        ("scope", "atproto transition:generic"),
        ("state", "app-state"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    if let Some(hint) = login_hint {
        form.push(("login_hint", hint));
    }
    let first = send(
        &h.app,
        post_form(
            "/oauth/par",
            &[("dpop", dpop(key, "POST", "/oauth/par", None, None))],
            &form,
        ),
    )
    .await;
    assert_eq!(first.status, StatusCode::BAD_REQUEST, "{:?}", first.body);
    assert_eq!(first.body["error"], "use_dpop_nonce");
    let nonce = first.header("dpop-nonce").unwrap();
    let pushed = send(
        &h.app,
        post_form(
            "/oauth/par",
            &[("dpop", dpop(key, "POST", "/oauth/par", None, Some(&nonce)))],
            &form,
        ),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{:?}", pushed.body);
    assert_eq!(pushed.header("cache-control").as_deref(), Some("no-store"));
    pushed.body["request_uri"].as_str().unwrap().to_string()
}

async fn token_request(h: &Harness, key: &Jwk, form: &[(&str, &str)]) -> Reply {
    let nonce = nonce_now(h);
    send(
        &h.app,
        post_form(
            "/oauth/token",
            &[(
                "dpop",
                dpop(key, "POST", "/oauth/token", None, Some(&nonce)),
            )],
            form,
        ),
    )
    .await
}

fn query_of(url: &str, key: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn par_authorize_token_refresh_and_revoke() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let request_uri = par(&h, &key, APP, Some(GROUP)).await;

    let authorize = send(
        &h.app,
        get(
            &format!(
                "/oauth/authorize?client_id={}&request_uri={}",
                urlencode(APP),
                urlencode(&request_uri)
            ),
            &[],
        ),
    )
    .await;
    assert_eq!(authorize.status, StatusCode::SEE_OTHER);
    assert!(authorize
        .header("location")
        .unwrap()
        .starts_with(&format!("{HOST}/console/authorize?request_uri=")));
    let unknown = send(
        &h.app,
        get("/oauth/authorize?client_id=x&request_uri=urn:nope", &[]),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);

    let view = send(
        &h.app,
        get(
            &format!(
                "/xrpc/org.atgrp.internal.getAuthorization?requestUri={}",
                urlencode(&request_uri)
            ),
            &[cookie(MEMBER_COOKIE)],
        ),
    )
    .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(view.body["client"]["name"], "Test App");
    assert_eq!(view.body["loginHint"], GROUP);
    assert_eq!(view.body["groups"][0]["did"], GROUP);
    assert_eq!(view.body["groups"][0]["handle"], "group.groups.test");
    assert_eq!(view.body["groups"][0]["roles"], json!([{"role": "member"}]));
    assert_eq!(
        view.body["groups"][0]["granted"],
        json!([{"scope": "atproto"}])
    );
    assert_eq!(
        view.body["groups"][0]["withheld"],
        json!([{"scope": "transition:generic"}])
    );

    let banned = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.approveAuthorization",
            &[cookie(BANNED_COOKIE)],
            json!({"requestUri": request_uri, "group": GROUP}),
        ),
    )
    .await;
    assert_eq!(banned.status, StatusCode::FORBIDDEN);

    let approved = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.approveAuthorization",
            &[cookie(MEMBER_COOKIE)],
            json!({"requestUri": request_uri, "group": GROUP}),
        ),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    let redirect = approved.body["redirectUrl"].as_str().unwrap();
    assert!(redirect.starts_with("https://app.example.com/callback"));
    assert_eq!(query_of(redirect, "iss").as_deref(), Some(HOST));
    let code = query_of(redirect, "code").unwrap();

    let tokens = token_request(
        &h,
        &key,
        &[
            ("client_id", APP),
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", PKCE_VERIFIER),
            ("redirect_uri", "https://app.example.com/callback"),
        ],
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{:?}", tokens.body);
    assert_eq!(tokens.body["sub"], GROUP);
    assert_eq!(tokens.body["scope"], "atproto");
    assert_eq!(tokens.body["token_type"], "DPoP");
    let access = tokens.body["access_token"].as_str().unwrap().to_string();
    let claims = jwt::decode(&access).unwrap().claims;
    assert_eq!(claims.extra["act"], json!({"sub": MEMBER}));

    let session_path = "/xrpc/com.atproto.server.getSession";
    let session = send(
        &h.app,
        get(
            session_path,
            &[
                ("authorization", format!("DPoP {access}")),
                ("dpop", dpop(&key, "GET", session_path, Some(&access), None)),
            ],
        ),
    )
    .await;
    assert_eq!(session.status, StatusCode::OK, "{:?}", session.body);
    assert_eq!(session.body["did"], GROUP);
    assert_eq!(session.body["handle"], "group.groups.test");

    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("DPoP {access}").parse().unwrap());
    headers.insert(
        "dpop",
        dpop(
            &key,
            "POST",
            "/xrpc/app.bsky.feed.post",
            Some(&access),
            None,
        )
        .parse()
        .unwrap(),
    );
    let caller = verify_group_request(
        &h.state,
        "POST",
        &format!("{HOST}/xrpc/app.bsky.feed.post"),
        &headers,
    )
    .await
    .unwrap();
    assert_eq!(
        caller,
        VerifiedGroupCaller {
            group_did: GROUP.into(),
            actor_did: MEMBER.into(),
            scopes: vec!["atproto".into()],
            token_id: claims.jti.clone(),
        }
    );
    assert!(caller.has_scope("atproto"));
    assert!(!caller.has_scope("transition:generic"));
    assert!(!caller.has_scope("not a scope"));

    let refresh = tokens.body["refresh_token"].as_str().unwrap().to_string();
    let refreshed = token_request(
        &h,
        &key,
        &[
            ("client_id", APP),
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
        ],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
    let refresh = refreshed.body["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    let apps = send(
        &h.app,
        get(
            &format!("/xrpc/org.atgrp.internal.listConnectedApps?group={GROUP}"),
            &[cookie(ADMIN_COOKIE)],
        ),
    )
    .await;
    assert_eq!(apps.status, StatusCode::OK, "{:?}", apps.body);
    assert_eq!(apps.body["apps"][0]["clientId"], APP);
    assert_eq!(apps.body["apps"][0]["name"], "Test App");
    let not_admin = send(
        &h.app,
        get(
            &format!("/xrpc/org.atgrp.internal.listConnectedApps?group={GROUP}"),
            &[cookie(MEMBER_COOKIE)],
        ),
    )
    .await;
    assert_eq!(not_admin.status, StatusCode::FORBIDDEN);

    let revoked = send(
        &h.app,
        post_form(
            "/oauth/revoke",
            &[],
            &[("client_id", APP), ("token", &refresh)],
        ),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    let after = token_request(
        &h,
        &key,
        &[
            ("client_id", APP),
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
        ],
    )
    .await;
    assert_eq!(after.status, StatusCode::BAD_REQUEST);
    assert_eq!(after.body["error"], "invalid_grant");
}

#[tokio::test]
async fn declining_and_revoking_connected_apps() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let request_uri = par(&h, &key, APP, None).await;
    let view = send(
        &h.app,
        get(
            &format!(
                "/xrpc/org.atgrp.internal.getAuthorization?requestUri={}",
                urlencode(&request_uri)
            ),
            &[cookie(ADMIN_COOKIE)],
        ),
    )
    .await;
    assert_eq!(view.body["groups"].as_array().unwrap().len(), 2);
    assert_eq!(
        view.body["groups"][0]["granted"].as_array().unwrap().len(),
        2
    );
    let declined = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.declineAuthorization",
            &[cookie(ADMIN_COOKIE)],
            json!({"requestUri": request_uri}),
        ),
    )
    .await;
    assert_eq!(declined.status, StatusCode::OK, "{:?}", declined.body);
    let redirect = declined.body["redirectUrl"].as_str().unwrap();
    assert_eq!(
        query_of(redirect, "error").as_deref(),
        Some("access_denied")
    );
    let again = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.declineAuthorization",
            &[cookie(ADMIN_COOKIE)],
            json!({"requestUri": request_uri}),
        ),
    )
    .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);

    // the console's own form post approves through the same path
    let request_uri = par(&h, &key, APP, Some("group.groups.test")).await;
    let approved = send(
        &h.app,
        post_form(
            "/oauth/authorize",
            &[cookie(ADMIN_COOKIE)],
            &[
                ("request_uri", &request_uri),
                ("group", GROUP),
                ("decision", "approve"),
            ],
        ),
    )
    .await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
    let code = query_of(&approved.header("location").unwrap(), "code").unwrap();
    let tokens = token_request(
        &h,
        &key,
        &[
            ("client_id", APP),
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", PKCE_VERIFIER),
        ],
    )
    .await;
    assert_eq!(tokens.body["scope"], "atproto transition:generic");

    let revoked = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.revokeConnectedApp",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "clientId": APP}),
        ),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    let apps = send(
        &h.app,
        get(
            &format!("/xrpc/org.atgrp.internal.listConnectedApps?group={GROUP}"),
            &[cookie(ADMIN_COOKIE)],
        ),
    )
    .await;
    assert_eq!(apps.body["apps"], json!([]));
    let refresh = tokens.body["refresh_token"].as_str().unwrap();
    let after = token_request(
        &h,
        &key,
        &[
            ("client_id", APP),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
        ],
    )
    .await;
    assert_eq!(after.body["error"], "invalid_grant");

    for form in [
        vec![("request_uri", request_uri.as_str()), ("decision", "maybe")],
        vec![
            ("request_uri", request_uri.as_str()),
            ("decision", "approve"),
        ],
    ] {
        let bad = send(
            &h.app,
            post_form("/oauth/authorize", &[cookie(ADMIN_COOKIE)], &form),
        )
        .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    }
    let request_uri = par(&h, &key, APP, None).await;
    let declined = send(
        &h.app,
        post_form(
            "/oauth/authorize",
            &[cookie(ADMIN_COOKIE)],
            &[("request_uri", &request_uri), ("decision", "decline")],
        ),
    )
    .await;
    assert_eq!(declined.status, StatusCode::SEE_OTHER);
    let anonymous = send(
        &h.app,
        post_form("/oauth/authorize", &[], &[("decision", "decline")]),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let hinted = par(&h, &key, APP, Some("did:plc:elsewhere")).await;
    let wrong_group = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.approveAuthorization",
            &[cookie(ADMIN_COOKIE)],
            json!({"requestUri": hinted, "group": GROUP}),
        ),
    )
    .await;
    assert_eq!(wrong_group.status, StatusCode::FORBIDDEN);
}

fn urlencode(value: &str) -> String {
    let mut url = reqwest::Url::parse("q:").unwrap();
    url.query_pairs_mut().append_pair("v", value);
    url.query().unwrap()[2..].to_string()
}

async fn group_auth(h: &Harness, actor: &str, space: &str, proof: Option<String>) -> Reply {
    let path = "/xrpc/org.atgrp.internal.getGroupAuth";
    let mut headers = vec![bearer(&service_auth(
        actor,
        "org.atgrp.internal.getGroupAuth",
    ))];
    if let Some(proof) = proof {
        headers.push(("dpop", proof));
    }
    send(
        &h.app,
        post_json(path, &headers, json!({"group": GROUP, "space": space})),
    )
    .await
}

#[tokio::test]
async fn get_group_auth_issues_short_single_space_dpop_tokens() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let path = "/xrpc/org.atgrp.internal.getGroupAuth";
    let proof = dpop(&key, "POST", path, None, None);
    let issued = group_auth(&h, MEMBER, SPACE, Some(proof.clone())).await;
    assert_eq!(issued.status, StatusCode::OK, "{:?}", issued.body);
    assert_eq!(issued.body["did"], GROUP);
    assert_eq!(issued.body["pds"], HOST);
    let scope = issued.body["scope"].as_str().unwrap();
    assert_eq!(
        scope,
        format!(
            "atproto space:{SPACE}?action=read&action=create&collection=app.bsky.feed.post blob:image/* repo:app.bsky.feed.post?action=create"
        )
    );
    assert!(!scope.contains(OTHER_SPACE) && !scope.contains("graph.follow"));
    assert_eq!(
        issued.body["collections"],
        json!([{"collection": "app.bsky.feed.post"}])
    );
    assert_eq!(
        issued.body["repoCollections"],
        json!([{"collection": "app.bsky.feed.post"}])
    );
    let access = issued.body["accessJwt"].as_str().unwrap().to_string();
    let claims = jwt::decode(&access).unwrap().claims;
    assert_eq!(claims.exp.unwrap() - claims.iat.unwrap(), 15 * 60);
    assert_eq!(claims.extra["act"], json!({"sub": MEMBER}));
    assert_eq!(claims.extra["cnf"], json!({"jkt": key.thumbprint()}));
    let expires = rsky_common::time::from_str_to_millis(issued.body["expiresAt"].as_str().unwrap())
        .unwrap()
        / 1000;
    assert_eq!(expires as u64, claims.exp.unwrap());

    let token_id = claims.jti.unwrap();
    let stored = h
        .state
        .auth_store
        .read_oauth_token(&token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.current_refresh_token, None);
    let views = h.state.auth_store.list_token_views(GROUP).await.unwrap();
    assert_eq!(views[0].source, "getGroupAuth");
    assert_eq!(views[0].token.space_id.as_deref(), Some(SPACE));

    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("DPoP {access}").parse().unwrap());
    let url = format!("{HOST}/xrpc/com.atproto.space.applyWrites");
    headers.insert(
        "dpop",
        mint_dpop_proof(&key, "POST", &url, now_secs(), Some(&access), None)
            .unwrap()
            .parse()
            .unwrap(),
    );
    let caller = verify_group_request(&h.state, "POST", &url, &headers)
        .await
        .unwrap();
    assert_eq!(caller.actor_did, MEMBER);
    assert!(caller.has_scope(&format!(
        "space:{SPACE}?action=create&collection=app.bsky.feed.post"
    )));
    assert!(!caller.has_scope(&format!("space:{OTHER_SPACE}?action=create")));
    let other_key = generate_key(EcCurve::P256).unwrap();
    headers.insert(
        "dpop",
        mint_dpop_proof(&other_key, "POST", &url, now_secs(), Some(&access), None)
            .unwrap()
            .parse()
            .unwrap(),
    );
    assert!(matches!(
        verify_group_request(&h.state, "POST", &url, &headers).await,
        Err(GroupHostError::OAuth(_))
    ));

    let replayed = group_auth(&h, MEMBER, SPACE, Some(proof)).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replayed.body["message"], "DPoP proof \"jti\" replayed");
}

#[tokio::test]
async fn get_group_auth_refusals() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let path = "/xrpc/org.atgrp.internal.getGroupAuth";
    let fresh = || dpop(&key, "POST", path, None, None);

    let no_proof = group_auth(&h, MEMBER, SPACE, None).await;
    assert_eq!(no_proof.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_proof.body["message"], "a DPoP proof is required");

    let elsewhere = group_auth(&h, MEMBER, "at://did:plc:other/space/x/self", Some(fresh())).await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);

    let not_theirs = group_auth(&h, MEMBER, OTHER_SPACE, Some(fresh())).await;
    assert_eq!(not_theirs.status, StatusCode::FORBIDDEN);
    let banned = group_auth(&h, BANNED, SPACE, Some(fresh())).await;
    assert_eq!(banned.status, StatusCode::FORBIDDEN);
    let outsider = group_auth(&h, OUTSIDER, SPACE, Some(fresh())).await;
    assert_eq!(outsider.status, StatusCode::FORBIDDEN);

    let send_auth = |token: String| {
        post_json(
            path,
            &[bearer(&token), ("dpop", fresh())],
            json!({"group": GROUP, "space": SPACE}),
        )
    };
    let forged = service_auth_signed(
        MEMBER,
        "org.atgrp.internal.getGroupAuth",
        &account_key(ADMIN),
        "did:web:groups.test",
    );
    let reply = send(&h.app, send_auth(forged)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["message"], "service auth signature is invalid");

    let wrong_lxm = service_auth(MEMBER, "org.atgrp.internal.provisionGroup");
    let reply = send(&h.app, send_auth(wrong_lxm)).await;
    assert_eq!(
        reply.body["message"],
        "service auth is not for org.atgrp.internal.getGroupAuth"
    );

    let wrong_aud = service_auth_signed(
        MEMBER,
        "org.atgrp.internal.getGroupAuth",
        &account_key(MEMBER),
        "did:web:other.test",
    );
    let reply = send(&h.app, send_auth(wrong_aud)).await;
    assert_eq!(
        reply.body["message"],
        "service auth is addressed to another service"
    );

    let token = service_auth(MEMBER, "org.atgrp.internal.getGroupAuth");
    let first = send(&h.app, send_auth(token.clone())).await;
    assert_eq!(first.status, StatusCode::OK);
    let replay = send(&h.app, send_auth(token)).await;
    assert_eq!(replay.body["message"], "service auth replayed");

    let unknown = service_auth("did:plc:unknown", "org.atgrp.internal.getGroupAuth");
    let reply = send(&h.app, send_auth(unknown)).await;
    assert_eq!(reply.body["message"], "no signing key for did:plc:unknown");

    let anonymous = send(
        &h.app,
        post_json(path, &[], json!({"group": GROUP, "space": SPACE})),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn service_auth_claim_checks() {
    let h = harness().await;
    let identity = identity(None);
    let lxm = "org.atgrp.internal.getGroupAuth";
    let check = |token: String| {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", token.parse().unwrap());
        headers
    };
    let key = account_key(MEMBER);
    let mint = |mutate: &dyn Fn(&mut JwtHeader, &mut JwtClaims)| {
        let mut header = JwtHeader::new("ES256K");
        let now = now_secs();
        let mut claims = JwtClaims {
            iss: Some(MEMBER.to_string()),
            aud: Some(json!("did:web:groups.test#group_host")),
            exp: Some(now + 60),
            iat: Some(now),
            jti: Some(next_jti()),
            ..Default::default()
        };
        claims.extra.insert("lxm".into(), json!(lxm));
        mutate(&mut header, &mut claims);
        format!("Bearer {}", jwt::sign(&header, &claims, &key).unwrap())
    };
    let ok = mint(&|_, _| {});
    assert_eq!(
        verify_pds_service_auth(&h.state, &identity, &check(ok), lxm)
            .await
            .unwrap(),
        MEMBER
    );
    let cases: Vec<(String, &str)> = vec![
        (mint(&|_, c| c.iss = None), "service auth names no issuer"),
        (
            mint(&|_, c| c.iss = Some("alice".into())),
            "service auth issuer is not a DID",
        ),
        (mint(&|_, c| c.exp = Some(1)), "service auth has expired"),
        (
            mint(&|_, c| c.iat = Some(now_secs() + 3600)),
            "service auth is issued in the future",
        ),
        (mint(&|_, c| c.jti = None), "service auth carries no jti"),
        (
            mint(&|_, c| c.iss = Some(format!("{MEMBER}#atproto_labeler"))),
            "service auth issuer must be a bare DID",
        ),
        (
            mint(&|_, c| c.exp = Some(now_secs() + 301)),
            "service auth lives too long",
        ),
        (
            mint(&|_, c| {
                c.iat = None;
                c.exp = Some(now_secs() + 600);
            }),
            "service auth lives too long",
        ),
        (
            mint(&|h, _| h.typ = Some("at+jwt".into())),
            "not a service auth token",
        ),
        (
            "Bearer nope".into(),
            "malformed service auth: malformed JWT",
        ),
        ("DPoP abc".into(), "service auth uses the Bearer scheme"),
    ];
    for (token, why) in cases {
        let err = verify_pds_service_auth(&h.state, &identity, &check(token), lxm)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with(why), "{err:?} vs {why}");
    }
    let p256 = generate_key(EcCurve::P256).unwrap();
    let mut header = JwtHeader::new("ES256");
    header.typ = Some("JWT".into());
    let mut claims = JwtClaims {
        iss: Some(MEMBER.into()),
        aud: Some(json!("did:web:groups.test")),
        exp: Some(now_secs() + 60),
        jti: Some(next_jti()),
        ..Default::default()
    };
    claims.extra.insert("lxm".into(), json!(lxm));
    let other_alg = format!("Bearer {}", jwt::sign(&header, &claims, &p256).unwrap());
    assert!(
        verify_pds_service_auth(&h.state, &identity, &check(other_alg), lxm)
            .await
            .is_err()
    );
    let mut header = JwtHeader::new("HS256");
    header.typ = Some("JWT".into());
    let hs = format!(
        "Bearer {}",
        jwt::sign_with(
            &header,
            &claims,
            &rsky_oauth::jwk::SigningKey::Symmetric(vec![1; 32])
        )
        .unwrap()
    );
    let err = verify_pds_service_auth(&h.state, &identity, &check(hs), lxm)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "unsupported service auth algorithm");
    assert!(
        verify_pds_service_auth(&h.state, &identity, &HeaderMap::new(), lxm)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn group_tokens_are_listed_and_revoked_by_configurers() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let path = "/xrpc/org.atgrp.internal.getGroupAuth";
    let issued = group_auth(
        &h,
        MEMBER,
        SPACE,
        Some(dpop(&key, "POST", path, None, None)),
    )
    .await;
    let access = issued.body["accessJwt"].as_str().unwrap().to_string();
    let token_id = jwt::decode(&access).unwrap().claims.jti.unwrap();

    let list = |c: &str| {
        get(
            &format!("/xrpc/org.atgrp.internal.listGroupTokens?group={GROUP}"),
            &[cookie(c)],
        )
    };
    let listed = send(&h.app, list(ADMIN_COOKIE)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let session = &listed.body["sessions"][0];
    assert_eq!(session["tokenId"], token_id);
    assert_eq!(session["member"], MEMBER);
    assert_eq!(session["source"], "getGroupAuth");
    assert_eq!(session["clientId"], "getGroupAuth");
    assert_eq!(listed.body["activity"], json!([]));
    assert_eq!(
        send(&h.app, list(MEMBER_COOKIE)).await.status,
        StatusCode::FORBIDDEN
    );
    let anonymous = send(
        &h.app,
        get(
            &format!("/xrpc/org.atgrp.internal.listGroupTokens?group={GROUP}"),
            &[],
        ),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let revoke = |id: &str| {
        post_json(
            "/xrpc/org.atgrp.internal.revokeGroupToken",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "tokenId": id}),
        )
    };
    assert_eq!(send(&h.app, revoke(&token_id)).await.status, StatusCode::OK);
    assert_eq!(
        send(&h.app, revoke(&token_id)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&h.app, revoke("tok-nope")).await.status,
        StatusCode::NOT_FOUND
    );
    let listed = send(&h.app, list(ADMIN_COOKIE)).await;
    assert_eq!(listed.body["sessions"], json!([]));

    let url = format!("{HOST}/xrpc/com.atproto.space.applyWrites");
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("DPoP {access}").parse().unwrap());
    headers.insert(
        "dpop",
        mint_dpop_proof(&key, "POST", &url, now_secs(), Some(&access), None)
            .unwrap()
            .parse()
            .unwrap(),
    );
    assert!(verify_group_request(&h.state, "POST", &url, &headers)
        .await
        .is_err());
}

#[tokio::test]
async fn verify_group_request_refusals() {
    let h = harness().await;
    let url = format!("{HOST}/xrpc/x");
    let with = |value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", value.parse().unwrap());
        headers
    };
    for headers in [HeaderMap::new(), with("Basic abc"), with("Bearer ")] {
        assert!(matches!(
            verify_group_request(&h.state, "GET", &url, &headers).await,
            Err(GroupHostError::Unauthorized(_))
        ));
    }
    assert!(matches!(
        verify_group_request(&h.state, "GET", &url, &with("Bearer not-a-jwt")).await,
        Err(GroupHostError::OAuth(_))
    ));

    // a token without an acting member is not a group caller
    let provider = build_provider(&h.state, &h.deps, false);
    let unacted = provider
        .issue_direct(
            rsky_oauth::DirectTokenParams {
                did: GROUP.into(),
                actor_did: None,
                client_id: "test".into(),
                client_auth: rsky_oauth::ClientAuth::None,
                scope: "atproto".into(),
                dpop_jkt: None,
                ttl_secs: 60,
                refreshable: false,
            },
            now_secs(),
        )
        .await;
    assert_eq!(
        unacted.unwrap_err(),
        OAuthError::InvalidGrant("a group session needs an acting member".into())
    );
    let created = h
        .state
        .auth_store
        .find_app_password(GROUP, "none")
        .await
        .unwrap();
    assert!(created.is_none());
    assert_eq!(
        xrpc_error(OAuthError::ServerError("x".into())).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        xrpc_error(OAuthError::UseDpopNonce("x".into())).status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn provision_group_issues_a_refreshable_confidential_session() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let path = "/xrpc/org.atgrp.internal.provisionGroup";
    let input = |client: &str, scope: &str, assertion: Option<String>| {
        let mut body = json!({
            "handle": "new.groups.test",
            "displayName": "New",
            "scope": scope,
            "clientId": client,
        });
        if let Some(assertion) = assertion {
            body["clientAssertionType"] = json!(CLIENT_ASSERTION_TYPE_JWT_BEARER);
            body["clientAssertion"] = json!(assertion);
        }
        body
    };
    let assertion =
        || mint_client_assertion(&app_key(), CONFIDENTIAL_APP, HOST, now_secs()).unwrap();
    let call = |body: Value, nonce: Option<&str>| {
        post_json(
            path,
            &[
                cookie(ADMIN_COOKIE),
                ("dpop", dpop(&key, "POST", path, None, nonce)),
            ],
            body,
        )
    };

    let first = send(
        &h.app,
        call(input(CONFIDENTIAL_APP, "atproto", Some(assertion())), None),
    )
    .await;
    assert_eq!(first.status, StatusCode::BAD_REQUEST);
    assert_eq!(first.body["error"], "use_dpop_nonce");
    let nonce = first.header("dpop-nonce").unwrap();

    let public = send(&h.app, call(input(APP, "atproto", None), Some(&nonce))).await;
    assert_eq!(public.status, StatusCode::UNAUTHORIZED);
    assert_eq!(public.body["error"], "UntrustedApp");

    let undeclared = send(
        &h.app,
        call(
            input(
                CONFIDENTIAL_APP,
                "atproto transition:chat.bsky",
                Some(assertion()),
            ),
            Some(&nonce),
        ),
    )
    .await;
    assert_eq!(undeclared.body["error"], "InvalidScope");
    let no_atproto = send(
        &h.app,
        call(
            input(CONFIDENTIAL_APP, "transition:generic", Some(assertion())),
            Some(&nonce),
        ),
    )
    .await;
    assert_eq!(no_atproto.body["message"], "the scope must include atproto");

    let made = send(
        &h.app,
        call(
            input(
                CONFIDENTIAL_APP,
                "atproto transition:generic",
                Some(assertion()),
            ),
            Some(&nonce),
        ),
    )
    .await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert!(made.header("dpop-nonce").is_some());
    assert_eq!(made.body["did"], NEW_GROUP);
    assert_eq!(
        made.body["meta"],
        format!("at://{NEW_GROUP}/space/org.atgrp.meta/self")
    );
    let session = &made.body["session"];
    assert_eq!(session["sub"], NEW_GROUP);
    assert_eq!(session["token_type"], "DPoP");
    assert_eq!(session["scope"], "atproto transition:generic");
    let refresh = session["refresh_token"].as_str().unwrap();

    let refreshed = token_request(
        &h,
        &key,
        &[
            ("client_id", CONFIDENTIAL_APP),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
            ("client_assertion", &assertion()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
        ],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
    assert_eq!(refreshed.body["sub"], NEW_GROUP);

    let no_proof = send(
        &h.app,
        post_json(
            path,
            &[cookie(ADMIN_COOKIE)],
            input(CONFIDENTIAL_APP, "atproto", Some(assertion())),
        ),
    )
    .await;
    assert_eq!(no_proof.body["error"], "invalid_dpop_proof");

    let banned = send(
        &h.app,
        post_json(
            path,
            &[
                cookie(BANNED_COOKIE),
                ("dpop", dpop(&key, "POST", path, None, Some(&nonce))),
            ],
            input(CONFIDENTIAL_APP, "atproto", Some(assertion())),
        ),
    )
    .await;
    assert_eq!(banned.status, StatusCode::BAD_REQUEST);
    assert_eq!(banned.body["error"], "invalid_grant");
}

#[tokio::test]
async fn unwired_provisioning_is_not_implemented() {
    let h = harness().await;
    let err = OAuthDeps::default()
        .provisioner()
        .create_group(
            &h.state,
            &NewGroupRequest {
                founder: ADMIN.into(),
                input: serde_json::from_value(json!({
                    "handle": "x.groups.test",
                    "displayName": "X",
                    "scope": "atproto",
                    "clientId": APP,
                }))
                .unwrap(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GroupHostError::NotImplemented(_)));
}

#[tokio::test]
async fn app_passwords_and_legacy_sessions() {
    let h = harness().await;
    let create = |c: &str, name: &str, privileged: bool| {
        post_json(
            "/xrpc/org.atgrp.internal.createAppPassword",
            &[cookie(c)],
            json!({"group": GROUP, "name": name, "privileged": privileged}),
        )
    };
    let made = send(&h.app, create(ADMIN_COOKIE, "phone", true)).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    let password = made.body["password"].as_str().unwrap().to_string();
    assert_eq!(password.len(), 19);
    assert_eq!(password.matches('-').count(), 3);
    assert_eq!(made.body["privileged"], true);
    assert_eq!(
        send(&h.app, create(ADMIN_COOKIE, "phone", false))
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        send(&h.app, create(ADMIN_COOKIE, "bad/name", false))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&h.app, create(MEMBER_COOKIE, "mine", false))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let listed = send(
        &h.app,
        get(
            &format!("/xrpc/org.atgrp.internal.listAppPasswords?group={GROUP}"),
            &[cookie(ADMIN_COOKIE)],
        ),
    )
    .await;
    assert_eq!(listed.body["passwords"][0]["name"], "phone");
    assert_eq!(listed.body["passwords"][0]["member"], ADMIN);
    assert!(listed.body["passwords"][0].get("password").is_none());

    let login = |identifier: &str, password: &str| {
        post_json(
            "/xrpc/com.atproto.server.createSession",
            &[],
            json!({"identifier": identifier, "password": password}),
        )
    };
    assert_eq!(
        send(&h.app, login(GROUP, "wrong-pass-word-xxxx"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&h.app, login("nobody.groups.test", &password))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let session = send(&h.app, login("group.groups.test", &password)).await;
    assert_eq!(session.status, StatusCode::OK, "{:?}", session.body);
    assert_eq!(session.body["did"], GROUP);
    assert_eq!(session.body["handle"], "group.groups.test");
    assert_eq!(session.body["active"], true);
    let access = session.body["accessJwt"].as_str().unwrap().to_string();
    let refresh = session.body["refreshJwt"].as_str().unwrap().to_string();
    let claims = jwt::decode(&access).unwrap().claims;
    assert!(claims.extra.get("cnf").is_none());
    assert_eq!(claims.extra["act"], json!({"sub": ADMIN}));

    let who = send(
        &h.app,
        get("/xrpc/com.atproto.server.getSession", &[bearer(&access)]),
    )
    .await;
    assert_eq!(who.status, StatusCode::OK, "{:?}", who.body);
    assert_eq!(who.body["did"], GROUP);
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {access}").parse().unwrap());
    let caller = verify_group_request(&h.state, "GET", &format!("{HOST}/xrpc/x"), &headers)
        .await
        .unwrap();
    assert!(caller.has_scope("transition:chat.bsky"));
    headers.insert("dpop", "x".parse().unwrap());
    assert!(
        verify_group_request(&h.state, "GET", &format!("{HOST}/xrpc/x"), &headers)
            .await
            .is_err()
    );
    let mut dpop_scheme = HeaderMap::new();
    dpop_scheme.insert("authorization", format!("DPoP {access}").parse().unwrap());
    assert!(matches!(
        verify_group_request(&h.state, "GET", &format!("{HOST}/xrpc/x"), &dpop_scheme).await,
        Err(GroupHostError::OAuth(_))
    ));
    let stored = h
        .state
        .auth_store
        .find_app_password(GROUP, &app_passwords::password_hash(&h.state, &password))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored.password_hash, hash_secret(&password));

    let refreshed = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
    let refresh2 = refreshed.body["refreshJwt"].as_str().unwrap().to_string();
    assert_ne!(refresh2, refresh);
    let replay = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    for token in ["not-a-refresh-token", &access] {
        let bad = send(
            &h.app,
            post_json(
                "/xrpc/com.atproto.server.refreshSession",
                &[bearer(token)],
                json!({}),
            ),
        )
        .await;
        assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    }
    let killed = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh2)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(
        killed.status,
        StatusCode::UNAUTHORIZED,
        "reuse ends the session"
    );
    let fresh = send(&h.app, login(GROUP, &password)).await;
    let refresh2 = fresh.body["refreshJwt"].as_str().unwrap().to_string();
    let deleted = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.deleteSession",
            &[bearer(&refresh2)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK);
    let gone = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh2)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let none = send(
        &h.app,
        post_json("/xrpc/com.atproto.server.deleteSession", &[], json!({})),
    )
    .await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);

    let again = send(&h.app, login(GROUP, &password)).await;
    let access = again.body["accessJwt"].as_str().unwrap().to_string();
    let revoke = |name: &str| {
        post_json(
            "/xrpc/org.atgrp.internal.revokeAppPassword",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "name": name}),
        )
    };
    assert_eq!(send(&h.app, revoke("phone")).await.status, StatusCode::OK);
    assert_eq!(
        send(&h.app, revoke("phone")).await.status,
        StatusCode::NOT_FOUND
    );
    let ended = send(
        &h.app,
        get("/xrpc/com.atproto.server.getSession", &[bearer(&access)]),
    )
    .await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&h.app, login(GROUP, &password)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn app_password_limits_and_lost_standing() {
    let h = harness().await;
    for n in 0..app_passwords::MAX_APP_PASSWORDS {
        h.state
            .auth_store
            .create_app_password(crate::store::auth::AppPassword {
                group_did: GROUP.into(),
                name: format!("p{n}"),
                member_did: if n == 0 { BANNED.into() } else { ADMIN.into() },
                password_hash: app_passwords::password_hash(&h.state, &format!("secret-{n}")),
                privileged: false,
                created_at: rsky_common::now(),
                last_used_at: None,
            })
            .await
            .unwrap();
    }
    let full = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.createAppPassword",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "name": "one-more"}),
        ),
    )
    .await;
    assert_eq!(full.status, StatusCode::BAD_REQUEST);
    let banned = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.createSession",
            &[],
            json!({"identifier": GROUP, "password": "secret-0"}),
        ),
    )
    .await;
    assert_eq!(banned.status, StatusCode::FORBIDDEN);
    assert!(app_passwords::generate_password()
        .chars()
        .all(|c| c == '-' || c.is_ascii_lowercase() || c.is_ascii_digit()));
}

#[tokio::test]
async fn viewer_and_console_session() {
    let h = harness().await;
    let anonymous = send(&h.app, get("/xrpc/org.atgrp.internal.getViewer", &[])).await;
    assert_eq!(anonymous.body, json!({}));
    let viewer = send(
        &h.app,
        get(
            "/xrpc/org.atgrp.internal.getViewer",
            &[cookie(MEMBER_COOKIE)],
        ),
    )
    .await;
    assert_eq!(
        viewer.body["actor"],
        json!({"did": MEMBER, "handle": "member.test"})
    );
    let bad_auth = send(
        &h.app,
        get("/xrpc/org.atgrp.internal.getViewer", &[bearer("x.y.z")]),
    )
    .await;
    assert_eq!(bad_auth.body, json!({}));
    let session = send(&h.app, get("/console/session", &[cookie(MEMBER_COOKIE)])).await;
    assert_eq!(session.body["did"], MEMBER);
    let anonymous = send(&h.app, get("/console/session", &[])).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // a cookie riding a request from another origin signs nobody in
    let cross = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.createAppPassword",
            &[cookie(ADMIN_COOKIE), ("origin", "https://evil.test".into())],
            json!({"group": GROUP, "name": "x"}),
        ),
    )
    .await;
    assert_eq!(cross.status, StatusCode::UNAUTHORIZED);
    let cross_logout = send(
        &h.app,
        post_json(
            "/console/logout",
            &[
                cookie(MEMBER_COOKIE),
                ("origin", "https://evil.test".into()),
            ],
            json!({}),
        ),
    )
    .await;
    assert_eq!(cross_logout.status, StatusCode::FORBIDDEN);
    let logout = send(
        &h.app,
        post_json(
            "/console/logout",
            &[cookie(MEMBER_COOKIE), ("origin", HOST.into())],
            json!({}),
        ),
    )
    .await;
    assert_eq!(logout.status, StatusCode::SEE_OTHER);
    assert!(logout.cookies()[0].contains("Max-Age=0"));
    let after = send(&h.app, get("/console/session", &[cookie(MEMBER_COOKIE)])).await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

/// A member's own server, as far as console sign-in uses it.
struct MockPds {
    base: String,
    dpop: DpopManager,
    nonce: DpopNonce,
    client: Client,
    sub: Mutex<String>,
    pushed: Mutex<Vec<HashMap<String, String>>>,
    revoked: Mutex<Vec<String>>,
}

type MockState = Arc<MockPds>;

impl MockPds {
    async fn check(
        &self,
        headers: &HeaderMap,
        path: &str,
        form: &HashMap<String, String>,
    ) -> std::result::Result<(), axum::response::Response> {
        use axum::response::IntoResponse;
        let now = now_secs();
        let nonce_header = [("dpop-nonce", self.nonce.next(now))];
        self.client
            .authenticate(
                form.get("client_assertion_type").map(String::as_str),
                form.get("client_assertion").map(String::as_str),
                &self.base,
                now,
            )
            .map_err(|e| {
                (
                    StatusCode::UNAUTHORIZED,
                    nonce_header.clone(),
                    axum::Json(e.to_json()),
                )
                    .into_response()
            })?;
        let proofs = dpop_headers(headers);
        let url = format!("{}{path}", self.base);
        self.dpop
            .check_proof(
                &DpopRequest {
                    method: "POST",
                    uri: &url,
                    dpop_headers: &proofs,
                    access_token: None,
                },
                Some(&self.client.id),
                now,
            )
            .await
            .map_err(|e| {
                let status = StatusCode::from_u16(e.status()).unwrap();
                (status, nonce_header.clone(), axum::Json(e.to_json())).into_response()
            })?
            .ok_or_else(|| StatusCode::BAD_REQUEST.into_response())?;
        Ok(())
    }
}

async fn mock_pds(console: JwkSet, client_id: String) -> MockState {
    use axum::extract::{Form, State};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut metadata = OAuthClientMetadata::new(client_id.clone());
    metadata.token_endpoint_auth_method = Some(AUTH_METHOD_PRIVATE_KEY_JWT.into());
    let state = Arc::new(MockPds {
        base: base.clone(),
        dpop: DpopManager::new(
            Some(DpopNonce::new([9; 32], 60).unwrap()),
            Box::new(InMemoryReplayStore::default()),
        ),
        nonce: DpopNonce::new([9; 32], 60).unwrap(),
        client: Client {
            id: client_id,
            metadata,
            jwks: Some(console),
        },
        sub: Mutex::new("did:plc:alice".into()),
        pushed: Mutex::new(Vec::new()),
        revoked: Mutex::new(Vec::new()),
    });
    async fn par(
        State(s): State<MockState>,
        headers: HeaderMap,
        Form(form): Form<HashMap<String, String>>,
    ) -> Response {
        if let Err(refused) = s.check(&headers, "/oauth/par", &form).await {
            return refused;
        }
        assert_eq!(form["scope"], "atproto");
        s.pushed.lock().unwrap().push(form);
        (
            StatusCode::CREATED,
            axum::Json(json!({"request_uri": "urn:mock:1", "expires_in": 60})),
        )
            .into_response()
    }
    async fn token(
        State(s): State<MockState>,
        headers: HeaderMap,
        Form(form): Form<HashMap<String, String>>,
    ) -> Response {
        if let Err(refused) = s.check(&headers, "/oauth/token", &form).await {
            return refused;
        }
        let pushed = s.pushed.lock().unwrap()[0].clone();
        assert_eq!(form["code"], "mock-code");
        rsky_oauth::token::verify_code_challenge(&form["code_verifier"], &pushed["code_challenge"])
            .unwrap();
        axum::Json(json!({
            "access_token": "pds-access-token",
            "refresh_token": "pds-refresh-token",
            "token_type": "DPoP",
            "scope": "atproto",
            "sub": *s.sub.lock().unwrap(),
            "expires_in": 3600,
        }))
        .into_response()
    }
    async fn revoke(
        State(s): State<MockState>,
        headers: HeaderMap,
        Form(form): Form<HashMap<String, String>>,
    ) -> Response {
        if let Err(refused) = s.check(&headers, "/oauth/revoke", &form).await {
            return refused;
        }
        s.revoked.lock().unwrap().push(form["token"].clone());
        StatusCode::OK.into_response()
    }
    let b = base.clone();
    let resource = json!({"resource": b, "authorization_servers": [b]});
    let server = json!({
        "issuer": b,
        "pushed_authorization_request_endpoint": format!("{b}/oauth/par"),
        "authorization_endpoint": format!("{b}/oauth/authorize"),
        "token_endpoint": format!("{b}/oauth/token"),
        "revocation_endpoint": format!("{b}/oauth/revoke"),
    });
    let app = axum::Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || async move { axum::Json(resource) }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { axum::Json(server) }),
        )
        .route("/oauth/par", post(par))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    state
}

fn cookie_value(reply: &Reply, name: &str) -> String {
    reply
        .cookies()
        .iter()
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_string()
}

async fn start_login(h: &Harness) -> (String, String) {
    let started = send(
        &h.app,
        get("/console/login?handle=alice.test&back=/groups", &[]),
    )
    .await;
    assert_eq!(started.status, StatusCode::SEE_OTHER, "{:?}", started.body);
    let to = started.header("location").unwrap();
    assert_eq!(query_of(&to, "request_uri").as_deref(), Some("urn:mock:1"));
    assert_eq!(
        query_of(&to, "client_id"),
        Some(format!("{HOST}/console/client-metadata.json"))
    );
    let login_state = cookie_value(&started, LOGIN_COOKIE);
    assert!(started.cookies()[0].contains("HttpOnly"));
    assert!(started.cookies()[0].contains("Secure"));
    (login_state, to)
}

#[tokio::test]
async fn console_login_verifies_the_account_and_gives_the_grant_back() {
    let probe = harness().await;
    let pds = mock_pds(
        console_jwks(&probe.state),
        format!("{HOST}/console/client-metadata.json"),
    )
    .await;
    let h = harness_with(Some(pds.base.clone())).await;
    let mut alice = identity(Some(pds.base.clone()));
    alice
        .handles
        .insert("alice.test".into(), "did:plc:alice".into());
    alice.dids.insert(
        "did:plc:alice".into(),
        ResolvedIdentity {
            did: "did:plc:alice".into(),
            handle: Some("alice.test".into()),
            signing_key: None,
            pds: Some(pds.base.clone()),
        },
    );
    let deps = OAuthDeps {
        identity: Some(Arc::new(alice)),
        ..h.deps.clone()
    };
    let h = Harness {
        app: routes_with(deps.clone()).with_state(h.state.clone()),
        state: h.state,
        deps,
    };

    let (login_state, _) = start_login(&h).await;
    let pushed = pds.pushed.lock().unwrap()[0].clone();
    assert_eq!(pushed["state"], login_state);
    assert_eq!(pushed["login_hint"], "alice.test");

    let callback = |state: &str, iss: &str, with_cookie: bool| {
        let mut headers = Vec::new();
        if with_cookie {
            headers.push(("cookie", format!("{LOGIN_COOKIE}={state}")));
        }
        get(
            &format!(
                "/console/callback?state={state}&code=mock-code&iss={}",
                urlencode(iss)
            ),
            &headers,
        )
    };
    let not_ours = send(&h.app, callback(&login_state, &pds.base, false)).await;
    assert_eq!(not_ours.status, StatusCode::BAD_REQUEST);
    let (login_state, _) = start_login(&h).await;
    let wrong_iss = send(&h.app, callback(&login_state, "https://evil.test", true)).await;
    assert_eq!(wrong_iss.status, StatusCode::BAD_REQUEST);
    let reused = send(&h.app, callback(&login_state, &pds.base, true)).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);

    pds.pushed.lock().unwrap().clear();
    let (login_state, _) = start_login(&h).await;
    let done = send(&h.app, callback(&login_state, &pds.base, true)).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{:?}", done.body);
    assert_eq!(done.header("location").as_deref(), Some("/groups"));
    assert_eq!(*pds.revoked.lock().unwrap(), vec!["pds-access-token"]);
    let session = cookie_value(&done, SESSION_COOKIE);
    let who = send(&h.app, get("/console/session", &[cookie(&session)])).await;
    assert_eq!(who.body["did"], "did:plc:alice");

    pds.pushed.lock().unwrap().clear();
    *pds.sub.lock().unwrap() = "did:plc:mallory".into();
    let (login_state, _) = start_login(&h).await;
    let impostor = send(&h.app, callback(&login_state, &pds.base, true)).await;
    assert_eq!(impostor.status, StatusCode::FORBIDDEN);
    assert_eq!(
        pds.revoked.lock().unwrap().len(),
        2,
        "revoked before refusing"
    );

    let refused = send(
        &h.app,
        get(
            &format!(
                "/console/callback?state=x&error=access_denied&iss={}",
                urlencode(&pds.base)
            ),
            &[("cookie", format!("{LOGIN_COOKIE}=x"))],
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    for uri in [
        "/console/login",
        "/console/login?handle=nobody.test",
        "/console/login?handle=did:plc:unknown",
    ] {
        let reply = send(&h.app, get(uri, &[])).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
    }
}

#[tokio::test]
async fn console_login_reports_unreachable_servers() {
    let h = harness_with(Some("http://127.0.0.1:1".into())).await;
    let reply = send(&h.app, get("/console/login?handle=admin.test", &[])).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    let identity = service_auth::identity_from_doc(
        &serde_json::from_value(json!({
            "id": "did:plc:alice",
            "alsoKnownAs": ["at://alice.test"],
            "verificationMethod": [{
                "id": "did:plc:alice#atproto",
                "type": "Multikey",
                "controller": "did:plc:alice",
                "publicKeyMultibase": did_key(&account_key(ADMIN)).trim_start_matches("did:key:"),
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.test",
            }],
        }))
        .unwrap(),
    );
    assert_eq!(identity.handle.as_deref(), Some("alice.test"));
    assert_eq!(identity.pds.as_deref(), Some("https://pds.test"));
    assert_eq!(identity.signing_key, Some(did_key(&account_key(ADMIN))));
}

#[tokio::test]
async fn app_password_refresh_keeps_the_session_lifetime_cap() {
    let h = harness().await;
    let created = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.createAppPassword",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "name": "old"}),
        ),
    )
    .await;
    let password = created.body["password"].as_str().unwrap().to_string();
    let session = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.createSession",
            &[],
            json!({"identifier": GROUP, "password": password}),
        ),
    )
    .await;
    let refresh = session.body["refreshJwt"].as_str().unwrap().to_string();
    let first = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh)],
            json!({}),
        ),
    )
    .await;
    let refresh = first.body["refreshJwt"].as_str().unwrap().to_string();
    let mut token = h
        .state
        .auth_store
        .find_oauth_token_by_refresh(&refresh)
        .await
        .unwrap()
        .unwrap();
    let created_at = token.data.created_at;
    assert!(created_at <= now_secs(), "rotation keeps created_at");
    // age the session past the two-week cap
    token.data.created_at = now_secs() - 15 * 24 * 3600;
    h.state
        .auth_store
        .delete_oauth_token(&token.token_id)
        .await
        .unwrap();
    h.state
        .auth_store
        .create_oauth_token(
            &token.token_id,
            &token.data,
            Some(&refresh),
            &provider::token_meta(&token.data),
        )
        .await
        .unwrap();
    let expired = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert!(h
        .state
        .auth_store
        .read_oauth_token(&token.token_id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn app_password_refresh_loses_to_revocation() {
    let h = harness().await;
    let created = send(
        &h.app,
        post_json(
            "/xrpc/org.atgrp.internal.createAppPassword",
            &[cookie(ADMIN_COOKIE)],
            json!({"group": GROUP, "name": "racy"}),
        ),
    )
    .await;
    let password = created.body["password"].as_str().unwrap().to_string();
    let session = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.createSession",
            &[],
            json!({"identifier": GROUP, "password": password}),
        ),
    )
    .await;
    let refresh = session.body["refreshJwt"].as_str().unwrap().to_string();
    let token = h
        .state
        .auth_store
        .find_oauth_token_by_refresh(&refresh)
        .await
        .unwrap()
        .unwrap();
    // the password goes between reading the session and rotating it
    assert!(h
        .state
        .auth_store
        .delete_app_password(GROUP, "racy")
        .await
        .unwrap());
    let rotation = crate::store::auth::SessionRotation {
        token_id: token.token_id.clone(),
        new_token_id: "tok-new".into(),
        new_refresh_token: "ref-new".into(),
        updated_at: now_secs(),
        expires_at: now_secs() + 60,
        scope: None,
    };
    assert!(!h
        .state
        .auth_store
        .rotate_app_password_session(rotation.clone(), &refresh, GROUP, "racy")
        .await
        .unwrap());
    let unchanged = h
        .state
        .auth_store
        .read_oauth_token(&token.token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        unchanged.current_refresh_token.as_deref(),
        Some(refresh.as_str())
    );
    let refused = send(
        &h.app,
        post_json(
            "/xrpc/com.atproto.server.refreshSession",
            &[bearer(&refresh)],
            json!({}),
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    // and a stale refresh token cannot rotate even while the password stands
    h.state
        .auth_store
        .create_app_password(crate::store::auth::AppPassword {
            group_did: GROUP.into(),
            name: "racy".into(),
            member_did: ADMIN.into(),
            password_hash: "x".into(),
            privileged: false,
            created_at: rsky_common::now(),
            last_used_at: None,
        })
        .await
        .unwrap();
    assert!(!h
        .state
        .auth_store
        .rotate_app_password_session(rotation, "ref-stale", GROUP, "racy")
        .await
        .unwrap());
}

#[tokio::test]
async fn get_group_auth_never_reaches_beyond_its_space() {
    let h = harness().await;
    let key = generate_key(EcCurve::P256).unwrap();
    let path = "/xrpc/org.atgrp.internal.getGroupAuth";
    let issued = group_auth(&h, ADMIN, SPACE, Some(dpop(&key, "POST", path, None, None))).await;
    assert_eq!(issued.status, StatusCode::OK, "{:?}", issued.body);
    let granted = scopes::split(issued.body["scope"].as_str().unwrap());
    assert_eq!(scopes::spaces(&granted), vec![SPACE.to_string()]);
    assert!(!granted.iter().any(|s| s.starts_with("transition:")
        || s.starts_with("rpc:")
        || s.starts_with("account")
        || s.starts_with("identity")));
}

#[tokio::test]
async fn console_login_does_not_echo_upstream_failures() {
    let guarded = harness().await;
    for pds in [
        "http://pds.example.com",
        "https://10.0.0.1",
        "https://[fd00::1]",
    ] {
        let deps = OAuthDeps {
            outbound: None,
            identity: Some(Arc::new(identity(Some(pds.into())))),
            ..guarded.deps.clone()
        };
        let app = routes_with(deps).with_state(guarded.state.clone());
        let reply = send(&app, get("/console/login?handle=admin.test", &[])).await;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{pds}");
        assert_eq!(
            reply.body["message"],
            "the account's server could not complete the sign-in"
        );
    }
}
