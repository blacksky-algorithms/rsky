use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_crypto::utils::encode_did_key;
use rsky_pds::account_manager::AccountManager;
use rsky_pds::actor_store::ActorStore;
use rsky_pds::config::ServerConfig;
use rsky_pds::space_auth::{mint_space_service_token, NOTIFY_WRITE_LXM};
use rsky_space::car::RepoCarValidator;
use rsky_space::commit::verify_commit;
use serde_json::{json, Value};
use tempfile::TempDir;

mod common;
use common::create_active_account;

const AUTHOR_DID: &str = "did:plc:spaceauthoraaaaaaaaaaaaa";
const MEMBER_DID: &str = "did:plc:spacememberbbbbbbbbbbbbb";
const SPACE_TYPE: &str = "com.example.forum";
const COLLECTION: &str = "com.example.post";

async fn actor_keypair(client: &Client, did: &str) -> secp256k1::Keypair {
    client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .keypair(did)
        .await
        .unwrap()
}

fn bearer(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

const TEST_DPOP_KEY: [u8; 32] = [0x42u8; 32];
static PROOF_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn dpop_key() -> rsky_oauth::jwk::Jwk {
    rsky_oauth::jwk::Jwk::from_private_key_bytes(rsky_oauth::jwk::EcCurve::P256, &TEST_DPOP_KEY)
        .unwrap()
}

fn dpop_proof(method: &str, url: &str, access_token: Option<&str>) -> Header<'static> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use sha2::Digest as _;
    let key = dpop_key();
    let mut header = rsky_oauth::jwt::JwtHeader::new("ES256");
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(key.to_public());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = rsky_oauth::jwt::JwtClaims {
        iat: Some(now),
        jti: Some(format!(
            "proof-{}",
            PROOF_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        )),
        ..Default::default()
    };
    claims.extra.insert("htm".to_string(), method.into());
    claims.extra.insert("htu".to_string(), url.into());
    if let Some(token) = access_token {
        let ath = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(token.as_bytes()));
        claims.extra.insert("ath".to_string(), ath.into());
    }
    Header::new(
        "DPoP",
        rsky_oauth::jwt::sign(&header, &claims, &key).unwrap(),
    )
}

fn public_url(client: &Client) -> String {
    client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .service
        .public_url
        .clone()
}

/// Present the credential the way the server demands it: a space credential
/// under `DPoP` with a matching proof, a delegation token as a `Bearer` grant
/// with a proof carrying no `ath`, anything else as a plain bearer token.
fn auth_headers(client: &Client, method: &str, path: &str, token: &str) -> Vec<Header<'static>> {
    let url = format!("{}{path}", public_url(client));
    match rsky_space::credential::decode(token).map(|d| d.header.typ) {
        Ok(typ) if typ == rsky_space::credential::CREDENTIAL_TYP => vec![
            Header::new("Authorization", format!("DPoP {token}")),
            dpop_proof(method, &url, Some(token)),
        ],
        Ok(typ) if typ == rsky_space::credential::DELEGATION_TYP => {
            vec![bearer(token), dpop_proof(method, &url, None)]
        }
        _ => vec![bearer(token)],
    }
}

async fn post_json(client: &Client, path: &str, token: &str, body: Value) -> (Status, Value) {
    let mut request = client.post(path).header(ContentType::JSON);
    for header in auth_headers(client, "POST", path, token) {
        request = request.header(header);
    }
    let response = request.body(body.to_string()).dispatch().await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

async fn get_json(client: &Client, path: &str, token: &str) -> (Status, Value) {
    let mut request = client.get(path);
    for header in auth_headers(client, "GET", path, token) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// Bytes the server takes for an image, different for each `n`. The tests
/// share a blob directory, so each uses its own.
fn image(n: u8) -> Vec<u8> {
    vec![0x89, 0x50, 0x4E, 0x47, n, n, n, n]
}

/// Uploads an image and answers the reference a record names it by.
async fn upload_image(client: &Client, token: &str, image: Vec<u8>) -> Value {
    let response = client
        .post("/xrpc/com.atproto.repo.uploadBlob")
        .header(ContentType::PNG)
        .header(bearer(token))
        .body(image)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    body["blob"].clone()
}

/// The status and the bytes `space.getBlob` answers for a blob of the
/// author's.
async fn get_space_blob(
    client: &Client,
    space: &str,
    blob: &Value,
    token: &str,
) -> (Status, Vec<u8>) {
    let cid = blob["ref"]["$link"].as_str().unwrap();
    let path = format!("/xrpc/com.atproto.space.getBlob?space={space}&repo={AUTHOR_DID}&cid={cid}");
    get_bytes(client, &path, token, None).await
}

/// Whether the author's blob is in permanent storage, once the work earlier
/// requests left to the background is done.
async fn image_is_stored(client: &Client, blob: &Value) -> bool {
    let rocket = client.rocket();
    let store = rocket.state::<rsky_pds::actor_store::ActorStore>().unwrap();
    store.background_queue.process_all().await;
    rocket
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap()
        .blobstore(AUTHOR_DID.to_owned())
        .has_stored(blob["ref"]["$link"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
}

fn verify_lexicon_commit(commit: &Value, did_key: &str, space_uri: &str, author: &str) {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine;
    let bytes = |field: &str| -> Vec<u8> {
        STANDARD_NO_PAD
            .decode(commit[field]["$bytes"].as_str().unwrap())
            .unwrap()
    };
    verify_commit(
        did_key,
        space_uri,
        author,
        commit["rev"].as_str().unwrap(),
        &bytes("ikm"),
        &bytes("sig"),
        &bytes("mac"),
        &bytes("hash"),
    )
    .expect("served commit must verify");
}

struct Setup {
    _dir: TempDir,
    client: Client,
    space: String,
    author_token: String,
    member_token: String,
}

/// Author account owns a member-list space with MEMBER_DID enrolled.
async fn setup() -> Setup {
    let (_dir, client) = common::get_client().await;
    let author_token = create_active_account(&client, AUTHOR_DID, "spcauthor").await;
    let member_token = create_active_account(&client, MEMBER_DID, "spcmember").await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createSpace",
        &author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "main", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["space"],
        format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main")
    );
    // Most of this file writes with the alpha form, which this host still
    // reads. createSpace answers only the beta `space`, so build it.
    let space = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/main");
    let (status, _) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &author_token,
        json!({"space": space, "did": MEMBER_DID, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    Setup {
        _dir,
        client,
        space,
        author_token,
        member_token,
    }
}

/// getDelegationToken then getSpaceCredential as MEMBER_DID.
async fn mint_credential(setup: &Setup) -> String {
    let (status, body) = get_json(
        &setup.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            setup.space
        ),
        &setup.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let delegation = body["token"].as_str().unwrap().to_string();
    // The delegation token is the request's bearer credential, and the DPoP
    // proof beside it is what the minted credential binds to.
    let (status, body) = post_json(
        &setup.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": setup.space }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    body["credential"].as_str().unwrap().to_string()
}

/// `mint_credential` for an arbitrary space, as that space's authority.
///
/// A credential has to be minted *before* the space is deleted -- afterwards
/// `getDelegationToken` refuses -- which is the point: it stands in for a
/// credential a syncer already holds when the space goes away.
async fn mint_credential_for(setup: &Setup, space: &str) -> Option<String> {
    let (status, body) = get_json(
        &setup.client,
        &format!("/xrpc/com.atproto.space.getDelegationToken?space={space}"),
        &setup.author_token,
    )
    .await;
    if status != Status::Ok {
        return None;
    }
    let delegation = body["token"].as_str()?.to_string();
    let (status, body) = post_json(
        &setup.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": space }),
    )
    .await;
    if status != Status::Ok {
        return None;
    }
    Some(body["credential"].as_str()?.to_string())
}

async fn create_post(setup: &Setup, rkey: &str, text: &str) -> Value {
    let (status, body) = post_json(
        &setup.client,
        "/xrpc/com.atproto.space.createRecord",
        &setup.author_token,
        json!({
            "space": setup.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": rkey,
            "record": {"text": text}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    body
}

#[tokio::test]
async fn memberspace_management() {
    let s = setup().await;

    // duplicate creation is rejected
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "main", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "SpaceAlreadyExists");

    // invalid space type / skey are rejected
    for bad in [
        json!({"spaceType": "notannsid"}),
        json!({"spaceType": SPACE_TYPE, "skey": "bad/key"}),
    ] {
        let (status, _) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.createSpace",
            &s.author_token,
            bad,
        )
        .await;
        assert_eq!(status, Status::BadRequest);
    }

    // a body that does not parse is the caller's error, not a 500
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest");

    // omitted skey defaults to a TID; `type`, the name before `spaceType`,
    // is still accepted
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"type": "com.example.other", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(body["space"]
        .as_str()
        .unwrap()
        .starts_with(&format!("at:space/{AUTHOR_DID}/com.example.other/")));

    // non-authority cannot manage
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.member_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": true}),
    )
    .await;
    assert_ne!(status, Status::Ok);
    // invalid member did
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.author_token,
        json!({"space": s.space, "did": "not-a-did", "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    // The authority is never on its own member list (2026-10-29 reference,
    // upstream decision D6), so the list is the enrolled member alone.
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 1, "{body}");
    assert_eq!(members[0]["did"], MEMBER_DID);
    // The three properties `com.atproto.memberspace.defs#member` declares,
    // and no others: `memberRev` and `addedAt` are the deprecated
    // `simplespace` wire's, which declares them, and this route no longer
    // repeats them. See
    // `list_members_answers_only_the_properties_its_lexicon_declares`.
    for m in members {
        assert_eq!(m["read"], true);
        assert_eq!(m["write"], true);
        assert!(m.get("memberRev").is_none(), "{body}");
        assert!(m.get("addedAt").is_none(), "{body}");
    }

    // removeMember empties the list
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMember",
        &s.author_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    // removing the enrolled member empties the list
    let members = body["members"].as_array().unwrap();
    assert!(members.is_empty(), "{body}");

    // managing-app policy requires a managingApp
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({"space": s.space, "policy": {"$type": "com.atproto.managedspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    // a valid update round-trips through getSpace (checked in host tests)
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({"space": s.space, "policy": {"$type": "com.atproto.memberspace.policy", "publicRead": true, "publicWrite": true}}),
    )
    .await;
    assert_eq!(status, Status::Ok);
}

#[tokio::test]
async fn credential_mint_flow() {
    let s = setup().await;
    let stranger_token =
        create_active_account(&s.client, "did:plc:spacestrangercccccccccc", "spcstranger").await;

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let delegation = body["token"].as_str().unwrap().to_string();

    // unauthenticated delegation requests are rejected
    let response = s
        .client
        .get(format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);

    // the member-list policy mints for the member
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(!body["credential"].as_str().unwrap().is_empty());

    // the delegation token is single-use
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert!(body["message"]
        .as_str()
        .unwrap_or_default()
        .contains("replayed"));

    // a non-member's delegation is refused
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &stranger_token,
    )
    .await;
    let stranger_delegation = body["token"].as_str().unwrap().to_string();
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &stranger_delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);

    // garbage delegation tokens are rejected
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        "not.a.jwt",
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);

    // a space this host does not answer for is refused
    let elsewhere = "at://did:plc:elsewhere/space/com.example.forum/main";
    let (_, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getDelegationToken?space={elsewhere}"),
        &s.member_token,
    )
    .await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        body["token"].as_str().unwrap(),
        json!({ "space": elsewhere }),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "SpaceNotFound");

    // allow-list app access requires an attestation: a member without one is
    // refused on the app axis, 403 `AppNotAuthorized`, as upstream names it
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({
            "space": s.space,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "allowedApps": ["https://app.example.com/client-metadata.json"]
            }
        }),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::Forbidden);
    assert_eq!(body["error"], "AppNotAuthorized");
}

/// POST with no `Authorization` and no DPoP proof: the proposal's request.
async fn post_unauthenticated(client: &Client, path: &str, body: Value) -> (Status, Value) {
    let response = client
        .post(path)
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

fn p256_did_key(seed: u8) -> String {
    let signing_key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let sec1 = signing_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    rsky_crypto::did::format_did_key(rsky_crypto::constants::P256_JWT_ALG.to_string(), sec1)
        .unwrap()
}

fn credential_claims(credential: &str) -> Value {
    use base64::Engine;
    let payload = credential.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn fresh_delegation(s: &Setup) -> String {
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    body["token"].as_str().unwrap().to_string()
}

/// The 0016 beta's `authorizeSpaceSync` (proposal §Authorizing space sync):
/// unauthenticated, everything in the body, it answers a credential bound to
/// `credentialKey` and naming the space as the caller did, and the space's
/// current `spaceRev`, omitted before its first update. The credential reads
/// the space. A delegation token naming the space at:space/ is accepted; a
/// deleted space is `SpaceDeleted` whatever the request carries.
#[tokio::test]
async fn authorize_space_sync_issues_a_credential_and_the_space_rev() {
    let s = setup().await;
    let path = "/xrpc/com.atproto.space.authorizeSpaceSync";
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let signing_key = p256::ecdsa::SigningKey::from_slice(&[0x41; 32]).unwrap();
    let key = p256_did_key(0x41);
    let beta_delegation = || async {
        let (status, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.getDelegationToken?space={beta}"),
            &s.member_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let token = body["token"].as_str().unwrap().to_string();
        assert_eq!(credential_claims(&token)["sub"], beta);
        token
    };

    // Before the space's first update there is no spaceRev.
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({"space": beta, "credentialKey": key, "delegationToken": beta_delegation().await}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(body.get("spaceRev").is_none(), "{body}");
    let claims = credential_claims(body["credential"].as_str().unwrap());
    assert_eq!(claims["sub"], beta);
    assert_eq!(claims["iss"], AUTHOR_DID);
    assert_eq!(claims["cnf"]["kid"], key);

    // After a write, the space's revision.
    create_post(&s, "3kauthorize", "authorized").await;
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({"space": beta, "credentialKey": key, "delegationToken": beta_delegation().await}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let space_rev = body["spaceRev"].as_str().unwrap();
    assert!(rsky_syntax::tid::is_valid_tid(space_rev), "{space_rev}");

    // The credential reads the space.
    let credential = body["credential"].as_str().unwrap();
    let (status, body) = get_with_headers(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={beta}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kauthorize"
        ),
        asking_for_record_mac(
            &s.client,
            signed_headers(credential, AUTHOR_DID, &signing_key),
        )
        .await,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["value"]["text"], "authorized");

    // A deleted space is SpaceDeleted, even to a request with no token.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "gone", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let gone = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/gone");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": gone}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({"space": gone, "credentialKey": key}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceDeleted", "{body}");

    // Its authority may create it again.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "gone", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({"space": gone, "credentialKey": key}),
    )
    .await;
    assert_ne!(body["error"], "SpaceDeleted", "{status} {body}");
}

#[tokio::test]
async fn body_bound_credential_flow() {
    let s = setup().await;
    let path = "/xrpc/com.atproto.space.getSpaceCredential";

    // The proposal's request: unauthenticated, everything in the body, and the
    // credential bound to the named key as `cnf.kid`.
    let key = p256_did_key(0x31);
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({ "space": s.space, "credentialKey": key, "delegationToken": fresh_delegation(&s).await }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let claims = credential_claims(body["credential"].as_str().unwrap());
    assert_eq!(claims["cnf"]["kid"], key);
    assert!(claims["cnf"].get("jkt").is_none(), "{claims}");

    // The proposal's prose names the field `credentialKid`.
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({ "space": s.space, "credentialKid": key, "delegationToken": fresh_delegation(&s).await }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        credential_claims(body["credential"].as_str().unwrap())["cnf"]["kid"],
        key
    );

    // A key that is not a P-256 did:key is refused before the delegation
    // token is consumed, so the same token still works with a good key.
    let delegation = fresh_delegation(&s).await;
    let secp_key = encode_did_key(&actor_keypair(&s.client, MEMBER_DID).await.public_key());
    for bad in [secp_key.as_str(), "not-a-did-key"] {
        let (status, body) = post_unauthenticated(
            &s.client,
            path,
            json!({ "space": s.space, "credentialKey": bad, "delegationToken": delegation }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "InvalidRequest");
    }
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({ "space": s.space, "credentialKey": key, "delegationToken": delegation }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // No key and no DPoP proof leaves nothing to bind to.
    let (status, body) = post_unauthenticated(
        &s.client,
        path,
        json!({ "space": s.space, "delegationToken": fresh_delegation(&s).await }),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert!(body["message"]
        .as_str()
        .unwrap_or_default()
        .contains("credentialKey"));
}

/// GET with the given headers and nothing else.
async fn get_with_headers(
    client: &Client,
    path: &str,
    headers: Vec<(&str, String)>,
) -> (Status, Value) {
    let mut request = client.get(path.to_string());
    for (name, value) in headers {
        request = request.header(Header::new(name.to_string(), value));
    }
    let response = request.dispatch().await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// `headers`, asking also for the MAC of a record in `AUTHOR_DID`'s repo.
async fn asking_for_record_mac(
    client: &Client,
    mut headers: Vec<(&'static str, String)>,
) -> Vec<(&'static str, String)> {
    let stores = client.rocket().state::<ActorStore>().unwrap();
    let kem = stores.ensure_kem_key(AUTHOR_DID).await.unwrap();
    let kem_key = rsky_pds::kem::kem_did_key(&kem).unwrap();
    let share = rsky_space::kem::encapsulate(&kem_key).unwrap().key_share;
    let mac = rsky_space::mac::format_mac_request(rsky_space::mac::MacProfile::Record, &share);
    headers.push(("accept-signature", mac));
    headers
}

fn signed_headers(
    credential: &str,
    audience: &str,
    key: &p256::ecdsa::SigningKey,
) -> Vec<(&'static str, String)> {
    let headers = rsky_space::http_signature::sign_credential_use(credential, audience, key);
    vec![
        ("authorization", headers.authorization),
        ("atproto-space-audience", headers.audience),
        ("signature-input", headers.signature_input),
        ("signature", headers.signature),
    ]
}

/// Spec §Presenting a credential: the audience is "the audience DID derived
/// from the request" — the repo's account when syncing a repo, the space
/// authority when the request is against the space host. Replay against the
/// same audience is allowed by design, so the audience must come from the
/// route and never from something the caller supplies.
///
/// A member's repo host sees signatures audienced to that member. If a
/// space-host route takes its audience from a `repo` query parameter it does
/// not declare, that host can replay what it was sent to the authority by
/// adding `?repo=<its own did>`.
#[tokio::test]
async fn a_space_host_route_will_not_take_its_audience_from_the_query() {
    let s = setup().await;
    create_post(&s, "3kreplay", "hello").await;
    let key = p256::ecdsa::SigningKey::from_slice(&[0x33; 32]).unwrap();
    let (status, body) = post_unauthenticated(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        json!({ "space": s.space, "credentialKey": p256_did_key(0x33), "delegationToken": fresh_delegation(&s).await }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let credential = body["credential"].as_str().unwrap().to_string();

    // What a member's repo host legitimately receives: audienced to the member.
    let captured = signed_headers(&credential, MEMBER_DID, &key);

    // None of these routes takes a `repo`, so the authority is the only
    // audience any of them can have. Replayed with `?repo=`, each must refuse.
    for path in [
        format!(
            "/xrpc/com.atproto.space.listWriters?space={}&repo={MEMBER_DID}",
            s.space
        ),
        format!(
            "/xrpc/com.atproto.space.listRepos?space={}&repo={MEMBER_DID}",
            s.space
        ),
        format!(
            "/xrpc/com.atproto.space.getSpace?space={}&repo={MEMBER_DID}",
            s.space
        ),
        format!(
            "/xrpc/com.atproto.space.exportSpaceMeta?space={}&repo={MEMBER_DID}",
            s.space
        ),
    ] {
        let (status, body) = get_with_headers(&s.client, &path, captured.clone()).await;
        assert_ne!(
            status,
            Status::Ok,
            "{path} accepted a signature audienced to {MEMBER_DID}: {body}"
        );
    }

    // registerNotify too, which the 12-07 review named beside the three GETs
    // above and which this test did not reach. It is a POST carrying a body,
    // so it exercises the same rule on a different shape of request: the
    // guard asks whether the route's own definition declares `<repo>`, not
    // what the query happens to carry, and that is independent of method.
    let response = s
        .client
        .post(format!(
            "/xrpc/com.atproto.space.registerNotify?repo={MEMBER_DID}"
        ))
        .header(ContentType::JSON)
        .header(Header::new("authorization", captured[0].1.clone()))
        .header(Header::new("atproto-space-audience", captured[1].1.clone()))
        .header(Header::new("signature-input", captured[2].1.clone()))
        .header(Header::new("signature", captured[3].1.clone()))
        .body(json!({"space": s.space, "service": syncer(&s.client).await}).to_string())
        .dispatch()
        .await;
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(
        body["error"], "InvalidToken",
        "registerNotify accepted a signature audienced to {MEMBER_DID}: {body}"
    );

    // The same routes still work when signed for the authority.
    let path = format!("/xrpc/com.atproto.space.listRepos?space={}", s.space);
    let (status, body) = get_with_headers(
        &s.client,
        &path,
        signed_headers(&credential, AUTHOR_DID, &key),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

#[tokio::test]
async fn signed_credential_presentation() {
    let s = setup().await;
    create_post(&s, "3ksigned", "hello signed").await;
    let key = p256::ecdsa::SigningKey::from_slice(&[0x31; 32]).unwrap();
    let (status, body) = post_unauthenticated(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        json!({ "space": s.space, "credentialKey": p256_did_key(0x31), "delegationToken": fresh_delegation(&s).await }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let credential = body["credential"].as_str().unwrap().to_string();
    let get_record = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3ksigned",
        s.space
    );
    let list_repos = format!("/xrpc/com.atproto.space.listRepos?space={}", s.space);

    // A repo read, signed for the repo's owner, and a space-host read, signed
    // for the authority (the same DID here: the author owns the space). The
    // first has to ask for a MAC.
    let signed = signed_headers(&credential, AUTHOR_DID, &key);
    let repo = format!("space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main&repo={AUTHOR_DID}");
    for path in [
        get_record.clone(),
        format!("/xrpc/com.atproto.space.getLatestCommit?{repo}"),
        format!("/xrpc/com.atproto.space.listRepoOps?{repo}"),
        format!("/xrpc/com.atproto.space.getRepo?{repo}"),
    ] {
        let (status, body) = get_with_headers(&s.client, &path, signed.clone()).await;
        assert_eq!(status, Status::BadRequest, "{path}: {body}");
        assert_eq!(body["error"], "InvalidSpaceMac", "{path}: {body}");
    }
    let asking = asking_for_record_mac(&s.client, signed).await;
    let (status, body) = get_with_headers(&s.client, &get_record, asking).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["value"]["text"], "hello signed");
    // The policy is the authority's to read; a credential of the alpha's
    // DPoP-bound kind still may.
    let get_space = format!("/xrpc/com.atproto.space.getSpace?space={}", s.space);
    let signed = signed_headers(&credential, AUTHOR_DID, &key);
    let (status, body) = get_with_headers(&s.client, &get_space, signed).await;
    assert_eq!(status, Status::Unauthorized, "{body}");
    let (status, body) = get_with_headers(
        &s.client,
        &list_repos,
        signed_headers(&credential, AUTHOR_DID, &key),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // A refused credential answers 400 InvalidToken, as rsky answers every
    // credential that fails verification.
    //
    // The signature covers `Authorization` exactly as sent, scheme case
    // included, so re-casing it after signing breaks the signature.
    let mut lowered = signed_headers(&credential, AUTHOR_DID, &key);
    lowered[0].1 = format!("atproto-space-credential {credential}");
    let (status, body) = get_with_headers(&s.client, &get_record, lowered).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidToken");

    // An audience other than this request's, a signature by another key, and
    // no signature at all are each refused.
    let other_key = p256::ecdsa::SigningKey::from_slice(&[0x32; 32]).unwrap();
    for headers in [
        signed_headers(&credential, MEMBER_DID, &key),
        signed_headers(&credential, AUTHOR_DID, &other_key),
        signed_headers(&credential, AUTHOR_DID, &key)
            .into_iter()
            .filter(|(name, _)| *name != "signature")
            .collect(),
    ] {
        let (status, body) = get_with_headers(&s.client, &get_record, headers).await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "InvalidToken");
    }

    // A cnf.kid credential is not accepted under the DPoP scheme.
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidToken");

    // A second Authorization, or a second audience, leaves open which one
    // the signature covers.
    for extra in [
        (
            "authorization",
            format!("Atproto-Space-Credential {credential}"),
        ),
        ("atproto-space-audience", MEMBER_DID.to_string()),
    ] {
        let mut headers = signed_headers(&credential, AUTHOR_DID, &key);
        headers.push((extra.0, extra.1));
        let (status, _) = get_with_headers(&s.client, &get_record, headers).await;
        assert_ne!(status, Status::Ok, "a second {}", extra.0);
    }

    // A credential bound to a DPoP key (cnf.jkt) is not accepted as a signed
    // presentation.
    let dpop_bound = mint_credential(&s).await;
    let (status, body) = get_with_headers(
        &s.client,
        &get_record,
        signed_headers(&dpop_bound, AUTHOR_DID, &key),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidToken");
}

/// The 0016 beta addresses a space as `at:space/{did}/{type}/{skey}`
/// (proposal §Addressing). A space created through the alpha form is the
/// same space under the beta form, and each caller gets URIs back in the form
/// it used, so alpha clients keep working.
#[tokio::test]
async fn a_space_is_addressed_by_its_at_space_uri() {
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={beta}"),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["space"], beta);

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": beta,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kbeta",
            "record": {"text": "written with the beta uri"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["uri"],
        format!("{beta}/{AUTHOR_DID}/{COLLECTION}/3kbeta")
    );

    // The record is in the same space, whichever form reads it, and getRecord
    // answers its URI in the form the caller used.
    for (space, prefix) in [(&beta, "at:space/"), (&s.space, "at://")] {
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.listRecords?space={space}&repo={AUTHOR_DID}&collection={COLLECTION}"
            ),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let records = body["records"].as_array().unwrap();
        assert_eq!(records.len(), 1, "{body}");
        assert_eq!(records[0]["value"]["text"], "written with the beta uri");

        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kbeta"
            ),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let uri = body["uri"].as_str().unwrap();
        assert_eq!(uri, format!("{space}/{AUTHOR_DID}/{COLLECTION}/3kbeta"));
        assert!(uri.starts_with(prefix), "{uri} answered to {space}");
    }

    // A handle is not a space authority.
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space=at:space/spcauthor.test/{SPACE_TYPE}/main"
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::BadRequest);
}

/// putRecord and applyWrites answer record URIs in the form the caller used,
/// like createRecord. createSpace is given no space URI, so it answers the
/// one property the reference lexicon declares and our own copy of
/// `com.atproto.space.createSpace` repeats: `space`, format `space-ref`. No
/// `uri` beside it — a strict client reads an undeclared second space field
/// as a host it cannot place.
#[tokio::test]
async fn writes_and_create_space_answer_the_beta_form() {
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({
            "space": beta, "repo": AUTHOR_DID, "collection": COLLECTION,
            "rkey": "3kbetaput", "record": {"text": "put"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["uri"],
        format!("{beta}/{AUTHOR_DID}/{COLLECTION}/3kbetaput")
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({
            "space": beta, "repo": AUTHOR_DID,
            "writes": [{"action": "create", "collection": COLLECTION,
                        "rkey": "3kbetabatch", "value": {"text": "batch"}}]
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["results"][0]["uri"],
        format!("{beta}/{AUTHOR_DID}/{COLLECTION}/3kbetabatch")
    );
    // `results` is the one output property the lexicon declares. The
    // reference computes a commit to notify with and answers without it, and
    // a client that decodes strictly refuses a body carrying anything more.
    assert!(
        body.get("commit").is_none(),
        "applyWrites answered an undeclared commit: {body}"
    );
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(1),
        "applyWrites answered more than `results`: {body}"
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "second", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["space"],
        format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/second")
    );
    assert!(
        body.get("uri").is_none(),
        "createSpace answered an undeclared uri: {body}"
    );
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(1),
        "createSpace answered more than the declared `space`: {body}"
    );
}

#[tokio::test]
async fn record_write_and_read_flow() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let author_key = encode_did_key(&actor_keypair(&s.client, AUTHOR_DID).await.public_key());

    let body = create_post(&s, "3kfirst", "hello space").await;
    assert_eq!(
        body["uri"],
        format!("{}/{AUTHOR_DID}/{COLLECTION}/3kfirst", s.space)
    );
    // The write methods answer only what their lexicons declare, so the
    // commit comes from `getLatestCommit`, whose lexicon does declare one.
    let (status, head) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{head}");
    let first_commit_hash = head["commit"]["hash"]["$bytes"]
        .as_str()
        .unwrap()
        .to_string();
    let first_cid = body["cid"].as_str().unwrap().to_string();

    // member reads through the space credential
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body["value"],
        json!({"$type": COLLECTION, "text": "hello space"})
    );
    assert_eq!(body["cid"], first_cid);

    // wrong-cid param and missing records are not found
    for suffix in ["&cid=bafyreiawrong", ""] {
        let rkey = if suffix.is_empty() {
            "missing"
        } else {
            "3kfirst"
        };
        let (status, _) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey={rkey}{suffix}",
                s.space
            ),
            &credential,
        )
        .await;
        assert_ne!(status, Status::Ok);
    }

    // listRecords without values
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&excludeValues=true",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(body["records"].as_array().unwrap().len(), 1);
    assert!(body["records"][0].get("value").is_none());

    // session-side reads: own repo works, another's repo does not
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    for bad_token in [&s.member_token, &"garbage-token".to_string()] {
        let (status, _) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
                s.space
            ),
            bad_token,
        )
        .await;
        assert_ne!(status, Status::Ok);
    }

    // deleting a record returns the hash to the prior state
    create_post(&s, "3ksecond", "short lived").await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3ksecond"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // Deleting the second record restores the tree to its first-write shape.
    let (status, head) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{head}");
    assert_eq!(
        head["commit"]["hash"]["$bytes"].as_str().unwrap(),
        first_commit_hash
    );
    // the terminal listRepoOps page carries a verifiable commit
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let ops = body["ops"].as_array().unwrap();
    assert_eq!(ops.len(), 3);
    assert_eq!(ops[0]["cid"], first_cid);
    assert_eq!(
        ops[0]["value"],
        json!({"$type": COLLECTION, "text": "hello space"})
    );
    assert!(ops[0]["prev"].is_null());
    // the deleted record's create is stale: no value inlined
    assert!(ops[1].get("value").is_none());
    assert!(ops[2]["cid"].is_null());
    // The alpha form, so the alpha's signed commit; the beta form answers
    // the unsigned one, which `check_space_commit` covers elsewhere.
    verify_lexicon_commit(&body["commit"], &author_key, &s.space, AUTHOR_DID);

    // pagination: the alpha form carries the commit on its last page only
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}&limit=2",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(body.get("commit").is_none(), "{body}");
    let cursor = body["cursor"].as_str().unwrap().to_string();
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}&cursor={cursor}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    verify_lexicon_commit(&body["commit"], &author_key, &s.space, AUTHOR_DID);
    // a malformed cursor is rejected
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}&cursor=nope",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::BadRequest);

    // getLatestCommit serves the unsigned commit
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    verify_lexicon_commit(&body["commit"], &author_key, &s.space, AUTHOR_DID);

    // getRepoState, retired, still serves the signed commit for the same rev
    let (status, alias) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRepoState?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    verify_lexicon_commit(&alias["commit"], &author_key, &s.space, AUTHOR_DID);
    assert_eq!(alias["commit"]["rev"], body["commit"]["rev"]);

    // enrollment alone makes the space discoverable to the member, before any
    // write of theirs creates a repo row -- this is how a shared space is
    // found at all
    let (status, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let member_spaces = body["spaces"].as_array().unwrap();
    let entry = member_spaces
        .iter()
        .find(|sp| sp["uri"] == s.space)
        .expect("member discovers the space via enrollment");
    assert_eq!(entry["isOwner"], false);
    assert_eq!(entry["isMember"], true);

    // listSpaces shows the author's repo
    let (status, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let spaces = body["spaces"].as_array().unwrap();
    assert_eq!(spaces.len(), 1, "{body}");
    assert_eq!(spaces[0]["uri"], s.space);
    assert_eq!(spaces[0]["isOwner"], true);
    assert_eq!(spaces[0]["isMember"], true);
    assert!(spaces[0]["createdAt"].is_string());

    for filter in [format!("?type={SPACE_TYPE}"), format!("?did={AUTHOR_DID}")] {
        let (status, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.listSpaces{filter}"),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{filter}: {body}");
        assert_eq!(body["spaces"].as_array().unwrap().len(), 1, "{body}");
    }
    let (status, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces?did=did:plc:not-the-authority",
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(body["spaces"].as_array().unwrap().is_empty(), "{body}");
}

/// The lexicons give `getRepo` and `exportSpaceMeta` the encoding
/// `application/vnd.dasl.star`, and the reference client refuses a response
/// whose content type does not match what the lexicon declares
/// (`lex-rpc/src/response.ts`). A live reference PDS 0.6.5 answers `getRepo`
/// with it.
#[tokio::test]
async fn star_archives_are_served_as_the_lexicon_s_media_type() {
    const STAR: &str = "application/vnd.dasl.star";
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kfirst", "hello space").await;

    let path = format!(
        "/xrpc/com.atproto.space.getRepo?space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main&repo={AUTHOR_DID}"
    );
    let mut request = s.client.get(&path);
    for header in auth_headers(&s.client, "GET", &path, &s.author_token) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("content-type"),
        Some(STAR),
        "getRepo must answer the encoding its lexicon declares"
    );
    // A client of the alpha, which names the space its own way, is from before
    // that encoding, and gets it when it asks.
    let path = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    for token in [&credential, &s.author_token] {
        for accept in [None, Some("*/*"), Some("application/vnd.ipld.car")] {
            let (status, car) = get_bytes(&s.client, &path, token, accept).await;
            assert_eq!(status, Status::Ok);
            let car = rsky_space::car::RepoCarValidator::new(car.as_slice()).await;
            assert!(car.is_ok(), "{accept:?}");
        }
        let (_, star) = get_bytes(&s.client, &path, token, Some(STAR)).await;
        assert!(rsky_space::star::decode_star(&star).is_ok());
    }

    let path = format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space);
    let mut request = s.client.get(&path);
    for header in auth_headers(&s.client, "GET", &path, &s.author_token) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("content-type"),
        Some(STAR),
        "exportSpaceMeta must answer the encoding its lexicon declares"
    );
}

#[tokio::test]
async fn car_export_validates() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let author_key = encode_did_key(&actor_keypair(&s.client, AUTHOR_DID).await.public_key());
    create_post(&s, "3kfirst", "hello space").await;
    create_post(&s, "3ksecond", "more").await;

    let path = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    // The CAR is served only to a client that asks for it; STAR is the default.
    let mut request = s
        .client
        .get(&path)
        .header(Header::new("accept", "application/vnd.ipld.car"));
    for header in auth_headers(&s.client, "GET", &path, &credential) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("content-type"),
        Some("application/vnd.ipld.car")
    );
    let car = response.into_bytes().await.unwrap();
    let validator = RepoCarValidator::new(car.as_slice()).await.unwrap();
    let commit = validator.commit().clone();
    verify_commit(
        &author_key,
        &s.space,
        AUTHOR_DID,
        &commit.rev,
        &commit.ikm,
        &commit.sig,
        &commit.mac,
        &commit.hash,
    )
    .unwrap();
    let records = validator.into_records(&commit.hash).await.unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].0, format!("{COLLECTION}/3kfirst"));

    // A member who has not written has no repo in the space: `RepoNotFound`,
    // the error the lexicon declares, which clients read as an empty repo.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRepo?space={}&repo={MEMBER_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RepoNotFound", "{body}");
}

#[tokio::test]
async fn star_export_carries_the_commit_and_records() {
    use rsky_space::star::{decode_star, Drisl};
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3ksecond", "more").await;
    create_post(&s, "3kfirst", "hello space").await;

    let path = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    let mut request = s
        .client
        .get(&path)
        .header(Header::new("accept", "application/vnd.dasl.star"));
    for header in auth_headers(&s.client, "GET", &path, &credential) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("content-type"),
        Some("application/vnd.dasl.star")
    );
    assert!(response
        .headers()
        .get_one("vary")
        .unwrap_or_default()
        .contains("Accept"));
    let archive = decode_star(&response.into_bytes().await.unwrap()).unwrap();

    // The metadata is the unsigned commit as of the last write.
    let meta = &archive.metadata;
    assert_eq!(
        meta.get("$type"),
        Some(&Drisl::Str("atproto-space-repo".to_string()))
    );
    assert_eq!(meta.get("ver"), Some(&Drisl::Int(1)));
    assert_eq!(meta.get("repo"), Some(&Drisl::Str(AUTHOR_DID.to_string())));
    assert_eq!(meta.get("space"), Some(&Drisl::Str(s.space.clone())));
    let (status, head) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{head}");
    assert_eq!(
        meta.get("rev"),
        Some(&Drisl::Str(
            head["commit"]["rev"].as_str().unwrap().to_string()
        ))
    );
    assert_eq!(
        meta.get("data"),
        Some(&Drisl::Bytes({
            use base64::engine::general_purpose::STANDARD_NO_PAD;
            use base64::Engine;
            STANDARD_NO_PAD
                .decode(head["commit"]["hash"]["$bytes"].as_str().unwrap())
                .unwrap()
        }))
    );

    // Every record, in path order whatever order they were written in.
    let keys: Vec<String> = archive.pairs.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(
        keys,
        vec![
            format!("{COLLECTION}/3kfirst"),
            format!("{COLLECTION}/3ksecond")
        ]
    );
}

/// The byte after a STAR archive's metadata: a framed archive's first
/// marker, or an unframed one's first key length.
fn byte_after_star_metadata(bytes: &[u8]) -> Option<u8> {
    let (mut len, mut shift, mut pos) = (0usize, 0, 4);
    loop {
        let byte = *bytes.get(pos)?;
        pos += 1;
        len |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    bytes.get(pos + len).copied()
}

/// getRepo given the space as at:space/ answers the 0016 beta's STAR: each
/// pair framed by 0x01, the archive ended by 0x00, the space named at:space/
/// (proposal §Repo serialization). Given the alpha form it answers as
/// before, unframed with at:// metadata, so alpha syncers keep working.
#[tokio::test]
async fn get_repo_answers_the_beta_star_to_a_beta_request() {
    use rsky_space::star::{decode_star, Drisl};
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kframed", "framed").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    for (space, framed) in [(beta, true), (s.space.clone(), false)] {
        let path = format!("/xrpc/com.atproto.space.getRepo?space={space}&repo={AUTHOR_DID}");
        let mut request = s
            .client
            .get(&path)
            .header(Header::new("accept", "application/vnd.dasl.star"));
        for header in auth_headers(&s.client, "GET", &path, &credential) {
            request = request.header(header);
        }
        let response = request.dispatch().await;
        assert_eq!(response.status(), Status::Ok, "{space}");
        let bytes = response.into_bytes().await.unwrap();
        assert_eq!(
            byte_after_star_metadata(&bytes) == Some(0x01),
            framed,
            "{space}"
        );
        if framed {
            assert_eq!(bytes.last(), Some(&0x00), "{space}");
        }
        let archive = decode_star(&bytes).unwrap();
        assert_eq!(
            archive.metadata.get("space"),
            Some(&Drisl::Str(space.clone()))
        );
        let keys: Vec<String> = archive.pairs.iter().map(|(key, _)| key.clone()).collect();
        assert_eq!(keys, vec![format!("{COLLECTION}/3kframed")], "{space}");
    }
}

/// GET `path` with a credential and an `Accept-Signature` request, answering
/// the status, the response's headers (lower-cased names) and its body.
async fn get_with_accept_signature(
    client: &Client,
    path: &str,
    credential: &str,
    accept_signature: &str,
) -> (Status, std::collections::HashMap<String, String>, Vec<u8>) {
    let mut request = client.get(path.to_string()).header(Header::new(
        "Accept-Signature",
        accept_signature.to_string(),
    ));
    for header in auth_headers(client, "GET", path, credential) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .map(|header| {
            (
                header.name().as_str().to_ascii_lowercase(),
                header.value().to_string(),
            )
        })
        .collect();
    (
        status,
        headers,
        response.into_bytes().await.unwrap_or_default(),
    )
}

/// A commit's fields from a response body's `commit`.
fn commit_fields(commit: &Value) -> rsky_space::mac::CommitFields {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine;
    let data = STANDARD_NO_PAD
        .decode(
            commit["data"]["$bytes"]
                .as_str()
                .unwrap()
                .trim_end_matches('='),
        )
        .unwrap();
    rsky_space::mac::CommitFields {
        ver: commit["ver"].as_i64().unwrap(),
        repo: commit["repo"].as_str().unwrap().to_string(),
        space: commit["space"].as_str().unwrap().to_string(),
        rev: commit["rev"].as_str().unwrap().to_string(),
        data: data.try_into().unwrap(),
    }
}

/// The 0016 beta's response MACs (proposal §Requesting a MAC): a syncer
/// encapsulates against the author's `#atproto_kem` key, asks with
/// `Accept-Signature`, and gets the covered header and an `hmac-sha256`
/// signature it verifies under its shared secret. getRecord answers the
/// record profile; getLatestCommit, listRepoOps and getRepo the commit
/// profile, the commit as the caller named the space. A request the host
/// cannot fulfill is refused. (Atproto-Space-Want-Mac, the alpha's, is
/// covered by the tests above.)
#[tokio::test]
async fn responses_carry_a_beta_mac_when_asked_with_accept_signature() {
    use rsky_space::mac::{
        format_mac_request, verify_commit_mac, verify_record_mac, MacProfile, ResponseHeaders,
    };
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kmac", "mac me").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let kem = s
        .client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .ensure_kem_key(AUTHOR_DID)
        .await
        .unwrap();
    let author_kem_key = rsky_pds::kem::kem_did_key(&kem).unwrap();
    let headers_of = |h: &std::collections::HashMap<String, String>,
                      covered: &str|
     -> (Option<String>, Option<String>, Option<String>) {
        (
            h.get(covered).cloned(),
            h.get("signature-input").cloned(),
            h.get("signature").cloned(),
        )
    };

    // getRecord: the record profile.
    let sent = rsky_space::kem::encapsulate(&author_kem_key).unwrap();
    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={beta}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kmac"
    );
    let (status, headers, body) = get_with_accept_signature(
        &s.client,
        &path,
        &credential,
        &format_mac_request(MacProfile::Record, &sent.key_share),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(
        headers
            .get("vary")
            .is_some_and(|v| v.contains("Accept-Signature")),
        "{headers:?}"
    );
    let exposed = headers.get("access-control-expose-headers").unwrap();
    for name in ["atproto-space-record", "Signature-Input", "Signature"] {
        assert!(exposed.contains(name), "{name}: {exposed}");
    }
    let body: Value = serde_json::from_slice(&body).unwrap();
    let (covered, input, signature) = headers_of(&headers, "atproto-space-record");
    verify_record_mac(
        body["uri"].as_str().unwrap(),
        body["cid"].as_str().unwrap(),
        &sent.key_share,
        &sent.shared_secret,
        ResponseHeaders {
            covered: covered.as_deref(),
            signature_input: input.as_deref(),
            signature: signature.as_deref(),
        },
    )
    .unwrap();

    // getLatestCommit and listRepoOps: the commit profile, over the commit in
    // the body, named as the caller named the space.
    for method in ["getLatestCommit", "listRepoOps"] {
        let sent = rsky_space::kem::encapsulate(&author_kem_key).unwrap();
        let path = format!("/xrpc/com.atproto.space.{method}?space={beta}&repo={AUTHOR_DID}");
        let (status, headers, body) = get_with_accept_signature(
            &s.client,
            &path,
            &credential,
            &format_mac_request(MacProfile::Commit, &sent.key_share),
        )
        .await;
        assert_eq!(status, Status::Ok, "{method}");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let commit = commit_fields(&body["commit"]);
        assert_eq!(commit.space, beta, "{method}");
        let (covered, input, signature) = headers_of(&headers, "atproto-space-commit");
        verify_commit_mac(
            &commit,
            &sent.key_share,
            &sent.shared_secret,
            ResponseHeaders {
                covered: covered.as_deref(),
                signature_input: input.as_deref(),
                signature: signature.as_deref(),
            },
        )
        .unwrap_or_else(|error| panic!("{method}: {error}"));
    }

    // getRepo: the commit profile, over the archive's metadata.
    let sent = rsky_space::kem::encapsulate(&author_kem_key).unwrap();
    let path = format!("/xrpc/com.atproto.space.getRepo?space={beta}&repo={AUTHOR_DID}");
    let (status, headers, bytes) = get_with_accept_signature(
        &s.client,
        &path,
        &credential,
        &format_mac_request(MacProfile::Commit, &sent.key_share),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let archive = rsky_space::star::decode_star(&bytes).unwrap();
    use rsky_space::star::Drisl;
    let meta = &archive.metadata;
    let text = |key: &str| meta.get(key).and_then(Drisl::as_str).unwrap().to_string();
    let commit = rsky_space::mac::CommitFields {
        ver: meta.get("ver").and_then(Drisl::as_int).unwrap(),
        repo: text("repo"),
        space: text("space"),
        rev: text("rev"),
        data: match meta.get("data") {
            Some(Drisl::Bytes(data)) => data.as_slice().try_into().unwrap(),
            other => panic!("data: {other:?}"),
        },
    };
    let (covered, input, signature) = headers_of(&headers, "atproto-space-commit");
    verify_commit_mac(
        &commit,
        &sent.key_share,
        &sent.shared_secret,
        ResponseHeaders {
            covered: covered.as_deref(),
            signature_input: input.as_deref(),
            signature: signature.as_deref(),
        },
    )
    .unwrap();

    // A request the host cannot fulfill: a keyid that is not a DID.
    let bad = "mac=(\"atproto-space-record\";sf);keyid=\"key-1\";tag=\"atproto-space-record\"";
    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={beta}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kmac"
    );
    let (status, _, _) = get_with_accept_signature(&s.client, &path, &credential, bad).await;
    assert_eq!(status, Status::BadRequest);
}

#[tokio::test]
async fn put_and_apply_writes() {
    let s = setup().await;

    // putRecord: create then update with swap
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kput",
            "record": {"text": "v1"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let v1_cid = body["cid"].as_str().unwrap().to_string();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kput",
            "record": {"text": "v2"},
            "swapRecord": v1_cid
        }),
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_ne!(body["cid"].as_str().unwrap(), v1_cid);
    // a stale swap fails
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kput",
            "record": {"text": "v3"},
            "swapRecord": v1_cid
        }),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "InvalidSwap");

    // a write naming someone else's repo is refused
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION, "record": {"text": "x"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);

    // invalid collection / rkey
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": "nodots", "rkey": "x", "record": {}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "bad/rkey", "record": {}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);

    // applyWrites: batch under a single rev
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "writes": [
                {"action": "create",
                 "collection": COLLECTION, "rkey": "3kbatch1", "value": {"text": "b1"}},
                {"action": "update",
                 "collection": COLLECTION, "rkey": "3kput", "value": {"text": "v3"}},
                {"action": "delete",
                 "collection": COLLECTION, "rkey": "3kbatch1"}
            ]
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0]["$type"],
        "com.atproto.space.applyWrites#createResult"
    );
    assert_eq!(
        results[1]["$type"],
        "com.atproto.space.applyWrites#updateResult"
    );
    assert_eq!(
        results[2]["$type"],
        "com.atproto.space.applyWrites#deleteResult"
    );
    // creates without an rkey get a TID
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "writes": [
                {"action": "create",
                 "collection": COLLECTION, "value": {"text": "auto"}}
            ]
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

/// Turn `did`'s actor store back into the schema an account created under an
/// older rsky-pds still has until its next write: before migration 006 the
/// policy is a bare word (`member-list`) and members have no `read`/`write`.
async fn downgrade_store_before_json_policies(client: &Client, did: &str) {
    let location = client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .get_location(did)
        .unwrap();
    rusqlite::Connection::open(&location.db_location)
        .unwrap()
        .execute_batch(
            "UPDATE space_def SET policy = 'member-list';\
             ALTER TABLE space_member DROP COLUMN read;\
             ALTER TABLE space_member DROP COLUMN write;\
             DROP TABLE space_revoked;\
             DROP INDEX space_writer_space_rev_idx;\
             ALTER TABLE space_writer DROP COLUMN space_rev;\
             ALTER TABLE space_writer DROP COLUMN removed;\
             DROP INDEX space_blob_ref_record_idx;\
             DROP INDEX space_blob_ref_blob_cid_idx;\
             DROP INDEX space_used_jti_exp_idx;\
             DELETE FROM migrations WHERE name IN ('006', '007', '008', '009', '010');",
        )
        .unwrap();
}

/// A space created before the upgrade answers reads before its owner next
/// writes (Rudy's review of #360, #4). The reads do not migrate the store to
/// answer — a read-only instance could not — they read the older schema as
/// migration 006 would have left it.
#[tokio::test]
async fn a_space_from_before_json_policies_answers_reads() {
    let s = setup().await;
    downgrade_store_before_json_policies(&s.client, AUTHOR_DID).await;

    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "getSpace: {body}");
    assert_eq!(body["policy"]["$type"], "com.atproto.memberspace.policy");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "listMembers: {body}");
    assert!(body.to_string().contains(MEMBER_DID), "listMembers: {body}");

    // A member's credential, which checks the policy and the member's access.
    let credential = mint_credential(&s).await;
    assert_eq!(
        credential_claims(&credential)["sub"],
        s.space.as_str(),
        "getSpaceCredential"
    );
}

/// ...and a write to such a space still brings it forward itself, now that
/// the reads no longer do it on the way past. Before this, `putMembers`
/// worked only because the policy read ahead of it had migrated the store.
#[tokio::test]
async fn a_space_from_before_json_policies_takes_a_member_write() {
    const LATE_MEMBER: &str = "did:plc:latemembereeeeeeeeeeeee";
    let s = setup().await;
    downgrade_store_before_json_policies(&s.client, AUTHOR_DID).await;

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &s.author_token,
        json!({"space": s.space, "members": [
            {"did": LATE_MEMBER, "read": true, "write": false},
        ]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "putMembers: {body}");

    // The access it wrote is the access that comes back, so the write
    // brought the store to the schema that can hold it.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "listMembers: {body}");
    let late = body["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|member| member["did"] == LATE_MEMBER)
        .unwrap_or_else(|| panic!("the new member is listed: {body}"));
    assert_eq!(late["read"], json!(true), "{body}");
    assert_eq!(late["write"], json!(false), "{body}");
}

/// A space's policy is its authority's own state: `allowedApps`,
/// `managingApp` and the rest are not for other accounts on the host to
/// read, members or not (reference `getSpace.ts`: `assertSpaceAuthority`).
#[tokio::test]
async fn get_space_answers_only_the_authority_s_session() {
    let s = setup().await;
    let path = format!("/xrpc/com.atproto.space.getSpace?space={}", s.space);
    let (status, body) = get_json(&s.client, &path, &s.author_token).await;
    assert_eq!(status, Status::Ok, "{body}");

    let stranger_token =
        create_active_account(&s.client, "did:plc:spacestrangercccccccccc", "spcstranger").await;
    for (who, token) in [
        ("a member", &s.member_token),
        ("a stranger", &stranger_token),
    ] {
        let (status, body) = get_json(&s.client, &path, token).await;
        assert_ne!(status, Status::Ok, "{who}: {body}");
        assert!(body.get("policy").is_none(), "{who}: {body}");
    }
}

/// `TID::new` checks only that a revision is 13 characters once dashes are
/// removed, not that those characters are in the base32-sortable alphabet, and
/// `timestamp()` then unwraps a lookup into it. So a 13-character `repoRev`
/// outside the alphabet reaches an unwrap and panics the handler. The lexicon
/// requires a TID, and the reference parses it before comparing.
#[tokio::test]
async fn notify_repo_update_refuses_a_revision_that_is_not_a_tid() {
    const LXM: &str = "com.atproto.space.notifyRepoUpdate";
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;

    // Thirteen characters each, none a TID: uppercase, the digits the
    // alphabet omits, and punctuation.
    for rev in ["AAAAAAAAAAAAA", "0000000000001", "!!!!!!!!!!!!!"] {
        let token = mint_space_service_token(&member_keypair, MEMBER_DID, AUTHOR_DID, LXM).unwrap();
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.notifyRepoUpdate",
            &token,
            json!({
                "space": beta,
                "repo": MEMBER_DID,
                "repoRev": rev,
                "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
            }),
        )
        .await;
        assert_eq!(
            status,
            Status::BadRequest,
            "repoRev {rev:?} must be refused, not panic: {body}"
        );
        assert_eq!(body["error"], "InvalidRequest", "{rev:?}: {body}");
    }
}

/// The 0016 beta's notifyRepoUpdate (proposal §Write notifications): a repo
/// host tells the space host that one of its accounts' repos advanced, with
/// service auth from that account. The writer set advances as for the
/// alpha's notifyWrite, an older revision is ignored, a revision too far in
/// the future is `FutureRev`, and a token from another account is refused.
#[tokio::test]
async fn notify_repo_update_advances_the_writer_set() {
    use rsky_common::tid::TID;
    const LXM: &str = "com.atproto.space.notifyRepoUpdate";
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let credential = mint_credential(&s).await;
    let notify = |issuer: &'static str, rev: String| {
        let (client, keypair, beta) = (&s.client, &member_keypair, &beta);
        async move {
            let token = mint_space_service_token(keypair, issuer, AUTHOR_DID, LXM).unwrap();
            post_json(
                client,
                "/xrpc/com.atproto.space.notifyRepoUpdate",
                &token,
                json!({
                    "space": beta,
                    "repo": MEMBER_DID,
                    "repoRev": rev,
                    "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
                }),
            )
            .await
        }
    };
    let now_micros = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as usize
    };
    let writer_rev = || async {
        let (status, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
            &credential,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        body["repos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|repo| repo["did"] == MEMBER_DID)
            .map(|repo| repo["repoRev"].as_str().unwrap().to_string())
    };

    let rev = TID::from_time(now_micros(), 0).to_string();
    let (status, body) = notify(MEMBER_DID, rev.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(writer_rev().await, Some(rev.clone()));

    // An older revision is ignored.
    let older = TID::from_time(now_micros() - 60_000_000, 0).to_string();
    let (status, body) = notify(MEMBER_DID, older).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(writer_rev().await, Some(rev.clone()));

    // A revision a day ahead is too far in the future.
    let future = TID::from_time(now_micros() + 86_400_000_000, 0).to_string();
    let (status, body) = notify(MEMBER_DID, future).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "FutureRev", "{body}");
    assert_eq!(writer_rev().await, Some(rev));

    // Only the repo's own account may report it.
    let (status, _) = notify(AUTHOR_DID, TID::from_time(now_micros(), 0).to_string()).await;
    assert_ne!(status, Status::Ok);
}

/// The names a repo host may send a write notice under: the 0016 beta's and
/// the alpha's.
const WRITE_NOTICES: [&str; 2] = [
    rsky_pds::space_auth::NOTIFY_REPO_UPDATE_LXM,
    NOTIFY_WRITE_LXM,
];

/// A repo revision made `seconds` from now.
fn rev_at(seconds: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    rsky_common::tid::TID::from_time((now + seconds * 1_000_000) as usize, 0).to_string()
}

/// Send the notice `lxm` that `repo` is at `rev`, with the token `token`.
async fn notify_of_write(
    s: &Setup,
    lxm: &str,
    token: &str,
    repo: &str,
    rev: &str,
) -> (Status, Value) {
    post_json(
        &s.client,
        &format!("/xrpc/{lxm}"),
        token,
        json!({"space": s.space, "repo": repo, "repoRev": rev, "data": {"$bytes": "AQID"}}),
    )
    .await
}

/// The revision the space's writer set has for `did`.
async fn tracked_rev(s: &Setup, did: &str) -> Option<String> {
    let store = s.client.rocket().state::<ActorStore>().unwrap();
    let authority = store.read_space(AUTHOR_DID).await.unwrap();
    let writers = authority.list_writers(&s.space, 100, None).await.unwrap();
    let writer = writers.into_iter().find(|writer| writer.did == did);
    writer.map(|writer| writer.rev)
}

/// A token signed for one account's spaces says nothing about another's,
/// though both accounts are on this host.
#[tokio::test]
async fn a_write_notice_is_taken_only_for_the_authority_it_is_addressed_to() {
    let s = setup().await;
    let member = actor_keypair(&s.client, MEMBER_DID).await;
    for lxm in WRITE_NOTICES {
        let rev = rev_at(0);
        let elsewhere = mint_space_service_token(&member, MEMBER_DID, MEMBER_DID, lxm).unwrap();
        let (status, body) = notify_of_write(&s, lxm, &elsewhere, MEMBER_DID, &rev).await;
        assert_eq!(status, Status::Unauthorized, "{lxm}: {body}");
        assert_ne!(tracked_rev(&s, MEMBER_DID).await.as_ref(), Some(&rev));

        let here = mint_space_service_token(&member, MEMBER_DID, AUTHOR_DID, lxm).unwrap();
        let (status, body) = notify_of_write(&s, lxm, &here, MEMBER_DID, &rev).await;
        assert_eq!(status, Status::Ok, "{lxm}: {body}");
        assert_eq!(tracked_rev(&s, MEMBER_DID).await, Some(rev));
    }
}

#[tokio::test]
async fn a_write_notices_token_is_taken_once() {
    let s = setup().await;
    let member = actor_keypair(&s.client, MEMBER_DID).await;
    for lxm in WRITE_NOTICES {
        let token = mint_space_service_token(&member, MEMBER_DID, AUTHOR_DID, lxm).unwrap();
        let first = rev_at(0);
        let (status, body) = notify_of_write(&s, lxm, &token, MEMBER_DID, &first).await;
        assert_eq!(status, Status::Ok, "{lxm}: {body}");
        let (status, body) = notify_of_write(&s, lxm, &token, MEMBER_DID, &rev_at(60)).await;
        assert_eq!(status, Status::Unauthorized, "{lxm}: {body}");
        assert_eq!(tracked_rev(&s, MEMBER_DID).await, Some(first), "{lxm}");
    }
}

/// A revision from the future would keep every later write of the repo from
/// advancing it, so the alpha's notice is held to the beta's rule.
#[tokio::test]
async fn a_write_notices_revision_is_checked_under_either_name() {
    let s = setup().await;
    let member = actor_keypair(&s.client, MEMBER_DID).await;
    for lxm in WRITE_NOTICES {
        for (rev, error) in [
            (rev_at(600), "FutureRev"),
            ("3kshort".to_string(), "InvalidRequest"),
            ("0000000000001".to_string(), "InvalidRequest"),
        ] {
            let token = mint_space_service_token(&member, MEMBER_DID, AUTHOR_DID, lxm).unwrap();
            let (status, body) = notify_of_write(&s, lxm, &token, MEMBER_DID, &rev).await;
            assert_eq!(status, Status::BadRequest, "{lxm} {rev}: {body}");
            assert_eq!(body["error"], error, "{lxm} {rev}: {body}");
        }
        assert_eq!(tracked_rev(&s, MEMBER_DID).await, None);
    }
}

async fn set_open_to_writes(s: &Setup, public_write: bool) {
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({"space": s.space, "policy": {
            "$type": "com.atproto.memberspace.policy", "publicWrite": public_write,
        }}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

/// A host tells the space of a repo's writes for as long as the repo may
/// write, so one that no longer may is taken out of the writer set: what its
/// account deletes later would not reach the space's syncers.
#[tokio::test]
async fn a_writer_that_lost_access_leaves_the_writer_set_with_its_next_notice() {
    const OUTSIDER: &str = "did:plc:writesuninvitedzzzzzzzzz";
    let s = setup().await;
    let outsider = remote_account(&s.client, OUTSIDER).await;
    let token = || {
        let lxm = rsky_pds::space_auth::NOTIFY_REPO_UPDATE_LXM;
        mint_space_service_token(&outsider, OUTSIDER, AUTHOR_DID, lxm).unwrap()
    };
    let notify = |rev: String| {
        let (s, token) = (&s, token());
        async move { notify_of_write(s, WRITE_NOTICES[0], &token, OUTSIDER, &rev).await }
    };

    set_open_to_writes(&s, true).await;
    let rev = rev_at(0);
    let (status, body) = notify(rev.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(tracked_rev(&s, OUTSIDER).await, Some(rev));

    set_open_to_writes(&s, false).await;
    let (status, body) = notify(rev_at(1)).await;
    assert_eq!(status, Status::Forbidden, "{body}");
    assert_eq!(tracked_rev(&s, OUTSIDER).await, None);
}

#[tokio::test]
async fn a_member_without_write_access_may_not_write_to_a_space_open_to_writes() {
    let s = setup().await;
    set_open_to_writes(&s, true).await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.author_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": false}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let member = actor_keypair(&s.client, MEMBER_DID).await;
    for lxm in WRITE_NOTICES {
        let token = mint_space_service_token(&member, MEMBER_DID, AUTHOR_DID, lxm).unwrap();
        let (status, body) = notify_of_write(&s, lxm, &token, MEMBER_DID, &rev_at(0)).await;
        assert_eq!(status, Status::Forbidden, "{lxm}: {body}");
        assert_eq!(tracked_rev(&s, MEMBER_DID).await, None, "{lxm}");
    }
}

/// The 0016 beta's writer set (proposal §The sync boundary): listWriters
/// gives each repo's latest state as a `repoWrite`, ordered by spaceRev, with
/// a cursor; removeWriter (taking `repo`) is sequenced like a write, so
/// listWriters then gives a `repoRemoved` at a later spaceRev, while the
/// alpha's listRepos leaves the account out. An authorized write adds it back.
#[tokio::test]
async fn the_writer_set_lists_writes_and_sequenced_removals() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    create_post(&s, "3kauthorpost", "author").await;
    let member_post = |rkey: &'static str| {
        let s = &s;
        async move {
            let (status, body) = post_json(
                &s.client,
                "/xrpc/com.atproto.space.createRecord",
                &s.member_token,
                json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION, "rkey": rkey, "record": {"text": rkey}}),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        }
    };
    member_post("3kmemberpost").await;
    let list = |query: String| {
        let (s, credential) = (&s, &credential);
        async move {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.space.listWriters?{query}"),
                credential,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            body
        }
    };

    let body = list(format!("space={beta}")).await;
    let repos = body["repos"].as_array().unwrap().clone();
    assert_eq!(repos.len(), 2, "{body}");
    for repo in &repos {
        assert_eq!(repo["$type"], "com.atproto.space.defs#repoWrite", "{repo}");
        assert!(
            repo["repoRev"].is_string() && repo["data"].is_object(),
            "{repo}"
        );
        assert!(repo.get("prevSpaceRev").is_none(), "{repo}");
    }
    assert!(repos[0]["spaceRev"].as_str() < repos[1]["spaceRev"].as_str());
    assert_eq!(repos[1]["repo"], MEMBER_DID);
    let member_rev = repos[1]["spaceRev"].as_str().unwrap().to_string();

    // A page at a time.
    let first = list(format!("space={beta}&limit=1")).await;
    assert_eq!(first["repos"].as_array().unwrap().len(), 1);
    let cursor = first["cursor"].as_str().unwrap();
    let next = list(format!("space={beta}&cursor={cursor}")).await;
    assert_eq!(next["repos"].as_array().unwrap().len(), 1);
    assert_eq!(next["repos"][0]["repo"], MEMBER_DID);

    // A removal is sequenced.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.removeWriter",
        &s.author_token,
        json!({"space": beta, "repo": MEMBER_DID}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let body = list(format!("space={beta}")).await;
    let removed = body["repos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|repo| repo["repo"] == MEMBER_DID)
        .unwrap()
        .clone();
    assert_eq!(
        removed["$type"], "com.atproto.space.defs#repoRemoved",
        "{body}"
    );
    assert!(
        removed["spaceRev"].as_str().unwrap() > member_rev.as_str(),
        "{body}"
    );
    assert!(removed.get("repoRev").is_none(), "{removed}");
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let listed: Vec<&str> = body["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|repo| repo["did"].as_str().unwrap())
        .collect();
    assert_eq!(listed, vec![AUTHOR_DID], "{body}");

    // An authorized write adds the account back.
    member_post("3kmemberagain").await;
    let body = list(format!("space={beta}")).await;
    let back = body["repos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|repo| repo["repo"] == MEMBER_DID)
        .unwrap()
        .clone();
    assert_eq!(back["$type"], "com.atproto.space.defs#repoWrite", "{body}");
}

/// The 0016 beta's batched member methods (proposal §Member management):
/// putMembers adds members or changes their access in one call, and
/// removeMembers drops several, ignoring DIDs that are not members. Revoking
/// write, or removing, takes the account out of the writer set, so
/// listWriters gives a `repoRemoved` for it. Both take the beta `at:space/`
/// form, cap the list at 100, and answer PolicyMismatch outside a memberspace.
#[tokio::test]
async fn put_members_and_remove_members_change_the_member_list_in_one_call() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    const READER_A: &str = "did:plc:batchreaderaaaaaaaaaaaaa";
    const READER_B: &str = "did:plc:batchreaderbbbbbbbbbbbbb";
    // MEMBER_DID writes, so it is in the writer set.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.member_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION, "rkey": "3kbatchpost", "record": {"text": "hi"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let members = || {
        let s = &s;
        async move {
            let (status, body) = get_json(
                &s.client,
                &format!(
                    "/xrpc/com.atproto.memberspace.listMembers?space={}",
                    s.space
                ),
                &s.author_token,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            let mut members: Vec<(String, bool, bool)> = body["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    (
                        m["did"].as_str().unwrap().to_string(),
                        m["read"].as_bool().unwrap(),
                        m["write"].as_bool().unwrap(),
                    )
                })
                .collect();
            members.sort();
            members
        }
    };
    let writer_type = |did: &'static str| {
        let (s, credential, beta) = (&s, &credential, &beta);
        async move {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.space.listWriters?space={beta}"),
                credential,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            body["repos"]
                .as_array()
                .unwrap()
                .iter()
                .find(|repo| repo["repo"] == did)
                .map(|repo| repo["$type"].as_str().unwrap().to_string())
        }
    };
    assert_eq!(
        writer_type(MEMBER_DID).await.as_deref(),
        Some("com.atproto.space.defs#repoWrite")
    );

    // Two new readers and MEMBER_DID's write revoked, in one call.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &s.author_token,
        json!({"space": beta, "members": [
            {"did": READER_A, "read": true, "write": false},
            {"did": READER_B, "read": true, "write": false},
            {"did": MEMBER_DID, "read": true, "write": false},
        ]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        members().await,
        vec![
            (READER_A.to_string(), true, false),
            (READER_B.to_string(), true, false),
            (MEMBER_DID.to_string(), true, false),
        ]
    );
    assert_eq!(
        writer_type(MEMBER_DID).await.as_deref(),
        Some("com.atproto.space.defs#repoRemoved"),
        "revoking write takes the account out of the writer set"
    );
    // A full page carries a cursor to the rest.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}&limit=2",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["members"].as_array().unwrap().len(), 2, "{body}");
    let cursor = body["cursor"].as_str().expect("a cursor").to_string();
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}&limit=2&cursor={cursor}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["members"].as_array().unwrap().len(), 1, "{body}");
    assert!(body.get("cursor").is_none(), "{body}");

    // Two members dropped; a DID that is not a member is ignored.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMembers",
        &s.author_token,
        json!({"space": beta, "dids": [READER_A, MEMBER_DID, "did:plc:neveramemberaaaaaaaaaaa"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(members().await, vec![(READER_B.to_string(), true, false)]);

    // At most 100 a call.
    let many: Vec<Value> = (0..101)
        .map(|i| json!({"did": format!("did:plc:many{i:020}"), "read": true, "write": false}))
        .collect();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &s.author_token,
        json!({"space": beta, "members": many}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");
    let dids: Vec<String> = (0..101).map(|i| format!("did:plc:many{i:020}")).collect();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMembers",
        &s.author_token,
        json!({"space": beta, "dids": dids}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");
    // A malformed DID refuses the whole call.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &s.author_token,
        json!({"space": beta, "members": [
            {"did": READER_A, "read": true, "write": false},
            {"did": "not-a-did", "read": true, "write": false},
        ]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(members().await, vec![(READER_B.to_string(), true, false)]);

    // Only the authority manages the list.
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMembers",
        &s.member_token,
        json!({"space": beta, "dids": [READER_B]}),
    )
    .await;
    assert_ne!(status, Status::Ok);
    assert_eq!(members().await, vec![(READER_B.to_string(), true, false)]);

    // Outside a memberspace there is no member list.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "solo", "policy": {"$type": "com.atproto.personalspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let solo = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/solo");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &s.author_token,
        json!({"space": solo, "members": [{"did": READER_A, "read": true, "write": false}]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "PolicyMismatch", "{body}");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMembers",
        &s.author_token,
        json!({"space": solo, "dids": [READER_A]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "PolicyMismatch", "{body}");
}

#[tokio::test]
async fn host_methods_and_notifications() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kfirst", "hello space").await;

    // getSpace surfaces the space policy
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["policy"]["$type"], "com.atproto.memberspace.policy");
    // `space`, and `uri` with the same value for clients of the spaces
    // specification before the field was renamed
    assert_eq!(body["space"], s.space.as_str());
    assert_eq!(body["uri"], body["space"]);
    // and the policy as a simplespace `config`, for clients of that API
    assert_eq!(
        body["config"]["$type"],
        "com.atproto.simplespace.defs#config"
    );
    assert_eq!(body["config"]["policy"], "member-list");
    // so is the authority's own session with read_self (spec §XRPC API);
    // other accounts' sessions are not (`get_space_answers_only_the_authority_s_session`)
    let (status, _) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);

    // a credential offered as a bearer token is refused even with a valid
    // proof beside it: the scheme is not an opt-out from the binding
    let path = format!("/xrpc/com.atproto.space.getSpace?space={}", s.space);
    let url = format!("{}{path}", public_url(&s.client));
    let response = s
        .client
        .get(&path)
        .header(bearer(&credential))
        .header(dpop_proof("GET", &url, Some(&credential)))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);

    // nor without any proof at all
    let response = s
        .client
        .get(&path)
        .header(bearer(&credential))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
    // a credential for one space does not open another
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space=at://{AUTHOR_DID}/space/{SPACE_TYPE}/other"
        ),
        &credential,
    )
    .await;
    assert_ne!(status, Status::Ok);

    // the writer set was maintained by the author's write
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let repos = body["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["did"], AUTHOR_DID);
    assert!(!repos[0]["repoRev"].as_str().unwrap().is_empty());
    assert!(repos[0]["data"]["$bytes"].as_str().is_some());
    // and, for syncers built before the writer set was sequenced, the same
    // revision as `rev` and the digest as hex `hash`
    assert_eq!(repos[0]["rev"], repos[0]["repoRev"]);
    assert!(repos[0]["hash"]
        .as_str()
        .is_some_and(|hash| hex::decode(hash).is_ok()));
    let space_rev = repos[0]["spaceRev"].as_str().unwrap().to_string();
    // the cursor is the last entry's spaceRev, and past it the feed is empty
    assert_eq!(body["cursor"], space_rev.as_str());
    let (status, caught_up) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepos?space={}&cursor={space_rev}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert!(caught_up["repos"].as_array().unwrap().is_empty());
    assert!(caught_up.get("cursor").is_none());

    // registerNotify
    let service = syncer(&s.client).await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.registerNotify",
        &credential,
        json!({"space": s.space, "service": service}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(body["expiresAt"].as_str().is_some());

    // inbound notifyWrite from a member's repo host
    let first_rev = rsky_common::tid::TID::next_str(None).unwrap();
    let second_rev = rsky_common::tid::TID::next_str(Some(first_rev.clone())).unwrap();
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let service_token = mint_space_service_token(
        &member_keypair,
        MEMBER_DID,
        &format!("{AUTHOR_DID}#atproto_pds"),
        NOTIFY_WRITE_LXM,
    )
    .unwrap();
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.notifyWrite",
        &service_token,
        json!({"space": s.space, "repo": MEMBER_DID, "rev": first_rev}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (_, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(body["repos"].as_array().unwrap().len(), 2);

    // The current shape, `repoRev` and `data`, advances the member, and the
    // notified digest is what listRepos reports; a notice that does not advance
    // the member is accepted and ignored.
    let member_entry = |body: &Value| {
        body["repos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|repo| repo["did"] == MEMBER_DID)
            .cloned()
            .unwrap()
    };
    for (rev, advances) in [(&second_rev, true), (&first_rev, false)] {
        let token = mint_space_service_token(
            &member_keypair,
            MEMBER_DID,
            &format!("{AUTHOR_DID}#atproto_pds"),
            NOTIFY_WRITE_LXM,
        )
        .unwrap();
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.notifyWrite",
            &token,
            json!({"space": s.space, "repo": MEMBER_DID, "repoRev": rev, "data": {"$bytes": "AQID"}}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let (_, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
            &credential,
        )
        .await;
        let member = member_entry(&body);
        assert_eq!(
            member["repoRev"],
            second_rev.as_str(),
            "{rev} advances: {advances}"
        );
        assert_eq!(member["data"]["$bytes"], "AQID");
    }

    // an iss/did mismatch is rejected
    let bad_token =
        mint_space_service_token(&member_keypair, MEMBER_DID, AUTHOR_DID, NOTIFY_WRITE_LXM)
            .unwrap();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.notifyWrite",
        &bad_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "rev": second_rev}),
    )
    .await;
    assert_eq!(status, Status::Forbidden, "{body}");
    assert_eq!(body["error"], "Forbidden", "{body}");
    // missing auth is rejected
    let response = s
        .client
        .post("/xrpc/com.atproto.space.notifyWrite")
        .header(ContentType::JSON)
        .body(json!({"space": s.space, "repo": MEMBER_DID, "rev": "3k"}).to_string())
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

#[tokio::test]
async fn delete_space_flow() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kfirst", "hello space").await;
    // register a syncer so deletion has someone to notify
    let service = syncer(&s.client).await;
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.registerNotify",
        &credential,
        json!({"space": s.space, "service": service}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    // The syncer's registration, read straight from the authority's store.
    let author_db = s
        .client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .get_location(AUTHOR_DID)
        .unwrap()
        .db_location;
    let host_registrations = || -> i64 {
        rusqlite::Connection::open(&author_db)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM space_host_reg WHERE space_uri = ?1",
                [&s.space],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(host_registrations(), 1);
    // The member was enrolled by putMember, so the space is in their list.
    let (_, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.member_token,
    )
    .await;
    assert_eq!(body["spaces"][0]["uri"], s.space, "{body}");

    // only the authority can delete
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.member_token,
        json!({"space": s.space}),
    )
    .await;
    assert_ne!(status, Status::Ok);

    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    // Deletion ends the space's notify registrations.
    assert_eq!(host_registrations(), 0);

    // The space no longer answers, and no new credentials are minted.
    //
    // `SpaceNotFound`, not `SpaceDeleted`: `getSpace` declares `SpaceNotFound`
    // and `NotAuthorized` and nothing else, and its handler has always mapped
    // the deleted space to the declared name through `deleted_as_not_found`.
    // Only the credential path still sent `SpaceDeleted`, so a session and a
    // credential gave one condition two names, one of them undeclared. The
    // request guard now picks the name the route's lexicon allows.
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceNotFound");
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);

    // The author's repo is erased and its deletion kept, so the read fails --
    // under `RepoNotFound`, the name `getRecord` declares and the same one its
    // handler gate gives a session caller.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "RepoNotFound");
    // writes are refused
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kafter",
            "record": {"text": "no"}
        }),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    // The name createRecord's lexicon declares, and the one the reference's
    // `ensureRepo` answers for a deleted space as for a missing one.
    assert_eq!(body["error"], "SpaceNotFound", "{body}");
    // listSpaces no longer includes it
    let (_, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.author_token,
    )
    .await;
    assert_eq!(body["spaces"], json!([]));
    // ...nor the member's: their enrollment went with the space
    let (_, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.member_token,
    )
    .await;
    assert_eq!(body["spaces"], json!([]), "{body}");
    // Deleting twice is accepted: the tombstone is there so an authority
    // that lost the reply can retry. This assertion was the reverse until
    // 505ce62a -- it expected `SpaceDeleted`, which this lexicon does not
    // declare (`deleteSpace` lists only SpaceNotFound and NotAuthorized) and
    // which the reference reserves for authorization requests against a
    // deleted space, not for the delete that wrote the tombstone. See
    // `a_delete_may_be_repeated_but_not_invented`, which also holds the other
    // half: a space that never existed is still refused.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "the repeated delete was refused: {body}"
    );
}

/// Account migration (spec §Account migration) imports the repo first and
/// copies the blobs afterwards, so on the new host a space record referencing
/// a blob exists before that blob is uploaded. `uploadBlob` makes a blob
/// permanent only when a record already references it, and it asks the public
/// repo alone, so a blob only a space record references stays in temporary
/// storage and `getBlob` answers `BlobNotFound`. The reference asks both
/// (`hasRecordsForBlob` or `hasSpaceRecordsForBlob`).
#[tokio::test]
async fn a_blob_uploaded_after_its_space_record_becomes_readable() {
    let s = setup().await;

    // Source host: a blob, then a space record that references it.
    let blob = upload_image(&s.client, &s.author_token, image(9)).await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION,
            "rkey": "3kwithblob",
            "record": {"$type": COLLECTION, "text": "with an image", "image": blob},
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, meta) = get_bytes(
        &s.client,
        &format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space),
        &s.author_token,
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);

    for format in [None, Some("application/vnd.ipld.car")] {
        let get_repo = format!(
            "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
            s.space
        );
        let (status, repo) = get_bytes(&s.client, &get_repo, &s.author_token, format).await;
        assert_eq!(status, Status::Ok);

        // New host: the space, then the repo, then the blob — the spec's order.
        let (_target_dir, target) = common::get_client().await;
        let token = create_active_account(&target, AUTHOR_DID, "spcblobtarget").await;
        let import_meta = "/xrpc/com.atproto.space.importSpaceMeta";
        let (status, body) = post_bytes(&target, import_meta, &token, meta.clone()).await;
        assert_eq!(status, Status::Ok, "{body}");
        let import_repo = format!("/xrpc/com.atproto.space.importRepo?space={}", s.space);
        let (status, body) = post_bytes(&target, &import_repo, &token, repo).await;
        assert_eq!(status, Status::Ok, "{format:?}: {body}");
        let uploaded = upload_image(&target, &token, image(9)).await;
        assert_eq!(uploaded["ref"], blob["ref"], "the same blob");

        // The migrated record's image is readable on the new host.
        let (status, served) = get_space_blob(&target, &s.space, &blob, &token).await;
        assert_eq!(status, Status::Ok, "{format:?}");
        assert_eq!(served, image(9));
    }
}

/// Public and private posts of one account share its blobs. Deleting the
/// public post leaves the photo to the private one, and the photo goes with
/// the last record that names it.
#[tokio::test]
async fn a_photo_shared_to_a_space_outlives_its_public_post() {
    let s = setup().await;
    let photo = upload_image(&s.client, &s.author_token, image(7)).await;
    let post =
        json!({"repo": AUTHOR_DID, "collection": "app.bsky.feed.post", "rkey": "3jt5vlkoraa2a"});
    let mut public = post.clone();
    public["record"] = json!({
        "$type": "app.bsky.feed.post",
        "text": "for everyone",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": photo}]},
    });
    let create = "/xrpc/com.atproto.repo.createRecord";
    let (status, body) = post_json(&s.client, create, &s.author_token, public).await;
    assert_eq!(status, Status::Ok, "{body}");
    let private =
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kphoto"});
    let mut record = private.clone();
    record["record"] = json!({"text": "for my friends", "photo": photo});
    let create = "/xrpc/com.atproto.space.createRecord";
    let (status, body) = post_json(&s.client, create, &s.author_token, record).await;
    assert_eq!(status, Status::Ok, "{body}");

    let delete = "/xrpc/com.atproto.repo.deleteRecord";
    let (status, body) = post_json(&s.client, delete, &s.author_token, post).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(image_is_stored(&s.client, &photo).await);
    let served = get_space_blob(&s.client, &s.space, &photo, &s.author_token).await;
    assert_eq!(served, (Status::Ok, image(7)));

    let delete = "/xrpc/com.atproto.space.deleteRecord";
    let (status, body) = post_json(&s.client, delete, &s.author_token, private).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(!image_is_stored(&s.client, &photo).await);
    let (status, _) = get_space_blob(&s.client, &s.space, &photo, &s.author_token).await;
    assert_eq!(status, Status::BadRequest);
}

/// Every way a record leaves a space takes its photo with it.
#[tokio::test]
async fn a_photo_no_record_in_a_space_names_any_more_is_deleted() {
    let s = setup().await;
    let record =
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kphoto"});
    let with = |fields: Value| {
        let mut record = record.clone();
        let fields = fields.as_object().unwrap().clone();
        record.as_object_mut().unwrap().extend(fields);
        record
    };
    let deletion = json!({"action": "delete", "collection": COLLECTION, "rkey": "3kphoto"});
    let removals = [
        ("putRecord", with(json!({"record": {"text": "no photo"}}))),
        ("deleteRecord", record.clone()),
        (
            "applyWrites",
            json!({"space": s.space, "repo": AUTHOR_DID, "writes": [deletion]}),
        ),
        (
            "clearRecords",
            json!({"space": s.space, "repo": AUTHOR_DID}),
        ),
        ("deleteSpace", json!({"space": s.space})),
    ];
    for (n, (method, input)) in (1u8..).zip(removals) {
        let photo = upload_image(&s.client, &s.author_token, image(n)).await;
        let post = with(json!({"record": {"text": "a photo", "photo": photo}}));
        let put = "/xrpc/com.atproto.space.putRecord";
        let (status, body) = post_json(&s.client, put, &s.author_token, post).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert!(image_is_stored(&s.client, &photo).await);

        let method = format!("/xrpc/com.atproto.space.{method}");
        let (status, body) = post_json(&s.client, &method, &s.author_token, input).await;
        assert_eq!(status, Status::Ok, "{method}: {body}");
        assert!(!image_is_stored(&s.client, &photo).await, "{method}");
    }
}

/// The same for the repo an import replaces.
#[tokio::test]
async fn a_photo_of_a_replaced_repo_is_deleted() {
    let s = setup().await;
    let photo = upload_image(&s.client, &s.author_token, image(6)).await;
    let record = json!({
        "space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION,
        "record": {"text": "a photo", "photo": photo},
    });
    let create = "/xrpc/com.atproto.space.createRecord";
    let (status, body) = post_json(&s.client, create, &s.author_token, record).await;
    assert_eq!(status, Status::Ok, "{body}");
    let replacement = digested_repo_archive(Some(&s.space), AUTHOR_DID, vec![]);
    let import = "/xrpc/com.atproto.space.importRepo";
    let (status, body) = post_bytes(&s.client, import, &s.author_token, replacement).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(!image_is_stored(&s.client, &photo).await);
}

#[tokio::test]
async fn blob_upload_and_space_get_blob() {
    let s = setup().await;
    let credential = mint_credential(&s).await;

    // upload a blob as the author, then reference it from a space record
    let blob = upload_image(&s.client, &s.author_token, image(8)).await;
    let blob_cid = blob["ref"]["$link"].as_str().unwrap().to_string();

    // a record referencing a blob that was never uploaded, or that is not
    // what the record says it is, is rejected and nothing is written; so is
    // the untyped form of a reference
    let unknown = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let reference = |cid: &str, mime_type: &str| json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": mime_type, "size": 8});
    for (embed, error, message) in [
        (
            reference(unknown, "image/png"),
            "BlobNotFound",
            format!("Could not find blob: {unknown}"),
        ),
        (
            reference(&blob_cid, "image/jpeg"),
            "InvalidMimeType",
            "Referenced Mimetype does not match stored blob. Expected: image/png, Got: image/jpeg"
                .to_string(),
        ),
        (
            json!({"cid": blob_cid, "mimeType": "image/png"}),
            "InvalidRequest",
            format!("Legacy blobs are not allowed ({blob_cid})"),
        ),
    ] {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.createRecord",
            &s.author_token,
            json!({
                "space": s.space,
                "repo": AUTHOR_DID,
                "collection": COLLECTION,
                "rkey": "3kbadblob",
                "record": {"text": "bad blob", "embed": embed}
            }),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body, json!({"error": error, "message": message}));
    }
    let list = format!(
        "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}",
        s.space
    );
    // An empty list, not a refusal: the space repo holds no commit, and that
    // now answers rather than erroring, so this really does check that none of
    // the three refused writes above committed.
    let (status, body) = get_json(&s.client, &list, &s.author_token).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["records"], json!([]), "nothing was written: {body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kwithblob",
            "record": {
                "text": "with blob",
                "embed": blob,
                "legacy": {"cid": "not-a-cid", "mimeType": "image/png"}
            }
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // listBlobs names what a syncer would have to mirror
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listBlobs?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // The record also carried a malformed ref, which is not listed: a syncer
    // sent after it would find nothing there.
    let cids = body["cids"].as_array().unwrap();
    assert!(cids.contains(&json!(blob_cid)), "{body}");
    assert!(!cids.iter().any(|cid| cid == "not-a-cid"), "{body}");
    assert!(body.get("cursor").is_none(), "one page, so no cursor");
    // a page that fills is followed by a cursor, and the next page is empty
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listBlobs?space={}&repo={AUTHOR_DID}&limit=1",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let cursor = body["cursor"].as_str().unwrap().to_string();
    // Paging from the last CID of the previous page reaches the end.
    let mut cursor = cursor;
    for _ in 0..8 {
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.listBlobs?space={}&repo={AUTHOR_DID}&limit=1&cursor={cursor}",
                s.space
            ),
            &credential,
        )
        .await;
        assert_eq!(status, Status::Ok);
        match body["cursor"].as_str() {
            Some(next) => cursor = next.to_string(),
            None => break,
        }
    }

    // the member fetches the blob through the space credential
    let served = get_space_blob(&s.client, &s.space, &blob, &credential).await;
    assert_eq!(served, (Status::Ok, image(8)));

    // an unreferenced blob is not served through the space
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getBlob?space={}&repo={AUTHOR_DID}&cid=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            s.space
        ),
        &credential,
    )
    .await;
    assert_ne!(status, Status::Ok);
    // a referenced-but-unparseable cid is a bad request
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getBlob?space={}&repo={AUTHOR_DID}&cid=not-a-cid",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::BadRequest);
}

fn craft_credential_jwt(iss: &str, sub: &str, keypair: Option<&secp256k1::Keypair>) -> String {
    craft_credential_jwt_with_jti(iss, sub, "crafted", keypair)
}

fn craft_credential_jwt_with_jti(
    iss: &str,
    sub: &str,
    jti: &str,
    keypair: Option<&secp256k1::Keypair>,
) -> String {
    use rsky_space::credential::{encode, JwtHeader, SpaceClaims, CREDENTIAL_TYP};
    let header = JwtHeader {
        typ: CREDENTIAL_TYP.to_string(),
        alg: "ES256K".to_string(),
        kid: Some("#atproto_space".to_string()),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = SpaceClaims {
        iss: iss.to_string(),
        sub: sub.to_string(),
        aud: None,
        iat: now,
        exp: now + 3600,
        jti: jti.to_string(),
        cnf: Some(rsky_space::credential::Confirmation::jkt(
            dpop_key().thumbprint(),
        )),
    };
    encode(&header, &claims, |input| match keypair {
        Some(keypair) => rsky_pds::space_auth::sign_with_keypair(keypair, input),
        None => Ok(vec![0u8; 64]),
    })
    .unwrap()
}

#[tokio::test]
async fn crafted_credentials_are_rejected() {
    let s = setup().await;
    // a key that belongs to no account on this host
    let secp = secp256k1::Secp256k1::new();
    let foreign_keypair = secp256k1::Keypair::from_secret_key(
        &secp,
        &secp256k1::SecretKey::from_slice(&[0x42u8; 32]).unwrap(),
    );

    // sub is not a space uri
    let bad_sub = craft_credential_jwt(AUTHOR_DID, "at://not-a-space", None);
    // issuer is not the space authority
    let wrong_iss = craft_credential_jwt(MEMBER_DID, &s.space, Some(&foreign_keypair));
    // right claims, wrong signing key
    let wrong_key = craft_credential_jwt(AUTHOR_DID, &s.space, Some(&foreign_keypair));
    for token in [bad_sub, wrong_iss, wrong_key] {
        let (status, _) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
            &token,
        )
        .await;
        assert_ne!(status, Status::Ok);
        // the read guard rejects them identically
        let (status, _) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}",
                s.space
            ),
            &token,
        )
        .await;
        assert_ne!(status, Status::Ok);
    }
}

#[tokio::test]
async fn credential_edge_cases() {
    let s = setup().await;

    // duplicate space.createRecord rkey surfaces RecordExists
    create_post(&s, "3kdup", "one").await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kdup", "record": {"text": "two"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    // The name applyWrites declares, not the one this code used to invent.
    assert_eq!(body["error"], "RecordAlreadyExists");

    // getSpaceCredential for a nonexistent space under a local authority
    let nonexistent = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/nonexistent");
    let (_, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getDelegationToken?space={nonexistent}"),
        &s.member_token,
    )
    .await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        body["token"].as_str().unwrap(),
        json!({ "space": nonexistent }),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "SpaceNotFound");

    // a tampered delegation signature is refused
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();
    let mut parts: Vec<String> = delegation.split('.').map(str::to_string).collect();
    {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let mut sig = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
        sig[0] ^= 0xFF;
        parts[2] = URL_SAFE_NO_PAD.encode(sig);
    }
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &parts.join("."),
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);

    // a delegation whose issuer's key cannot be resolved is refused (the mock
    // PLC serves DID documents without verification methods)
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let foreign = {
        use rsky_space::credential::{encode, JwtHeader, SpaceClaims, DELEGATION_TYP};
        let header = JwtHeader {
            typ: DELEGATION_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: Some("#atproto".to_string()),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = SpaceClaims {
            iss: "did:plc:notonthishost".to_string(),
            sub: s.space.clone(),
            aud: Some(format!("{AUTHOR_DID}#atproto_pds")),
            iat: now,
            exp: now + 60,
            jti: "foreign".to_string(),
            cnf: None,
        };
        encode(&header, &claims, |input| {
            rsky_pds::space_auth::sign_with_keypair(&member_keypair, input)
        })
        .unwrap()
    };
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &foreign,
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);

    // managing-app policy: the app's service endpoint is unresolvable here
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({
            "space": s.space,
            "policy": {"$type": "com.atproto.managedspace.policy", "managingApp": "did:plc:someapp#managing_app"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok);
    // an invalid managingApp identifier is rejected
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({"space": s.space, "policy": {"$type": "com.atproto.managedspace.policy", "managingApp": "not-a-service-id"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(status, Status::Ok);
}

#[tokio::test]
async fn notify_edges_and_allowlist_view() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kfirst", "hello").await;

    // notifyWrite with a garbage bearer token
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.notifyWrite",
        "garbage",
        json!({"space": s.space, "repo": MEMBER_DID, "rev": "3k"}),
    )
    .await;
    assert_ne!(status, Status::Ok);
    // notifyWrite signed by a key the resolver cannot vouch for
    // (unknown issuer resolves to a doc without verification methods)
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let unknown_iss = mint_space_service_token(
        &member_keypair,
        "did:plc:unknownissuer",
        AUTHOR_DID,
        NOTIFY_WRITE_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.notifyWrite",
        &unknown_iss,
        json!({"space": s.space, "repo": "did:plc:unknownissuer", "rev": "3k"}),
    )
    .await;
    assert_eq!(status, Status::Unauthorized, "{body}");

    // an allow-list config is surfaced through getSpace
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "allowedApps": ["https://app.example.com/client-metadata.json"]
            }
        }),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(
        body["policy"]["allowedApps"],
        json!(["https://app.example.com/client-metadata.json"])
    );
    // and switching back to open clears the list
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "policy": {"$type": "com.atproto.memberspace.policy"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (_, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &credential,
    )
    .await;
    assert!(body["policy"]["allowedApps"].is_null(), "{body}");
}

#[tokio::test]
async fn read_guard_scope_boundaries() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3ka", "one").await;
    create_post(&s, "3kb", "two").await;

    // a credential for one space does not read a repo in another space
    let other_space = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/other");
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={other_space}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3ka"
        ),
        &credential,
    )
    .await;
    assert_ne!(status, Status::Ok);

    // a delegation token is not accepted where a credential is required
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();
    let (status, _) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        &delegation,
    )
    .await;
    assert_ne!(status, Status::Ok);

    // listRecords paginates with a cursor
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&limit=1",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(body["records"].as_array().unwrap().len(), 1);
    let cursor = body["cursor"].as_str().unwrap().to_string();
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&limit=1&cursor={cursor}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok);
    assert_eq!(body["records"][0]["rkey"].as_str().unwrap(), "3kb");
}

#[tokio::test]
async fn missing_key_material_is_an_internal_error() {
    let s = setup().await;
    create_post(&s, "3ka", "one").await;
    // mint a delegation token while the key still exists
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    let delegation = body["token"].as_str().unwrap().to_string();

    // simulate lost key material for the author
    let key_location = s
        .client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .get_location(AUTHOR_DID)
        .unwrap()
        .key_location;
    std::fs::remove_file(key_location).unwrap();

    // serve-time signing paths surface a 500, never a bogus commit
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::InternalServerError);
    // The beta's getLatestCommit serves the unsigned commit, which needs no
    // signing key. Asked in the alpha form it answers the alpha's signed
    // commit, which cannot be made without one.
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main&repo={AUTHOR_DID}"
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (status, _) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::InternalServerError);
    // The CAR form of getRepo carries a signed commit, so it cannot be served
    // without the key. The STAR form carries the unsigned commit, which the MAC
    // header vouches for, so it needs no signing key at all.
    let get_repo = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    let mut request = s
        .client
        .get(&get_repo)
        .header(Header::new("accept", "application/vnd.ipld.car"));
    for header in auth_headers(&s.client, "GET", &get_repo, &s.author_token) {
        request = request.header(header);
    }
    assert_eq!(
        request.dispatch().await.status(),
        Status::InternalServerError
    );
    let star = Some("application/vnd.dasl.star");
    let (status, _) = get_bytes(&s.client, &get_repo, &s.author_token, star).await;
    assert_eq!(status, Status::Ok);
    // the host role cannot answer without its keypair either
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::InternalServerError);
}

// ---------------------------------------------------------------------------
// Account migration: exportSpaceMeta, importSpaceMeta, importRepo, and the
// inbound notifyCredentialRevoked.
// ---------------------------------------------------------------------------

/// A read handle on a local account's store, for seeding and inspecting
/// state the XRPC surface does not expose directly.
async fn store_reader(client: &Client, did: &str) -> rsky_pds::actor_store::ActorStoreReader {
    client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .read(
            did.to_string(),
            client
                .rocket()
                .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                .unwrap()
                .blobstore(did.to_string()),
        )
        .await
        .unwrap()
}

/// GET an archive-serving method, optionally asking for a content type.
async fn get_bytes(
    client: &Client,
    path: &str,
    token: &str,
    accept: Option<&str>,
) -> (Status, Vec<u8>) {
    let mut request = client.get(path);
    if let Some(accept) = accept {
        request = request.header(Header::new("accept", accept.to_string()));
    }
    for header in auth_headers(client, "GET", path, token) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    let status = response.status();
    (status, response.into_bytes().await.unwrap_or_default())
}

/// POST an archive body to an import method.
async fn post_bytes(client: &Client, path: &str, token: &str, body: Vec<u8>) -> (Status, Value) {
    let mut request = client.post(path).header(ContentType::Binary);
    for header in auth_headers(client, "POST", path, token) {
        request = request.header(header);
    }
    let response = request.body(body).dispatch().await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

fn drisl(value: Value) -> Vec<u8> {
    rsky_space::star::Drisl::from_json(&value)
        .unwrap()
        .encode_to_vec()
}

/// A space meta archive whose metadata names `space` (or nothing), holding
/// `pairs` verbatim -- which lets a test hand the server malformed bodies.
fn meta_archive(space: Option<&str>, pairs: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut metadata = json!({"$type": rsky_space::star::PROFILE_SPACE_META, "ver": 1});
    if let Some(space) = space {
        metadata["space"] = json!(space);
    }
    let pairs: Vec<(String, Vec<u8>)> = pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
    rsky_space::star::encode_star(
        &rsky_space::star::Drisl::from_json(&metadata).unwrap(),
        &pairs,
    )
}

fn memberspace_policy() -> Vec<u8> {
    drisl(json!({"$type": "com.atproto.memberspace.policy"}))
}

const WRITER_BYTES_DID: &str = "did:plc:writerbytesccccccccccccc";
const WRITER_STR_DID: &str = "did:plc:writerstrddddddddddddddd";
const WRITER_NULL_DID: &str = "did:plc:writernulleeeeeeeeeeeeee";

/// The 0016 beta's space meta archive (proposal §Space meta archive): asked
/// for with an at:space/ space, the export is framed, names the space
/// at:space/, and each writer entry carries `repoRev`, `data` and `spaceRev`.
/// Imported on a fresh host, the writers keep their `spaceRev`, so
/// listWriters reads the same after a migration. The alpha form exports as
/// before (`rev`, `data`).
#[tokio::test]
async fn space_meta_round_trips_in_the_beta_form() {
    use rsky_space::star::{decode_star, Drisl};
    let s = setup().await;
    let reader = store_reader(&s.client, AUTHOR_DID).await;
    let hex_hash = "ab".repeat(32);
    reader
        .space
        .upsert_writer(
            &s.space,
            WRITER_BYTES_DID,
            "3kwriterrev22",
            Some(hex_hash.clone()),
        )
        .await
        .unwrap();
    let space_rev = reader
        .space
        .list_writers(&s.space, 10, None)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.did == WRITER_BYTES_DID)
        .unwrap()
        .space_rev;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let export = |space: &str| format!("/xrpc/com.atproto.space.exportSpaceMeta?space={space}");
    let writer_key = format!("writer/{WRITER_BYTES_DID}");

    let (status, archive) = get_bytes(&s.client, &export(&beta), &s.author_token, None).await;
    assert_eq!(status, Status::Ok);
    assert_eq!(byte_after_star_metadata(&archive), Some(0x01));
    assert_eq!(archive.last(), Some(&0x00));
    let decoded = decode_star(&archive).unwrap();
    assert_eq!(
        decoded.metadata.get("space"),
        Some(&Drisl::Str(beta.clone()))
    );
    let (_, value) = decoded
        .pairs
        .iter()
        .find(|(key, _)| key == &writer_key)
        .unwrap();
    let writer = Drisl::decode(value, &mut 0).unwrap();
    assert_eq!(
        writer.get("repoRev"),
        Some(&Drisl::Str("3kwriterrev22".to_string()))
    );
    assert_eq!(writer.get("spaceRev"), Some(&Drisl::Str(space_rev.clone())));
    assert_eq!(
        writer.get("data"),
        Some(&Drisl::Bytes(hex::decode(&hex_hash).unwrap()))
    );
    assert_eq!(writer.get("rev"), None);

    // The alpha form is as it was.
    let (status, alpha) = get_bytes(&s.client, &export(&s.space), &s.author_token, None).await;
    assert_eq!(status, Status::Ok);
    let decoded = decode_star(&alpha).unwrap();
    let (_, value) = decoded
        .pairs
        .iter()
        .find(|(key, _)| key == &writer_key)
        .unwrap();
    let writer = Drisl::decode(value, &mut 0).unwrap();
    assert_eq!(
        writer.get("rev"),
        Some(&Drisl::Str("3kwriterrev22".to_string()))
    );
    assert_eq!(writer.get("repoRev"), None);

    // Imported on a fresh host, the writer keeps its revisions.
    let (_target_dir, target) = common::get_client().await;
    let target_token = create_active_account(&target, AUTHOR_DID, "spcbetameta").await;
    let (status, body) = post_bytes(
        &target,
        "/xrpc/com.atproto.space.importSpaceMeta",
        &target_token,
        archive,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let restored = store_reader(&target, AUTHOR_DID).await;
    let writers = restored
        .space
        .list_writers(&s.space, 10, None)
        .await
        .unwrap();
    assert_eq!(writers.len(), 1);
    assert_eq!(writers[0].did, WRITER_BYTES_DID);
    assert_eq!(writers[0].rev, "3kwriterrev22");
    assert_eq!(writers[0].space_rev, space_rev);
}

#[tokio::test]
async fn space_meta_export_import_round_trip() {
    use rsky_space::star::{decode_star, Drisl};
    let s = setup().await;
    // The writer set's digests take every shape an archive can carry: a
    // hex digest (exported as bytes), a non-hex legacy value (exported as a
    // string), and none at all (exported as null).
    let reader = store_reader(&s.client, AUTHOR_DID).await;
    let hex_hash = "ab".repeat(32);
    for (did, hash) in [
        (WRITER_BYTES_DID, Some(hex_hash.clone())),
        (WRITER_STR_DID, Some("not-a-hex-digest".to_string())),
        (WRITER_NULL_DID, None),
    ] {
        reader
            .space
            .upsert_writer(&s.space, did, "3kwriterrev22", hash)
            .await
            .unwrap();
    }

    let (status, archive) = get_bytes(
        &s.client,
        &format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space),
        &s.author_token,
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let decoded = decode_star(&archive).unwrap();
    assert_eq!(
        decoded.metadata.get("$type"),
        Some(&Drisl::Str("atproto-space-meta".to_string()))
    );
    assert_eq!(decoded.metadata.get("ver"), Some(&Drisl::Int(1)));
    assert_eq!(
        decoded.metadata.get("space"),
        Some(&Drisl::Str(s.space.clone()))
    );
    // Policy, member list and writer set, in key order.
    let keys: Vec<&str> = decoded.pairs.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            format!("com.atproto.memberspace.member/{MEMBER_DID}").as_str(),
            "policy",
            format!("writer/{WRITER_BYTES_DID}").as_str(),
            format!("writer/{WRITER_NULL_DID}").as_str(),
            format!("writer/{WRITER_STR_DID}").as_str(),
        ]
    );
    let value = |key: &str| -> Drisl {
        let (_, bytes) = decoded.pairs.iter().find(|(k, _)| k == key).unwrap();
        Drisl::decode(bytes, &mut 0).unwrap()
    };
    assert_eq!(
        value("policy").to_json()["$type"],
        "com.atproto.memberspace.policy"
    );
    let member = value(&format!("com.atproto.memberspace.member/{MEMBER_DID}")).to_json();
    assert_eq!(member["read"], true, "{member}");
    assert_eq!(member["write"], true, "{member}");
    let writer = value(&format!("writer/{WRITER_BYTES_DID}"));
    assert_eq!(
        writer.get("rev"),
        Some(&Drisl::Str("3kwriterrev22".to_string()))
    );
    assert_eq!(
        writer.get("data"),
        Some(&Drisl::Bytes(hex::decode(&hex_hash).unwrap()))
    );
    assert_eq!(
        value(&format!("writer/{WRITER_STR_DID}")).get("data"),
        Some(&Drisl::Bytes(vec![0; 32]))
    );
    assert_eq!(
        value(&format!("writer/{WRITER_NULL_DID}")).get("data"),
        Some(&Drisl::Bytes(vec![0; 32]))
    );

    // The archive restores the space on a fresh host: the definition is
    // created, and members and writers come back as they were.
    let (_target_dir, target) = common::get_client().await;
    let target_token = create_active_account(&target, AUTHOR_DID, "spcmetatarget").await;
    let import = "/xrpc/com.atproto.space.importSpaceMeta";
    let (status, body) = post_bytes(&target, import, &target_token, archive.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    let restored = store_reader(&target, AUTHOR_DID).await;
    let def = restored.space.live_space_def(&s.space).await.unwrap();
    assert_eq!(def.policy.type_name(), "com.atproto.memberspace.policy");
    let members = restored
        .space
        .list_members(&s.space, 10, None)
        .await
        .unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].did, MEMBER_DID);
    assert!(members[0].read && members[0].write);
    let mut writers: Vec<(String, Option<String>)> = restored
        .space
        .list_writers(&s.space, 10, None)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.did, row.hash))
        .collect();
    writers.sort();
    assert_eq!(
        writers,
        vec![
            (WRITER_BYTES_DID.to_string(), Some(hex_hash.clone())),
            (WRITER_NULL_DID.to_string(), None),
            (WRITER_STR_DID.to_string(), None),
        ]
    );

    // Importing over an existing definition replaces its state rather than
    // conflicting: a second archive with no members and no writers clears
    // both and swaps the policy.
    let replacement = meta_archive(
        Some(&s.space),
        vec![(
            "policy",
            drisl(json!({"$type": "com.atproto.personalspace.policy"})),
        )],
    );
    let (status, body) = post_bytes(&target, import, &target_token, replacement).await;
    assert_eq!(status, Status::Ok, "{body}");
    let def = restored.space.live_space_def(&s.space).await.unwrap();
    assert_eq!(def.policy.type_name(), "com.atproto.personalspace.policy");
    assert!(restored
        .space
        .list_members(&s.space, 10, None)
        .await
        .unwrap()
        .is_empty());
    assert!(restored
        .space
        .list_writers(&s.space, 10, None)
        .await
        .unwrap()
        .is_empty());

    // A space whose policy keeps no member list exports just its policy.
    let (status, archive) = get_bytes(
        &target,
        &format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space),
        &target_token,
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);
    let keys: Vec<String> = decode_star(&archive)
        .unwrap()
        .pairs
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(keys, vec!["policy".to_string()]);
}

#[tokio::test]
async fn export_space_meta_rejects_bad_requests() {
    let s = setup().await;
    let export = |space: &str| format!("/xrpc/com.atproto.space.exportSpaceMeta?space={space}");

    // not a space URI
    let (status, body) = get_json(&s.client, &export("not-a-space"), &s.author_token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");

    // only the authority may export, even a member with read access
    let (status, body) = get_json(&s.client, &export(&s.space), &s.member_token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "NotAuthorized", "{body}");

    // a space the authority never created
    let missing = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/missing");
    let (status, body) = get_json(&s.client, &export(&missing), &s.author_token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceNotFound", "{body}");

    // a deleted space is not exported
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (status, body) = get_json(&s.client, &export(&s.space), &s.author_token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceDeleted", "{body}");

    // no session at all
    let response = s.client.get(export(&s.space)).dispatch().await;
    assert_ne!(response.status(), Status::Ok);
}

#[tokio::test]
async fn import_space_meta_rejects_malformed_archives() {
    let s = setup().await;
    let import = "/xrpc/com.atproto.space.importSpaceMeta";
    let space = s.space.as_str();
    let member_key = format!("com.atproto.memberspace.member/{MEMBER_DID}");
    let writer_key = format!("writer/{WRITER_BYTES_DID}");
    let cases: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        (
            "not a STAR archive",
            b"definitely not an archive".to_vec(),
            "InvalidSpaceMeta",
            "bad space meta archive",
        ),
        (
            "metadata without a space",
            meta_archive(None, vec![("policy", memberspace_policy())]),
            "InvalidSpaceMeta",
            "without a space",
        ),
        (
            "metadata naming something that is not a space",
            meta_archive(Some("at://nope"), vec![("policy", memberspace_policy())]),
            "InvalidRequest",
            "invalid space uri",
        ),
        (
            "a space with another authority",
            meta_archive(
                Some(&format!("at://{MEMBER_DID}/space/{SPACE_TYPE}/main")),
                vec![("policy", memberspace_policy())],
            ),
            "NotAuthorized",
            "Not the space authority",
        ),
        (
            "a value that is not DRISL",
            meta_archive(Some(space), vec![("policy", vec![0xff])]),
            "InvalidSpaceMeta",
            "bad archive value",
        ),
        (
            "an unknown policy",
            meta_archive(
                Some(space),
                vec![("policy", drisl(json!({"$type": "com.example.nopolicy"})))],
            ),
            "UnsupportedPolicy",
            "",
        ),
        (
            "a member key that is not a DID",
            meta_archive(
                Some(space),
                vec![
                    (
                        "com.atproto.memberspace.member/alice",
                        drisl(json!({"read": true, "write": true})),
                    ),
                    ("policy", memberspace_policy()),
                ],
            ),
            "InvalidSpaceMeta",
            "malformed member key",
        ),
        (
            "a member without its write flag",
            meta_archive(
                Some(space),
                vec![
                    (member_key.as_str(), drisl(json!({"read": true}))),
                    ("policy", memberspace_policy()),
                ],
            ),
            "InvalidSpaceMeta",
            "malformed member value",
        ),
        (
            "a writer key that is not a DID",
            meta_archive(
                Some(space),
                vec![
                    ("policy", memberspace_policy()),
                    ("writer/bob", drisl(json!({"rev": "3k"}))),
                ],
            ),
            "InvalidSpaceMeta",
            "malformed writer key",
        ),
        (
            "a writer without a rev",
            meta_archive(
                Some(space),
                vec![
                    ("policy", memberspace_policy()),
                    (writer_key.as_str(), drisl(json!({"data": null}))),
                ],
            ),
            "InvalidSpaceMeta",
            "malformed writer value",
        ),
        (
            "a writer whose spaceRev is not a TID",
            meta_archive(
                Some(space),
                vec![
                    ("policy", memberspace_policy()),
                    (
                        writer_key.as_str(),
                        drisl(json!({"repoRev": "3kqcb45gzpk2c", "spaceRev": "not-a-tid"})),
                    ),
                ],
            ),
            "InvalidSpaceMeta",
            "malformed writer spaceRev",
        ),
        (
            // The value is one DRISL item; the reference's decoder refuses
            // anything after it.
            "a value followed by a stray byte",
            meta_archive(
                Some(space),
                vec![("policy", [memberspace_policy(), vec![0x00]].concat())],
            ),
            "InvalidSpaceMeta",
            "bad archive value",
        ),
        (
            "state this host does not implement",
            meta_archive(
                Some(space),
                vec![
                    ("com.example.unknown/thing", drisl(json!({}))),
                    ("policy", memberspace_policy()),
                ],
            ),
            "UnsupportedPolicy",
            "unrecognized policy state key",
        ),
        (
            "no policy",
            meta_archive(
                Some(space),
                vec![(
                    member_key.as_str(),
                    drisl(json!({"read": true, "write": true})),
                )],
            ),
            "InvalidSpaceMeta",
            "without a policy",
        ),
    ];
    for (case, archive, error, message) in cases {
        let (status, body) = post_bytes(&s.client, import, &s.author_token, archive).await;
        assert_eq!(status, Status::BadRequest, "{case}: {body}");
        assert_eq!(body["error"], error, "{case}: {body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap_or_default()
                .contains(message),
            "{case}: {body}"
        );
    }

    // None of the rejected archives touched the stored state.
    let reader = store_reader(&s.client, AUTHOR_DID).await;
    let def = reader.space.live_space_def(&s.space).await.unwrap();
    assert_eq!(def.policy.type_name(), "com.atproto.memberspace.policy");
    let members = reader.space.list_members(&s.space, 10, None).await.unwrap();
    assert_eq!(members.len(), 1);

    // no session at all
    let response = s
        .client
        .post(import)
        .header(ContentType::Binary)
        .body(meta_archive(
            Some(space),
            vec![("policy", memberspace_policy())],
        ))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

/// The STAR archive of `records` as `getRepo` would serve it, minus the
/// commit digest unless one is given.
fn repo_archive(
    space: Option<&str>,
    repo: &str,
    data: Option<Vec<u8>>,
    records: Vec<(&str, Vec<u8>)>,
) -> Vec<u8> {
    let mut metadata = vec![
        (
            "$type".to_string(),
            rsky_space::star::Drisl::Str(rsky_space::star::PROFILE_SPACE_REPO.to_string()),
        ),
        (
            "repo".to_string(),
            rsky_space::star::Drisl::Str(repo.to_string()),
        ),
    ];
    if let Some(space) = space {
        metadata.push((
            "space".to_string(),
            rsky_space::star::Drisl::Str(space.to_string()),
        ));
    }
    if let Some(data) = data {
        metadata.push(("data".to_string(), rsky_space::star::Drisl::Bytes(data)));
    }
    let records: Vec<(String, Vec<u8>)> = records
        .into_iter()
        .map(|(path, value)| (path.to_string(), value))
        .collect();
    rsky_space::star::encode_star(&rsky_space::star::Drisl::Map(metadata), &records)
}

/// `repo_archive` with the commit digest a real export carries over `records`.
fn digested_repo_archive(
    space: Option<&str>,
    repo: &str,
    records: Vec<(&str, Vec<u8>)>,
) -> Vec<u8> {
    let mut lthash = rsky_space::lthash::LtHash::new();
    for (path, value) in &records {
        let (collection, rkey) = path.split_once('/').unwrap();
        let cid = rsky_space::car::cid_for_block(0x71, value).to_string();
        lthash.add(&rsky_space::lthash::element(collection, rkey, &cid));
    }
    repo_archive(space, repo, Some(lthash.hash().to_vec()), records)
}

fn post_record(text: &str) -> Vec<u8> {
    drisl(json!({"$type": COLLECTION, "text": text}))
}

async fn list_rkeys(client: &Client, space: &str, repo: &str, token: &str) -> Vec<String> {
    let (status, body) = get_json(
        client,
        &format!("/xrpc/com.atproto.space.listRecords?space={space}&repo={repo}"),
        token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["rkey"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn import_repo_restores_star_and_car_archives() {
    let s = setup().await;
    create_post(&s, "3kfirst", "hello space").await;
    create_post(&s, "3ksecond", "more").await;
    let get_repo = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    let (status, star) = get_bytes(
        &s.client,
        &get_repo,
        &s.author_token,
        Some("application/vnd.dasl.star"),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (status, car) = get_bytes(
        &s.client,
        &get_repo,
        &s.author_token,
        Some("application/vnd.ipld.car"),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let (status, meta) = get_bytes(
        &s.client,
        &format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space),
        &s.author_token,
        None,
    )
    .await;
    assert_eq!(status, Status::Ok);

    // Migrate to a fresh host: the authority's repo needs its space first.
    let (_target_dir, target) = common::get_client().await;
    let token = create_active_account(&target, AUTHOR_DID, "spcrepotarget").await;
    let import = "/xrpc/com.atproto.space.importRepo";
    let (status, body) = post_bytes(&target, import, &token, star.clone()).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceNotFound", "{body}");
    let (status, body) = post_bytes(
        &target,
        "/xrpc/com.atproto.space.importSpaceMeta",
        &token,
        meta,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // The STAR archive restores every record, its digest checked against
    // the archive's commit.
    let (status, body) = post_bytes(&target, import, &token, star).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        list_rkeys(&target, &s.space, AUTHOR_DID, &token).await,
        vec!["3kfirst", "3ksecond"]
    );

    // An import replaces what the host holds: a one-record archive leaves
    // one record behind.
    let (status, body) = post_bytes(
        &target,
        import,
        &token,
        digested_repo_archive(
            Some(&s.space),
            AUTHOR_DID,
            vec![(&format!("{COLLECTION}/3konly"), post_record("only"))],
        ),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        list_rkeys(&target, &s.space, AUTHOR_DID, &token).await,
        vec!["3konly"]
    );

    // The CAR stream names neither space nor repo: the space comes from the
    // query and the repo is the caller's.
    let (status, body) = post_bytes(&target, import, &token, car.clone()).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("a space is required"),
        "{body}"
    );
    let (status, body) =
        post_bytes(&target, &format!("{import}?space={}", s.space), &token, car).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        list_rkeys(&target, &s.space, AUTHOR_DID, &token).await,
        vec!["3kfirst", "3ksecond"]
    );

    // A member's repo in a space anchored elsewhere needs no local space
    // definition: only the space's authority must import the meta first.
    let member_token = create_active_account(&target, MEMBER_DID, "spcrepomember").await;
    let (status, body) = post_bytes(
        &target,
        import,
        &member_token,
        digested_repo_archive(
            Some(&s.space),
            MEMBER_DID,
            vec![(
                &format!("{COLLECTION}/3kmember"),
                post_record("from a member"),
            )],
        ),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let member_reader = store_reader(&target, MEMBER_DID).await;
    let space_id = rsky_space::space_id::SpaceId::parse(&s.space).unwrap();
    assert!(member_reader
        .space
        .get_space_def(&space_id.uri())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn import_repo_rejects_malformed_archives() {
    let s = setup().await;
    let import = "/xrpc/com.atproto.space.importRepo";
    let space = s.space.as_str();
    let record_path = format!("{COLLECTION}/3kone");
    let cases: Vec<(&str, String, Vec<u8>, &str, &str)> = vec![
        (
            "a STAR archive that does not parse",
            import.to_string(),
            [rsky_space::star::STAR_MAGIC.as_slice(), &[0xff, 0xff]].concat(),
            "InvalidRepoFile",
            "bad repo archive",
        ),
        (
            "a record path without a collection",
            import.to_string(),
            repo_archive(
                Some(space),
                AUTHOR_DID,
                Some(vec![0u8; 32]),
                vec![("norkey", post_record("x"))],
            ),
            "InvalidRepoFile",
            "bad record path",
        ),
        (
            "record bytes that are not DRISL",
            import.to_string(),
            repo_archive(
                Some(space),
                AUTHOR_DID,
                Some(vec![0u8; 32]),
                vec![(&record_path, vec![0xff])],
            ),
            "InvalidRepoFile",
            "bad record bytes",
        ),
        (
            "record bytes followed by a stray byte",
            import.to_string(),
            repo_archive(
                Some(space),
                AUTHOR_DID,
                Some(vec![0u8; 32]),
                vec![(&record_path, [post_record("x"), vec![0x00]].concat())],
            ),
            "InvalidRepoFile",
            "bad record bytes",
        ),
        (
            "a STAR archive without a space",
            import.to_string(),
            repo_archive(
                None,
                AUTHOR_DID,
                None,
                vec![(&record_path, post_record("x"))],
            ),
            "InvalidRepoFile",
            "does not name its space",
        ),
        (
            "a space that does not parse",
            import.to_string(),
            repo_archive(
                Some("at://nope"),
                AUTHOR_DID,
                None,
                vec![(&record_path, post_record("x"))],
            ),
            "InvalidRepoFile",
            "names an invalid space",
        ),
        (
            "someone else's repo",
            import.to_string(),
            repo_archive(
                Some(space),
                MEMBER_DID,
                None,
                vec![(&record_path, post_record("x"))],
            ),
            "RepoMismatch",
            "repo must equal the authenticated subject",
        ),
        (
            "a digest that does not match the records",
            import.to_string(),
            repo_archive(
                Some(space),
                AUTHOR_DID,
                Some(vec![0u8; 32]),
                vec![(&record_path, post_record("x"))],
            ),
            "InvalidRepoFile",
            "digest does not match",
        ),
        (
            "neither STAR nor CAR",
            format!("{import}?space={space}"),
            b"definitely not an archive".to_vec(),
            "InvalidRepoFile",
            "bad repo archive",
        ),
    ];
    for (case, path, archive, error, message) in cases {
        let (status, body) = post_bytes(&s.client, &path, &s.author_token, archive).await;
        assert_eq!(status, Status::BadRequest, "{case}: {body}");
        assert_eq!(body["error"], error, "{case}: {body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap_or_default()
                .contains(message),
            "{case}: {body}"
        );
    }

    // A CAR whose blocks are cut short is rejected before anything is
    // replaced.
    create_post(&s, "3kkept", "kept").await;
    let get_repo = format!("/xrpc/com.atproto.space.getRepo?space={space}&repo={AUTHOR_DID}");
    let (_, car) = get_bytes(
        &s.client,
        &get_repo,
        &s.author_token,
        Some("application/vnd.ipld.car"),
    )
    .await;
    let (status, body) = post_bytes(
        &s.client,
        &format!("{import}?space={space}"),
        &s.author_token,
        car[..car.len() - 8].to_vec(),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(
        list_rkeys(&s.client, space, AUTHOR_DID, &s.author_token).await,
        vec!["3kkept"]
    );

    // no session at all
    let response = s
        .client
        .post(import)
        .header(ContentType::Binary)
        .body(repo_archive(Some(space), AUTHOR_DID, None, vec![]))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

const NOTIFY_CREDENTIAL_REVOKED: &str = "/xrpc/com.atproto.space.notifyCredentialRevoked";

/// Whether this host has recorded `jti` as revoked for `space`.
async fn credential_revoked(client: &Client, space: &str, jti: &str) -> bool {
    client
        .rocket()
        .state::<AccountManager>()
        .unwrap()
        .is_space_credential_revoked(space, jti)
        .await
        .unwrap()
}

#[tokio::test]
async fn notify_credential_revoked_rejects_revoked_credentials() {
    let s = setup().await;
    create_post(&s, "3kfirst", "hello").await;
    let credential = mint_credential(&s).await;
    let jti = credential_claims(&credential)["jti"]
        .as_str()
        .unwrap()
        .to_string();
    let get_record = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
        s.space
    );
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");

    // The authority tells its own repo host (itself) the credential is
    // revoked: the credential no longer reads the repo.
    let author_keypair = actor_keypair(&s.client, AUTHOR_DID).await;
    let token = mint_space_service_token(
        &author_keypair,
        AUTHOR_DID,
        AUTHOR_DID,
        rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": s.space, "credentials": [jti]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Unauthorized, "{body}");
    assert_eq!(body["error"], "CredentialRevoked", "{body}");
    assert!(credential_revoked(&s.client, &s.space, &jti).await);

    // Addressed to a member's repo on the same host, the revocation is
    // recorded for the whole host.
    let token = mint_space_service_token(
        &author_keypair,
        AUTHOR_DID,
        MEMBER_DID,
        rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": s.space, "credentials": ["jti-for-member"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(credential_revoked(&s.client, &s.space, "jti-for-member").await);
}

const NOTIFY_CREDENTIALS_REVOKED: &str = "/xrpc/com.atproto.space.notifyCredentialsRevoked";
const NOTIFY_CREDENTIALS_REVOKED_LXM: &str = "com.atproto.space.notifyCredentialsRevoked";

/// The 0016 beta renames notifyCredentialRevoked to notifyCredentialsRevoked
/// (same input; service auth bound to the new `lxm`). It takes the space in
/// either form, and the revoked credential no longer reads. The alpha method
/// stays. A token bound to the alpha `lxm` is refused here, and 1 to 100
/// jtis are required.
#[tokio::test]
async fn notify_credentials_revoked_is_the_beta_name_for_revocation() {
    let s = setup().await;
    create_post(&s, "3kfirst", "hello").await;
    let credential = mint_credential(&s).await;
    let jti = credential_claims(&credential)["jti"]
        .as_str()
        .unwrap()
        .to_string();
    let get_record = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
        s.space
    );
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let author_keypair = actor_keypair(&s.client, AUTHOR_DID).await;
    let token =
        |lxm: &str| mint_space_service_token(&author_keypair, AUTHOR_DID, AUTHOR_DID, lxm).unwrap();

    // A token for the alpha method does not authorize the beta one.
    let (status, _) = post_json(
        &s.client,
        NOTIFY_CREDENTIALS_REVOKED,
        &token(
            rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM,
        ),
        json!({"space": beta, "credentials": [jti]}),
    )
    .await;
    assert_ne!(status, Status::Ok);
    assert!(!credential_revoked(&s.client, &s.space, &jti).await);

    // 1 to 100 jtis.
    for credentials in [vec![], (0..101).map(|i| format!("jti-{i}")).collect()] {
        let (status, body) = post_json(
            &s.client,
            NOTIFY_CREDENTIALS_REVOKED,
            &token(NOTIFY_CREDENTIALS_REVOKED_LXM),
            json!({"space": beta, "credentials": credentials}),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "InvalidRequest", "{body}");
    }

    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIALS_REVOKED,
        &token(NOTIFY_CREDENTIALS_REVOKED_LXM),
        json!({"space": beta, "credentials": [jti]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(credential_revoked(&s.client, &s.space, &jti).await);
    let (status, _) = get_json(&s.client, &get_record, &credential).await;
    assert_ne!(status, Status::Ok);

    // Addressed to a repo this host does not keep, the notice is refused.
    let elsewhere = mint_space_service_token(
        &author_keypair,
        AUTHOR_DID,
        "did:plc:notheldhereaaaaaaaaaaaaa",
        NOTIFY_CREDENTIALS_REVOKED_LXM,
    )
    .unwrap();
    let (status, _) = post_json(
        &s.client,
        NOTIFY_CREDENTIALS_REVOKED,
        &elsewhere,
        json!({"space": beta, "credentials": ["jti-elsewhere"]}),
    )
    .await;
    assert_ne!(status, Status::Ok);
    assert!(!credential_revoked(&s.client, &s.space, "jti-elsewhere").await);

    // The alpha method still answers, with its own lxm.
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token(
            rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM,
        ),
        json!({"space": s.space, "credentials": ["jti-alpha"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(credential_revoked(&s.client, &s.space, "jti-alpha").await);
}

/// A syncer's service, in a DID document in this host's resolver cache.
async fn syncer(client: &Client) -> String {
    use rsky_identity::types::{DidDocument, Service};
    let did = "did:web:sync.example.com";
    let service = format!("{did}#atproto_space_syncer");
    let doc = DidDocument {
        context: None,
        id: did.to_string(),
        also_known_as: None,
        verification_method: None,
        service: Some(vec![Service {
            id: service.clone(),
            r#type: "AtprotoSpaceSyncer".to_string(),
            service_endpoint: "https://sync.example.invalid".to_string(),
        }]),
    };
    cache_did_doc(client, doc).await;
    service
}

async fn cache_did_doc(client: &Client, doc: rsky_identity::types::DidDocument) {
    let resolver = client
        .rocket()
        .state::<rsky_pds::SharedIdResolver>()
        .unwrap();
    let resolver = resolver.id_resolver.read().await;
    let cache = resolver.did.cache.as_ref().expect("a DID cache");
    cache.cache_did(doc.id.clone(), doc).await.unwrap();
}

const REMOTE_AUTHORITY: &str = "did:plc:remoteauthorityzzzzzzzz";

/// A keypair for an account on another host, and its DID document in this
/// host's resolver cache, so credentials and service tokens it signs verify
/// here without a network.
async fn remote_account(client: &Client, did: &str) -> secp256k1::Keypair {
    use rsky_identity::types::{DidDocument, VerificationMethod};
    let secp = secp256k1::Secp256k1::new();
    let keypair = secp256k1::Keypair::from_secret_key(
        &secp,
        &secp256k1::SecretKey::from_slice(&[0x5au8; 32]).unwrap(),
    );
    let did_key = encode_did_key(&keypair.public_key());
    let multibase = did_key.strip_prefix("did:key:").unwrap().to_string();
    let method = |fragment: &str| VerificationMethod {
        id: format!("{did}#{fragment}"),
        r#type: "Multikey".to_string(),
        controller: did.to_string(),
        public_key_multibase: Some(multibase.clone()),
    };
    let doc = DidDocument {
        context: None,
        id: did.to_string(),
        also_known_as: None,
        verification_method: Some(vec![method("atproto"), method("atproto_space")]),
        service: None,
    };
    cache_did_doc(client, doc).await;
    keypair
}

/// The case `notifyCredentialRevoked` exists for: the space's authority is
/// on another host and a member's repo is here. Once the authority says a
/// credential is revoked, every method that accepts the credential refuses
/// it.
#[tokio::test]
async fn a_revoked_credential_from_a_remote_authority_is_refused() {
    use rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM;
    let (_dir, client) = common::get_client().await;
    let author_token = create_active_account(&client, AUTHOR_DID, "spcremoterev").await;
    let authority = remote_account(&client, REMOTE_AUTHORITY).await;
    let space = format!("at://{REMOTE_AUTHORITY}/space/{SPACE_TYPE}/main");

    // The local account's repo in the remote space.
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &author_token,
        json!({
            "space": space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kremote",
            "record": {"text": "in a remote space"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let credential =
        craft_credential_jwt_with_jti(REMOTE_AUTHORITY, &space, "remote-jti", Some(&authority));
    let paths = [
        format!(
            "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}\
             &collection={COLLECTION}&rkey=3kremote"
        ),
        format!("/xrpc/com.atproto.space.getRepoState?space={space}&repo={AUTHOR_DID}"),
    ];
    for path in &paths {
        let (status, body) = get_json(&client, path, &credential).await;
        assert_eq!(status, Status::Ok, "{path} before revocation: {body}");
    }

    let token = mint_space_service_token(
        &authority,
        REMOTE_AUTHORITY,
        AUTHOR_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": space, "credentials": ["remote-jti"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    for path in &paths {
        let (status, body) = get_json(&client, path, &credential).await;
        assert_ne!(status, Status::Ok, "{path} after revocation: {body}");
    }

    // Addressed to the authority itself, which has no repo here, the notice
    // is refused.
    let token = mint_space_service_token(
        &authority,
        REMOTE_AUTHORITY,
        REMOTE_AUTHORITY,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": space, "credentials": ["remote-jti-2"]}),
    )
    .await;
    assert_eq!(status, Status::Unauthorized, "{body}");
}

/// A credential that names its space in the 0016 beta form (`sub` is
/// `at:space/...`, as the reference PDS issues them) reads the space under
/// either form, and a revocation holds whichever form named the space.
#[tokio::test]
async fn a_credential_naming_its_space_in_the_beta_form_is_accepted() {
    use rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM;
    let (_dir, client) = common::get_client().await;
    let author_token = create_active_account(&client, AUTHOR_DID, "spcbetasub").await;
    let authority = remote_account(&client, REMOTE_AUTHORITY).await;
    let alpha = format!("at://{REMOTE_AUTHORITY}/space/{SPACE_TYPE}/main");
    let beta = format!("at:space/{REMOTE_AUTHORITY}/{SPACE_TYPE}/main");

    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &author_token,
        json!({
            "space": alpha,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kbetasub",
            "record": {"text": "read with a beta credential"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let credential =
        craft_credential_jwt_with_jti(REMOTE_AUTHORITY, &beta, "beta-jti", Some(&authority));
    let read = |space: String| {
        let (client, credential) = (&client, &credential);
        async move {
            get_json(
                client,
                &format!(
                    "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}\
                     &collection={COLLECTION}&rkey=3kbetasub"
                ),
                credential,
            )
            .await
        }
    };
    for space in [&alpha, &beta] {
        let (status, body) = read(space.clone()).await;
        assert_eq!(status, Status::Ok, "{space} before revocation: {body}");
    }

    let token = mint_space_service_token(
        &authority,
        REMOTE_AUTHORITY,
        AUTHOR_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": alpha, "credentials": ["beta-jti"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    for space in [&alpha, &beta] {
        let (status, body) = read(space.clone()).await;
        assert_ne!(status, Status::Ok, "{space} after revocation: {body}");
    }
}

/// When the host cannot tell whether a credential was revoked, it must not
/// assume it wasn't: the credential is refused. A revocations table whose
/// `jti` column is gone stands in for a lookup that fails.
#[tokio::test]
async fn a_credential_is_refused_when_the_revocation_lookup_fails() {
    use rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM;
    let s = setup().await;
    create_post(&s, "3kfirst", "hello").await;
    let credential = mint_credential(&s).await;
    let get_record = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kfirst",
        s.space
    );
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");

    // Another credential's revocation creates the table.
    let token = mint_space_service_token(
        &actor_keypair(&s.client, AUTHOR_DID).await,
        AUTHOR_DID,
        AUTHOR_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": s.space, "credentials": ["another-jti"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    s.client
        .rocket()
        .state::<AccountManager>()
        .unwrap()
        .db
        .run(|conn| {
            conn.execute_batch(
                "ALTER TABLE rsky_revoked_space_credential RENAME COLUMN jti TO broken",
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_ne!(status, Status::Ok, "{body}");
}

#[tokio::test]
async fn notify_credential_revoked_rejects_bad_requests() {
    use rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM;
    let s = setup().await;
    let author_keypair = actor_keypair(&s.client, AUTHOR_DID).await;
    let valid = mint_space_service_token(
        &author_keypair,
        AUTHOR_DID,
        AUTHOR_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();

    // No bearer token: the request is refused. (Which status it is refused
    // with is pinned by `notify_credential_revoked_without_a_token_is_unauthorized`.)
    let response = s
        .client
        .post(NOTIFY_CREDENTIAL_REVOKED)
        .header(ContentType::JSON)
        .body(json!({"space": s.space, "credentials": ["a"]}).to_string())
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);

    // not a space URI
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &valid,
        json!({"space": "not-a-space", "credentials": ["a"]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");

    // between 1 and 100 jtis
    let too_many: Vec<String> = (0..101).map(|n| format!("jti-{n}")).collect();
    for credentials in [json!([]), json!(too_many)] {
        let (status, body) = post_json(
            &s.client,
            NOTIFY_CREDENTIAL_REVOKED,
            &valid,
            json!({"space": s.space, "credentials": credentials}),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap_or_default()
                .contains("1 to 100"),
            "{body}"
        );
    }

    // a jti nobody would mint
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &valid,
        json!({"space": s.space, "credentials": ["a", "j".repeat(129)]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");

    // a token that is not a service JWT, or is for another method
    let wrong_lxm =
        mint_space_service_token(&author_keypair, AUTHOR_DID, AUTHOR_DID, NOTIFY_WRITE_LXM)
            .unwrap();
    for token in ["garbage", wrong_lxm.as_str()] {
        let (status, _) = post_json(
            &s.client,
            NOTIFY_CREDENTIAL_REVOKED,
            token,
            json!({"space": s.space, "credentials": ["a"]}),
        )
        .await;
        assert_ne!(status, Status::Ok);
    }

    // a validly signed token from someone other than the space's authority
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let not_authority = mint_space_service_token(
        &member_keypair,
        MEMBER_DID,
        AUTHOR_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &not_authority,
        json!({"space": s.space, "credentials": ["a"]}),
    )
    .await;
    assert_eq!(status, Status::Forbidden, "{body}");
    assert_eq!(body["error"], "Forbidden", "{body}");

    // none of the rejected requests recorded anything
    assert!(!credential_revoked(&s.client, &s.space, "a").await);
}

#[tokio::test]
async fn notify_credential_revoked_without_a_token_is_unauthorized() {
    let s = setup().await;
    let response = s
        .client
        .post(NOTIFY_CREDENTIAL_REVOKED)
        .header(ContentType::JSON)
        .body(json!({"space": s.space, "credentials": ["a"]}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "AuthenticationRequired", "{body}");
}

/// A repo CAR in the shape `getRepo` serves, over arbitrary `(path, block)`
/// entries. Its commit carries the index digest but no real signature:
/// `importRepo` takes the caller's own repo on the session's word, so only
/// the digest is checked.
async fn crafted_car(entries: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    use rsky_space::car::{cid_for_block, repo_car_bytes};
    let mut index = std::collections::BTreeMap::new();
    let mut blocks = std::collections::HashMap::new();
    let mut lthash = rsky_space::lthash::LtHash::new();
    for (path, bytes) in entries {
        let cid = cid_for_block(0x71, &bytes);
        lthash.add(&format!("{path}/{cid}"));
        index.insert(path.to_string(), cid);
        blocks.insert(cid, bytes);
    }
    let commit = rsky_space::types::SignedCommit {
        ver: 1,
        hash: serde_bytes::ByteBuf::from(lthash.hash().to_vec()),
        ikm: serde_bytes::ByteBuf::from(vec![0u8; 32]),
        sig: serde_bytes::ByteBuf::from(vec![0u8; 64]),
        mac: serde_bytes::ByteBuf::from(vec![0u8; 32]),
        rev: "3kcraftedrev".to_string(),
    };
    repo_car_bytes(&commit, &index, |cid| blocks.get(cid).cloned())
        .await
        .unwrap()
}

#[tokio::test]
async fn import_repo_rejects_malformed_car_records() {
    let s = setup().await;
    create_post(&s, "3kkept", "kept").await;
    let import = format!("/xrpc/com.atproto.space.importRepo?space={}", s.space);

    // The CAR is internally consistent, but its index names a record path
    // with no collection.
    let car = crafted_car(vec![("norkey", post_record("x"))]).await;
    let (status, body) = post_bytes(&s.client, &import, &s.author_token, car).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("bad record path"),
        "{body}"
    );

    // A record block whose CID matches but whose bytes are not DAG-CBOR is
    // refused. (Which status it is refused with is pinned by
    // `import_repo_answers_undecodable_car_records_as_a_client_error`.)
    let car = crafted_car(vec![(&format!("{COLLECTION}/3kbad"), vec![0xff])]).await;
    let (status, body) = post_bytes(&s.client, &import, &s.author_token, car).await;
    assert_ne!(status, Status::Ok, "{body}");
    // Neither import replaced what the host holds.
    assert_eq!(
        list_rkeys(&s.client, &s.space, AUTHOR_DID, &s.author_token).await,
        vec!["3kkept"]
    );
}

/// The STAR form of the same archive answers `InvalidRequest` ("bad record
/// bytes"); the CAR form maps the decode failure to `RuntimeError`, a 500 that
/// reads as a server fault and invites a migration tool to retry forever.
#[tokio::test]
async fn import_repo_answers_undecodable_car_records_as_a_client_error() {
    let s = setup().await;
    let import = format!("/xrpc/com.atproto.space.importRepo?space={}", s.space);
    let car = crafted_car(vec![(&format!("{COLLECTION}/3kbad"), vec![0xff])]).await;
    let (status, body) = post_bytes(&s.client, &import, &s.author_token, car).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRepoFile", "{body}");
}

#[tokio::test]
async fn space_methods_report_a_missing_actor_store() {
    use rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM;
    let s = setup().await;
    create_post(&s, "3kfirst", "hello").await;
    let get_repo = format!(
        "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
        s.space
    );
    let (_, star) = get_bytes(
        &s.client,
        &get_repo,
        &s.author_token,
        Some("application/vnd.dasl.star"),
    )
    .await;
    let export = format!("/xrpc/com.atproto.space.exportSpaceMeta?space={}", s.space);
    let (_, meta) = get_bytes(&s.client, &export, &s.author_token, None).await;
    let actor_store = s.client.rocket().state::<ActorStore>().unwrap();

    // The member's store is present on disk but cannot be opened. The
    // revocation addressed to it is recorded for the whole host, so it never
    // needs the store.
    actor_store.unlink(MEMBER_DID).await.unwrap();
    let location = actor_store.get_location(MEMBER_DID).unwrap();
    std::fs::create_dir_all(&location.directory).unwrap();
    std::fs::write(&location.db_location, b"").unwrap();
    let token = mint_space_service_token(
        &actor_keypair(&s.client, AUTHOR_DID).await,
        AUTHOR_DID,
        MEMBER_DID,
        NOTIFY_CREDENTIAL_REVOKED_LXM,
    )
    .unwrap();
    let (status, body) = post_json(
        &s.client,
        NOTIFY_CREDENTIAL_REVOKED,
        &token,
        json!({"space": s.space, "credentials": ["a"]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(credential_revoked(&s.client, &s.space, "a").await);

    // The authority's store is gone while its session is still valid.
    actor_store.unlink(AUTHOR_DID).await.unwrap();
    let (status, body) = get_json(&s.client, &export, &s.author_token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RepoNotFound", "{body}");
    for (path, archive) in [
        ("/xrpc/com.atproto.space.importSpaceMeta", meta),
        ("/xrpc/com.atproto.space.importRepo", star),
    ] {
        let (status, body) = post_bytes(&s.client, path, &s.author_token, archive).await;
        assert_eq!(status, Status::BadRequest, "{path}: {body}");
        assert_eq!(body["error"], "RepoNotFound", "{path}: {body}");
    }
}

/// An upload that ends before its declared `Content-Length` cannot be read.
/// The local client hands the server the whole body at once, so this speaks
/// HTTP to a served instance over the same data directory.
#[tokio::test]
async fn import_methods_refuse_an_upload_cut_short() {
    use rocket::tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (dir, client) = common::get_client().await;
    let token = create_active_account(&client, AUTHOR_DID, "spcshortupload").await;
    let port = common::serve_in(dir.path()).await;
    for path in [
        "/xrpc/com.atproto.space.importSpaceMeta",
        "/xrpc/com.atproto.space.importRepo",
    ] {
        let mut stream = rocket::tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Authorization: Bearer {token}\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: 4096\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        // More than the 512 bytes Rocket peeks at before routing, so the
        // short read surfaces inside the handler rather than in the peek.
        stream.write_all(&[0u8; 1024]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        let response = String::from_utf8_lossy(&response);
        assert!(!response.starts_with("HTTP/1.1 200"), "{path}: {response}");
    }
}

/// The deprecated `com.atproto.simplespace.*` methods stay served for clients
/// of that API, each forwarding to its successor: createSpace and updateSpace
/// translate the legacy `config` to a policy, and addMember / removeMember
/// manage the member list with full access.
#[tokio::test]
async fn legacy_simplespace_methods_forward_to_their_successors() {
    let s = setup().await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.createSpace",
        &s.author_token,
        json!({"type": SPACE_TYPE, "skey": "legacy", "config": {"policy": "member-list"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let legacy = body["uri"].as_str().unwrap().to_string();
    assert_eq!(
        legacy,
        format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/legacy")
    );
    let policy = || {
        let (s, legacy) = (&s, &legacy);
        async move {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.space.getSpace?space={legacy}"),
                &s.author_token,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            body["policy"].clone()
        }
    };
    assert_eq!(policy().await["publicRead"], false);

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.updateSpace",
        &s.author_token,
        json!({"space": legacy, "config": {"policy": "public"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(policy().await["publicRead"], true);

    // What an update leaves out stays as it was.
    let apps = json!(["https://app.example.com/client-metadata.json"]);
    let allow =
        json!({"$type": "com.atproto.simplespace.defs#appAccessAllowList", "allowed": apps});
    for config in [
        json!({"appAccess": allow}),
        json!({"policy": "member-list"}),
    ] {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.simplespace.updateSpace",
            &s.author_token,
            json!({"space": legacy, "config": config}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(policy().await["allowedApps"], apps);
    }
    assert_eq!(policy().await["publicRead"], false);
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.updateSpace",
        &s.author_token,
        json!({"space": legacy, "config": {"policy": "managing-app", "managingApp": "did:web:app"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");

    let members = || {
        let (s, legacy) = (&s, &legacy);
        async move {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.memberspace.listMembers?space={legacy}"),
                &s.author_token,
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
            body["members"].clone()
        }
    };
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.addMember",
        &s.author_token,
        json!({"space": legacy, "did": MEMBER_DID}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let listed = members().await;
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["did"], MEMBER_DID);
    assert_eq!(listed[0]["read"], true);
    assert_eq!(listed[0]["write"], true);

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.removeMember",
        &s.author_token,
        json!({"space": legacy, "did": MEMBER_DID}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(members().await, json!([]));

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.deleteSpace",
        &s.author_token,
        json!({"space": legacy}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.memberspace.listMembers?space={legacy}"),
        &s.author_token,
    )
    .await;
    assert_ne!(status, Status::Ok, "{body}");
}

/// The alpha's response MACs (spec §Requesting a MAC): a syncer names an
/// ephemeral P-256 key in `Atproto-Space-Want-Mac`, and the host answers
/// with `Atproto-Space-Mac` under the secret it shares with the author's
/// `#atproto_kem` key: getRecord the record MAC over the record's URI and
/// CID, getRepo a commit MAC.
#[tokio::test]
async fn responses_carry_an_alpha_mac_when_asked_with_want_mac() {
    use rsky_pds::space_mac::{
        build_record_uri, derive_shared_secret_syncer, encode_p256_did_key, parse_mac_from_header,
        MAC_HEADER_NAME, WANT_MAC_HEADER_NAME,
    };
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kalphamac", "alpha mac").await;
    let author_kem = s
        .client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .ensure_kem_key(AUTHOR_DID)
        .await
        .unwrap();
    let syncer = p256::SecretKey::random(&mut rand::thread_rng());
    let key_share = encode_p256_did_key(&syncer.public_key());
    let get = |path: String, mac_type: &'static str| {
        let (s, credential, key_share) = (&s, &credential, &key_share);
        async move {
            let mut request = s.client.get(path.clone()).header(Header::new(
                WANT_MAC_HEADER_NAME,
                format!("type=\"{mac_type}\", ver=1, key_share=\"{key_share}\""),
            ));
            for header in auth_headers(&s.client, "GET", &path, credential) {
                request = request.header(header);
            }
            let response = request.dispatch().await;
            assert_eq!(response.status(), Status::Ok, "{path}");
            let mac = response
                .headers()
                .get_one(MAC_HEADER_NAME)
                .map(str::to_string);
            (mac, response.into_bytes().await.unwrap_or_default())
        }
    };

    let (mac, body) = get(
        format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kalphamac",
            s.space
        ),
        "atproto-space-record",
    )
    .await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    let mac = parse_mac_from_header(&mac.expect("a record MAC")).unwrap();
    let secret = derive_shared_secret_syncer(&syncer, &author_kem.public_key()).unwrap();
    let cid: lexicon_cid::Cid = body["cid"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        mac,
        rsky_space::compute_response_record_mac(
            &secret,
            &build_record_uri(&s.space, AUTHOR_DID, COLLECTION, "3kalphamac"),
            &cid.to_bytes(),
        )
    );

    let (mac, _) = get(
        format!(
            "/xrpc/com.atproto.space.getRepo?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        "atproto-space-repo",
    )
    .await;
    parse_mac_from_header(&mac.expect("a commit MAC")).unwrap();
}

/// Beta MAC requests the host cannot answer are refused: two
/// `Accept-Signature` headers, a request with no MAC for the method's
/// profile, and a MAC for an author whose `#atproto_kem` key is gone.
#[tokio::test]
async fn unanswerable_beta_mac_requests_are_refused() {
    use rsky_space::mac::{format_mac_request, MacProfile};
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3knomac", "no mac").await;
    let actor_store = s.client.rocket().state::<ActorStore>().unwrap();
    let kem = actor_store.ensure_kem_key(AUTHOR_DID).await.unwrap();
    let key_share = rsky_space::kem::encapsulate(&rsky_pds::kem::kem_did_key(&kem).unwrap())
        .unwrap()
        .key_share;
    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3knomac",
        s.space
    );
    let get = |accept: Vec<String>| {
        let (s, credential, path) = (&s, &credential, &path);
        async move {
            let mut request = s.client.get(path.clone());
            for value in accept {
                request = request.header(Header::new("Accept-Signature", value));
            }
            for header in auth_headers(&s.client, "GET", path, credential) {
                request = request.header(header);
            }
            let response = request.dispatch().await;
            let status = response.status();
            (
                status,
                response.into_json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    let record = format_mac_request(MacProfile::Record, &key_share);

    let (status, body) = get(vec![record.clone(), record.clone()]).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidSpaceMac", "{body}");

    let (status, body) = get(vec![format_mac_request(MacProfile::Commit, &key_share)]).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidSpaceMac", "{body}");

    let location = actor_store.get_location(AUTHOR_DID).unwrap();
    tokio::fs::remove_file(&location.kem_key_location)
        .await
        .unwrap();
    let (status, body) = get(vec![record]).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidSpaceMac", "{body}");
}

/// Everywhere else on this branch a space method answers in the form the
/// caller addressed it in, which is what keeps rsky-daemon 0.10.x, Acorn and
/// Bulleted working. `getLatestCommit` and `listRepoOps` do not: both answer
/// the beta's unsigned commit (`repo`, `space`, `rev`, `data`) whatever the
/// caller used, so an alpha client — the daemon among them — cannot parse the
/// response and cannot sync at all.
#[tokio::test]
async fn the_commit_answers_in_the_caller_s_form() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kform", "hello").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    for (form, space) in [("alpha", s.space.clone()), ("beta", beta)] {
        for nsid in ["getLatestCommit", "listRepoOps"] {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.space.{nsid}?space={space}&repo={AUTHOR_DID}"),
                &credential,
            )
            .await;
            assert_eq!(status, Status::Ok, "{form} {nsid}: {body}");
            let commit = &body["commit"];
            assert!(!commit.is_null(), "{form} {nsid}: no commit: {body}");
            if form == "alpha" {
                assert!(
                    commit["sig"].is_object() && commit["mac"].is_object(),
                    "{form} {nsid} must answer the alpha's signed commit: {commit}"
                );
            } else {
                assert!(
                    commit["data"].is_object() && commit["space"].is_string(),
                    "{form} {nsid} must answer the beta's commit: {commit}"
                );
            }
        }
    }
}

/// A client acts on the error names a lexicon declares, so a handler that
/// invents its own leaves it unable to tell one failure from another.
/// `getRecord` declares `InvalidSpaceMac`, `importRepo` declares
/// `InvalidRepoFile`, and `importSpaceMeta` declares `InvalidSpaceMeta`.
#[tokio::test]
async fn space_errors_use_the_names_their_lexicons_declare() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3knames", "hello").await;

    // A malformed Accept-Signature is a bad MAC request.
    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3knames",
        s.space
    );
    let mut request = s
        .client
        .get(&path)
        .header(Header::new("accept-signature", "not a structured field ,,"));
    for header in auth_headers(&s.client, "GET", &path, &credential) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: Value = response.into_json().await.unwrap_or(Value::Null);
    assert_eq!(body["error"], "InvalidSpaceMac", "{body}");

    // A body that is not a repo archive.
    let (status, body) = post_bytes(
        &s.client,
        &format!("/xrpc/com.atproto.space.importRepo?space={}", s.space),
        &s.author_token,
        b"not an archive at all".to_vec(),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRepoFile", "{body}");

    // A body that is not a space meta archive.
    let (status, body) = post_bytes(
        &s.client,
        "/xrpc/com.atproto.space.importSpaceMeta",
        &s.author_token,
        b"not an archive at all".to_vec(),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidSpaceMeta", "{body}");
}

/// Refusals on the member list and the writer set:
/// - only the authority reads the member list;
/// - the alpha's removeMember names a DID that is not a member;
/// - a write notice from a member without write access is Forbidden, and
///   leaves the writer set alone.
#[tokio::test]
async fn member_list_and_write_notice_refusals() {
    use rsky_common::tid::TID;
    const LXM: &str = "com.atproto.space.notifyRepoUpdate";
    let s = setup().await;
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::BadRequest);
    assert_eq!(body["error"], "NotAuthorized", "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.removeMember",
        &s.author_token,
        json!({"space": s.space, "did": "did:plc:neveramemberaaaaaaaaaaa"}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "MemberNotFound", "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.author_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": false}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let token = mint_space_service_token(&member_keypair, MEMBER_DID, AUTHOR_DID, LXM).unwrap();
    let rev = TID::from_time(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as usize,
        0,
    )
    .to_string();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.notifyRepoUpdate",
        &token,
        json!({
            "space": format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main"),
            "repo": MEMBER_DID,
            "repoRev": rev,
            "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
        }),
    )
    .await;
    assert_eq!(status, Status::Forbidden, "{body}");
}

/// A write by an account on the authority's host joins the space's writer
/// set only when the policy admits it: not into the authority's personal
/// space, and not into a space the authority never created.
#[tokio::test]
async fn a_local_write_the_policy_does_not_admit_is_not_tracked() {
    let s = setup().await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "mine", "policy": {"$type": "com.atproto.personalspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let actor_store = s.client.rocket().state::<ActorStore>().unwrap();
    let authority = actor_store
        .read(
            AUTHOR_DID.to_string(),
            s.client
                .rocket()
                .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                .unwrap()
                .blobstore(AUTHOR_DID.to_string()),
        )
        .await
        .unwrap();
    for skey in ["mine", "nevercreated"] {
        let space = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/{skey}");
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.createRecord",
            &s.member_token,
            json!({"space": space, "repo": MEMBER_DID, "collection": COLLECTION, "rkey": "3kuninvited", "record": {"text": "uninvited"}}),
        )
        .await;
        // The member's own host keeps its repo; whether it is tracked is
        // the authority's call.
        assert_eq!(status, Status::Ok, "{skey}: {body}");
        actor_store.background_queue.process_all().await;
        let writers = authority
            .space
            .list_writers(&space, 100, None)
            .await
            .unwrap();
        assert!(
            writers.iter().all(|w| w.did != MEMBER_DID),
            "{skey}: {writers:?}"
        );
    }
}

/// Space repo sync names an unavailable account as public sync does
/// (0016 beta, §Takedowns): a taken-down writer's repo answers
/// `RepoTakendown`, not `RepoNotFound`, until it is reinstated. A suspended
/// authority's spaces answer `authorizeSpaceSync` and `listWriters` with
/// `RepoDeactivated` (§Deactivation & deletion), while credentials already
/// issued still read members' repos.
#[tokio::test]
async fn space_sync_names_a_taken_down_or_deactivated_account() {
    use rsky_lexicon::com::atproto::admin::StatusAttr;
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.member_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION, "rkey": "3kmemberpost", "record": {"text": "member"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let account_manager = s.client.rocket().state::<AccountManager>().unwrap();
    let get_record = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={MEMBER_DID}&collection={COLLECTION}&rkey=3kmemberpost",
        s.space
    );
    let latest = format!(
        "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={MEMBER_DID}",
        s.space
    );

    account_manager
        .takedown_account(
            MEMBER_DID,
            StatusAttr {
                applied: true,
                r#ref: Some("test-takedown".to_string()),
            },
        )
        .await
        .unwrap();
    for path in [&get_record, &latest] {
        let (status, body) = get_json(&s.client, path, &credential).await;
        assert_eq!(status, Status::BadRequest, "{path}: {body}");
        assert_eq!(body["error"], "RepoTakendown", "{path}: {body}");
    }
    account_manager
        .takedown_account(
            MEMBER_DID,
            StatusAttr {
                applied: false,
                r#ref: None,
            },
        )
        .await
        .unwrap();
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");

    // The credentials of an account that is not active are checked with the
    // key its document names, which is still this host's.
    let signing_key = actor_keypair(&s.client, AUTHOR_DID).await.public_key();
    common::set_signing_key_of(AUTHOR_DID, encode_did_key(&signing_key));
    account_manager
        .deactivate_account(AUTHOR_DID, None)
        .await
        .unwrap();
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    for method in ["listWriters", "listRepos"] {
        let path = format!("/xrpc/com.atproto.space.{method}?space={beta}");
        let (status, body) = get_json(&s.client, &path, &credential).await;
        assert_eq!(status, Status::BadRequest, "{method}: {body}");
        assert_eq!(body["error"], "RepoDeactivated", "{method}: {body}");
    }
    for method in ["authorizeSpaceSync", "getSpaceCredential"] {
        let path = format!("/xrpc/com.atproto.space.{method}");
        let asked = json!({"space": beta, "credentialKey": p256_did_key(0x41)});
        let (status, body) = post_unauthenticated(&s.client, &path, asked).await;
        assert_eq!(status, Status::BadRequest, "{method}: {body}");
        assert_eq!(body["error"], "RepoDeactivated", "{method}: {body}");
    }
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.registerNotify",
        &credential,
        json!({"space": beta, "service": "did:web:syncer.example.com"}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RepoDeactivated", "{body}");
    // Members' repos are unaffected, and the credential already issued still
    // reads them.
    let (status, body) = get_json(&s.client, &get_record, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");
}

/// The 0016 beta's listSpaces entry is a `spaceView`: the space as a
/// `space-ref` (`at:space/`), the caller's repo in it (`repoRev`, `data`)
/// when it has one, and the space's `spaceRev` when the caller is its
/// authority. The alpha's `uri`, `isOwner`, `isMember` and `createdAt` stay
/// beside them for the clients that read those.
#[tokio::test]
async fn list_spaces_answers_the_beta_space_view() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kviewpost", "view").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let entry = |token: String| {
        let (s, beta) = (&s, &beta);
        async move {
            let (status, body) =
                get_json(&s.client, "/xrpc/com.atproto.space.listSpaces", &token).await;
            assert_eq!(status, Status::Ok, "{body}");
            body["spaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["space"] == beta.as_str())
                .unwrap_or_else(|| panic!("no entry for {beta}: {body}"))
                .clone()
        }
    };

    // The beta form, since this compares against listSpaces' beta space view:
    // an alpha-form request answers the alpha's signed commit, which carries
    // no `data`.
    let (status, latest) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getLatestCommit?space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main&repo={AUTHOR_DID}"
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{latest}");
    let authority = entry(s.author_token.clone()).await;
    assert_eq!(authority["uri"], s.space.as_str(), "{authority}");
    assert_eq!(authority["isOwner"], true, "{authority}");
    assert_eq!(authority["repoRev"], latest["commit"]["rev"], "{authority}");
    assert_eq!(authority["data"], latest["commit"]["data"], "{authority}");
    assert!(authority["spaceRev"].is_string(), "{authority}");

    // An enrolled member who has not written: no repo, and not the authority.
    let member = entry(s.member_token.clone()).await;
    assert_eq!(member["isOwner"], false, "{member}");
    for absent in ["repoRev", "data", "spaceRev"] {
        assert!(member.get(absent).is_none(), "{absent}: {member}");
    }
}

/// Every listRepoOps page carries the repo's current commit (0016 beta,
/// §Incremental sync: "Every oplog response must include the member's
/// current commit"; the lexicon makes it required), and so a MAC when one
/// is asked for, not only the last page. The syncer still compares hashes
/// only after the page without a cursor.
#[tokio::test]
async fn every_list_repo_ops_page_carries_the_commit() {
    use rsky_space::mac::{format_mac_request, verify_commit_mac, MacProfile, ResponseHeaders};
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kpageone", "one").await;
    create_post(&s, "3kpagetwo", "two").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let kem = s
        .client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .ensure_kem_key(AUTHOR_DID)
        .await
        .unwrap();
    let author_kem_key = rsky_pds::kem::kem_did_key(&kem).unwrap();
    let sent = rsky_space::kem::encapsulate(&author_kem_key).unwrap();

    let (status, headers, body) = get_with_accept_signature(
        &s.client,
        &format!("/xrpc/com.atproto.space.listRepoOps?space={beta}&repo={AUTHOR_DID}&limit=1"),
        &credential,
        &format_mac_request(MacProfile::Commit, &sent.key_share),
    )
    .await;
    assert_eq!(status, Status::Ok);
    let first: Value = serde_json::from_slice(&body).unwrap();
    assert!(first["cursor"].is_string(), "{first}");
    assert!(
        first["commit"].is_object(),
        "the first page carries the commit: {first}"
    );
    verify_commit_mac(
        &commit_fields(&first["commit"]),
        &sent.key_share,
        &sent.shared_secret,
        ResponseHeaders {
            covered: headers.get("atproto-space-commit").map(String::as_str),
            signature_input: headers.get("signature-input").map(String::as_str),
            signature: headers.get("signature").map(String::as_str),
        },
    )
    .unwrap();

    // The last page carries the same commit.
    let cursor = first["cursor"].as_str().unwrap();
    let (status, last) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={beta}&repo={AUTHOR_DID}&limit=100&cursor={cursor}"
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{last}");
    assert!(last.get("cursor").is_none(), "{last}");
    assert_eq!(last["commit"], first["commit"]);
}

/// An alpha syncer takes the first page that carries a commit for the last
/// one, so no page before that carries one.
#[tokio::test]
async fn only_the_last_alpha_list_repo_ops_page_carries_the_commit() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let rkeys = ["3kone", "3ktwo", "3kthree"];
    for rkey in rkeys {
        create_post(&s, rkey, rkey).await;
    }
    let (mut cursor, mut read) = (String::new(), Vec::new());
    loop {
        let path = format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}&limit=1{cursor}",
            s.space
        );
        let (status, page) = get_json(&s.client, &path, &credential).await;
        assert_eq!(status, Status::Ok, "{page}");
        assert_eq!(page["ops"].as_array().unwrap().len(), 1, "{page}");
        assert_eq!(page["ops"][0]["value"]["text"], page["ops"][0]["rkey"]);
        read.push(page["ops"][0]["rkey"].clone());
        match page.get("cursor") {
            Some(next) => {
                assert!(page.get("commit").is_none(), "{page}");
                cursor = format!("&cursor={}", next.as_str().unwrap());
            }
            None => {
                assert!(page["commit"]["sig"].is_object(), "{page}");
                break;
            }
        }
    }
    assert_eq!(read, rkeys);
}

/// A syncer built before the alpha refuses a page with a row that has no
/// `rev`, so a writer whose revision is not known has an empty one.
#[tokio::test]
async fn list_repos_names_the_revision_of_every_writer() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let actor_store = s.client.rocket().state::<ActorStore>().unwrap();
    let space_id = rsky_space::space_id::SpaceId::parse(&s.space).unwrap();
    actor_store
        .transact_space(AUTHOR_DID)
        .await
        .unwrap()
        .space
        .upsert_writer(&space_id.uri(), MEMBER_DID, "", None)
        .await
        .unwrap();
    let path = format!("/xrpc/com.atproto.space.listRepos?space={}", s.space);
    let (status, body) = get_json(&s.client, &path, &credential).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["repos"][0]["did"], MEMBER_DID, "{body}");
    assert_eq!(body["repos"][0]["rev"], "", "{body}");
}

/// A blob goes out with what its upload recorded about it, and as a download:
/// a browser neither renders it nor guesses at its type.
#[tokio::test]
async fn a_space_blob_is_served_as_a_download() {
    let s = setup().await;
    let bytes = image(91);
    let blob = upload_image(&s.client, &s.author_token, bytes.clone()).await;
    let cid = blob["ref"]["$link"].as_str().unwrap();
    let record = json!({"text": "with a photo", "photo": blob});
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "record": record}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let path = format!(
        "/xrpc/com.atproto.space.getBlob?space={}&repo={AUTHOR_DID}&cid={cid}",
        s.space
    );
    let mut request = s.client.get(&path);
    for header in auth_headers(&s.client, "GET", &path, &s.author_token) {
        request = request.header(header);
    }
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let disposition = format!("attachment; filename=\"{cid}\"");
    for (name, value) in [
        ("content-type", "image/png"),
        ("content-security-policy", "default-src 'none'; sandbox"),
        ("x-content-type-options", "nosniff"),
        ("content-disposition", disposition.as_str()),
    ] {
        assert_eq!(response.headers().get_one(name), Some(value), "{name}");
    }
    assert_eq!(response.body().preset_size(), Some(bytes.len()));
    assert_eq!(response.into_bytes().await.unwrap(), bytes);
}

/// A space record is encoded in the atproto data model, as a public record
/// is: `{"$link": cid}` is a CID and `{"$bytes": base64}` is a byte string in
/// its DAG-CBOR, so its CID is the one every other implementation computes.
/// Reading it back gives the same JSON. The records and their CIDs are the
/// happyproto/conformance suite's `fixtures/records/typed.json`, with the
/// CIDs its own DRISL encoder computed.
#[tokio::test]
async fn space_records_with_links_and_bytes_are_encoded_in_the_data_model() {
    const NOTE: &str = "com.example.conformance.note";
    let s = setup().await;
    let credential = mint_credential(&s).await;
    for (rkey, record, cid) in [
        (
            "3klink",
            json!({"$type": NOTE, "ref": {"$link": "bafyreigbtj4x7ip5legnfznufuopl4sg4knzc2cof6duas4b3q2fy6swua"}}),
            "bafyreibaqc4536cejdtbwogej27ac6hxwtv5i4r4ausdvsnq7wk6y2kkpy",
        ),
        (
            "3kbytes",
            json!({"$type": NOTE, "b": {"$bytes": "AAECAwQFBgcICQ"}}),
            "bafyreih7l4pqycjqw6dgo5za2ahfom47knijygwzrox3xdrqvxqcdv5icm",
        ),
    ] {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.createRecord",
            &s.author_token,
            json!({"space": s.space, "repo": AUTHOR_DID, "collection": NOTE, "rkey": rkey, "record": record}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["cid"], cid, "{rkey}: {body}");
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={NOTE}&rkey={rkey}",
                s.space
            ),
            &credential,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["cid"], cid, "{rkey}: {body}");
        assert_eq!(body["value"], record, "{rkey}: {body}");
    }
}

/// A request that writes nothing makes no revision, so syncers hear of none:
/// an empty batch (reference `applyWrites.ts`, "Null for an empty batch"), and
/// clearing a repo that holds no records (`records.test.ts`, "is a no-op on an
/// empty or unwritten repo").
#[tokio::test]
async fn a_request_that_writes_nothing_makes_no_revision() {
    let s = setup().await;
    let target = || json!({"space": s.space, "repo": AUTHOR_DID});
    let latest = || async {
        let commit = format!(
            "/xrpc/com.atproto.space.getLatestCommit?space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main&repo={AUTHOR_DID}"
        );
        let (status, body) = get_json(&s.client, &commit, &s.author_token).await;
        assert_eq!(status, Status::Ok, "{body}");
        body
    };
    create_post(&s, "3knothing", "one").await;
    let written = latest().await;
    let mut empty_batch = target();
    empty_batch["writes"] = json!([]);
    let apply_writes = "/xrpc/com.atproto.space.applyWrites";
    let (status, body) = post_json(&s.client, apply_writes, &s.author_token, empty_batch).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body, json!({"results": []}));
    assert_eq!(latest().await, written);

    let mut cleared = Vec::new();
    for _ in 0..2 {
        let clear_records = "/xrpc/com.atproto.space.clearRecords";
        let (status, body) = post_json(&s.client, clear_records, &s.author_token, target()).await;
        assert_eq!(status, Status::Ok, "{body}");
        cleared.push(latest().await);
    }
    assert_ne!(cleared[0], written);
    assert_eq!(cleared[1], cleared[0]);
}

/// listRepoOps entries carry `cid` and `prev` even when they are null: the
/// lexicon's `opEntry` requires both, nullable (0016 beta). A create has
/// `"prev": null`, a delete `"cid": null`. Caught by the happyproto/
/// conformance suite's oplog.entry-shape.
#[tokio::test]
async fn list_repo_ops_entries_carry_null_cid_and_prev() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kopa", "a").await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kopa"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let ops = body["ops"].as_array().unwrap();
    assert_eq!(ops.len(), 2, "{body}");
    for op in ops {
        let mut keys: Vec<&str> = op
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|key| *key != "value")
            .collect();
        keys.sort();
        assert_eq!(keys, ["cid", "collection", "prev", "rev", "rkey"], "{op}");
    }
    assert!(
        ops[0]["cid"].is_string() && ops[0]["prev"].is_null(),
        "{}",
        ops[0]
    );
    assert!(
        ops[1]["cid"].is_null() && ops[1]["prev"].is_string(),
        "{}",
        ops[1]
    );
}

/// Space applyWrites takes its writes in the lexicon's shape, a closed
/// union tagged by `$type` (`com.atproto.space.applyWrites#create`,
/// `#update`, `#delete`), beside the `action` field rsky took before.
/// Caught by the happyproto/conformance suite's records.apply-writes-atomic,
/// which was refused "Request input could not be read".
#[tokio::test]
async fn apply_writes_takes_the_lexicon_s_type_tagged_writes() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    create_post(&s, "3kold", "old").await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "writes": [
            {"$type": "com.atproto.space.applyWrites#create", "collection": COLLECTION, "rkey": "3knew", "value": {"text": "new"}},
            {"$type": "com.atproto.space.applyWrites#create", "collection": COLLECTION, "value": {"text": "auto"}},
            {"$type": "com.atproto.space.applyWrites#update", "collection": COLLECTION, "rkey": "3kold", "value": {"text": "updated"}},
            {"$type": "com.atproto.space.applyWrites#delete", "collection": COLLECTION, "rkey": "3knew"},
        ]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let results = body["results"].as_array().unwrap();
    let types: Vec<&str> = results
        .iter()
        .map(|r| r["$type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "com.atproto.space.applyWrites#createResult",
            "com.atproto.space.applyWrites#createResult",
            "com.atproto.space.applyWrites#updateResult",
            "com.atproto.space.applyWrites#deleteResult",
        ],
        "{body}"
    );
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&collection={COLLECTION}",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let mut texts: Vec<&str> = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["value"]["text"].as_str().unwrap())
        .collect();
    texts.sort();
    assert_eq!(texts, ["auto", "updated"], "{body}");

    // A $type outside the union is refused.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "writes": [
            {"$type": "com.atproto.repo.applyWrites#create", "collection": COLLECTION, "value": {"text": "x"}},
        ]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
}

/// Deleting a space deletes the authority's own repo in it, along with all
/// of its records (0016 beta, §Space deletion), keeping only the empty,
/// flagged row as the record of the deletion. A member's records are the
/// member's own data and stay; they just become unreadable to anyone else.
#[tokio::test]
async fn delete_space_deletes_the_authority_s_own_repo_and_keeps_members_records() {
    let s = setup().await;
    create_post(&s, "3kauthorpost", "author").await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.member_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION, "rkey": "3kmemberpost", "record": {"text": "member"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    s.client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .background_queue
        .process_all()
        .await;

    let store = |did: &'static str| {
        let client = &s.client;
        async move {
            client
                .rocket()
                .state::<ActorStore>()
                .unwrap()
                .read(
                    did.to_string(),
                    client
                        .rocket()
                        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                        .unwrap()
                        .blobstore(did.to_string()),
                )
                .await
                .unwrap()
        }
    };
    let authority = store(AUTHOR_DID).await;
    assert!(
        authority
            .space
            .list_records(&s.space, None, 10, None, true)
            .await
            .unwrap()
            .records
            .is_empty(),
        "the authority's records are deleted"
    );
    // The repo's row stays as the record of the deletion, empty, so reads
    // answer SpaceDeleted.
    let state = authority.space.repo_state(&s.space).await.unwrap().unwrap();
    assert!(state.deleted, "the authority's repo is deleted");
    assert_eq!(state.hash(), rsky_space::lthash::LtHash::new().hash());
    let member = store(MEMBER_DID).await;
    let kept = member.space.list_records(&s.space, None, 10, None, true);
    let kept = kept.await.unwrap().records;
    assert_eq!(kept.len(), 1, "the member's records stay");
}

/// Using spaces does not publish an account's `#atproto_kem` key. A new
/// account has it in its genesis operation; an account from before KEM keys
/// gets it from the operator-run publisher (`PDS_SPACES_MIGRATION`), which
/// also sequences `#identity`, not as a side effect of its first space write.
#[tokio::test]
async fn using_spaces_does_not_publish_the_kem_key() {
    let s = setup().await;
    let actor_store = s.client.rocket().state::<ActorStore>().unwrap();
    // As an account from before KEM keys: no key, nothing published.
    let location = actor_store.get_location(AUTHOR_DID).unwrap();
    for file in [&location.kem_key_location, &location.kem_published_location] {
        let _ = tokio::fs::remove_file(file).await;
    }
    assert!(actor_store
        .kem_published(AUTHOR_DID)
        .await
        .unwrap()
        .is_none());

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": "afterkem", "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    create_post(&s, "3kafterkem", "a write").await;

    assert!(
        actor_store
            .kem_published(AUTHOR_DID)
            .await
            .unwrap()
            .is_none(),
        "space use published the KEM key"
    );
    assert!(
        actor_store.kem_key(AUTHOR_DID).await.unwrap().is_none(),
        "space use made a KEM key"
    );
}

/// Deleting a space leaves a member's records with the member (0016 beta,
/// §Space deletion): readable by the member's own account and no one else's.
/// A credential issued before the deletion reads nothing afterwards.
#[tokio::test]
async fn a_deleted_space_leaves_a_member_s_records_readable_to_the_member_only() {
    let s = setup().await;
    let credential = mint_credential(&s).await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.member_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION,
               "rkey": "3kmemberpost", "record": {"text": "member"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let read = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={MEMBER_DID}&collection={COLLECTION}&rkey=3kmemberpost",
        s.space
    );
    let (status, body) = get_json(&s.client, &read, &credential).await;
    assert_eq!(status, Status::Ok, "before the deletion: {body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = get_json(&s.client, &read, &s.member_token).await;
    assert_eq!(status, Status::Ok, "the member's own read: {body}");
    assert_eq!(body["value"]["text"], "member");
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={MEMBER_DID}&collection={COLLECTION}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "the member's own list: {body}");
    assert_eq!(body["records"].as_array().unwrap().len(), 1, "{body}");
    let (status, body) = get_json(&s.client, &read, &credential).await;
    assert_ne!(
        status,
        Status::Ok,
        "a credential still read the member's record: {body}"
    );
}

/// What the data model cannot hold is refused, as is a request to check a
/// record against its Lexicon, and a write to a collection the PDS manages,
/// whoever's repo it is to.
#[tokio::test]
async fn space_records_the_pds_cannot_take_are_refused() {
    let s = setup().await;
    let refused = |collection: &'static str, record: Value, validate: Option<bool>| {
        let body = json!({"space": s.space, "repo": MEMBER_DID, "collection": collection,
                          "rkey": "3krefused", "validate": validate, "record": record});
        let (client, token) = (&s.client, &s.member_token);
        async move {
            let path = "/xrpc/com.atproto.space.createRecord";
            let (status, answer) = post_json(client, path, token, body.clone()).await;
            assert_eq!(status, Status::BadRequest, "{body}: {answer}");
            assert_eq!(answer["error"], "InvalidRequest", "{body}: {answer}");
            answer["message"].as_str().unwrap().to_string()
        }
    };
    for number in [
        json!(4.5),
        json!(1.0),
        json!(1_u64 << 53),
        json!(-(1_i64 << 53)),
    ] {
        let record = json!({"nested": [{"score": number}]});
        let message = refused(COLLECTION, record, None).await;
        assert!(message.contains("not an integer"), "{message}");
    }
    assert_eq!(
        refused(COLLECTION, json!({"text": "a"}), Some(true)).await,
        format!("Unknown lexicon type: {COLLECTION}")
    );
    for collection in ["com.atproto.memberspace.member", "com.atproto.space.policy"] {
        let message = refused(collection, json!({"read": true}), None).await;
        assert!(message.contains("managed by"), "{message}");
    }
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.member_token,
        json!({"space": s.space, "repo": MEMBER_DID, "collection": COLLECTION,
               "rkey": "3ktaken", "record": {"largest": (1_i64 << 53) - 1}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

/// Deleting a record that is not there changes nothing and is no error,
/// unless the caller names the version it means to delete.
#[tokio::test]
async fn deleting_a_space_record_twice_is_no_error() {
    let s = setup().await;
    create_post(&s, "3ktwice", "a").await;
    let delete = |swap: Option<&'static str>| {
        let body = json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION,
                          "rkey": "3ktwice", "swapRecord": swap});
        let (client, token) = (&s.client, &s.author_token);
        async move { post_json(client, "/xrpc/com.atproto.space.deleteRecord", token, body).await }
    };
    let head_rev = || async {
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
                s.space
            ),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        body["commit"]["rev"].as_str().unwrap().to_string()
    };
    let before = head_rev().await;
    let (status, first) = delete(None).await;
    assert_eq!(status, Status::Ok, "{first}");
    // `deleteRecord` answers the empty object its lexicon declares, so the
    // commit it made is read from `getLatestCommit`.
    let after_first = head_rev().await;
    assert_ne!(after_first, before, "the first delete made no commit");
    let (status, second) = delete(None).await;
    assert_eq!(status, Status::Ok, "{second}");
    assert_eq!(
        head_rev().await,
        after_first,
        "deleting an absent record moved the head"
    );
    let swap = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a";
    let (status, body) = delete(Some(swap)).await;
    assert_ne!(status, Status::Ok, "{body}");
}

#[tokio::test]
async fn an_admin_reads_a_blobs_takedown_status() {
    let s = setup().await;
    let blob = upload_image(&s.client, &s.author_token, image(1)).await;
    let cid = blob["ref"]["$link"].as_str().unwrap();
    let path = format!("/xrpc/com.atproto.admin.getSubjectStatus?did={AUTHOR_DID}&blob={cid}");
    let admin = vec![("authorization", common::get_admin_token())];
    let (status, body) = get_with_headers(&s.client, &path, admin).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["subject"]["cid"], cid, "{body}");
    assert_eq!(body["takedown"]["applied"], false, "{body}");
}

/// The admin methods act on public records: one of a space is not taken
/// down on its own, and is reported as standing.
#[tokio::test]
async fn a_space_record_is_not_taken_down() {
    let s = setup().await;
    create_post(&s, "3kstands", "a").await;
    let uri = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main/{AUTHOR_DID}/{COLLECTION}/3kstands");
    let status_of = |uri: String| {
        let path = format!("/xrpc/com.atproto.admin.getSubjectStatus?uri={uri}");
        let admin = vec![("authorization", common::get_admin_token())];
        let client = &s.client;
        async move { get_with_headers(client, &path, admin).await }
    };
    let (status, body) = status_of(uri.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["takedown"], json!({"applied": false}), "{body}");
    assert_eq!(body["subject"]["uri"], uri, "{body}");
    let cid = body["subject"]["cid"].as_str().unwrap().to_string();
    let (status, _) = status_of(format!("{uri}absent")).await;
    assert_ne!(status, Status::Ok);

    let response = s
        .client
        .post("/xrpc/com.atproto.admin.updateSubjectStatus")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", common::get_admin_token()))
        .body(
            json!({
                "subject": {"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid},
                "takedown": {"applied": true},
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["message"], "Space records cannot be taken down");
}

/// A space record gets the checks a public record gets (`prepare_create`):
/// one without `$type` is given its collection's, and one whose `$type` names
/// another collection is refused, in createRecord, putRecord and applyWrites. The reference PDS runs space records through
/// the same `prepareCreate` / `prepareUpdate` as public ones, with the
/// request's `validate`.
#[tokio::test]
async fn space_records_are_checked_as_public_records_are() {
    const OTHER: &str = "com.example.other";
    let s = setup().await;
    let credential = mint_credential(&s).await;

    create_post(&s, "3kuntyped", "a").await;
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kuntyped",
            s.space
        ),
        &credential,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["value"]["$type"], COLLECTION, "{body}");

    let mistyped = json!({"$type": OTHER, "text": "a"});
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kmistyped", "record": mistyped}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(
        body["message"],
        format!("Invalid $type: expected {COLLECTION}, got {OTHER}"),
        "{body}"
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kmistyped", "validate": false, "record": mistyped}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kuntyped", "record": mistyped}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(
        body["message"],
        format!("Invalid $type: expected {COLLECTION}, got {OTHER}"),
        "{body}"
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "writes": [
            {"action": "create", "collection": COLLECTION, "rkey": "3kbatched", "value": mistyped}
        ]}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(
        body["message"],
        format!("Invalid $type: expected {COLLECTION}, got {OTHER}"),
        "{body}"
    );

    // a record that is not an object, and one whose $type is not a string,
    // are refused; the public path refuses the latter in assert_valid_record
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3knotobject", "record": "not an object"}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["message"], "record must be an object", "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kbadtype", "record": {"$type": 1, "text": "a"}}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["message"], "No $type provided", "{body}");
}

/// A space record is capped as a public record is: the request body is JSON
/// under Rocket's 1 MiB limit (the reference: `jsonLimit: 1_000_000`), which
/// also keeps every record within a STAR archive's 1 MiB value limit, so
/// `getRepo` can always export what was written.
#[tokio::test]
async fn a_space_record_over_one_mebibyte_is_refused() {
    let s = setup().await;
    let (status, _) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION, "rkey": "3kbig", "record": {"text": "a".repeat(1_100_000)}}),
    )
    .await;
    assert_eq!(status, Status::PayloadTooLarge);
}

/// A cursor this host's own paging could never have produced is refused, not
/// quietly dropped.
///
/// `listRecords` answers a `collection/rkey` cursor, and the reader takes one
/// apart with `split_once('/')`. A cursor without a `/` yields `None` there,
/// so the request is served as though no cursor had been sent at all: the
/// client asks to continue and is handed the **first page** instead. Nothing
/// tells it, so it re-processes what it already has, or loops.
///
/// The lexicon declares `InvalidCursor` for this, and the reference refuses a
/// malformed cursor in four places — `actor-store/space/reader.ts:79`, `:159`
/// and `:336`, and `api/com/atproto/space/listRepoOps.ts:94`.
#[tokio::test]
async fn a_cursor_that_is_not_a_cursor_is_refused() {
    let s = setup().await;
    create_post(&s, "3ka", "first").await;
    create_post(&s, "3kb", "second").await;

    // What a real cursor does, so the refusal below cannot be confused with
    // paging being broken generally.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&limit=1",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let real_cursor = body["cursor"].as_str().expect("a cursor").to_string();
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&limit=1&cursor={real_cursor}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["records"][0]["rkey"], "3kb", "{body}");

    // And what a malformed one must do. Answering 200 with the first page is
    // the bug: the caller cannot tell it was ignored.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&limit=1&cursor=notacursor",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "a malformed cursor was accepted and answered {body}"
    );
    assert_eq!(body["error"], "InvalidCursor", "{body}");
}

/// The wire names for two refusals the lexicons declare.
///
/// A client acts on the declared name, so a name we invent is a name it
/// cannot handle. Both of these were found by sweeping every error name the
/// vendored space lexicons declare against what this code emits.
///
/// - `applyWrites` declares `RecordAlreadyExists`; we answered `RecordExists`.
///   The reference throws `RecordAlreadyExists`
///   (`actor-store/space/transactor.ts:553`).
/// - `authorizeSpaceSync` declares `InvalidDelegationToken`; we answered a
///   generic `InvalidRequest`. The reference throws it at
///   `api/com/atproto/space/authorizeSpaceSync.ts:59`.
#[tokio::test]
async fn refusals_carry_the_names_the_lexicons_declare() {
    let s = setup().await;
    create_post(&s, "3kdup", "first").await;

    // Creating a record that is already there.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kdup", "record": {"text": "again"}}),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "a duplicate create was accepted: {body}"
    );
    assert_eq!(body["error"], "RecordAlreadyExists", "{body}");

    // Exchanging a delegation token that is not one. The answer does not tell
    // whether there is such a space.
    let absent = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/absent");
    for space in [&s.space, &absent] {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            &s.author_token,
            json!({"space": space, "credentialKey": p256_did_key(0x44),
                   "delegationToken": "not.a.token"}),
        )
        .await;
        assert_eq!(status, Status::BadRequest, "{space}: {body}");
        assert_eq!(body["error"], "InvalidDelegationToken", "{space}: {body}");
    }
}

/// The other three reads that declare `InvalidCursor`.
///
/// `listRecords` was the first found and is covered above. The lexicons
/// declare the same error for `listRepoOps`, `listSpaces` and
/// `listMembers`, and each handled a bad cursor differently:
///
/// - `listRepoOps` refused one, but called it `InvalidRequest`.
/// - `listSpaces` and `listMembers` compare the cursor with SQL `>` against
///   an opaque string, so any value is "valid". A garbage cursor sorts past
///   every row and the caller is handed an empty page — which reads exactly
///   like reaching the end of the list.
///
/// The reference checks the shape in each case: `isSpaceRefString`
/// (`reader.ts:79`), `isValidDid` (`reader.ts:336`), and a `rev/idx` parse
/// (`listRepoOps.ts:94`).
#[tokio::test]
async fn every_read_that_declares_invalid_cursor_answers_it() {
    let s = setup().await;
    create_post(&s, "3ka", "first").await;

    for (what, path) in [
        (
            "listRepoOps",
            format!(
                "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}&cursor=notanumber",
                s.space
            ),
        ),
        (
            "listSpaces",
            "/xrpc/com.atproto.space.listSpaces?cursor=notaspaceref".to_string(),
        ),
        (
            "listMembers",
            format!(
                "/xrpc/com.atproto.memberspace.listMembers?space={}&cursor=notadid",
                s.space
            ),
        ),
    ] {
        let (status, body) = get_json(&s.client, &path, &s.author_token).await;
        assert_ne!(
            status,
            Status::Ok,
            "{what} accepted a malformed cursor and answered {body}"
        );
        assert_eq!(body["error"], "InvalidCursor", "{what}: {body}");
    }
}

/// A deactivated account can still export its own space repo.
///
/// 0016 §Account migration: "An account taken down by its host should still
/// be able to export its spaces through `listSpaces`, `exportSpaceMeta`,
/// `getRepo`, `listBlobs`, and `getBlob`, just as it can export its public
/// repo, so that it can migrate away."
///
/// Our public sync does this — `sync/get_repo.rs` asks
/// `auth_verifier::is_user_or_admin(access, &did)` and passes the answer to
/// `assert_repo_availability`. The space routes pass a hardcoded `false`, so
/// the account is refused its own data. The reference asks
/// `isSpaceUserOrAdmin(auth, repo)` on `getRepo`, `getBlob`, `getRecord` and
/// `getLatestCommit`.
///
/// Without this the clause fails in the one case it exists for: moderation
/// becomes data confiscation, because the account cannot take its spaces
/// elsewhere.
#[tokio::test]
async fn a_deactivated_account_can_still_export_its_own_space() {
    let s = setup().await;
    create_post(&s, "3kexport", "mine to take with me").await;

    // It works before deactivation, so a failure after cannot be mistaken for
    // the export being broken generally.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.server.deactivateAccount",
        &s.author_token,
        json!({}),
    )
    .await;
    assert_eq!(status, Status::Ok, "deactivateAccount: {body}");

    // The public repo is still exportable by its owner. That is the witness
    // that this PDS knows the rule.
    let response = s
        .client
        .get(format!("/xrpc/com.atproto.sync.getRepo?did={AUTHOR_DID}"))
        .header(Header::new(
            "Authorization",
            format!("Bearer {}", s.author_token),
        ))
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        Status::Ok,
        "the public repo was refused to its own account"
    );

    // And the space must be too.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "a deactivated account was refused its own space data: {body}"
    );
}

/// A taken-down account can still export its spaces.
///
/// 0016 §Account migration names five methods: `listSpaces`,
/// `exportSpaceMeta`, `getRepo`, `listBlobs` and `getBlob`. A taken-down
/// account's session carries the `com.atproto.takendown` scope rather than
/// full access, so those five have to admit that scope, and the reference
/// adds it on exactly those. The deactivated case above runs on an ordinary
/// session and says nothing about this one.
#[tokio::test]
async fn a_taken_down_account_can_still_export_its_spaces() {
    use rsky_lexicon::com::atproto::admin::StatusAttr;
    let s = setup().await;
    create_post(&s, "3kexport", "mine to take with me").await;

    s.client
        .rocket()
        .state::<AccountManager>()
        .unwrap()
        .takedown_account(
            AUTHOR_DID,
            StatusAttr {
                applied: true,
                r#ref: Some("test-takedown".to_string()),
            },
        )
        .await
        .unwrap();

    // The only session a taken-down account can open.
    let domain = s
        .client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .identity
        .service_handle_domains
        .first()
        .unwrap()
        .clone();
    let response = s
        .client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(
            json!({
                "identifier": format!("spcauthor{domain}"),
                "password": "password",
                "allowTakendown": true,
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "createSession");
    let session: Value = response.into_json().await.unwrap();
    let token = session["accessJwt"].as_str().unwrap().to_string();

    let space = &s.space;
    for path in [
        "/xrpc/com.atproto.space.listSpaces".to_string(),
        format!("/xrpc/com.atproto.space.exportSpaceMeta?space={space}"),
        format!("/xrpc/com.atproto.space.getRepo?space={space}&repo={AUTHOR_DID}"),
        format!("/xrpc/com.atproto.space.listBlobs?space={space}&repo={AUTHOR_DID}"),
    ] {
        let (status, body) = get_bytes(&s.client, &path, &token, None).await;
        assert_eq!(
            status,
            Status::Ok,
            "{path}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    // getBlob is admitted too: it gets as far as looking for the blob, which
    // this space has none of.
    let (_, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getBlob?space={space}&repo={AUTHOR_DID}\
             &cid=bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4"
        ),
        &token,
    )
    .await;
    assert_eq!(body["error"], "BlobNotFound", "{body}");

    // Export, and nothing else: the same session neither reads records one
    // at a time nor writes.
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.listRecords?space={space}&repo={AUTHOR_DID}"),
        &token,
    )
    .await;
    assert_ne!(status, Status::Ok, "listRecords: {body}");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &token,
        json!({
            "space": space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kafter",
            "record": {"text": "no"}
        }),
    )
    .await;
    assert_ne!(status, Status::Ok, "createRecord: {body}");
}

/// An account that is taken down, or deactivated, changes nothing in its
/// spaces and lets no app speak for it in another's. Its archives are taken
/// while it is deactivated, as it is on its new host until it has moved
/// (0016 §Account migration), and it always reads its own member lists.
#[tokio::test]
async fn an_account_that_is_not_active_changes_nothing_in_its_spaces() {
    use rsky_lexicon::com::atproto::admin::StatusAttr;
    const CHANGES: [&str; 18] = [
        "com.atproto.space.createSpace",
        "com.atproto.space.updateSpace",
        "com.atproto.space.deleteSpace",
        "com.atproto.space.createRecord",
        "com.atproto.space.putRecord",
        "com.atproto.space.deleteRecord",
        "com.atproto.space.applyWrites",
        "com.atproto.space.clearRecords",
        "com.atproto.space.removeWriter",
        "com.atproto.memberspace.putMember",
        "com.atproto.memberspace.putMembers",
        "com.atproto.memberspace.removeMember",
        "com.atproto.memberspace.removeMembers",
        "com.atproto.simplespace.createSpace",
        "com.atproto.simplespace.updateSpace",
        "com.atproto.simplespace.deleteSpace",
        "com.atproto.simplespace.addMember",
        "com.atproto.simplespace.removeMember",
    ];
    const IMPORTS: [(&str, &str); 2] = [
        ("com.atproto.space.importRepo", "InvalidRepoFile"),
        ("com.atproto.space.importSpaceMeta", "InvalidSpaceMeta"),
    ];
    let s = setup().await;
    let accounts = s.client.rocket().state::<AccountManager>().unwrap();
    let takedown = |applied| StatusAttr {
        applied,
        r#ref: applied.then(|| "test-takedown".to_string()),
    };
    let refusal_of = |(status, body): (Status, Value)| {
        assert_ne!(status, Status::Ok, "{body}");
        body["error"].as_str().unwrap_or_default().to_string()
    };
    for refused_as in ["AccountTakedown", "AccountDeactivated"] {
        let taken_down = refused_as == "AccountTakedown";
        if taken_down {
            let status = takedown(true);
            accounts.takedown_account(AUTHOR_DID, status).await.unwrap();
        } else {
            let status = takedown(false);
            accounts.takedown_account(AUTHOR_DID, status).await.unwrap();
            accounts.deactivate_account(AUTHOR_DID, None).await.unwrap();
        }
        for method in CHANGES {
            let path = format!("/xrpc/{method}");
            let answer = post_json(&s.client, &path, &s.author_token, json!({})).await;
            assert_eq!(refusal_of(answer), refused_as, "{method}");
        }
        let delegation = format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        );
        let answer = get_json(&s.client, &delegation, &s.author_token).await;
        assert_eq!(refusal_of(answer), refused_as, "getDelegationToken");
        for (method, unreadable) in IMPORTS {
            let path = format!("/xrpc/{method}");
            let archive = [rsky_space::star::STAR_MAGIC.as_slice(), &[0xff]].concat();
            let answer = post_bytes(&s.client, &path, &s.author_token, archive).await;
            let expected = if taken_down { refused_as } else { unreadable };
            assert_eq!(refusal_of(answer), expected, "{method}");
        }
        for group in ["memberspace", "simplespace"] {
            let path = format!("/xrpc/com.atproto.{group}.listMembers?space={}", s.space);
            let (status, body) = get_json(&s.client, &path, &s.author_token).await;
            assert_eq!(status, Status::Ok, "{path}: {body}");
        }
    }
    accounts.activate_account(AUTHOR_DID).await.unwrap();
    create_post(&s, "3kback", "active again").await;
}

/// Reads a vendored lexicon, as `space_lexicon_tests.rs` does.
fn vendored_lexicon(group: &str, name: &str) -> Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lexicons")
        .join("com")
        .join("atproto")
        .join(group)
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} is not vendored: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The property names a lexicon's main output declares, and which are required.
fn declared_output(group: &str, name: &str) -> (Vec<String>, Vec<String>) {
    let doc = vendored_lexicon(group, name);
    let schema = &doc["defs"]["main"]["output"]["schema"];
    let props = schema["properties"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let required = schema["required"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    (props, required)
}

/// The error names a lexicon's main def declares.
fn declared_errors(group: &str, name: &str) -> Vec<String> {
    vendored_lexicon(group, name)["defs"]["main"]["errors"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|e| e["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `getSpace` answers the alpha's extra fields to an alpha caller and the
/// lexicon's own shape to a beta one.
///
/// The spelling in the query is the tell. A client sends the one its own
/// lexicon gave it: `at://{did}/space/..` is the alpha's, and the two clients
/// that need the extras both ask that way -- `atproto-space-client` up to
/// `be466e5a` (Bulleted) requires `uri`, and Acorn reads `config` back on a
/// `SpaceExists`. `at:space/{did}/..` is the beta's, and a beta client cannot
/// take the extras: Comail decodes this body with unknown fields disallowed,
/// so `config` alone fails it, and its `MatchesResponseSpace` reads `space`
/// and `uri` together as a host it cannot place.
#[tokio::test]
async fn get_space_answers_the_alphas_fields_only_to_an_alpha_caller() {
    let s = setup().await;
    let alpha = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/main");
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={alpha}"),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["space"], alpha, "{body}");
    assert_eq!(body["uri"], alpha, "an alpha caller lost `uri`: {body}");
    assert_eq!(
        body["config"]["$type"], "com.atproto.simplespace.defs#config",
        "an alpha caller lost `config`: {body}"
    );

    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.space.getSpace?space={beta}"),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["space"], beta, "{body}");
    assert!(
        body["policy"].is_object(),
        "a beta caller lost `policy`: {body}"
    );
    assert!(
        body.get("uri").is_none(),
        "a beta caller was answered the alpha `uri`: {body}"
    );
    assert!(
        body.get("config").is_none(),
        "a beta caller was answered the legacy `config`: {body}"
    );
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(2),
        "a beta caller was answered more than `space` and `policy`: {body}"
    );
}

/// Every key a response carries is declared by its lexicon, and every key the
/// lexicon requires is present.
///
/// This is the cross-crate check done as a round trip rather than a search.
/// A grep for wire names cannot work: `#[serde(rename_all = "camelCase")]`
/// means `publicWrite` never appears as a literal anywhere, it is
/// `pub public_write` under such a struct. Only serde knows the answer, so
/// the test asks serde — it drives the real routes and reads the real bodies.
///
/// Drift here is what Rudy's daemon findings were: the lexicon says `repo`,
/// the Rust type says `did`, and nothing fails until another implementation
/// tries to read it.
#[tokio::test]
async fn responses_carry_the_keys_their_lexicons_declare() {
    let s = setup().await;
    create_post(&s, "3kshape", "shape check").await;

    let mut checked = 0usize;
    for (group, method, path) in [
        (
            "space",
            "listRecords",
            format!(
                "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}",
                s.space
            ),
        ),
        (
            "space",
            "getRecord",
            format!(
                "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kshape",
                s.space
            ),
        ),
        (
            "space",
            "getLatestCommit",
            format!(
                "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={AUTHOR_DID}",
                s.space
            ),
        ),
        (
            "space",
            "listSpaces",
            "/xrpc/com.atproto.space.listSpaces".to_string(),
        ),
        (
            "space",
            "getSpace",
            format!("/xrpc/com.atproto.space.getSpace?space={}", s.space),
        ),
        (
            "space",
            "getSpace",
            format!(
                "/xrpc/com.atproto.space.getSpace?space=at:space/{AUTHOR_DID}/{SPACE_TYPE}/main"
            ),
        ),
        (
            "memberspace",
            "listMembers",
            format!(
                "/xrpc/com.atproto.memberspace.listMembers?space={}",
                s.space
            ),
        ),
    ] {
        let (status, body) = get_json(&s.client, &path, &s.author_token).await;
        assert_eq!(status, Status::Ok, "{group}.{method}: {body}");

        let (declared, required) = declared_output(group, method);
        let got: Vec<String> = body
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();

        // An undeclared key is a compatibility decision, not drift, so each
        // one is named here with its reason rather than silently tolerated.
        // A key that appears without being listed fails the test, which is
        // the point: the next one has to be justified too.
        //
        // `getSpace` answers the beta's `space`/`policy` and, *to a caller
        // that asked in the alpha's own spelling*, also `uri`, for clients
        // from before that field was renamed, and `config`, for simplespace
        // clients -- which is what Acorn's feed service and Bulleted still
        // speak. Asked in the beta's `at:space/` spelling it answers what the
        // lexicon declares and nothing else, which is why this loop asks it
        // both ways. Both extras are deliberate; see `GetSpaceOutput::uri`
        // and `::config`.
        let asked_in_alpha = path.contains("at://");
        let allowed_extra: &[&str] = match (group, method, asked_in_alpha) {
            ("space", "getSpace", true) => &["uri", "config"],
            _ => &[],
        };
        let undeclared: Vec<&String> = got
            .iter()
            .filter(|k| !declared.contains(k) && !allowed_extra.contains(&k.as_str()))
            .collect();
        assert!(
            undeclared.is_empty(),
            "{group}.{method} answered keys neither its lexicon nor this test declares: \
             {undeclared:?} (declared: {declared:?}, allowed extra: {allowed_extra:?})"
        );

        let absent: Vec<&String> = required.iter().filter(|k| !got.contains(k)).collect();
        assert!(
            absent.is_empty(),
            "{group}.{method} omitted required keys: {absent:?} (answered: {got:?})"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "not every route was reached");
}

/// The JWT header of a compact token.
fn jwt_header(token: &str) -> Value {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The two tokens carry the shape and the lifetime the spec names.
///
/// These are four rows happyproto/conformance catalogues and does not test:
/// `cred.delegation-token-shape`, `cred.delegation-token-lifetime`,
/// `cred.credential-shape` and `cred.credential-lifetime-default`.
///
/// They matter because this is the wire shape another implementation parses.
/// Our constants are right — `DELEGATION_TTL_SECS` is 60 and
/// `CREDENTIAL_TTL_SECS` is 600 — but a constant being right is not the same
/// as the issued token carrying it, which is what this checks. Equally, the
/// `aud` of a delegation token takes an `#atproto_pds` fragment while the
/// audience header elsewhere is a bare DID; that distinction is easy to lose
/// and only a shape test holds it.
#[tokio::test]
async fn the_two_tokens_carry_the_shape_and_lifetime_the_spec_names() {
    let s = setup().await;

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.member_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let delegation = body["token"].as_str().expect("a token").to_string();

    let header = jwt_header(&delegation);
    assert_eq!(header["typ"], "atproto-space-delegation+jwt", "{header}");
    assert_eq!(header["kid"], "#atproto", "{header}");

    let claims = credential_claims(&delegation);
    assert_eq!(claims["iss"], MEMBER_DID, "iss is the user: {claims}");
    assert_eq!(claims["sub"], s.space, "sub is the space: {claims}");
    assert_eq!(
        claims["aud"],
        format!("{AUTHOR_DID}#atproto_pds"),
        "aud is the authority's pds, fragment and all: {claims}"
    );
    assert!(claims["jti"].is_string(), "{claims}");
    assert!(
        claims.get("cnf").is_none(),
        "a grant carries no cnf: {claims}"
    );
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        60,
        "delegation token lifetime: {claims}"
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let credential = body["credential"].as_str().expect("a credential");

    let header = jwt_header(credential);
    assert_eq!(header["typ"], "atproto-space-credential+jwt", "{header}");
    assert_eq!(header["kid"], "#atproto", "{header}");

    let claims = credential_claims(credential);
    assert_eq!(claims["iss"], AUTHOR_DID, "iss is the authority: {claims}");
    assert_eq!(claims["sub"], s.space, "sub is the space: {claims}");
    assert!(claims["jti"].is_string(), "{claims}");
    assert!(claims["cnf"].is_object(), "a credential is bound: {claims}");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        600,
        "credential lifetime: {claims}"
    );
}

/// A delegation token is spent by its first use.
///
/// §Delegation token: the grant is single-use. `getSpaceCredential` consumes
/// the token's `jti` before minting, so presenting the same token again must
/// be refused however well-formed it is.
///
/// Catalogued as `cred.delegation-token-single-use`, a `must` on the
/// space-host role, and tested nowhere — not by the conformance suite, and
/// not here. The mechanism underneath is covered (`consume_jti` is an atomic
/// `INSERT OR IGNORE`), but nothing checked that the route is wired to it.
#[tokio::test]
async fn a_delegation_token_is_spent_by_its_first_use() {
    let s = setup().await;
    let delegation = fresh_delegation(&s).await;

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::Ok, "the first use was refused: {body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "the same delegation token minted a second credential: {body}"
    );
    assert_eq!(body["error"], "InvalidDelegationToken", "{body}");
}

/// A delegation token is the user's to spend. A copy that is not signed by
/// the user is refused, and the token it was copied from still works.
#[tokio::test]
async fn a_forged_copy_does_not_spend_a_delegation_token() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let s = setup().await;
    let delegation = fresh_delegation(&s).await;
    let path = "/xrpc/com.atproto.space.getSpaceCredential";

    let (signed, signature) = delegation.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 0x01;
    let forged = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature));
    let (status, body) = post_json(&s.client, path, &forged, json!({ "space": s.space })).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidDelegationToken", "{body}");

    let (status, body) = post_json(&s.client, path, &delegation, json!({ "space": s.space })).await;
    assert_eq!(status, Status::Ok, "the forged copy spent it: {body}");
}

/// A delegation token whose issuer's DID document cannot be fetched is not
/// refused: it may verify once the document can be read again.
#[tokio::test]
async fn a_delegation_token_is_not_refused_while_its_issuer_cannot_be_looked_up() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let s = setup().await;
    let delegation = fresh_delegation(&s).await;
    let mut claims = credential_claims(&delegation);
    claims["iss"] = json!("did:web:localhost%3A1");
    let parts: Vec<&str> = delegation.split('.').collect();
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &format!("{}.{claims}.{}", parts[0], parts[2]),
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(status, Status::BadGateway, "{body}");
    assert_eq!(body["error"], "UpstreamFailure", "{body}");
}

/// A write notice for a managed space whose app cannot be asked is neither
/// accepted nor refused. The writer's host stops at a refusal and retries an
/// upstream failure, so answering 403 here would lose the write.
#[tokio::test]
async fn a_write_notice_is_not_refused_when_the_managing_app_is_out() {
    let s = setup().await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.updateSpace",
        &s.author_token,
        json!({
            "space": s.space,
            "policy": {
                "$type": "com.atproto.managedspace.policy",
                "managingApp": "did:web:localhost%3A1#managing_app",
            }
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let lxm = rsky_pds::space_auth::NOTIFY_REPO_UPDATE_LXM;
    let member = actor_keypair(&s.client, MEMBER_DID).await;
    let notice = mint_space_service_token(&member, MEMBER_DID, AUTHOR_DID, lxm).unwrap();
    let (status, body) = post_json(
        &s.client,
        &format!("/xrpc/{lxm}"),
        &notice,
        json!({
            "space": s.space,
            "repo": MEMBER_DID,
            "repoRev": rsky_common::tid::TID::next_str(None).unwrap(),
            "data": {"$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        }),
    )
    .await;
    assert_eq!(status, Status::BadGateway, "{body}");
    assert_eq!(body["error"], "UpstreamFailure", "{body}");
}

/// The authority is authorized by being the authority, not by membership.
///
/// §Baseline policies anchors each on the creating user's own DID, so an
/// authority never needs a member entry for its own space. The invariant has
/// two halves and both matter: it gets a credential, and it does **not**
/// appear on the member list — a PDS that quietly enrolled the authority
/// would pass the first half and leak an entry no one added into every
/// `listMembers` its clients render.
///
/// Catalogued as `policy.authority-always-authorized`, untested by the suite.
#[tokio::test]
async fn the_authority_is_authorized_without_a_member_entry() {
    let s = setup().await;

    // It can take a credential for its own space.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getDelegationToken?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "the authority was refused a grant: {body}"
    );
    let delegation = body["token"].as_str().expect("a token").to_string();
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.getSpaceCredential",
        &delegation,
        json!({ "space": s.space }),
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "the authority was refused a credential for its own space: {body}"
    );

    // And it is not on the member list. Only the member setup() added is.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let dids: Vec<&str> = body["members"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| m["did"].as_str()).collect())
        .unwrap_or_default();
    assert!(
        dids.contains(&MEMBER_DID),
        "the member setup added is missing: {body}"
    );
    assert!(
        !dids.contains(&AUTHOR_DID),
        "the authority was enrolled as a member of its own space: {body}"
    );
}

/// Revoking the same credential twice is accepted.
///
/// The reference asserts this directly — `auth.test.ts`, "refuses a revoked
/// credential, and accepts a repeated revocation", which calls `revoke` twice
/// with the same `jti` and expects both to succeed.
///
/// It matters because the authority is told to deliver revocations
/// reliably, which means retrying. A host that refused the second attempt
/// would turn a dropped response into a permanent error, and the authority
/// has no way to tell a lost reply from a rejected one. The store is already
/// idempotent (`ON CONFLICT (space, jti) DO UPDATE`), but nothing said so.
///
/// Found by reading the reference's own test suite — 282 cases we had not
/// used as a source. Its tests state intended behaviour as assertions, where
/// its code only shows one implementation of it.
#[tokio::test]
async fn revoking_the_same_credential_twice_is_accepted() {
    let s = setup().await;
    create_post(&s, "3krevoke", "hello").await;
    let credential = mint_credential(&s).await;
    let jti = credential_claims(&credential)["jti"]
        .as_str()
        .unwrap()
        .to_string();

    let author_keypair = actor_keypair(&s.client, AUTHOR_DID).await;
    for attempt in 1..=2 {
        let token = mint_space_service_token(
            &author_keypair,
            AUTHOR_DID,
            AUTHOR_DID,
            rsky_pds::apis::com::atproto::space::notify_credential_revoked::NOTIFY_CREDENTIAL_REVOKED_LXM,
        )
        .unwrap();
        let (status, body) = post_json(
            &s.client,
            NOTIFY_CREDENTIAL_REVOKED,
            &token,
            json!({"space": s.space, "credentials": [jti]}),
        )
        .await;
        assert_eq!(
            status,
            Status::Ok,
            "revocation attempt {attempt} was refused: {body}"
        );
    }
    assert!(credential_revoked(&s.client, &s.space, &jti).await);
}

/// An admin can read a space record from a taken-down repo.
///
/// The reference asserts it — `auth.test.ts`, "lets an admin read a
/// taken-down repo", which calls `com.atproto.space.getRecord` with admin
/// auth headers against a repo it has just taken down and expects the record.
///
/// It is the other half of the exception that let a taken-down account export
/// its own spaces: `assert_repo_availability` takes one override, and
/// `is_user_or_admin` answers true for the account **or** an admin. The
/// account half is covered by
/// `a_deactivated_account_can_still_export_its_own_space`; nothing exercised
/// the admin half, which exists so moderation can look at what it has taken
/// down.
///
/// It fails at the first read, before any takedown: `SpaceReadAuth` looks for
/// a space credential, a DPoP token or a bearer token, and Basic admin auth
/// is none of those, so the request is refused before the route runs. The
/// admin arm of `is_space_user_or_admin` is therefore dead code today -- it
/// was written by analogy with the public path without checking the analogy
/// held.
#[tokio::test]
async fn an_admin_can_read_a_record_from_a_taken_down_repo() {
    let s = setup().await;
    create_post(&s, "3kadmin", "visible to moderation").await;

    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kadmin",
        s.space
    );
    let admin = || vec![("authorization", common::get_admin_token())];

    // Readable by an admin before the takedown, so a failure after cannot be
    // mistaken for admin auth never having reached this route.
    let (status, body) = get_with_headers(&s.client, &path, admin()).await;
    assert_eq!(status, Status::Ok, "admin read before takedown: {body}");

    // Sent directly: `post_json` wraps its token in `Bearer`, and admin auth
    // is Basic.
    let response = s
        .client
        .post("/xrpc/com.atproto.admin.updateSubjectStatus")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", common::get_admin_token()))
        .body(
            json!({
                "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR_DID},
                "takedown": {"applied": true, "ref": "space-admin-read"},
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "takedown was refused");

    let (status, body) = get_with_headers(&s.client, &path, admin()).await;
    assert_eq!(
        status,
        Status::Ok,
        "an admin was refused a record from a repo it had taken down: {body}"
    );
}

/// A blob only a space record references is not public.
///
/// The reference asserts it -- `records.test.ts`, "does not serve a
/// space-only blob through public sync": the cid is absent from public
/// `sync.listBlobs`, and public `sync.getBlob` answers `BlobNotFound`.
///
/// It is a privacy boundary rather than a detail. Space records are private
/// to the space; a blob they carry is as private as the record. Blobs are
/// stored per account, not per space, so the public sync surface sees the
/// same blobstore and has to filter by what the public repo references. A
/// host that listed every blob the account holds would publish the contents
/// of private records to anyone who asked, without ever serving the record
/// itself.
///
/// `listBlobs` filters correctly; `sync.getBlob` does not. It answers
/// `200 OK` with the blob's bytes to a request carrying no authentication at
/// all.
#[tokio::test]
async fn a_blob_only_a_space_record_references_is_not_public() {
    let s = setup().await;
    let blob = upload_image(&s.client, &s.author_token, image(10)).await;
    let blob_cid = blob["ref"]["$link"].as_str().unwrap().to_string();

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kprivateblob",
            "record": {"text": "private", "embed": blob},
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "the space write failed: {body}");

    // Public listBlobs must not name it.
    let (status, body) = get_json(
        &s.client,
        &format!("/xrpc/com.atproto.sync.listBlobs?did={AUTHOR_DID}"),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let listed: Vec<&str> = body["cids"]
        .as_array()
        .map(|a| a.iter().filter_map(|c| c.as_str()).collect())
        .unwrap_or_default();
    assert!(
        !listed.contains(&blob_cid.as_str()),
        "public listBlobs named a blob only a space record references: {body}"
    );

    // And public getBlob must not serve it.
    let response = s
        .client
        .get(format!(
            "/xrpc/com.atproto.sync.getBlob?did={AUTHOR_DID}&cid={blob_cid}"
        ))
        .dispatch()
        .await;
    assert_ne!(
        response.status(),
        Status::Ok,
        "public getBlob served a blob only a space record references"
    );
}

/// Deleting a space twice is accepted; deleting one that never existed is not.
///
/// The reference asserts both, as neighbours -- `policy.test.ts`, "accepts a
/// repeated delete" and "refuses a space that was never created". The pair is
/// the point: a deleted space leaves a tombstone the authority may delete
/// again, which is what lets it retry a delete whose reply it lost, while a
/// space nobody created is still an error rather than a silent success.
///
/// Ours refuses the second delete with `SpaceDeleted`. That error is the
/// reference's answer to an *authorization* request against a deleted space
/// (`policy.test.ts`, "answers SpaceDeleted to any authorization request"),
/// not to the delete itself -- `delete_space` runs the tombstone guard
/// `live_space_def` on its own way in.
#[tokio::test]
async fn a_delete_may_be_repeated_but_not_invented() {
    let s = setup().await;

    for attempt in 1..=2 {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.deleteSpace",
            &s.author_token,
            json!({"space": s.space}),
        )
        .await;
        assert_eq!(
            status,
            Status::Ok,
            "delete attempt {attempt} was refused: {body}"
        );
    }

    // A space that was never created is a different matter. The uri must be
    // well-formed, or `parse_space_uri` refuses it before the lookup and the
    // assertion passes without testing anything -- which is how this read
    // until the coverage gate flagged the branch as unreached.
    let invented = format!("at://{AUTHOR_DID}/space/{SPACE_TYPE}/nevercreated");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": invented}),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "deleting a space that never existed was accepted: {body}"
    );
    assert_eq!(
        body["error"], "SpaceNotFound",
        "a space that never existed should be SpaceNotFound: {body}"
    );
}

/// A repo rewritten while a syncer is paging moves to the end of the feed.
///
/// `sync.test.ts`, "pages by space revision, moving a rewritten repo to the
/// end". Our existing `listRepos` coverage checks that the cursor is the last
/// entry's `spaceRev` and that the feed past it is empty; neither notices
/// whether the ordering survives a write that lands mid-pagination.
///
/// That is the property a syncer depends on. It pages until the feed is
/// empty and treats that as caught up. If a repo it had already passed were
/// to keep its old place when rewritten, its new revision would sit behind
/// the cursor forever and the syncer would never learn of the write -- no
/// error, no retry, just a repo silently frozen at a stale revision. Ordering
/// by space revision, reassigned on every write, is what makes the feed safe
/// to page under concurrent modification.
#[tokio::test]
async fn a_repo_rewritten_mid_page_moves_to_the_end() {
    use rsky_common::tid::TID;
    const LXM: &str = "com.atproto.space.notifyRepoUpdate";
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let credential = mint_credential(&s).await;

    let now_micros = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as usize
    };
    let member_writes = |rev: String| {
        let (client, keypair, beta) = (&s.client, &member_keypair, &beta);
        async move {
            let token = mint_space_service_token(keypair, MEMBER_DID, AUTHOR_DID, LXM).unwrap();
            let (status, body) = post_json(
                client,
                "/xrpc/com.atproto.space.notifyRepoUpdate",
                &token,
                json!({
                    "space": beta,
                    "repo": MEMBER_DID,
                    "repoRev": rev,
                    "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
                }),
            )
            .await;
            assert_eq!(status, Status::Ok, "the member's write failed: {body}");
        }
    };
    // One page of one, from a cursor: the dids it names, and the next cursor.
    let page = |cursor: Option<String>| {
        let (client, credential, space) = (&s.client, &credential, &s.space);
        async move {
            let mut url = format!("/xrpc/com.atproto.space.listRepos?space={space}&limit=1");
            if let Some(cursor) = cursor {
                url.push_str(&format!("&cursor={cursor}"));
            }
            let (status, body) = get_json(client, &url, credential).await;
            assert_eq!(status, Status::Ok, "{body}");
            let dids: Vec<String> = body["repos"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r["did"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (dids, body["cursor"].as_str().map(str::to_string))
        }
    };

    // The member writes; the syncer reads up to there and keeps the cursor.
    member_writes(TID::from_time(now_micros(), 0).to_string()).await;
    let (_, cursor) = page(None).await;

    // Now the author writes, then the member again -- both behind that cursor.
    create_post(&s, "3kpageauthor", "author writes").await;
    member_writes(TID::from_time(now_micros(), 1).to_string()).await;

    // Paging resumes. Whoever is next, the member writes again mid-page.
    let (first, cursor) = page(cursor).await;
    // The author's write is the older of the two behind the cursor, so it
    // comes first. Pinning this is what keeps the assertion below honest: the
    // syncer has now passed the member's second write, so the member can only
    // reappear by being moved for its third.
    assert_eq!(
        first,
        vec![AUTHOR_DID.to_string()],
        "expected the author's write first: {first:?}"
    );
    member_writes(TID::from_time(now_micros(), 2).to_string()).await;

    // Page to the end, collecting what the syncer would have seen.
    let mut seen = first.clone();
    let mut cursor = cursor;
    for _ in 0..6 {
        let (dids, next) = page(cursor.clone()).await;
        if dids.is_empty() {
            break;
        }
        seen.extend(dids);
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }

    // The member wrote after the syncer had already passed it. If the feed
    // did not move it, that write is behind the cursor and lost.
    assert!(
        seen.iter().any(|d| d == MEMBER_DID),
        "the member rewrote its repo mid-page and never reappeared in the feed: {seen:?}"
    );
    assert!(
        seen.iter().any(|d| d == AUTHOR_DID),
        "the author's write never appeared in the feed: {seen:?}"
    );
}

/// An expired credential is refused even when its signature is good.
///
/// `cred.httpsig-expired`, a `must` the conformance suite catalogues and does
/// not run against us: "An expired credential is refused even with a valid
/// signature."
///
/// The two halves have to be separated or the test proves nothing. A
/// credential that fails for any reason looks the same from outside, so this
/// mints two that differ only in `exp` -- same issuer, same subject, same
/// `cnf.kid`, both signed by the authority's own key, both presented under a
/// correct RFC 9421 signature. The future one must read the space and the
/// past one must not.
#[tokio::test]
async fn an_expired_credential_is_refused_despite_a_good_signature() {
    let s = setup().await;
    create_post(&s, "3kexpiry", "behind a credential").await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let signing_key = p256::ecdsa::SigningKey::from_slice(&[0x53; 32]).unwrap();
    let credential_key = p256_did_key(0x53);
    let authority = actor_keypair(&s.client, AUTHOR_DID).await;

    // A credential the authority would really have issued, but for `exp`.
    let crafted = |exp_offset: i64| {
        use rsky_space::credential::{
            encode, Confirmation, JwtHeader, SpaceClaims, CREDENTIAL_TYP,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: "ES256K".to_string(),
            // What this authority signs with; a credential naming any other
            // key would be refused before `exp` was ever looked at.
            kid: Some("#atproto".to_string()),
        };
        let claims = SpaceClaims {
            iss: AUTHOR_DID.to_string(),
            sub: beta.clone(),
            aud: None,
            iat: (now + exp_offset - 600).max(0) as u64,
            exp: (now + exp_offset).max(0) as u64,
            jti: format!("expiry-{exp_offset}"),
            cnf: Some(Confirmation::kid(&credential_key).expect("a p256 did:key")),
        };
        encode(&header, &claims, |input| {
            rsky_pds::space_auth::sign_with_keypair(&authority, input)
        })
        .unwrap()
    };

    let path = format!(
        "/xrpc/com.atproto.space.getRecord?space={beta}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kexpiry"
    );

    // Still valid: it reads, which is what makes the refusal below meaningful.
    let (status, body) = get_with_headers(
        &s.client,
        &path,
        asking_for_record_mac(
            &s.client,
            signed_headers(&crafted(600), AUTHOR_DID, &signing_key),
        )
        .await,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "a crafted but unexpired credential was refused, so the expiry case below proves nothing: {body}"
    );

    // Expired well past the five-second skew.
    let (status, body) = get_with_headers(
        &s.client,
        &path,
        signed_headers(&crafted(-120), AUTHOR_DID, &signing_key),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "an expired credential was accepted: {body}"
    );
}

/// Changing a space's policy type discards the state that belonged to it.
///
/// `policy.type-change-discards-state`, catalogued as a `should` and not run
/// against us: "Switching memberspace to managedspace and back leaves an
/// empty member list."
///
/// A member list belongs to the memberspace policy. While the space is
/// managed, the managing app decides who may read, and the old list means
/// nothing; keeping it would leave a space whose members are whoever was
/// enrolled before the switch, invisible until someone switched back. The
/// list is cleared on the way out, not on the way back, so the round trip is
/// what shows it: a space that returns to memberspace starts empty.
#[tokio::test]
async fn a_policy_type_change_discards_the_member_list() {
    let s = setup().await;
    let members = || async {
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.memberspace.listMembers?space={}",
                s.space
            ),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        body["members"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|m| m["did"].as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };

    // setup() enrols a member, so there is state to lose.
    assert!(
        members().await.contains(&MEMBER_DID.to_string()),
        "the member setup enrolled is missing, so this test would pass vacuously"
    );

    let update = |policy: Value| {
        let (client, token, space) = (&s.client, &s.author_token, &s.space);
        async move {
            let (status, body) = post_json(
                client,
                "/xrpc/com.atproto.space.updateSpace",
                token,
                json!({"space": space, "policy": policy}),
            )
            .await;
            assert_eq!(status, Status::Ok, "{body}");
        }
    };

    update(json!({
        "$type": "com.atproto.managedspace.policy",
        "managingApp": "did:plc:someapp#managing_app",
    }))
    .await;
    update(json!({"$type": "com.atproto.memberspace.policy"})).await;

    assert!(
        members().await.is_empty(),
        "the member list survived a round trip through another policy type"
    );
}

/// A removed writer comes back when it writes again.
///
/// `writers.removed-writer-retracked`, a `must` the conformance suite
/// catalogues and does not run against us: an account removed with
/// `removeWriter` is back in `listRepos` after its next write.
///
/// `removeWriter` retires an entry, it does not bar an account. The existing
/// coverage stops at the removal -- the repo is marked `repoRemoved` at a
/// new space revision with no `repoRev` -- and a host that treated that as a
/// ban would look identical until the account wrote again, at which point
/// its writes would vanish from every syncer with nothing raised. The
/// decision about who may write belongs to the policy; this entry is only a
/// record of who has.
#[tokio::test]
async fn a_removed_writer_is_tracked_again_on_its_next_write() {
    use rsky_common::tid::TID;
    const LXM: &str = "com.atproto.space.notifyRepoUpdate";
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");
    let member_keypair = actor_keypair(&s.client, MEMBER_DID).await;
    let credential = mint_credential(&s).await;

    let now_micros = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as usize
    };
    let member_writes = |rev: String| {
        let (client, keypair, beta) = (&s.client, &member_keypair, &beta);
        async move {
            let token = mint_space_service_token(keypair, MEMBER_DID, AUTHOR_DID, LXM).unwrap();
            let (status, body) = post_json(
                client,
                "/xrpc/com.atproto.space.notifyRepoUpdate",
                &token,
                json!({
                    "space": beta,
                    "repo": MEMBER_DID,
                    "repoRev": rev,
                    "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
                }),
            )
            .await;
            assert_eq!(status, Status::Ok, "the member's write failed: {body}");
        }
    };
    let entry = || async {
        let (status, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.listRepos?space={}", s.space),
            &credential,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        body["repos"].as_array().and_then(|a| {
            // The entry names its account as `did` in one listing form
            // and `repo` in the other; this test is about the entry, not
            // about which spelling the route chose.
            a.iter()
                .find(|r| r["did"] == MEMBER_DID || r["repo"] == MEMBER_DID)
                .cloned()
        })
    };

    member_writes(TID::from_time(now_micros(), 0).to_string()).await;
    assert!(
        entry().await.is_some(),
        "the member's first write was not tracked"
    );

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.removeWriter",
        &s.author_token,
        json!({"space": beta, "repo": MEMBER_DID}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // A plain listing simply drops it. The retired `repoRemoved` marker
    // belongs to the sequenced view a syncer pages through from a cursor,
    // which `notify_repo_update_advances_the_writer_set` already covers.
    match entry().await {
        None => {}
        Some(e) => assert_eq!(
            e["$type"], "com.atproto.space.defs#repoRemoved",
            "the writer was neither dropped nor retired: {e}"
        ),
    }

    // Writing again brings it back as a live writer, not a retired one.
    let rev = TID::from_time(now_micros(), 1).to_string();
    member_writes(rev.clone()).await;
    let back = entry()
        .await
        .expect("the writer is missing after writing again");
    assert_ne!(
        back["$type"], "com.atproto.space.defs#repoRemoved",
        "a removed writer stayed retired after writing again: {back}"
    );
    assert_eq!(
        back["repoRev"], rev,
        "the entry came back without the revision it was written at: {back}"
    );
}

/// A space record is capped where the reference caps it.
///
/// The 12-01 review's parity comment: "0.6.0 validates space records the way
/// public records are validated and caps them at 1 MiB." The reference sets
/// `jsonLimit: 1_000_000` explicitly on `createRecord` and `putRecord`
/// (`packages/pds/src/api/com/atproto/space/createRecord.ts:35`,
/// `putRecord.ts:33`).
///
/// Ours was Rocket's default body limit, 1 MiB — 1,048,576 — which nobody
/// chose for space records. The gap between the two is narrow and real: a
/// record in it is writable here and refused there, so a repo could hold a
/// record the reference will not accept on import and cannot round-trip.
#[tokio::test]
async fn a_record_is_capped_where_the_reference_caps_it() {
    let s = setup().await;
    let write = |rkey: &'static str, text: String| {
        let (client, token, space) = (&s.client, &s.author_token, &s.space);
        async move {
            post_json(
                client,
                "/xrpc/com.atproto.space.createRecord",
                token,
                json!({
                    "space": space,
                    "repo": AUTHOR_DID,
                    "collection": COLLECTION,
                    "rkey": rkey,
                    "record": {"text": text},
                }),
            )
            .await
        }
    };

    // Comfortably under the limit: accepted, so the refusal below is about
    // the size and not about the shape of a large record.
    let (status, body) = write("3kundercap", "x".repeat(900_000)).await;
    assert_eq!(status, Status::Ok, "a 900 kB record was refused: {body}");

    // Over the reference's 1,000,000: refused. This is inside Rocket's own
    // 1 MiB default, so before the cap it was accepted.
    let (status, body) = write("3kovercap", "x".repeat(1_010_000)).await;
    assert_ne!(
        status,
        Status::Ok,
        "a record over the reference's limit was accepted: {body}"
    );

    // applyWrites too. The reference's 0.6.5 changelog names it beside the
    // other two -- "createRecord, putRecord and applyWrites" -- and it is the
    // one of the three that carries records in a batch, so a cap that lived in
    // either route handler rather than in the shared record path would miss it.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({
            "space": s.space, "repo": AUTHOR_DID,
            "writes": [{"action": "create", "collection": COLLECTION,
                        "rkey": "3kbatchcap", "value": {"text": "x".repeat(1_010_000)}}]
        }),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "applyWrites took a record over the reference's limit: {body}"
    );
}

/// A space that was never created is refused, and says so distinctly from a
/// space whose repo is missing.
///
/// Found through Colibri, an independent AppView, whose `authorizeSpaceSync`
/// for a user's personal space was refused while the same burst of calls for
/// six community spaces succeeded. Reading the store settled it: that space
/// had a `space_repo` row and no `space_def` row, so there was no policy to
/// evaluate, and the refusal was right. The reference refuses it too --
/// `getActiveSpacePolicy` wants both the space row and the policy row
/// (`packages/pds/src/actor-store/space/reader.ts:55`).
///
/// What cost the time was the wording. `SpaceStoreError::SpaceNotFound` reads
/// "no repo for `{0}`" and is raised by `live_space_def` for a missing
/// definition as well as by `live_repo_state` for a missing repo, so the
/// message named the wrong one of its two causes and sent two rounds of
/// diagnosis the wrong way. This pins the behaviour so a later reading of
/// that message cannot quietly change what the routes do.
#[tokio::test]
async fn a_space_that_was_never_created_is_refused() {
    let s = setup().await;
    let undefined = format!("at:space/{AUTHOR_DID}/com.example.neverdefined/self");

    // getSpace, as the authority, on a space with no definition.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space={}",
            urlencoding::encode(&undefined)
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "a space that was never created answered getSpace: {body}"
    );
    assert_eq!(
        body["error"], "SpaceNotFound",
        "expected SpaceNotFound for an undefined space, got: {body}"
    );

    // The same space, for the credential path the AppView uses. It must refuse
    // for the same reason rather than minting against an absent policy.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        &s.author_token,
        json!({
            "space": undefined,
            "credentialKey": "did:key:zDnaeUKTWUXc1mxSkAuSkuDpohfBpeHUKvEBXtYVCPDj9EJ5n",
        }),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "a space that was never created minted a credential: {body}"
    );

    // And the contrast: the suite's own space, which does have a definition,
    // answers getSpace. Without this the assertions above would pass against a
    // route that refused everything.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space={}",
            urlencoding::encode(&s.space)
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "a defined space did not answer getSpace: {body}"
    );
}

/// The authority cannot write into a space it never created.
///
/// The reference refuses this in `ensureRepo`
/// (`packages/pds/src/actor-store/space/transactor.ts:452`):
///
/// ```text
/// if (ref.spaceDid === this.did) {
///   const existing = await this.getSpace(ref.toString())
///   if (!existing || existing.deletedAt) throw SpaceNotFound
/// }
/// await this.ensureSpace(ref)
/// ```
///
/// The guard is deliberately narrow: it fires only when the writer is the
/// space's own authority. A member writing into someone else's space
/// legitimately starts with an empty repo, which is what `ensureSpace` is
/// for, so the check must not reach that case.
///
/// This branch has no such check -- `put_record` authorizes with
/// `session_permits`, which reads OAuth scopes and never looks for a space
/// definition -- so the write succeeds and leaves a `space_repo` row with no
/// `space_def` row behind it. That orphan is then invisible to `getSpace` and
/// `authorizeSpaceSync`, which resolve through the definition, while
/// `listSpaces` still advertises it from its `space_repo` arm.
///
/// Found on the droplet: Colibri wrote a user's preferences into
/// `social.colibri.beta.actor.preferences/self` without creating it, and the
/// row it left (2 records, 6 oplog entries, no definition) is what sent two
/// rounds of diagnosis chasing a policy bug that was not there.
#[tokio::test]
async fn the_authority_cannot_write_into_a_space_it_never_created() {
    let s = setup().await;
    let undefined = format!("at:space/{AUTHOR_DID}/com.example.nevercreated/self");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": undefined,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3korphan",
            "record": {"text": "into a space that was never created"},
        }),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "the authority wrote into a space that was never created: {body}"
    );
    assert_eq!(
        body["error"], "SpaceNotFound",
        "expected SpaceNotFound, got: {body}"
    );

    // The write must leave nothing behind: no repo for a space with no
    // definition, so `listSpaces` cannot advertise what `getSpace` denies.
    let (status, body) = get_json(
        &s.client,
        "/xrpc/com.atproto.space.listSpaces",
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let listed = body["spaces"]
        .as_array()
        .map(|spaces| {
            spaces
                .iter()
                .any(|entry| entry["space"].as_str() == Some(undefined.as_str()))
        })
        .unwrap_or(false);
    assert!(
        !listed,
        "listSpaces advertises a space that was never created: {body}"
    );
}

/// A space that exists but holds no repo for this account answers
/// `RepoNotFound`, not `SpaceNotFound`.
///
/// The lexicon declares both, and they mean different things: `SpaceNotFound`
/// for a space that does not exist, `RepoNotFound` for one that does while
/// this account has written nothing into it. The reference keeps them apart --
/// `listRepoOps.ts:56` throws `RepoNotFound` with "Could not find repo for
/// space" when the commit is absent, and reserves `SpaceNotFound` for a
/// missing space.
///
/// This branch collapses both into `SpaceNotFound`, because
/// `live_repo_state` (`actor_store/space/mod.rs:430`) raises
/// `SpaceStoreError::SpaceNotFound` when the repo row is missing, and eight
/// routes read through it -- getRecord, listRecords, listRepoOps, getBlob,
/// listBlobs and getLatestCommit among them.
///
/// Found through Colibri: its community has a `moderation` space and a voice
/// channel that nothing has written to yet, and `listRepoOps` on those told
/// it the space did not exist. A client acting on the declared names reads
/// that as "the space is gone" rather than "nothing to sync yet", which is
/// the misreading Rudy's 12-07 item 5 was about.
#[tokio::test]
async fn an_empty_space_says_repo_not_found_not_space_not_found() {
    let s = setup().await;

    // A space that exists and has never been written to. `createSpace` writes
    // the definition without creating a repo.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({
            "spaceType": "com.example.emptyspace",
            "skey": "self",
            "policy": {"$type": "com.atproto.personalspace.policy"},
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let empty = format!("at:space/{AUTHOR_DID}/com.example.emptyspace/self");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}",
            urlencoding::encode(&empty)
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(status, Status::Ok, "an empty space listed ops: {body}");
    assert_eq!(
        body["error"], "RepoNotFound",
        "an existing space with no repo must not claim the space is missing: {body}"
    );

    // `listRepoOps` does not separate the two cases, and neither does the
    // reference: it reaches `if (!commit) throw RepoNotFound` whether the
    // space is merely empty or was never created, because `assertSpaceRead`
    // is an auth check and the store read does not look for the space. So a
    // space that does not exist answers the same way here.
    let undefined = format!("at:space/{AUTHOR_DID}/com.example.notaspace/self");
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRepoOps?space={}&repo={AUTHOR_DID}",
            urlencoding::encode(&undefined)
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(status, Status::Ok, "{body}");
    assert_eq!(
        body["error"], "RepoNotFound",
        "listRepoOps does not distinguish the two, as the reference does not: {body}"
    );

    // The distinction is kept where it exists. `getSpace` resolves through
    // the definition, so it still separates a space that was never created
    // from one that is merely empty.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space={}",
            urlencoding::encode(&undefined)
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(status, Status::Ok, "{body}");
    assert_eq!(
        body["error"], "SpaceNotFound",
        "getSpace must still call a space that was never created SpaceNotFound: {body}"
    );

    // ... and answers for the empty one, which does have a definition.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getSpace?space={}",
            urlencoding::encode(&empty)
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "getSpace did not answer for an existing but empty space: {body}"
    );
}

/// A write naming a blob that was never uploaded is refused, and leaves no
/// record behind. The repo already holds a record here, so the refusal cannot
/// be read off a repo that was never created: that weaker case is covered in
/// [`blob_upload_and_space_get_blob`], and it passed while this one did not.
///
/// Comail's mail delivery rests on this. An error has to mean the batch did
/// not commit, or an SMTP retry meets a half-written mailbox. Their August
/// 2026 certification of rsky recorded it as the one failing check --
/// "rejected missing-blob write left a durable record" -- in
/// `providers/rsky-certification.json` of `comail-atproto/space-host`, and
/// carried a patch of their own to reorder the write.
#[tokio::test]
async fn a_refused_missing_blob_write_leaves_no_record_among_a_repo_s_records() {
    let s = setup().await;

    // The repo exists and holds a record, so what follows is answered by the
    // repo rather than by its absence.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kalreadyhere",
            "record": {"text": "already here"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let unknown = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": s.space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kmissingblob",
            "record": {
                "text": "missing blob",
                "embed": {"$type": "blob", "ref": {"$link": unknown}, "mimeType": "image/png", "size": 8}
            }
        }),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "BlobNotFound", "{body}");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kmissingblob",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "the refused record stayed readable: {body}"
    );

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&collection={COLLECTION}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let rkeys: Vec<&str> = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["rkey"].as_str().unwrap())
        .collect();
    assert_eq!(
        rkeys,
        ["3kalreadyhere"],
        "the refused record was listed: {body}"
    );
}

/// Comail keeps a mailbox in a space on the account's own PDS: an RFC 5322
/// message as a blob, and three collections of records that name it, written
/// in one batch. This is their round-trip, from the integration test their
/// `patches/rsky-atomic-referenced-blobs.patch` adds, including the denial
/// another account meets when it knows the exact CID.
#[tokio::test]
async fn comail_mailbox_space_round_trips_authority_records() {
    use sha2::Digest as _;

    let s = setup().await;

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.simplespace.createSpace",
        &s.author_token,
        json!({"type": "email.atmos.mailbox", "skey": "primary"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let mailbox = body["uri"].as_str().unwrap().to_string();
    assert_eq!(
        mailbox,
        format!("at://{AUTHOR_DID}/space/email.atmos.mailbox/primary")
    );

    let raw = b"Message-ID: <rsky-mailbox@example.test>\r\nSubject: isolated proof\r\n\r\nprivate body\r\n";
    let response = s
        .client
        .post("/xrpc/com.atproto.repo.uploadBlob")
        .header(ContentType::new("message", "rfc822"))
        .header(bearer(&s.author_token))
        .body(raw.as_slice())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let upload: Value = response.into_json().await.unwrap();
    let blob = upload["blob"].clone();
    let blob_cid = blob["ref"]["$link"].as_str().unwrap().to_string();
    let sha256 = hex::encode(sha2::Sha256::digest(raw));
    let rkey = format!("sha256-{sha256}");
    let folder_rkey = "folder-inbox";

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.applyWrites",
        &s.author_token,
        json!({
            "space": mailbox,
            "repo": AUTHOR_DID,
            "validate": false,
            "writes": [
                {"action": "create", "collection": "email.atmos.folder", "rkey": folder_rkey,
                 "value": {"$type": "email.atmos.folder", "name": "INBOX", "role": "inbox",
                           "uidValidity": 1, "revision": 1, "updatedAt": "1970-01-01T00:00:00Z"}},
                {"action": "create", "collection": "email.atmos.message", "rkey": rkey,
                 "value": {"$type": "email.atmos.message", "raw": blob, "sha256": sha256,
                           "size": raw.len(), "deliveryFingerprint": rkey, "initialMailbox": "INBOX"}},
                {"action": "create", "collection": "email.atmos.messageState", "rkey": rkey,
                 "value": {"$type": "email.atmos.messageState", "message": rkey,
                           "mailboxIds": [folder_rkey], "keywords": ["$seen"],
                           "revision": 1, "updatedAt": "1970-01-01T00:00:00Z"}}
            ]
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["results"].as_array().unwrap().len(), 3, "{body}");

    for collection in [
        "email.atmos.folder",
        "email.atmos.message",
        "email.atmos.messageState",
    ] {
        let (status, body) = get_json(
            &s.client,
            &format!(
                "/xrpc/com.atproto.space.listRecords?space={mailbox}&repo={AUTHOR_DID}&collection={collection}"
            ),
            &s.author_token,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body["records"].as_array().unwrap().len(), 1, "{body}");
    }

    let response = s
        .client
        .get(format!(
            "/xrpc/com.atproto.space.getBlob?space={mailbox}&repo={AUTHOR_DID}&cid={blob_cid}"
        ))
        .header(bearer(&s.author_token))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.into_bytes().await.unwrap(), raw.as_slice());

    // Another account holds a session of its own and the exact CID, and still
    // cannot read the mailbox.
    let response = s
        .client
        .get(format!(
            "/xrpc/com.atproto.space.getBlob?space={mailbox}&repo={AUTHOR_DID}&cid={blob_cid}"
        ))
        .header(bearer(&s.member_token))
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

/// A space whose repo holds no commit yet lists empty rather than refusing.
///
/// The reference reads `space_record` with no repo-state gate
/// (`packages/pds/src/api/com/atproto/space/listRecords.ts`), so a client that
/// reads a space before writing to it gets an empty page. We refused with
/// `RepoNotFound`, which is the error `listRepoOps` owns.
///
/// Found by running Comail's `comail-pds-lab` against the droplet: their
/// `oauth-credential-proof` provisions a mailbox space and reads it before
/// writing, which is what a mail client does with every new mailbox.
#[tokio::test]
async fn list_records_answers_a_space_whose_repo_is_empty() {
    let s = setup().await;
    // setup() creates the space; nothing has been written into it.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&limit=1&excludeValues=true",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "an empty space repo was refused: {body}"
    );
    assert_eq!(body["records"], json!([]), "{body}");
    assert!(body.get("cursor").is_none(), "{body}");
}

/// A deleted space repo is still refused, so the empty-repo change above did
/// not turn a tombstone into an empty page.
#[tokio::test]
async fn list_records_still_refuses_a_deleted_space() {
    let s = setup().await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": s.space, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kbeforedelete", "record": {"text": "before delete"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": s.space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={AUTHOR_DID}&collection={COLLECTION}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_ne!(status, Status::Ok, "a deleted space listed records: {body}");
}

/// A space whose repo holds no commit yet lists its blobs empty, not refused.
///
/// The sibling of `list_records_answers_a_space_whose_repo_is_empty`. The
/// reference's `listBlobs` asserts the caller's read and the account's
/// availability and then reads the blob rows, with no repo-state gate
/// (`packages/pds/src/api/com/atproto/space/listBlobs.ts`), so an empty space
/// repo lists empty.
///
/// Found by Comail's `certify-official-v3-hosted` against the droplet, which
/// failed at its `inspect-blob-inventory` stage: it takes an inventory of a
/// fresh space's records *and blobs* before writing anything, and we answered
/// the blob half with 400 `RepoNotFound`.
#[tokio::test]
async fn list_blobs_answers_a_space_whose_repo_is_empty() {
    let s = setup().await;
    // setup() creates the space; nothing has been written into it.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.listBlobs?space={}&repo={AUTHOR_DID}&limit=1000",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(
        status,
        Status::Ok,
        "an empty space repo was refused: {body}"
    );
    assert_eq!(body["cids"], json!([]), "{body}");
    assert!(body.get("cursor").is_none(), "{body}");
}

/// A space whose repo holds no commit answers its own not-found, not the
/// repo's.
///
/// The third of this family, after `list_records_answers_a_space_whose_repo_is_empty`
/// and `list_blobs_answers_a_space_whose_repo_is_empty`. `getRecord` and
/// `getBlob` do refuse here -- the record and the blob really are absent --
/// but the reference refuses them by name: `RecordNotFound`
/// (`getRecord.ts`) and `BlobNotFound` (`getBlob.ts`, which withholds the
/// distinction between an unreferenced blob and a missing one on purpose).
/// We answered `RepoNotFound` from a gate that ran first.
///
/// Found by Comail's `certify-official-v3-hosted` at its
/// `exercise-unreferenced-blob` stage, which uploads a blob it never
/// references and then requires the host to withhold it with 404, or 400 and
/// the code `BlobNotFound`. `RepoNotFound` does not satisfy that, so a host
/// that behaves correctly still fails certification on the error's name.
#[tokio::test]
async fn get_record_and_get_blob_name_what_is_missing_in_an_empty_space() {
    let s = setup().await;
    // setup() creates the space; nothing has been written into it.
    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=nope",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RecordNotFound", "{body}");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.space.getBlob?space={}&repo={AUTHOR_DID}&cid=bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "BlobNotFound", "{body}");
}

/// Every space write method answers the properties its lexicon declares.
///
/// `applyWrites` was caught carrying an undeclared `commit` by Comail's
/// certification, at a stage that ran only after the write had already
/// succeeded (ISSUE_DRAFTS #33). A sweep of the other space outputs against
/// their lexicons found `createRecord`, `putRecord` and `deleteRecord`
/// carrying the same field. None of their lexicons declare it -- ours are
/// byte-identical to the reference's -- and the reference answers
/// `{uri, cid, validationStatus?}` and `{}` respectively.
///
/// `validationStatus` is declared but not required, so omitting it is fine.
#[tokio::test]
async fn space_write_methods_answer_only_their_declared_properties() {
    let s = setup().await;
    let beta = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/main");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": beta, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kdeclared1", "record": {"text": "create"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(
        body.get("commit").is_none(),
        "createRecord answered an undeclared commit: {body}"
    );
    for key in body.as_object().expect("object").keys() {
        assert!(
            ["uri", "cid", "validationStatus"].contains(&key.as_str()),
            "createRecord answered an undeclared `{key}`: {body}"
        );
    }

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.putRecord",
        &s.author_token,
        json!({"space": beta, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kdeclared2", "record": {"text": "put"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(
        body.get("commit").is_none(),
        "putRecord answered an undeclared commit: {body}"
    );
    for key in body.as_object().expect("object").keys() {
        assert!(
            ["uri", "cid", "validationStatus"].contains(&key.as_str()),
            "putRecord answered an undeclared `{key}`: {body}"
        );
    }

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteRecord",
        &s.author_token,
        json!({"space": beta, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kdeclared2"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(0),
        "deleteRecord's lexicon declares an empty output object: {body}"
    );
}

/// A space deleted before anything was written to it is still refused.
///
/// `delete_space` always flags `space_def`, but its `space_repo` update
/// touches no row when the authority never wrote to the space. The read paths
/// keyed their deleted check on the repo row alone, so such a space read as
/// one that merely has no commit yet: an empty 200 from `listRecords` and
/// `listBlobs`, `RecordNotFound` and `BlobNotFound` from the point lookups,
/// while a deleted space that *had* been written to answered `SpaceDeleted`.
/// Same space state, two different answers.
///
/// Both now answer `RepoNotFound`, which these lexicons declare and
/// `SpaceDeleted` is not among them. It is also what `main` answered for this
/// half, before the `space_def` check took over. The name comes from the
/// reference's `getRepo`, `getLatestCommit` and `listRepoOps`, which throw it
/// once `deleteSpace` has dropped the `space_repo` row; the reference's other
/// four reads have no repo gate and answer an empty list or the specific
/// not-found instead. rsky refuses all seven, as `main` did, and uses the one
/// name for all of them so the two read gates cannot disagree.
///
/// Found by `anarres-llm` reviewing #391.
#[tokio::test]
async fn a_space_deleted_before_its_first_write_is_still_refused() {
    let s = setup().await;
    let skey = "deletedunwritten";
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": skey,
               "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let space = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/{skey}");

    // Deleted without a single write, so `space_repo` has no row to flag.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    for (method, path) in [
        (
            "listRecords",
            format!("/xrpc/com.atproto.space.listRecords?space={space}&repo={AUTHOR_DID}"),
        ),
        (
            "listBlobs",
            format!("/xrpc/com.atproto.space.listBlobs?space={space}&repo={AUTHOR_DID}"),
        ),
        (
            "getRecord",
            format!(
                "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=nope"
            ),
        ),
        (
            "getBlob",
            format!(
                "/xrpc/com.atproto.space.getBlob?space={space}&repo={AUTHOR_DID}&cid=bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr"
            ),
        ),
    ] {
        let (status, body) = get_json(&s.client, &path, &s.author_token).await;
        assert_eq!(status, Status::BadRequest, "{method}: {body}");
        assert_eq!(
            body["error"], "RepoNotFound",
            "{method} did not refuse a deleted space: {body}"
        );
    }
}

/// The other half of the same gate: a space deleted *after* it was written to
/// kept its `space_repo` row, so the read methods answered `SpaceDeleted`.
/// None of their lexicons declares that name either, so this case was already
/// out of step with them on `main` -- see the note on
/// `a_delete_may_be_repeated_but_not_invented`, where `505ce62a` made the
/// same correction for `deleteSpace`: the reference reserves `SpaceDeleted`
/// for authorization requests against a deleted space, not for reads.
///
/// Both halves now answer the declared `RepoNotFound`.
///
/// Reads authenticated with a *space credential* are refused earlier, by the
/// request guard in `rsky-pds/src/space_auth.rs`, which asks the authority's
/// store before any handler runs. It does not answer `SpaceDeleted` either:
/// the guard type the route asks for names the refusal, so these same read
/// methods answer the declared `RepoNotFound` over a credential too. The
/// sweep `sweep_read_refusals_against_their_lexicons` drives both paths, and
/// `a_deleted_space_answers_one_name_on_every_route_a_credential_reaches`
/// pins one route per guard type.
#[tokio::test]
async fn a_space_deleted_after_a_write_reads_as_not_found() {
    let s = setup().await;
    let skey = "deletedwritten";
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": skey,
               "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let space = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/{skey}");

    // Written to first, so `delete_space` has a `space_repo` row to flag.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({
            "space": space,
            "repo": AUTHOR_DID,
            "collection": COLLECTION,
            "rkey": "3kwritten",
            "record": {"text": "written before the delete"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    for (method, path) in [
        (
            "listRecords",
            format!("/xrpc/com.atproto.space.listRecords?space={space}&repo={AUTHOR_DID}"),
        ),
        (
            "listBlobs",
            format!("/xrpc/com.atproto.space.listBlobs?space={space}&repo={AUTHOR_DID}"),
        ),
        (
            "getRecord",
            format!(
                "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kwritten"
            ),
        ),
        (
            "getLatestCommit",
            format!("/xrpc/com.atproto.space.getLatestCommit?space={space}&repo={AUTHOR_DID}"),
        ),
        (
            "listRepoOps",
            format!("/xrpc/com.atproto.space.listRepoOps?space={space}&repo={AUTHOR_DID}"),
        ),
    ] {
        let (status, body) = get_json(&s.client, &path, &s.author_token).await;
        assert_eq!(status, Status::BadRequest, "{method}: {body}");
        assert_eq!(
            body["error"], "RepoNotFound",
            "{method} answered an undeclared error for a deleted space: {body}"
        );
    }
}

/// Sweep the seven space read methods against their vendored lexicons: every
/// name a refusal carries must be one the method declares.
///
/// The sibling of `responses_carry_the_keys_their_lexicons_declare`, for the
/// other half of the wire. A client that decodes strictly reads an error body
/// against the schema too, and a name the schema does not list is as
/// unreadable as an undeclared property.
///
/// This is a round trip for the same reason that one is: the name a route
/// finally sends is chosen deep in shared code -- the mappers `space_error`
/// and `deleted_as_not_found`, and the read gate `readable_repo_state_in` --
/// and no grep of a handler shows it. Only a real request does.
///
/// It is also the check that was missing. #391 shipped `SpaceDeleted` from
/// seven read methods that do not declare it, then replaced it with
/// `SpaceNotFound`, which they do declare but which the reference reserves
/// for a missing host account. Both passed every other test in this file.
///
/// **It covers both ways of authenticating a read.** Each case is driven
/// twice, once with `s.author_token` and once with a space credential minted
/// before the delete, and the two are required to answer the same name: a
/// read gate and a request guard that both answer a legal name, but not the
/// same one, give a caller two answers for one condition depending on how it
/// authenticated, and a declared-name check alone cannot see that.
///
/// It does not cover every route a credential can reach -- `listWriters`,
/// `listRepos`, `registerNotify` and the `getRepoState` alias are in
/// `a_deleted_space_answers_one_name_on_every_route_a_credential_reaches`.
#[tokio::test]
async fn sweep_read_refusals_against_their_lexicons() {
    let s = setup().await;

    // A space deleted after it was written to: its repo row survives as a
    // tombstone.
    let written = "conformwritten";
    let written_uri = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/{written}");
    for body in [json!({"spaceType": SPACE_TYPE, "skey": written,
               "policy": {"$type": "com.atproto.memberspace.policy"}})]
    {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.createSpace",
            &s.author_token,
            body,
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": written_uri, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kconform", "record": {"text": "x"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // A space deleted before any write: it never had a repo row to flag.
    let unwritten = "conformunwritten";
    let unwritten_uri = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/{unwritten}");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": unwritten,
               "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // Minted while the spaces still exist, and used after they are gone: this
    // is the credential a syncer is already holding when a space is deleted,
    // and the only way to reach the request guard in `space_auth.rs`.
    let written_credential = mint_credential_for(&s, &written_uri).await;
    let unwritten_credential = mint_credential_for(&s, &unwritten_uri).await;
    assert!(
        written_credential.is_some() && unwritten_credential.is_some(),
        "both credentials must mint before the delete, or the credential half \
         of this sweep is vacuous"
    );

    for space in [&written_uri, &unwritten_uri] {
        let (status, body) = post_json(
            &s.client,
            "/xrpc/com.atproto.space.deleteSpace",
            &s.author_token,
            json!({"space": space}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }

    // A space that was never created at all.
    let absent = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/conformabsent");

    let reads: Vec<(&str, Box<dyn Fn(&str) -> String>)> = vec![
        (
            "listRecords",
            Box::new(|space: &str| {
                format!("/xrpc/com.atproto.space.listRecords?space={space}&repo={AUTHOR_DID}")
            }),
        ),
        (
            "listBlobs",
            Box::new(|space: &str| {
                format!("/xrpc/com.atproto.space.listBlobs?space={space}&repo={AUTHOR_DID}")
            }),
        ),
        (
            "getRecord",
            Box::new(|space: &str| {
                format!(
                    "/xrpc/com.atproto.space.getRecord?space={space}&repo={AUTHOR_DID}&collection={COLLECTION}&rkey=3kconform"
                )
            }),
        ),
        (
            "getBlob",
            Box::new(|space: &str| {
                format!(
                    "/xrpc/com.atproto.space.getBlob?space={space}&repo={AUTHOR_DID}&cid=bafkreiabcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr"
                )
            }),
        ),
        (
            "getRepo",
            Box::new(|space: &str| {
                format!("/xrpc/com.atproto.space.getRepo?space={space}&repo={AUTHOR_DID}")
            }),
        ),
        (
            "getLatestCommit",
            Box::new(|space: &str| {
                format!("/xrpc/com.atproto.space.getLatestCommit?space={space}&repo={AUTHOR_DID}")
            }),
        ),
        (
            "listRepoOps",
            Box::new(|space: &str| {
                format!("/xrpc/com.atproto.space.listRepoOps?space={space}&repo={AUTHOR_DID}")
            }),
        ),
    ];

    // Each case's own count is pinned, rather than one total across all three.
    // A single floor cannot say what it means to say: the never-created case
    // alone supplies five refusals, enough to clear a floor of fourteen while
    // five of the deleted-case reads had quietly started answering 200.
    //
    // Both deleted cases refuse on all seven. The never-created case refuses
    // on five: `listRecords` and `listBlobs` answer an empty 200 for a space
    // that does not exist, which is the reference's shape rather than an
    // omission -- its `listRecords.ts` asserts the caller's access and then
    // lists the space's rows, with no check that the space was ever created,
    // so an unknown space is an empty one.
    for (case, space, session_expected, credential) in [
        (
            "deleted after a write",
            &written_uri,
            7usize,
            written_credential.as_deref(),
        ),
        (
            "deleted before any write",
            &unwritten_uri,
            7,
            unwritten_credential.as_deref(),
        ),
        // A space that never existed cannot have a credential minted for it,
        // so the session path is the whole of this case.
        ("never created", &absent, 5, None),
    ] {
        // The session path and the credential path reach the same condition
        // by different routes -- the read gate in `readable_repo_state_in`
        // and the request guard in `space_auth.rs` -- and a name declared on
        // one is not thereby declared on the other. Both are swept.
        let mut kinds: Vec<(&str, &str)> = vec![("session", s.author_token.as_str())];
        if let Some(credential) = credential {
            kinds.push(("credential", credential));
        }

        let mut seen: Vec<(&str, Vec<(String, String)>)> = Vec::new();
        for (auth, token) in kinds {
            // The guard refuses before the handler runs, so a credential is
            // turned away on all seven; a session reaches the handler, where
            // `listRecords` and `listBlobs` answer an empty 200 for a space
            // that never existed.
            let expected = if auth == "credential" {
                reads.len()
            } else {
                session_expected
            };
            let mut refusals = 0usize;
            let mut names: Vec<(String, String)> = Vec::new();
            for (method, path_of) in &reads {
                let declared = declared_errors("space", method);
                assert!(
                    !declared.is_empty(),
                    "{method}'s lexicon declares no errors at all, so this check is vacuous"
                );
                let (status, body) = get_json(&s.client, &path_of(space), token).await;
                if status == Status::Ok {
                    continue;
                }
                let name = body["error"].as_str().unwrap_or_default().to_string();
                assert!(
                    declared.contains(&name),
                    "{method} ({case}, {auth}) answered `{name}`, which \
                     com.atproto.space.{method} does not declare. Declared: \
                     {declared:?}. Body: {body}"
                );
                names.push(((*method).to_string(), name));
                refusals += 1;
            }
            assert_eq!(
                refusals, expected,
                "{case} ({auth}): {expected} of the seven reads should refuse, {refusals} did"
            );
            seen.push((auth, names));
        }

        // Declared is not enough: the two paths must agree. A read gate and a
        // request guard that both answer a legal name, but not the same one,
        // give a caller two answers for one condition depending on how it
        // authenticated -- and a declared-name check cannot see that.
        if let ([(_, session_names), (_, credential_names)], ..) = (seen.as_slice(), ()) {
            for (method, session_name) in session_names {
                if let Some((_, credential_name)) = credential_names
                    .iter()
                    .find(|(candidate, _)| candidate == method)
                {
                    assert_eq!(
                        session_name, credential_name,
                        "{method} ({case}) answers `{session_name}` to a session and \
                         `{credential_name}` to a credential; one condition, one name"
                    );
                }
            }
        }
    }
}

/// Every route a space credential can reach, against one deleted space.
///
/// The sweep above covers the seven read methods that take either a session
/// or a credential. Three more routes take a credential and nothing else --
/// `listWriters`, `listRepos`, `registerNotify` -- and one more, the
/// `getRepoState` alias of `getLatestCommit`, takes both. None of those four
/// is in the sweep, and each reaches the deleted space by a different path:
/// the three credential-only routes through `local_space_def`, the alias
/// through the read gate.
///
/// Two things are asserted. Every refusal carries a name that route's own
/// lexicon declares -- `getRepoState` has no lexicon, so it is held to its
/// alias instead. And an alias answers what it is an alias *of*: a caller
/// cannot be told `RepoNotFound` by `getLatestCommit` and `SpaceNotFound` by
/// the same method under its older name.
#[rocket::async_test]
async fn a_deleted_space_answers_one_name_on_every_route_a_credential_reaches() {
    let s = setup().await;

    let skey = "credroutes";
    let space = format!("at:space/{AUTHOR_DID}/{SPACE_TYPE}/{skey}");
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createSpace",
        &s.author_token,
        json!({"spaceType": SPACE_TYPE, "skey": skey,
               "policy": {"$type": "com.atproto.memberspace.policy"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.createRecord",
        &s.author_token,
        json!({"space": space, "repo": AUTHOR_DID, "collection": COLLECTION,
               "rkey": "3kcredroutes", "record": {"text": "x"}}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // Minted before the delete: the credential a syncer is already holding.
    let credential = mint_credential_for(&s, &space)
        .await
        .expect("a credential must mint before the delete, or this test is vacuous");

    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.deleteSpace",
        &s.author_token,
        json!({"space": space}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // -- the alias must answer as the method it aliases -------------------
    let mut alias_names: Vec<(&str, &str, String)> = Vec::new();
    for (auth, token) in [
        ("session", s.author_token.as_str()),
        ("credential", credential.as_str()),
    ] {
        for method in ["getLatestCommit", "getRepoState"] {
            let (status, body) = get_json(
                &s.client,
                &format!("/xrpc/com.atproto.space.{method}?space={space}&repo={AUTHOR_DID}"),
                token,
            )
            .await;
            assert_ne!(
                status,
                Status::Ok,
                "{method} ({auth}) answered 200 for a deleted space: {body}"
            );
            let name = body["error"].as_str().unwrap_or_default().to_string();
            alias_names.push((auth, method, name));
        }
    }
    for auth in ["session", "credential"] {
        let of = |m: &str| {
            alias_names
                .iter()
                .find(|(a, method, _)| *a == auth && *method == m)
                .map(|(_, _, name)| name.clone())
                .unwrap_or_default()
        };
        assert_eq!(
            of("getRepoState"),
            of("getLatestCommit"),
            "getRepoState ({auth}) answers `{}` where getLatestCommit answers `{}`; \
             an alias answers what it is an alias of",
            of("getRepoState"),
            of("getLatestCommit"),
        );
    }

    // -- one route per guard type, each held to its own lexicon -----------
    // `getSpace` is here because it is the only route behind `SpaceMetaAuth`:
    // without it, that guard's name is asserted nowhere.
    for method in ["listWriters", "listRepos", "getSpace"] {
        let declared = declared_errors("space", method);
        assert!(
            !declared.is_empty(),
            "{method}'s lexicon declares no errors at all, so this check is vacuous"
        );
        let (status, body) = get_json(
            &s.client,
            &format!("/xrpc/com.atproto.space.{method}?space={space}"),
            &credential,
        )
        .await;
        assert_ne!(
            status,
            Status::Ok,
            "{method} answered 200 for a deleted space: {body}"
        );
        let name = body["error"].as_str().unwrap_or_default().to_string();
        assert!(
            declared.contains(&name),
            "{method} answered `{name}`, which com.atproto.space.{method} does not \
             declare. Declared: {declared:?}. Body: {body}"
        );
    }

    let declared = declared_errors("space", "registerNotify");
    assert!(
        !declared.is_empty(),
        "registerNotify's lexicon declares no errors at all, so this check is vacuous"
    );
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.space.registerNotify",
        &credential,
        json!({"space": space, "service": "did:web:syncer.invalid"}),
    )
    .await;
    assert_ne!(
        status,
        Status::Ok,
        "registerNotify answered 200 for a deleted space: {body}"
    );
    let name = body["error"].as_str().unwrap_or_default().to_string();
    assert!(
        declared.contains(&name),
        "registerNotify answered `{name}`, which com.atproto.space.registerNotify \
         does not declare. Declared: {declared:?}. Body: {body}"
    );
}

/// `com.atproto.memberspace.defs#member` declares exactly `did`, `read` and
/// `write`. A client that decodes this response strictly against the lexicon
/// -- which is what the 0016 beta asks of one -- rejects a member object
/// carrying a property the lexicon does not name, so an undeclared extra is
/// not a free addition: it is a field every strict reader must be taught
/// before it can read the list at all.
///
/// Read from the vendored lexicon rather than a list written here, so that a
/// property added to the lexicon is admitted without touching this test.
#[tokio::test]
async fn list_members_answers_only_the_properties_its_lexicon_declares() {
    let s = setup().await;
    // `addedAt` and `memberRev` are stamped when access is set, so put the
    // member again: a row that never carried them could pass this vacuously.
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.author_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let declared = declared_member_properties();
    let members = body["members"].as_array().expect("a member list");
    assert!(
        !members.is_empty(),
        "the fixture enrols a member, so an empty list would not test anything: {body}"
    );
    for member in members {
        let undeclared: Vec<&str> = member
            .as_object()
            .expect("a member object")
            .keys()
            .map(String::as_str)
            .filter(|name| !declared.iter().any(|declared| declared == name))
            .collect();
        assert!(
            undeclared.is_empty(),
            "listMembers answered {undeclared:?}, which \
             com.atproto.memberspace.defs#member does not declare (it declares \
             {declared:?}): {body}"
        );
    }
}

/// The properties `com.atproto.memberspace.defs#member` declares.
fn declared_member_properties() -> Vec<String> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lexicons")
        .join("com")
        .join("atproto")
        .join("memberspace")
        .join("defs.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{} is not vendored: {err}", path.display()));
    let doc: Value = serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("{} is not valid JSON: {err}", path.display()));
    let properties = doc["defs"]["member"]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{} has no defs#member properties", path.display()));
    properties.keys().cloned().collect()
}

/// The deprecated `com.atproto.simplespace.listMembers` is a different wire
/// from the beta's: it answers `memberRev` and `addedAt` and leaves out
/// `read`/`write`, and the clients written against it require exactly that.
/// It has no vendored lexicon to conform to, and keeps its shape while the
/// beta route is brought in line with the lexicon it does have.
#[tokio::test]
async fn the_legacy_simplespace_member_list_keeps_its_own_fields() {
    let s = setup().await;
    let (status, body) = post_json(
        &s.client,
        "/xrpc/com.atproto.memberspace.putMember",
        &s.author_token,
        json!({"space": s.space, "did": MEMBER_DID, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    let (status, body) = get_json(
        &s.client,
        &format!(
            "/xrpc/com.atproto.simplespace.listMembers?space={}",
            s.space
        ),
        &s.author_token,
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let member = body["members"]
        .as_array()
        .expect("a member list")
        .iter()
        .find(|member| member["did"] == MEMBER_DID)
        .unwrap_or_else(|| panic!("the enrolled member is listed: {body}"));
    assert!(
        member["memberRev"]
            .as_str()
            .is_some_and(|rev| !rev.is_empty()),
        "the legacy list carries a memberRev: {body}"
    );
    assert!(
        member["addedAt"]
            .as_str()
            .is_some_and(|stamp| !stamp.is_empty()),
        "the legacy list carries an addedAt: {body}"
    );
    assert!(
        member.get("read").is_none() && member.get("write").is_none(),
        "the legacy list leaves out read/write: {body}"
    );
}
