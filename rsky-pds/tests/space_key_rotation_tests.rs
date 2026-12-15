//! A space authority that rotates its `#atproto` key.
//!
//! 0016 §Space authority: an authority "is resolved like any other atproto
//! account", and the key that signs its service auth is whatever its DID
//! document lists **now**. Rotating a signing key is an ordinary account
//! operation, so a repo host that remembers the old one stops accepting the
//! authority until it forgets.
//!
//! `resolve_signing_did_key` resolves with the cache allowed
//! (`ensure_resolve(did, None)`) and nothing re-resolves when a signature
//! fails, so rsky keeps checking against the pre-rotation key for as long as
//! the identity cache holds it — an hour by default.
//!
//! Found by the happyproto/conformance row `cred.service-auth-after-key-change`,
//! which rotates the authority's key and allows 30 seconds. It had been hidden:
//! while every refusal answered 500 the catalogue pended the row as transient,
//! and only once refusals became 401 did it start failing. rsky's own log named
//! the cause — a token headed `{"alg":"ES256"}` checked against a resolved
//! `did:key:zQ3s…`, which is secp256k1: the key from before the rotation.
//!
//! A member that rotates its key is the same question asked of a delegation
//! token, which its PDS signs: the space host checks it against the key the
//! member's document names now.
//!
//! Its own binary because `PDS_DID_PLC_URL` is process-global and `serve_in`
//! spawns onto the calling runtime, so one test binary gets one harness — see
//! `space_service_auth_tests.rs`.

mod common;

use common::{get_admin_token, serve_in, start_container_reachable_plc};
use rsky_crypto::utils::encode_did_key;
use rsky_pds::space_auth::{mint_delegation_token, mint_space_service_token};
use rsky_space::space_id::SpaceId;
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::{json, Value};

const REVOKED_LXM: &str = "com.atproto.space.notifyCredentialsRevoked";
const AUTHORITY: &str = "did:plc:rotatingauthority99999";
const MEMBER: &str = "did:plc:rotatingmember99999999";

/// The P-256 key a syncer asks for its credential to be bound to.
fn credential_key() -> String {
    let key = p256::ecdsa::SigningKey::from_slice(&[0x31u8; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    rsky_crypto::did::format_did_key(
        rsky_crypto::constants::P256_JWT_ALG.to_string(),
        point.as_bytes().to_vec(),
    )
    .unwrap()
}

/// The authority's key before and after the rotation. Both secp256k1: the
/// conformance row crosses curves, but the staleness is the same either way
/// and a same-curve rotation needs no second JWT signer to show it.
fn key_before() -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x31u8; 32]).unwrap())
}

fn key_after() -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x5du8; 32]).unwrap())
}

/// Publishes `key` as `did`'s `#atproto` method, replacing whatever the test
/// PLC held for it. A PLC operation is how a rotation reaches a host.
async fn publish_key(http: &reqwest::Client, plc_port: u16, did: &str, key: &Keypair) {
    let status = http
        .post(format!("http://127.0.0.1:{plc_port}/{did}"))
        .json(&json!({
            "alsoKnownAs": ["at://rotating.authority.test"],
            "verificationMethods": { "atproto": encode_did_key(&key.public_key()) },
            "rotationKeys": [],
            "services": { "atproto_pds": {
                "type": "AtprotoPersonalDataServer",
                "endpoint": "https://authority.invalid" } }
        }))
        .send()
        .await
        .expect("publish the authority")
        .status();
    assert!(status.is_success(), "test plc refused the op: {status}");
}

/// A revocation of a jti nobody holds, signed by `key`. The host must accept
/// it whenever `key` is the one the authority's document names.
async fn revoke_nothing(
    http: &reqwest::Client,
    pds_port: u16,
    account_did: &str,
    key: &Keypair,
) -> (u16, String) {
    let token = mint_space_service_token(key, AUTHORITY, account_did, REVOKED_LXM)
        .expect("mint the authority's service token");
    let res = http
        .post(format!("http://127.0.0.1:{pds_port}/xrpc/{REVOKED_LXM}"))
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({
            "space": format!("at:space/{AUTHORITY}/com.example.forum/general"),
            "credentials": ["0123456789abcdef0123456789abcdef"],
        }))
        .send()
        .await
        .expect("send the revocation");
    let status = res.status().as_u16();
    (status, res.text().await.unwrap_or_default())
}

/// The account's DID and its access token.
async fn create_account_over_http(http: &reqwest::Client, port: u16) -> (String, String) {
    let invite = http
        .post(format!(
            "http://127.0.0.1:{port}/xrpc/com.atproto.server.createInviteCode"
        ))
        .header("authorization", get_admin_token())
        .json(&json!({ "useCount": 1 }))
        .send()
        .await
        .expect("invite")
        .json::<Value>()
        .await
        .expect("invite json")["code"]
        .as_str()
        .expect("a code")
        .to_string();
    let account = http
        .post(format!(
            "http://127.0.0.1:{port}/xrpc/com.atproto.server.createAccount"
        ))
        .json(&json!({
            "email": "rotate@example.com",
            "handle": format!("rotate{}.rsky.com", std::process::id()),
            "password": "rotate-pw-123",
            "inviteCode": invite,
        }))
        .send()
        .await
        .expect("create the account")
        .json::<Value>()
        .await
        .expect("account json");
    let field = |name: &str| {
        account[name]
            .as_str()
            .unwrap_or_else(|| panic!("createAccount answered {account}"))
            .to_string()
    };
    (field("did"), field("accessJwt"))
}

#[tokio::test]
async fn an_authority_that_rotates_its_key_is_still_accepted() {
    let plc_port = start_container_reachable_plc();
    std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{plc_port}"));

    let dir = tempfile::tempdir().expect("temp dir");
    let pds_port = serve_in(dir.path()).await;
    let http = reqwest::Client::new();
    let (account_did, access) = create_account_over_http(&http, pds_port).await;

    // Before the rotation: accepted, and the document is now in the cache.
    publish_key(&http, plc_port, AUTHORITY, &key_before()).await;
    let (status, body) = revoke_nothing(&http, pds_port, &account_did, &key_before()).await;
    assert_eq!(status, 200, "the first key was refused: {body}");

    // The rotation. From here the old key signs nothing the document names.
    publish_key(&http, plc_port, AUTHORITY, &key_after()).await;

    // The new key must be accepted. Nothing invalidates the cache, so rsky
    // checks against the key it remembers and refuses this.
    let (status, body) = revoke_nothing(&http, pds_port, &account_did, &key_after()).await;
    assert_eq!(status, 200, "the rotated key was refused: {body}");

    // And the old key must stop working, or the rotation bought nothing.
    let (status, _) = revoke_nothing(&http, pds_port, &account_did, &key_before()).await;
    assert_eq!(status, 401, "the pre-rotation key was still accepted");

    a_member_that_rotates_its_key_is_still_admitted(
        &http,
        plc_port,
        pds_port,
        &account_did,
        &access,
    )
    .await;
}

/// The same for a member of a space this host answers for, whose delegation
/// token is signed by another host with the member's key.
async fn a_member_that_rotates_its_key_is_still_admitted(
    http: &reqwest::Client,
    plc_port: u16,
    pds_port: u16,
    authority: &str,
    access: &str,
) {
    let space = SpaceId::new(authority, "com.example.forum", "general");
    let call = |nsid: &str, token: Option<&str>, body: Value| {
        let request = http
            .post(format!("http://127.0.0.1:{pds_port}/xrpc/{nsid}"))
            .json(&body);
        let request = match token {
            Some(token) => request.header("authorization", format!("Bearer {token}")),
            None => request,
        };
        async move {
            let response = request.send().await.expect("the PDS answers");
            let status = response.status().as_u16();
            (status, response.text().await.unwrap_or_default())
        }
    };
    let (status, body) = call(
        "com.atproto.space.createSpace",
        Some(access),
        json!({
            "spaceType": space.space_type,
            "skey": space.skey,
            "policy": { "$type": "com.atproto.memberspace.policy" },
        }),
    )
    .await;
    assert_eq!(status, 200, "createSpace: {body}");
    let (status, body) = call(
        "com.atproto.memberspace.putMembers",
        Some(access),
        json!({
            "space": space.space_ref(),
            "members": [{ "did": MEMBER, "read": true, "write": true }],
        }),
    )
    .await;
    assert_eq!(status, 200, "putMembers: {body}");

    let authorize = |key: Keypair| {
        let delegation = mint_delegation_token(&key, MEMBER, &space).expect("mint");
        call(
            "com.atproto.space.authorizeSpaceSync",
            None,
            json!({
                "space": space.space_ref(),
                "credentialKey": credential_key(),
                "delegationToken": delegation,
            }),
        )
    };
    publish_key(http, plc_port, MEMBER, &key_before()).await;
    let (status, body) = authorize(key_before()).await;
    assert_eq!(status, 200, "the first key was refused: {body}");

    publish_key(http, plc_port, MEMBER, &key_after()).await;
    let (status, body) = authorize(key_after()).await;
    assert_eq!(status, 200, "the rotated key was refused: {body}");
    let (status, body) = authorize(key_before()).await;
    assert_eq!(status, 400, "the pre-rotation key was accepted: {body}");
    assert!(body.contains("InvalidDelegationToken"), "{body}");
}
