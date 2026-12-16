//! A space credential signed with a key the authority has just rotated to.
//!
//! `space_key_rotation_tests.rs` covers the same staleness on the service-auth
//! path. This is the other place the authority's `#atproto` key is resolved:
//! the credential guard (`space_auth.rs`), which checks a credential's
//! signature before it looks the space up at all. Both resolved with the cache
//! allowed, and neither re-resolved when a signature failed.
//!
//! What it costs a deployment: a space credential lives ten minutes by default
//! and an hour at most, so after an authority rotates its `#atproto` key every
//! credential it mints is refused by a repo host still holding the old
//! document — until that host's identity cache turns over, an hour by default.
//! The reader did nothing wrong and has no way to tell.
//!
//! The space itself is never created. The guard resolves the authority's key
//! and checks the binding before any space lookup, so a credential for a space
//! this host does not hold still exercises the whole signature path: what
//! changes after a rotation is whether the request is refused *as an
//! authentication failure* or carries on to fail for the honest reason that
//! the space is not here.

mod common;

use common::{create_active_account, get_client_in, set_published_signing_key};
use rocket::http::{Header, Status};
use rocket::local::asynchronous::Client;
use rsky_crypto::utils::encode_did_key;
use rsky_pds::account_manager::AccountManager;
use rsky_pds::actor_store::ActorStore;
use rsky_space::credential::{encode, Confirmation, JwtHeader, SpaceClaims, CREDENTIAL_TYP};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// A space on an authority this host does not hold.
const AUTHORITY: &str = "did:plc:credentialrotation7777";
const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "general";

fn space_uri() -> String {
    format!("at:space/{AUTHORITY}/{SPACE_TYPE}/{SKEY}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The authority's key before and after the rotation.
fn key_before() -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x41u8; 32]).unwrap())
}

fn key_after() -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x6bu8; 32]).unwrap())
}

/// The tests here publish one key after another in the one mock directory.
static DIRECTORY: Mutex<()> = Mutex::const_new(());

/// What the mock directory publishes as the authority's `#atproto` method.
/// Calling it again is the rotation.
fn publish(key: &Keypair) {
    set_published_signing_key(Some(encode_did_key(&key.public_key())));
}

/// A P-256 signing key as the `did:key` a credential's `cnf.kid` names.
fn p256_did_key(key: &p256::ecdsa::SigningKey) -> String {
    let sec1 = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    rsky_crypto::did::format_did_key(rsky_crypto::constants::P256_JWT_ALG.to_string(), sec1)
        .expect("a p256 did:key")
}

/// A credential for `space_uri()`, issued by the authority and bound to
/// `reader`, signed by `authority_key`.
fn credential_for(authority_key: &Keypair, reader: &p256::ecdsa::SigningKey) -> String {
    let reader_did_key = p256_did_key(reader);
    let header = JwtHeader {
        typ: CREDENTIAL_TYP.to_string(),
        alg: rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
        // The beta fixes a credential's kid at #atproto, and the verifier
        // resolves exactly that fragment.
        kid: Some("#atproto".to_string()),
    };
    let now = now_secs();
    let claims = SpaceClaims {
        iss: AUTHORITY.to_string(),
        sub: space_uri(),
        aud: None,
        iat: now,
        exp: now + 600,
        jti: format!("rotation-{now}"),
        cnf: Some(Confirmation::kid(&reader_did_key).expect("a p256 did:key")),
    };
    encode(&header, &claims, |input| {
        rsky_pds::space_auth::sign_with_keypair(authority_key, input)
    })
    .expect("mint the credential")
}

/// Presents `credential` on a credential-authenticated read, and answers what
/// the host made of it.
async fn present(
    client: &Client,
    credential: &str,
    reader: &p256::ecdsa::SigningKey,
) -> (Status, Value) {
    // The audience of a space-host route is the authority (§Presenting a
    // credential).
    let headers = rsky_space::http_signature::sign_credential_use(credential, AUTHORITY, reader);
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            space_uri()
        ))
        .header(Header::new("authorization", headers.authorization))
        .header(Header::new("atproto-space-audience", headers.audience))
        .header(Header::new("signature-input", headers.signature_input))
        .header(Header::new("signature", headers.signature))
        .dispatch()
        .await;
    let status = response.status();
    let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// A refusal that says "your credential is no good", as against one that says
/// "this host does not hold that space".
fn refused_on_auth(status: Status, body: &Value) -> bool {
    status == Status::Unauthorized
        || body["error"].as_str() == Some("AuthenticationRequired")
        || body["error"].as_str() == Some("InvalidToken")
}

/// An account that moves to another host leaves its store behind,
/// deactivated, with the key it signed with here. Its credentials are its new
/// host's from then on, signed with the key its document names.
#[tokio::test]
async fn a_credential_of_an_account_that_moved_away_is_checked_with_its_new_key() {
    let _directory = DIRECTORY.lock().await;
    let dir = tempfile::tempdir().expect("temp dir");
    let client = get_client_in(dir.path()).await;
    create_active_account(&client, AUTHORITY, "moved").await;
    let reader = p256::ecdsa::SigningKey::from_slice(&[0x52; 32]).expect("a reader key");
    let stores = client.rocket().state::<ActorStore>().unwrap();
    let kept_here = stores.keypair(AUTHORITY).await.unwrap();
    publish(&key_after());

    let (status, body) = present(&client, &credential_for(&kept_here, &reader), &reader).await;
    assert!(!refused_on_auth(status, &body), "{status} {body}");

    let accounts = client.rocket().state::<AccountManager>().unwrap();
    accounts.deactivate_account(AUTHORITY, None).await.unwrap();
    let (status, body) = present(&client, &credential_for(&key_after(), &reader), &reader).await;
    assert!(!refused_on_auth(status, &body), "{status} {body}");
    let (status, body) = present(&client, &credential_for(&kept_here, &reader), &reader).await;
    assert!(refused_on_auth(status, &body), "{status} {body}");
}

#[tokio::test]
async fn a_credential_signed_with_a_rotated_authority_key_is_accepted() {
    let _directory = DIRECTORY.lock().await;
    let dir = tempfile::tempdir().expect("temp dir");
    let client = get_client_in(dir.path()).await;
    let reader = p256::ecdsa::SigningKey::from_slice(&[0x52; 32]).expect("a reader key");

    // Before the rotation. The signature verifies, so the request gets past
    // the guard and fails for the honest reason: the space is not here. That
    // also puts the authority's document in the cache.
    publish(&key_before());
    let (before_status, before_body) =
        present(&client, &credential_for(&key_before(), &reader), &reader).await;
    assert!(
        !refused_on_auth(before_status, &before_body),
        "the first key was refused on auth grounds: {before_status} {before_body}"
    );

    // The rotation.
    publish(&key_after());

    // A credential minted with the new key must be treated the same way. It
    // is not: the cached document still names the old key, so the signature
    // check fails and the answer is an authentication failure.
    let (after_status, after_body) =
        present(&client, &credential_for(&key_after(), &reader), &reader).await;
    assert!(
        !refused_on_auth(after_status, &after_body),
        "a credential signed with the rotated key was refused on auth grounds: {after_status} {after_body}"
    );
    assert_eq!(
        after_status, before_status,
        "the rotated key took a different path: {after_body}"
    );

    // And a credential still signed with the retired key must be refused, or
    // the rotation bought nothing.
    let (stale_status, stale_body) =
        present(&client, &credential_for(&key_before(), &reader), &reader).await;
    assert!(
        refused_on_auth(stale_status, &stale_body),
        "the retired key was still accepted: {stale_status} {stale_body}"
    );
}
