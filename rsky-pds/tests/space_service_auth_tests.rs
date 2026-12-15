//! Service auth from a space authority this PDS does not host.
//!
//! The 0016 beta says a space authority "is resolved like any other atproto
//! account ... its `#atproto` key signs the space's credentials and any
//! service auth it sends as the authority" (§Space authority). A repo host
//! that holds a member's repo therefore has to accept service auth from an
//! authority living somewhere else, verified against that authority's DID
//! document.
//!
//! `resolve_signing_did_key` answers a local DID from the actor store and a
//! remote one from its DID document. Only the local half was covered. These
//! tests drive the remote half over real HTTP, which is how the
//! happyproto/conformance row `cred.service-auth-after-key-change` reaches it.
//!
//! Its own binary: `PDS_DID_PLC_URL` has to name this test's PLC before
//! `init_env` runs, and that is a `call_once` for the whole process.

mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{get_admin_token, serve_in, start_container_reachable_plc};
use rsky_crypto::utils::encode_did_key;
use rsky_pds::space_auth::{
    mint_space_service_token, now_secs, sign_with_keypair, SPACE_SERVICE_CLOCK_SKEW_SECS,
    SPACE_SERVICE_TOKEN_TTL_SECS,
};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::{json, Value};

const REVOKED_LXM: &str = "com.atproto.space.notifyCredentialsRevoked";
const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "general";

/// A secp256k1 keypair, fixed so a failure is reproducible.
fn authority_keypair() -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x27u8; 32]).unwrap())
}

/// Publishes `did` in the test PLC with `key` as its `#atproto` method, the
/// way a space authority hosted elsewhere would appear to this PDS.
async fn publish_authority(plc_port: u16, did: &str, key: &Keypair) {
    let did_key = encode_did_key(&key.public_key());
    let body = json!({
        "alsoKnownAs": [format!("at://{}.authority.test", did.trim_start_matches("did:plc:"))],
        "verificationMethods": { "atproto": did_key },
        "rotationKeys": [],
        "services": {
            "atproto_pds": {
                "type": "AtprotoPersonalDataServer",
                "endpoint": "https://authority.invalid"
            }
        }
    });
    let status = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{plc_port}/{did}"))
        .json(&body)
        .send()
        .await
        .expect("publish the authority to the test plc")
        .status();
    assert!(
        status.is_success(),
        "test plc refused the genesis op: {status}"
    );
}

struct Harness {
    plc_port: u16,
    pds_port: u16,
    account_did: String,
    authority_did: String,
    key: Keypair,
}

/// A PDS holding one account, and a space authority published elsewhere.
///
/// Built once per test binary, because two things forbid building it twice.
/// `PDS_DID_PLC_URL` is process-global, so a second build leaves the first
/// test resolving against the second's PLC -- the authority is not there, the
/// resolution fails, and a resolution failure is not an `AuthError`, so the
/// answer is a 500 and a test reads it as the bug it is meant to catch. And
/// `serve_in` spawns onto the calling runtime, which `#[tokio::test]` gives
/// each test its own of, so a server built in one test dies when that test
/// ends. Hence one `#[tokio::test]` below driving every case in turn.
async fn harness() -> (tempfile::TempDir, Harness) {
    let plc_port = start_container_reachable_plc();
    std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{plc_port}"));

    let dir = tempfile::tempdir().expect("temp dir");
    let pds_port = serve_in(dir.path()).await;

    // An account on this PDS: the audience of the authority's notice, and
    // what makes the audience check pass.
    let account_did = create_account_over_http(pds_port).await;

    let key = authority_keypair();
    let authority_did = "did:plc:foreignauthority2727272".to_string();
    publish_authority(plc_port, &authority_did, &key).await;

    (
        dir,
        Harness {
            plc_port,
            pds_port,
            account_did,
            authority_did,
            key,
        },
    )
}

async fn create_account_over_http(port: u16) -> String {
    let client = reqwest::Client::new();
    let handle = format!("svcauth{}.rsky.com", std::process::id());
    let invite: Value = client
        .post(format!(
            "http://127.0.0.1:{port}/xrpc/com.atproto.server.createInviteCode"
        ))
        .header("authorization", get_admin_token())
        .json(&json!({ "useCount": 1 }))
        .send()
        .await
        .expect("create an invite code")
        .json()
        .await
        .expect("invite code json");
    let body: Value = client
        .post(format!(
            "http://127.0.0.1:{port}/xrpc/com.atproto.server.createAccount"
        ))
        .json(&json!({
            "email": "svcauth@example.com",
            "handle": handle,
            "password": "svc-auth-pw-123",
            "inviteCode": invite["code"],
        }))
        .send()
        .await
        .expect("create the account")
        .json()
        .await
        .expect("account json");
    body["did"]
        .as_str()
        .unwrap_or_else(|| panic!("createAccount answered {body}"))
        .to_string()
}

/// A service token with claims of the caller's choosing, signed the way
/// `mint_space_service_token` signs: each of the checks in
/// `verify_space_service_token` refuses a token that differs in exactly one
/// way, and each refusal has to be an authentication failure rather than a
/// 500.
fn mint_claims(key: &Keypair, iss: &str, aud: &str, lxm: &str, iat: u64, exp: u64) -> String {
    let header = json!({"typ": "JWT", "alg": rsky_crypto::constants::SECP256K1_JWT_ALG});
    let claims = json!({
        "iss": iss, "aud": aud, "iat": iat, "exp": exp, "lxm": lxm,
        "jti": "0123456789abcdef",
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let sig = sign_with_keypair(key, signing_input.as_bytes()).expect("sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// Sends `token` as a revocation of a jti nobody holds, and answers the status.
async fn revoke_nothing(h: &Harness, token: &str) -> (u16, String) {
    let space = format!("at:space/{}/{SPACE_TYPE}/{SKEY}", h.authority_did);
    let res = reqwest::Client::new()
        .post(format!(
            "http://127.0.0.1:{}/xrpc/{REVOKED_LXM}",
            h.pds_port
        ))
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({ "space": space, "credentials": ["0123456789abcdef0123456789abcdef"] }))
        .send()
        .await
        .expect("send the revocation");
    let status = res.status().as_u16();
    (status, res.text().await.unwrap_or_default())
}

/// Service auth from an authority this PDS does not host: the control the
/// conformance row `cred.service-auth-after-key-change` begins with, and every
/// way the same call can be refused.
///
/// One test, because the harness can only be built once -- see `harness`.
#[tokio::test]
async fn service_auth_from_an_authority_we_do_not_host() {
    let (_dir, h) = harness().await;
    a_foreign_authority_may_revoke(&h).await;
    a_refused_token_is_an_auth_failure(&h).await;
    every_way_a_token_is_refused(&h).await;
    a_directory_that_does_not_answer_is_not_a_refusal(&h).await;
}

/// A token is refused for what is wrong with it. When this host cannot find
/// out -- the issuer's directory does not answer -- that is the host's
/// failure, and it answers 500, not 401: an authority that retries a
/// revocation on 5xx and gives up on 401 must not be told to give up.
async fn a_directory_that_does_not_answer_is_not_a_refusal(h: &Harness) {
    let now = now_secs();
    // A did:web whose host refuses the connection: nothing listens on port 1.
    let token = mint_claims(
        &h.key,
        "did:web:localhost%3A1",
        &h.account_did,
        REVOKED_LXM,
        now,
        now + 60,
    );
    let (status, body) = revoke_nothing(h, &token).await;
    assert_eq!(status, 500, "an unreachable directory answered: {body}");
}

/// The control call of the conformance row `cred.service-auth-after-key-change`:
/// a space authority this PDS does not host revokes a jti nobody holds, and
/// the host must accept it.
///
/// This is the remote branch of `resolve_signing_did_key`, which nothing
/// else exercises end to end.
async fn a_foreign_authority_may_revoke(h: &Harness) {
    let token = mint_space_service_token(&h.key, &h.authority_did, &h.account_did, REVOKED_LXM)
        .expect("mint the authority's service token");
    let (status, body) = revoke_nothing(h, &token).await;
    assert_eq!(status, 200, "the host refused the authority: {body}");
}

/// Whatever the verdict on the signature, a token this host will not accept
/// is an authentication failure, not an internal error. The reference answers
/// 401; a 500 also hides the row from the conformance suite, which treats 5xx
/// as transient and pends rather than fails.
async fn a_refused_token_is_an_auth_failure(h: &Harness) {
    let token = mint_space_service_token(&h.key, &h.authority_did, &h.account_did, REVOKED_LXM)
        .expect("mint the authority's service token");
    // Flip one bit of the signature itself and re-encode, so the token stays
    // well-formed base64 and a decoding error cannot stand in for the
    // signature check. Only the signature check can refuse this token.
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let encoded = parts.pop().expect("a signature segment");
    let mut sig = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .expect("the minted signature is base64");
    sig[0] ^= 0x01;
    parts.push(URL_SAFE_NO_PAD.encode(&sig));
    let (status, body) = revoke_nothing(h, &parts.join(".")).await;
    assert_eq!(status, 401, "a refused token answered {status}: {body}");
}

/// Each way `verify_space_service_token` can refuse a token answers 401, not
/// 500. Before the fix every one of these was an `InternalServerError`: the
/// refusals are `bail!`s on bare strings, and the anyhow conversion had no arm
/// for them. One test over all of them, because the arms share a single
/// failure mode and a 500 on any one of them hides the row from conformance,
/// which treats 5xx as transient.
async fn every_way_a_token_is_refused(h: &Harness) {
    let now = now_secs();
    let other_did = "did:plc:nobodythispdshosts2727";

    // A well-formed token to take segments from.
    let minted = mint_claims(
        &h.key,
        &h.authority_did,
        &h.account_did,
        REVOKED_LXM,
        now,
        now + 60,
    );
    let segments: Vec<&str> = minted.split('.').collect();
    let (header, payload) = (segments[0], segments[1]);

    // An issuer that is published, with a document that names no key this
    // host can read.
    let keyless = "did:plc:keylessissuer272727272727";
    let status = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/{keyless}", h.plc_port))
        .json(&json!({
            "alsoKnownAs": ["at://keyless.authority.test"],
            "verificationMethods": {},
            "rotationKeys": [],
            "services": {},
        }))
        .send()
        .await
        .expect("publish the keyless issuer")
        .status();
    assert!(status.is_success(), "test plc refused the op: {status}");

    let cases: Vec<(&str, String)> = vec![
        ("not three segments", "one.two".to_string()),
        (
            "an issuer whose document names no usable key",
            mint_claims(&h.key, keyless, &h.account_did, REVOKED_LXM, now, now + 60),
        ),
        (
            "a payload that is not base64",
            format!("{header}.!!!.{}", segments[2]),
        ),
        (
            "a payload that is not the claims",
            format!(
                "{header}.{}.{}",
                URL_SAFE_NO_PAD.encode(b"not json"),
                segments[2]
            ),
        ),
        (
            // Signed, addressed and bound correctly, by an issuer whose DID
            // nobody has published.
            "an issuer that does not resolve",
            mint_claims(
                &h.key,
                "did:plc:nobodypublishedthis272727",
                &h.account_did,
                REVOKED_LXM,
                now,
                now + 60,
            ),
        ),
        (
            "a signature that is not base64",
            format!("{header}.{payload}.!!!"),
        ),
        (
            "a signature of the wrong length",
            format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode([1u8, 2, 3])),
        ),
        (
            "expired",
            mint_claims(
                &h.key,
                &h.authority_did,
                &h.account_did,
                REVOKED_LXM,
                now - 10,
                now - 1,
            ),
        ),
        (
            "iat in the future",
            mint_claims(
                &h.key,
                &h.authority_did,
                &h.account_did,
                REVOKED_LXM,
                now + SPACE_SERVICE_CLOCK_SKEW_SECS + 60,
                now + 600,
            ),
        ),
        (
            "iat too old",
            mint_claims(
                &h.key,
                &h.authority_did,
                &h.account_did,
                REVOKED_LXM,
                now - SPACE_SERVICE_TOKEN_TTL_SECS - SPACE_SERVICE_CLOCK_SKEW_SECS - 60,
                now + 600,
            ),
        ),
        (
            "an audience that is neither the authority nor an account here",
            mint_claims(
                &h.key,
                &h.authority_did,
                other_did,
                REVOKED_LXM,
                now,
                now + 60,
            ),
        ),
        (
            "bound to another method",
            mint_claims(
                &h.key,
                &h.authority_did,
                &h.account_did,
                "com.atproto.space.notifyWrite",
                now,
                now + 60,
            ),
        ),
    ];

    let mut answers = Vec::new();
    for (what, token) in &cases {
        let (status, _) = revoke_nothing(h, token).await;
        answers.push((*what, status));
    }
    let refused: Vec<(&str, u16)> = cases.iter().map(|(what, _)| (*what, 401)).collect();
    assert_eq!(
        answers, refused,
        "a refusal answered something other than 401"
    );
}
