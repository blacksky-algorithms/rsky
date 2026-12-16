//! A second implementation's client reading a space out of rsky.
//!
//! `space_reference_client_tests.rs` does this with the reference's own
//! `@atproto/lex-space`. This one uses atproto-crates' `atproto-space-client`
//! — a separate Rust implementation of 0016, by another author, tracking the
//! same beta. Two independent readers agreeing is a different claim from one
//! reader agreeing, and the one that catches a wire format that happens to
//! suit the reference.
//!
//! The client lives in `scripts/crates-client/`, outside rsky's workspace: its
//! dependency is a git revision at tangled.org, and no rsky build should have
//! to fetch it. Without that binary built the test says it skipped and passes,
//! as the Docker- and Node-gated tests do.
//!
//! Its own binary, and for a sharper reason than the others: the client builds
//! its own DPoP proofs, rsky checks a proof's `htu` against
//! `public_url + path`, and `public_url` is `http://localhost:{PDS_PORT}` only
//! when `PDS_HOSTNAME` is `localhost`. So the port is chosen first and both
//! variables are set before `init_env`'s `call_once`.

mod common;

use common::oauth::{
    authorize_path, dpop_key, dpop_proof, extract_csrf, form_encode, loopback_client_id, par_body,
    PKCE_VERIFIER, REDIRECT_URI,
};
use common::{get_admin_token, serve_in_on, start_container_reachable_plc};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::PathBuf;

const EMAIL: &str = "foo@example.com";
const PASSWORD: &str = "password";
const HANDLE: &str = "foo.rsky.com";

const SCOPE: &str = "atproto space:com.example.forum?collection=com.example.post";
const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "general";
const COLLECTION: &str = "com.example.post";
const RKEY: &str = "3kfirst";
const TEXT: &str = "read by the crates client";
/// The bytes behind `common::oauth::dpop_key`, handed to the client so its
/// proofs are signed by the key the access token is bound to.
const DPOP_KEY_HEX: &str = "5151515151515151515151515151515151515151515151515151515151515151";

fn client_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .join("scripts/crates-client/target/debug/crates-client")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .unwrap()
        .port()
}

/// The device cookie a response sets.
///
/// A response can carry two `device-id` headers: a removal for the old path
/// (`Max-Age=0`, empty value) and then the real one. Taking the first finds
/// the empty one, and the next request is refused with "request was initiated
/// from another device" -- which is what it did.
fn device_cookie(response: &reqwest::Response) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.strip_prefix("device-id="))
        .map(|rest| rest.split(';').next().unwrap_or("").to_string())
        .filter(|value| !value.is_empty())
        .next_back()
        .expect("a device cookie")
}

async fn form_post(
    http: &reqwest::Client,
    url: &str,
    body: String,
    headers: &[(&str, String)],
) -> reqwest::Response {
    let mut req = http
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
    for (name, value) in headers {
        req = req.header(*name, value.clone());
    }
    req.send().await.unwrap_or_else(|e| panic!("{url}: {e}"))
}

/// The whole authorization-code flow against a real port, in the shape
/// `common::oauth` drives it against the local client: PAR with the
/// `use_dpop_nonce` retry, the authorize page, sign-in, consent, and the token
/// exchange. Answers the access token.
async fn oauth_access_token(http: &reqwest::Client, base: &str, did: &str) -> String {
    let key = dpop_key();
    let client_id = loopback_client_id(SCOPE);

    // PAR. The first attempt is refused with a nonce to use on the second.
    let htu = format!("{base}/oauth/par");
    let challenged = form_post(
        http,
        &htu,
        par_body(&client_id, SCOPE, "state-123"),
        &[("DPoP", dpop_proof(&key, "POST", &htu, None, None))],
    )
    .await;
    assert_eq!(challenged.status().as_u16(), 400, "par nonce challenge");
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .expect("DPoP-Nonce on the challenge")
        .to_str()
        .unwrap()
        .to_string();

    let created = form_post(
        http,
        &htu,
        par_body(&client_id, SCOPE, "state-123"),
        &[("DPoP", dpop_proof(&key, "POST", &htu, Some(&nonce), None))],
    )
    .await;
    assert_eq!(created.status().as_u16(), 201, "par");
    let request_uri = created.json::<Value>().await.unwrap()["request_uri"]
        .as_str()
        .expect("a request_uri")
        .to_string();

    // The authorize page, for the device cookie and the csrf token.
    let page = http
        .get(format!(
            "{base}{}",
            authorize_path(&client_id, &request_uri)
        ))
        .send()
        .await
        .expect("authorize page");
    let mut cookie = device_cookie(&page);
    let html = page.text().await.unwrap();
    let mut csrf = extract_csrf(&html);

    // Sign in. This rotates the device cookie and issues a fresh csrf.
    let signed_in = form_post(
        http,
        &format!("{base}/oauth/authorize/sign-in"),
        form_encode(&[
            ("request_uri", &request_uri),
            ("client_id", &client_id),
            ("csrf", &csrf),
            ("identifier", EMAIL),
            ("password", PASSWORD),
            ("remember", "on"),
        ]),
        &[("cookie", format!("device-id={cookie}"))],
    )
    .await;
    let signed_in_status = signed_in.status().as_u16();
    assert_eq!(signed_in_status, 200, "sign-in");
    cookie = device_cookie(&signed_in);
    csrf = extract_csrf(&signed_in.text().await.unwrap());

    // Consent, which redirects to the client with the code.
    let accepted = form_post(
        http,
        &format!("{base}/oauth/authorize/accept"),
        form_encode(&[
            ("request_uri", &request_uri),
            ("client_id", &client_id),
            ("csrf", &csrf),
            ("did", did),
        ]),
        &[("cookie", format!("device-id={cookie}"))],
    )
    .await;
    assert_eq!(accepted.status().as_u16(), 303, "consent");
    let location = accepted
        .headers()
        .get("location")
        .expect("redirect location")
        .to_str()
        .unwrap()
        .to_string();
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code in the redirect");

    // Exchange it, with a proof over the token endpoint.
    let token_htu = format!("{base}/oauth/token");
    let tokens = form_post(
        http,
        &token_htu,
        form_encode(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", PKCE_VERIFIER),
        ]),
        &[(
            "DPoP",
            dpop_proof(&key, "POST", &token_htu, Some(&nonce), None),
        )],
    )
    .await;
    assert_eq!(tokens.status().as_u16(), 200, "token exchange");
    tokens.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .expect("an access token")
        .to_string()
}

#[tokio::test]
async fn the_crates_client_reads_a_space_rsky_serves() {
    let binary = client_binary();
    if !binary.is_file() {
        eprintln!(
            "skipping: {} is not built (run `cargo build` in scripts/crates-client)",
            binary.display()
        );
        return;
    }

    // The port first: the client signs `htu` over the URL it is given, and
    // rsky checks it against public_url, which is built from PDS_PORT.
    let port = free_port();
    let plc_port = start_container_reachable_plc();
    std::env::set_var("PDS_HOSTNAME", "localhost");
    std::env::set_var("PDS_PORT", port.to_string());
    std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{plc_port}"));

    let store = tempfile::tempdir().expect("temp dir");
    serve_in_on(store.path(), port).await;
    let base = format!("http://localhost:{port}");
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client");

    // The account the OAuth sign-in form names, with its DID supplied so it
    // matches what the consent step posts.
    let invite = http
        .post(format!("{base}/xrpc/com.atproto.server.createInviteCode"))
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
        .post(format!("{base}/xrpc/com.atproto.server.createAccount"))
        .header("authorization", get_admin_token())
        .json(&json!({
            // No `did`: an account that brings its own starts deactivated and
            // has no #atproto_kem key, and the client needs both -- the first
            // to be let in at all, the second to check a record MAC.
            "email": EMAIL, "handle": HANDLE,
            "password": PASSWORD, "inviteCode": invite,
        }))
        .send()
        .await
        .expect("create the account")
        .json::<Value>()
        .await
        .expect("account json");
    let token = account["accessJwt"]
        .as_str()
        .unwrap_or_else(|| panic!("createAccount answered {account}"))
        .to_string();
    let did = account["did"].as_str().expect("a did").to_string();

    // Republish the DID document: #atproto_pds has to name the port we serve
    // on, and #atproto_kem has to be there or the client cannot check a MAC.
    let credentials = http
        .get(format!(
            "{base}/xrpc/com.atproto.identity.getRecommendedDidCredentials"
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("recommended credentials")
        .json::<Value>()
        .await
        .expect("credentials json");
    assert!(
        credentials["verificationMethods"]["atproto_kem"].is_string(),
        "no #atproto_kem to verify a MAC against: {credentials}"
    );
    let published = http
        .post(format!("http://127.0.0.1:{plc_port}/{did}"))
        .json(&json!({
            "alsoKnownAs": credentials["alsoKnownAs"],
            "verificationMethods": credentials["verificationMethods"],
            "rotationKeys": credentials["rotationKeys"],
            "services": { "atproto_pds": {
                "type": "AtprotoPersonalDataServer", "endpoint": base } }
        }))
        .send()
        .await
        .expect("republish")
        .status();
    assert!(published.is_success(), "test plc refused the op");

    let space = http
        .post(format!("{base}/xrpc/com.atproto.space.createSpace"))
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({"spaceType": SPACE_TYPE, "skey": SKEY, "policy": {
            "$type": "com.atproto.memberspace.policy", "publicRead": false, "publicWrite": false}}))
        .send()
        .await
        .expect("createSpace")
        .json::<Value>()
        .await
        .expect("space json")["space"]
        .as_str()
        .expect("a space ref")
        .to_string();

    let written = http
        .post(format!("{base}/xrpc/com.atproto.space.createRecord"))
        .header("authorization", format!("Bearer {token}"))
        .json(
            &json!({"space": space, "repo": did, "collection": COLLECTION,
                      "rkey": RKEY, "record": {"$type": COLLECTION, "text": TEXT}}),
        )
        .send()
        .await
        .expect("createRecord")
        .status();
    assert!(written.is_success(), "createRecord answered {written}");

    let access_token = oauth_access_token(&http, &base, &did).await;

    // tokio's Command: the PDS serves on this runtime, and blocking it would
    // stop the server the child is talking to.
    let out = tokio::process::Command::new(&binary)
        .env("RSKY_URL", &base)
        .env("PLC_URL", format!("http://127.0.0.1:{plc_port}"))
        .env("SPACE", &space)
        .env("REPO", &did)
        .env("COLLECTION", COLLECTION)
        .env("RKEY", RKEY)
        .env("ACCESS_TOKEN", &access_token)
        .env("DPOP_KEY_HEX", DPOP_KEY_HEX)
        .output()
        .await
        .expect("run the crates client");

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "the crates client refused what rsky served\nstdout: {stdout}\nstderr: {stderr}"
    );

    let read: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("client output was not json: {e}\n{stdout}\n{stderr}"));
    assert_eq!(
        read["steps"]["getRecord"]["value"]["value"]["text"]
            .as_str()
            .unwrap_or_default(),
        TEXT,
        "getRecord: {read}"
    );
    let listed = read["steps"]["listRecords"]["value"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(listed.len(), 1, "listRecords: {read}");
    assert_eq!(
        read["steps"]["getLatestCommit"]["value"]["repo"]
            .as_str()
            .unwrap_or_default(),
        did,
        "getLatestCommit: {read}"
    );
}
