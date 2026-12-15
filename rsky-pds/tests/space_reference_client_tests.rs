//! The reference implementation's own spaces client reading a space out of
//! rsky, over real HTTP.
//!
//! `space_interop_tests.rs` checks the other direction: rsky as a syncer
//! reading from the reference PDS, with the requests written by us. Our own
//! encoder agreeing with our own decoder says nothing, and nor does our own
//! client agreeing with our own server. Here `@atproto/lex-space` -- the
//! published client the reference ships -- does all the protocol work: it
//! exchanges a delegation token for a space credential, signs the credential
//! use (RFC 9421), and verifies the record and commit MACs. rsky only answers.
//!
//! Needs Node and `scripts/reference-client/node_modules` (`npm install`
//! there). Without them the test says it skipped and passes, as
//! `ts_roundtrip_tests` does. CI's `space-interop` job installs both and sets
//! `SPACE_REFERENCE_CLIENT_REQUIRED`, which turns the skip into a failure.
//!
//! Its own binary: `PDS_DID_PLC_URL` has to name this test's PLC before
//! `init_env` runs, and that is a `call_once` for the whole process.

mod common;

use common::{get_admin_token, serve_in, start_container_reachable_plc};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "general";
const COLLECTION: &str = "com.example.post";
const RKEY: &str = "3kfirst";
const TEXT: &str = "read by the reference client";
const PASSWORD: &str = "reference-client-pw-123";

fn client_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .join("scripts/reference-client")
}

/// Set where the client is installed on purpose, which is CI's
/// `space-interop` job: there a missing client is a failure, not a skip, so
/// the test cannot pass without having run.
const REQUIRED_ENV: &str = "SPACE_REFERENCE_CLIENT_REQUIRED";

/// Node, and the reference client installed beside it. Without both there is
/// nothing to drive, and the test reports that rather than failing, unless
/// [`REQUIRED_ENV`] says the client is meant to be here.
fn node_available(dir: &PathBuf) -> bool {
    let required = std::env::var_os(REQUIRED_ENV).is_some();
    if !dir.join("node_modules/@atproto/lex-space").is_dir() {
        assert!(
            !required,
            "{REQUIRED_ENV} is set but @atproto/lex-space is not installed in {}",
            dir.display()
        );
        eprintln!(
            "skipping: {} is not installed (run `npm install` in {})",
            "@atproto/lex-space",
            dir.display()
        );
        return false;
    }
    match Command::new("node").arg("--version").output() {
        Ok(out) if out.status.success() => true,
        _ => {
            assert!(!required, "{REQUIRED_ENV} is set but node is not on PATH");
            eprintln!("skipping: node is not on PATH");
            false
        }
    }
}

async fn post(
    client: &reqwest::Client,
    port: u16,
    method: &str,
    token: Option<&str>,
    body: Value,
) -> Value {
    let mut req = client
        .post(format!("http://127.0.0.1:{port}/xrpc/{method}"))
        .json(&body);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = req.send().await.unwrap_or_else(|e| panic!("{method}: {e}"));
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    assert!(status.is_success(), "{method} answered {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{method} json: {e}: {text}"))
}

/// Republishes the account's DID document so its `#atproto_pds` endpoint is
/// the address this test actually serves on. rsky publishes `PDS_HOSTNAME`,
/// which no one can reach from here, and the reference client finds the PDS
/// by resolving the authority's DID -- not from a base URL we could pass it.
async fn point_did_at_us(
    client: &reqwest::Client,
    plc_port: u16,
    pds_port: u16,
    did: &str,
    token: &str,
) {
    let credentials: Value = client
        .get(format!(
            "http://127.0.0.1:{pds_port}/xrpc/com.atproto.identity.getRecommendedDidCredentials"
        ))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("ask for the recommended credentials")
        .json()
        .await
        .expect("recommended credentials json");

    let op = json!({
        "alsoKnownAs": credentials["alsoKnownAs"],
        "verificationMethods": credentials["verificationMethods"],
        "rotationKeys": credentials["rotationKeys"],
        "services": {
            "atproto_pds": {
                "type": "AtprotoPersonalDataServer",
                "endpoint": format!("http://127.0.0.1:{pds_port}")
            }
        }
    });
    let status = client
        .post(format!("http://127.0.0.1:{plc_port}/{did}"))
        .json(&op)
        .send()
        .await
        .expect("republish the did document")
        .status();
    assert!(status.is_success(), "test plc refused the op: {status}");
}

#[tokio::test]
async fn the_reference_client_reads_a_space_rsky_serves() {
    let dir = client_dir();
    if !node_available(&dir) {
        return;
    }

    let plc_port = start_container_reachable_plc();
    std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{plc_port}"));

    let store = tempfile::tempdir().expect("temp dir");
    let pds_port = serve_in(store.path()).await;
    let client = reqwest::Client::new();

    // An account, which is also the space's authority.
    let handle = format!("refclient{}.rsky.com", std::process::id());
    let invite = client
        .post(format!(
            "http://127.0.0.1:{pds_port}/xrpc/com.atproto.server.createInviteCode"
        ))
        .header("authorization", get_admin_token())
        .json(&json!({ "useCount": 1 }))
        .send()
        .await
        .expect("create an invite code")
        .json::<Value>()
        .await
        .expect("invite json")["code"]
        .as_str()
        .expect("an invite code")
        .to_string();
    let account = post(
        &client,
        pds_port,
        "com.atproto.server.createAccount",
        None,
        json!({
            "email": "refclient@example.com",
            "handle": handle,
            "password": PASSWORD,
            "inviteCode": invite,
        }),
    )
    .await;
    let did = account["did"].as_str().expect("a did").to_string();
    let token = account["accessJwt"].as_str().expect("a token").to_string();

    point_did_at_us(&client, plc_port, pds_port, &did, &token).await;

    // A space the authority alone may read, so the client has to exchange a
    // delegation token for a space credential rather than read it openly.
    let space = post(
        &client,
        pds_port,
        "com.atproto.space.createSpace",
        Some(&token),
        json!({"spaceType": SPACE_TYPE, "skey": SKEY, "policy": {
            "$type": "com.atproto.memberspace.policy", "publicRead": false, "publicWrite": false}}),
    )
    .await["space"]
        .as_str()
        .expect("a space ref")
        .to_string();

    post(
        &client,
        pds_port,
        "com.atproto.space.createRecord",
        Some(&token),
        json!({"space": space, "repo": did, "collection": COLLECTION, "rkey": RKEY,
               "record": {"$type": COLLECTION, "text": TEXT}}),
    )
    .await;

    // Hand it all to the reference's client and read back what it made of it.
    //
    // tokio's Command, not std's: this PDS is serving on this same runtime,
    // and `#[tokio::test]` is single-threaded, so blocking on a child here
    // stops the server the child is talking to. The child waits on a request
    // that can never be answered, and the test hangs with nothing in the log.
    let out = tokio::process::Command::new("node")
        .arg("read-space.mjs")
        .current_dir(&dir)
        .env("RSKY_URL", format!("http://127.0.0.1:{pds_port}"))
        .env("PLC_URL", format!("http://127.0.0.1:{plc_port}"))
        .env("HANDLE", &handle)
        .env("PASSWORD", PASSWORD)
        .env("SPACE", &space)
        .env("REPO", &did)
        .env("COLLECTION", COLLECTION)
        .env("SPACE_TYPE", SPACE_TYPE)
        .env("RKEY", RKEY)
        .output()
        .await
        .expect("run the reference client");

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "the reference client refused what rsky served\nstdout: {stdout}\nstderr: {stderr}"
    );

    let read: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("client output was not json: {e}\n{stdout}\n{stderr}"));
    // getRecord's step holds the client's own response body, so the record's
    // value is one level further in than the step's `value`.
    let got = &read["steps"]["getRecord"]["value"];
    assert_eq!(
        got["value"]["text"].as_str().unwrap_or_default(),
        TEXT,
        "getRecord did not come back: {read}"
    );
    assert_eq!(
        got["uri"].as_str().unwrap_or_default(),
        format!("{space}/{did}/{COLLECTION}/{RKEY}"),
        "the client named a different record: {read}"
    );

    let listed = read["steps"]["listRecords"]["value"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(listed.len(), 1, "listRecords: {read}");
    assert_eq!(
        listed[0]["value"]["text"].as_str().unwrap_or_default(),
        TEXT,
        "listRecords: {read}"
    );

    // The commit the client verified the MAC of, rather than just parsed.
    let commit = &read["steps"]["getLatestCommit"]["value"]["commit"];
    assert_eq!(commit["repo"].as_str().unwrap_or_default(), did);
    assert_eq!(commit["space"].as_str().unwrap_or_default(), space);
    assert!(
        !commit["rev"].as_str().unwrap_or_default().is_empty(),
        "getLatestCommit carried no rev: {read}"
    );
}
