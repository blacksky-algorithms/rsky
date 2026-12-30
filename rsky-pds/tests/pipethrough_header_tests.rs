//! What headers actually reach an upstream, on each of the three relay paths.
//!
//! Written for blacksky-algorithms/rsky#411 as a safety net *before* the body
//! headers move, so that the current behaviour of every path is pinned and an
//! unintended change fails loudly. They were committed first, in `b36e5ac2`,
//! where every one of them passed against the unchanged code. The assertions
//! the change deliberately inverts were rewritten at that point and say so at
//! their definitions, so against the base branch today the bodyless
//! `content-type` tests fail -- that difference is what this file records.
//!
//! The PDS relays through three functions, and the body is optional in two:
//!
//! | function                   | caller                        | body            |
//! |----------------------------|-------------------------------|-----------------|
//! | `pipethrough`              | `get_record`, `get_feed`, ... | none            |
//! | `pipethrough_procedure`    | the catch-all GET forwarder   | none            |
//! | `pipethrough_procedure`    | `createReport`                | re-serialized   |
//! | `pipethrough_procedure_post` | the catch-all POST forwarder | caller's bytes |
//!
//! Byte-level fidelity of the POST path is covered by
//! `pipethrough_post_body_tests.rs`; this file is only about headers.
//!
//! Some paths parse the upstream's response before returning it, so a test
//! cannot always read the echo back out of the HTTP response. The mock also
//! records every request it receives, and `seen_for()` reads the one a given test sent
//! by matching on its path, which lets those paths be asserted on regardless.

mod common;

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Once;

const ACCOUNT_DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
/// A method this PDS does not serve itself, so a catch-all forwarder takes it.
const PING: &str = "/xrpc/xyz.example.ping";

static UPSTREAM: Once = Once::new();

/// Every request the mock has received, most recent last. Needed for paths
/// whose response this PDS consumes rather than passing back verbatim.
static SEEN: std::sync::Mutex<Vec<Value>> = std::sync::Mutex::new(Vec::new());

/// The most recent request the mock received whose path contains `needle`.
///
/// Not "the last request": the tests in this binary run in parallel against
/// one shared mock, so the most recent request overall belongs to whichever
/// test reached it last. Matching on the path keeps each test reading its own.
fn seen_for(needle: &str) -> Value {
    SEEN.lock()
        .unwrap()
        .iter()
        .rev()
        .find(|seen| {
            seen["path"]
                .as_str()
                .is_some_and(|path| path.contains(needle))
        })
        .cloned()
        .unwrap_or_else(|| panic!("the upstream received no request for {needle}"))
}

/// Echoes the request back as JSON: the method, the path, and every header it
/// arrived with, lowercased. Repeated headers are joined with `, ` so a test
/// can tell "absent" from "present twice".
fn start_mock_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end = loop {
                if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break raw.len();
                }
                raw.extend_from_slice(&buf[..n]);
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
            let mut headers = serde_json::Map::new();
            for line in head.lines().skip(1) {
                let Some((key, value)) = line.split_once(':') else {
                    continue;
                };
                let key = key.trim().to_ascii_lowercase();
                let value = value.trim().to_string();
                match headers.get(&key) {
                    Some(Value::String(prev)) => {
                        headers.insert(key, Value::String(format!("{prev}, {value}")));
                    }
                    _ => {
                        headers.insert(key, Value::String(value));
                    }
                }
            }
            let want: usize = headers
                .get("content-length")
                .and_then(|v| v.as_str())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body: Vec<u8> = raw[head_end..].to_vec();
            while body.len() < want {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            let mut words = head.split_whitespace();
            let method = words.next().unwrap_or("").to_string();
            let path = words.next().unwrap_or("").to_string();
            let echo = json!({
                "method": method,
                "path": path,
                "headers": Value::Object(headers),
                "body": String::from_utf8_lossy(&body).to_string(),
                "bodyLen": body.len(),
            })
            .to_string();
            if let Ok(parsed) = serde_json::from_str::<Value>(&echo) {
                SEEN.lock().unwrap().push(parsed);
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                echo.len()
            );
        }
    });
    port
}

/// One mock stands in for the appview, the mod service and the report service,
/// so every relay path in this file lands on the same echo.
fn configure_upstreams() {
    UPSTREAM.call_once(|| {
        let port = start_mock_upstream();
        let url = format!("http://127.0.0.1:{port}");
        // lets the outbound safe-client reach a plain-http loopback address
        std::env::set_var("PDS_DEV_MODE", "true");
        std::env::set_var("PDS_BSKY_APP_VIEW_URL", &url);
        std::env::set_var("PDS_BSKY_APP_VIEW_DID", "did:web:upstream.invalid");
        std::env::set_var("PDS_MOD_SERVICE_URL", &url);
        std::env::set_var("PDS_MOD_SERVICE_DID", "did:web:upstream.invalid");
        std::env::set_var("PDS_REPORT_SERVICE_URL", &url);
        std::env::set_var("PDS_REPORT_SERVICE_DID", "did:web:upstream.invalid");
    });
}

async fn signed_in_client() -> (tempfile::TempDir, Client, String) {
    configure_upstreams();
    let (dir, client) = common::get_client().await;
    let (identifier, password) = common::create_account(&client).await;
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(ACCOUNT_DID)
        .await
        .unwrap();
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({ "identifier": identifier, "password": password }).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    let token = body["accessJwt"].as_str().unwrap().to_owned();
    (dir, client, token)
}

fn auth(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

/// The header as the upstream saw it, or `None` if it never arrived.
fn seen<'a>(echo: &'a Value, name: &str) -> Option<&'a str> {
    echo["headers"][name].as_str()
}

// ---------------------------------------------------------------------------
// the catch-all GET forwarder -> pipethrough_procedure with no body
// ---------------------------------------------------------------------------

/// A proxied GET carries no body, so there is nothing for a body header to
/// describe. Pinning the whole shape here: method, path and empty body.
#[tokio::test]
async fn a_proxied_get_reaches_the_upstream_with_no_body() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client.get(PING).header(auth(&token)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["method"], json!("GET"));
    assert_eq!(echo["path"], json!(PING));
    assert_eq!(echo["bodyLen"], json!(0));
}

/// The shared forward list is not only about the body headers. These three
/// must keep arriving however the body headers are rearranged.
#[tokio::test]
async fn a_proxied_get_forwards_the_shared_request_headers() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .get(PING)
        .header(auth(&token))
        .header(Header::new("accept-language", "en-GB"))
        .header(Header::new(
            "atproto-accept-labelers",
            "did:web:labeler.invalid",
        ))
        .header(Header::new("x-bsky-topics", "topic-a"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(seen(&echo, "accept-language"), Some("en-GB"));
    assert_eq!(
        seen(&echo, "atproto-accept-labelers"),
        Some("did:web:labeler.invalid")
    );
    assert_eq!(seen(&echo, "x-bsky-topics"), Some("topic-a"));
}

/// A GET sends no body, so there is nothing for a `content-type` to describe.
/// Before #411 this header sat in the shared forward list and was relayed on
/// every request, body or not; a caller who set one had it passed to the
/// upstream pointlessly. The reference PDS omits the body headers entirely on
/// its bodyless path, and so does this now.
#[tokio::test]
async fn a_proxied_get_sends_no_content_type() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .get(PING)
        .header(auth(&token))
        .header(ContentType::JSON)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(
        seen(&echo, "content-type"),
        None,
        "a bodyless GET still described a body to the upstream"
    );
}

/// A guard against the tempting wrong fix rather than a check on this one:
/// `pipethrough_procedure` serves both `createReport` and the catch-all GET
/// forwarder, so "set `application/json` in `pipethrough_procedure`" would
/// label every bodyless GET as JSON. This passes on the base branch too --
/// it exists to fail if anyone makes that change later.
#[tokio::test]
async fn a_proxied_get_is_not_labelled_json_by_the_serializing_path() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client.get(PING).header(auth(&token)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(seen(&echo, "content-type"), None);
    assert_eq!(seen(&echo, "content-encoding"), None);
    assert_eq!(echo["bodyLen"], json!(0));
}

// ---------------------------------------------------------------------------
// createReport -> pipethrough_procedure with a re-serialized body
// ---------------------------------------------------------------------------

fn report_input() -> Value {
    json!({
        "reasonType": "com.atproto.moderation.defs#reasonSpam",
        "reason": "spam",
        "subject": {
            "$type": "com.atproto.admin.defs#repoRef",
            "did": "did:plc:khvyd3oiw46vif5gm7hijslk"
        }
    })
}

async fn post_report(client: &Client, token: &str) -> Value {
    let response = client
        .post("/xrpc/com.atproto.moderation.createReport")
        .header(auth(token))
        .header(ContentType::JSON)
        .body(report_input().to_string())
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        Status::Ok,
        "createReport did not reach the mock upstream"
    );
    response.into_json().await.unwrap()
}

/// The guard for #411: this path rebuilds the body itself, so whatever happens
/// to the shared forward list, the upstream must still be told the body is
/// JSON. Before #411 that came from the caller's forwarded header, which was
/// accurate only by luck; it now comes from the path that serialized the body
/// and therefore knows what it produced. Either way, this must hold.
#[tokio::test]
async fn a_proxied_report_tells_the_upstream_the_body_is_json() {
    let (_dir, client, token) = signed_in_client().await;
    let echo = post_report(&client, &token).await;
    assert_eq!(
        seen(&echo, "content-type"),
        Some("application/json"),
        "the upstream was not told the re-serialized body is JSON"
    );
}

/// What reaches the upstream is this PDS's re-serialization of the typed
/// input, not the caller's bytes. Pinned so that moving the headers does not
/// quietly change the body alongside them.
#[tokio::test]
async fn a_proxied_report_sends_the_reserialized_input() {
    let (_dir, client, token) = signed_in_client().await;
    let echo = post_report(&client, &token).await;
    let sent: Value = serde_json::from_str(echo["body"].as_str().unwrap())
        .expect("upstream did not receive a JSON body");
    assert_eq!(sent["reasonType"], report_input()["reasonType"]);
    assert_eq!(sent["subject"]["did"], report_input()["subject"]["did"]);
    assert!(echo["bodyLen"].as_u64().unwrap() > 0);
}

/// A body is being sent, so the upstream must be able to tell how long it is.
/// `reqwest` derives this from the real bytes rather than relaying the
/// caller's value; #411 should not change that.
#[tokio::test]
async fn a_proxied_report_sends_a_content_length_matching_the_body() {
    let (_dir, client, token) = signed_in_client().await;
    let echo = post_report(&client, &token).await;
    let declared: u64 = seen(&echo, "content-length")
        .expect("no content-length reached the upstream")
        .parse()
        .expect("content-length was not a number");
    assert_eq!(declared, echo["bodyLen"].as_u64().unwrap());
}

/// The shared headers must survive on this path too.
#[tokio::test]
async fn a_proxied_report_forwards_the_shared_request_headers() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post("/xrpc/com.atproto.moderation.createReport")
        .header(auth(&token))
        .header(ContentType::JSON)
        .header(Header::new("accept-language", "en-GB"))
        .body(report_input().to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(seen(&echo, "accept-language"), Some("en-GB"));
}

// ---------------------------------------------------------------------------
// the catch-all POST forwarder -> pipethrough_procedure_post, caller's bytes
// ---------------------------------------------------------------------------

/// The caller's own `content-type` describes the caller's bytes, which is what
/// this path relays. It must keep arriving unchanged.
#[tokio::test]
async fn a_proxied_post_forwards_the_callers_content_type() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(auth(&token))
        .header(ContentType::Plain)
        .body("hello world")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(
        seen(&echo, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(echo["body"], json!("hello world"));
}

/// Added by #392 and set beside the body there. It must stay set beside the
/// body when `content-type` joins it.
#[tokio::test]
async fn a_proxied_post_forwards_the_callers_content_encoding() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(auth(&token))
        .header(ContentType::Plain)
        .header(Header::new("Content-Encoding", "gzip"))
        .body("hello world")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(seen(&echo, "content-encoding"), Some("gzip"));
}

/// A bodyless POST is a valid call (see #372). Nothing should claim an
/// encoding for a body that is not there.
#[tokio::test]
async fn a_proxied_post_with_no_body_claims_no_content_encoding() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client.post(PING).header(auth(&token)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(seen(&echo, "content-encoding"), None);
    assert_eq!(echo["bodyLen"], json!(0));
}

// ---------------------------------------------------------------------------
// pipethrough() -- reached through the `HandlerPipeThrough` guard, not the
// catch-all forwarders. `get_record` and `get_feed` use it too.
// ---------------------------------------------------------------------------

/// The third relay path, which the two tests above do not reach: both of those
/// go through the catch-all GET forwarder and so through
/// `pipethrough_procedure`. `pipethrough()` is a separate function with its own
/// call to `format_req_init`, and it also stops forwarding `content-type` in
/// this change, so it needs its own assertion.
///
/// This route consumes the upstream's response rather than returning it, so
/// the request is read back from the mock's recorder instead of the response.
#[tokio::test]
async fn a_guarded_proxied_get_sends_no_content_type() {
    let (_dir, client, token) = signed_in_client().await;
    // The response is not JSON this route can use, so it may well fail. What
    // matters is what reached the upstream on the way, which the guard sends
    // through `pipethrough()` before the handler runs at all.
    let _ = client
        .get(format!(
            "/xrpc/app.bsky.feed.getActorLikes?actor={ACCOUNT_DID}"
        ))
        .header(auth(&token))
        .header(ContentType::JSON)
        .dispatch()
        .await;
    // `seen_for` panics if nothing arrived, so a silently skipped request
    // cannot pass as a success here.
    let echo = seen_for("getActorLikes");
    assert_eq!(echo["method"], json!("GET"));
    assert_eq!(
        seen(&echo, "content-type"),
        None,
        "pipethrough() still described a body it was not sending"
    );
    assert_eq!(echo["bodyLen"], json!(0));
}
