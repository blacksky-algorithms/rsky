//! Reproduces blacksky-algorithms/rsky#372.
//!
//! The catch-all POST forwarder (`bsky_api_post_forwarder` →
//! `pipethrough_procedure_post`) used to read the request body into a `String`
//! and parse it as JSON before proxying. A lexicon `procedure` may declare no
//! `input` at all, and when it declares one its `encoding` may be any MIME
//! type, so a bodyless POST and a binary POST are both valid calls, and both
//! were refused. The reference PDS streams the body through untouched with the
//! caller's own `content-type`.
//!
//! These tests drive the real proxy path against a mock upstream that echoes
//! back what it received, and assert the reference behaviour.

mod common;

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Once;

const ACCOUNT_DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
/// A method this PDS does not serve itself, so the catch-all forwarder takes it.
const PING: &str = "/xrpc/xyz.example.ping";

static APPVIEW: Once = Once::new();

/// Echoes the request it was given back as JSON: the method, the path, the
/// `content-type` it arrived with, and the body as a lowercase hex string so
/// bytes that are not valid UTF-8 survive the round trip.
fn start_mock_appview() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock appview");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            // headers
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
            let header = |name: &str| -> Option<String> {
                head.lines().skip(1).find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
            };
            let content_length: usize = header("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body: Vec<u8> = raw[head_end..].to_vec();
            while body.len() < content_length {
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
                "contentType": header("content-type"),
                "contentEncoding": header("content-encoding"),
                "contentLength": header("content-length"),
                "bodyHex": body.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            })
            .to_string();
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

/// Development mode lets the proxy reach the plain-http mock on loopback.
fn configure_appview() {
    APPVIEW.call_once(|| {
        let port = start_mock_appview();
        std::env::set_var("PDS_DEV_MODE", "true");
        std::env::set_var("PDS_BSKY_APP_VIEW_URL", format!("http://127.0.0.1:{port}"));
        std::env::set_var("PDS_BSKY_APP_VIEW_DID", "did:web:appview.invalid");
    });
}

async fn signed_in_client() -> (tempfile::TempDir, Client, String) {
    configure_appview();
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A lexicon `procedure` may declare no `input`, so a POST with no body is a
/// valid call and must be proxied.
#[tokio::test]
async fn a_proxied_procedure_with_no_body_is_forwarded() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["method"], json!("POST"));
    assert_eq!(echo["path"], json!(PING));
    assert_eq!(echo["bodyHex"], json!(""));
}

/// An `input.encoding` other than `application/json` is valid, and image bytes
/// are not valid UTF-8: reading the body into a `String` cannot work.
///
/// `ContentType::JPEG` spells the header `Content-Type`, so the forwarded
/// value also pins that the proxy finds it whatever case it arrives in.
#[tokio::test]
async fn a_proxied_procedure_with_a_binary_body_is_forwarded_byte_for_byte() {
    let (_dir, client, token) = signed_in_client().await;
    // A one-pixel JPEG's opening bytes: 0xff 0xd8 0xff 0xe0 is not valid UTF-8.
    let image: Vec<u8> = vec![
        0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00,
    ];
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::JPEG)
        .body(image.clone())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["bodyHex"], json!(hex(&image)));
    assert_eq!(echo["contentType"], json!("image/jpeg"));
}

/// Valid UTF-8 that is not JSON (`text/plain`) is equally valid input.
#[tokio::test]
async fn a_proxied_procedure_with_a_text_body_is_forwarded_unparsed() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::Plain)
        .body("hello world")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["bodyHex"], json!(hex(b"hello world")));
    assert_eq!(echo["contentType"], json!("text/plain; charset=utf-8"));
}

/// The control: a JSON body worked before the fix as well. It is here so a
/// failure of the three above cannot be read as the harness itself being
/// broken.
#[tokio::test]
async fn a_proxied_procedure_with_a_json_body_is_forwarded() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::JSON)
        .body(r#"{"hello":"world"}"#)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["bodyHex"], json!(hex(br#"{"hello":"world"}"#)));
}

/// A further consequence of the parsing this replaced: the body the upstream
/// received was a *re-encoding* of the caller's JSON, not the caller's bytes.
/// `serde_json::Value` has no arbitrary-precision numbers, so an integer
/// larger than `u64::MAX` was silently rewritten as a float.
#[tokio::test]
async fn a_proxied_json_body_reaches_the_upstream_unmodified() {
    let (_dir, client, token) = signed_in_client().await;
    let body = r#"{"n":123456789012345678901234567890}"#;
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::JSON)
        .body(body)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["bodyHex"], json!(hex(body.as_bytes())));
}

/// The body is relayed as the bytes it arrived as, so the caller's
/// `content-encoding` has to travel with it: without it the upstream has no
/// way to read a compressed body. It rides with the body rather than in the
/// shared forward list, because the paths that send no body, or that
/// re-serialize one, must not claim an encoding their body does not have.
#[tokio::test]
async fn a_proxied_procedure_forwards_the_body_encoding() {
    let (_dir, client, token) = signed_in_client().await;
    let response = client
        .post(PING)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .header(ContentType::Plain)
        .header(Header::new("Content-Encoding", "gzip"))
        .body("hello world")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo: Value = response.into_json().await.unwrap();
    assert_eq!(echo["contentEncoding"], json!("gzip"));
    assert_eq!(echo["bodyHex"], json!(hex(b"hello world")));
}
