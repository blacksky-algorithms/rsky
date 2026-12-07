//! `app.bsky.feed.getFeed` through the PDS: the PDS looks up the feed's
//! generator and proxies the call to the AppView. An error the AppView answers
//! reaches the client as the AppView gave it, as with any other proxied call
//! (`pipethrough_error`), so a client can act on the error's name.
//!
//! The AppView here is a plain-http mock on loopback, which the outbound
//! transport reaches only in development mode.

use rocket::http::{ContentType, Header, Status};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Once;

mod common;

static APPVIEW: Once = Once::new();
/// The account `common::create_account` creates.
const ACCOUNT_DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const FEED: &str = "at://did:plc:community/app.bsky.feed.generator/private";
const SPACE_BACKED: &str =
    "This feed is backed by a permissioned space and requires a space-aware \
                            client. Read it with community.blacksky.feed.getSpaceFeed.";

/// The AppView's answers: the feed's generator record, and a refusal of the
/// feed itself, as a space-backed feed is refused.
fn appview_response(path: &str) -> (u16, Value) {
    match path {
        "/xrpc/com.atproto.repo.getRecord" => (
            200,
            json!({
                "uri": FEED,
                "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
                "value": {"did": "did:web:feeds.invalid"},
            }),
        ),
        "/xrpc/app.bsky.feed.getFeed" => (
            400,
            json!({"error": "SpaceBackedFeed", "message": SPACE_BACKED}),
        ),
        _ => (404, json!({"error": "XRPCNotSupported", "message": path})),
    }
}

fn start_mock_appview() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock appview");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let head = String::from_utf8_lossy(&raw).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/");
            let path = target.split('?').next().unwrap_or(target);
            let (status, body) = appview_response(path);
            let body = body.to_string();
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                _ => "Not Found",
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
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

#[tokio::test]
#[ignore = "bug: getFeed answers the AppView's error as InvalidRequest"]
async fn get_feed_passes_the_appviews_error_through() {
    configure_appview();
    let (_dir, client) = common::get_client().await;
    let (identifier, password) = common::create_account(&client).await;
    // Accounts created with a supplied did start deactivated.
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

    let response = client
        .get(format!(
            "/xrpc/app.bsky.feed.getFeed?feed={}",
            urlencoding::encode(FEED)
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "SpaceBackedFeed", "{body}");
    assert_eq!(body["message"], SPACE_BACKED, "{body}");
}
