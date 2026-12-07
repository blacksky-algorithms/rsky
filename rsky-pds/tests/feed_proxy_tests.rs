//! `app.bsky.feed.getFeed` through the PDS: the PDS looks up the feed's
//! generator and proxies the call to the AppView. An error the AppView answers
//! reaches the client as the AppView gave it, as with any other proxied call
//! (`pipethrough_error`), so a client can act on the error's name.
//!
//! The AppView here is `common`'s plain-http mock on loopback.

use rocket::http::{ContentType, Header, Status};
use serde_json::{json, Value};

mod common;

/// The account `common::create_account` creates.
const ACCOUNT_DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const FEED: &str = "at://did:plc:community/app.bsky.feed.generator/private";
const SPACE_BACKED: &str =
    "This feed is backed by a permissioned space and requires a space-aware \
                            client. Read it with community.blacksky.feed.getSpaceFeed.";

/// The AppView's answers: the feed's generator record, and a refusal of the
/// feed itself, as a space-backed feed is refused.
fn appview_response(path: &str, _query: &str) -> common::AppviewResponse {
    let (status, body) = match path {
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
    };
    (status, vec![], body)
}

#[tokio::test]
async fn get_feed_passes_the_appviews_error_through() {
    common::configure_mock_appview(appview_response);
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
