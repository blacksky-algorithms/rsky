//! `com.atproto.space.listSpaces` under a scoped OAuth session (0016 beta,
//! §XRPC API): it needs `read_self`, and the grant must cover the listing's
//! filter, so an unfiltered listing needs `space:*?authority=*`. A session
//! holding only a write grant, or a grant for another space type or
//! authority, is refused.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const FORUM: &str = "com.example.forum";

/// A server with the OAuth test account owning a forum space.
async fn setup() -> (tempfile::TempDir, Client) {
    let (dir, client) = get_oauth_client().await;
    create_active_account(&client).await;
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": "password"}).to_string())
        .dispatch()
        .await;
    let body: Value = response.into_json().await.unwrap();
    let token = body["accessJwt"].as_str().unwrap().to_string();
    let status = client
        .post("/xrpc/com.atproto.space.createSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({"spaceType": FORUM, "skey": "main", "policy": {"$type": "com.atproto.memberspace.policy"}})
                .to_string(),
        )
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Ok);
    (dir, client)
}

#[tokio::test]
async fn list_spaces_needs_read_self_covering_its_filter() {
    let (_dir, client) = setup().await;
    let filtered = format!("/xrpc/com.atproto.space.listSpaces?spaceType={FORUM}&spaceDid={DID}");
    let unfiltered = "/xrpc/com.atproto.space.listSpaces".to_string();
    for (scope, path, allowed) in [
        // read_self on the filtered space type, the user's own spaces
        (
            format!("atproto space:{FORUM}?action=read_self"),
            filtered.clone(),
            true,
        ),
        // ... does not cover a listing of every space type and authority
        (
            format!("atproto space:{FORUM}?action=read_self"),
            unfiltered.clone(),
            false,
        ),
        // a write grant alone confers no listing
        (
            format!("atproto space:{FORUM}?action=create&collection=com.example.post"),
            filtered.clone(),
            false,
        ),
        // another space type does not cover the filter
        (
            "atproto space:com.example.other?action=read_self".to_string(),
            filtered.clone(),
            false,
        ),
        // every space type under every authority covers an unfiltered listing
        (
            "atproto space:*?authority=*&action=read_self".to_string(),
            unfiltered.clone(),
            true,
        ),
    ] {
        let (status, body) = scoped_request(&client, &scope, "GET", &path, None).await;
        if allowed {
            assert_eq!(status, Status::Ok, "{scope} {path}: {body}");
            let listed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(listed["spaces"].as_array().unwrap().len(), 1, "{body}");
        } else {
            assert_eq!(status, Status::Forbidden, "{scope} {path}: {body}");
            let refusal: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refusal["error"], "ScopeMissingError", "{body}");
            let needed = if path == unfiltered {
                "space:*?authority=*&action=read_self".to_string()
            } else {
                format!("space:{FORUM}?authority={DID}&action=read_self")
            };
            let message = format!("Missing required scope \"{needed}\"");
            assert_eq!(refusal["message"], message, "{scope} {path}");
        }
    }
}
