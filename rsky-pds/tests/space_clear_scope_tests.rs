//! `com.atproto.space.clearRecords` deletes every record in the caller's
//! repo in a space, so a scoped session needs `delete` on each collection it
//! removes: the repo's own collections, listed when it is cleared, less the
//! published policy and member records the authority keeps (reference
//! `clearRecords.ts`). The method's name is not a collection, and a grant
//! naming it covers nothing.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_oauth::jwk::Jwk;
use serde_json::{json, Value};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const SPACE_TYPE: &str = "com.example.forum";
const POSTS: &str = "com.example.post";
const COMMENTS: &str = "com.example.comment";
const CLEAR: &str = "/xrpc/com.atproto.space.clearRecords";
const POLICY_COLLECTION: &str = "com.atproto.space.policy";

fn space_uri() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
}

/// A server with the OAuth test account, a full-access password session for
/// it, and a space it owns created with `policy`, holding a post and a
/// comment.
async fn setup(policy: Value) -> (tempfile::TempDir, Client, String) {
    let (dir, client) = get_oauth_client().await;
    create_active_account(&client).await;
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": "password"}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    let token = body["accessJwt"].as_str().unwrap().to_string();
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createSpace",
        &token,
        json!({"spaceType": SPACE_TYPE, "skey": "main", "policy": policy}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    for (collection, rkey) in [(POSTS, "3kpost"), (COMMENTS, "3kcomment")] {
        let (status, body) = post_json(
            &client,
            "/xrpc/com.atproto.space.createRecord",
            &token,
            json!({
                "space": space_uri(),
                "repo": DID,
                "collection": collection,
                "rkey": rkey,
                "record": {"$type": collection, "text": rkey}
            }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }
    (dir, client, token)
}

fn memberspace() -> Value {
    json!({"$type": "com.atproto.memberspace.policy"})
}

async fn post_json(client: &Client, path: &str, token: &str, body: Value) -> (Status, Value) {
    let response = client
        .post(path)
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

/// Every record path in the account's repo in the space, as
/// `collection/rkey`, read through a full-access session.
async fn repo_paths(client: &Client, token: &str) -> Vec<String> {
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={DID}",
            space_uri()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            format!(
                "{}/{}",
                record["collection"].as_str().unwrap(),
                record["rkey"].as_str().unwrap()
            )
        })
        .collect()
}

/// Runs the PAR -> authorize -> sign-in -> accept -> token flow for a
/// loopback client asking for exactly `scope` (as `oauth_tests.rs` does).
async fn granular_access_token(client: &Client, scope: &str) -> (String, Jwk) {
    let key = dpop_key();
    let client_id = loopback_client_id(scope);
    let (request_uri, nonce) = run_par_scoped(client, &key, &client_id, scope).await;
    let mut session = open_authorize_page_scoped(client, &client_id, &request_uri).await;
    let code = sign_in_and_accept_scoped(client, &client_id, &request_uri, &mut session).await;
    let tokens = exchange_code_scoped(client, &client_id, &key, &code, &nonce).await;
    (tokens["access_token"].as_str().unwrap().to_string(), key)
}

/// clearRecords for the account's repo under a scoped session holding
/// `scope`, retried once with the server's DPoP nonce.
async fn scoped_clear(client: &Client, scope: &str) -> (Status, Value) {
    let (access_token, key) = granular_access_token(client, scope).await;
    let htu = format!("{}{CLEAR}", public_url(client));
    let body = json!({"space": space_uri(), "repo": DID}).to_string();
    let send = |nonce: Option<String>| {
        client
            .post(CLEAR)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("DPoP {access_token}")))
            .header(Header::new(
                "DPoP",
                dpop_proof(&key, "POST", &htu, nonce.as_deref(), Some(&access_token)),
            ))
            .body(body.clone())
            .dispatch()
    };
    let first = send(None).await;
    let response = if first.status() == Status::Unauthorized {
        match first.headers().get_one("DPoP-Nonce").map(str::to_string) {
            Some(nonce) => send(Some(nonce)).await,
            None => first,
        }
    } else {
        first
    };
    let status = response.status();
    let text = response.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn is_refusal(status: Status) -> bool {
    status == Status::Unauthorized || status == Status::Forbidden
}

/// A `delete` grant on each collection the repo holds covers clearing it.
#[tokio::test]
async fn clear_records_accepts_delete_on_each_collection() {
    let (_dir, client, token) = setup(memberspace()).await;
    let scope = format!(
        "atproto space:{SPACE_TYPE}?collection={POSTS}&collection={COMMENTS}&action=delete"
    );
    let (status, body) = scoped_clear(&client, &scope).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(repo_paths(&client, &token).await, Vec::<String>::new());
}

/// A grant naming the method is not a grant to delete any collection: it
/// clears nothing.
#[tokio::test]
async fn clear_records_refuses_a_grant_naming_the_method() {
    let (_dir, client, token) = setup(memberspace()).await;
    let before = repo_paths(&client, &token).await;
    let scope = format!(
        "atproto space:{SPACE_TYPE}?collection=com.atproto.space.clearRecords&action=delete"
    );
    let (status, body) = scoped_clear(&client, &scope).await;
    let after = repo_paths(&client, &token).await;
    assert!(
        is_refusal(status),
        "clearRecords {status} {body}; repo after: {after:?}"
    );
    assert_eq!(after, before, "the repo was cleared");
}

/// `delete` on one collection does not cover clearing another.
#[tokio::test]
async fn clear_records_refuses_delete_on_only_some_collections() {
    let (_dir, client, token) = setup(memberspace()).await;
    let before = repo_paths(&client, &token).await;
    let scope = format!("atproto space:{SPACE_TYPE}?collection={POSTS}&action=delete");
    let (status, body) = scoped_clear(&client, &scope).await;
    assert!(is_refusal(status), "clearRecords {status} {body}");
    assert_eq!(
        repo_paths(&client, &token).await,
        before,
        "the repo was cleared"
    );
}

/// The authority's published policy record is kept, so clearing its repo
/// needs no grant for it.
#[tokio::test]
async fn clear_records_needs_no_grant_for_the_records_the_authority_keeps() {
    let (_dir, client, token) = setup(json!({
        "$type": "com.atproto.memberspace.policy",
        "publishPolicy": true,
    }))
    .await;
    assert!(
        repo_paths(&client, &token)
            .await
            .contains(&format!("{POLICY_COLLECTION}/self")),
        "the stored policy is published"
    );
    let scope = format!(
        "atproto space:{SPACE_TYPE}?collection={POSTS}&collection={COMMENTS}&action=delete"
    );
    let (status, body) = scoped_clear(&client, &scope).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        repo_paths(&client, &token).await,
        vec![format!("{POLICY_COLLECTION}/self")]
    );
}

/// `method` on `path` under a scoped session holding `scope`, retried once
/// with the server's DPoP nonce. The DPoP proof's `htu` leaves out the query.
async fn scoped_request(
    client: &Client,
    scope: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (Status, String) {
    let (access_token, key) = granular_access_token(client, scope).await;
    let htu = format!("{}{}", public_url(client), path.split('?').next().unwrap());
    let send = |nonce: Option<String>| {
        let request = if method == "GET" {
            client.get(path.to_string())
        } else {
            client
                .post(path.to_string())
                .header(ContentType::JSON)
                .body(body.clone().unwrap_or(Value::Null).to_string())
        };
        request
            .header(Header::new("Authorization", format!("DPoP {access_token}")))
            .header(Header::new(
                "DPoP",
                dpop_proof(&key, method, &htu, nonce.as_deref(), Some(&access_token)),
            ))
            .dispatch()
    };
    let mut response = send(None).await;
    if response.status() == Status::Unauthorized {
        if let Some(nonce) = response.headers().get_one("DPoP-Nonce").map(str::to_string) {
            response = send(Some(nonce)).await;
        }
    }
    let status = response.status();
    (status, response.into_string().await.unwrap_or_default())
}

/// A session scoped to writing posts in the space neither manages it nor
/// reads its member list: both need the authority's own `manage` /
/// `read_self` grants.
#[tokio::test]
async fn a_session_scoped_to_writes_neither_manages_nor_reads_the_member_list() {
    let (_dir, client, _token) = setup(memberspace()).await;
    let scope = format!("atproto space:{SPACE_TYPE}?collection={POSTS}&action=create");
    let status = scoped_request(
        &client,
        &scope,
        "POST",
        "/xrpc/com.atproto.space.updateSpace",
        Some(json!({"space": space_uri(), "policy": {"$type": "com.atproto.memberspace.policy", "publicRead": true}})),
    )
    .await;
    assert!(is_refusal(status.0), "updateSpace {status:?}");
    assert!(
        status.1.contains("session does not cover managing"),
        "{status:?}"
    );
    let status = scoped_request(
        &client,
        &scope,
        "GET",
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            space_uri()
        ),
        None,
    )
    .await;
    assert!(is_refusal(status.0), "listMembers {status:?}");
    assert!(
        status.1.contains("session does not cover reading"),
        "{status:?}"
    );
}
