//! `com.atproto.space.importSpaceMeta` replaces a space's policy, member
//! list and writer set. They are one state: a policy with another space's
//! member list, or with no member list at all, grants what neither archive
//! nor host meant. These tests pin that the replacement is all or nothing
//! (reference `manager.ts` `importSpaceMeta`: one transaction).

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const SPACE_TYPE: &str = "com.example.forum";
const IMPORT_META: &str = "/xrpc/com.atproto.space.importSpaceMeta";
const MEMBER_PREFIX: &str = "com.atproto.memberspace.member/";
const OLD_MEMBER: &str = "did:plc:oldmemberaaaaaaaaaaaaaaa";
const NEW_MEMBER: &str = "did:plc:newmemberbbbbbbbbbbbbbbb";
const WRITER: &str = "did:plc:realwritercccccccccccccc";

fn space_uri() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
}

/// A server with the OAuth test account, a full-access password session for
/// it, and a memberspace it owns.
async fn setup() -> (tempfile::TempDir, Client, String) {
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
        json!({
            "spaceType": SPACE_TYPE,
            "skey": "main",
            "policy": {"$type": "com.atproto.memberspace.policy"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    (dir, client, token)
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

async fn post_bytes(client: &Client, path: &str, token: &str, body: Vec<u8>) -> (Status, Value) {
    let response = client
        .post(path)
        .header(ContentType::Binary)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(body)
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

fn drisl(value: Value) -> Vec<u8> {
    rsky_space::star::Drisl::from_json(&value)
        .unwrap()
        .encode_to_vec()
}

/// The space's meta as `exportSpaceMeta` serves it: each key with its value.
async fn exported_meta(client: &Client, token: &str) -> Vec<(String, Value)> {
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.exportSpaceMeta?space={}",
            space_uri()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let bytes = response.into_bytes().await.unwrap();
    rsky_space::star::decode_star(&bytes)
        .unwrap()
        .pairs
        .into_iter()
        .map(|(key, value)| {
            let value = rsky_space::star::Drisl::decode(&value, &mut 0).unwrap();
            (key, value.to_json())
        })
        .collect()
}

fn actor_store_path(dir: &std::path::Path) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let hash = hex::encode(Sha256::digest(DID.as_bytes()));
    dir.join("actors")
        .join(&hash[0..2])
        .join(DID)
        .join("store.sqlite")
}

/// A failure partway through the import leaves the space as it was: the
/// policy, members and writers are replaced together or not at all. A
/// trigger refusing the writer, the last thing stored, stands in for the
/// failure.
#[tokio::test]
async fn import_space_meta_leaves_the_space_untouched_when_it_fails_partway() {
    let (dir, client, token) = setup().await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": OLD_MEMBER, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let before = exported_meta(&client, &token).await;
    assert!(
        before
            .iter()
            .any(|(key, _)| *key == format!("{MEMBER_PREFIX}{OLD_MEMBER}")),
        "{before:?}"
    );

    rusqlite::Connection::open(actor_store_path(dir.path()))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_writer BEFORE INSERT ON space_writer \
             BEGIN SELECT RAISE(ABORT, 'writer refused'); END",
        )
        .unwrap();

    let metadata = json!({
        "$type": rsky_space::star::PROFILE_SPACE_META,
        "ver": 1,
        "space": space_uri()
    });
    // STAR keys are sorted: the member, then the policy, then the writer.
    let archive = rsky_space::star::encode_star(
        &rsky_space::star::Drisl::from_json(&metadata).unwrap(),
        &[
            (
                format!("{MEMBER_PREFIX}{NEW_MEMBER}"),
                drisl(json!({"read": true, "write": false})),
            ),
            (
                "policy".to_string(),
                drisl(json!({
                    "$type": "com.atproto.memberspace.policy",
                    "publicRead": true
                })),
            ),
            (
                format!("writer/{WRITER}"),
                drisl(json!({"rev": "3kwriterrev", "data": null})),
            ),
        ],
    );
    let (status, body) = post_bytes(&client, IMPORT_META, &token, archive).await;
    let after = exported_meta(&client, &token).await;
    assert_ne!(status, Status::Ok, "{body}");
    assert_eq!(after, before, "the import was stored in part");
}

/// Older versions exported a writer's digest as hex text.
#[tokio::test]
async fn import_space_meta_reads_a_digest_written_as_text() {
    let (_dir, client, token) = setup().await;
    let metadata = json!({
        "$type": rsky_space::star::PROFILE_SPACE_META,
        "ver": 1,
        "space": space_uri()
    });
    let pairs = [
        (
            "policy".to_string(),
            drisl(json!({"$type": "com.atproto.memberspace.policy"})),
        ),
        (
            format!("writer/{WRITER}"),
            drisl(json!({"rev": "3kwriterrev22", "data": "07".repeat(32)})),
        ),
    ];
    let metadata = rsky_space::star::Drisl::from_json(&metadata).unwrap();
    let archive = rsky_space::star::encode_star(&metadata, &pairs);
    let (status, body) = post_bytes(&client, IMPORT_META, &token, archive).await;
    assert_eq!(status, Status::Ok, "{body}");
    let exported = exported_meta(&client, &token).await;
    let (_, writer) = exported
        .iter()
        .find(|(key, _)| *key == format!("writer/{WRITER}"))
        .unwrap();
    let bytes = format!("{}Bwc", "BwcH".repeat(10));
    assert_eq!(writer["data"], json!({"$bytes": bytes}), "{writer}");
}
