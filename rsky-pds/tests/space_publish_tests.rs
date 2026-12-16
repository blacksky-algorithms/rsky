//! A memberspace with `publishMembers` keeps a `com.atproto.memberspace.member`
//! record per member in the authority's repo in the space, a copy of the
//! stored member list (spec §Publishing to readers). These tests pin that
//! `updateSpace` turning the flag on publishes the members the space already
//! has, and turning it off takes their records down.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

mod common;
use common::oauth::*;

/// The account the OAuth helpers create.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const SPACE_TYPE: &str = "com.example.forum";
const MEMBER: &str = "did:plc:realmemberaaaaaaaaaaaaaa";
const MEMBER_COLLECTION: &str = "com.atproto.memberspace.member";

fn space_uri() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
}

fn actor_store_path(dir: &std::path::Path) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let hash = hex::encode(Sha256::digest(DID.as_bytes()));
    dir.join("actors")
        .join(&hash[0..2])
        .join(DID)
        .join("store.sqlite")
}

/// A server with the OAuth test account, a full-access password session for
/// it, and a space it owns created with `policy`.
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

/// The published member records in the account's repo in the space, as
/// `(rkey, value)`.
async fn member_records(client: &Client, token: &str) -> Vec<(String, Value)> {
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={DID}&collection={MEMBER_COLLECTION}",
            space_uri()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    let status = response.status();
    let body: Value = response.into_json().await.unwrap_or(Value::Null);
    assert_eq!(status, Status::Ok, "{body}");
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (
                record["rkey"].as_str().unwrap().to_string(),
                record["value"].clone(),
            )
        })
        .collect()
}

async fn update_space(client: &Client, token: &str, policy: Value) {
    let (status, body) = post_json(
        client,
        "/xrpc/com.atproto.space.updateSpace",
        token,
        json!({"space": space_uri(), "policy": policy}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
}

#[tokio::test]
async fn update_space_publishes_and_unpublishes_existing_members() {
    let (dir, client, token) = setup(json!({"$type": "com.atproto.memberspace.policy"})).await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": MEMBER, "read": true, "write": false}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // A post, so the account's repo in the space exists to be listed.
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &token,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": "com.example.post",
            "rkey": "3kpost",
            "record": {"$type": "com.example.post", "text": "hello"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // Not published while the flag is off.
    assert_eq!(member_records(&client, &token).await, vec![]);
    // Older versions stored the authority as a member of its own space. It is
    // not published as one.
    rusqlite::Connection::open(actor_store_path(dir.path()))
        .unwrap()
        .execute(
            "INSERT INTO space_member (space_uri, did, read, write, added_at) \
             VALUES (?1, ?2, 1, 1, '2026-01-01T00:00:00.000Z')",
            [space_uri().as_str(), DID],
        )
        .unwrap();

    update_space(
        &client,
        &token,
        json!({"$type": "com.atproto.memberspace.policy", "publishMembers": true}),
    )
    .await;
    assert_eq!(
        member_records(&client, &token).await,
        vec![(
            MEMBER.to_string(),
            json!({"$type": MEMBER_COLLECTION, "read": true, "write": false}),
        )],
        "turning publishMembers on publishes the existing member"
    );

    update_space(
        &client,
        &token,
        json!({"$type": "com.atproto.memberspace.policy"}),
    )
    .await;
    assert_eq!(
        member_records(&client, &token).await,
        vec![],
        "turning publishMembers off takes the member record down"
    );
}

/// The 0016 beta's putMembers publishes every member it puts, and
/// removeMembers takes their records down (spec §Publishing to readers).
#[tokio::test]
async fn put_members_and_remove_members_keep_the_published_records_in_sync() {
    const OTHER: &str = "did:plc:realmemberbbbbbbbbbbbbbb";
    let (_dir, client, token) =
        setup(json!({"$type": "com.atproto.memberspace.policy", "publishMembers": true})).await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMembers",
        &token,
        json!({"space": space_uri(), "members": [
            {"did": MEMBER, "read": true, "write": false},
            {"did": OTHER, "read": true, "write": true},
        ]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let mut records = member_records(&client, &token).await;
    records.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        records,
        vec![
            (
                MEMBER.to_string(),
                json!({"$type": MEMBER_COLLECTION, "read": true, "write": false}),
            ),
            (
                OTHER.to_string(),
                json!({"$type": MEMBER_COLLECTION, "read": true, "write": true}),
            ),
        ]
    );

    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.removeMembers",
        &token,
        json!({"space": space_uri(), "dids": [MEMBER, OTHER]}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(member_records(&client, &token).await, vec![]);
}

/// The published records in the account's repo in the space, of
/// `collection`, as `(rkey, value)`.
async fn records(client: &Client, token: &str, collection: &str) -> Vec<(String, Value)> {
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={DID}&collection={collection}",
            space_uri()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    let body: Value = response.into_json().await.unwrap_or(Value::Null);
    body["records"]
        .as_array()
        .map(|records| {
            records
                .iter()
                .map(|r| (r["rkey"].as_str().unwrap().to_string(), r["value"].clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// The policy record follows `publishPolicy`: published, rewritten in place
/// when the policy changes, and taken down when the flag goes off. A member
/// record is rewritten in place when the member's access changes. The
/// authority, even on its own member list, is never published as a member.
/// The authority cannot write the managed collections directly.
#[tokio::test]
async fn published_records_are_rewritten_in_place_and_taken_down() {
    const POLICY_COLLECTION: &str = "com.atproto.space.policy";
    let (_dir, client, token) = setup(json!({
        "$type": "com.atproto.memberspace.policy",
        "publishPolicy": true,
    }))
    .await;
    let policy = records(&client, &token, POLICY_COLLECTION).await;
    assert_eq!(policy.len(), 1);
    assert_eq!(policy[0].1["policy"]["publicRead"], Value::Null);

    // Rewritten in place.
    update_space(
        &client,
        &token,
        json!({"$type": "com.atproto.memberspace.policy", "publishPolicy": true, "publicRead": true}),
    )
    .await;
    let policy = records(&client, &token, POLICY_COLLECTION).await;
    assert_eq!(policy.len(), 1);
    assert_eq!(policy[0].1["policy"]["publicRead"], true);

    // The authority on its own member list, and a member, before members
    // are published.
    for did in [DID, MEMBER] {
        let (status, body) = post_json(
            &client,
            "/xrpc/com.atproto.memberspace.putMember",
            &token,
            json!({"space": space_uri(), "did": did, "read": true, "write": false}),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }
    // publishMembers on, publishPolicy off: the policy record comes down,
    // and only the member is published.
    update_space(
        &client,
        &token,
        json!({"$type": "com.atproto.memberspace.policy", "publishMembers": true}),
    )
    .await;
    assert_eq!(records(&client, &token, POLICY_COLLECTION).await, vec![]);
    assert_eq!(
        member_records(&client, &token).await,
        vec![(
            MEMBER.to_string(),
            json!({"$type": MEMBER_COLLECTION, "read": true, "write": false}),
        )]
    );

    // The member's access changes: the record is rewritten in place.
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": MEMBER, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        member_records(&client, &token).await,
        vec![(
            MEMBER.to_string(),
            json!({"$type": MEMBER_COLLECTION, "read": true, "write": true}),
        )]
    );

    // The authority cannot write a managed record itself.
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &token,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": MEMBER_COLLECTION,
            "rkey": "did:plc:forged",
            "record": {"$type": MEMBER_COLLECTION, "read": true, "write": true}
        }),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");
}

/// Space methods take OAuth sessions and sessions made with the account
/// password, but not ones made with an app password (0016 beta,
/// §OAuth scopes: "A PDS should not accept sessions created with an app
/// password").
#[tokio::test]
async fn space_methods_refuse_an_app_password_session() {
    let (_dir, client, token) = setup(json!({"$type": "com.atproto.memberspace.policy"})).await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.server.createAppPassword",
        &token,
        json!({"name": "spaces"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let app_password = body["password"].as_str().unwrap().to_string();
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": app_password}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let session: Value = response.into_json().await.unwrap();
    let app_token = session["accessJwt"].as_str().unwrap().to_string();

    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &app_token,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": "com.example.post",
            "rkey": "3kapppass",
            "record": {"$type": "com.example.post", "text": "with an app password"}
        }),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("require an OAuth session"),
        "{body}"
    );
    // The account-password session is still accepted.
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &token,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": "com.example.post",
            "rkey": "3kfullpass",
            "record": {"$type": "com.example.post", "text": "with the password"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // Reads hold to the same rule: the record just written is there for the
    // one session and not for the other.
    let query = format!("space={}&repo={DID}", space_uri());
    for path in [
        format!(
            "/xrpc/com.atproto.space.getRecord?{query}&collection=com.example.post&rkey=3kfullpass"
        ),
        format!("/xrpc/com.atproto.space.listRecords?{query}"),
        format!("/xrpc/com.atproto.space.getLatestCommit?{query}"),
        format!("/xrpc/com.atproto.space.listRepoOps?{query}"),
        format!("/xrpc/com.atproto.space.getRepo?{query}"),
        format!("/xrpc/com.atproto.space.listBlobs?{query}"),
        "/xrpc/com.atproto.space.listSpaces".to_string(),
    ] {
        for (session, expected) in [(&token, Status::Ok), (&app_token, Status::BadRequest)] {
            let response = client
                .get(&path)
                .header(Header::new("Authorization", format!("Bearer {session}")))
                .dispatch()
                .await;
            assert_eq!(response.status(), expected, "{path}");
        }
    }
}

/// The published records sit at the exact paths the spec names.
///
/// `policy.publish-records`, a `must` the conformance suite catalogues and
/// does not run against us: with `publishPolicy` and `publishMembers`, a
/// `com.atproto.space.policy/self` record and a
/// `com.atproto.memberspace.member/<did>` record appear in the authority's
/// repo in the space.
///
/// The tests above check that these records are published, rewritten and
/// taken down, which is the behaviour. None of them checks *where*. A reader
/// fetches the policy by its path, so moving it -- to a TID, say, as every
/// other record in a repo uses -- would break every reader while leaving the
/// publish logic working and its tests green.
#[tokio::test]
async fn published_records_sit_at_the_paths_the_spec_names() {
    const POLICY_COLLECTION: &str = "com.atproto.space.policy";
    let (_dir, client, token) = setup(json!({
        "$type": "com.atproto.memberspace.policy",
        "publishPolicy": true,
        "publishMembers": true,
    }))
    .await;

    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": MEMBER, "read": true, "write": true}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // The policy, at `self` -- one record per space, not one per revision.
    let policy = records(&client, &token, POLICY_COLLECTION).await;
    assert_eq!(
        policy
            .iter()
            .map(|(rkey, _)| rkey.as_str())
            .collect::<Vec<_>>(),
        vec!["self"],
        "the policy record is not the single `self` record readers fetch"
    );

    // The member, keyed by the member's own did, so a reader can fetch one
    // member without listing the collection.
    let members = records(&client, &token, MEMBER_COLLECTION).await;
    assert_eq!(
        members
            .iter()
            .map(|(rkey, _)| rkey.as_str())
            .collect::<Vec<_>>(),
        vec![MEMBER],
        "the member record is not keyed by the member's did"
    );
}

/// Only a memberspace has a member list to read or change.
#[tokio::test]
async fn a_space_of_another_policy_has_no_member_list() {
    let (_dir, client, token) = setup(json!({
        "$type": "com.atproto.managedspace.policy",
        "managingApp": "did:web:app.example.com#manager"
    }))
    .await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": MEMBER, "read": true, "write": false}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "PolicyMismatch", "{body}");

    let response = client
        .get(format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            space_uri()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "PolicyMismatch", "{body}");
}
