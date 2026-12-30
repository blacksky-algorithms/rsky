//! `com.atproto.space.importRepo` replaces the caller's whole repo in a
//! space, so it has to be authorized as a whole-repo replacement: space read
//! and create/update/delete over every collection (reference
//! `importRepo.ts`). These tests pin that sessions short of that are refused,
//! that a scoped session holding it is not, and that the archive is trusted
//! no further than it can be verified.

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
const IMPORT: &str = "/xrpc/com.atproto.space.importRepo";
const POLICY_COLLECTION: &str = "com.atproto.space.policy";
const MEMBER_COLLECTION: &str = "com.atproto.memberspace.member";

fn space_uri() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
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
    assert_eq!(body["space"], format!("at:space/{DID}/{SPACE_TYPE}/main"));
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

async fn create_record(client: &Client, token: &str, collection: &str, rkey: &str) {
    let (status, body) = post_json(
        client,
        "/xrpc/com.atproto.space.createRecord",
        token,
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

/// Every record in the account's repo in the space, as `collection/rkey`
/// with its value, read through a full-access session.
async fn repo_records(client: &Client, token: &str) -> Vec<(String, Value)> {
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
            (
                format!(
                    "{}/{}",
                    record["collection"].as_str().unwrap(),
                    record["rkey"].as_str().unwrap()
                ),
                record["value"].clone(),
            )
        })
        .collect()
}

async fn repo_paths(client: &Client, token: &str) -> Vec<String> {
    repo_records(client, token)
        .await
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

fn drisl(value: Value) -> Vec<u8> {
    rsky_space::star::Drisl::from_json(&value)
        .unwrap()
        .encode_to_vec()
}

/// A STAR repo archive of the account's repo in the space holding `records`,
/// with the commit digest only when `data` is given.
fn repo_archive(data: Option<Vec<u8>>, records: Vec<(String, Value)>) -> Vec<u8> {
    use rsky_space::star::Drisl;
    let mut metadata = vec![
        (
            "$type".to_string(),
            Drisl::Str(rsky_space::star::PROFILE_SPACE_REPO.to_string()),
        ),
        ("repo".to_string(), Drisl::Str(DID.to_string())),
        ("space".to_string(), Drisl::Str(space_uri())),
    ];
    if let Some(data) = data {
        metadata.push(("data".to_string(), Drisl::Bytes(data)));
    }
    // STAR keys are sorted.
    let mut pairs: Vec<(String, Vec<u8>)> = records
        .into_iter()
        .map(|(path, value)| (path, drisl(value)))
        .collect();
    pairs.sort();
    rsky_space::star::encode_star(&Drisl::Map(metadata), &pairs)
}

/// `repo_archive` with the digest a real export carries over `records`.
fn digested_archive(records: Vec<(String, Value)>) -> Vec<u8> {
    use rsky_space::lthash::{element, LtHash};
    let mut lthash = LtHash::new();
    for (path, value) in &records {
        let (collection, rkey) = path.split_once('/').unwrap();
        let cid = rsky_space::car::cid_for_block(0x71, &drisl(value.clone())).to_string();
        lthash.add(&element(collection, rkey, &cid));
    }
    repo_archive(Some(lthash.hash().to_vec()), records)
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

/// A DPoP-bound POST, retried once with the server's nonce.
async fn dispatch_scoped_post(
    client: &Client,
    path: &str,
    access_token: &str,
    key: &Jwk,
    content_type: ContentType,
    body: Vec<u8>,
) -> (Status, Value) {
    let htu = format!("{}{}", public_url(client), path);
    let send = |nonce: Option<String>| {
        client
            .post(path)
            .header(content_type.clone())
            .header(Header::new("Authorization", format!("DPoP {access_token}")))
            .header(Header::new(
                "DPoP",
                dpop_proof(key, "POST", &htu, nonce.as_deref(), Some(access_token)),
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

async fn scoped_create_record(
    client: &Client,
    token: &str,
    key: &Jwk,
    collection: &str,
    rkey: &str,
) -> (Status, Value) {
    dispatch_scoped_post(
        client,
        "/xrpc/com.atproto.space.createRecord",
        token,
        key,
        ContentType::JSON,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": collection,
            "rkey": rkey,
            "record": {"$type": collection, "text": rkey}
        })
        .to_string()
        .into_bytes(),
    )
    .await
}

fn is_refusal(status: Status) -> bool {
    status == Status::Forbidden
}

/// A scoped OAuth session holding `scope`, which carries no grant for the
/// space, posts an empty archive: it must be refused and the repo left as it
/// was. Today an empty archive names no collection, so the per-collection
/// check never runs and the import wipes the repo.
async fn assert_empty_import_refused(scope: &str) {
    let (_dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kpost").await;
    create_record(&client, &token, COMMENTS, "3kcomment").await;
    let before = repo_paths(&client, &token).await;
    assert_eq!(before.len(), 2);

    let (access_token, key) = granular_access_token(&client, scope).await;
    // The session is live and scoped: it cannot write to the space.
    let (status, body) =
        scoped_create_record(&client, &access_token, &key, POSTS, "3kdenied").await;
    assert!(is_refusal(status), "createRecord {status} {body}");

    let (status, body) = dispatch_scoped_post(
        &client,
        IMPORT,
        &access_token,
        &key,
        ContentType::Binary,
        digested_archive(vec![]),
    )
    .await;
    let after = repo_paths(&client, &token).await;
    assert!(
        is_refusal(status),
        "importRepo {status} {body}; repo after: {after:?}"
    );
    assert_eq!(after, before, "the repo was replaced");
}

#[tokio::test]
async fn import_repo_refuses_a_session_with_no_space_grant() {
    assert_empty_import_refused("atproto repo:app.bsky.feed.post").await;
}

#[tokio::test]
async fn import_repo_refuses_a_session_granted_a_different_space() {
    assert_empty_import_refused("atproto space:com.example.other?collection=*").await;
}

/// A grant to create records in one collection is not a grant to replace
/// the repo: the import would delete every other collection, which the
/// grant never allowed. The reference requires full access and
/// create/update/delete on collection `*`.
#[tokio::test]
async fn import_repo_refuses_a_session_granted_only_one_collection() {
    let (_dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kpost").await;
    create_record(&client, &token, COMMENTS, "3kcomment").await;

    let scope = format!("atproto space:{SPACE_TYPE}?collection={POSTS}&action=create");
    let (access_token, key) = granular_access_token(&client, &scope).await;
    // The grant is live: it creates in the collection it names.
    let (status, body) = scoped_create_record(&client, &access_token, &key, POSTS, "3kmine").await;
    assert_eq!(status, Status::Ok, "{body}");
    let before = repo_paths(&client, &token).await;
    assert_eq!(
        before,
        vec![
            format!("{COMMENTS}/3kcomment"),
            format!("{POSTS}/3kmine"),
            format!("{POSTS}/3kpost"),
        ]
    );

    let (status, body) = dispatch_scoped_post(
        &client,
        IMPORT,
        &access_token,
        &key,
        ContentType::Binary,
        digested_archive(vec![(
            format!("{POSTS}/3knew"),
            json!({"$type": POSTS, "text": "new"}),
        )]),
    )
    .await;
    let after = repo_paths(&client, &token).await;
    assert!(is_refusal(status), "importRepo {status} {body}");
    assert_eq!(after, before, "the repo was replaced");
}

/// A scoped session whose grant covers the whole space, a literal `*`
/// collection with the default read/create/update/delete actions, holds
/// everything an import needs: it replaces the repo.
#[tokio::test]
async fn import_repo_accepts_a_session_granted_the_whole_space() {
    let (_dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kpost").await;
    create_record(&client, &token, COMMENTS, "3kcomment").await;

    let scope = format!("atproto space:{SPACE_TYPE}?collection=*");
    let (access_token, key) = granular_access_token(&client, &scope).await;
    let (status, body) = dispatch_scoped_post(
        &client,
        IMPORT,
        &access_token,
        &key,
        ContentType::Binary,
        digested_archive(vec![(
            format!("{POSTS}/3knew"),
            json!({"$type": POSTS, "text": "new"}),
        )]),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(
        repo_paths(&client, &token).await,
        vec![format!("{POSTS}/3knew")]
    );
}

/// A STAR repo archive carries its commit digest in `data`; without it the
/// archive cannot be verified and must be refused, not imported unchecked.
#[tokio::test]
async fn import_repo_refuses_a_star_archive_without_a_digest() {
    let (_dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kpost").await;
    let before = repo_paths(&client, &token).await;

    let (status, body) = post_bytes(
        &client,
        IMPORT,
        &token,
        repo_archive(
            None,
            vec![(
                format!("{POSTS}/3kunverified"),
                json!({"$type": POSTS, "text": "unverified"}),
            )],
        ),
    )
    .await;
    let after = repo_paths(&client, &token).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRepoFile", "{body}");
    assert_eq!(after, before, "the repo was replaced");
}

/// Policy and member records in the authority's repo are a copy of the
/// stored configuration (spec §Publishing to readers): an archive's copies
/// are dropped, and what is published afterwards is the stored policy, not
/// whatever the archive held.
#[tokio::test]
async fn import_repo_republishes_managed_records_from_the_stored_policy() {
    let (dir, client, token) = setup(json!({
        "$type": "com.atproto.memberspace.policy",
        "publishPolicy": true,
        "publishMembers": true,
    }))
    .await;
    let member = "did:plc:realmemberaaaaaaaaaaaaaa";
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.memberspace.putMember",
        &token,
        json!({"space": space_uri(), "did": member, "read": true, "write": false}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // Older versions stored the authority as a member of its own space.
    rusqlite::Connection::open(actor_store_path(dir.path()))
        .unwrap()
        .execute(
            "INSERT INTO space_member (space_uri, did, read, write, added_at) \
             VALUES (?1, ?2, 1, 1, '2026-01-01T00:00:00.000Z')",
            [space_uri().as_str(), DID],
        )
        .unwrap();
    create_record(&client, &token, POSTS, "3kpost").await;
    let published = repo_records(&client, &token).await;
    let member_path = format!("{MEMBER_COLLECTION}/{member}");
    let stored_member = published
        .iter()
        .find(|(path, _)| *path == member_path)
        .map(|(_, value)| value.clone())
        .expect("the stored member is published");
    let policy_path = format!("{POLICY_COLLECTION}/self");
    let stored_policy = published
        .iter()
        .find(|(path, _)| *path == policy_path)
        .map(|(_, value)| value.clone())
        .expect("the stored policy is published");

    let forged_member = format!("{MEMBER_COLLECTION}/did:plc:forgedmemberffffffffffff");
    let archive = digested_archive(vec![
        (
            policy_path.clone(),
            json!({
                "$type": POLICY_COLLECTION,
                "policy": {"$type": "com.atproto.memberspace.policy", "publicWrite": true},
            }),
        ),
        (
            forged_member.clone(),
            json!({"$type": MEMBER_COLLECTION, "read": true, "write": true}),
        ),
        (
            format!("{POSTS}/3kpost"),
            json!({"$type": POSTS, "text": "3kpost"}),
        ),
    ]);
    let (status, body) = post_bytes(&client, IMPORT, &token, archive).await;
    assert_eq!(status, Status::Ok, "{body}");

    let after = repo_records(&client, &token).await;
    let paths: Vec<&str> = after.iter().map(|(path, _)| path.as_str()).collect();
    assert!(
        !paths.contains(&forged_member.as_str()),
        "the archive's member record was imported: {paths:?}"
    );
    assert!(
        !paths.contains(&format!("{MEMBER_COLLECTION}/{DID}").as_str()),
        "the authority was published as its own member: {paths:?}"
    );
    let policy = after
        .iter()
        .find(|(path, _)| *path == policy_path)
        .map(|(_, value)| value.clone());
    assert_eq!(
        policy,
        Some(stored_policy),
        "the published policy is not the stored one"
    );
    let member_record = after
        .iter()
        .find(|(path, _)| *path == member_path)
        .map(|(_, value)| value.clone());
    assert_eq!(
        member_record,
        Some(stored_member),
        "the stored member is not republished"
    );
}

/// The account's actor store, where the space's records live.
fn actor_store_path(dir: &std::path::Path) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let hash = hex::encode(Sha256::digest(DID.as_bytes()));
    dir.join("actors")
        .join(&hash[0..2])
        .join(DID)
        .join("store.sqlite")
}

/// Replacing the authority's repo and republishing its policy and member
/// records are one change (reference `importRepo.ts`: one transaction): when
/// the republish fails, the import fails without having replaced the repo.
/// A trigger refusing the policy record stands in for a republish failure.
#[tokio::test]
async fn import_repo_leaves_the_repo_untouched_when_republishing_fails() {
    let (dir, client, token) = setup(json!({
        "$type": "com.atproto.memberspace.policy",
        "publishPolicy": true,
    }))
    .await;
    create_record(&client, &token, POSTS, "3kpost").await;
    create_record(&client, &token, COMMENTS, "3kcomment").await;
    let before = repo_records(&client, &token).await;
    assert!(
        before
            .iter()
            .any(|(path, _)| *path == format!("{POLICY_COLLECTION}/self")),
        "the stored policy is published: {before:?}"
    );

    rusqlite::Connection::open(actor_store_path(dir.path()))
        .unwrap()
        .execute_batch(&format!(
            "CREATE TRIGGER refuse_policy BEFORE INSERT ON space_record \
             WHEN NEW.collection = '{POLICY_COLLECTION}' \
             BEGIN SELECT RAISE(ABORT, 'republish refused'); END"
        ))
        .unwrap();

    let (status, body) = post_bytes(
        &client,
        IMPORT,
        &token,
        digested_archive(vec![(
            format!("{POSTS}/3knew"),
            json!({"$type": POSTS, "text": "new"}),
        )]),
    )
    .await;
    let after = repo_records(&client, &token).await;
    assert_ne!(status, Status::Ok, "{body}");
    assert_eq!(after, before, "the repo was replaced without its policy");
}

/// The space's records as stored, `collection/rkey`, read from the account's
/// actor store: the API no longer lists a deleted space's records.
fn stored_paths(dir: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(actor_store_path(dir)).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT collection || '/' || rkey FROM space_record \
             WHERE space_uri = ?1 ORDER BY collection, rkey",
        )
        .unwrap();
    let paths = stmt
        .query_map([space_uri()], |row| row.get(0))
        .unwrap()
        .collect::<Result<Vec<String>, _>>()
        .unwrap();
    paths
}

/// An import into a space its authority has deleted is refused before
/// anything is written: the reference reads the policy with
/// `getActiveSpacePolicy`, which answers `SpaceNotFound` for a deleted space,
/// inside the import's transaction. The deletion itself already erased the
/// authority's own records (0016 beta, §Space deletion).
#[tokio::test]
async fn import_repo_refuses_a_deleted_space() {
    let (dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kpost").await;
    create_record(&client, &token, COMMENTS, "3kcomment").await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.deleteSpace",
        &token,
        json!({"space": space_uri()}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let before = stored_paths(dir.path());
    assert_eq!(
        before,
        Vec::<String>::new(),
        "deleteSpace erases the authority's records"
    );

    let (status, body) = post_bytes(
        &client,
        IMPORT,
        &token,
        digested_archive(vec![(
            format!("{POSTS}/3knew"),
            json!({"$type": POSTS, "text": "new"}),
        )]),
    )
    .await;
    let after = stored_paths(dir.path());
    assert_eq!(
        status,
        Status::BadRequest,
        "{body}; stored after: {after:?}"
    );
    assert_eq!(body["error"], "SpaceNotFound", "{body}");
    assert_eq!(
        after, before,
        "the refused import wrote to the deleted space's repo"
    );
}

#[tokio::test]
async fn import_repo_refuses_a_record_that_is_not_an_object() {
    let (_dir, client, token) = setup(memberspace()).await;
    create_record(&client, &token, POSTS, "3kheld").await;
    let archive = digested_archive(vec![(format!("{POSTS}/3klist"), json!(["a", "b"]))]);
    let (status, body) = post_bytes(&client, IMPORT, &token, archive).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRepoFile", "{body}");
    assert_eq!(
        repo_paths(&client, &token).await,
        vec![format!("{POSTS}/3kheld")]
    );
}
