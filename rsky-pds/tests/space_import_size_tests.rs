//! `com.atproto.space.importSpaceMeta` and `com.atproto.space.importRepo`
//! read their archive up to a size limit. A STAR archive has no end marker,
//! so a body cut at the limit can still decode as a complete archive. These
//! tests pin that a body over the limit is refused as too large, with
//! nothing stored, rather than imported as far as the limit.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const SPACE_TYPE: &str = "com.example.forum";
const POSTS: &str = "com.example.post";
const IMPORT_META: &str = "/xrpc/com.atproto.space.importSpaceMeta";
const IMPORT_REPO: &str = "/xrpc/com.atproto.space.importRepo";
const MEMBER: &str = "did:plc:realmemberaaaaaaaaaaaaaa";
const WRITER: &str = "did:plc:realwriterbbbbbbbbbbbbbb";
/// importSpaceMeta's limit.
const META_LIMIT: usize = 16 * 1024 * 1024;
/// importRepo's limit.
const REPO_LIMIT: usize = 64 * 1024 * 1024;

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

/// The keys of the space's meta archive as `exportSpaceMeta` serves it.
async fn exported_meta_keys(client: &Client, token: &str) -> Vec<String> {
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
        .map(|(key, _)| key)
        .collect()
}

/// How many members carry the padding. Each value must stay within the 1 MiB
/// archive limit (proposal §Archive limits), so 16 MiB of padding is spread
/// over several.
const PADDED_MEMBERS: usize = 17;

/// The padded members' DIDs, sorting before MEMBER.
fn padded_member(i: usize) -> String {
    let suffix = (b'a' + i as u8) as char;
    format!("did:plc:padmemberaaaaaaaaaaaaa{suffix}")
}

/// A space meta archive for the space: members whose values are padded with
/// a field the import ignores (`pad` bytes in all), the policy, and `writers`.
fn meta_archive(pad: usize, writers: &[&str]) -> Vec<u8> {
    use rsky_space::star::Drisl;
    let metadata = json!({
        "$type": rsky_space::star::PROFILE_SPACE_META,
        "ver": 1,
        "space": space_uri()
    });
    // STAR keys are sorted: the members, then the policy, then the writers.
    let mut pairs = Vec::new();
    for i in 0..PADDED_MEMBERS {
        let share = pad / PADDED_MEMBERS + usize::from(i < pad % PADDED_MEMBERS);
        pairs.push((
            format!("com.atproto.memberspace.member/{}", padded_member(i)),
            drisl(json!({"read": true, "write": false, "pad": "x".repeat(share)})),
        ));
    }
    pairs.push((
        format!("com.atproto.memberspace.member/{MEMBER}"),
        drisl(json!({"read": true, "write": false})),
    ));
    pairs.push((
        "policy".to_string(),
        drisl(json!({"$type": "com.atproto.memberspace.policy"})),
    ));
    for writer in writers {
        pairs.push((
            format!("writer/{writer}"),
            drisl(json!({"rev": "3kwriterrev", "data": null})),
        ));
    }
    rsky_space::star::encode_star(&Drisl::from_json(&metadata).unwrap(), &pairs)
}

/// The padding that makes a meta archive with no writers exactly `size`
/// bytes long.
fn padding_for(size: usize) -> usize {
    let mut pad = size - meta_archive(0, &[]).len();
    loop {
        match meta_archive(pad, &[]).len() {
            len if len == size => return pad,
            // The padding's length prefixes grow with it.
            len if len > size => pad -= len - size,
            len => pad += size - len,
        }
    }
}

/// An archive exactly at the limit is a whole archive, and is imported.
#[tokio::test]
async fn import_space_meta_accepts_an_archive_at_the_limit() {
    let (_dir, client, token) = setup().await;
    let archive = meta_archive(padding_for(META_LIMIT), &[]);
    assert_eq!(archive.len(), META_LIMIT);
    let (status, body) = post_bytes(&client, IMPORT_META, &token, archive).await;
    assert_eq!(status, Status::Ok, "{body}");
    let mut expected: Vec<String> = (0..PADDED_MEMBERS)
        .map(|i| format!("com.atproto.memberspace.member/{}", padded_member(i)))
        .collect();
    expected.push(format!("com.atproto.memberspace.member/{MEMBER}"));
    expected.push("policy".to_string());
    assert_eq!(exported_meta_keys(&client, &token).await, expected);
}

/// An archive whose first 16 MiB end exactly between two entries: cut at the
/// limit, it decodes as a complete archive without its writer. It must be
/// refused, not imported without the writer.
#[tokio::test]
async fn import_space_meta_refuses_an_archive_over_the_limit() {
    let (_dir, client, token) = setup().await;
    let before = exported_meta_keys(&client, &token).await;
    let pad = padding_for(META_LIMIT);
    let archive = meta_archive(pad, &[WRITER]);
    assert_eq!(archive[..META_LIMIT], meta_archive(pad, &[])[..]);

    let (status, body) = post_bytes(&client, IMPORT_META, &token, archive).await;
    let after = exported_meta_keys(&client, &token).await;
    assert_eq!(status, Status::PayloadTooLarge, "{body}; stored: {after:?}");
    assert_eq!(body["error"], "PayloadTooLarge", "{body}");
    assert_eq!(after, before, "the space's meta changed");
}

/// Every record path in the account's repo in the space.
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

/// A whole repo archive, digest included, that is larger than the limit is
/// refused as too large, and the repo is left as it was.
#[tokio::test]
async fn import_repo_refuses_an_archive_over_the_limit() {
    use rsky_space::lthash::{element, LtHash};
    use rsky_space::star::Drisl;
    let (_dir, client, token) = setup().await;
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createRecord",
        &token,
        json!({
            "space": space_uri(),
            "repo": DID,
            "collection": POSTS,
            "rkey": "3kpost",
            "record": {"$type": POSTS, "text": "hello"}
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let before = repo_paths(&client, &token).await;

    let record = drisl(json!({"$type": POSTS, "text": "x".repeat(REPO_LIMIT)}));
    let cid = rsky_space::car::cid_for_block(0x71, &record).to_string();
    let mut lthash = LtHash::new();
    lthash.add(&element(POSTS, "3kbig", &cid));
    let metadata = Drisl::Map(vec![
        (
            "$type".to_string(),
            Drisl::Str(rsky_space::star::PROFILE_SPACE_REPO.to_string()),
        ),
        ("repo".to_string(), Drisl::Str(DID.to_string())),
        ("space".to_string(), Drisl::Str(space_uri())),
        ("data".to_string(), Drisl::Bytes(lthash.hash().to_vec())),
    ]);
    let archive = rsky_space::star::encode_star(&metadata, &[(format!("{POSTS}/3kbig"), record)]);
    assert!(archive.len() > REPO_LIMIT);

    let (status, body) = post_bytes(&client, IMPORT_REPO, &token, archive).await;
    let after = repo_paths(&client, &token).await;
    assert_eq!(
        status,
        Status::PayloadTooLarge,
        "{body}; repo after: {after:?}"
    );
    assert_eq!(body["error"], "PayloadTooLarge", "{body}");
    assert_eq!(after, before, "the repo was replaced");
}
