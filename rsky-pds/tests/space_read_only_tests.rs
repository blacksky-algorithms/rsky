//! `PDS_READ_ONLY=true` over a store that predates the space migrations.
//!
//! A read-only process opens every store read-only and runs no migration, so
//! the data directory another process writes is served exactly as it is. The
//! space reads broke that rule: each one called `ensure_json_policies` or
//! `ensure_sequenced_writer_set` first, which migrates the store it is
//! reading. On a read-only instance that write fails and the read answers
//! 500, until something else writes to that store.
//!
//! This binary holds one test because `PDS_READ_ONLY` is process-wide, as
//! `read_only_tests.rs` is.

mod common;

use common::get_client_in;
use common::oauth::{create_active_account, get_oauth_client};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const MEMBER: &str = "did:plc:memberaaaaaaaaaaaaaaaa";
const SPACE_TYPE: &str = "com.example.forum";
const COLLECTION: &str = "com.example.post";

fn space() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
}

/// `{data}/actors/<shard>/<did>/store.sqlite`, the layout the README records.
fn store_path(data: &std::path::Path, did: &str) -> std::path::PathBuf {
    let shard = format!("{:x}", Sha256::digest(did.as_bytes()));
    data.join("actors")
        .join(&shard[..2])
        .join(did)
        .join("store.sqlite")
}

/// The downgrade the README's `### Migrations` section documents, which is
/// what an actor store written by 1.15.3 looks like. Read from the file so
/// this test and the one in `actor_store::db` cannot drift apart, and so the
/// schema here is one that really existed rather than one invented for a test.
fn documented_downgrade_sql() -> String {
    let readme =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"))
            .expect("rsky-pds/README.md is readable");
    let section = readme
        .split_once("\n### Migrations\n")
        .expect("the README has a Migrations section")
        .1;
    let block = section
        .split_once("```sql\n")
        .expect("the Migrations section gives the downgrade as SQL")
        .1;
    block
        .split_once("\n```")
        .expect("the SQL block is closed")
        .0
        .to_string()
}

async fn get(client: &Client, path: &str, token: &str) -> (Status, Value) {
    let response = client
        .get(path)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_read_only_instance_serves_a_space_from_a_store_it_cannot_migrate() {
    std::env::set_var("PDS_DEV_MODE", "true");
    let (dir, token) = {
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

        let status = client
            .post("/xrpc/com.atproto.space.createSpace")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(
                json!({
                    "spaceType": SPACE_TYPE,
                    "skey": "main",
                    "policy": {"$type": "com.atproto.memberspace.policy", "publicRead": true}
                })
                .to_string(),
            )
            .dispatch()
            .await
            .status();
        assert_eq!(status, Status::Ok);

        let status = client
            .post("/xrpc/com.atproto.memberspace.putMembers")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(
                json!({"space": space(), "members": [{"did": MEMBER, "read": true, "write": true}]})
                    .to_string(),
            )
            .dispatch()
            .await
            .status();
        assert_eq!(status, Status::Ok);

        let status = client
            .post("/xrpc/com.atproto.space.createRecord")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(
                json!({
                    "space": space(),
                    "repo": DID,
                    "collection": COLLECTION,
                    "rkey": "3kreadonly",
                    "record": {"text": "before the downgrade"}
                })
                .to_string(),
            )
            .dispatch()
            .await
            .status();
        assert_eq!(status, Status::Ok);
        // The writable server's connections close with it, so the store can
        // be rewritten underneath.
        (dir, token)
    };

    // Take the authority's store back to the schema 1.15.3 left behind.
    let store = store_path(dir.path(), DID);
    assert!(store.exists(), "{}", store.display());
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute_batch(&documented_downgrade_sql())
        .unwrap();

    // A read-only instance over that directory.
    std::env::set_var("PDS_READ_ONLY", "true");
    let client = get_client_in(dir.path()).await;

    for path in [
        format!("/xrpc/com.atproto.space.getSpace?space={}", space()),
        "/xrpc/com.atproto.space.listSpaces".to_string(),
        format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            space()
        ),
        format!(
            "/xrpc/com.atproto.space.listRecords?space={}&repo={DID}&collection={COLLECTION}",
            space()
        ),
        format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={DID}&collection={COLLECTION}&rkey=3kreadonly",
            space()
        ),
    ] {
        let (status, body) = get(&client, &path, &token).await;
        assert_eq!(status, Status::Ok, "{path}: {body}");
    }

    // And the older schema is read, not guessed at: the policy comes back as
    // the object it was, and the member keeps its access.
    let (_, body) = get(
        &client,
        &format!("/xrpc/com.atproto.space.getSpace?space={}", space()),
        &token,
    )
    .await;
    assert_eq!(
        body["policy"]["$type"], "com.atproto.memberspace.policy",
        "{body}"
    );
    let (_, body) = get(
        &client,
        &format!(
            "/xrpc/com.atproto.memberspace.listMembers?space={}",
            space()
        ),
        &token,
    )
    .await;
    assert_eq!(body["members"][0]["did"], MEMBER, "{body}");

    // The writer-set reads answer too. Their route wants a space credential,
    // so they are called on the store the read-only instance opened; the
    // derived revision is the writer's repo revision, as migration 008 would
    // have copied it.
    let reader = client
        .rocket()
        .state::<rsky_pds::actor_store::ActorStore>()
        .unwrap()
        .read(
            DID.to_string(),
            client
                .rocket()
                .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                .unwrap()
                .blobstore(DID.to_string()),
        )
        .await
        .unwrap();
    let writers = reader.space.list_writers(&space(), 10, None).await.unwrap();
    assert_eq!(writers.len(), 1, "{writers:?}");
    assert_eq!(writers[0].did, DID);
    assert_eq!(
        writers[0].space_rev, writers[0].rev,
        "a writer's space revision is its repo revision, which is a TID"
    );
    let feed = reader
        .space
        .list_writer_feed(&space(), 10, None)
        .await
        .unwrap();
    assert_eq!(feed.len(), 1, "{feed:?}");
    assert!(!feed[0].removed, "the old schema deleted removed writers");
    assert_eq!(
        reader.space.latest_space_rev(&space()).await.unwrap(),
        Some(writers[0].rev.clone())
    );

    // Nothing was migrated: the store still has the older schema.
    let migrated: bool = rusqlite::Connection::open(&store)
        .unwrap()
        .prepare("SELECT name FROM pragma_table_info('space_member')")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .iter()
        .any(|name| name == "read");
    assert!(!migrated, "a read migrated the store it was reading");

    std::env::remove_var("PDS_READ_ONLY");
}
