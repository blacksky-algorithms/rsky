//! Space streams against a live Postgres (`DATABASE_URL`).

#[path = "../../tests/common/syncer.rs"]
mod syncer;

use super::message::{self, Change, Event};
use super::source::{GET_STATUS, Identity, MAX_MESSAGE_BYTES, SUBSCRIBE, Source};
use super::store::{Audience, Stream, audience};
use super::{SpaceStreamManager, connect_and_stream, follow, store_stream};
use crate::indexer::labels::Limits;
use crate::metrics::SPACE_STREAM_ERRORS_TOTAL;
use crate::types::WintermuteError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use deadpool_postgres::Pool;
use futures::StreamExt as _;
use rsky_syntax::aturi::SpaceRef;
use secp256k1::{Secp256k1, SecretKey, ecdsa::Signature};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use std::time::Duration;
use syncer::{Script, Syncer, header};
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};

const KEY: &str = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
const SUBSCRIBER: &str = "did:web:wintermute.test";
const AUDIENCE: &str = "community.blacksky.audience";
const COMMIT: &str = "network.bsky.jetstream.subscribeEvents#commit";
const SCOPE: &str = "network.bsky.jetstream.subscribeEvents#scope";
const CLOSE_FRIEND: &str = "community.blacksky.audience.closeFriend";
const TABLES: [&str; 6] = [
    "space_record",
    "space_post",
    "space_like",
    "space_repost",
    "space_label",
    "space_close_friend",
];

fn database_url() -> String {
    std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned())
}

/// The syncer, space and accounts of one test, named so that no other test shares them.
struct World {
    pool: Pool,
    name: &'static str,
    source: String,
    owner: String,
    space: String,
}

impl World {
    fn did(&self, who: &str) -> String {
        format!("did:plc:{}0{who}", self.name)
    }

    fn space_of(&self, owner: &str, kind: &str) -> String {
        format!("at:space/{}/{kind}/main", self.did(owner))
    }

    /// The address of a record of `who` in the owner's space.
    fn uri(&self, who: &str, path: &str) -> String {
        format!("{}/{}/{path}", self.space, self.did(who))
    }

    async fn clear(&self) {
        let client = self.pool.get().await.unwrap();
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        for table in TABLES {
            let clear = format!("DELETE FROM {table} WHERE \"spaceUri\" LIKE $1");
            client.execute(&clear, &[&spaces]).await.unwrap();
        }
        client
            .execute(
                "DELETE FROM notification WHERE \"recordUri\" LIKE $1",
                &[&spaces],
            )
            .await
            .unwrap();
        let dids = format!("did:plc:{}0%", self.name);
        for (table, column, like) in [
            ("record", "did", &dids),
            ("follow", "creator", &dids),
            ("activity_subscription", "creator", &dids),
            ("list_item", "creator", &dids),
            ("audience_left", "\"ownerDid\"", &dids),
            ("wintermute.space_duplicate", "uri", &spaces),
            ("wintermute.space_awaited", "uri", &spaces),
        ] {
            let clear = format!("DELETE FROM {table} WHERE {column} LIKE $1");
            client.execute(&clear, &[like]).await.unwrap();
        }
        let sources = format!("did:web:{}.%", self.name);
        client
            .execute(
                "DELETE FROM wintermute.space_source WHERE source LIKE $1",
                &[&sources],
            )
            .await
            .unwrap();
    }

    /// Every row stored of the test's spaces, as text.
    async fn rows(&self) -> Vec<String> {
        let client = self.pool.get().await.unwrap();
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        let mut rows = Vec::new();
        for table in TABLES {
            let read = format!(
                "SELECT to_jsonb(t)::text FROM {table} t WHERE \"spaceUri\" LIKE $1 ORDER BY uri"
            );
            for row in client.query(&read, &[&spaces]).await.unwrap() {
                rows.push(format!("{table} {}", row.get::<_, String>(0)));
            }
        }
        rows
    }

    /// The test's notifications, each written `recipient reason record subject`.
    async fn told(&self) -> Vec<String> {
        let client = self.pool.get().await.unwrap();
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        let rows = client
            .query(
                "SELECT did || ' ' || reason || ' ' || \"recordUri\" || ' ' || \
                   coalesce(\"reasonSubject\", '-') \
                 FROM notification WHERE \"recordUri\" LIKE $1",
                &[&spaces],
            )
            .await
            .unwrap();
        let mut told: Vec<String> = rows.iter().map(|row| self.short(row)).collect();
        told.sort();
        told
    }

    /// The first column of `row` without the test's space, DID prefix and collection namespace.
    fn short(&self, row: &tokio_postgres::Row) -> String {
        row.get::<_, String>(0)
            .replace(&format!("{}/", self.space), "")
            .replace(&format!("did:plc:{}0", self.name), "")
            .replace("app.bsky.feed.", "")
    }

    /// The first column of each row `query` returns for the test's spaces, shortened and sorted.
    async fn noted_of(&self, query: &str) -> Vec<String> {
        let client = self.pool.get().await.unwrap();
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        let rows = client.query(query, &[&spaces]).await.unwrap();
        let mut noted: Vec<String> = rows.iter().map(|row| self.short(row)).collect();
        noted.sort();
        noted
    }

    /// The duplicate likes and reposts, each written `duplicate of stored`.
    async fn duplicates(&self) -> Vec<String> {
        let query = "SELECT uri || ' of ' || duplicate_of FROM wintermute.space_duplicate \
                     WHERE uri LIKE $1";
        self.noted_of(query).await
    }

    /// The stored likes and reposts, each written `record subject`.
    async fn held(&self) -> Vec<String> {
        let query = "SELECT uri || ' ' || subject FROM space_like WHERE uri LIKE $1 \
                     UNION ALL SELECT uri || ' ' || subject FROM space_repost WHERE uri LIKE $1";
        self.noted_of(query).await
    }

    /// The records whose notifications wait for a resend.
    async fn awaited(&self) -> Vec<String> {
        self.noted_of("SELECT uri FROM wintermute.space_awaited WHERE uri LIKE $1")
            .await
    }

    /// Makes `who` follow `whom` in the public graph.
    async fn follows(&self, who: &str, whom: &str) {
        let (who, whom) = (self.did(who), self.did(whom));
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO follow (uri, cid, creator, \"subjectDid\", \"createdAt\", \
                   \"indexedAt\") \
                 VALUES ('at://' || $1 || '/app.bsky.graph.follow/' || $2, 'c', $1, $2, 't', 't')",
                &[&who, &whom],
            )
            .await
            .unwrap();
    }

    /// Ends the follow of `whom` by `who`.
    async fn unfollows(&self, who: &str, whom: &str) {
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "DELETE FROM follow WHERE creator = $1 AND \"subjectDid\" = $2",
                &[&self.did(who), &self.did(whom)],
            )
            .await
            .unwrap();
    }

    /// Makes `who` leave the owner's close friends.
    async fn leaves(&self, who: &str) {
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO audience_left (\"ownerDid\", did, \"createdAt\") VALUES ($1, $2, 't')",
                &[&self.owner, &self.did(who)],
            )
            .await
            .unwrap();
    }

    /// The owner's space for `audience`.
    fn shared(&self, audience: &str) -> String {
        format!("at:space/{}/{AUDIENCE}/{audience}", self.owner)
    }

    /// The owner's record that chooses `who` as a close friend, by the follows `follows` makes between them.
    fn choice(&self, who: &str) -> Value {
        let (owner, friend) = (&self.owner, self.did(who));
        json!({
            "$type": CLOSE_FRIEND, "subject": friend, "createdAt": "2026-12-16T10:00:00Z",
            "follow": format!("at://{owner}/app.bsky.graph.follow/{friend}"),
            "followedBy": format!("at://{friend}/app.bsky.graph.follow/{owner}"),
        })
    }

    /// The close friends stored of the test's spaces, each written `space subject`.
    async fn chosen(&self) -> Vec<String> {
        let query = "SELECT split_part(\"spaceUri\", '/', 4) || ' ' || \"subjectDid\" \
                     FROM space_close_friend WHERE uri LIKE $1";
        self.noted_of(query).await
    }

    /// Makes `who` ask to hear of the posts of `whom`, and of their replies too if `replies`.
    async fn subscribes(&self, who: &str, whom: &str, replies: bool) {
        let (who, whom) = (self.did(who), self.did(whom));
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO activity_subscription \
                   (creator, \"subjectDid\", key, \"indexedAt\", post, reply) \
                 VALUES ($1, $2, $2, 't', true, $3)",
                &[&who, &whom, &replies],
            )
            .await
            .unwrap();
    }

    /// Puts `whom` on the owner's public list `list`.
    async fn lists(&self, list: &str, whom: &str) {
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO list_item (uri, cid, creator, \"subjectDid\", \"listUri\", \
                   \"createdAt\", \"indexedAt\") \
                 VALUES ($1 || '/' || $2, 'c', $3, $2, $1, 't', 't')",
                &[&list, &self.did(whom), &self.owner],
            )
            .await
            .unwrap();
    }

    /// Whether the stored post of `who` at `rkey` is marked as violating its threadgate.
    async fn violates(&self, who: &str, rkey: &str) -> bool {
        let uri = self.uri(who, &format!("app.bsky.feed.post/{rkey}"));
        let stored = self.row("space_post", &uri).await.unwrap();
        assert!(stored["violatesThreadGate"] == true || stored["violatesThreadGate"].is_null());
        stored["violatesThreadGate"] == true
    }

    /// The ids of the test's notification rows; a new id means someone was notified again.
    async fn tellings(&self) -> Vec<i64> {
        let client = self.pool.get().await.unwrap();
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        let rows = client
            .query(
                "SELECT id FROM notification WHERE \"recordUri\" LIKE $1 ORDER BY id",
                &[&spaces],
            )
            .await
            .unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    }

    /// The row of `table` at `uri`.
    async fn row(&self, table: &str, uri: &str) -> Option<Value> {
        let read = format!("SELECT to_jsonb(t) FROM {table} t WHERE uri = $1");
        let client = self.pool.get().await.unwrap();
        let row = client.query_opt(&read, &[&uri]).await.unwrap();
        row.map(|row| row.get(0))
    }

    /// How many records are stored of the test's spaces.
    async fn count(&self) -> i64 {
        let spaces = format!("at:space/did:plc:{}0%", self.name);
        let client = self.pool.get().await.unwrap();
        let count = client
            .query_one(
                "SELECT count(*) FROM space_record WHERE \"spaceUri\" LIKE $1",
                &[&spaces],
            )
            .await
            .unwrap();
        count.get(0)
    }

    /// The archive and cursor saved for `source`.
    async fn noted(&self, source: &str) -> (Option<String>, i64) {
        let client = self.pool.get().await.unwrap();
        let row = client
            .query_one(
                "SELECT archive, cursor FROM wintermute.space_source WHERE source = $1",
                &[&source],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }

    /// Stores `count` records of `who` in `space` as coming from `source`.
    async fn seed(&self, source: &str, space: &str, who: &str, count: i32) {
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO space_record (uri, cid, \"spaceUri\", did, collection, rkey, rev, \
                   json, source, \"indexedAt\") \
                 SELECT $1 || '/' || $2 || '/com.example.thing/' || $3 || n, 'c', $1, $2, \
                   'com.example.thing', $3 || n, 'v', '{}', $3, 't' \
                 FROM generate_series(1, $4) n",
                &[&space, &self.did(who), &source, &count],
            )
            .await
            .unwrap();
    }

    /// Stores the record of `who` at `path` in `space` as the test syncer's, with no row derived from it; returns its address.
    async fn keeps(&self, space: &str, who: &str, path: &str, value: &Value) -> String {
        let (did, json) = (self.did(who), value.to_string());
        let (collection, rkey) = path.split_once('/').unwrap();
        let uri = format!("{space}/{did}/{path}");
        let client = self.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO space_record (uri, cid, \"spaceUri\", did, collection, rkey, rev, \
                   json, source, \"indexedAt\") VALUES ($1, 'c', $2, $3, $4, $5, 'v', $6, $7, 't')",
                &[&uri, &space, &did, &collection, &rkey, &json, &self.source],
            )
            .await
            .unwrap();
        uri
    }

    /// Claims the stream of `source`, waiting for any earlier holder to release it.
    async fn claimed(&self, source: &str) -> Stream {
        let limits = Limits::default();
        let claim = async {
            loop {
                if let Some(stream) = Stream::claim(&self.pool, source, &limits).await.unwrap() {
                    return stream;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), claim)
            .await
            .unwrap()
    }

    /// The test syncer's stream after it adopts the archive `one`.
    async fn stream(&self) -> Stream {
        let mut stream = self.claimed(&self.source).await;
        stream.adopt("one", &Limits::default()).await.unwrap();
        stream
    }
}

async fn world_at(name: &'static str, url: &str) -> World {
    drop(tracing_subscriber::fmt().with_env_filter("info").try_init());
    let pool = crate::config::create_plain_pg_pool(url, crate::config::pg_pool_config(4)).unwrap();
    let owner = format!("did:plc:{name}0owner");
    let world = World {
        pool,
        name,
        source: format!("did:web:{name}.syncer.test"),
        space: format!("at:space/{owner}/{AUDIENCE}/mutuals"),
        owner,
    };
    world.clear().await;
    world
}

async fn world(name: &'static str) -> World {
    world_at(name, &database_url()).await
}

/// The time of message `seq`, as a syncer writes it.
fn sent(seq: i64) -> String {
    format!("2026-12-17T00:{:02}:{:02}.000000Z", seq / 60, seq % 60)
}

/// The same time in the format wintermute stores.
fn at(seq: i64) -> String {
    format!("2026-12-17T00:{:02}:{:02}.000Z", seq / 60, seq % 60)
}

fn frame(payload: &Value) -> String {
    json!({ "$type": "message", "payload": payload }).to_string()
}

/// A commit frame for `did`'s record at `path` in `space`: an update when `record` is given, a delete when it is not.
fn commit(seq: i64, space: &str, did: &str, path: &str, record: Option<Value>) -> String {
    let (collection, rkey) = path.split_once('/').unwrap();
    let mut payload = json!({
        "$type": COMMIT, "seq": seq, "time": sent(seq), "did": did, "space": space,
        "operation": "delete", "collection": collection, "rkey": rkey,
        "rev": format!("rev{seq}"),
    });
    if let Some(record) = record {
        payload["operation"] = json!(if seq % 2 == 0 { "update" } else { "create" });
        payload["record"] = record;
        payload["cid"] = json!(format!("cid{seq}"));
    }
    frame(&payload)
}

fn scope(seq: i64, space: &str, operation: &str, did: Option<&str>) -> String {
    frame(&json!({
        "$type": SCOPE, "seq": seq, "time": sent(seq), "space": space,
        "operation": operation, "did": did, "cause": "test",
    }))
}

fn account(seq: i64, did: &str, active: bool, status: &str) -> String {
    frame(&json!({
        "$type": "network.bsky.jetstream.subscribeEvents#account", "seq": seq,
        "time": sent(seq), "did": did,
        "account": { "seq": seq, "did": did, "time": sent(seq), "active": active, "status": status },
    }))
}

/// `frame` with the field of its payload at `pointer` set to `value`.
fn with(frame: &str, pointer: &str, value: Value) -> String {
    let mut frame: Value = serde_json::from_str(frame).unwrap();
    *frame.pointer_mut(pointer).unwrap() = value;
    frame.to_string()
}

fn events(frames: &[String]) -> Vec<Event> {
    frames
        .iter()
        .map(|frame| message::parse(frame).unwrap())
        .collect()
}

fn post(text: &str) -> Value {
    json!({ "$type": "app.bsky.feed.post", "text": text, "createdAt": "2026-12-16T10:00:00Z" })
}

fn reply(root: &str, parent: &str) -> Value {
    json!({
        "$type": "app.bsky.feed.post", "text": "reply", "createdAt": "2026-12-16T10:05:00Z",
        "reply": { "root": { "uri": root, "cid": "cidroot" }, "parent": { "uri": parent, "cid": "cidparent" } },
    })
}

fn about(kind: &str, subject: &str) -> Value {
    json!({
        "$type": format!("app.bsky.feed.{kind}"), "createdAt": "2026-12-16T10:10:00Z",
        "subject": { "uri": subject, "cid": "cidsubject" },
    })
}

fn gate(kind: &str, post: &str) -> Value {
    json!({ "$type": format!("app.bsky.feed.{kind}"), "post": post, "createdAt": "2026-12-16T10:00:00Z" })
}

fn quote(uri: &str) -> Value {
    json!({
        "$type": "app.bsky.feed.post", "text": "quote", "createdAt": "2026-12-16T10:00:00Z",
        "embed": { "$type": "app.bsky.embed.record", "record": { "uri": uri, "cid": "cidquoted" } },
    })
}

/// The claims of a token, which must be signed by the subscriber.
fn claims(token: &str) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
    let signed = Sha256::digest(format!("{}.{}", parts[0], parts[1]));
    let signed = secp256k1::Message::from_digest(signed.into());
    let signature = Signature::from_compact(&decode(parts[2])).unwrap();
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&hex::decode(KEY).unwrap()).unwrap();
    secp.verify_ecdsa(&signed, &signature, &key.public_key(&secp))
        .unwrap();
    let header: Value = serde_json::from_slice(&decode(parts[0])).unwrap();
    assert_eq!(header, json!({ "typ": "JWT", "alg": "ES256K" }));
    serde_json::from_slice(&decode(parts[1])).unwrap()
}

fn errors(kind: &str) -> u64 {
    SPACE_STREAM_ERRORS_TOTAL.with_label_values(&[kind]).get()
}

fn message_of(result: Result<(), WintermuteError>) -> String {
    result.unwrap_err().to_string()
}

#[test]
fn a_token_is_signed_for_one_call_of_one_syncer() {
    let identity = Identity::new(SUBSCRIBER, &format!(" {KEY}\n")).unwrap();
    let first = identity.token("did:web:syncer.test", SUBSCRIBE, 1000);
    let claimed = claims(&first);
    assert_eq!(claimed["iss"], SUBSCRIBER);
    assert_eq!(claimed["aud"], "did:web:syncer.test");
    assert_eq!(claimed["lxm"], SUBSCRIBE);
    assert_eq!(claimed["iat"], 1000);
    assert_eq!(claimed["exp"], 1060);
    assert_eq!(claimed["jti"].as_str().unwrap().len(), 32);
    let second = claims(&identity.token("did:web:syncer.test", GET_STATUS, 1000));
    assert_eq!(second["lxm"], GET_STATUS);
    assert_ne!(second["jti"], claimed["jti"]);
}

#[test]
fn an_identity_is_a_did_and_a_key() {
    for (did, key) in [
        ("wintermute.test", KEY),
        (SUBSCRIBER, "not hex"),
        (SUBSCRIBER, "00"),
        (SUBSCRIBER, &"00".repeat(32)),
    ] {
        assert!(Identity::new(did, key).is_err(), "{did} {key}");
    }
}

#[test]
fn a_source_is_a_did_and_a_url() {
    let source = Source::new(" did:web:syncer.test ", " https://syncer.example ").unwrap();
    assert_eq!(source.did, "did:web:syncer.test");
    assert_eq!(
        source.status_url().as_str(),
        "https://syncer.example/xrpc/network.bsky.jetstream.spaces.getStatus?limit=1"
    );
    assert_eq!(
        source.subscribe_url(7).as_str(),
        "wss://syncer.example/xrpc/network.bsky.jetstream.spaces.subscribeEvents?cursor=7&maxMessageSizeBytes=4194304"
    );
    for (url, stream) in [
        ("http://127.0.0.1:7000/", "ws://127.0.0.1:7000"),
        ("http://10.1.2.3", "ws://10.1.2.3"),
        ("http://[::1]:7000", "ws://[::1]:7000"),
        ("https://8.8.8.8", "wss://8.8.8.8"),
        ("https://syncer.example:8443", "wss://syncer.example:8443"),
    ] {
        let source = Source::new("did:plc:syncer", url).unwrap();
        let limit = format!("maxMessageSizeBytes={MAX_MESSAGE_BYTES}");
        let expected = format!("{stream}/xrpc/{SUBSCRIBE}?cursor=1&{limit}");
        assert_eq!(source.subscribe_url(1).as_str(), expected);
    }
    for (did, url) in [
        ("syncer", "https://syncer.example"),
        ("", "https://syncer.example"),
        ("did:web:syncer.test", ""),
        ("did:web:syncer.test", "syncer.example"),
        ("did:web:syncer.test", "https://not a host"),
        ("did:web:syncer.test", "wss://syncer.example"),
        ("did:web:syncer.test", "https://user@syncer.example"),
        ("did:web:syncer.test", "https://:secret@syncer.example"),
        ("did:web:syncer.test", "https://syncer.example/xrpc"),
        ("did:web:syncer.test", "https://syncer.example?x=1"),
        ("did:web:syncer.test", "https://syncer.example#x"),
        ("did:web:syncer.test", "http://syncer.example"),
        ("did:web:syncer.test", "http://8.8.8.8"),
        ("did:web:syncer.test", "http://[2001:4860:4860::8888]"),
    ] {
        assert!(Source::new(did, url).is_err(), "{did} {url}");
    }
}

#[test]
fn messages_are_read_as_what_they_change() {
    let space = format!("at:space/did:plc:owner/{AUDIENCE}/mutuals");
    let put = commit(
        3,
        &space,
        "did:plc:bob",
        "app.bsky.feed.post/r1",
        Some(post("hi")),
    );
    let Change::Put(record) = message::parse(&put).unwrap().change else {
        panic!("not a put");
    };
    assert_eq!(
        record.at.uri,
        format!("{space}/did:plc:bob/app.bsky.feed.post/r1")
    );
    assert_eq!(record.at.space.to_string(), space);
    assert_eq!(
        (record.at.did.as_str(), record.at.rkey.as_str()),
        ("did:plc:bob", "r1")
    );
    assert_eq!(record.at.collection, "app.bsky.feed.post");
    assert_eq!((record.cid.as_str(), record.rev.as_str()), ("cid3", "rev3"));
    assert_eq!(record.time, at(3));
    assert_eq!(record.value, post("hi"));

    let cleaned = with(
        &with(&put, "/payload/cid", json!("c\0id")),
        "/payload/rev",
        json!("r\0ev"),
    );
    let Change::Put(record) = message::parse(&cleaned).unwrap().change else {
        panic!("not a put");
    };
    assert_eq!((record.cid.as_str(), record.rev.as_str()), ("cid", "rev"));
    let untimed = with(&put, "/payload/time", json!("yesterday"));
    let Change::Put(record) = message::parse(&untimed).unwrap().change else {
        panic!("not a put");
    };
    assert!(chrono::DateTime::parse_from_rfc3339(&record.time).is_ok());
    assert!(record.time.ends_with('Z') && record.time.len() == 24);

    let delete = commit(4, &space, "did:plc:bob", "app.bsky.feed.post/r1", None);
    let Change::Delete(gone) = message::parse(&delete).unwrap().change else {
        panic!("not a delete");
    };
    assert_eq!(gone, record.at);

    let removed = Change::RepoRemoved {
        space: space.clone(),
        did: "did:plc:bob".to_owned(),
    };
    let resent = Change::Resent {
        space: space.clone(),
        did: "did:plc:bob".to_owned(),
    };
    let sync = frame(&json!({ "$type": "x#sync", "seq": 9, "did": "did:plc:bob", "space": space }));
    let changes = [
        (
            scope(5, &space, "repoRemoved", Some("did:plc:bob")),
            Some(5),
            removed,
        ),
        (sync, Some(9), resent),
        (
            scope(6, &space, "spaceDeleted", None),
            Some(6),
            Change::SpaceDeleted {
                space: space.clone(),
            },
        ),
        (
            account(7, "did:plc:bob", false, "deleted"),
            Some(7),
            Change::AccountDeleted {
                did: "did:plc:bob".to_owned(),
            },
        ),
        (
            account(8, "did:plc:bob", false, "deactivated"),
            Some(8),
            Change::Nothing,
        ),
        (
            account(8, "did:plc:bob", true, ""),
            Some(8),
            Change::Nothing,
        ),
        (
            frame(&json!({ "$type": "x#sync", "seq": 9, "did": "did:plc:bob" })),
            Some(9),
            Change::Nothing,
        ),
        (
            frame(&json!({ "$type": "x#identity", "seq": 10, "did": "did:plc:bob" })),
            Some(10),
            Change::Nothing,
        ),
        (
            frame(&json!({ "$type": "x#info", "name": "OutdatedCursor", "message": "old" })),
            None,
            Change::Nothing,
        ),
    ];
    for (frame, seq, change) in changes {
        assert_eq!(
            message::parse(&frame).unwrap(),
            Event { seq, change },
            "{frame}"
        );
    }

    let before = errors("not_understood");
    let long = format!("app.bsky.feed.post/{}", "r".repeat(500));
    let longer = format!("at:space/did:plc:owner/{AUDIENCE}/{}", "s".repeat(500));
    let skipped = [
        (with(&put, "/payload/did", json!("bob")), Some(3)),
        (with(&put, "/payload/did", Value::Null), Some(3)),
        (
            with(&put, "/payload/space", json!("at://did:plc:owner")),
            Some(3),
        ),
        (
            with(
                &put,
                "/payload/space",
                json!(format!("{space}/did:plc:bob")),
            ),
            Some(3),
        ),
        (with(&put, "/payload/space", Value::Null), Some(3)),
        (with(&put, "/payload/collection", json!("posts")), Some(3)),
        (with(&put, "/payload/rkey", json!("a/b")), Some(3)),
        (with(&put, "/payload/operation", json!("replace")), Some(3)),
        (with(&put, "/payload/record", Value::Null), Some(3)),
        (with(&put, "/payload/cid", Value::Null), Some(3)),
        (with(&put, "/payload/cid", json!(7)), Some(3)),
        (
            commit(3, &longer, "did:plc:bob", &long, Some(post("hi"))),
            Some(3),
        ),
        (scope(5, &space, "repoRemoved", None), Some(5)),
        (scope(5, &space, "repoRemoved", Some("bob")), Some(5)),
        (scope(5, "nowhere", "spaceDeleted", None), Some(5)),
        (scope(5, &space, "renamed", None), Some(5)),
        (
            frame(&json!({ "$type": "x#sync", "seq": 9, "did": "bob", "space": space })),
            Some(9),
        ),
        (
            frame(
                &json!({ "$type": "x#sync", "seq": 9, "did": "did:plc:bob", "space": "nowhere" }),
            ),
            Some(9),
        ),
        (account(7, "bob", false, "deleted"), Some(7)),
        (
            with(
                &account(7, "did:plc:bob", false, "deleted"),
                "/payload/did",
                Value::Null,
            ),
            Some(7),
        ),
        (frame(&json!({ "$type": "x#other", "seq": 11 })), Some(11)),
        (frame(&json!({ "seq": 12 })), Some(12)),
        (frame(&json!([1])), None),
        (json!({ "$type": "message" }).to_string(), None),
        ("not json".to_owned(), None),
        ("{}".to_owned(), None),
    ];
    let count = u64::try_from(skipped.len()).unwrap();
    for (frame, seq) in skipped {
        let nothing = Event {
            seq,
            change: Change::Nothing,
        };
        assert_eq!(message::parse(&frame).unwrap(), nothing, "{frame}");
    }
    assert!(errors("not_understood") >= before + count);
}

#[test]
fn an_error_ends_the_stream() {
    let error = json!({ "$type": "error", "error": "FutureCursor", "message": "ahead" });
    let ended = message::parse(&error.to_string()).unwrap_err().to_string();
    assert!(ended.contains("FutureCursor: ahead"), "{ended}");
}

#[tokio::test]
async fn records_are_stored_as_what_they_are() {
    let w = world("stored").await;
    let mut stream = w.stream().await;
    let (alice, bob, moderator) = (w.owner.clone(), w.did("bob"), w.did("mod"));
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let label = json!({
        "$type": "com.atproto.label.record", "uri": root, "cid": "cid1", "val": "spam",
        "cts": "2026-12-16T12:00:00+01:00", "exp": "2027-01-01T01:00:00.5+01:00",
    });
    let unlabelled = json!({
        "$type": "com.atproto.label.record", "uri": root, "val": "rude", "cts": "then",
    });
    let apps = json!({ "$type": "community.blacksky.audience.apps", "mode": "except" });
    let frames = [
        commit(
            1,
            &w.space,
            &alice,
            "app.bsky.feed.post/p1",
            Some(post("hi")),
        ),
        commit(
            2,
            &w.space,
            &bob,
            "app.bsky.feed.post/r1",
            Some(reply(&root, &root)),
        ),
        commit(
            3,
            &w.space,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &root)),
        ),
        commit(
            4,
            &w.space,
            &bob,
            "app.bsky.feed.repost/s1",
            Some(about("repost", &root)),
        ),
        commit(
            5,
            &w.space,
            &moderator,
            "com.atproto.label.record/b1",
            Some(label),
        ),
        commit(
            6,
            &w.space,
            &moderator,
            "com.atproto.label.record/b2",
            Some(unlabelled),
        ),
        commit(
            7,
            &w.space,
            &alice,
            "community.blacksky.audience.apps/self",
            Some(apps.clone()),
        ),
    ];
    stream
        .store(&events(&frames), &Limits::default())
        .await
        .unwrap();

    assert_eq!(stream.cursor(), 7);
    assert_eq!(w.noted(&w.source).await, (Some("one".to_owned()), 7));
    assert_eq!(w.count().await, 7);
    let stored = w.row("space_post", &root).await.unwrap();
    let expected = json!({
        "uri": root, "cid": "cid1", "spaceUri": w.space, "creator": alice,
        "replyRoot": null, "replyRootCid": null, "replyParent": null, "replyParentCid": null,
        "quoteUri": null, "quoteCid": null, "invalidReplyRoot": null, "violatesThreadGate": null,
        "violatesEmbeddingRules": null, "hasThreadGate": false, "hasPostGate": false,
        "createdAt": "2026-12-16T10:00:00.000Z", "indexedAt": at(1),
        "sortAt": "2026-12-16T10:00:00.000Z",
    });
    assert_eq!(stored, expected);
    let answer = w.uri("bob", "app.bsky.feed.post/r1");
    let stored = w.row("space_post", &answer).await.unwrap();
    assert_eq!(stored["replyRoot"], root);
    assert_eq!(stored["replyRootCid"], "cidroot");
    assert_eq!(stored["replyParent"], root);
    assert_eq!(stored["replyParentCid"], "cidparent");
    assert_eq!(stored["creator"], bob);
    for (table, path, seq) in [
        ("space_like", "app.bsky.feed.like/l1", 3),
        ("space_repost", "app.bsky.feed.repost/s1", 4),
    ] {
        let uri = w.uri("bob", path);
        let expected = json!({
            "uri": uri, "cid": format!("cid{seq}"), "spaceUri": w.space, "creator": bob,
            "subject": root, "subjectCid": "cidsubject",
            "createdAt": "2026-12-16T10:10:00.000Z", "indexedAt": at(seq),
            "sortAt": "2026-12-16T10:10:00.000Z",
        });
        assert_eq!(w.row(table, &uri).await.unwrap(), expected);
    }
    let uri = w.uri("mod", "com.atproto.label.record/b1");
    let expected = json!({
        "uri": uri, "spaceUri": w.space, "src": moderator, "subject": root, "subjectCid": "cid1",
        "val": "spam", "cts": "2026-12-16T11:00:00.000Z", "exp": "2027-01-01T00:00:00.500Z",
        "indexedAt": at(5),
    });
    assert_eq!(w.row("space_label", &uri).await.unwrap(), expected);
    let uri = w.uri("mod", "com.atproto.label.record/b2");
    let stored = w.row("space_label", &uri).await.unwrap();
    assert_eq!(
        (&stored["subjectCid"], &stored["exp"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(stored["cts"], at(6));
    let uri = w.uri("owner", "community.blacksky.audience.apps/self");
    let stored = w.row("space_record", &uri).await.unwrap();
    let json: Value = serde_json::from_str(stored["json"].as_str().unwrap()).unwrap();
    assert_eq!(json, apps);
    let expected = json!({
        "uri": uri, "cid": "cid7", "spaceUri": w.space, "did": alice,
        "collection": "community.blacksky.audience.apps", "rkey": "self", "rev": "rev7",
        "json": stored["json"], "source": w.source, "indexedAt": at(7),
    });
    assert_eq!(stored, expected);
}

#[tokio::test]
async fn an_update_replaces_a_record_and_a_delete_removes_it() {
    let w = world("changed").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let (alice, bob) = (w.owner.clone(), w.did("bob"));
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let like = w.uri("bob", "app.bsky.feed.like/l1");
    let other = w.uri("owner", "app.bsky.feed.post/p2");
    let frames = [
        commit(
            1,
            &w.space,
            &alice,
            "app.bsky.feed.post/p1",
            Some(post("first")),
        ),
        commit(
            3,
            &w.space,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &root)),
        ),
        commit(
            4,
            &w.space,
            &alice,
            "app.bsky.feed.post/p1",
            Some(reply(&root, &root)),
        ),
        commit(
            6,
            &w.space,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &other)),
        ),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    let stored = w.row("space_post", &root).await.unwrap();
    assert_eq!(
        (&stored["cid"], &stored["replyRoot"]),
        (&json!("cid4"), &json!(root))
    );
    assert_eq!(stored["indexedAt"], at(4));
    assert_eq!(stored["createdAt"], "2026-12-16T10:05:00.000Z");
    let record = w.row("space_record", &root).await.unwrap();
    assert_eq!(
        (&record["cid"], &record["rev"]),
        (&json!("cid4"), &json!("rev4"))
    );
    assert_eq!(record["indexedAt"], at(4));
    let stored = w.row("space_like", &like).await.unwrap();
    assert_eq!(
        (&stored["cid"], &stored["subject"]),
        (&json!("cid6"), &json!(other))
    );
    assert_eq!(w.count().await, 2);

    // A removal from another syncer leaves this syncer's records in place.
    let elsewhere = format!("did:web:{}.other.test", w.name);
    let mut second = w.claimed(&elsewhere).await;
    second.adopt("one", &limits).await.unwrap();
    let gone = [commit(1, &w.space, &bob, "app.bsky.feed.like/l1", None)];
    second.store(&events(&gone), &limits).await.unwrap();
    assert_eq!(second.cursor(), 1);
    assert_eq!(w.count().await, 2);

    let gone = [
        commit(7, &w.space, &bob, "app.bsky.feed.like/l1", None),
        commit(8, &w.space, &alice, "app.bsky.feed.post/p1", None),
        commit(9, &w.space, &alice, "app.bsky.feed.post/never", None),
    ];
    stream.store(&events(&gone), &limits).await.unwrap();
    assert_eq!(w.rows().await, Vec::<String>::new());
    assert_eq!(stream.cursor(), 9);

    // Replaying messages at or before the cursor stores nothing.
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.rows().await, Vec::<String>::new());
    assert_eq!(w.noted(&w.source).await.1, 9);
}

#[tokio::test]
async fn what_a_space_does_not_allow_is_not_kept() {
    let w = world("allowed").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let (alice, bob) = (w.owner.clone(), w.did("bob"));
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let group = w.space_of("owner", "com.example.group");
    let outside = format!("{group}/{alice}/app.bsky.feed.post/p1");
    let public = format!("at://{alice}/app.bsky.feed.post/p1");
    let label = |uri: &str, val: &str| json!({ "$type": "com.atproto.label.record", "uri": uri, "val": val });
    let own = w.uri("bob", "app.bsky.feed.post/r1");
    // A URI in the space that is longer than `MAX_URI_BYTES`.
    let far = format!("did:web:{}test", "a.".repeat(600));
    let far = format!("{}/{far}/app.bsky.feed.post/p1", w.space);
    let kept = [
        ("app.bsky.feed.post/r1", reply(&root, &root)),
        ("app.bsky.feed.like/l1", about("like", &root)),
        ("app.bsky.feed.repost/s1", about("repost", &root)),
        ("com.atproto.label.record/b1", label(&root, "spam")),
        ("app.bsky.feed.threadgate/r1", gate("threadgate", &own)),
        ("app.bsky.feed.postgate/r1", gate("postgate", &own)),
    ];
    let mut frames = vec![commit(
        1,
        &w.space,
        &alice,
        "app.bsky.feed.post/p1",
        Some(post("hi")),
    )];
    let mut seq = 1;
    for (path, record) in &kept {
        seq += 2;
        frames.push(commit(seq, &w.space, &bob, path, Some(record.clone())));
    }
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.count().await, 7);
    assert_eq!(w.rows().await.len(), 12);

    // Only the owner may write a top-level post in an audience space; other space types accept one from anyone.
    let before = errors("invalid");
    seq += 2;
    let top = [
        commit(
            seq,
            &w.space,
            &bob,
            "app.bsky.feed.post/top",
            Some(post("mine")),
        ),
        commit(
            seq + 1,
            &group,
            &bob,
            "app.bsky.feed.post/top",
            Some(post("mine")),
        ),
    ];
    stream.store(&events(&top), &limits).await.unwrap();
    assert_eq!(
        w.row("space_record", &w.uri("bob", "app.bsky.feed.post/top"))
            .await,
        None
    );
    let grouped = format!("{group}/{bob}/app.bsky.feed.post/top");
    assert!(w.row("space_post", &grouped).await.is_some());
    assert_eq!(w.count().await, 8);

    let unkept = [
        ("app.bsky.feed.post/r1", reply(&outside, &root)),
        ("app.bsky.feed.post/r1", reply(&root, &public)),
        (
            "app.bsky.feed.post/r1",
            json!({ "reply": { "root": { "uri": root } } }),
        ),
        ("app.bsky.feed.post/r1", json!({ "reply": "above" })),
        ("app.bsky.feed.like/l1", about("like", &outside)),
        ("app.bsky.feed.like/l1", about("like", &public)),
        ("app.bsky.feed.like/l1", about("like", &far)),
        (
            "app.bsky.feed.like/l1",
            json!({ "subject": { "uri": root } }),
        ),
        ("app.bsky.feed.like/l1", json!({ "subject": root })),
        (
            "app.bsky.feed.repost/s1",
            about("repost", &format!("{root}/more")),
        ),
        ("app.bsky.feed.repost/s1", about("repost", &w.space)),
        ("com.atproto.label.record/b1", label(&public, "spam")),
        ("com.atproto.label.record/b1", label(&root, "")),
        ("com.atproto.label.record/b1", label(&root, "\0")),
        (
            "com.atproto.label.record/b1",
            label(&root, &"x".repeat(129)),
        ),
        ("com.atproto.label.record/b1", json!({ "val": "spam" })),
        (
            "com.atproto.label.record/b1",
            json!({ "uri": root, "val": "spam", "exp": "never" }),
        ),
        (
            "com.atproto.label.record/b1",
            json!({ "uri": root, "val": "spam", "exp": 5 }),
        ),
        ("app.bsky.feed.threadgate/r1", gate("threadgate", &root)),
        ("app.bsky.feed.threadgate/r1", json!({})),
        (
            "app.bsky.feed.postgate/r1",
            gate("postgate", &w.uri("bob", "app.bsky.feed.post/r2")),
        ),
    ];
    let cases = u64::try_from(unkept.len()).unwrap();
    for (path, record) in unkept {
        // Each record is stored in its valid form first, then updated to the invalid form.
        seq += 2;
        let (_, valid) = kept.iter().find(|(kept, _)| *kept == path).unwrap();
        let valid = commit(seq, &w.space, &bob, path, Some(valid.clone()));
        stream.store(&events(&[valid]), &limits).await.unwrap();
        let uri = w.uri("bob", path);
        assert!(w.row("space_record", &uri).await.is_some(), "{path}");
        let invalid = commit(seq + 1, &w.space, &bob, path, Some(record.clone()));
        stream.store(&events(&[invalid]), &limits).await.unwrap();
        for table in TABLES {
            assert_eq!(w.row(table, &uri).await, None, "{table} {path} {record}");
        }
    }
    assert!(errors("invalid") > before + cases);
    assert_eq!(w.count().await, 2);
    assert_eq!(w.rows().await.len(), 4);
    assert!(w.row("space_post", &root).await.is_some());
}

fn mentioning(mut record: Value, dids: &[&str]) -> Value {
    let mention = |did: &&str| json!({ "$type": "app.bsky.richtext.facet#mention", "did": did });
    let link = json!({
        "$type": "app.bsky.richtext.facet#link", "uri": "https://example.com",
        "did": "did:plc:linked",
    });
    record["facets"] = json!([
        { "features": dids.iter().map(mention).collect::<Vec<_>>() },
        { "features": [link, { "$type": "app.bsky.richtext.facet#mention" }, 5] },
        { "features": "none" },
        "no facet",
    ]);
    record
}

fn by_way_of(mut record: Value, via: &str) -> Value {
    record["via"] = json!({ "uri": via, "cid": "cidvia" });
    record
}

/// The records of a stream, each as (author, path, value).
type Steps = Vec<(&'static str, String, Value)>;

/// A threadgate that hides its thread's first reply, a thread six replies deep with a mention, likes and reposts with a second like and repost of the same by one person, and the gated thread.
fn threads(w: &World) -> Steps {
    let p = |who: &str, rkey: &str| w.uri(who, &format!("app.bsky.feed.post/{rkey}"));
    let post_at = |rkey: &str| format!("app.bsky.feed.post/{rkey}");
    let (p1, p4) = (p("owner", "p1"), p("owner", "p4"));
    let answer = |to: &str| reply(&p1, to);
    let public = format!("at://{}/app.bsky.feed.post/q1", w.did("dana"));
    let long = format!("did:web:{}", "x".repeat(1100));
    let (bob, carol, dana) = (w.did("bob"), w.did("carol"), w.did("dana"));
    let named: [&str; 6] = [&bob, &carol, &carol, &w.owner, "bob", &long];
    let mut later = mentioning(quote(&public), &[&dana]);
    later["createdAt"] = json!("2027-01-01T00:00:00Z");
    let reposted = w.uri("bob", "app.bsky.feed.repost/rp1");
    let elsewhere = format!("at://{bob}/app.bsky.feed.repost/rp1");
    let like = |rkey: &str| format!("app.bsky.feed.like/{rkey}");
    let hides = json!({
        "$type": "app.bsky.feed.threadgate", "post": p4, "createdAt": "2026-12-16T10:00:00Z",
        "hiddenReplies": [p("bob", "h1"), 5, "a\0b"],
    });
    vec![
        ("owner", "app.bsky.feed.threadgate/p4".to_owned(), hides),
        ("owner", post_at("p1"), mentioning(quote(&public), &named)),
        ("owner", post_at("p2"), later),
        ("owner", post_at("p3"), quote(&p("bob", "r4"))),
        ("eve", post_at("r1"), answer(&p1)),
        ("frank", post_at("r2"), answer(&p("eve", "r1"))),
        ("owner", post_at("r3"), answer(&p("frank", "r2"))),
        ("bob", post_at("r4"), answer(&p("owner", "r3"))),
        ("carol", post_at("r5"), answer(&p("bob", "r4"))),
        ("dana", post_at("r6"), answer(&p("carol", "r5"))),
        (
            "bob",
            post_at("r7"),
            mentioning(answer(&p("owner", "r3")), &[&w.owner]),
        ),
        (
            "bob",
            "app.bsky.feed.repost/rp1".to_owned(),
            about("repost", &p1),
        ),
        (
            "carol",
            like("l1"),
            by_way_of(about("like", &p("eve", "r1")), &reposted),
        ),
        (
            "owner",
            like("l2"),
            by_way_of(about("like", &p1), &reposted),
        ),
        ("bob", like("l3"), by_way_of(about("like", &p1), &reposted)),
        (
            "carol",
            like("l4"),
            by_way_of(about("like", &p1), &p("eve", "r1")),
        ),
        (
            "dana",
            like("l5"),
            by_way_of(about("like", &p1), &elsewhere),
        ),
        ("carol", like("l6"), about("like", &p1)),
        (
            "carol",
            "app.bsky.feed.repost/rp2".to_owned(),
            by_way_of(about("repost", &p("eve", "r1")), &reposted),
        ),
        (
            "carol",
            "app.bsky.feed.repost/rp3".to_owned(),
            about("repost", &p("eve", "r1")),
        ),
        ("owner", post_at("p4"), post("gated")),
        ("bob", post_at("h1"), reply(&p4, &p4)),
        ("carol", post_at("h2"), reply(&p4, &p("bob", "h1"))),
        ("dana", post_at("h3"), reply(&p4, &p("carol", "h2"))),
    ]
}

fn numbered(w: &World, steps: &[(&'static str, String, Value)]) -> Vec<String> {
    let commit = |((who, path, record), seq): (&(&str, String, Value), i64)| {
        commit(seq, &w.space, &w.did(who), path, Some(record.clone()))
    };
    steps.iter().zip(1..).map(commit).collect()
}

const TOLD: &[&str] = &[
    "bob like-via-repost carol/like/l1 bob/repost/rp1",
    "bob mention owner/post/p1 -",
    "bob reply carol/post/h2 bob/post/h1",
    "bob reply carol/post/r5 bob/post/r4",
    "bob reply dana/post/h3 bob/post/h1",
    "bob reply dana/post/r6 bob/post/r4",
    "bob repost-via-repost carol/repost/rp2 bob/repost/rp1",
    "carol mention owner/post/p1 -",
    "carol reply dana/post/h3 carol/post/h2",
    "carol reply dana/post/r6 carol/post/r5",
    "dana mention owner/post/p2 -",
    "dana quote owner/post/p1 at://dana/post/q1",
    "eve like carol/like/l1 eve/post/r1",
    "eve reply bob/post/r4 eve/post/r1",
    "eve reply bob/post/r7 eve/post/r1",
    "eve reply carol/post/r5 eve/post/r1",
    "eve reply frank/post/r2 eve/post/r1",
    "eve reply owner/post/r3 eve/post/r1",
    "eve repost carol/repost/rp2 eve/post/r1",
    "frank reply bob/post/r4 frank/post/r2",
    "frank reply bob/post/r7 frank/post/r2",
    "frank reply carol/post/r5 frank/post/r2",
    "frank reply dana/post/r6 frank/post/r2",
    "frank reply owner/post/r3 frank/post/r2",
    "owner like bob/like/l3 owner/post/p1",
    "owner like carol/like/l4 owner/post/p1",
    "owner like dana/like/l5 owner/post/p1",
    "owner mention bob/post/r7 -",
    "owner reply bob/post/h1 owner/post/p4",
    "owner reply bob/post/r4 owner/post/r3",
    "owner reply carol/post/r5 owner/post/r3",
    "owner reply dana/post/r6 owner/post/r3",
    "owner reply eve/post/r1 owner/post/p1",
    "owner reply frank/post/r2 owner/post/p1",
    "owner repost bob/repost/rp1 owner/post/p1",
];

#[tokio::test]
async fn those_a_record_concerns_are_told_of_it() {
    let w = world("told").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    let frames = numbered(&w, &threads(&w));
    stream.store(&events(&frames), &limits).await.unwrap();
    let told = w.told().await;
    assert_eq!(told, TOLD);

    // Each notification carries the record's author, CID and sort time.
    let client = w.pool.get().await.unwrap();
    let row = |record: String, who: &'static str| {
        let (client, who) = (&client, w.did(who));
        async move {
            let row = client
                .query_one(
                    "SELECT author, \"recordCid\", \"sortAt\" FROM notification \
                     WHERE \"recordUri\" = $1 AND did = $2",
                    &[&record, &who],
                )
                .await
                .unwrap();
            [0, 1, 2].map(|at| row.get::<_, String>(at))
        }
    };
    assert_eq!(
        row(w.uri("eve", "app.bsky.feed.post/r1"), "owner").await,
        [
            w.did("eve"),
            "cid5".to_owned(),
            "2026-12-16T10:05:00.000Z".to_owned()
        ]
    );
    assert_eq!(
        row(w.uri("owner", "app.bsky.feed.post/p2"), "dana").await,
        [w.owner.clone(), "cid3".to_owned(), at(3)]
    );
    assert_eq!(
        row(w.uri("carol", "app.bsky.feed.like/l1"), "bob").await,
        [
            w.did("carol"),
            "cid13".to_owned(),
            "2026-12-16T10:10:00.000Z".to_owned()
        ]
    );
    assert_eq!(
        row(w.uri("dana", "app.bsky.feed.post/h3"), "bob").await,
        [
            w.did("dana"),
            "cid24".to_owned(),
            "2026-12-16T10:05:00.000Z".to_owned()
        ]
    );
}

#[tokio::test]
async fn the_same_are_told_in_whatever_order_records_come() {
    for (name, order) in [("toldback", 0), ("toldtops", 1), ("toldmixed", 2)] {
        let w = world(name).await;
        let mut stream = w.stream().await.telling(true);
        let mut steps = threads(&w);
        let mut rest = steps.split_off(1);
        if order < 2 {
            rest.reverse();
            // Top-level posts first, or last.
            let is_reply = |step: &(&str, String, Value)| !step.1.contains("/p");
            rest.sort_by_key(|step| (order == 1) == is_reply(step));
        } else {
            // Every third record first, then the others in reverse order.
            let (mut first, mut second) = (Vec::new(), Vec::new());
            for (index, step) in rest.into_iter().enumerate() {
                if index % 3 == 0 {
                    first.push(step);
                } else {
                    second.insert(0, step);
                }
            }
            first.append(&mut second);
            rest = first;
        }
        steps.append(&mut rest);
        let frames = numbered(&w, &steps);
        // The first half one message per transaction, the rest in one batch.
        for frame in &frames[..frames.len() / 2] {
            let one = events(std::slice::from_ref(frame));
            stream.store(&one, &Limits::default()).await.unwrap();
        }
        let others = events(&frames[frames.len() / 2..]);
        stream.store(&others, &Limits::default()).await.unwrap();
        assert_eq!(w.told().await, TOLD, "{name}");
        let duplicates = [
            "carol/like/l6 of carol/like/l4",
            "carol/repost/rp3 of carol/repost/rp2",
        ];
        assert_eq!(w.duplicates().await, duplicates, "{name}");
    }
}

#[tokio::test]
async fn no_one_is_told_unless_it_is_asked_for() {
    let w = world("untold").await;
    let limits = Limits::default();
    let frames = numbered(&w, &threads(&w));
    let mut stream = w.stream().await;
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.count().await, 24);
    assert_eq!(w.told().await, Vec::<String>::new());
    drop(stream);

    // A notification written while notifications were on is still deleted with its record after they are turned off.
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let mut stream = w.stream().await.telling(true);
    let liked = commit(
        31,
        &w.space,
        &w.did("frank"),
        "app.bsky.feed.like/l9",
        Some(about("like", &p1)),
    );
    stream.store(&events(&[liked]), &limits).await.unwrap();
    assert_eq!(w.told().await, ["owner like frank/like/l9 owner/post/p1"]);
    drop(stream);
    let mut stream = w.stream().await;
    let unliked = commit(33, &w.space, &w.did("frank"), "app.bsky.feed.like/l9", None);
    stream.store(&events(&[unliked]), &limits).await.unwrap();
    assert_eq!(w.told().await, Vec::<String>::new());
    drop(stream);

    // A notification for one version of a record does not survive a newer version either.
    let put = |seq: i64, path: &str, record: Value| {
        commit(seq, &w.space, &w.did("frank"), path, Some(record))
    };
    let first = [
        put(35, "app.bsky.feed.like/l9", about("like", &p1)),
        put(
            37,
            "app.bsky.feed.post/r9",
            mentioning(reply(&p1, &p1), &[&w.did("carol")]),
        ),
    ];
    let mut stream = w.stream().await.telling(true);
    stream.store(&events(&first), &limits).await.unwrap();
    assert_eq!(w.told().await.len(), 3);
    drop(stream);
    let second = [
        put(39, "app.bsky.feed.like/l9", about("like", &p1)),
        put(41, "app.bsky.feed.post/r9", reply(&p1, &p1)),
    ];
    let mut stream = w.stream().await;
    stream.store(&events(&second), &limits).await.unwrap();
    assert_eq!(w.told().await, Vec::<String>::new());
}

/// `frame` as if its record were written and synced now.
fn fresh(frame: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let frame = with(frame, "/payload/time", json!(now));
    with(&frame, "/payload/record/createdAt", json!(now))
}

#[tokio::test]
async fn those_who_asked_for_an_authors_posts_are_told_of_new_ones_they_may_read() {
    let w = world("subs").await;
    for (who, whom) in [
        ("bob", "owner"),
        ("owner", "bob"),
        ("carol", "owner"),
        ("owner", "carol"),
        ("frank", "owner"),
        ("owner", "frank"),
        ("dana", "owner"),
        ("carol", "bob"),
        ("dana", "bob"),
    ] {
        w.follows(who, whom).await;
    }
    for (who, whom, replies) in [
        ("bob", "owner", false),
        ("carol", "owner", true),
        ("dana", "owner", true),
        ("frank", "owner", true),
        ("carol", "bob", true),
        ("dana", "bob", true),
        ("owner", "bob", true),
    ] {
        w.subscribes(who, whom, replies).await;
    }
    let at = |who: &str, rkey: &str| w.uri(who, &format!("app.bsky.feed.post/{rkey}"));
    let p1 = at("owner", "p1");
    let chain = |seq: i64, rkey: &str, parent: &str| {
        let path = format!("app.bsky.feed.post/{rkey}");
        let parent = at("carol", parent);
        let record = Some(reply(&p1, &parent));
        commit(seq, &w.space, &w.did("carol"), &path, record)
    };
    let put = |seq: i64, who: &str, rkey: &str, record: Value| {
        let path = format!("app.bsky.feed.post/{rkey}");
        commit(seq, &w.space, &w.did(who), &path, Some(record))
    };
    let frames = [
        fresh(&put(
            1,
            "owner",
            "p1",
            mentioning(post("new"), &[&w.did("frank")]),
        )),
        fresh(&put(3, "bob", "r1", reply(&p1, &p1))),
        fresh(&put(5, "owner", "r2", reply(&p1, &p1))),
        put(7, "owner", "old", post("old")),
        put(9, "carol", "c1", reply(&p1, &p1)),
        chain(11, "c2", "c1"),
        chain(13, "c3", "c2"),
        chain(15, "c4", "c3"),
        chain(17, "c5", "c4"),
        fresh(&put(19, "bob", "deep", reply(&p1, &at("carol", "c5")))),
    ];
    let limits = Limits::default();
    let mut stream = w.stream().await.telling(true);
    stream.store(&events(&frames), &limits).await.unwrap();
    // Dana is no mutual of the owner, Bob did not ask for replies, Frank is told of his mention, and each of the others is told of a reply to them.
    let told = [
        "bob subscribed-post owner/post/p1 -",
        "carol reply bob/post/deep carol/post/c5",
        "carol subscribed-post bob/post/r1 -",
        "carol subscribed-post owner/post/p1 -",
        "carol subscribed-post owner/post/r2 -",
        "frank mention owner/post/p1 -",
        "frank subscribed-post owner/post/r2 -",
        "owner reply bob/post/r1 owner/post/p1",
        "owner reply carol/post/c1 owner/post/p1",
        "owner reply carol/post/c2 owner/post/p1",
        "owner reply carol/post/c3 owner/post/p1",
        "owner reply carol/post/c4 owner/post/p1",
        "owner subscribed-post bob/post/deep -",
    ];
    assert_eq!(w.told().await, told);

    // A replay of the same versions tells no one again.
    let tellings = w.tellings().await;
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.tellings().await, tellings);
    drop(stream);

    // Who may read a space of another type is not known, so no subscriber is told of a post there.
    let group = w.space_of("owner", "com.example.group");
    let grouped = fresh(&commit(
        21,
        &group,
        &w.owner,
        "app.bsky.feed.post/g1",
        Some(post("group")),
    ));
    let mut stream = w.stream().await.telling(true);
    stream.store(&events(&[grouped]), &limits).await.unwrap();
    assert_eq!(w.count().await, 11);
    assert_eq!(w.told().await, told);
}

#[test]
fn an_audience_space_is_for_what_its_key_names() {
    let of = |space_type: &str, skey: &str| {
        audience(&SpaceRef {
            space_did: "did:plc:owner".to_owned(),
            space_type: space_type.to_owned(),
            skey: skey.to_owned(),
        })
    };
    for (name, expected) in [
        ("mutuals", Audience::Mutuals),
        ("close-friends", Audience::CloseFriends),
        ("lists", Audience::Lists),
    ] {
        assert_eq!(of(AUDIENCE, name), Some(expected));
        let later = format!("{name}-3kabc2defgh2a");
        assert_eq!(of(AUDIENCE, &later), Some(expected));
        assert_eq!(of("com.example.group", name), None);
        for other in ["-", "-later", "s", "-3kabc2defgh2a-more", "3kabc2defgh2a"] {
            assert_eq!(of(AUDIENCE, &format!("{name}{other}")), None);
        }
    }
    for other in ["", "main", "close", "friends", "close-3kabc2defgh2a"] {
        assert_eq!(of(AUDIENCE, other), None);
    }
}

/// A commit of the owner's record that chooses `who`, in the owner's space for `audience`, as if the choice were made now.
fn chooses(w: &World, seq: i64, audience: &str, who: &str) -> String {
    fresh(&chose(w, seq, audience, who))
}

/// A commit of the owner's record that chose `who` days ago, in the owner's space for `audience`.
fn chose(w: &World, seq: i64, audience: &str, who: &str) -> String {
    let path = format!("{CLOSE_FRIEND}/{}", w.did(who));
    let space = w.shared(audience);
    commit(seq, &space, &w.owner, &path, Some(w.choice(who)))
}

#[tokio::test]
async fn a_close_friend_is_one_the_owner_of_the_lists_chooses() {
    let w = world("chosen").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let (lists, bob) = (w.shared("lists"), w.did("bob"));
    let frames = [
        chose(&w, 1, "lists", "bob"),
        chose(&w, 3, "lists-3kabc2defgh2a", "carol"),
        // A choice kept anywhere but in lists is stored and chooses no one.
        chose(&w, 5, "mutuals", "dana"),
        chose(&w, 7, "close-friends", "dana"),
        commit(
            9,
            &w.space_of("owner", "com.example.group"),
            &w.owner,
            &format!("{CLOSE_FRIEND}/{}", w.did("dana")),
            Some(w.choice("dana")),
        ),
        // Whatever else is kept in lists is stored and shown to no one.
        commit(
            11,
            &lists,
            &w.owner,
            "app.bsky.feed.post/p1",
            Some(post("hi")),
        ),
        commit(
            13,
            &lists,
            &bob,
            "app.bsky.feed.post/top",
            Some(post("mine")),
        ),
        commit(
            15,
            &lists,
            &w.owner,
            "app.bsky.feed.repost/s1",
            Some(json!({})),
        ),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.count().await, 8);
    assert_eq!(w.chosen().await, ["lists bob", "lists-3kabc2defgh2a carol"]);
    assert_eq!(w.rows().await.len(), 10);
    let stored = w
        .row(
            "space_close_friend",
            &format!("{lists}/{}/{CLOSE_FRIEND}/{bob}", w.owner),
        )
        .await
        .unwrap();
    assert_eq!(
        stored,
        json!({
            "uri": format!("{lists}/{}/{CLOSE_FRIEND}/{bob}", w.owner),
            "spaceUri": lists,
            "creator": w.owner,
            "subjectDid": bob,
            "followUri": format!("at://{}/app.bsky.graph.follow/{bob}", w.owner),
            "followedByUri": format!("at://{bob}/app.bsky.graph.follow/{}", w.owner),
            "createdAt": "2026-12-16T10:00:00.000Z",
            "indexedAt": at(1),
        })
    );

    // A choice that is not the owner's, of the one its key names, by a follow each way, is not kept.
    let before = errors("invalid");
    let erin = w.did("erin");
    let path = format!("{CLOSE_FRIEND}/{erin}");
    let own = format!("{CLOSE_FRIEND}/{}", w.owner);
    let mut of_self = w.choice("owner");
    of_self["subject"] = json!(w.owner);
    let follow = |from: &str, rkey: &str| format!("at://{from}/app.bsky.graph.follow/{rkey}");
    let unkept = [
        (bob.as_str(), path.as_str(), w.choice("erin")),
        (w.owner.as_str(), own.as_str(), of_self),
        (w.owner.as_str(), path.as_str(), w.choice("bob")),
        (
            w.owner.as_str(),
            "community.blacksky.audience.closeFriend/erin",
            w.choice("erin"),
        ),
        (w.owner.as_str(), path.as_str(), json!({ "subject": erin })),
        (w.owner.as_str(), path.as_str(), json!({ "subject": 1 })),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(w.choice("erin"), "follow", json!(follow(&erin, &w.owner))),
        ),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(
                w.choice("erin"),
                "followedBy",
                json!(follow(&w.owner, &erin)),
            ),
        ),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(w.choice("erin"), "follow", json!(follow(&w.owner, ""))),
        ),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(w.choice("erin"), "follow", json!(follow(&w.owner, "a/b"))),
        ),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(
                w.choice("erin"),
                "followedBy",
                json!(follow(&erin, &"a".repeat(super::message::MAX_URI_BYTES))),
            ),
        ),
        (
            w.owner.as_str(),
            path.as_str(),
            with_field(w.choice("erin"), "followedBy", json!(null)),
        ),
    ];
    let mut seq = 17;
    for (who, path, record) in &unkept {
        let stored = [
            chooses(&w, seq, "lists", "erin"),
            commit(seq + 2, &lists, who, path, Some(record.clone())),
        ];
        stream.store(&events(&stored), &limits).await.unwrap();
        let uri = format!("{lists}/{who}/{path}");
        assert_eq!(w.row("space_record", &uri).await, None, "{record}");
        assert_eq!(w.row("space_close_friend", &uri).await, None, "{record}");
        seq += 4;
    }
    assert!(errors("invalid") >= before + 12);
    // The last took the owner's choice of Erin with it, since it was written in its place.
    assert_eq!(w.chosen().await, ["lists bob", "lists-3kabc2defgh2a carol"]);

    // A repost is not kept where posts are shared with close friends, and is where they are shared with mutuals.
    let friends = w.shared("close-friends");
    let shared = format!("{friends}/{}/app.bsky.feed.post/p1", w.owner);
    let reposted = [
        commit(
            seq,
            &friends,
            &w.owner,
            "app.bsky.feed.post/p1",
            Some(post("hi")),
        ),
        commit(
            seq + 2,
            &friends,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &shared)),
        ),
        commit(
            seq + 4,
            &friends,
            &bob,
            "app.bsky.feed.repost/s1",
            Some(about("repost", &shared)),
        ),
    ];
    stream.store(&events(&reposted), &limits).await.unwrap();
    let of_bob = |path: &str| format!("{friends}/{bob}/{path}");
    assert!(
        w.row("space_like", &of_bob("app.bsky.feed.like/l1"))
            .await
            .is_some()
    );
    assert_eq!(
        w.row("space_record", &of_bob("app.bsky.feed.repost/s1"))
            .await,
        None
    );

    // A delete of the record ends the choice.
    let gone = commit(
        seq + 6,
        &lists,
        &w.owner,
        &format!("{CLOSE_FRIEND}/{bob}"),
        None,
    );
    stream.store(&events(&[gone]), &limits).await.unwrap();
    assert_eq!(w.chosen().await, ["lists-3kabc2defgh2a carol"]);
}

/// `record` with its field `name` set to `value`.
fn with_field(mut record: Value, name: &str, value: Value) -> Value {
    record[name] = value;
    record
}

#[tokio::test]
async fn a_list_keeps_no_more_close_friends_than_it_may() {
    let w = world("full").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    let lists = w.shared("lists");
    let client = w.pool.get().await.unwrap();
    // These sort before every record that chooses a close friend.
    client
        .execute(
            "INSERT INTO space_close_friend (uri, \"spaceUri\", creator, \"subjectDid\", \
               \"followUri\", \"followedByUri\", \"createdAt\", \"indexedAt\") \
             SELECT $1 || '/' || $2 || '/a/' || n, $1, $2, 'did:example:' || n, 'f', 'b', 't', 't' \
             FROM generate_series(1, 998) n",
            &[&lists, &w.owner],
        )
        .await
        .unwrap();
    for who in ["bob", "carol", "dana", "erin"] {
        w.follows("owner", who).await;
        w.follows(who, "owner").await;
    }
    let kept = || async {
        let chosen = w.chosen().await;
        assert_eq!(chosen.len(), 1000);
        let named = chosen.into_iter().filter(|one| !one.contains("example"));
        named.collect::<Vec<_>>()
    };
    let told = || async {
        let told = w.told().await;
        let who = told.iter().filter_map(|one| one.split(' ').next());
        who.map(str::to_owned).collect::<Vec<_>>()
    };

    // A full list keeps the choices with the smallest URIs: Erin's waits.
    let before = errors("full");
    let frames = [
        chooses(&w, 1, "lists", "carol"),
        chooses(&w, 3, "lists", "dana"),
        chooses(&w, 5, "lists", "erin"),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(kept().await, ["lists carol", "lists dana"]);
    assert_eq!(told().await, ["carol", "dana"]);
    assert!(errors("full") > before);
    assert_eq!(w.count().await, 3);

    // Bob's comes before Dana's, whose choice now waits; the notification she had stays for when it is kept again.
    let earlier = [chooses(&w, 7, "lists", "bob")];
    stream.store(&events(&earlier), &limits).await.unwrap();
    assert_eq!(kept().await, ["lists bob", "lists carol"]);
    assert_eq!(told().await, ["bob", "carol", "dana"]);
    let tellings = w.tellings().await;

    // When a choice is deleted, the waiting one with the smallest URI takes its place. A stored record that chooses no one is passed over.
    let stray = w.did("dan");
    client
        .execute(
            "INSERT INTO space_record (uri, cid, \"spaceUri\", did, collection, rkey, rev, \
               json, source, \"indexedAt\") \
             VALUES ($1 || '/' || $2 || '/' || $3 || '/' || $4, 'c', $1, $2, $3, $4, 'v', '{}', \
               's', 't')",
            &[&lists, &w.owner, &CLOSE_FRIEND, &stray],
        )
        .await
        .unwrap();
    let path = format!("{CLOSE_FRIEND}/{}", w.did("carol"));
    let gone = [commit(8, &lists, &w.owner, &path, None)];
    stream.store(&events(&gone), &limits).await.unwrap();
    assert_eq!(kept().await, ["lists bob", "lists dana"]);
    assert_eq!(told().await, ["bob", "dana"]);
    // Dana, who was notified before her choice waited, is not notified again.
    let again = w.tellings().await;
    assert_eq!(again.len(), 2);
    assert!(again.iter().all(|id| tellings.contains(id)));

    // One already chosen can still be chosen anew, and a later list starts empty.
    let frames = [
        chooses(&w, 10, "lists", "bob"),
        chooses(&w, 11, "lists-3kabc2defgh2a", "erin"),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.chosen().await.len(), 1001);
    assert_eq!(told().await, ["bob", "dana", "erin"]);
}

#[tokio::test]
async fn records_stored_under_earlier_rules_are_indexed_once_and_tell_no_one() {
    let w = world("earlier").await;
    let limits = Limits::default();
    let (lists, friends) = (w.shared("lists"), w.shared("close-friends"));
    for who in ["bob", "carol"] {
        w.follows("owner", who).await;
        w.follows(who, "owner").await;
    }
    drop(w.stream().await);

    // An earlier version stored a choice as a record alone, indexed a post in a list, and kept a repost of what is shared with close friends.
    let choice = |who: &str| format!("{CLOSE_FRIEND}/{}", w.did(who));
    for who in ["bob", "carol"] {
        w.keeps(&lists, "owner", &choice(who), &w.choice(who)).await;
    }
    let chooses_no_one = w.keeps(&lists, "owner", &choice("dan"), &json!({})).await;
    let listed = "app.bsky.feed.post/p1";
    let listed = w.keeps(&lists, "owner", listed, &post("hi")).await;
    let shared = "app.bsky.feed.post/p2";
    let shared = w.keeps(&friends, "owner", shared, &post("hi")).await;
    let repost = about("repost", &shared);
    let repost = w
        .keeps(&friends, "bob", "app.bsky.feed.repost/r1", &repost)
        .await;
    // More records than one transaction indexes.
    w.seed(&w.source, &lists, "owner", 201).await;
    let client = w.pool.get().await.unwrap();
    for (post, space) in [(&listed, &lists), (&shared, &friends)] {
        client
            .execute(
                "INSERT INTO space_post (uri, cid, \"spaceUri\", creator, \"createdAt\", \
                   \"indexedAt\") VALUES ($1, 'c', $2, $3, 't', 't')",
                &[post, space, &w.owner],
            )
            .await
            .unwrap();
    }
    client
        .batch_execute(&format!(
            "INSERT INTO space_repost (uri, cid, \"spaceUri\", creator, subject, \
               \"subjectCid\", \"createdAt\", \"indexedAt\") \
             VALUES ('{repost}', 'c', '{friends}', '{bob}', '{shared}', 'c', 't', 't'); \
             INSERT INTO notification (did, author, \"recordUri\", \"recordCid\", reason, \
               \"reasonSubject\", \"sortAt\") \
             VALUES ('{owner}', '{bob}', '{repost}', 'c', 'repost', '{shared}', 't'); \
             UPDATE wintermute.space_source SET rules = 0 WHERE source = '{source}'",
            bob = w.did("bob"),
            owner = w.owner,
            source = w.source,
        ))
        .await
        .unwrap();

    // When the stream is next adopted, each record is indexed as it would be now.
    let mut stream = w.stream().await.telling(true);
    assert_eq!(w.chosen().await, ["lists bob", "lists carol"]);
    assert!(w.told().await.is_empty());
    assert_eq!(w.count().await, 205);
    for gone in [&chooses_no_one, &repost] {
        assert_eq!(w.row("space_record", gone).await, None);
    }
    assert_eq!(w.row("space_repost", &repost).await, None);
    assert_eq!(w.row("space_post", &listed).await, None);
    assert!(w.row("space_record", &listed).await.is_some());
    assert!(w.row("space_post", &shared).await.is_some());

    // A choice deleted afterwards finds no stored choice waiting, so no one is notified of an old one.
    let gone = [commit(1, &lists, &w.owner, &choice("carol"), None)];
    stream.store(&events(&gone), &limits).await.unwrap();
    assert_eq!(w.chosen().await, ["lists bob"]);
    assert!(w.told().await.is_empty());

    // The syncer resends the list: the choice that returns was made days ago, so no one is told of it now.
    let sync = json!({ "$type": "x#sync", "seq": 3, "did": w.owner, "space": lists });
    stream
        .store(&events(&[frame(&sync)]), &limits)
        .await
        .unwrap();
    assert!(w.chosen().await.is_empty());
    let back = [chose(&w, 5, "lists", "bob")];
    stream.store(&events(&back), &limits).await.unwrap();
    assert_eq!(w.chosen().await, ["lists bob"]);
    assert!(w.told().await.is_empty());
    drop(stream);

    // It is done once: a record stored that way later stays as it is.
    w.keeps(&lists, "owner", &choice("carol"), &w.choice("carol"))
        .await;
    drop(w.stream().await);
    assert_eq!(w.chosen().await, ["lists bob"]);
}

#[tokio::test]
async fn one_chosen_as_a_close_friend_is_told_once_for_each_time_they_are_chosen() {
    let w = world("added").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    for (who, whom) in [
        ("owner", "bob"),
        ("bob", "owner"),
        ("owner", "carol"),
        ("owner", "dana"),
        ("dana", "owner"),
        ("owner", "erin"),
        ("erin", "owner"),
        ("owner", "gail"),
        ("gail", "owner"),
    ] {
        w.follows(who, whom).await;
    }
    w.leaves("dana").await;
    let record = |who: &str| {
        let lists = w
            .shared("lists")
            .replace(&format!("did:plc:{}0", w.name), "");
        format!("{who} close-friend-added {lists}/owner/{CLOSE_FRIEND}/{who} -")
    };
    // Carol does not follow the owner, Dana left, and Frank follows no one.
    let frames = [
        chooses(&w, 1, "lists", "bob"),
        chooses(&w, 3, "lists", "carol"),
        chooses(&w, 5, "lists", "dana"),
        chooses(&w, 7, "lists", "frank"),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!(w.chosen().await.len(), 4);
    assert_eq!(w.told().await, [record("bob")]);

    // A replay, and a change that names the same follows, tell no one again.
    let tellings = w.tellings().await;
    stream.store(&events(&frames), &limits).await.unwrap();
    let mut later = w.choice("bob");
    later["createdAt"] = json!("2026-12-16T11:00:00Z");
    let path = format!("{CLOSE_FRIEND}/{}", w.did("bob"));
    let lists = w.shared("lists");
    let changed = commit(8, &lists, &w.owner, &path, Some(later));
    stream.store(&events(&[changed]), &limits).await.unwrap();
    assert_eq!(w.tellings().await, tellings);

    // A choice made days ago tells no one, however late it arrives.
    let old = chose(&w, 9, "lists", "gail");
    stream.store(&events(&[old]), &limits).await.unwrap();
    assert_eq!(w.chosen().await.len(), 5);
    assert_eq!(w.tellings().await, tellings);

    // One chosen anew by another follow is told again.
    let again = format!("at://{}/app.bsky.graph.follow/again", w.did("bob"));
    let client = w.pool.get().await.unwrap();
    client
        .execute(
            "UPDATE follow SET uri = $1 WHERE creator = $2 AND \"subjectDid\" = $3",
            &[&again, &w.did("bob"), &w.owner],
        )
        .await
        .unwrap();
    let anew = with_field(w.choice("bob"), "followedBy", json!(again));
    let anew = fresh(&commit(10, &lists, &w.owner, &path, Some(anew)));
    stream.store(&events(&[anew]), &limits).await.unwrap();
    assert_eq!(w.told().await, [record("bob")]);
    assert_ne!(w.tellings().await, tellings);

    // No one is told unless it is asked for, and a delete takes the notification with the choice.
    drop(stream);
    let mut stream = w.stream().await;
    let quiet = chooses(&w, 11, "lists", "erin");
    let gone = commit(12, &lists, &w.owner, &path, None);
    stream
        .store(&events(&[quiet, gone]), &limits)
        .await
        .unwrap();
    assert_eq!(w.chosen().await.len(), 5);
    assert_eq!(w.told().await, Vec::<String>::new());
}

#[tokio::test]
async fn only_close_friends_are_told_of_what_is_shared_with_them() {
    let w = world("friends").await;
    for (who, whom) in [
        ("owner", "bob"),
        ("bob", "owner"),
        ("owner", "carol"),
        ("carol", "owner"),
        ("owner", "dana"),
        ("dana", "owner"),
        ("owner", "erin"),
        ("erin", "owner"),
        ("owner", "frank"),
        ("frank", "owner"),
    ] {
        w.follows(who, whom).await;
    }
    for who in ["bob", "carol", "dana", "erin", "frank", "gina"] {
        w.subscribes(who, "owner", false).await;
    }
    w.subscribes("owner", "bob", true).await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    // Carol is not chosen, Dana left, Erin stopped following, and Frank is chosen by a follow that is no longer his.
    let friends = w.shared("close-friends");
    let chosen = [
        chooses(&w, 1, "lists", "bob"),
        chooses(&w, 3, "lists", "dana"),
        chooses(&w, 5, "lists", "erin"),
        commit(
            7,
            &w.shared("lists"),
            &w.owner,
            &format!("{CLOSE_FRIEND}/{}", w.did("frank")),
            Some(with_field(
                w.choice("frank"),
                "followedBy",
                json!(format!("at://{}/app.bsky.graph.follow/old", w.did("frank"))),
            )),
        ),
    ];
    stream.store(&events(&chosen), &limits).await.unwrap();
    w.leaves("dana").await;
    w.unfollows("erin", "owner").await;
    let client = w.pool.get().await.unwrap();
    client
        .execute(
            "DELETE FROM notification WHERE \"recordUri\" LIKE $1",
            &[&format!("{}/%", w.shared("lists"))],
        )
        .await
        .unwrap();

    let public = format!("at://{}/app.bsky.feed.post/q1", w.did("hal"));
    let p1 = format!("{friends}/{}/app.bsky.feed.post/p1", w.owner);
    let put = |seq: i64, space: &str, who: &str, rkey: &str, record: Value| {
        let path = format!("app.bsky.feed.post/{rkey}");
        fresh(&commit(seq, space, &w.did(who), &path, Some(record)))
    };
    let mut quoting = reply(&p1, &p1);
    quoting["embed"] = quote(&public)["embed"].clone();
    let frames = [
        put(9, &friends, "owner", "p1", post("for friends")),
        put(11, &friends, "bob", "r1", quoting),
        put(13, &w.shared("lists"), "owner", "p2", post("for no one")),
        put(15, &w.space, "owner", "p3", quote(&public)),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    let short = |space: &str| space.replace(&format!("did:plc:{}0", w.name), "");
    let friends = short(&friends);
    // The one quoted is told of a quote shared with mutuals and of none shared with close friends.
    let mut told = vec![
        format!("bob subscribed-post {friends}/owner/post/p1 -"),
        format!("owner reply {friends}/bob/post/r1 {friends}/owner/post/p1"),
        "bob subscribed-post owner/post/p3 -".to_owned(),
        "carol subscribed-post owner/post/p3 -".to_owned(),
        "dana subscribed-post owner/post/p3 -".to_owned(),
        "frank subscribed-post owner/post/p3 -".to_owned(),
        "hal quote owner/post/p3 at://hal/post/q1".to_owned(),
    ];
    told.sort();
    assert_eq!(w.told().await, told);
}

#[tokio::test]
async fn no_one_is_told_twice_of_one_version_of_a_record() {
    let w = world("retold").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    let (bob, carol, dana) = (w.did("bob"), w.did("carol"), w.did("dana"));
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let r1 = w.uri("bob", "app.bsky.feed.post/r1");
    let put = |seq: i64, who: &str, path: &str, record: Value| {
        commit(seq, &w.space, &w.did(who), path, Some(record))
    };
    let frames = [
        put(
            1,
            "owner",
            "app.bsky.feed.post/p1",
            mentioning(post("hi"), &[&bob, &carol]),
        ),
        put(3, "bob", "app.bsky.feed.post/r1", reply(&p1, &p1)),
        put(5, "carol", "app.bsky.feed.like/l1", about("like", &p1)),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    let first = [
        "bob mention owner/post/p1 -",
        "carol mention owner/post/p1 -",
        "owner like carol/like/l1 owner/post/p1",
        "owner reply bob/post/r1 owner/post/p1",
    ];
    assert_eq!(w.told().await, first);
    let tellings = w.tellings().await;
    assert_eq!(tellings.len(), 4);

    // A new archive that resends every record notifies no one again.
    stream.adopt("two", &limits).await.unwrap();
    assert_eq!((w.count().await, stream.cursor()), (0, 0));
    assert_eq!(w.tellings().await, tellings);
    stream.store(&events(&frames), &limits).await.unwrap();
    assert_eq!((w.count().await, w.tellings().await), (3, tellings.clone()));

    // A `#sync` that resends one author's records notifies no one again.
    let sync = frame(&json!({ "$type": "x#sync", "seq": 7, "did": bob, "space": w.space }));
    stream.store(&events(&[sync]), &limits).await.unwrap();
    assert_eq!((w.count().await, w.tellings().await), (2, tellings.clone()));
    let again = put(9, "bob", "app.bsky.feed.post/r1", reply(&p1, &p1));
    let again = with(&again, "/payload/cid", json!("cid3"));
    stream.store(&events(&[again]), &limits).await.unwrap();
    assert_eq!((w.count().await, w.tellings().await), (3, tellings.clone()));

    // After a `#sync`, a delete removes the kept notification unless another syncer still holds the record.
    let elsewhere = format!("did:web:{}.other.test", w.name);
    let l1 = w.uri("carol", "app.bsky.feed.like/l1");
    let sync = frame(&json!({ "$type": "x#sync", "seq": 10, "did": carol, "space": w.space }));
    stream.store(&events(&[sync]), &limits).await.unwrap();
    assert_eq!((w.count().await, w.tellings().await), (2, tellings.clone()));
    let client = w.pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO space_record (uri, cid, \"spaceUri\", did, collection, rkey, rev, \
               json, source, \"indexedAt\") \
             VALUES ($1, 'cid5', $2, $3, 'app.bsky.feed.like', 'l1', 'v', '{}', $4, 't')",
            &[&l1, &w.space, &carol, &elsewhere],
        )
        .await
        .unwrap();
    let unliked = commit(12, &w.space, &carol, "app.bsky.feed.like/l1", None);
    stream.store(&events(&[unliked]), &limits).await.unwrap();
    assert_eq!((w.count().await, w.tellings().await), (3, tellings.clone()));
    client
        .execute("DELETE FROM space_record WHERE uri = $1", &[&l1])
        .await
        .unwrap();
    let unliked = commit(14, &w.space, &carol, "app.bsky.feed.like/l1", None);
    stream.store(&events(&[unliked]), &limits).await.unwrap();
    assert_eq!(w.told().await, [first[0], first[1], first[3]]);
    let liked = put(16, "carol", "app.bsky.feed.like/l1", about("like", &p1));
    stream.store(&events(&[liked]), &limits).await.unwrap();
    assert_eq!(w.told().await, first);
    let tellings = w.tellings().await;

    // An edited record notifies the recipients of the new version and nobody else.
    let edited = put(
        31,
        "owner",
        "app.bsky.feed.post/p1",
        mentioning(post("hi"), &[&carol, &dana]),
    );
    stream.store(&events(&[edited]), &limits).await.unwrap();
    let second = [
        "carol mention owner/post/p1 -",
        "dana mention owner/post/p1 -",
        "owner like carol/like/l1 owner/post/p1",
        "owner reply bob/post/r1 owner/post/p1",
    ];
    assert_eq!(w.told().await, second);
    let now = w.tellings().await;
    assert_eq!(now[..2], [tellings[2], tellings[3]]);
    assert!(now[2] > tellings[3] && now[3] > now[2]);
    let moved = put(33, "carol", "app.bsky.feed.like/l1", about("like", &r1));
    stream.store(&events(&[moved]), &limits).await.unwrap();
    let third = [
        "bob like carol/like/l1 bob/post/r1",
        "carol mention owner/post/p1 -",
        "dana mention owner/post/p1 -",
        "owner reply bob/post/r1 owner/post/p1",
    ];
    assert_eq!(w.told().await, third);

    // Every way of removing a record removes its notifications.
    let outside = w.space_of("bob", AUDIENCE);
    let outside = format!("{outside}/{bob}/app.bsky.feed.post/x1");
    let steps = [
        (
            commit(35, &w.space, &carol, "app.bsky.feed.like/l1", None),
            vec![third[1], third[2], third[3]],
        ),
        (
            put(
                37,
                "bob",
                "app.bsky.feed.post/r1",
                reply(&outside, &outside),
            ),
            vec![third[1], third[2]],
        ),
        (
            put(39, "carol", "app.bsky.feed.post/r2", reply(&p1, &p1)),
            vec![
                third[1],
                third[2],
                "owner reply carol/post/r2 owner/post/p1",
            ],
        ),
        (
            scope(41, &w.space, "repoRemoved", Some(&carol)),
            vec![third[1], third[2]],
        ),
        (
            put(43, "bob", "app.bsky.feed.like/l2", about("like", &p1)),
            vec![third[1], third[2], "owner like bob/like/l2 owner/post/p1"],
        ),
        (
            account(45, &bob, false, "deleted"),
            vec![third[1], third[2]],
        ),
        (scope(47, &w.space, "spaceDeleted", None), vec![]),
    ];
    for (step, left) in steps {
        stream
            .store(&events(&[step.clone()]), &limits)
            .await
            .unwrap();
        assert_eq!(w.told().await, left, "{step}");
    }
}

/// A like that arrives via the post author's own repost notifies that author once.
#[tokio::test]
async fn one_told_of_a_like_is_not_told_of_it_again_for_their_repost() {
    let w = world("likedbyown").await;
    let mut stream = w.stream().await.telling(true);
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let reposted = w.uri("owner", "app.bsky.feed.repost/x1");
    let liked = by_way_of(about("like", &p1), &reposted);
    let steps = vec![
        ("owner", "app.bsky.feed.post/p1".to_owned(), post("hi")),
        (
            "owner",
            "app.bsky.feed.repost/x1".to_owned(),
            about("repost", &p1),
        ),
        ("bob", "app.bsky.feed.like/l1".to_owned(), liked),
    ];
    let frames = numbered(&w, &steps);
    stream
        .store(&events(&frames), &Limits::default())
        .await
        .unwrap();
    assert_eq!(w.told().await, ["owner like bob/like/l1 owner/post/p1"]);
}

/// Only the first `MAX_HIDDEN` hidden replies of a threadgate count.
#[tokio::test]
async fn a_gate_hides_no_more_replies_than_it_may_list() {
    let w = world("hiddenmany").await;
    let mut stream = w.stream().await.telling(true);
    let p = |who: &str, rkey: &str| w.uri(who, &format!("app.bsky.feed.post/{rkey}"));
    let gate = |of: &str, before: usize, hidden: String| {
        let mut list = vec![json!("at:space/other"); before];
        list.push(json!(hidden));
        let gate = json!({
            "$type": "app.bsky.feed.threadgate", "post": p("owner", of),
            "createdAt": "2026-12-16T10:00:00Z", "hiddenReplies": list,
        });
        ("owner", format!("app.bsky.feed.threadgate/{of}"), gate)
    };
    let post_at = |rkey: &str| format!("app.bsky.feed.post/{rkey}");
    let (p1, p2) = (p("owner", "p1"), p("owner", "p2"));
    let steps = vec![
        gate("p1", 299, p("bob", "r1")),
        gate("p2", 300, p("bob", "r2")),
        ("owner", post_at("p1"), post("one")),
        ("owner", post_at("p2"), post("two")),
        ("bob", post_at("r1"), reply(&p1, &p1)),
        ("bob", post_at("r2"), reply(&p2, &p2)),
        ("carol", post_at("a1"), reply(&p1, &p("bob", "r1"))),
        ("carol", post_at("a2"), reply(&p2, &p("bob", "r2"))),
    ];
    let frames = numbered(&w, &steps);
    stream
        .store(&events(&frames), &Limits::default())
        .await
        .unwrap();
    let told = [
        "bob reply carol/post/a1 bob/post/r1",
        "bob reply carol/post/a2 bob/post/r2",
        "owner reply bob/post/r1 owner/post/p1",
        "owner reply bob/post/r2 owner/post/p2",
        "owner reply carol/post/a2 owner/post/p2",
    ];
    assert_eq!(w.told().await, told);
}

#[tokio::test]
async fn a_reply_its_thread_does_not_allow_tells_no_one_it_answers() {
    let w = world("disallowed").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    let carol = w.did("carol");
    let p = |who: &str, rkey: &str| w.uri(who, &format!("app.bsky.feed.post/{rkey}"));
    let p1 = p("owner", "p1");
    let put = |seq: i64, who: &str, rkey: &str, record: Value| {
        let path = format!("app.bsky.feed.post/{rkey}");
        commit(seq, &w.space, &w.did(who), &path, Some(record))
    };
    let answer = |to: &str| reply(&p1, to);
    let frames = [
        put(1, "owner", "p1", post("hi")),
        put(3, "bob", "r1", mentioning(answer(&p1), &[&carol])),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    let named = "carol mention bob/post/r1 -";
    assert_eq!(
        w.told().await,
        [named, "owner reply bob/post/r1 owner/post/p1"]
    );

    // From here on a threadgate lets only those the owner follows reply: dana, frank and gail.
    let mut followed = gate("threadgate", &p1);
    followed["allow"] = json!([{ "$type": "app.bsky.feed.threadgate#followingRule" }]);
    let path = "app.bsky.feed.threadgate/p1";
    let gated = commit(4, &w.space, &w.owner, path, Some(followed));
    stream.store(&events(&[gated]), &limits).await.unwrap();
    for allowed in ["dana", "frank", "gail"] {
        w.follows("owner", allowed).await;
    }
    assert!(!w.violates("bob", "r1").await);

    // A reply that violates the threadgate still notifies its mentions, and replies to it notify as usual.
    let frames = [
        put(5, "bob", "r1", mentioning(answer(&p1), &[&carol])),
        put(7, "dana", "r2", answer(&p("bob", "r1"))),
    ];
    stream.store(&events(&frames), &limits).await.unwrap();
    let answered = [
        "bob reply dana/post/r2 bob/post/r1",
        named,
        "owner reply dana/post/r2 owner/post/p1",
    ];
    assert_eq!(w.told().await, answered);
    assert!(w.violates("bob", "r1").await && !w.violates("dana", "r2").await);

    // A violating reply that arrived before its parent notifies no one either.
    let early = put(9, "erin", "r4", answer(&p("frank", "r3")));
    stream.store(&events(&[early]), &limits).await.unwrap();
    assert!(w.violates("erin", "r4").await);
    let late = put(11, "frank", "r3", answer(&p1));
    stream.store(&events(&[late]), &limits).await.unwrap();
    let mut all = answered.to_vec();
    all.push("owner reply frank/post/r3 owner/post/p1");
    assert_eq!(w.told().await, all);

    // A reply to a violating reply notifies the ancestors above it, in either arrival order.
    let below = put(13, "gail", "r6", answer(&p("erin", "r5")));
    stream.store(&events(&[below]), &limits).await.unwrap();
    let between = put(15, "erin", "r5", answer(&p("frank", "r7")));
    stream.store(&events(&[between]), &limits).await.unwrap();
    let above = put(17, "frank", "r7", answer(&p1));
    stream.store(&events(&[above]), &limits).await.unwrap();
    all.extend([
        "erin reply gail/post/r6 erin/post/r5",
        "frank reply gail/post/r6 frank/post/r7",
        "owner reply frank/post/r7 owner/post/p1",
        "owner reply gail/post/r6 owner/post/p1",
    ]);
    all.sort_unstable();
    assert_eq!(w.told().await, all);

    // The same holds when the violating reply moves under another post after its own reply arrived.
    let below = put(19, "gail", "x2", answer(&p("erin", "x1")));
    let between = put(21, "erin", "x1", answer(&p("hank", "m1")));
    stream
        .store(&events(&[below, between]), &limits)
        .await
        .unwrap();
    let moved = put(23, "erin", "x1", answer(&p1));
    stream.store(&events(&[moved]), &limits).await.unwrap();
    all.extend([
        "erin reply gail/post/x2 erin/post/x1",
        "owner reply gail/post/x2 owner/post/p1",
    ]);
    all.sort_unstable();
    assert_eq!(w.told().await, all);
}

async fn store_all(stream: &mut Stream, frames: &[String]) {
    let limits = Limits::default();
    Box::pin(stream.store(&events(frames), &limits))
        .await
        .unwrap();
}

/// A reply is checked against its thread's gate when it is stored, by the rules of the reference appview.
#[tokio::test]
async fn a_threadgate_decides_who_may_reply() {
    let w = world("repliers").await;
    let mut stream = w.stream().await;
    let carol = w.did("carol");
    let p = |rkey: &str| w.uri("owner", &format!("app.bsky.feed.post/{rkey}"));
    let rule = |name: &str| json!({ "$type": format!("app.bsky.feed.threadgate#{name}") });
    let listed =
        |list: Value| json!({ "$type": "app.bsky.feed.threadgate#listRule", "list": list });
    let friends = format!("at://{}/app.bsky.graph.list/friends", w.owner);
    // bob follows the owner and is on the list; the owner follows carol, whom the roots mention.
    w.follows("bob", "owner").await;
    w.follows("owner", "carol").await;
    w.lists(&friends, "bob").await;
    let other = rule("other");
    // Each thread's gate, `None` for no gate and `Null` for a gate without `allow`, and whether bob's and carol's replies violate it.
    let threads = [
        ("bare", None, [false, false]),
        ("open", Some(Value::Null), [false, false]),
        ("none", Some(json!([])), [true, true]),
        ("named", Some(json!([rule("mentionRule")])), [true, false]),
        ("fans", Some(json!([rule("followerRule")])), [false, true]),
        (
            "friends",
            Some(json!([rule("followingRule")])),
            [true, false],
        ),
        (
            "listed",
            Some(json!([
                listed(json!(5)),
                listed(json!("a\0b")),
                listed(json!(friends))
            ])),
            [false, true],
        ),
        (
            "either",
            Some(json!([rule("mentionRule"), rule("followerRule")])),
            [false, false],
        ),
        // Only the first five rules count.
        (
            "many",
            Some(json!([
                other,
                other,
                other,
                other,
                other,
                rule("followerRule")
            ])),
            [true, true],
        ),
    ];
    let mut frames = Vec::new();
    let mut put = |who: &str, path: String, record: Value| {
        let seq = i64::try_from(frames.len()).unwrap() + 1;
        frames.push(commit(seq, &w.space, &w.did(who), &path, Some(record)));
    };
    for (name, allow, _) in &threads {
        let root = mentioning(post(name), &[&carol]);
        put("owner", format!("app.bsky.feed.post/{name}"), root);
        if let Some(allow) = allow {
            let mut gate = gate("threadgate", &p(name));
            gate["allow"] = allow.clone();
            put("owner", format!("app.bsky.feed.threadgate/{name}"), gate);
        }
        for who in ["bob", "carol", "owner"] {
            let path = format!("app.bsky.feed.post/{name}{}", &who[..1]);
            put(who, path, reply(&p(name), &p(name)));
        }
    }
    store_all(&mut stream, &frames).await;
    for (name, _, violate) in &threads {
        let mut found = Vec::new();
        for who in ["bob", "carol", "owner"] {
            let rkey = format!("{name}{}", &who[..1]);
            found.push(w.violates(who, &rkey).await);
        }
        assert_eq!(found, [violate[0], violate[1], false], "{name}");
    }

    // A reply stored before its root is not mentioned by it; storing the reply again checks it again.
    let put = |seq: i64, who: &str, path: &str, record: Value| {
        commit(seq, &w.space, &w.did(who), path, Some(record))
    };
    let mut named = gate("threadgate", &p("late"));
    named["allow"] = json!([rule("mentionRule")]);
    let answer = reply(&p("late"), &p("late"));
    let early = [
        put(101, "owner", "app.bsky.feed.threadgate/late", named),
        put(103, "carol", "app.bsky.feed.post/latec", answer.clone()),
        put(
            105,
            "owner",
            "app.bsky.feed.post/late",
            mentioning(post("late"), &[&carol]),
        ),
    ];
    store_all(&mut stream, &early).await;
    assert!(w.violates("carol", "latec").await);
    let again = put(107, "carol", "app.bsky.feed.post/latec", answer);
    store_all(&mut stream, &[again]).await;
    assert!(!w.violates("carol", "latec").await);
}

/// One person's likes of one post count once: the record with the smallest URI is stored and notified of, in whatever order they come.
#[tokio::test]
async fn a_second_like_of_the_same_by_one_person_is_a_duplicate() {
    let w = world("twice").await;
    let mut stream = w.stream().await.telling(true);
    let post_at = |rkey: &str| w.uri("owner", &format!("app.bsky.feed.post/{rkey}"));
    let (p1, p2) = (post_at("p1"), post_at("p2"));
    let like = |seq: i64, rkey: &str, of: Option<&str>| {
        let path = format!("app.bsky.feed.like/{rkey}");
        let record = of.map(|of| about("like", of));
        commit(seq, &w.space, &w.did("bob"), &path, record)
    };
    let told = |rkey: &str, of: &str| format!("owner like bob/like/{rkey} owner/post/{of}");

    store_all(&mut stream, &[like(1, "l2", Some(&p1))]).await;
    assert_eq!(w.held().await, ["bob/like/l2 owner/post/p1"]);
    assert_eq!(w.told().await, [told("l2", "p1")]);
    let tellings = w.tellings().await;

    // A later like of the same post is a duplicate, however often it comes.
    let twice = [like(3, "l3", Some(&p1)), like(4, "l3", Some(&p1))];
    store_all(&mut stream, &twice).await;
    assert_eq!(w.held().await, ["bob/like/l2 owner/post/p1"]);
    assert_eq!(w.duplicates().await, ["bob/like/l3 of bob/like/l2"]);
    assert_eq!((w.count().await, w.tellings().await), (2, tellings.clone()));

    // A like with a smaller URI takes the place of the stored one, and its notification with it.
    store_all(&mut stream, &[like(5, "l1", Some(&p1))]).await;
    assert_eq!(w.held().await, ["bob/like/l1 owner/post/p1"]);
    let both = ["bob/like/l2 of bob/like/l1", "bob/like/l3 of bob/like/l1"];
    assert_eq!(w.duplicates().await, both);
    assert_eq!(w.told().await, [told("l1", "p1")]);
    assert_eq!(w.tellings().await, tellings);

    // When the stored like is deleted, the smallest duplicate is stored in its place.
    store_all(&mut stream, &[like(7, "l1", None)]).await;
    assert_eq!(w.held().await, ["bob/like/l2 owner/post/p1"]);
    assert_eq!(w.duplicates().await, ["bob/like/l3 of bob/like/l2"]);
    assert_eq!(w.told().await, [told("l2", "p1")]);
    assert_eq!(w.tellings().await, tellings);

    // The same happens when the stored like becomes a like of another post, which is new to that post's author.
    store_all(&mut stream, &[like(8, "l2", Some(&p2))]).await;
    let apart = ["bob/like/l2 owner/post/p2", "bob/like/l3 owner/post/p1"];
    assert_eq!(w.held().await, apart);
    assert_eq!(w.duplicates().await, Vec::<String>::new());
    assert_eq!(w.told().await, [told("l2", "p2"), told("l3", "p1")]);
    let now = w.tellings().await;
    assert_eq!((now.len(), now[0]), (2, tellings[0]));

    // A stored like that becomes a second like of another post is a duplicate there.
    store_all(&mut stream, &[like(10, "l3", Some(&p2))]).await;
    assert_eq!(w.held().await, ["bob/like/l2 owner/post/p2"]);
    assert_eq!(w.duplicates().await, ["bob/like/l3 of bob/like/l2"]);
    assert_eq!(w.told().await, [told("l2", "p2")]);
    store_all(&mut stream, &[like(11, "l3", None)]).await;
    assert_eq!(w.duplicates().await, Vec::<String>::new());
    assert_eq!(
        (w.count().await, w.told().await),
        (1, vec![told("l2", "p2")])
    );

    // Reposts count once too, and another person's like of the same post is no duplicate.
    let by_carol = |seq: i64, path: &str, kind: &str| {
        commit(seq, &w.space, &w.did("carol"), path, Some(about(kind, &p2)))
    };
    let others = [
        by_carol(13, "app.bsky.feed.repost/x2", "repost"),
        by_carol(15, "app.bsky.feed.repost/x1", "repost"),
        by_carol(17, "app.bsky.feed.like/l2", "like"),
    ];
    store_all(&mut stream, &others).await;
    let held = [
        "bob/like/l2 owner/post/p2",
        "carol/like/l2 owner/post/p2",
        "carol/repost/x1 owner/post/p2",
    ];
    assert_eq!(w.held().await, held);
    assert_eq!(w.duplicates().await, ["carol/repost/x2 of carol/repost/x1"]);
    let all = [
        "owner like bob/like/l2 owner/post/p2",
        "owner like carol/like/l2 owner/post/p2",
        "owner repost carol/repost/x1 owner/post/p2",
    ];
    assert_eq!(w.told().await, all);
}

/// A like that takes the place of another keeps that like's notifications, and writes only those the other like did not.
#[tokio::test]
async fn a_like_that_replaces_another_notifies_no_one_again() {
    let w = world("passed").await;
    let limits = Limits::default();
    let bob = w.did("bob");
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let through = w.uri("dana", "app.bsky.feed.repost/rp1");
    let like = |seq: i64, rkey: &str, record: Option<Value>| {
        let path = format!("app.bsky.feed.like/{rkey}");
        commit(seq, &w.space, &bob, &path, record)
    };
    let plain = || Some(about("like", &p1));
    let told = |rkey: &str| format!("owner like bob/like/{rkey} owner/post/p1");
    let mut stream = w.stream().await.telling(true);
    let elsewhere = format!("did:web:{}.other.test", w.name);
    let mut other = w.claimed(&elsewhere).await.telling(true);
    other.adopt("one", &limits).await.unwrap();

    // The smaller like came through no repost, so the reposter's notification goes with the larger one.
    let by_repost = Some(by_way_of(about("like", &p1), &through));
    store_all(&mut stream, &[like(1, "l2", by_repost)]).await;
    let both = [
        "dana like-via-repost bob/like/l2 dana/repost/rp1".to_owned(),
        told("l2"),
    ];
    assert_eq!(w.told().await, both);
    let first = w.tellings().await[..1].to_vec();
    store_all(&mut stream, &[like(3, "l1", plain())]).await;
    assert_eq!(
        (w.told().await, w.tellings().await),
        (vec![told("l1")], first.clone())
    );

    // A resend of the stored like hands its notification to another syncer's duplicate, and takes it back.
    store_all(&mut other, &[like(1, "l3", plain())]).await;
    let resent = json!({ "$type": "x#sync", "seq": 5, "did": bob, "space": w.space });
    store_all(&mut stream, &[frame(&resent)]).await;
    assert_eq!(w.held().await, ["bob/like/l3 owner/post/p1"]);
    assert_eq!(
        (w.told().await, w.tellings().await),
        (vec![told("l3")], first.clone())
    );
    assert_eq!(w.awaited().await, Vec::<String>::new());
    store_all(&mut stream, &[like(7, "l1", plain())]).await;
    assert_eq!(w.duplicates().await, ["bob/like/l3 of bob/like/l1"]);
    assert_eq!(
        (w.told().await, w.tellings().await),
        (vec![told("l1")], first)
    );

    // Without notifications, the like that takes the place gets none.
    let mut stream = stream.telling(false);
    store_all(&mut stream, &[like(9, "l1", None)]).await;
    assert_eq!(w.held().await, ["bob/like/l3 owner/post/p1"]);
    assert_eq!(w.told().await, Vec::<String>::new());
}

/// A duplicate that another syncer holds is stored when the stored like is removed with its author's records; duplicates removed with it are not.
#[tokio::test]
async fn a_duplicate_outlives_the_removal_of_the_like_it_repeats() {
    let w = world("outlived").await;
    let limits = Limits::default();
    let bob = w.did("bob");
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let like = |seq: i64, rkey: &str| {
        let path = format!("app.bsky.feed.like/{rkey}");
        commit(seq, &w.space, &bob, &path, Some(about("like", &p1)))
    };
    let mut stream = w.stream().await.telling(true);
    let elsewhere = format!("did:web:{}.other.test", w.name);
    let mut other = w.claimed(&elsewhere).await.telling(true);
    other.adopt("one", &limits).await.unwrap();

    store_all(&mut stream, &[like(1, "l1")]).await;
    store_all(&mut other, &[like(1, "l2")]).await;
    assert_eq!(w.duplicates().await, ["bob/like/l2 of bob/like/l1"]);
    let removed = scope(3, &w.space, "repoRemoved", Some(&bob));
    store_all(&mut stream, &[removed]).await;
    assert_eq!(w.held().await, ["bob/like/l2 owner/post/p1"]);
    assert_eq!(w.duplicates().await, Vec::<String>::new());
    assert_eq!(w.told().await, ["owner like bob/like/l2 owner/post/p1"]);

    store_all(&mut other, &[like(3, "l3")]).await;
    assert_eq!(w.duplicates().await, ["bob/like/l3 of bob/like/l2"]);
    let removed = scope(5, &w.space, "repoRemoved", Some(&bob));
    store_all(&mut other, &[removed]).await;
    assert_eq!((w.count().await, w.held().await.len()), (0, 0));
    assert_eq!(w.duplicates().await, Vec::<String>::new());
    assert_eq!(w.told().await, Vec::<String>::new());
}

/// Notifications kept through a resend go when their record is deleted, when its author's records, space or account are removed, or when it has not come back in time.
#[tokio::test]
async fn a_notification_does_not_outlast_a_record_that_never_comes_back() {
    let w = world("awaited").await;
    let mut stream = w.stream().await.telling(true);
    let (bob, carol) = (w.did("bob"), w.did("carol"));
    let p1 = w.uri("owner", "app.bsky.feed.post/p1");
    let put = |seq: i64, who: &str, path: &str, record: Value| {
        commit(seq, &w.space, &w.did(who), path, Some(record))
    };
    let resent = |seq: i64, did: &str| {
        frame(&json!({ "$type": "x#sync", "seq": seq, "did": did, "space": w.space }))
    };
    let (post_r1, post_r2) = ("app.bsky.feed.post/r1", "app.bsky.feed.post/r2");
    let (like_l1, like_l2) = ("app.bsky.feed.like/l1", "app.bsky.feed.like/l2");
    let frames = [
        put(1, "owner", "app.bsky.feed.post/p1", post("hi")),
        put(3, "bob", post_r1, reply(&p1, &p1)),
        put(5, "bob", like_l1, about("like", &p1)),
        put(7, "carol", post_r2, reply(&p1, &p1)),
        put(9, "carol", like_l2, about("like", &p1)),
    ];
    store_all(&mut stream, &frames).await;
    let all = [
        "owner like bob/like/l1 owner/post/p1",
        "owner like carol/like/l2 owner/post/p1",
        "owner reply bob/post/r1 owner/post/p1",
        "owner reply carol/post/r2 owner/post/p1",
    ];
    assert_eq!(w.told().await, all);
    let tellings = w.tellings().await;

    // A resend keeps the notifications of the records it removes and awaits those records.
    store_all(&mut stream, &[resent(11, &bob)]).await;
    assert_eq!((w.count().await, w.tellings().await), (3, tellings.clone()));
    assert_eq!(w.awaited().await, ["bob/like/l1", "bob/post/r1"]);

    // A record that comes back is no longer awaited, and nobody is notified of it again.
    let back = put(13, "bob", post_r1, reply(&p1, &p1));
    let back = with(&back, "/payload/cid", json!("cid3"));
    store_all(&mut stream, &[back]).await;
    assert_eq!(w.awaited().await, ["bob/like/l1"]);
    assert_eq!(w.tellings().await, tellings);

    // The notification of a record that has not come back goes once the wait is over, and not before.
    stream.settle(Duration::from_secs(3600)).await.unwrap();
    assert_eq!((w.awaited().await.len(), w.tellings().await), (1, tellings));
    stream.settle(Duration::ZERO).await.unwrap();
    assert_eq!(w.awaited().await, Vec::<String>::new());
    assert_eq!(w.told().await, all[1..]);
    store_all(&mut stream, &[put(15, "bob", like_l1, about("like", &p1))]).await;
    assert_eq!(w.told().await, all);

    // A delete of an awaited record removes its notification.
    store_all(&mut stream, &[resent(17, &bob)]).await;
    let unliked = commit(19, &w.space, &bob, like_l1, None);
    store_all(&mut stream, &[unliked]).await;
    assert_eq!(w.awaited().await, ["bob/post/r1"]);
    assert_eq!(w.told().await, all[1..]);

    // So does the removal of the author's records, which leaves the records another author awaits.
    store_all(&mut stream, &[resent(21, &carol)]).await;
    assert_eq!(w.awaited().await.len(), 3);
    let removed = scope(23, &w.space, "repoRemoved", Some(&bob));
    store_all(&mut stream, &[removed]).await;
    assert_eq!(w.awaited().await, ["carol/like/l2", "carol/post/r2"]);
    assert_eq!(w.told().await, [all[1], all[3]]);

    // So does the deletion of the author's account.
    let deleted = account(25, &carol, false, "deleted");
    store_all(&mut stream, &[deleted]).await;
    assert_eq!(w.awaited().await, Vec::<String>::new());
    assert_eq!(w.told().await, Vec::<String>::new());

    // So does the deletion of the space.
    let again = [
        put(27, "bob", post_r1, reply(&p1, &p1)),
        resent(29, &bob),
        scope(31, &w.space, "spaceDeleted", None),
    ];
    store_all(&mut stream, &again[..2]).await;
    assert_eq!((w.awaited().await.len(), w.told().await.len()), (1, 1));
    store_all(&mut stream, &again[2..]).await;
    assert_eq!((w.count().await, w.awaited().await.len()), (0, 0));
    assert_eq!(w.told().await, Vec::<String>::new());

    // A stream deletes what has waited too long when it starts, and not again for a while.
    let late = [
        put(33, "owner", "app.bsky.feed.post/p1", post("hi")),
        put(35, "bob", post_r1, reply(&p1, &p1)),
        put(37, "carol", post_r2, reply(&p1, &p1)),
        resent(39, &bob),
        resent(41, &carol),
    ];
    store_all(&mut stream, &late).await;
    assert_eq!(w.awaited().await, ["bob/post/r1", "carol/post/r2"]);
    drop(stream);
    let age = |who: &'static str| {
        let (pool, records) = (w.pool.clone(), w.uri(who, "%"));
        async move {
            let client = pool.get().await.unwrap();
            let aged = client
                .execute(
                    "UPDATE wintermute.space_awaited SET since = now() - interval '31 days' \
                     WHERE uri LIKE $1",
                    &[&records],
                )
                .await
                .unwrap();
            assert_eq!(aged, 1);
        }
    };
    age("bob").await;
    let mut stream = w.claimed(&w.source).await;
    let quiet = Duration::from_secs(3600);
    stream.keep(quiet).await.unwrap();
    assert_eq!(w.awaited().await, ["carol/post/r2"]);
    assert_eq!(w.told().await, ["owner reply carol/post/r2 owner/post/p1"]);
    age("carol").await;
    stream.keep(quiet).await.unwrap();
    assert_eq!(w.awaited().await, ["carol/post/r2"]);

    // More awaited records than one statement removes all go.
    let client = w.pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO wintermute.space_awaited (uri, \"spaceUri\", did, source) \
             SELECT $1 || '/' || $2 || '/com.example.thing/' || n, $1, $2, $3 \
             FROM generate_series(1, 5001) n",
            &[&w.space, &bob, &w.source],
        )
        .await
        .unwrap();
    stream.settle(Duration::ZERO).await.unwrap();
    assert_eq!(w.awaited().await, Vec::<String>::new());
}

/// The `hasThreadGate` and `hasPostGate` flags of the post at `uri`.
async fn gates(w: &World, uri: &str) -> (bool, bool) {
    let stored = w.row("space_post", uri).await.unwrap();
    (
        stored["hasThreadGate"] == true,
        stored["hasPostGate"] == true,
    )
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_gate_marks_its_post_whichever_comes_first() {
    let w = world("gated").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let alice = w.owner.clone();
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let threadgate = Some(gate("threadgate", &root));
    let postgate = Some(gate("postgate", &root));
    let step = |seq, path: &str, record| [commit(seq, &w.space, &alice, path, record)];

    let first = step(1, "app.bsky.feed.threadgate/p1", threadgate.clone());
    stream.store(&events(&first), &limits).await.unwrap();
    assert_eq!(w.row("space_post", &root).await, None);
    let then = step(2, "app.bsky.feed.post/p1", Some(post("gated")));
    stream.store(&events(&then), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (true, false));
    let then = step(3, "app.bsky.feed.postgate/p1", postgate.clone());
    stream.store(&events(&then), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (true, true));
    let then = step(4, "app.bsky.feed.threadgate/p1", None);
    stream.store(&events(&then), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (false, true));
    let then = step(5, "app.bsky.feed.post/p1", Some(post("edited")));
    stream.store(&events(&then), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (false, true));
    // A gate edited to name another post is invalid, so the flag on this post clears.
    let other = Some(gate("postgate", &w.uri("owner", "app.bsky.feed.post/p2")));
    let then = step(6, "app.bsky.feed.postgate/p1", other);
    stream.store(&events(&then), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (false, false));
    let both = [
        commit(
            7,
            &w.space,
            &alice,
            "app.bsky.feed.threadgate/p1",
            threadgate,
        ),
        commit(9, &w.space, &alice, "app.bsky.feed.postgate/p1", postgate),
    ];
    stream.store(&events(&both), &limits).await.unwrap();
    assert_eq!(gates(&w, &root).await, (true, true));

    // Removing the author's repo removes the post together with its gates.
    let all = [scope(10, &w.space, "repoRemoved", Some(&alice))];
    stream.store(&events(&all), &limits).await.unwrap();
    assert_eq!(w.rows().await, Vec::<String>::new());
    assert_eq!(stream.cursor(), 10);
}

#[tokio::test]
async fn a_quote_is_marked_by_what_it_quotes() {
    let w = world("quoted").await;
    let mut stream = w.stream().await.telling(true);
    let alice = w.owner.clone();
    let client = w.pool.get().await.unwrap();
    let closed = json!({ "embeddingRules": [{ "$type": "app.bsky.feed.postgate#disableRule" }] });
    let open = json!({ "embeddingRules": [] });
    for (who, json) in [
        ("dana", closed.to_string()),
        ("erin", open.to_string()),
        ("frank", "not json".to_owned()),
        ("owner", closed.to_string()),
    ] {
        let did = w.did(who);
        let uri = format!("at://{did}/app.bsky.feed.postgate/q1");
        client
            .execute(
                "INSERT INTO record (uri, cid, did, json, \"indexedAt\")                  VALUES ($1, 'c', $2, $3, 't')",
                &[&uri, &did, &json],
            )
            .await
            .unwrap();
    }
    let public = |who: &str| format!("at://{}/app.bsky.feed.post/q1", w.did(who));
    let private = w.uri("bob", "app.bsky.feed.post/r1");
    let with_media = json!({
        "$type": "app.bsky.feed.post", "text": "quote", "createdAt": "2026-12-16T10:00:00Z",
        "embed": {
            "$type": "app.bsky.embed.recordWithMedia",
            "record": { "record": { "uri": private } },
        },
    });
    let images = json!({ "embed": { "$type": "app.bsky.embed.images", "images": [] } });
    let long = format!("at:space/{}", "x".repeat(1100));
    let cases = [
        (quote(&public("dana")), Some(public("dana")), Some(true)),
        (quote(&public("erin")), Some(public("erin")), Some(false)),
        (quote(&public("frank")), Some(public("frank")), Some(false)),
        (quote(&public("gail")), Some(public("gail")), Some(false)),
        (quote(&public("owner")), Some(public("owner")), Some(false)),
        (with_media, Some(private), Some(true)),
        (quote(&long), None, Some(true)),
        (quote("at:space/a\0b"), None, Some(true)),
        (
            quote(&format!("at://{alice}/app.bsky.graph.list/q1")),
            None,
            None,
        ),
        (quote("at://dana.test/app.bsky.feed.post/q1"), None, None),
        (quote(&format!("{}#part", public("erin"))), None, None),
        (quote(&format!("{}/", public("erin"))), None, None),
        (quote(public("erin").trim_end_matches("q1")), None, None),
        (quote(&format!("{}?of=1", public("erin"))), None, None),
        (quote("nowhere"), None, None),
        (images, None, None),
        (
            json!({ "embed": { "$type": "app.bsky.embed.record" } }),
            None,
            None,
        ),
        (
            json!({ "embed": { "$type": "app.bsky.embed.record", "record": {} } }),
            None,
            None,
        ),
    ];
    let mut frames = Vec::new();
    for (seq, (record, _, _)) in (1..).zip(&cases) {
        let path = format!("app.bsky.feed.post/q{seq}");
        frames.push(commit(seq, &w.space, &alice, &path, Some(record.clone())));
    }
    stream
        .store(&events(&frames), &Limits::default())
        .await
        .unwrap();
    for (seq, (record, quoted, violates)) in (1..).zip(cases) {
        let uri = w.uri("owner", &format!("app.bsky.feed.post/q{seq}"));
        let stored = w.row("space_post", &uri).await.unwrap();
        assert_eq!(stored["quoteUri"], json!(quoted), "{record}");
        assert_eq!(
            stored["violatesEmbeddingRules"],
            json!(violates),
            "{record}"
        );
        let cid = quoted.filter(|_| seq != 6).map(|_| "cidquoted");
        assert_eq!(stored["quoteCid"], json!(cid), "{record}");
    }
    // A recipient already notified of a record for one reason gets no second notification for the same version when its quote becomes allowed.
    let answered = w.uri("dana", "app.bsky.feed.post/a1");
    let mut both = reply(&answered, &answered);
    both["embed"] = quote(&public("dana"))["embed"].clone();
    let frames = [
        commit(
            31,
            &w.space,
            &w.did("dana"),
            "app.bsky.feed.post/a1",
            Some(reply(
                &w.uri("owner", "app.bsky.feed.post/q2"),
                &w.uri("owner", "app.bsky.feed.post/q2"),
            )),
        ),
        commit(
            33,
            &w.space,
            &alice,
            "app.bsky.feed.post/a2",
            Some(both.clone()),
        ),
    ];
    stream
        .store(&events(&frames), &Limits::default())
        .await
        .unwrap();
    let dana = "dana reply owner/post/a2 dana/post/a1";
    assert!(w.told().await.contains(&dana.to_owned()));
    client
        .execute(
            "DELETE FROM record WHERE uri = $1",
            &[&format!("at://{}/app.bsky.feed.postgate/q1", w.did("dana"))],
        )
        .await
        .unwrap();
    let again = commit(35, &w.space, &alice, "app.bsky.feed.post/a2", Some(both));
    let again = with(&again, "/payload/cid", json!("cid33"));
    stream
        .store(&events(&[again]), &Limits::default())
        .await
        .unwrap();
    let told = w.told().await;
    let of_it = |told: &&String| told.contains(" owner/post/a2 ");
    assert_eq!(told.iter().filter(of_it).collect::<Vec<_>>(), [dana]);
    let about_them = |told: &String| !told.contains("/post/a");
    let quoted: Vec<String> = told.into_iter().filter(about_them).collect();

    // Only an allowed quote notifies the quoted post's author.
    let told = ["erin", "frank", "gail"].map(|who| format!("{who} quote owner/post/q"));
    let told: Vec<String> = (2..)
        .zip(told)
        .map(|(q, told)| format!("{told}{q} "))
        .collect();
    assert_eq!(quoted.len(), 3);
    for (quoted, told) in quoted.iter().zip(told) {
        assert!(quoted.starts_with(&told), "{quoted}");
    }
}

/// The stored result is the same for every way of splitting a stream into batches, so replaying a stream from its start is safe.
#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_stream_ends_the_same_however_it_is_divided() {
    let w = world("divided").await;
    let (alice, bob, carol) = (w.owner.clone(), w.did("bob"), w.did("carol"));
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let answer = w.uri("bob", "app.bsky.feed.post/r1");
    let theirs = w.space_of("bob", AUDIENCE);
    let info = frame(&json!({ "$type": "x#info", "name": "note", "message": "hello" }));
    let frames = [
        commit(
            1,
            &w.space,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &root)),
        ),
        commit(
            2,
            &w.space,
            &alice,
            "app.bsky.feed.threadgate/p1",
            Some(gate("threadgate", &root)),
        ),
        commit(
            3,
            &w.space,
            &alice,
            "app.bsky.feed.post/p1",
            Some(post("hi")),
        ),
        info,
        commit(
            5,
            &w.space,
            &bob,
            "app.bsky.feed.post/r1",
            Some(reply(&root, &root)),
        ),
        commit(
            6,
            &w.space,
            &carol,
            "app.bsky.feed.post/r2",
            Some(reply(&root, &answer)),
        ),
        commit(
            7,
            &theirs,
            &bob,
            "app.bsky.feed.post/p1",
            Some(post("mine")),
        ),
        commit(
            8,
            &theirs,
            &carol,
            "app.bsky.feed.repost/s1",
            Some(about(
                "repost",
                &format!("{theirs}/{bob}/app.bsky.feed.post/p1"),
            )),
        ),
        commit(
            9,
            &w.space,
            &alice,
            "app.bsky.feed.post/p1",
            Some(post("edited")),
        ),
        "not json".to_owned(),
        scope(11, &w.space, "repoRemoved", Some(&carol)),
        commit(12, &w.space, &bob, "app.bsky.feed.like/l1", None),
        commit(
            13,
            &w.space,
            &carol,
            "app.bsky.feed.like/l2",
            Some(about("like", &root)),
        ),
        account(14, &bob, false, "takendown"),
        account(15, &carol, false, "deleted"),
        commit(
            17,
            &w.space,
            &alice,
            "app.bsky.feed.post/p2",
            Some(quote(&answer)),
        ),
        scope(18, &theirs, "spaceDeleted", None),
        commit(
            19,
            &theirs,
            &bob,
            "app.bsky.feed.post/p2",
            Some(post("again")),
        ),
    ];
    let frames = events(&frames);
    let limits = Limits::default();
    let mut ends = Vec::new();
    for size in 1..=frames.len() {
        w.clear().await;
        let mut stream = w.stream().await;
        for run in frames.chunks(size) {
            stream.store(run, &limits).await.unwrap();
        }
        assert_eq!(stream.cursor(), 19, "{size} at a time");
        assert_eq!(w.noted(&w.source).await.1, 19, "{size} at a time");
        ends.push(w.rows().await);
        drop(stream);
    }
    assert_eq!(ends[0].len(), 9);
    for (size, end) in (1..).zip(&ends) {
        assert_eq!(end, &ends[0], "{size} at a time");
    }
    for kept in [
        root,
        answer,
        w.uri("owner", "app.bsky.feed.post/p2"),
        w.uri("owner", "app.bsky.feed.threadgate/p1"),
        format!("{theirs}/{bob}/app.bsky.feed.post/p2"),
    ] {
        assert!(w.row("space_record", &kept).await.is_some(), "{kept}");
    }
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_removal_takes_only_what_it_names() {
    let w = world("removed").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let (bob, carol) = (w.did("bob"), w.did("carol"));
    let theirs = w.space_of("bob", AUDIENCE);
    let elsewhere = format!("did:web:{}.other.test", w.name);
    w.seed(&w.source, &w.space, "owner", 2).await;
    w.seed(&w.source, &w.space, "bob", 3).await;
    w.seed(&w.source, &w.space, "carol", 4).await;
    w.seed(&w.source, &theirs, "bob", 5).await;
    w.seed(&w.source, &theirs, "carol", 6).await;
    w.seed(&elsewhere, &w.space, "bob", 7).await;
    w.seed(&elsewhere, &theirs, "bob", 8).await;
    assert_eq!(w.count().await, 35);

    let unnumbered = with(
        &scope(0, &w.space, "spaceDeleted", None),
        "/payload/seq",
        Value::Null,
    );
    stream.store(&events(&[unnumbered]), &limits).await.unwrap();
    assert_eq!((w.count().await, stream.cursor()), (35, 0));
    let steps = [
        (scope(2, &w.space, "repoRemoved", Some(&bob)), 32),
        (
            frame(&json!({ "$type": "x#sync", "seq": 3, "did": carol, "space": w.space })),
            28,
        ),
        (account(4, &bob, false, "deleted"), 23),
        (scope(3, &theirs, "spaceDeleted", None), 23),
        (scope(5, &theirs, "spaceDeleted", None), 17),
        (scope(6, &w.space, "spaceDeleted", None), 15),
    ];
    for (step, left) in steps {
        stream
            .store(&events(&[step.clone()]), &limits)
            .await
            .unwrap();
        assert_eq!(w.count().await, left, "{step}");
    }
    assert_eq!(stream.cursor(), 6);
    assert_eq!(w.noted(&w.source).await.1, 6);

    // More records than one statement removes, so the removal takes two batches.
    w.seed(&w.source, &w.space, "owner", 5001).await;
    w.seed(&w.source, &theirs, "owner", 1).await;
    let large = [
        scope(7, &w.space, "spaceDeleted", None),
        commit(
            8,
            &theirs,
            &bob,
            "app.bsky.feed.post/p1",
            Some(post("after")),
        ),
    ];
    stream.store(&events(&large), &limits).await.unwrap();
    assert_eq!(w.count().await, 17);
    assert_eq!(w.noted(&w.source).await.1, 8);
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn another_archive_starts_the_stream_over() {
    let w = world("archived").await;
    let limits = Limits::default();
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let elsewhere = format!("did:web:{}.other.test", w.name);
    let frames = [
        commit(
            1,
            &w.space,
            &w.owner,
            "app.bsky.feed.post/p1",
            Some(post("hi")),
        ),
        commit(
            3,
            &w.space,
            &w.did("bob"),
            "app.bsky.feed.like/l1",
            Some(about("like", &root)),
        ),
    ];
    let mut stream = w.stream().await;
    assert_eq!(stream.cursor(), 0);
    stream.store(&events(&frames), &limits).await.unwrap();
    drop(stream);

    // With the same archive, the stream resumes at the saved cursor.
    let mut stream = w.stream().await;
    assert_eq!(stream.cursor(), 3);
    assert_eq!(w.rows().await.len(), 4);

    w.seed(&w.source, &w.space, "bob", 5001).await;
    w.seed(&elsewhere, &w.space, "bob", 2).await;
    stream.adopt("two", &limits).await.unwrap();
    assert_eq!(stream.cursor(), 0);
    assert_eq!(w.noted(&w.source).await, (Some("two".to_owned()), 0));
    assert_eq!(w.rows().await.len(), 2);
    assert_eq!(w.count().await, 2);

    // The new archive's messages are stored starting from `seq` 1.
    stream.store(&events(&frames[..1]), &limits).await.unwrap();
    assert_eq!((stream.cursor(), w.count().await), (1, 3));
    drop(stream);

    // A removal that was interrupted by a restart finishes before anything new is stored.
    w.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE wintermute.space_source SET archive = NULL WHERE source = $1",
            &[&w.source],
        )
        .await
        .unwrap();
    let mut stream = w.claimed(&w.source).await;
    crate::SHUTDOWN.store(true, Ordering::Relaxed);
    let stopped = stream.adopt("two", &limits).await;
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    assert!(message_of(stopped).contains("shutting down"));
    assert_eq!(w.noted(&w.source).await, (None, 0));
    assert_eq!(w.count().await, 3);
    stream.adopt("two", &limits).await.unwrap();
    assert_eq!(w.noted(&w.source).await, (Some("two".to_owned()), 0));
    assert_eq!(w.count().await, 2);
}

#[tokio::test]
async fn a_record_another_syncer_takes_while_it_is_removed_stays() {
    let w = world("taken").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let like = w.uri("bob", "app.bsky.feed.like/l1");
    let path = "app.bsky.feed.like/l1";
    let liked = commit(1, &w.space, &w.did("bob"), path, Some(about("like", &root)));
    stream.store(&events(&[liked]), &limits).await.unwrap();

    // The other syncer's transaction has written the record but has not committed.
    let other = format!("did:web:{}.other.test", w.name);
    let taking = w.pool.get().await.unwrap();
    let take = format!("BEGIN; UPDATE space_record SET source = '{other}' WHERE uri = '{like}'");
    taking.batch_execute(&take).await.unwrap();
    let unliked = events(&[commit(2, &w.space, &w.did("bob"), path, None)]);
    let removing = tokio::spawn(async move {
        let stored = stream.store(&unliked, &limits).await;
        stored.map(|()| stream.cursor()).map_err(|e| e.to_string())
    });
    let waiting = "SELECT count(*) FROM pg_stat_activity \
                   WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid))";
    while taking
        .query_one(waiting, &[])
        .await
        .unwrap()
        .get::<_, i64>(0)
        == 0
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    taking.batch_execute("COMMIT").await.unwrap();

    assert_eq!(removing.await.unwrap(), Ok(2));
    let kept = w.row("space_record", &like).await.unwrap();
    assert_eq!(kept["source"], other);
    assert!(w.row("space_like", &like).await.is_some());
}

/// An open transaction that holds the turn lock, as another syncer's store would.
async fn storing(w: &World) -> deadpool_postgres::Object {
    let storing = w.pool.get().await.unwrap();
    let begin = "BEGIN; SELECT pg_advisory_xact_lock(5, 0)";
    storing.batch_execute(begin).await.unwrap();
    storing
}

/// Commits the transaction from `storing` once another session is blocked on it.
async fn end(storing: deadpool_postgres::Object) {
    let waiting = "SELECT count(*) FROM pg_stat_activity \
                   WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid))";
    let awaited = async {
        while storing
            .query_one(waiting, &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
            == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let awaited = tokio::time::timeout(Duration::from_secs(10), awaited);
    awaited.await.expect("a syncer waits for another to end");
    storing.batch_execute("COMMIT").await.unwrap();
}

#[tokio::test]
async fn syncers_store_in_turn() {
    let w = world("turns").await;
    let limits = Limits::default();
    let mut stream = w.stream().await;
    let post = commit(
        1,
        &w.space,
        &w.owner,
        "app.bsky.feed.post/p1",
        Some(post("a")),
    );
    let gone = scope(2, &w.space, "spaceDeleted", None);

    // Storing a record and storing a removal both wait for the turn lock.
    for (sent, kept) in [(post.clone(), 1), (gone, 0)] {
        let other = storing(&w).await;
        let sent = events(&[sent]);
        let stored =
            tokio::spawn(async move { stream.store(&sent, &limits).await.map(|()| stream) });
        end(other).await;
        stream = stored.await.unwrap().unwrap();
        assert_eq!(w.count().await, kept);
    }

    // Removing a previous archive's records waits for the turn lock too.
    stream.adopt("two", &limits).await.unwrap();
    stream.store(&events(&[post]), &limits).await.unwrap();
    let other = storing(&w).await;
    let adopted =
        tokio::spawn(async move { stream.adopt("three", &limits).await.map(|()| stream) });
    end(other).await;
    let mut stream = adopted.await.unwrap().unwrap();
    assert_eq!(w.count().await, 0);

    // So does deleting the notifications of records that did not come back.
    let other = storing(&w).await;
    let settled = tokio::spawn(async move { stream.settle(Duration::ZERO).await });
    end(other).await;
    settled.await.unwrap().unwrap();
}

#[tokio::test]
async fn one_subscriber_stores_a_stream_at_a_time() {
    let w = world("claimed").await;
    let limits = Limits::default();
    let mut first = w.claimed(&w.source).await;
    assert!(
        Stream::claim(&w.pool, &w.source, &limits)
            .await
            .unwrap()
            .is_none()
    );
    let other = format!("did:web:{}.other.test", w.name);
    assert!(
        Stream::claim(&w.pool, &other, &limits)
            .await
            .unwrap()
            .is_some()
    );
    // `keep` runs no statement on a connection that was used within `quiet`.
    first.keep(Duration::from_secs(3600)).await.unwrap();
    first.keep(Duration::ZERO).await.unwrap();
    drop(first);
    drop(w.claimed(&w.source).await);
}

/// A world with its own schema of space tables, where a check constraint rejects the CID `broken`.
async fn strict(name: &'static str) -> World {
    let schema = format!("spaces_{name}");
    let w = world(name).await;
    let tables: Vec<String> = TABLES
        .iter()
        .chain(&[
            "record",
            "notification",
            "follow",
            "list_item",
            "activity_subscription",
            "audience_left",
        ])
        .map(|table| format!("CREATE TABLE {schema}.{table} (LIKE public.{table} INCLUDING ALL);"))
        .collect();
    let ddl = format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}; {} \
         ALTER TABLE {schema}.space_record ADD CONSTRAINT storable CHECK (cid <> 'broken');",
        tables.concat()
    );
    w.pool
        .get()
        .await
        .unwrap()
        .batch_execute(&ddl)
        .await
        .unwrap();
    let url = database_url();
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}options=-csearch_path%3D{schema}");
    world_at(name, &url).await
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_record_that_cannot_be_stored_is_removed_and_a_failure_stops_the_stream() {
    let w = strict("refused").await;
    let mut stream = w.stream().await.telling(true);
    let limits = Limits::default();
    let bob = w.did("bob");
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let like = w.uri("bob", "app.bsky.feed.like/l1");
    let liked = |seq| {
        commit(
            seq,
            &w.space,
            &bob,
            "app.bsky.feed.like/l1",
            Some(about("like", &root)),
        )
    };
    let frames = [
        liked(1),
        with(&liked(3), "/payload/cid", json!("broken")),
        commit(
            5,
            &w.space,
            &bob,
            "app.bsky.feed.repost/s1",
            Some(about("repost", &root)),
        ),
    ];
    stream.store(&events(&frames[..1]), &limits).await.unwrap();
    assert!(w.row("space_like", &like).await.is_some());
    assert_eq!(w.told().await, ["owner like bob/like/l1 owner/post/p1"]);
    let before = errors("refused");
    stream.store(&events(&frames[1..]), &limits).await.unwrap();
    assert!(errors("refused") > before);
    // No notification remains for the record, neither for the rejected version nor for the one before.
    assert_eq!(w.told().await, ["owner repost bob/repost/s1 owner/post/p1"]);
    assert_eq!(w.row("space_like", &like).await, None);
    assert_eq!(w.row("space_record", &like).await, None);
    assert!(
        w.row("space_repost", &w.uri("bob", "app.bsky.feed.repost/s1"))
            .await
            .is_some()
    );
    assert_eq!((stream.cursor(), w.noted(&w.source).await.1), (5, 5));

    // With `space_like` missing, the like fails as a whole: no row is stored and the cursor stays.
    let client = w.pool.get().await.unwrap();
    client.batch_execute("DROP TABLE space_like").await.unwrap();
    let after = [
        commit(
            7,
            &w.space,
            &bob,
            "app.bsky.feed.repost/s2",
            Some(about("repost", &root)),
        ),
        liked(9),
    ];
    let failed = stream.store(&events(&after), &limits).await;
    assert!(
        matches!(failed, Err(WintermuteError::Postgres(_))),
        "{failed:?}"
    );
    assert_eq!((stream.cursor(), w.noted(&w.source).await.1), (5, 5));
    assert_eq!(
        w.row("space_repost", &w.uri("bob", "app.bsky.feed.repost/s2"))
            .await,
        None
    );

    let before = errors("store");
    let mut frames =
        futures::stream::iter(after.map(|frame| Ok::<_, SocketError>(Message::Text(frame))));
    let failed = store_stream("refused", &mut stream, &mut frames, &limits).await;
    assert!(
        matches!(failed, Err(WintermuteError::Postgres(_))),
        "{failed:?}"
    );
    assert!(errors("store") > before);
    client
        .batch_execute("DROP SCHEMA spaces_refused CASCADE")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_claimed_stream_keeps_no_temporary_tables() {
    let w = world("plain").await;
    let (urls, dids) = (
        vec!["http://127.0.0.1:9".to_owned()],
        vec![w.source.clone()],
    );
    let url = database_url();
    let manager = SpaceStreamManager::new(&urls, &dids, Some(SUBSCRIBER), Some(KEY), false, &url);
    let pool = manager.unwrap().unwrap().pool().unwrap();
    let held = Stream::claim(&pool, &w.source, &Limits::default()).await;
    let held = held.unwrap().expect("no other test claims this stream");

    // A temporary schema is named after the backend number that leads a lock's virtual transaction.
    let kept = "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_locks l ON n.nspname = 'pg_temp_' || split_part(l.virtualtransaction, '/', 1) \
         WHERE l.locktype = 'advisory' AND l.granted AND l.classid = 4 \
           AND l.objid = hashtext($1)::oid";
    let holder = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted \
         AND classid = 4 AND objid = hashtext($1)::oid";
    let name = format!("spaces:{}", w.source);
    let client = w.pool.get().await.unwrap();
    let count = |sql: &'static str| {
        let (client, name) = (&client, &name);
        async move {
            client
                .query_one(sql, &[name])
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    assert_eq!(count(holder).await, 1);
    assert_eq!(count(kept).await, 0);
    drop(held);
}

#[test]
#[serial_test::serial(shutdown_flag)]
fn a_manager_follows_the_syncers_it_is_told_of() {
    let url = database_url();
    let list =
        |entries: &[&str]| -> Vec<String> { entries.iter().map(ToString::to_string).collect() };
    let (at, syncer): (&[&str], &[&str]) = (&["http://127.0.0.1:9"], &["did:web:syncer.test"]);
    let none = SpaceStreamManager::new(&[], &[], Some(SUBSCRIBER), Some(KEY), false, &url);
    assert!(none.unwrap().is_none());
    let blank = list(&["", " "]);
    let none = SpaceStreamManager::new(&blank, &blank, None, None, true, &url);
    assert!(none.unwrap().is_none());
    let unlisted: &[&str] = &[];
    let not_a_url: &[&str] = &["syncer.test"];
    // A blank entry on one side only would pair a URL with another syncer's DID.
    let gapped: (&[&str], &[&str]) = (
        &["http://127.0.0.1:9", "", "http://127.0.0.1:10"],
        &["did:web:syncer.test", "did:web:other.test", ""],
    );
    for (urls, dids, did, key) in [
        (gapped.0, gapped.1, Some(SUBSCRIBER), Some(KEY)),
        (
            &gapped.0[..2],
            &[" ", "did:web:syncer.test"],
            Some(SUBSCRIBER),
            Some(KEY),
        ),
        (at, syncer, None, Some(KEY)),
        (at, syncer, Some(SUBSCRIBER), None),
        (at, syncer, Some(SUBSCRIBER), Some("00")),
        (at, unlisted, Some(SUBSCRIBER), Some(KEY)),
        (unlisted, syncer, Some(SUBSCRIBER), Some(KEY)),
        (at, not_a_url, Some(SUBSCRIBER), Some(KEY)),
        (not_a_url, syncer, Some(SUBSCRIBER), Some(KEY)),
    ] {
        let made = SpaceStreamManager::new(&list(urls), &list(dids), did, key, false, &url);
        assert!(made.is_err());
    }
    let (urls, dids) = (
        list(&["", "http://127.0.0.1:9"]),
        list(&[" ", "did:web:syncer.test"]),
    );
    let quiet = SpaceStreamManager::new(&urls, &dids, Some(SUBSCRIBER), Some(KEY), false, &url);
    assert!(!quiet.unwrap().unwrap().sources[0].tells);
    let manager = SpaceStreamManager::new(&urls, &dids, Some(SUBSCRIBER), Some(KEY), true, &url);
    let manager = manager.unwrap().unwrap();
    assert!(manager.sources[0].tells);
    crate::SHUTDOWN.store(true, Ordering::Relaxed);
    let ran = manager.run();
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    ran.unwrap();
}

fn text(frames: &[String]) -> Vec<Result<Message, SocketError>> {
    frames.iter().cloned().map(Message::Text).map(Ok).collect()
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_stream_is_stored_as_it_comes_until_it_ends() {
    let w = world("streamed").await;
    let mut stream = w.stream().await;
    let limits = Limits::default();
    let liked = |seq: i64| {
        let path = format!("app.bsky.feed.like/l{seq}");
        let subject = w.uri("owner", "app.bsky.feed.post/p1");
        commit(
            seq,
            &w.space,
            &w.did("bob"),
            &path,
            Some(about("like", &subject)),
        )
    };

    let mut frames = text(&[liked(1), liked(2)]);
    frames.insert(1, Ok(Message::Ping(vec![])));
    frames.insert(2, Ok(Message::Binary(vec![1])));
    frames.push(Ok(Message::Close(None)));
    frames.extend(text(&[liked(3)]));
    let mut frames = futures::stream::iter(frames);
    store_stream("streamed", &mut stream, &mut frames, &limits)
        .await
        .unwrap();
    assert_eq!((stream.cursor(), w.count().await), (2, 2));

    // More messages than fit in one batch.
    let many: Vec<String> = (3..=600).map(liked).collect();
    let mut frames = futures::stream::iter(text(&many));
    store_stream("streamed", &mut stream, &mut frames, &limits)
        .await
        .unwrap();
    assert_eq!((stream.cursor(), w.count().await), (600, 600));

    // Messages before an error frame are stored, and the error frame ends the stream.
    let error = json!({ "$type": "error", "error": "ConsumerTooSlow", "message": "slow" });
    let mut frames = futures::stream::iter(text(&[liked(601), error.to_string(), liked(602)]));
    let ended = store_stream("streamed", &mut stream, &mut frames, &limits).await;
    assert!(message_of(ended).contains("ConsumerTooSlow"));
    assert_eq!(stream.cursor(), 601);
    let mut frames = text(&[liked(602)]);
    frames.push(Err(SocketError::ConnectionClosed));
    let mut frames = futures::stream::iter(frames);
    let ended = store_stream("streamed", &mut stream, &mut frames, &limits).await;
    assert!(
        matches!(ended, Err(WintermuteError::WebSocket(_))),
        "{ended:?}"
    );
    assert_eq!(stream.cursor(), 602);

    // A silent stream ends with an error, unless wintermute is shutting down.
    let quiet = Limits {
        silence: Duration::from_millis(300),
        idle: Duration::from_millis(40),
        ..Limits::default()
    };
    let mut nothing = futures::stream::pending::<Result<Message, SocketError>>();
    let ended = store_stream("streamed", &mut stream, &mut nothing, &quiet).await;
    assert!(message_of(ended).contains("nothing heard"));
    crate::SHUTDOWN.store(true, Ordering::Relaxed);
    let ended = store_stream("streamed", &mut stream, &mut nothing, &quiet).await;
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    ended.unwrap();

    // A shutdown during a long removal leaves the rest for the next start and counts no failure.
    let failures = || {
        SPACE_STREAM_ERRORS_TOTAL
            .with_label_values(&["store"])
            .get()
    };
    let before = failures();
    let deleted = [scope(603, &w.space, "spaceDeleted", None)];
    let stopping = futures::stream::iter(text(&deleted));
    let mut stopping = stopping.inspect(|_| crate::SHUTDOWN.store(true, Ordering::Relaxed));
    let ended = store_stream("streamed", &mut stream, &mut stopping, &limits).await;
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    ended.unwrap();
    assert_eq!((stream.cursor(), w.count().await), (602, 602));
    assert_eq!(failures(), before);
    let mut frames = futures::stream::iter(text(&deleted));
    store_stream("streamed", &mut stream, &mut frames, &limits)
        .await
        .unwrap();
    assert_eq!((stream.cursor(), w.count().await), (603, 0));
}

fn identity() -> Identity {
    Identity::new(SUBSCRIBER, KEY).unwrap()
}

fn source(w: &World, syncer: &Syncer) -> Source {
    Source::new(&w.source, &syncer.url).unwrap()
}

/// The claims of the token a request was made with.
fn asked_as(head: &str) -> Value {
    let authorization = header(head, "authorization").unwrap();
    claims(authorization.strip_prefix("Bearer ").unwrap())
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_syncer_is_asked_for_its_stream_from_where_it_was_left() {
    let w = world("followed").await;
    let limits = Limits::default();
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let liked = |seq: i64| {
        let path = format!("app.bsky.feed.like/l{seq}");
        commit(
            seq,
            &w.space,
            &w.did(&format!("fan{seq}")),
            &path,
            Some(about("like", &root)),
        )
    };

    let syncer = Syncer::start(Script::of("one", vec![liked(1), liked(2)])).await;
    let from = source(&w, &syncer);
    let before = chrono::Utc::now().timestamp();
    connect_and_stream(&from, &identity(), &w.pool, &limits)
        .await
        .unwrap();
    let after = chrono::Utc::now().timestamp();
    assert_eq!(w.told().await, Vec::<String>::new());
    assert_eq!(
        (w.count().await, w.noted(&w.source).await),
        (2, (Some("one".to_owned()), 2))
    );
    // `getStatus` is requested before connecting and again once connected.
    let asked = syncer.asked();
    assert_eq!(asked.len(), 3);
    assert!(asked[2].starts_with(&format!("GET /xrpc/{GET_STATUS}?")));
    assert!(asked[0].starts_with(&format!("GET /xrpc/{GET_STATUS}?limit=1 HTTP/1.1\r\n")));
    let token = asked_as(&asked[0]);
    assert_eq!(
        (&token["iss"], &token["aud"]),
        (&json!(SUBSCRIBER), &json!(w.source))
    );
    assert_eq!(token["lxm"], GET_STATUS);
    let first = format!("GET /xrpc/{SUBSCRIBE}?cursor=1&maxMessageSizeBytes=4194304 HTTP/1.1\r\n");
    assert!(asked[1].starts_with(&first));
    assert_eq!(
        header(&asked[1], "sec-websocket-protocol").unwrap(),
        "xrpc.v1.json"
    );
    let token = asked_as(&asked[1]);
    assert_eq!(
        (&token["iss"], &token["aud"]),
        (&json!(SUBSCRIBER), &json!(w.source))
    );
    assert_eq!(token["lxm"], SUBSCRIBE);
    let issued = token["iat"].as_i64().unwrap();
    assert!((before..=after).contains(&issued));
    assert_eq!(token["exp"].as_i64().unwrap(), issued + 60);

    // The syncer resends the message the cursor names, and it is not stored twice.
    let syncer = Syncer::start(Script::of("one", vec![liked(2), liked(3)])).await;
    let from = source(&w, &syncer).telling(true);
    connect_and_stream(&from, &identity(), &w.pool, &limits)
        .await
        .unwrap();
    assert_eq!(w.told().await, ["owner like fan3/like/l3 owner/post/p1"]);
    assert_eq!((w.count().await, w.noted(&w.source).await.1), (3, 3));
    assert!(syncer.asked()[1].starts_with(&format!("GET /xrpc/{SUBSCRIBE}?cursor=2&")));

    // A new archive is read from its start, and the records of the previous archive are removed.
    let syncer = Syncer::start(Script::of("two", vec![liked(1)])).await;
    let from = source(&w, &syncer);
    connect_and_stream(&from, &identity(), &w.pool, &limits)
        .await
        .unwrap();
    assert_eq!(
        (w.count().await, w.noted(&w.source).await),
        (1, (Some("two".to_owned()), 1))
    );
    assert!(syncer.asked()[1].starts_with(&format!("GET /xrpc/{SUBSCRIBE}?cursor=1&")));

    // A syncer whose archive changes during the connection is not read; the next connection reads it from its start.
    let script = Script {
        moved: Some("three".to_owned()),
        ..Script::of("two", vec![liked(2), liked(3)])
    };
    let syncer = Syncer::start(script).await;
    let from = source(&w, &syncer);
    let moved = connect_and_stream(&from, &identity(), &w.pool, &limits).await;
    assert!(message_of(moved).contains("began to serve another archive"));
    assert_eq!(
        (w.count().await, w.noted(&w.source).await),
        (1, (Some("two".to_owned()), 1))
    );
    let syncer = Syncer::start(Script::of("three", vec![liked(5)])).await;
    let from = source(&w, &syncer);
    connect_and_stream(&from, &identity(), &w.pool, &limits)
        .await
        .unwrap();
    assert_eq!(
        (w.count().await, w.noted(&w.source).await),
        (1, (Some("three".to_owned()), 5))
    );
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_syncer_that_does_not_answer_as_one_is_not_followed() {
    let w = world("unanswered").await;
    let limits = Limits {
        claim_again: Duration::from_millis(10),
        ..Limits::default()
    };
    w.seed(&w.source, &w.space, "bob", 2).await;
    let known = (200, "{\"archiveId\":\"one\"}".to_owned());
    let broken = (500, "{\"error\":\"Broken\"}".to_owned());
    let cases = [
        (
            broken,
            Some(vec![]),
            false,
            "500 Internal Server Error {\"error\":\"Broken\"}",
        ),
        (
            (401, "no".to_owned()),
            Some(vec![]),
            false,
            "names no archive: 401 Unauthorized no",
        ),
        (
            (200, "{}".to_owned()),
            Some(vec![]),
            false,
            "names no archive: 200 OK {}",
        ),
        (
            (200, "{\"archiveId\":\"\"}".to_owned()),
            Some(vec![]),
            false,
            "names no archive",
        ),
        (
            known.clone(),
            None,
            false,
            "stream refused: 401 Unauthorized",
        ),
        (known, Some(vec![]), true, "websocket error"),
    ];
    for (status, frames, hangs_up, why) in cases {
        let script = Script {
            status,
            frames,
            closes: true,
            hangs_up,
            moved: None,
        };
        let syncer = Syncer::start(script).await;
        let from = source(&w, &syncer);
        let failed = connect_and_stream(&from, &identity(), &w.pool, &limits).await;
        let failed = message_of(failed);
        assert!(failed.contains(why), "{failed}");
    }
    // Nothing is removed when the syncer does not report an archive.
    assert_eq!(w.count().await, 2);

    // While another subscriber holds the stream, the syncer gets no request.
    let syncer = Syncer::start(Script::of("one", vec![])).await;
    let from = source(&w, &syncer);
    let holder = w.claimed(&w.source).await;
    let stop = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        crate::SHUTDOWN.store(true, Ordering::Relaxed);
    };
    let identity = identity();
    let wait = connect_and_stream(&from, &identity, &w.pool, &limits);
    let (waited, ()) = tokio::join!(wait, stop);
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    waited.unwrap();
    assert_eq!(syncer.asked(), Vec::<String>::new());
    drop(holder);
}

async fn eventually<F: FnMut() -> bool>(mut reached: F) {
    for _ in 0..1000 {
        if reached() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not reached within 10s");
}

#[tokio::test]
#[serial_test::serial(shutdown_flag)]
async fn a_syncer_is_followed_from_one_connection_to_the_next() {
    let w = world("again").await;
    let limits = Limits {
        reconnect: Duration::from_millis(20),
        ..Limits::default()
    };
    let root = w.uri("owner", "app.bsky.feed.post/p1");
    let like = commit(
        1,
        &w.space,
        &w.did("bob"),
        "app.bsky.feed.like/l1",
        Some(about("like", &root)),
    );
    let syncer = Syncer::start(Script::of("one", vec![like])).await;
    let from = source(&w, &syncer);
    let gone = format!("did:web:{}.gone.test", w.name);
    let gone = Source::new(&gone, "http://127.0.0.1:9").unwrap();
    let identity = identity();
    let before = errors("connection");
    let stop = async {
        // Two attempts, each one `getStatus` request and one stream request.
        eventually(|| syncer.asked().len() >= 4 && errors("connection") > before).await;
        crate::SHUTDOWN.store(true, Ordering::Relaxed);
    };
    tokio::join!(
        follow(&from, &identity, &w.pool, &limits),
        follow(&gone, &identity, &w.pool, &limits),
        stop
    );
    crate::SHUTDOWN.store(false, Ordering::Relaxed);
    assert_eq!((w.count().await, w.noted(&w.source).await.1), (1, 1));
}
