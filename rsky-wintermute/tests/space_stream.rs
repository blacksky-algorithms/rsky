//! Runs the `wintermute` binary against a fake syncer and a live Postgres (`DATABASE_URL`).

#[path = "common/syncer.rs"]
mod syncer;

use serde_json::json;
use std::process::Stdio;
use std::time::Duration;
use syncer::{Script, Syncer, header};
use tokio::process::Command;

const SOURCE: &str = "did:web:binary.syncer.test";
const SUBSCRIBER: &str = "did:web:wintermute.test";
const KEY: &str = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
const OWNER: &str = "did:plc:binary0owner";
const WRITER: &str = "did:plc:binary0bob";

fn database_url() -> String {
    std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned())
}

async fn client() -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(&database_url(), tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
}

/// A port of this machine that nothing listens on.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn commit(seq: i64, space: &str, did: &str, path: &str, record: &serde_json::Value) -> String {
    let (collection, rkey) = path.split_once('/').unwrap();
    json!({ "$type": "message", "payload": {
        "$type": "network.bsky.jetstream.subscribeEvents#commit", "seq": seq,
        "time": format!("2026-12-17T00:00:0{seq}.000000Z"), "did": did, "space": space,
        "operation": "create", "collection": collection, "rkey": rkey,
        "rev": format!("rev{seq}"), "cid": format!("cid{seq}"), "record": record,
    }})
    .to_string()
}

async fn stored(client: &tokio_postgres::Client, space: &str) -> Vec<(String, String)> {
    let rows = client
        .query(
            "SELECT uri, source FROM space_record WHERE \"spaceUri\" = $1 ORDER BY uri",
            &[&space],
        )
        .await
        .unwrap();
    rows.iter().map(|row| (row.get(0), row.get(1))).collect()
}

#[tokio::test]
async fn the_binary_stores_what_a_syncer_streams_and_stops_when_told() {
    let space = format!("at:space/{OWNER}/community.blacksky.audience/mutuals");
    let client = client().await;
    for table in ["space_post", "space_like", "space_record"] {
        let clear = format!("DELETE FROM {table} WHERE \"spaceUri\" = $1");
        client.execute(&clear, &[&space]).await.unwrap();
    }
    let told = "SELECT did, reason FROM notification WHERE \"recordUri\" LIKE $1 || '/%'";
    let untell = "DELETE FROM notification WHERE \"recordUri\" LIKE $1 || '/%'";
    client.execute(untell, &[&space]).await.unwrap();
    client
        .batch_execute(&format!(
            "DO $$ BEGIN IF to_regclass('wintermute.space_source') IS NOT NULL THEN \
             DELETE FROM wintermute.space_source WHERE source = '{SOURCE}'; END IF; END $$"
        ))
        .await
        .unwrap();

    let post = format!("{space}/{OWNER}/app.bsky.feed.post/p1");
    let like = format!("{space}/{WRITER}/app.bsky.feed.like/l1");
    let frames = vec![
        commit(
            1,
            &space,
            OWNER,
            "app.bsky.feed.post/p1",
            &json!({ "text": "hi", "createdAt": "2026-12-16T10:00:00Z" }),
        ),
        commit(
            2,
            &space,
            WRITER,
            "app.bsky.feed.like/l1",
            &json!({ "subject": { "uri": post, "cid": "cid1" }, "createdAt": "2026-12-16T10:01:00Z" }),
        ),
    ];
    let syncer = Syncer::start(Script {
        closes: false,
        ..Script::of("binary", frames)
    })
    .await;

    let directory = tempfile::tempdir().unwrap();
    let mut wintermute = Command::new(env!("CARGO_BIN_EXE_wintermute"))
        .current_dir(directory.path())
        .env("RELAY_HOSTS", format!("ws://127.0.0.1:{}", free_port()))
        .env("LABELER_HOSTS", "")
        .env("DATABASE_URL", database_url())
        .env("METRICS_PORT", "0")
        .env("SPACE_STREAM_URLS", &syncer.url)
        .env("SPACE_STREAM_DIDS", SOURCE)
        .env("SPACE_STREAM_NOTIFICATIONS", "true")
        .env("SERVICE_DID", SUBSCRIBER)
        .env("SERVICE_SIGNING_KEY", KEY)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let expected = vec![(like, SOURCE.to_owned()), (post, SOURCE.to_owned())];
    let mut found = Vec::new();
    for _ in 0..300 {
        found = stored(&client, &space).await;
        if found.len() == expected.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(found, expected);
    let told = client.query(told, &[&space]).await.unwrap();
    let told: Vec<(String, String)> = told.iter().map(|row| (row.get(0), row.get(1))).collect();
    assert_eq!(told, [(OWNER.to_owned(), "like".to_owned())]);
    let asked = syncer.asked();
    assert!(asked[0].contains("getStatus"), "{asked:?}");
    assert!(asked[1].contains("subscribeEvents?cursor=1"), "{asked:?}");
    assert_eq!(
        header(&asked[1], "sec-websocket-protocol").unwrap(),
        "xrpc.v1.json"
    );
    assert!(
        header(&asked[1], "authorization")
            .unwrap()
            .starts_with("Bearer ")
    );

    let pid = wintermute.id().unwrap().to_string();
    let told = Command::new("kill").args(["-TERM", &pid]).status().await;
    assert!(told.unwrap().success());
    let stopped = tokio::time::timeout(Duration::from_secs(50), wintermute.wait()).await;
    assert!(stopped.unwrap().unwrap().success());
}
