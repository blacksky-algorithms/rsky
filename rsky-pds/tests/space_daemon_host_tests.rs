//! The syncer service against a PDS served over HTTP: what members write is
//! pushed to the services that index the space, through the PDS's own
//! delegation tokens, credentials and notices.

mod common;

#[path = "common/space_daemon_conformance.rs"]
mod conformance;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use conformance::{create_live_account, LiveAccount};
use rsky_daemon::host::config::HostConfig;
use rsky_daemon::host::Host;
use rsky_daemon::{SpaceId, SystemClock};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const POST: &str = "app.bsky.feed.post";
const ACTION: &str = "community.blacksky.moderation.action";
const LIMIT: Duration = Duration::from_secs(20);

/// The service that lists the space, delegates access to it and indexes it.
struct Community {
    pds: String,
    authority: LiveAccount,
    space: SpaceId,
    state: Mutex<&'static str>,
    posts: Mutex<BTreeMap<String, String>>,
    flagged: Mutex<BTreeMap<String, String>>,
}

async fn listing(State(community): State<Arc<Community>>) -> Json<Value> {
    let state = *community.state.lock().unwrap();
    Json(json!({
        "spaces": [{ "space": community.space.uri(), "generation": 1, "state": state }]
    }))
}

async fn observed(State(community): State<Arc<Community>>) -> Json<Value> {
    *community.state.lock().unwrap() = "active";
    Json(json!({}))
}

async fn delegation(
    State(community): State<Arc<Community>>,
    Json(input): Json<Value>,
) -> Json<Value> {
    let answer: Value = reqwest::Client::new()
        .get(format!(
            "{}/xrpc/com.atproto.space.getDelegationToken",
            community.pds
        ))
        .query(&[("space", input["spaceUri"].as_str().unwrap())])
        .bearer_auth(&community.authority.access_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    Json(json!({ "delegationToken": answer["token"], "expiresAt": 0 }))
}

async fn project(State(community): State<Arc<Community>>, Json(input): Json<Value>) -> Json<Value> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    for op in input["ops"].as_array().unwrap() {
        match op["operation"].as_str().unwrap() {
            "create" => {
                let mut posts = community.posts.lock().unwrap();
                posts.insert(text(&op["uri"]), text(&op["record"]["text"]));
            }
            "delete" => {
                community.posts.lock().unwrap().remove(&text(&op["uri"]));
            }
            "flag" => {
                let mut flagged = community.flagged.lock().unwrap();
                flagged.insert(text(&op["actionUri"]), text(&op["uri"]));
            }
            _ => {
                let mut flagged = community.flagged.lock().unwrap();
                flagged.remove(&text(&op["actionUri"]));
            }
        }
    }
    Json(json!({}))
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn call(pds: &str, account: &LiveAccount, method: &str, input: Value) -> Value {
    let response = reqwest::Client::new()
        .post(format!("{pds}/xrpc/{method}"))
        .bearer_auth(&account.access_jwt)
        .json(&input)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert!(status.is_success(), "{method}: {status} {body}");
    serde_json::from_str(&body).unwrap_or_default()
}

async fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !is_so() {
        assert!(started.elapsed() < LIMIT, "waited too long until {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct Daemon {
    stop: CancellationToken,
    running: JoinHandle<()>,
}

impl Daemon {
    async fn start(dir: &Path, community: &str, plc: &str) -> Daemon {
        let (listener, url) = listen().await;
        let database = dir.join("daemon.sqlite").display().to_string();
        // Swept far too seldom to pass without the PDS's notices.
        let arguments = [
            "rsky-daemon",
            "--service-did",
            "did:web:daemon.test",
            "--signing-key",
            &"07".repeat(32),
            "--db-path",
            &database,
            "--notify-endpoint",
            &url,
            "--spaces-url",
            community,
            "--auth-url",
            community,
            "--feeds-url",
            community,
            "--feeds-did",
            "did:web:feeds.test",
            "--plc-url",
            plc,
            "--sweep-interval-secs",
            "100000",
            "--request-interval-ms",
            "1",
            "--permissive-network",
        ];
        let config = HostConfig::parse_from(arguments);
        let host = Host::open(config, Arc::new(SystemClock)).await.unwrap();
        let router = host.router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let running = tokio::spawn(async move { host.run(stopped).await });
        Daemon { stop, running }
    }

    async fn stop(self) {
        self.stop.cancel();
        self.running.await.unwrap();
    }
}

#[tokio::test]
async fn what_members_write_reaches_the_services_that_index_the_space() {
    let plc = format!(
        "http://127.0.0.1:{}",
        common::start_container_reachable_plc()
    );
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    std::env::set_var("PDS_DID_PLC_URL", &plc);
    std::env::set_var("PDS_HOSTNAME", format!("127.0.0.1:{port}"));
    std::env::set_var("PDS_PORT", port.to_string());
    std::env::set_var("PDS_SERVICE_HANDLE_DOMAINS", ".test");
    std::env::set_var("PDS_INVITE_REQUIRED", "false");
    std::env::set_var("PDS_DEV_MODE", "true");
    let dir = tempfile::tempdir().unwrap();
    common::serve_in_on(dir.path(), port).await;
    let pds = format!("http://127.0.0.1:{port}");

    let account = |name: &'static str| {
        let pds = pds.clone();
        async move {
            let (handle, email) = (format!("{name}.test"), format!("{name}@example.test"));
            create_live_account(&pds, &handle, &email, "password-123").await
        }
    };
    let (authority, member) = (account("olive").await, account("walter").await);
    let created = call(
        &pds,
        &authority,
        "com.atproto.space.createSpace",
        json!({
            "spaceType": "community.blacksky.feed",
            "skey": "main",
            "policy": { "$type": "com.atproto.memberspace.policy" },
        }),
    )
    .await;
    let space = SpaceId::parse(created["space"].as_str().unwrap()).unwrap();
    let members = json!([{ "did": member.did, "read": true, "write": true }]);
    call(
        &pds,
        &authority,
        "com.atproto.memberspace.putMembers",
        json!({ "space": space.space_ref(), "members": members }),
    )
    .await;

    let community = Arc::new(Community {
        pds: pds.clone(),
        authority: LiveAccount {
            did: authority.did.clone(),
            access_jwt: authority.access_jwt.clone(),
        },
        space: space.clone(),
        state: Mutex::new("host_registered"),
        posts: Mutex::default(),
        flagged: Mutex::default(),
    });
    let (listener, community_url) = listen().await;
    let router = Router::new()
        .route("/admin/sync-spaces", get(listing))
        .route(
            "/xrpc/community.blacksky.space.ackSyncersObserved",
            post(observed),
        )
        .route(
            "/xrpc/community.blacksky.space.projectRecords",
            post(project),
        )
        .route(
            "/internal/native-spaces/:authority/delegation",
            post(delegation),
        )
        .with_state(community.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });

    let write = |account: &LiveAccount, method: &str, collection: &str, rkey: &str, record| {
        let mut input = json!({
            "space": space.space_ref(),
            "repo": account.did,
            "collection": collection,
            "rkey": rkey,
        });
        if let Some(record) = record {
            input["record"] = record;
        }
        let method = format!("com.atproto.space.{method}");
        let (pds, access_jwt, did) = (pds.clone(), account.access_jwt.clone(), account.did.clone());
        async move { call(&pds, &LiveAccount { did, access_jwt }, &method, input).await }
    };
    let text = |text: &str| {
        let created_at = "2026-12-16T00:00:00.000Z";
        Some(json!({ "$type": POST, "text": text, "createdAt": created_at }))
    };
    let uri = |rkey: &str| format!("{}/{}/{POST}/{rkey}", space.space_ref(), member.did);
    let shown = |expected: &[(&str, &str)]| {
        let expected: BTreeMap<String, String> = expected
            .iter()
            .map(|(rkey, text)| (uri(rkey), text.to_string()))
            .collect();
        *community.posts.lock().unwrap() == expected
    };

    write(&member, "createRecord", POST, "first", text("before")).await;
    let daemon = Daemon::start(dir.path(), &community_url, &plc).await;
    until("the space is caught up", || shown(&[("first", "before")])).await;

    let second = write(&member, "createRecord", POST, "second", text("after")).await;
    write(&member, "putRecord", POST, "first", text("edited")).await;
    until("notices bring the changes", || {
        shown(&[("first", "edited"), ("second", "after")])
    })
    .await;

    let action = json!({
        "$type": ACTION,
        "val": "remove",
        "subject": { "uri": uri("second"), "cid": second["cid"] },
        "createdAt": "2026-12-16T00:00:00.000Z",
    });
    let action = write(&authority, "createRecord", ACTION, "remove", Some(action)).await;
    until("the post is flagged", || {
        community.flagged.lock().unwrap().len() == 1
    })
    .await;
    let lift = json!({
        "$type": ACTION,
        "val": "remove",
        "neg": true,
        "subject": { "uri": uri("second"), "cid": second["cid"] },
        "action": {
            "uri": space.record_uri(&authority.did, ACTION, "remove"),
            "cid": action["cid"],
        },
        "createdAt": "2026-12-16T00:00:00.000Z",
    });
    write(&authority, "createRecord", ACTION, "lift", Some(lift)).await;
    until("the flag is lifted", || {
        community.flagged.lock().unwrap().is_empty()
    })
    .await;

    daemon.stop().await;
    write(&member, "deleteRecord", POST, "first", None).await;
    write(&member, "createRecord", POST, "third", text("meanwhile")).await;
    let daemon = Daemon::start(dir.path(), &community_url, &plc).await;
    until("what was missed is made good", || {
        shown(&[("second", "after"), ("third", "meanwhile")])
    })
    .await;

    call(
        &pds,
        &authority,
        "com.atproto.space.removeWriter",
        json!({ "space": space.space_ref(), "repo": member.did }),
    )
    .await;
    until("a removed writer's posts are gone", || shown(&[])).await;

    let database = dir.path().join("daemon.sqlite");
    call(
        &pds,
        &authority,
        "com.atproto.space.deleteSpace",
        json!({ "space": space.space_ref() }),
    )
    .await;
    until("the copy of a deleted space is deleted", || {
        let database = rusqlite::Connection::open(&database).unwrap();
        let status: String = database
            .query_row("SELECT status FROM spaces", [], |row| row.get(0))
            .unwrap();
        status == "deleted"
    })
    .await;
    daemon.stop().await;
}
