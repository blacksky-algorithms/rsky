//! The host against a mock PDS and stand-ins for the services around it, which
//! refuse and ignore requests by the rules the real ones have.
#![cfg(feature = "host")]

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use clap::Parser;
use rsky_daemon::host::config::HostConfig;
use rsky_daemon::host::deliver::PROJECT_RECORDS;
use rsky_daemon::host::identity::{is_valid_token, ServiceIdentity};
use rsky_daemon::host::Host;
use rsky_daemon::test_support::{MockClock, MockPds, RepoData};
use rsky_daemon::{NotifyToken, SpaceId, SystemClock};
use rsky_lexicon::com::atproto::space::SpaceUpdateEvent;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

const AUTHORITY: &str = "did:plc:auth00000000000000000001";
const ALICE: &str = "did:plc:alice0000000000000000001";
const DAEMON: &str = "did:web:daemon.test";
const FEEDS: &str = "did:web:feeds.test";
const APPVIEW: &str = "did:web:appview.test";
const REFRESHER: &str = "did:web:refresher.test";
const KEY: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const POST: &str = "app.bsky.feed.post";
const LIKE: &str = "app.bsky.feed.like";
const REPOST: &str = "app.bsky.feed.repost";
const THREADGATE: &str = "app.bsky.feed.threadgate";
const POSTGATE: &str = "app.bsky.feed.postgate";
const LABEL: &str = "com.atproto.label.record";
const ACTION: &str = "community.blacksky.moderation.action";
const NOTIFY_SECRET: &str = "a secret for the tests";

fn space() -> SpaceId {
    SpaceId::new(AUTHORITY, "community.blacksky.feed", "main")
}

/// Revisions in order, the same in every run.
fn rev(number: usize) -> String {
    rsky_common::tid::TID::from_time(1_700_000_000_000_000 + number, 0).to_string()
}

type Refusal = Box<dyn Fn(&str, &[Value]) -> Option<(u16, &'static str)> + Send>;

/// What a destination has made of the operations it took.
#[derive(Default)]
struct Received {
    ops: Vec<Value>,
    latest: HashMap<String, String>,
    ignored: usize,
    posts: BTreeMap<String, String>,
    flags: BTreeMap<String, String>,
    likes: BTreeMap<String, String>,
    reposts: BTreeMap<String, String>,
    threadgates: BTreeMap<String, String>,
    postgates: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
}

impl Received {
    fn take(&mut self, op: &Value, orders_revisions: bool) {
        let text = |key: &str| op[key].as_str().unwrap_or_default().to_string();
        self.ops.push(op.clone());
        if orders_revisions {
            let latest = self.latest.entry(text("uri")).or_default();
            if *latest >= text("revision") {
                self.ignored += 1;
                return;
            }
            *latest = text("revision");
        }
        match (op["operation"].as_str().unwrap(), &*text("collection")) {
            ("create", POST) => drop(self.posts.insert(text("uri"), text("cid"))),
            ("delete", POST) => drop(self.posts.remove(&text("uri"))),
            ("create", LIKE) => drop(self.likes.insert(text("uri"), text("cid"))),
            ("delete", LIKE) => drop(self.likes.remove(&text("uri"))),
            ("create", REPOST) => drop(self.reposts.insert(text("uri"), text("cid"))),
            ("delete", REPOST) => drop(self.reposts.remove(&text("uri"))),
            ("create", THREADGATE) => {
                let rkey = text("uri").rsplit('/').next().unwrap().to_string();
                let post_uri = uri_of(&text("author"), POST, &rkey);
                assert!(
                    self.posts.contains_key(&post_uri),
                    "threadgate before post was there"
                );
                self.threadgates.insert(text("uri"), text("cid"));
            }
            ("delete", THREADGATE) => drop(self.threadgates.remove(&text("uri"))),
            ("create", POSTGATE) => {
                let rkey = text("uri").rsplit('/').next().unwrap().to_string();
                let post_uri = uri_of(&text("author"), POST, &rkey);
                assert!(
                    self.posts.contains_key(&post_uri),
                    "postgate before post was there"
                );
                self.postgates.insert(text("uri"), text("cid"));
            }
            ("delete", POSTGATE) => drop(self.postgates.remove(&text("uri"))),
            ("create", LABEL) => drop(self.labels.insert(text("uri"), text("cid"))),
            ("delete", LABEL) => drop(self.labels.remove(&text("uri"))),
            ("flag", _) => {
                let on = op["record"]["subject"]["uri"].as_str();
                let on = on.map_or_else(|| text("uri"), str::to_string);
                assert!(self.posts.contains_key(&on), "flagged before it was there");
                self.flags.insert(text("actionUri"), on);
            }
            ("unflag", _) => {
                let lifted = self.flags.remove(&text("actionUri"));
                assert!(lifted.is_some(), "lifted before it was flagged");
            }
            other => panic!("an operation neither destination knows: {other:?}"),
        }
    }
}

#[derive(Default)]
struct Services {
    documents: HashMap<String, Value>,
    listing: Option<Value>,
    feeds: Received,
    appview: Received,
    requests: Vec<(String, usize)>,
    acknowledged: Vec<(String, i64)>,
    delegated: Vec<i64>,
    delegation_status: Option<u16>,
    delegation_attestation: Option<String>,
    bff_attestations: Vec<(Option<String>, String)>,
    bff_delegations: Vec<(&'static str, String, String)>,
    bff_managed_status: Option<u16>,
    bff_empty_attestation: bool,
    /// Keeps a sync waiting for its delegation until notified.
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
    acknowledgement_fails: bool,
    refuse: Option<Refusal>,
}

type Shared = Arc<Mutex<Services>>;

fn daemon_key() -> String {
    let document = ServiceIdentity::new(DAEMON, KEY).unwrap().document(None);
    let key = document["verificationMethod"][0]["publicKeyMultibase"].clone();
    format!("did:key:{}", key.as_str().unwrap())
}

fn is_from_daemon(headers: &HeaderMap, audience: &str, method: &str, now: i64) -> bool {
    let token = headers["authorization"].to_str().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap();
    is_valid_token(token, (DAEMON, audience, method), &daemon_key(), now)
}

async fn document(
    State(services): State<(Shared, Arc<MockClock>)>,
    Path(did): Path<String>,
) -> Response {
    match services.0.lock().unwrap().documents.get(&did) {
        Some(document) => Json(document).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn listing(
    State(services): State<(Shared, Arc<MockClock>)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(query["authority"], AUTHORITY);
    assert_eq!(headers["x-rsky-key"], "feeds key");
    match &services.0.lock().unwrap().listing {
        Some(spaces) => Json(json!({ "spaces": spaces })).into_response(),
        None => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn delegation(
    State(services): State<(Shared, Arc<MockClock>)>,
    Path(authority): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    assert_eq!(authority, AUTHORITY);
    assert_eq!(headers["x-acorn-auth-key"], "auth key");
    assert_eq!(input["spaceUri"], space().space_ref());
    let gate = services.0.lock().unwrap().gate.take();
    if let Some((arrived, go)) = gate {
        arrived.notify_one();
        go.notified().await;
    }
    let mut services = services.0.lock().unwrap();
    services
        .delegated
        .push(input["generation"].as_i64().unwrap());
    match services.delegation_status {
        Some(status) => StatusCode::from_u16(status).unwrap().into_response(),
        None => {
            let mut body = json!({ "delegationToken": "token", "expiresAt": 0 });
            if let Some(attestation) = &services.delegation_attestation {
                body["clientAttestation"] = json!(attestation);
            }
            Json(body).into_response()
        }
    }
}

async fn bff_attestation(
    State(services): State<(Shared, Arc<MockClock>)>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer bff token");
    let profile = input
        .get("profile")
        .and_then(Value::as_str)
        .map(str::to_string);
    let aud = input["aud"].as_str().unwrap().to_string();
    let mut services = services.0.lock().unwrap();
    services.bff_attestations.push((profile, aud));
    let attestation = if services.bff_empty_attestation {
        ""
    } else {
        "bff-attestation-jwt"
    };
    Json(json!({ "attestation": attestation, "client_id": "https://bff.test/client", "expires_at": 0 }))
        .into_response()
}

async fn bff_managed_delegation(
    State(services): State<(Shared, Arc<MockClock>)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer bff token");
    let did = headers["x-bff-did"].to_str().unwrap().to_string();
    let space_ref = query["space"].clone();
    let mut services = services.0.lock().unwrap();
    if let Some(status) = services.bff_managed_status {
        return StatusCode::from_u16(status).unwrap().into_response();
    }
    services.bff_delegations.push(("managed", did, space_ref));
    Json(json!({ "token": "bff-managed-delegation-jwt" })).into_response()
}

async fn bff_user_delegation(
    State(services): State<(Shared, Arc<MockClock>)>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer bff token");
    let did = input["did"].as_str().unwrap().to_string();
    let space_ref = input["space"].as_str().unwrap().to_string();
    services
        .0
        .lock()
        .unwrap()
        .bff_delegations
        .push(("user", did, space_ref));
    Json(json!({ "token": "bff-user-delegation-jwt" })).into_response()
}

async fn acknowledgement(
    State((services, clock)): State<(Shared, Arc<MockClock>)>,
    Path(method): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    use rsky_daemon::Clock;
    assert!(is_from_daemon(
        &headers,
        FEEDS,
        &method,
        clock.now().timestamp()
    ));
    let mut services = services.lock().unwrap();
    if method == PROJECT_RECORDS {
        return project(&mut services, "feeds", &input);
    }
    assert_eq!(input["space"], space().space_ref());
    if services.acknowledgement_fails {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let generation = input["generation"].as_i64().unwrap();
    services.acknowledged.push((method, generation));
    Json(json!({})).into_response()
}

async fn appview(
    State((services, clock)): State<(Shared, Arc<MockClock>)>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    use rsky_daemon::Clock;
    assert!(is_from_daemon(
        &headers,
        APPVIEW,
        PROJECT_RECORDS,
        clock.now().timestamp()
    ));
    project(&mut services.lock().unwrap(), "appview", &input)
}

fn project(services: &mut Services, destination: &str, input: &Value) -> Response {
    let ops = input["ops"].as_array().unwrap();
    assert!(!ops.is_empty());
    services.requests.push((destination.to_string(), ops.len()));
    if let Some((status, message)) = services
        .refuse
        .as_ref()
        .and_then(|refuse| refuse(destination, ops))
    {
        let status = StatusCode::from_u16(status).unwrap();
        return (
            status,
            Json(json!({ "error": "Refused", "message": message })),
        )
            .into_response();
    }
    for op in ops {
        assert_eq!(op["space"], space().space_ref());
        let uri = op["uri"].as_str().unwrap();
        assert!(uri.starts_with(&format!(
            "{}/{}/",
            space().space_ref(),
            op["author"].as_str().unwrap()
        )));
        match destination {
            "feeds" => {
                assert_eq!(op["collection"], POST, "feeds takes only posts");
                services.feeds.take(op, true);
            }
            _ => services.appview.take(op, false),
        }
    }
    Json(json!({})).into_response()
}

struct World {
    pds: MockPds,
    clock: Arc<MockClock>,
    services: Shared,
    url: String,
    dir: tempfile::TempDir,
    alice: Mutex<RepoData>,
    authority: Mutex<RepoData>,
}

fn did_document(did: &str, pds: &str, keys: &[(&str, String)]) -> Value {
    let methods = keys.iter().map(|(id, key)| {
        json!({
            "id": format!("{did}#{id}"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": key.trim_start_matches("did:key:"),
        })
    });
    json!({
        "id": did,
        "verificationMethod": methods.collect::<Vec<_>>(),
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds,
        }],
    })
}

impl World {
    async fn new() -> World {
        let start = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let clock = Arc::new(MockClock::new(start));
        let pds = MockPds::start(AUTHORITY, AUTHORITY, space(), clock.clone()).await;
        let (alice, authority) = (RepoData::new(&rev(0)), RepoData::new(&rev(0)));
        let pds_url = pds.url.as_str().trim_end_matches('/').to_string();
        let services = Shared::default();
        services.lock().unwrap().documents = HashMap::from([
            (
                AUTHORITY.to_string(),
                did_document(
                    AUTHORITY,
                    &pds_url,
                    &[
                        ("atproto", pds.authority_signing_key()),
                        ("atproto_kem", authority.kem_did_key()),
                    ],
                ),
            ),
            (
                ALICE.to_string(),
                did_document(ALICE, &pds_url, &[("atproto_kem", alice.kem_did_key())]),
            ),
        ]);
        let router = Router::new()
            .route("/plc/:did", get(document))
            .route("/feeds/admin/sync-spaces", get(listing))
            .route("/feeds/xrpc/:method", post(acknowledgement))
            .route(&format!("/appview/xrpc/{PROJECT_RECORDS}"), post(appview))
            .route(
                "/auth/internal/native-spaces/:did/delegation",
                post(delegation),
            )
            .route("/bff/internal/client-attestation", post(bff_attestation))
            .route(
                "/bff/internal/xrpc/com.atproto.space.getDelegationToken",
                get(bff_managed_delegation),
            )
            .route(
                "/bff/internal/space/delegation-token",
                post(bff_user_delegation),
            )
            .with_state((services.clone(), clock.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let world = World {
            pds,
            clock,
            services,
            url,
            dir: tempfile::tempdir().unwrap(),
            alice: Mutex::new(alice),
            authority: Mutex::new(authority),
        };
        world.list("active", 1);
        world
    }

    fn services(&self) -> MutexGuard<'_, Services> {
        self.services.lock().unwrap()
    }

    fn list(&self, state: &str, generation: i64) {
        self.services().listing = Some(json!([
            { "space": space().uri(), "generation": generation, "state": state },
            { "space": "not a space", "generation": 1, "state": "active" },
            { "space": format!("at://{AUTHORITY}/space/com.example.other/main"), "generation": 1, "state": "active" },
        ]));
    }

    fn config(&self, more: &[&str]) -> HostConfig {
        let path = |part: &str| format!("{}/{part}", self.url);
        let mut arguments: Vec<String> = [
            "rsky-daemon",
            "--service-did",
            DAEMON,
            "--signing-key",
            KEY,
            "--notify-secret",
            NOTIFY_SECRET,
            "--spaces-key",
            "feeds key",
            "--auth-key",
            "auth key",
            "--authority",
            AUTHORITY,
            "--feeds-did",
            FEEDS,
            "--appview-did",
            APPVIEW,
            "--permissive-network",
            "--request-interval-ms",
            "1",
        ]
        .map(String::from)
        .to_vec();
        for (flag, value) in [
            ("--plc-url", path("plc")),
            ("--spaces-url", path("feeds")),
            ("--feeds-url", path("feeds")),
            ("--appview-url", path("appview")),
            ("--auth-url", path("auth")),
            (
                "--db-path",
                self.dir.path().join("daemon.sqlite").display().to_string(),
            ),
        ] {
            arguments.extend([flag.to_string(), value]);
        }
        arguments.extend(more.iter().map(ToString::to_string));
        HostConfig::parse_from(arguments)
    }

    async fn host(&self) -> Arc<Host> {
        Host::open(self.config(&[]), self.clock.clone())
            .await
            .unwrap()
    }

    /// A host that authorities can reach at the URL returned.
    async fn reachable_host(&self, more: &[&str]) -> (Arc<Host>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let more = [&["--notify-endpoint", url.as_str()], more].concat();
        let host = Host::open(self.config(&more), self.clock.clone())
            .await
            .unwrap();
        let router = host.router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        (host, url)
    }

    fn advance(&self, seconds: i64) {
        self.clock.advance(ChronoDuration::seconds(seconds));
    }

    /// Publish what `change` does to a repo as revision `number`.
    fn write<T>(
        &self,
        did: &str,
        number: usize,
        change: impl FnOnce(&mut RepoData, &str) -> T,
    ) -> T {
        let repo = if did == ALICE {
            &self.alice
        } else {
            &self.authority
        };
        let mut repo = repo.lock().unwrap();
        let done = change(&mut repo, &rev(number));
        self.pds.add_writer(did, repo.clone(), &rev(number));
        done
    }

    fn post(&self, number: usize, rkey: &str, text: &str) -> String {
        let record =
            json!({ "$type": POST, "text": text, "createdAt": "2026-12-16T00:00:00.000Z" });
        self.write(ALICE, number, |repo, rev| {
            repo.put_record(rev, POST, rkey, &record)
        })
    }

    fn act(&self, number: usize, rkey: &str, record: Value) {
        self.write(AUTHORITY, number, |repo, rev| {
            repo.put_record(rev, ACTION, rkey, &record)
        });
    }

    fn database(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.path().join("daemon.sqlite")).unwrap()
    }

    fn count(&self, query: &str) -> i64 {
        self.database()
            .query_row(query, [], |row| row.get(0))
            .unwrap()
    }
}

fn uri_of(author: &str, collection: &str, rkey: &str) -> String {
    format!("{}/{author}/{collection}/{rkey}", space().space_ref())
}

fn removal(rkey: &str, cid: &str) -> Value {
    json!({
        "$type": ACTION,
        "val": "remove",
        "subject": { "uri": uri_of(ALICE, POST, rkey), "cid": cid },
        "createdAt": "2026-12-16T00:00:00.000Z",
    })
}

fn lift(action: &str, rkey: &str, cid: &str) -> Value {
    let mut record = removal(rkey, cid);
    record["neg"] = true.into();
    record["action"] = json!({ "uri": uri_of(AUTHORITY, ACTION, action), "cid": cid });
    record
}

/// Send until neither destination has more to be sent now.
async fn deliver(host: &Host) {
    for destination in host.destinations() {
        for _ in 0..200 {
            if !host.deliver(destination).await.unwrap() {
                break;
            }
        }
    }
}

async fn catch_up(host: &Arc<Host>) {
    host.discover().await.unwrap();
    host.sync_due().await.unwrap();
    deliver(host).await;
}

async fn notify(url: &str, secret: &str, space: &SpaceId, update: SpaceUpdateEvent) -> u16 {
    let token = NotifyToken::derive(secret.as_bytes(), space);
    let response = reqwest::Client::new()
        .post(format!("{url}/xrpc/com.atproto.space.notifySpaceUpdate"))
        .json(&json!({
            "space": space.space_ref(),
            "token": token.as_str(),
            "update": update,
        }))
        .send()
        .await
        .unwrap();
    response.status().as_u16()
}

fn repo_write(number: usize) -> SpaceUpdateEvent {
    SpaceUpdateEvent::RepoWrite {
        repo: ALICE.into(),
        repo_rev: rev(number),
        data: vec![0; 32],
        space_rev: rev(number),
        prev_space_rev: None,
    }
}

#[tokio::test]
async fn a_new_space_is_synced_acknowledged_and_then_told_of() {
    let world = World::new().await;
    world.list("host_registered", 7);
    let cid = world.post(1, "a", "hello");
    world.write(ALICE, 2, |repo, rev| {
        let like = json!({
            "$type": LIKE,
            "subject": { "uri": uri_of(ALICE, POST, "a"), "cid": cid },
            "createdAt": "2026-12-16T00:00:00.000Z",
        });
        repo.put_record(rev, LIKE, "l", &like);
        repo.put_record(
            rev,
            "com.example.unknown",
            "u",
            &json!({ "$type": "com.example.unknown" }),
        );
    });

    let host = world.host().await;
    assert!(!host.is_ready());
    deliver(&host).await;
    catch_up(&host).await;
    assert!(host.is_ready());
    let services = world.services();
    assert_eq!(services.delegated, [7]);
    assert_eq!(
        services.acknowledged,
        [("community.blacksky.space.ackSyncersObserved".to_string(), 7)]
    );
    let post = BTreeMap::from([(uri_of(ALICE, POST, "a"), cid)]);
    assert_eq!(services.feeds.posts, post);
    assert_eq!(services.appview.posts, post);
    assert_eq!(services.appview.likes.len(), 1);
    assert_eq!(services.appview.ops[0]["record"]["text"], "hello");
    assert_eq!(services.feeds.ops.len(), 1);
    drop(services);
    assert_eq!(world.count("SELECT COUNT(*) FROM outbox"), 0);
}

#[tokio::test]
async fn edits_deletes_and_departures_reach_both_destinations() {
    let world = World::new().await;
    world.post(1, "a", "one");
    world.post(2, "b", "two");
    let host = world.host().await;
    catch_up(&host).await;

    let edited = world.post(3, "a", "one, edited");
    world.write(ALICE, 4, |repo, rev| repo.delete_record(rev, POST, "b"));
    world.advance(300);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    deliver(&host).await;
    let expected = BTreeMap::from([(uri_of(ALICE, POST, "a"), edited)]);
    assert_eq!(world.services().feeds.posts, expected);
    assert_eq!(world.services().appview.posts, expected);

    world.pds.mark_writer_removed(ALICE, &rev(5));
    world.advance(300);
    host.sync_due().await.unwrap();
    deliver(&host).await;
    let services = world.services();
    assert!(services.feeds.posts.is_empty() && services.appview.posts.is_empty());
    assert_eq!(services.feeds.ignored, 0);
}

#[tokio::test]
async fn an_action_follows_its_post_and_a_lift_its_action() {
    let world = World::new().await;
    // The action is synced first, and its revisions are far below the post's.
    world.act(1, "one", removal("a", "bafytest"));
    world.act(2, "lift", lift("one", "a", "bafytest"));
    world.act(3, "two", removal("a", "bafytest"));
    world.act(4, "other", json!({ "$type": ACTION, "val": "warn", "subject": { "uri": uri_of(ALICE, POST, "a"), "cid": "x" } }));
    world.act(5, "public", json!({ "$type": ACTION, "val": "remove", "subject": { "uri": "at://did:plc:a/app.bsky.feed.post/a", "cid": "x" } }));
    world.act(6, "gone", removal("a", "bafytest"));
    world.write(AUTHORITY, 7, |repo, rev| {
        repo.delete_record(rev, ACTION, "gone")
    });
    let host = world.host().await;
    catch_up(&host).await;
    assert!(world.services().feeds.ops.is_empty());
    assert_eq!(
        world.count("SELECT COUNT(*) FROM outbox WHERE awaits IS NOT NULL"),
        6
    );

    world.post(1000, "a", "to be removed");
    // Only the authority moderates: the same record of anyone else is nothing.
    world.write(ALICE, 1001, |repo, rev| {
        repo.put_record(rev, ACTION, "mine", &removal("a", "x"))
    });
    world.advance(300);
    host.sync_due().await.unwrap();
    deliver(&host).await;
    {
        let services = world.services();
        let expected =
            BTreeMap::from([(uri_of(AUTHORITY, ACTION, "two"), uri_of(ALICE, POST, "a"))]);
        assert_eq!(services.feeds.flags, expected);
        assert_eq!(services.appview.flags, expected);
        assert_eq!(services.feeds.ignored, 0);
        assert_eq!(services.feeds.ops.len(), 4);
    }
    assert_eq!(world.count("SELECT COUNT(*) FROM outbox"), 0);

    // An edit after the removal is above it.
    world.post(1002, "a", "edited");
    world.advance(300);
    host.sync_due().await.unwrap();
    deliver(&host).await;
    assert_eq!(world.services().feeds.ignored, 0);
}

#[tokio::test]
async fn a_refused_record_holds_up_no_other() {
    let world = World::new().await;
    for number in 1..=10 {
        world.post(number, &format!("p{number}"), &format!("text {number}"));
    }
    world.services().refuse = Some(Box::new(|destination, ops| {
        let is_bad = |op: &Value| op["uri"].as_str().unwrap().ends_with("/p4");
        (destination == "feeds" && ops.iter().any(is_bad)).then_some((500, "broken"))
    }));
    let host = world.host().await;
    catch_up(&host).await;
    let sent = world.services().requests.len();
    assert_eq!(world.services().feeds.posts.len(), 9);
    assert_eq!(world.services().appview.posts.len(), 10);
    assert!(sent < 14, "{sent} requests");
    assert_eq!(
        world.count("SELECT COUNT(*) FROM outbox WHERE reason = 'refused'"),
        1
    );

    world.services().refuse = None;
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 9);
    world.advance(60);
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 10);
}

#[tokio::test]
async fn an_author_who_is_not_admitted_waits_alone() {
    let world = World::new().await;
    for number in 1..=8 {
        world.post(number, &format!("p{number}"), "text");
    }
    let record =
        json!({ "$type": POST, "text": "welcome", "createdAt": "2026-12-16T00:00:00.000Z" });
    world.write(AUTHORITY, 9, |repo, rev| {
        repo.put_record(rev, POST, "w", &record)
    });
    world.services().refuse = Some(Box::new(|_, ops| {
        ops.iter()
            .any(|op| op["author"] == ALICE)
            .then_some((403, "author is not admitted to this space"))
    }));
    let host = world.host().await;
    catch_up(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
    assert_eq!(world.services().appview.posts.len(), 1);
    assert_eq!(
        world.count("SELECT COUNT(*) FROM outbox WHERE reason = 'author refused'"),
        16
    );

    world.services().refuse = None;
    world.advance(30);
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 9);
    assert_eq!(world.services().appview.posts.len(), 9);
}

#[tokio::test]
async fn a_destination_that_is_down_is_left_alone_for_longer_and_longer() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.services().refuse = Some(Box::new(|_, _| Some((503, "down"))));
    let host = world.host().await;
    catch_up(&host).await;
    deliver(&host).await;
    assert_eq!(world.services().requests.len(), 2);
    for (wait, requests) in [(4, 2), (1, 4), (9, 4), (1, 6)] {
        world.advance(wait);
        deliver(&host).await;
        assert_eq!(world.services().requests.len(), requests);
    }
    world.services().refuse = None;
    world.advance(300);
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
    assert_eq!(world.count("SELECT COUNT(*) FROM outbox"), 0);
}

#[tokio::test]
async fn a_destination_that_refuses_everything_is_taken_to_be_down() {
    let world = World::new().await;
    for number in 1..=20 {
        world.post(number, &format!("p{number}"), "text");
    }
    world.services().refuse = Some(Box::new(|_, _| Some((500, "broken"))));
    let host = world.host().await;
    catch_up(&host).await;
    assert_eq!(
        world.count("SELECT COUNT(*) FROM outbox WHERE reason IS NOT NULL"),
        6
    );
}

#[tokio::test]
async fn a_space_the_destination_does_not_know_waits() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.services().refuse = Some(Box::new(|destination, _| {
        (destination == "feeds").then_some((400, "unknown or inactive space"))
    }));
    let host = world.host().await;
    catch_up(&host).await;
    deliver(&host).await;
    assert_eq!(world.services().requests.len(), 2);
    world.services().refuse = None;
    world.advance(300);
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
}

#[tokio::test]
async fn a_space_withdrawn_is_told_of_no_more_and_its_copy_goes_later() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let host = world.host().await;
    catch_up(&host).await;

    world.post(2, "b", "text");
    world.advance(300);
    host.sync_due().await.unwrap();
    world.services().listing = None;
    assert!(host.discover().await.is_err());
    world.services().listing = Some(json!([]));
    host.discover().await.unwrap();
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
    world.advance(86_400);
    assert_eq!(host.sync_due().await.unwrap(), 0);
    host.discover().await.unwrap();
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 2);

    // Listed again in time, it goes on from where it was.
    world.list("active", 1);
    catch_up(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 2);

    world.services().listing = Some(json!([]));
    host.discover().await.unwrap();
    world.advance(259_201);
    host.discover().await.unwrap();
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);
    assert_eq!(world.count("SELECT COUNT(*) FROM ledger"), 2);
}

#[tokio::test]
async fn a_space_being_deleted_is_purged_and_acknowledged() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let host = world.host().await;
    catch_up(&host).await;
    world.list("deleting", 1);
    host.discover().await.unwrap();
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);
    let acknowledged = world.services().acknowledged.clone();
    assert_eq!(
        acknowledged,
        [("community.blacksky.space.ackDeleted".to_string(), 1)]
    );
    world.advance(86_400);
    assert_eq!(host.sync_due().await.unwrap(), 0);
}

#[tokio::test]
async fn a_space_bound_anew_is_verified_again_and_sends_only_what_changed() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let host = world.host().await;
    catch_up(&host).await;
    world.post(2, "b", "text");
    world.list("active", 2);
    catch_up(&host).await;
    let services = world.services();
    assert_eq!(services.delegated, [1, 2]);
    assert_eq!(services.feeds.posts.len(), 2);
    assert_eq!(services.feeds.ops.len(), 2);
}

#[tokio::test]
async fn a_sync_that_fails_is_tried_less_and_less_often() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.services().delegation_status = Some(409);
    let host = world.host().await;
    host.discover().await.unwrap();
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(host.sync_due().await.unwrap(), 0);
    world.advance(30);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    world.advance(30);
    assert_eq!(host.sync_due().await.unwrap(), 0);
    world.services().delegation_status = None;
    world.pds.state.write().unwrap().faults.app_not_authorized = true;
    for wait in [30, 30, 60] {
        world.advance(wait);
        assert_eq!(host.sync_due().await.unwrap(), 1, "after {wait}");
    }
    // Refused three times over, it is now tried hourly, also after a restart.
    drop(host);
    let host = world.host().await;
    world.advance(3599);
    assert_eq!(host.sync_due().await.unwrap(), 0);
    world.pds.state.write().unwrap().faults.app_not_authorized = false;
    world.advance(1);
    catch_up(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
    assert_eq!(
        world.count("SELECT permanent_failures + transient_failures FROM spaces"),
        0
    );
}

#[tokio::test]
async fn a_notice_makes_its_space_due() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let (host, url) = world.reachable_host(&[]).await;
    catch_up(&host).await;
    // Nothing is heard of it for long, so it is left until much later.
    world.advance(1800);
    host.sync_due().await.unwrap();
    world.advance(3600);
    assert_eq!(host.sync_due().await.unwrap(), 0);

    world.post(2, "b", "text");
    assert_eq!(notify(&url, "wrong", &space(), repo_write(2)).await, 401);
    let unknown = SpaceId::new(AUTHORITY, "community.blacksky.feed", "unknown");
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &unknown, repo_write(2)).await,
        401
    );
    assert_eq!(host.sync_due().await.unwrap(), 0);
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &space(), repo_write(2)).await,
        200
    );
    assert_eq!(host.sync_due().await.unwrap(), 1);
    deliver(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 2);

    let expired = SpaceUpdateEvent::RegistrationExpired { space_rev: None };
    let authorized = world.pds.state.read().unwrap().issued_kids.len();
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &space(), expired.clone()).await,
        200
    );
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(
        world.pds.state.read().unwrap().issued_kids.len(),
        authorized + 1
    );

    // A withdrawn space gives up its registration.
    world.services().listing = Some(json!([]));
    host.discover().await.unwrap();
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &space(), repo_write(3)).await,
        200
    );
    assert_eq!(notify(&url, NOTIFY_SECRET, &space(), expired).await, 401);
    assert_eq!(host.sync_due().await.unwrap(), 0);
}

#[tokio::test]
async fn a_notice_of_no_space_is_refused() {
    let (_host, url) = World::new().await.reachable_host(&[]).await;
    let nowhere = SpaceId::new("", "", "");
    assert_eq!(
        notify(
            &url,
            NOTIFY_SECRET,
            &nowhere,
            SpaceUpdateEvent::SpaceDeleted
        )
        .await,
        401
    );
}

#[tokio::test]
async fn a_writer_whose_signature_is_wrong_is_not_believed() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.pds.state.write().unwrap().faults.tamper_mac = true;
    let (host, url) = world.reachable_host(&[]).await;
    catch_up(&host).await;
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);
    let metrics = reqwest::get(format!("{url}/metrics")).await.unwrap();
    let metrics = metrics.text().await.unwrap();
    assert!(metrics.contains("daemon_mac_retries_total 2"), "{metrics}");
    world.pds.state.write().unwrap().faults.tamper_mac = false;
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(world.services().feeds.posts.len(), 1);
}

#[tokio::test]
async fn a_space_is_deleted_only_on_the_authoritys_word() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let (host, url) = world.reachable_host(&[]).await;
    catch_up(&host).await;
    let deleted = SpaceUpdateEvent::SpaceDeleted;
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &space(), deleted.clone()).await,
        200
    );
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 1);

    world.pds.state.write().unwrap().faults.space_deleted = true;
    assert_eq!(notify(&url, NOTIFY_SECRET, &space(), deleted).await, 200);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);

    // Made anew under the same name, it is found within the hour.
    world.pds.state.write().unwrap().faults.space_deleted = false;
    catch_up(&host).await;
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);
    world.advance(3600);
    catch_up(&host).await;
    assert_eq!(world.count("SELECT COUNT(*) FROM records"), 1);
    assert_eq!(world.services().feeds.ignored, 0);
}

#[tokio::test]
async fn only_the_refresher_has_the_spaces_listed_anew() {
    let world = World::new().await;
    let refresher = ServiceIdentity::new(REFRESHER, &"09".repeat(32)).unwrap();
    let did = "did:plc:refresher000000000000001";
    let key = refresher.document(None)["verificationMethod"][0]["publicKeyMultibase"].clone();
    world.services().documents.insert(
        did.to_string(),
        did_document(
            did,
            "https://unused.test",
            &[("atproto", key.as_str().unwrap().into())],
        ),
    );
    let refresher = ServiceIdentity::new(did, &"09".repeat(32)).unwrap();
    let (_host, url) = world.reachable_host(&["--refresh-issuer", did]).await;
    let refresh = |url: String, token: String| async move {
        let client = reqwest::Client::new();
        let request = client.post(format!("{url}/internal/v1/spaces/refresh"));
        request
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let now = 1_800_000_000;
    let method = "community.blacksky.internal.spaceRefresh";
    assert_eq!(
        refresh(url.clone(), refresher.mint(DAEMON, method, now)).await,
        202
    );
    assert_eq!(
        refresh(url.clone(), refresher.mint(DAEMON, "a.b.c", now)).await,
        401
    );
    let without_token = reqwest::Client::new()
        .post(format!("{url}/internal/v1/spaces/refresh"))
        .send()
        .await
        .unwrap();
    assert_eq!(without_token.status(), 401);
    let (_host, url) = World::new().await.reachable_host(&[]).await;
    assert_eq!(refresh(url, refresher.mint(DAEMON, method, now)).await, 404);
}

#[tokio::test]
async fn the_service_says_who_and_how_it_is() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let (host, url) = world.reachable_host(&[]).await;
    let read = |path: &str| {
        let url = format!("{url}{path}");
        async move {
            let response = reqwest::get(url).await.unwrap();
            (response.status().as_u16(), response.text().await.unwrap())
        }
    };
    assert_eq!(read("/_live").await.0, 200);
    assert_eq!(read("/_ready").await.0, 503);
    host.discover().await.unwrap();
    host.sync_due().await.unwrap();
    assert_eq!(read("/_health").await, (200, "ok".to_string()));
    let (_, metrics) = read("/metrics").await;
    assert!(
        metrics.contains("daemon_spaces{state=\"wanted\"} 1"),
        "{metrics}"
    );
    assert!(metrics.contains("daemon_outbox_rows{destination=\"feeds\",reason=\"due\"} 1"));
    assert!(metrics.contains("daemon_sweeps_total 1"));
    let document: Value = serde_json::from_str(&read("/.well-known/did.json").await.1).unwrap();
    assert_eq!(document["id"], DAEMON);
    assert_eq!(document["service"][0]["serviceEndpoint"], url);

    let confirm = |space: String, token: String| {
        let request = reqwest::Client::new()
            .post(format!("{url}/xrpc/com.atproto.space.confirmRegistration"))
            .json(&json!({ "space": space, "token": token, "challenge": "c" }));
        async move { request.send().await.unwrap().status().as_u16() }
    };
    let token = |space: &SpaceId| {
        NotifyToken::derive(NOTIFY_SECRET.as_bytes(), space)
            .as_str()
            .to_string()
    };
    assert_eq!(confirm(space().space_ref(), token(&space())).await, 200);
    assert_eq!(confirm(space().space_ref(), "wrong".into()).await, 401);
    assert_eq!(confirm("no space".into(), "wrong".into()).await, 401);
    let unknown = SpaceId::new(AUTHORITY, "community.blacksky.feed", "unknown");
    assert_eq!(confirm(unknown.space_ref(), token(&unknown)).await, 401);
}

#[tokio::test]
async fn a_public_space_needs_no_listing() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let space = space().space_ref();
    let mut config = world.config(&["--space", &space]);
    config.feeds_did.clear();
    assert!(Host::open(config.clone(), world.clock.clone())
        .await
        .is_err());
    config.spaces_url = None;
    config.feeds_url = None;
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    catch_up(&host).await;
    let services = world.services();
    assert!(services.delegated.is_empty() && services.feeds.ops.is_empty());
    assert_eq!(services.appview.posts.len(), 1);
}

fn earlier_index(world: &World) -> PathBuf {
    let path = world.dir.path().join("index.sqlite");
    let index = rusqlite::Connection::open(&path).unwrap();
    index
        .execute_batch(
            "CREATE TABLE sync_state (space_uri TEXT, did TEXT, rev TEXT, lthash_state BLOB);
             CREATE TABLE record (space_uri TEXT, did TEXT, collection TEXT, rkey TEXT, cid TEXT, rev TEXT, value BLOB);
             CREATE TABLE projection_journal (space_uri TEXT, did TEXT, rev TEXT, mutations BLOB);",
        )
        .unwrap();
    let space = space().uri();
    for (rkey, number) in [("kept", 1), ("lost", 2)] {
        index
            .execute(
                "INSERT INTO record VALUES (?1, ?2, ?3, ?4, 'cid', ?5, NULL)",
                [&space, ALICE, POST, rkey, &rev(number)],
            )
            .unwrap();
    }
    index
        .execute(
            "INSERT INTO sync_state VALUES (?1, ?2, ?3, NULL)",
            [&space, ALICE, &rev(2)],
        )
        .unwrap();
    let journal = json!([{ "Delete": { "collection": POST, "rkey": "undelivered" } }]);
    index
        .execute(
            "INSERT INTO projection_journal VALUES (?1, ?2, ?3, CAST(?4 AS BLOB))",
            [&space, ALICE, &rev(900), &journal.to_string()],
        )
        .unwrap();
    path
}

#[tokio::test]
async fn what_an_earlier_version_missed_is_made_good() {
    let world = World::new().await;
    let index = earlier_index(&world);
    {
        let mut services = world.services();
        for rkey in ["kept", "lost", "undelivered"] {
            let uri = uri_of(ALICE, POST, rkey);
            services.feeds.latest.insert(uri.clone(), rev(900));
            services.feeds.posts.insert(uri.clone(), "cid".into());
            services.appview.posts.insert(uri, "cid".into());
        }
    }
    let kept = world.post(1, "kept", "text");
    let new = world.post(950, "new", "text");
    let path = index.display().to_string();
    let config = world.config(&["--index-db-path", &path]);
    let host = Host::open(config.clone(), world.clock.clone())
        .await
        .unwrap();
    catch_up(&host).await;
    let expected = BTreeMap::from([
        (uri_of(ALICE, POST, "kept"), kept),
        (uri_of(ALICE, POST, "new"), new),
    ]);
    assert_eq!(world.services().feeds.posts, expected);
    assert_eq!(world.services().appview.posts, expected);
    assert_eq!(world.services().feeds.ignored, 0);

    let sent = world.services().requests.len();
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    catch_up(&host).await;
    assert_eq!(world.services().requests.len(), sent);
}

#[tokio::test]
async fn the_loops_carry_a_write_through_and_stop() {
    let world = World::new().await;
    // The services check tokens by their own clock.
    let drift = Utc::now() - Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    world.clock.advance(drift);
    world.post(1, "a", "text");
    let host = Host::open(world.config(&[]), Arc::new(SystemClock))
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    until(|| {
        let services = world.services();
        services.appview.posts.len() + services.feeds.posts.len() == 2
    })
    .await;
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn an_acknowledgement_that_fails_is_made_again() {
    let world = World::new().await;
    world.list("host_registered", 1);
    world.post(1, "a", "text");
    world.services().acknowledgement_fails = true;
    let host = world.host().await;
    catch_up(&host).await;
    assert!(world.services().feeds.ops.is_empty());
    world.services().acknowledgement_fails = false;
    catch_up(&host).await;
    assert_eq!(world.services().acknowledged.len(), 1);
    assert_eq!(world.services().feeds.posts.len(), 1);
}

/// Have the next sync wait, do `meanwhile`, and let it finish.
async fn while_syncing(world: &World, host: &Arc<Host>, meanwhile: impl AsyncFnOnce()) {
    let (arrived, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    world.services().gate = Some((arrived.clone(), go.clone()));
    let syncing = {
        let host = host.clone();
        tokio::spawn(async move { host.sync_due().await.unwrap() })
    };
    arrived.notified().await;
    meanwhile().await;
    go.notify_one();
    assert_eq!(syncing.await.unwrap(), 1);
}

#[tokio::test]
async fn a_notice_during_a_sync_brings_on_another() {
    let world = World::new().await;
    world.post(1, "a", "text");
    let (host, url) = world.reachable_host(&[]).await;
    host.discover().await.unwrap();
    while_syncing(&world, &host, async || {
        let removed = SpaceUpdateEvent::RepoRemoved {
            repo: ALICE.into(),
            space_rev: rev(2),
            prev_space_rev: None,
        };
        assert_eq!(notify(&url, NOTIFY_SECRET, &space(), removed).await, 200);
        assert_eq!(host.sync_due().await.unwrap(), 0);
    })
    .await;
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(host.sync_due().await.unwrap(), 0);
}

#[tokio::test]
async fn a_sync_overtaken_by_a_new_binding_or_a_deletion_writes_nothing() {
    for (state, generation, records) in [("active", 2, 1), ("deleting", 1, 0)] {
        let world = World::new().await;
        world.post(1, "a", "text");
        let host = world.host().await;
        host.discover().await.unwrap();
        while_syncing(&world, &host, async || {
            world.list(state, generation);
            host.discover().await.unwrap();
        })
        .await;
        assert_eq!(world.count("SELECT COUNT(*) FROM records"), 0);
        host.sync_due().await.unwrap();
        assert_eq!(world.count("SELECT COUNT(*) FROM records"), records);
    }
}

#[tokio::test]
async fn a_repo_whose_history_does_not_add_up_is_fetched_whole() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.post(2, "b", "text");
    let host = world.host().await;
    catch_up(&host).await;
    world.post(3, "c", "text");
    world.post(4, "a", "edited");
    world.write(ALICE, 5, |repo, rev| repo.delete_record(rev, POST, "b"));
    world
        .pds
        .state
        .write()
        .unwrap()
        .faults
        .corrupt_oplog_final_data = true;
    world.advance(300);
    host.sync_due().await.unwrap();
    deliver(&host).await;
    let services = world.services();
    assert_eq!(services.feeds.posts.len(), 2);
    assert_eq!(services.feeds.posts, services.appview.posts);
    assert_eq!(services.feeds.ops.len(), 5);
    assert_eq!(services.feeds.ignored, 0);
}

#[tokio::test]
async fn a_writer_whose_account_is_down_keeps_its_records() {
    for is_known in [true, false] {
        let world = World::new().await;
        world.post(1, "a", "text");
        let host = world.host().await;
        let refusal = (400, "RepoTakendown".to_string());
        if is_known {
            catch_up(&host).await;
            world.post(2, "b", "text");
        } else {
            host.discover().await.unwrap();
        }
        let faults = |change: &dyn Fn(&mut rsky_daemon::test_support::FaultConfig)| {
            change(&mut world.pds.state.write().unwrap().faults);
        };
        faults(&|faults| drop(faults.writer_errors.insert(ALICE.into(), refusal.clone())));
        world.advance(300);
        host.sync_due().await.unwrap();
        assert_eq!(
            world.count("SELECT COUNT(*) FROM records"),
            i64::from(is_known)
        );
        assert_eq!(
            world.count("SELECT COUNT(*) FROM repo_heads WHERE status = 'takendown'"),
            1
        );
        faults(&|faults| faults.writer_errors.clear());
        world.post(3, "c", "text");
        world.advance(300);
        catch_up(&host).await;
        assert_eq!(
            world.count("SELECT COUNT(*) FROM repo_heads WHERE status = 'active'"),
            1
        );
        assert_eq!(
            world.services().feeds.posts.len(),
            if is_known { 3 } else { 2 }
        );
    }
}

#[tokio::test]
async fn a_destination_that_cannot_be_reached_is_tried_again() {
    let world = World::new().await;
    world.post(1, "a", "text");
    world.list("host_registered", 1);
    let mut config = world.config(&[]);
    config.feeds_url = None;
    config.appview_url = Some("http://127.0.0.1:1".into());
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    catch_up(&host).await;
    drop(host);
    world.advance(5);
    let host = world.host().await;
    catch_up(&host).await;
    assert_eq!(world.services().appview.posts.len(), 1);
}

#[tokio::test]
async fn a_database_that_fails_for_a_while_stops_nothing() {
    let world = World::new().await;
    let (host, url) = world.reachable_host(&["--sweep-interval-secs", "1"]).await;
    let (arrived, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    world.services().gate = Some((arrived.clone(), go.clone()));
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    arrived.notified().await;
    for table in ["spaces", "outbox"] {
        let rename = format!("ALTER TABLE {table} RENAME TO {table}_away");
        world.database().execute_batch(&rename).unwrap();
    }
    go.notify_one();
    let metrics = reqwest::get(format!("{url}/metrics")).await.unwrap();
    assert_eq!(metrics.status(), 503);
    assert_eq!(
        notify(&url, NOTIFY_SECRET, &space(), repo_write(1)).await,
        503
    );
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for table in ["spaces", "outbox"] {
        let rename = format!("ALTER TABLE {table}_away RENAME TO {table}");
        world.database().execute_batch(&rename).unwrap();
    }
    world.post(1, "a", "text");
    // A sync that could not be noted is taken up again after a while.
    world.advance(900);
    until(|| world.services().feeds.posts.len() == 1).await;
    stop.cancel();
    running.await.unwrap();
}

async fn until(mut is_so: impl FnMut() -> bool) {
    let waiting = async {
        while !is_so() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), waiting)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_program_serves_until_it_is_told_to_stop() {
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let dir = tempfile::tempdir().unwrap();
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_rsky-daemon"))
        .env("DAEMON_SERVICE_IDENTITY", DAEMON)
        .env("DAEMON_SERVICE_SIGNING_KEY_HEX", KEY)
        .env("DAEMON_DB_PATH", dir.path().join("daemon.sqlite"))
        .env("DAEMON_NOTIFY_BIND", format!("127.0.0.1:{port}"))
        .env("DAEMON_SPACE_HOST_URL", "https://retired.test")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}/_health");
    let serving = async {
        while !matches!(reqwest::get(&url).await, Ok(answer) if answer.status() == 200) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), serving)
        .await
        .unwrap();
    let told = std::process::Command::new("kill")
        .args(["-TERM", &program.id().to_string()])
        .status();
    assert!(told.unwrap().success());
    assert!(program.wait().unwrap().success());
}

#[tokio::test]
async fn appview_only_collections_project_and_delete_without_reaching_feeds() {
    let world = World::new().await;
    let host = world.host().await;
    let post_cid = world.post(1, "p1", "hello");
    let post_uri = uri_of(ALICE, POST, "p1");
    let alpha_post_uri = space().record_uri(ALICE, POST, "p1");
    let repost_cid = world.write(ALICE, 2, |repo, rev| {
        repo.put_record(
            rev,
            REPOST,
            "r1",
            &json!({
                "$type": REPOST,
                "subject": { "uri": alpha_post_uri, "cid": post_cid },
                "createdAt": "2026-12-16T00:00:01.000Z"
            }),
        )
    });
    let tg_cid = world.write(ALICE, 3, |repo, rev| {
        repo.put_record(
            rev,
            THREADGATE,
            "p1",
            &json!({
                "$type": THREADGATE,
                "post": alpha_post_uri,
                "allow": [],
                "createdAt": "2026-12-16T00:00:02.000Z"
            }),
        )
    });
    let pg_cid = world.write(ALICE, 4, |repo, rev| {
        repo.put_record(
            rev,
            POSTGATE,
            "p1",
            &json!({
                "$type": POSTGATE,
                "post": alpha_post_uri,
                "embeddingRules": [{ "$type": "app.bsky.feed.postgate#disableRule" }],
                "createdAt": "2026-12-16T00:00:03.000Z"
            }),
        )
    });
    let label_cid = world.write(AUTHORITY, 5, |repo, rev| {
        repo.put_record(
            rev,
            LABEL,
            "l1",
            &json!({
                "$type": LABEL,
                "uri": alpha_post_uri,
                "val": "spoiler",
                "cts": "2026-12-16T00:00:04.000Z"
            }),
        )
    });
    catch_up(&host).await;
    {
        let services = world.services();
        assert_eq!(services.feeds.posts.len(), 1);
        assert!(services.feeds.reposts.is_empty());
        assert!(services.feeds.threadgates.is_empty());
        assert!(services.feeds.postgates.is_empty());
        assert!(services.feeds.labels.is_empty());
        assert_eq!(
            services.appview.reposts.get(&uri_of(ALICE, REPOST, "r1")),
            Some(&repost_cid)
        );
        assert_eq!(
            services
                .appview
                .threadgates
                .get(&uri_of(ALICE, THREADGATE, "p1")),
            Some(&tg_cid)
        );
        assert_eq!(
            services
                .appview
                .postgates
                .get(&uri_of(ALICE, POSTGATE, "p1")),
            Some(&pg_cid)
        );
        assert_eq!(
            services.appview.labels.get(&uri_of(AUTHORITY, LABEL, "l1")),
            Some(&label_cid)
        );
        let repost_op = services
            .appview
            .ops
            .iter()
            .find(|op| op["collection"] == REPOST && op["operation"] == "create")
            .unwrap();
        assert_eq!(repost_op["record"]["subject"]["uri"], post_uri);
        let label_op = services
            .appview
            .ops
            .iter()
            .find(|op| op["collection"] == LABEL && op["operation"] == "create")
            .unwrap();
        assert_eq!(label_op["record"]["uri"], post_uri);
    }
    world.write(ALICE, 6, |repo, rev| {
        repo.delete_record(rev, REPOST, "r1");
        repo.delete_record(rev, THREADGATE, "p1");
        repo.delete_record(rev, POSTGATE, "p1");
    });
    world.write(AUTHORITY, 7, |repo, rev| {
        repo.delete_record(rev, LABEL, "l1");
    });
    world.advance(300);
    catch_up(&host).await;
    let services = world.services();
    assert!(services.appview.reposts.is_empty());
    assert!(services.appview.threadgates.is_empty());
    assert!(services.appview.postgates.is_empty());
    assert!(services.appview.labels.is_empty());
}

#[tokio::test]
async fn gates_wait_for_their_post_and_gate_deletes_never_stall() {
    let world = World::new().await;
    let host = world.host().await;
    let post_uri = uri_of(ALICE, POST, "p1");
    world.write(ALICE, 1, |repo, rev| {
        repo.put_record(
            rev,
            THREADGATE,
            "p1",
            &json!({ "$type": THREADGATE, "post": post_uri, "allow": [] }),
        );
        repo.put_record(
            rev,
            POSTGATE,
            "p1",
            &json!({ "$type": POSTGATE, "post": post_uri, "embeddingRules": [] }),
        );
    });
    catch_up(&host).await;
    assert!(world.services().appview.threadgates.is_empty());
    assert!(world.services().appview.postgates.is_empty());
    assert_eq!(
        world.count("SELECT COUNT(*) FROM outbox WHERE reason = 'waiting'"),
        2
    );

    world.post(2, "p1", "arrived later");
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(world.services().appview.threadgates.len(), 1);
    assert_eq!(world.services().appview.postgates.len(), 1);

    // Deleting a gate whose post is already gone delivers immediately without waiting.
    world.write(ALICE, 3, |repo, rev| {
        repo.delete_record(rev, POST, "p1");
        repo.delete_record(rev, THREADGATE, "p1");
        repo.delete_record(rev, POSTGATE, "p1");
    });
    world.advance(300);
    catch_up(&host).await;
    assert!(world.services().appview.posts.is_empty());
    assert!(world.services().appview.threadgates.is_empty());
    assert!(world.services().appview.postgates.is_empty());
    assert_eq!(world.count("SELECT COUNT(*) FROM outbox"), 0);
}

#[tokio::test]
async fn bff_delegated_syncs_static_space_with_attestation_and_user_fallback() {
    let world = World::new().await;
    world.post(1, "s1", "managed static post");
    let mut config = world.config(&[
        "--space",
        &space().space_ref(),
        "--bff-url",
        &format!("{}/bff", world.url),
        "--bff-token",
        "bff token",
        "--bff-profile",
        "managed",
        "--bff-subject-did",
        ALICE,
    ]);
    config.spaces_url = None;
    config.feeds_url = None;
    config.auth_url = None;
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    catch_up(&host).await;
    assert_eq!(world.services().appview.posts.len(), 1);
    assert_eq!(
        world.services().bff_attestations,
        vec![(
            Some("managed".to_string()),
            format!("{AUTHORITY}#atproto_pds")
        )]
    );
    assert_eq!(
        world.services().bff_delegations,
        vec![("managed", ALICE.to_string(), space().space_ref())]
    );
    assert_eq!(
        world.pds.state.read().unwrap().authorize_assertions,
        vec![(
            Some("bff-managed-delegation-jwt".to_string()),
            Some("bff-attestation-jwt".to_string())
        )]
    );

    // User-surface fallback when managed endpoint returns 404.
    let world2 = World::new().await;
    world2.services().bff_managed_status = Some(404);
    world2.post(1, "s2", "user static post");
    let mut config2 = world2.config(&[
        "--space",
        &space().space_ref(),
        "--bff-url",
        &format!("{}/bff", world2.url),
        "--bff-token",
        "bff token",
    ]);
    config2.spaces_url = None;
    config2.feeds_url = None;
    config2.auth_url = None;
    let host2 = Host::open(config2, world2.clock.clone()).await.unwrap();
    catch_up(&host2).await;
    assert_eq!(
        world2.services().bff_delegations,
        vec![("user", AUTHORITY.to_string(), space().space_ref())]
    );
    assert_eq!(
        world2.pds.state.read().unwrap().authorize_assertions,
        vec![(
            Some("bff-user-delegation-jwt".to_string()),
            Some("bff-attestation-jwt".to_string())
        )]
    );
}

#[tokio::test]
async fn delegated_supports_inline_or_bff_client_attestation() {
    let world = World::new().await;
    world.services().delegation_attestation = Some("inline-attestation-jwt".to_string());
    world.post(1, "a1", "inline attestation");
    let host = world.host().await;
    catch_up(&host).await;
    assert_eq!(
        world.pds.state.read().unwrap().authorize_assertions,
        vec![(
            Some("token".to_string()),
            Some("inline-attestation-jwt".to_string())
        )]
    );

    let world2 = World::new().await;
    world2.post(1, "a2", "bff attestation alongside acorn auth");
    let config = world2.config(&[
        "--bff-url",
        &format!("{}/bff", world2.url),
        "--bff-token",
        "bff token",
    ]);
    let host2 = Host::open(config, world2.clock.clone()).await.unwrap();
    catch_up(&host2).await;
    assert_eq!(
        world2.pds.state.read().unwrap().authorize_assertions,
        vec![(
            Some("token".to_string()),
            Some("bff-attestation-jwt".to_string())
        )]
    );
    assert!(world2.services().bff_delegations.is_empty());
}

#[tokio::test]
async fn bff_errors_do_not_fall_back_on_non_404_or_accept_empty_tokens() {
    for status in [401, 500] {
        let world = World::new().await;
        world.services().bff_managed_status = Some(status);
        world.post(1, "e1", "should not sync");
        let mut config = world.config(&[
            "--space",
            &space().space_ref(),
            "--bff-url",
            &format!("{}/bff", world.url),
            "--bff-token",
            "bff token",
        ]);
        config.spaces_url = None;
        config.feeds_url = None;
        config.auth_url = None;
        let host = Host::open(config, world.clock.clone()).await.unwrap();
        catch_up(&host).await;
        assert!(world.services().bff_delegations.is_empty());
        assert!(world.services().bff_attestations.is_empty());
        assert!(world.services().appview.posts.is_empty());
        assert!(world
            .pds
            .state
            .read()
            .unwrap()
            .authorize_assertions
            .iter()
            .all(|(delegation, attestation)| delegation.is_none() && attestation.is_none()));
    }

    let world = World::new().await;
    world.services().bff_empty_attestation = true;
    world.post(1, "e2", "empty attestation rejected");
    let mut config = world.config(&[
        "--space",
        &space().space_ref(),
        "--bff-url",
        &format!("{}/bff", world.url),
        "--bff-token",
        "bff token",
    ]);
    config.spaces_url = None;
    config.feeds_url = None;
    config.auth_url = None;
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    catch_up(&host).await;
    assert!(world.services().appview.posts.is_empty());
    assert!(world
        .pds
        .state
        .read()
        .unwrap()
        .authorize_assertions
        .iter()
        .all(|(delegation, attestation)| delegation.is_none() && attestation.is_none()));
}
