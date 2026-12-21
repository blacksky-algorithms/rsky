use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, TimeZone, Utc};
use clap::Parser;
use rsky_daemon::host::config::HostConfig;
use rsky_daemon::host::identity::{is_valid_token, ServiceIdentity};
use rsky_daemon::host::source::LIST_SPACES;
use rsky_daemon::host::Host;
use rsky_daemon::test_support::{FaultConfig, MockClock, MockPds, RepoData};
use rsky_daemon::{Clock, SpaceId};
use rsky_lexicon::com::atproto::sync::SubscribeReposAccount;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use url::Url;

pub const ALICE: &str = "did:plc:alice0000000000000000001";
pub const BOB: &str = "did:plc:bob000000000000000000001";
pub const DAEMON: &str = "did:web:daemon.test";
pub const APPVIEW: &str = "did:web:appview.test";
pub const APP_KEY: &str = "the key of the application";
pub const KEY: &str = "0707070707070707070707070707070707070707070707070707070707070707";
pub const POST: &str = "app.bsky.feed.post";
pub const SPACE_TYPE: &str = "community.blacksky.audience";

/// Alice's own space, which Bob may write to.
pub fn space() -> SpaceId {
    SpaceId::new(ALICE, SPACE_TYPE, "mutuals")
}

/// Revisions in order, the same in every run.
pub fn rev(number: usize) -> String {
    rsky_common::tid::TID::from_time(1_700_000_000_000_000 + number, 0).to_string()
}

#[derive(Default)]
pub struct Services {
    pub documents: HashMap<String, Value>,
    /// The spaces listed, by the cursor that leads to them.
    pub pages: HashMap<String, Value>,
    pub listings: Vec<HashMap<String, String>>,
    pub vouched: Vec<Value>,
    pub vouching_fails: bool,
    pub vouches_nothing: bool,
    /// The frames the relay sends to the next that subscribes.
    pub relayed: Vec<Vec<u8>>,
    /// The cursor each subscriber of the relay gave.
    pub relay_cursors: Vec<Option<String>>,
    /// How the relay ends its next connections, which it closes otherwise.
    pub relay_ends: VecDeque<RelayEnd>,
    /// The same of another relay.
    pub other_relayed: Vec<Vec<u8>>,
    pub other_cursors: Vec<Option<String>>,
}

#[derive(Clone, Copy)]
pub enum RelayEnd {
    /// Without a word.
    Drops,
    Stays,
}

/// A frame as a relay sends it.
pub fn frame(header: &Value, body: &impl Serialize) -> Vec<u8> {
    let mut frame = serde_ipld_dagcbor::to_vec(header).unwrap();
    frame.extend(serde_ipld_dagcbor::to_vec(body).unwrap());
    frame
}

pub fn account_frame(account: &SubscribeReposAccount) -> Vec<u8> {
    frame(&json!({ "op": 1, "t": "#account" }), account)
}

type Shared = (Arc<Mutex<Services>>, Arc<MockClock>);

fn assert_from_daemon(headers: &HeaderMap, audience: &str, method: &str, clock: &MockClock) {
    let document = ServiceIdentity::new(DAEMON, KEY).unwrap().document(None);
    let key = document["verificationMethod"][0]["publicKeyMultibase"].as_str();
    let key = format!("did:key:{}", key.unwrap());
    let token = headers["authorization"].to_str().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap();
    let now = clock.now().timestamp();
    assert!(is_valid_token(token, (DAEMON, audience, method), &key, now));
}

async fn document(State((services, _)): State<Shared>, Path(did): Path<String>) -> Response {
    match services.lock().unwrap().documents.get(&did) {
        Some(document) => Json(document).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn list(
    State((services, clock)): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_from_daemon(&headers, APPVIEW, LIST_SPACES, &clock);
    let mut services = services.lock().unwrap();
    let cursor = query.get("cursor").cloned().unwrap_or_default();
    services.listings.push(query);
    match services.pages.get(&cursor) {
        Some(page) => Json(page).into_response(),
        None => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn vouch(
    State((services, _)): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    assert_eq!(headers["authorization"], format!("Bearer {APP_KEY}"));
    let mut services = services.lock().unwrap();
    if services.vouching_fails {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    services.vouched.push(input);
    let number = services.vouched.len();
    let attestation = match services.vouches_nothing {
        true => " ".to_string(),
        false => format!("attestation {number}"),
    };
    Json(json!({
        "attestation": attestation,
        "client_id": "https://app.test/client-metadata.json",
        "expires_at": 1_800_000_060,
    }))
    .into_response()
}

async fn relay(
    State((services, _)): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let (frames, end) = {
        let mut services = services.lock().unwrap();
        services.relay_cursors.push(query.get("cursor").cloned());
        let frames = std::mem::take(&mut services.relayed);
        (frames, services.relay_ends.pop_front())
    };
    upgrade.on_upgrade(move |mut socket| async move {
        for frame in frames {
            socket.send(Message::Binary(frame)).await.unwrap();
        }
        match end {
            Some(RelayEnd::Stays) => std::future::pending().await,
            Some(RelayEnd::Drops) => {}
            None => drop(socket.close().await),
        }
    })
}

async fn other_relay(
    State((services, _)): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let frames = {
        let mut services = services.lock().unwrap();
        services.other_cursors.push(query.get("cursor").cloned());
        std::mem::take(&mut services.other_relayed)
    };
    upgrade.on_upgrade(move |mut socket| async move {
        for frame in frames {
            socket.send(Message::Binary(frame)).await.unwrap();
        }
        drop(socket.close().await);
    })
}

pub fn did_document(did: &str, pds: &str, keys: &[(&str, String)]) -> Value {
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

pub struct World {
    pub pds: MockPds,
    pub clock: Arc<MockClock>,
    pub dir: tempfile::TempDir,
    services: Arc<Mutex<Services>>,
    url: String,
    repos: Mutex<HashMap<String, RepoData>>,
    /// The account events PDSes sent on the relay that no daemon has read
    /// yet, and the number of events so far.
    said: Mutex<(i64, Vec<SubscribeReposAccount>)>,
}

impl World {
    pub async fn new() -> World {
        let start = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let clock = Arc::new(MockClock::new(start));
        let pds = MockPds::start(ALICE, ALICE, space(), clock.clone()).await;
        let pds_url = pds.url.as_str().trim_end_matches('/').to_string();
        let services = Arc::new(Mutex::new(Services::default()));
        let mut repos = HashMap::new();
        for did in [ALICE, BOB] {
            let repo = RepoData::new(&rev(0));
            let keys = [
                ("atproto", pds.authority_signing_key()),
                ("atproto_kem", repo.kem_did_key()),
            ];
            let document = did_document(did, &pds_url, &keys);
            let mut services = services.lock().unwrap();
            services.documents.insert(did.to_string(), document);
            repos.insert(did.to_string(), repo);
        }
        let router = Router::new()
            .route("/plc/:did", get(document))
            .route(&format!("/appview/xrpc/{LIST_SPACES}"), get(list))
            .route("/app/internal/client-attestation", post(vouch))
            .route("/relay/xrpc/com.atproto.sync.subscribeRepos", get(relay))
            .route(
                "/other/xrpc/com.atproto.sync.subscribeRepos",
                get(other_relay),
            )
            .with_state((services.clone(), clock.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let world = World {
            pds,
            clock,
            dir: tempfile::tempdir().unwrap(),
            services,
            url,
            repos: Mutex::new(repos),
            said: Mutex::default(),
        };
        world.list(&[&space().space_ref()]);
        world
    }

    pub fn services(&self) -> MutexGuard<'_, Services> {
        self.services.lock().unwrap()
    }

    pub fn relay(&self) -> Url {
        Url::parse(&format!("{}/relay", self.url)).unwrap()
    }

    pub fn other_relay(&self) -> Url {
        Url::parse(&format!("{}/other", self.url)).unwrap()
    }

    /// A PDS announces an account's status on the relay.
    pub fn tell(&self, did: &str, is_active: bool, reason: Option<&str>) {
        let mut said = self.said.lock().unwrap();
        said.0 += 1;
        let account = SubscribeReposAccount {
            seq: said.0,
            did: did.into(),
            time: self.clock.now(),
            active: is_active,
            status: reason.map(|reason| serde_json::from_value(json!(reason)).unwrap()),
        };
        said.1.push(account);
    }

    /// What was said on the relay since this was last asked.
    pub fn said(&self) -> Vec<SubscribeReposAccount> {
        std::mem::take(&mut self.said.lock().unwrap().1)
    }

    pub fn list(&self, spaces: &[&str]) {
        self.services().pages = HashMap::from([(String::new(), page(spaces, None))]);
    }

    /// The space is deleted and made anew, with nobody in it.
    pub fn recreate_space(&self) {
        let mut pds = self.pds.state.write().unwrap();
        pds.writers.clear();
        pds.repos.clear();
        pds.space_rev = None;
    }

    pub fn config(&self, more: &[&str]) -> HostConfig {
        let path = |part: &str| format!("{}/{part}", self.url);
        let database = self.dir.path().join("daemon.sqlite");
        let (plc, appview, app) = (path("plc"), path("appview"), path("app"));
        let relay = path("relay");
        let arguments = [
            "rsky-daemon",
            "--space-source",
            "appview",
            "--service-did",
            DAEMON,
            "--signing-key",
            KEY,
            "--spaces-did",
            APPVIEW,
            "--auth-key",
            APP_KEY,
            "--permissive-network",
            "--plc-url",
            &plc,
            "--spaces-url",
            &appview,
            "--auth-url",
            &app,
            "--relay-url",
            &relay,
            "--db-path",
            database.to_str().unwrap(),
        ];
        HostConfig::parse_from([&arguments, more].concat())
    }

    pub async fn host(&self, more: &[&str]) -> Arc<Host> {
        let config = self.config(more);
        Host::open(config, self.clock.clone()).await.unwrap()
    }

    /// A daemon that authorities can reach at the URL returned.
    pub async fn reachable_host(&self, more: &[&str]) -> (Arc<Host>, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let host = self
            .host(&[&["--notify-endpoint", url.as_str()], more].concat())
            .await;
        let router = host.router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        (host, url)
    }

    pub fn advance(&self, seconds: i64) {
        self.clock.advance(Duration::seconds(seconds));
    }

    /// Publish what `change` does to a repo as revision `number`.
    pub fn write<T>(
        &self,
        did: &str,
        number: usize,
        change: impl FnOnce(&mut RepoData, &str) -> T,
    ) -> T {
        let mut repos = self.repos.lock().unwrap();
        let repo = repos.get_mut(did).unwrap();
        let done = change(repo, &rev(number));
        self.pds.add_writer(did, repo.clone(), &rev(number));
        done
    }

    /// The repo of `did` is lost, and the next write to it begins another.
    pub fn start_over(&self, did: &str) {
        let mut repos = self.repos.lock().unwrap();
        let repo = repos.get_mut(did).unwrap();
        let kem_secret = repo.kem_secret.clone();
        *repo = RepoData::new(&rev(0));
        repo.kem_secret = kem_secret;
    }

    /// Have `did` hosted by `pds` from now on, with nothing carried over.
    pub fn move_account(&self, did: &str, pds: &MockPds) {
        let url = pds.url.as_str().trim_end_matches('/');
        let documents = &mut self.services().documents;
        documents.get_mut(did).unwrap()["service"][0]["serviceEndpoint"] = url.into();
    }

    pub fn post(&self, did: &str, number: usize, rkey: &str, text: &str) -> String {
        let record =
            json!({ "$type": POST, "text": text, "createdAt": "2026-12-16T00:00:00.000Z" });
        self.write(did, number, |repo, rev| {
            repo.put_record(rev, POST, rkey, &record)
        })
    }

    pub fn fault(&self, change: impl FnOnce(&mut FaultConfig)) {
        change(&mut self.pds.state.write().unwrap().faults);
    }

    pub fn database(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.path().join("daemon.sqlite")).unwrap()
    }

    pub fn count(&self, query: &str) -> i64 {
        self.database()
            .query_row(query, [], |row| row.get(0))
            .unwrap()
    }
}

pub fn page(spaces: &[&str], cursor: Option<&str>) -> Value {
    let spaces: Vec<Value> = spaces.iter().map(|s| json!({ "space": s })).collect();
    json!({ "spaces": spaces, "cursor": cursor })
}

/// List the spaces and sync those due.
pub async fn catch_up(host: &Arc<Host>) -> usize {
    host.discover().await.unwrap();
    host.sync_due().await.unwrap()
}
