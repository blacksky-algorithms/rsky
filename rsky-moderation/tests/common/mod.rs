#![allow(dead_code)]
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    reason = "integration test oracle container and fake upstream harness"
)]

#[cfg(feature = "cli")]
pub mod pds_harness;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

pub const PINNED_OZONE_IMAGE: &str =
    "ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4";

pub fn oracle_image() -> String {
    std::env::var("RSKY_MOD_ORACLE_IMAGE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| PINNED_OZONE_IMAGE.to_owned())
}
pub const TEST_SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

pub fn upstream_bind_addr() -> String {
    std::env::var("RSKY_MOD_ORACLE_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:0".to_owned())
}

pub fn test_public_key_multibase() -> String {
    let sk = rsky_common::sign::secret_key_from_hex(TEST_SK_HEX).expect("test sk");
    let pk = rsky_common::sign::public_key_from_secret(&sk);
    let did_key = rsky_crypto::did::format_did_key(
        rsky_crypto::constants::SECP256K1_JWT_ALG.to_owned(),
        pk.serialize_uncompressed().to_vec(),
    )
    .expect("test did:key");
    did_key
        .strip_prefix("did:key:")
        .expect("did:key prefix")
        .to_owned()
}

#[derive(Clone, Default)]
pub struct FakeUpstreamState {
    pub pds_update_calls: Arc<Mutex<Vec<Value>>>,
    pub pds_fail_next_updates: Arc<AtomicUsize>,
    pub pds_base_url: Arc<Mutex<String>>,
    pub labeler_base_url: Arc<Mutex<String>>,
    pub records: Arc<Mutex<HashMap<String, Value>>>,
}

pub struct FakeUpstreams {
    pub addr: SocketAddr,
    pub state: FakeUpstreamState,
    _handle: tokio::task::JoinHandle<()>,
}

impl FakeUpstreams {
    pub async fn start() -> Self {
        let state = FakeUpstreamState::default();
        let listener = TcpListener::bind(upstream_bind_addr())
            .await
            .expect("bind fake upstreams");
        let addr = listener.local_addr().expect("local addr");
        let base = format!("http://127.0.0.1:{}", addr.port());
        if let Ok(mut guard) = state.pds_base_url.lock() {
            *guard = base.clone();
        }
        if let Ok(mut guard) = state.labeler_base_url.lock() {
            *guard = base;
        }

        let app = Router::new()
            // Fake PLC
            .route("/{did}", get(fake_plc_doc))
            .route("/{did}/log/audit", get(fake_plc_audit))
            // Fake PDS
            .route(
                "/xrpc/com.atproto.admin.getAccountInfo",
                get(fake_pds_account_info),
            )
            .route(
                "/xrpc/com.atproto.admin.updateSubjectStatus",
                post(fake_pds_update_subject_status),
            )
            .route(
                "/xrpc/com.atproto.admin.sendEmail",
                post(fake_pds_send_email),
            )
            .route("/xrpc/com.atproto.repo.getRecord", get(fake_pds_get_record))
            // Fake AppView
            .route(
                "/xrpc/app.bsky.actor.getProfiles",
                get(fake_appview_profiles),
            )
            .route(
                "/xrpc/app.bsky.feed.getAuthorFeed",
                get(fake_appview_author_feed),
            )
            .route("/xrpc/app.bsky.feed.getPosts", get(fake_appview_posts))
            .with_state(state.clone());

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            addr,
            state,
            _handle: handle,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

async fn fake_plc_doc(
    State(state): State<FakeUpstreamState>,
    Path(did): Path<String>,
) -> Json<Value> {
    let pds_url = state
        .pds_base_url
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let labeler_url = state
        .labeler_base_url
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    Json(json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
            "https://w3id.org/security/suites/secp256k1-2019/v1"
        ],
        "id": did,
        "alsoKnownAs": [format!("at://{}.test", did.replace(':', "-"))],
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": test_public_key_multibase()
        }],
        "service": [
            {
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds_url
            },
            {
                "id": "#atproto_labeler",
                "type": "AtprotoLabeler",
                "serviceEndpoint": labeler_url
            }
        ]
    }))
}

async fn fake_plc_audit() -> Json<Value> {
    Json(json!([]))
}

async fn fake_pds_account_info(Query(params): Query<HashMap<String, String>>) -> Json<Value> {
    let did = params
        .get("did")
        .cloned()
        .unwrap_or_else(|| "did:plc:unknown".to_owned());
    Json(json!({
        "did": did,
        "handle": "synthetic.test",
        "email": "synthetic@example.test",
        "indexedAt": "2026-12-17T00:00:00.000Z"
    }))
}

async fn fake_pds_update_subject_status(
    State(state): State<FakeUpstreamState>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let remaining = state.pds_fail_next_updates.load(Ordering::SeqCst);
    if remaining > 0 {
        state.pds_fail_next_updates.fetch_sub(1, Ordering::SeqCst);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "InternalServerError", "message": "injected fault" })),
        );
    }
    if let Ok(mut calls) = state.pds_update_calls.lock() {
        calls.push(body.clone());
    }
    (StatusCode::OK, Json(body))
}

async fn fake_pds_send_email() -> Json<Value> {
    Json(json!({ "sent": true }))
}

async fn fake_pds_get_record(
    State(state): State<FakeUpstreamState>,
    Query(params): Query<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let repo = params.get("repo").cloned().unwrap_or_default();
    let collection = params.get("collection").cloned().unwrap_or_default();
    let rkey = params.get("rkey").cloned().unwrap_or_default();
    let uri = format!("at://{repo}/{collection}/{rkey}");
    if let Ok(records) = state.records.lock() {
        if let Some(val) = records.get(&uri) {
            return (StatusCode::OK, Json(val.clone()));
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "uri": uri,
            "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            "value": {
                "$type": collection,
                "text": "synthetic record",
                "createdAt": "2026-12-17T00:00:00.000Z"
            }
        })),
    )
}

async fn fake_appview_profiles(Query(params): Query<HashMap<String, String>>) -> Json<Value> {
    let actor = params
        .get("actors")
        .cloned()
        .unwrap_or_else(|| "did:plc:synthsubject000000000001".to_owned());
    Json(json!({
        "profiles": [{
            "did": actor,
            "handle": "synthetic.test",
            "displayName": "Synthetic User"
        }]
    }))
}

async fn fake_appview_author_feed() -> Json<Value> {
    Json(json!({ "feed": [] }))
}

async fn fake_appview_posts() -> Json<Value> {
    Json(json!({ "posts": [] }))
}

pub struct OracleContainerHarness {
    pub network: String,
    pub pg_container: String,
    pub ozone_container: String,
    pub ozone_url: String,
    pub pg_url: String,
}

static HARNESS_COUNTER: AtomicUsize = AtomicUsize::new(0);

impl OracleContainerHarness {
    pub fn start(upstream_port: u16) -> Self {
        let seq = HARNESS_COUNTER.fetch_add(1, Ordering::SeqCst);
        let suffix = format!(
            "{}-{}-{}",
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        let network = format!("rsky-mod-ora-net-{suffix}");
        let pg_container = format!("rsky-mod-ora-pg-{suffix}");
        let ozone_container = format!("rsky-mod-ora-oz-{suffix}");
        let pg_port = 16000 + ((std::process::id() as usize + seq * 17) % 1000) as u16;
        let oz_port = 17000 + ((std::process::id() as usize + seq * 17) % 1000) as u16;

        let status = Command::new("docker")
            .args(["network", "create", &network])
            .status()
            .expect("docker network create");
        assert!(status.success(), "docker network create failed");

        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &pg_container,
                "--network",
                &network,
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PASSWORD=postgres",
                "-e",
                "POSTGRES_DB=ozone",
                "-p",
                &format!("127.0.0.1:{pg_port}:5432"),
                "postgres:16",
            ])
            .status()
            .expect("docker run postgres");
        assert!(status.success(), "docker run postgres failed");

        for _ in 0..40 {
            let ready = Command::new("docker")
                .args([
                    "exec",
                    &pg_container,
                    "pg_isready",
                    "-U",
                    "postgres",
                    "-d",
                    "ozone",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ready {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        let oracle_img = oracle_image();
        let upstream_docker_url = format!("http://host.docker.internal:{upstream_port}");
        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &ozone_container,
                "--network",
                &network,
                "--add-host",
                "host.docker.internal:host-gateway",
                "-p",
                &format!("127.0.0.1:{oz_port}:3000"),
                "-e",
                "OZONE_PORT=3000",
                "-e",
                &format!("OZONE_PUBLIC_URL=http://localhost:{oz_port}"),
                "-e",
                "OZONE_SERVER_DID=did:plc:synthlabeler000000000001",
                "-e",
                "OZONE_SIGNING_KEY_HEX=1111111111111111111111111111111111111111111111111111111111111111",
                "-e",
                "OZONE_ADMIN_DIDS=did:plc:synthlabeler000000000001",
                "-e",
                "OZONE_ADMIN_PASSWORD=synthetic-admin-password",
                "-e",
                &format!("OZONE_DB_POSTGRES_URL=postgres://postgres:postgres@{pg_container}:5432/ozone"),
                "-e",
                "OZONE_DB_MIGRATE=1",
                "-e",
                "OZONE_DEV_MODE=true",
                "-e",
                &format!("OZONE_DID_PLC_URL={upstream_docker_url}"),
                "-e",
                &format!("OZONE_APPVIEW_URL={upstream_docker_url}"),
                "-e",
                "OZONE_APPVIEW_DID=did:web:appview.test",
                "-e",
                "OZONE_APPVIEW_PUSH_EVENTS=true",
                "-e",
                &format!("OZONE_PDS_URL={upstream_docker_url}"),
                "-e",
                "OZONE_PDS_DID=did:web:pds.test",
                &oracle_img,
            ])
            .status()
            .expect("docker run ozone");
        assert!(status.success(), "docker run ozone failed");

        Self {
            network,
            pg_container,
            ozone_container,
            ozone_url: format!("http://127.0.0.1:{oz_port}"),
            pg_url: format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/ozone"),
        }
    }
}

impl Drop for OracleContainerHarness {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.ozone_container, &self.pg_container])
            .output();
        let _ = Command::new("docker")
            .args(["network", "rm", &self.network])
            .output();
    }
}
