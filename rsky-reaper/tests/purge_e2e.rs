//! A purge, end to end, against a real `rsky-pds`.
//!
//! Everything else in this crate is checked against a mock. This checks the
//! part a mock cannot: that the requests are shaped the way a PDS actually
//! wants them, that the errors come back with the names the classification
//! expects, and that after the pass the records are genuinely gone from the
//! repo rather than merely reported as deleted.
//!
//! # Running it
//!
//! ```text
//! cargo build -p rsky-pds
//! RSKY_PDS_BIN=target/debug/rsky-pds \
//!   cargo test -p rsky-reaper --test purge_e2e -- --ignored --nocapture
//! ```
//!
//! `#[ignore]`d so an ordinary `cargo test` needs no PDS binary, no spare
//! port and no minute of wall clock. It is not wired into CI: the workflow's
//! longest jobs are already its critical path, and a test that needs
//! `rsky-pds` built would put this crate behind that build.
//!
//! # What it does not cover
//!
//! The OAuth enrolment. Completing one needs a human at a browser by design,
//! and simulating a consent screen would be testing the authorization server
//! rather than this service; that half runs against a mock authorization
//! server in `http.rs`. Here the session is an ordinary account session,
//! which the space surface accepts, so what is exercised is every call the
//! runner makes and the shapes they are made in.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::extract::{Path as AxumPath, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use rsky_reaper::runner::Runner;
use rsky_reaper::schedule::Margin;
use rsky_reaper::scope::SpaceSource;
use rsky_reaper::space::SpaceClient;
use rsky_reaper::store::SqliteStore;
use rsky_reaper::xrpc::{Failure, Method, Transport, XrpcRequest, XrpcResponse};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ADMIN_PASS: &str = "admin-pass-for-the-e2e";
const SPACE_TYPE: &str = "community.blacksky.status";
const TEXT: &str = "community.blacksky.status.text";
const PURGE: &str = "community.blacksky.purge.record";

/// Sends as an ordinary account session.
struct SessionTransport {
    http: reqwest::Client,
    jwt: String,
}

#[async_trait]
impl Transport for SessionTransport {
    async fn send(&self, pds: &str, request: XrpcRequest) -> Result<XrpcResponse, Failure> {
        let mut url = format!("{}/xrpc/{}", pds.trim_end_matches('/'), request.nsid);
        for (n, (key, value)) in request.query.iter().enumerate() {
            url.push(if n == 0 { '?' } else { '&' });
            url.push_str(&urlencoding(key));
            url.push('=');
            url.push_str(&urlencoding(value));
        }
        let mut builder = match request.method {
            Method::Get => self.http.get(&url),
            Method::Post => self.http.post(&url),
        }
        .bearer_auth(&self.jwt);
        if let Some(body) = request.body {
            builder = builder
                .header("content-type", "application/json")
                .body(body);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| Failure::transport(error.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .map_err(|error| Failure::transport(error.to_string()))?
            .to_vec();
        Ok(XrpcResponse {
            status,
            body,
            retry_after: None,
        })
    }
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Clone, Default)]
struct Plc(Arc<Mutex<HashMap<String, Value>>>);

async fn plc_get(
    State(plc): State<Plc>,
    AxumPath(did): AxumPath<String>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    plc.0
        .lock()
        .expect("lock")
        .get(&did)
        .cloned()
        .map(Json)
        .ok_or(axum::http::StatusCode::NOT_FOUND)
}

async fn plc_post(
    State(plc): State<Plc>,
    AxumPath(did): AxumPath<String>,
    Json(op): Json<Value>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let key = op
        .pointer("/verificationMethods/atproto")
        .and_then(Value::as_str)
        .ok_or(axum::http::StatusCode::BAD_REQUEST)?;
    let endpoint = op
        .pointer("/services/atproto_pds/endpoint")
        .and_then(Value::as_str)
        .ok_or(axum::http::StatusCode::BAD_REQUEST)?;
    plc.0.lock().expect("lock").insert(
        did.clone(),
        json!({
            "id": did,
            "alsoKnownAs": [format!("at://{did}.test")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": key.strip_prefix("did:key:").unwrap_or(key),
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": endpoint,
            }],
        }),
    );
    Ok(Json(json!({})))
}

async fn start_plc() -> Result<u16> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let app = Router::new()
        .route("/:did", get(plc_get).post(plc_post))
        .with_state(Plc::default());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(port)
}

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Where the PDS binary is.
///
/// `RSKY_PDS_BIN` wins, and a relative value is resolved against the workspace
/// root rather than against this crate -- a test's working directory is its
/// own package, which is not where anybody types `cargo build`.
fn pds_binary() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?;
    let named = std::env::var("RSKY_PDS_BIN").ok().map(PathBuf::from);
    let candidates = named
        .iter()
        .flat_map(|path| [path.clone(), root.join(path)])
        .chain(
            ["debug", "release"]
                .iter()
                .map(|profile| root.join("target").join(profile).join("rsky-pds")),
        );
    candidates.into_iter().find(|candidate| candidate.exists())
}

fn spawn_pds(bin: &Path, dir: &Path, port: u16, plc_url: &str) -> Result<ChildGuard> {
    std::fs::create_dir_all(dir.join("blobs"))?;
    std::fs::create_dir_all(dir.join("actors"))?;
    std::fs::create_dir_all(dir.join("rsky/locks"))?;
    let mut command = Command::new(bin);
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("ROCKET_ADDRESS", "127.0.0.1")
        .env("ROCKET_PORT", port.to_string())
        .env("ROCKET_LOG_LEVEL", "critical")
        .env("PDS_HOSTNAME", "localhost")
        .env("PDS_PORT", port.to_string())
        .env("PDS_SERVICE_DID", "did:web:localho.st")
        .env("PDS_SERVICE_HANDLE_DOMAINS", ".test")
        .env("PDS_ADMIN_PASS", ADMIN_PASS)
        .env("PDS_DID_PLC_URL", plc_url)
        .env("PDS_MAILGUN_API_KEY", "")
        .env("PDS_EMAIL_SMTP_URL", "")
        .env("PDS_BSKY_APP_VIEW_URL", plc_url)
        .env("PDS_BSKY_APP_VIEW_DID", "did:web:appview.invalid")
        .env(
            "PDS_JWT_KEY_K256_PRIVATE_KEY_HEX",
            "9d5907143471e8f0e8df0f8b9512a8c5377878ee767f18fcf961055ecfc071cd",
        )
        .env(
            "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX",
            "6a5e8b2ffbf2d9c9e7c5a2c62f0f19c4ac0a9da1a2a3e9d2f0a4a4a6a5b4c3d2",
        )
        .env(
            "PDS_REPO_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            "71cfcf4882a6cff494c3d0affadd3858eb3a5838e7b5e15170e696a590a4fa01",
        )
        .env("PDS_BLOBSTORE_DISK_LOCATION", dir.join("blobs"))
        .env("PDS_ACTOR_STORE_DIRECTORY", dir.join("actors"))
        .env("PDS_ACCOUNT_DB_LOCATION", dir.join("account.sqlite"))
        .env("PDS_SEQUENCER_DB_LOCATION", dir.join("sequencer.sqlite"))
        .env("PDS_DID_CACHE_DB_LOCATION", dir.join("did_cache.sqlite"))
        .env("PDS_LIFECYCLE_DB", dir.join("rsky/lifecycle.sqlite"))
        .env("PDS_LOCK_DIR", dir.join("rsky/locks"))
        .env(
            "PDS_BLOB_ATTEMPTS_DB",
            dir.join("rsky/blob-attempts.sqlite"),
        )
        .env(
            "PDS_BLOB_GENERATIONS_DB",
            dir.join("rsky/blob-generations.sqlite"),
        )
        .env("PDS_REPAIR_DB", dir.join("rsky/repair.sqlite"));
    match std::env::var("RSKY_REAPER_E2E_PDS_LOG") {
        // Somewhere to look when the PDS refuses something and the refusal is
        // a 500 with no detail of its own.
        Ok(path) => {
            let log = std::fs::File::create(&path)?;
            command
                .env("ROCKET_LOG_LEVEL", "normal")
                .env("RUST_LOG", "info")
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log));
        }
        Err(_) => {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    Ok(ChildGuard(command.spawn().context("spawn rsky-pds")?))
}

async fn wait_for(http: &reqwest::Client, pds: &str) -> Result<()> {
    for _ in 0..200 {
        if let Ok(response) = http.get(format!("{pds}/xrpc/_health")).send().await {
            if response.status().is_success() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("the PDS never became healthy at {pds}")
}

async fn post(http: &reqwest::Client, url: String, jwt: &str, body: Value) -> Result<Value> {
    let response = http.post(&url).bearer_auth(jwt).json(&body).send().await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("{url} failed: {status} {text}");
    }
    Ok(serde_json::from_str(&text).unwrap_or(json!({})))
}

/// An account, a space, a status and an instruction to delete it — then one
/// pass, and the repo checked for what is left.
#[tokio::test]
#[ignore = "needs a built rsky-pds; see the module docs"]
async fn a_due_purge_record_deletes_its_subject_on_a_real_pds() -> Result<()> {
    let Some(bin) = pds_binary() else {
        bail!("no rsky-pds binary; build one or set RSKY_PDS_BIN");
    };
    let dir = tempfile::tempdir()?;
    let plc = format!("http://127.0.0.1:{}", start_plc().await?);
    let port = free_port()?;
    let pds = format!("http://127.0.0.1:{port}");
    let _child = spawn_pds(&bin, dir.path(), port, &plc)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    wait_for(&http, &pds).await?;

    // An account.
    let basic = format!(
        "Basic {}",
        base64_standard(format!("admin:{ADMIN_PASS}").as_bytes())
    );
    let invite: Value = http
        .post(format!("{pds}/xrpc/com.atproto.server.createInviteCode"))
        .header("Authorization", &basic)
        .json(&json!({ "useCount": 1 }))
        .send()
        .await?
        .json()
        .await?;
    let code = invite["code"]
        .as_str()
        .ok_or_else(|| anyhow!("no invite"))?;
    let account: Value = http
        .post(format!("{pds}/xrpc/com.atproto.server.createAccount"))
        .json(&json!({
            "email": "alice@example.test",
            "handle": "alice.test",
            "password": "a-password-for-the-e2e",
            "inviteCode": code,
        }))
        .send()
        .await?
        .json()
        .await?;
    let did = account["did"]
        .as_str()
        .ok_or_else(|| anyhow!("no did: {account}"))?
        .to_string();
    let jwt = account["accessJwt"]
        .as_str()
        .ok_or_else(|| anyhow!("no accessJwt"))?
        .to_string();

    // A space of her own.
    let created = post(
        &http,
        format!("{pds}/xrpc/com.atproto.space.createSpace"),
        &jwt,
        json!({
            "spaceType": SPACE_TYPE,
            "skey": "close-friends",
            "policy": { "$type": "com.atproto.personalspace.policy" },
        }),
    )
    .await?;
    let space = created["space"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("at:space/{did}/{SPACE_TYPE}/close-friends"));

    // A status, and an instruction to delete it that is already due. A
    // `purgeAt` in the past is valid and means "as soon as you can".
    post(
        &http,
        format!("{pds}/xrpc/com.atproto.space.applyWrites"),
        &jwt,
        json!({
            "space": space,
            "repo": did,
            "writes": [
                {
                    "$type": "com.atproto.space.applyWrites#create",
                    "collection": TEXT,
                    "rkey": "self",
                    "value": {
                        "$type": TEXT,
                        "text": "I'm a Revolver in Gastown. Call me: 604-555-1234",
                        "createdAt": "2026-12-24T12:00:00.000Z",
                    },
                },
                {
                    "$type": "com.atproto.space.applyWrites#create",
                    "collection": PURGE,
                    "value": {
                        "$type": PURGE,
                        "collection": TEXT,
                        "rkey": "self",
                        "purgeAt": "2026-12-24T12:00:00.000Z",
                        "createdAt": "2026-12-24T12:00:00.000Z",
                    },
                },
            ],
        }),
    )
    .await?;

    let count = |collection: &'static str| {
        let http = http.clone();
        let pds = pds.clone();
        let space = space.clone();
        let did = did.clone();
        let jwt = jwt.clone();
        async move {
            let response: Value = http
                .get(format!("{pds}/xrpc/com.atproto.space.listRecords"))
                .bearer_auth(&jwt)
                .query(&[
                    ("space", space.as_str()),
                    ("repo", did.as_str()),
                    ("collection", collection),
                ])
                .send()
                .await?
                .json()
                .await?;
            Ok::<usize, anyhow::Error>(
                response["records"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or_default(),
            )
        }
    };
    assert_eq!(count(TEXT).await?, 1, "the status is there to begin with");
    assert_eq!(count(PURGE).await?, 1, "and so is the instruction");

    // One pass, as the service would make it.
    let runner = Runner::new(
        SpaceClient::new(SessionTransport {
            http: http.clone(),
            jwt: jwt.clone(),
        }),
        Margin::new(Duration::from_secs(1), Duration::from_secs(1))?,
        Duration::from_secs(3600),
    );
    let store = SqliteStore::in_memory()?;
    let report = runner
        .pass(
            &store,
            &did,
            &pds,
            &[SpaceSource::List {
                space_type: Some(SPACE_TYPE.to_string()),
                authority: None,
            }],
            Utc::now(),
        )
        .await
        .map_err(|failure| anyhow!("the pass failed: {failure}"))?;

    assert_eq!(report.spaces, 1, "the space was found by listing");
    assert_eq!(report.unusable, 0);
    assert!(report.retryable.is_empty(), "{:?}", report.retryable);
    assert_eq!(report.abandoned, 0);
    assert_eq!(
        report.deleted_records, 2,
        "the subject and the instruction, in one commit"
    );

    // The part a mock cannot check: they are gone from the repo.
    assert_eq!(count(TEXT).await?, 0, "the status is gone");
    assert_eq!(count(PURGE).await?, 0, "and so is the instruction");
    assert_eq!(report.next_due, None, "and nothing is left scheduled");

    // A second pass has nothing to do and says so, rather than retrying a
    // delete of something already absent.
    let again = runner
        .pass(
            &store,
            &did,
            &pds,
            &[SpaceSource::List {
                space_type: Some(SPACE_TYPE.to_string()),
                authority: None,
            }],
            Utc::now(),
        )
        .await
        .map_err(|failure| anyhow!("the second pass failed: {failure}"))?;
    assert_eq!(again.deleted_records, 0);
    assert!(again.retryable.is_empty());

    Ok(())
}

fn base64_standard(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
