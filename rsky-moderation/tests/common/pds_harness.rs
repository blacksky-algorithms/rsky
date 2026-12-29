#![allow(dead_code)]
#![expect(
    clippy::disallowed_methods,
    reason = "integration test rsky-pds and fake PLC harness"
)]

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use deadpool_postgres::{Config, Pool, Runtime};
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;
use tokio_postgres::NoTls;

pub const PDS_ADMIN_PASS: &str = "rsky-mod-e2e-pds-admin-pass";
pub const EXPECTED_PLC_PDS_ENDPOINT: &str = "https://localhost";

pub fn db_test_lock() -> Arc<AsyncMutex<()>> {
    static LOCK: OnceLock<Arc<AsyncMutex<()>>> = OnceLock::new();
    Arc::clone(LOCK.get_or_init(|| Arc::new(AsyncMutex::new(()))))
}

pub struct ChildGuard {
    pub child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn create(prefix: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| anyhow!("clock error: {e}"))?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &FsPath {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn free_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

pub fn find_workspace_binary(env_var: &str, bin_name: &str) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var(env_var) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .ok_or_else(|| anyhow!("workspace root not found"))?;
    for profile in ["debug", "release"] {
        let candidate = workspace_root.join("target").join(profile).join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!("binary `{bin_name}` not found (set {env_var} or build with `cargo build -p {bin_name}`)")
}

#[derive(Clone, Default)]
pub struct FakePlcState {
    docs: Arc<Mutex<HashMap<String, Value>>>,
}

impl FakePlcState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_doc(&self, did: &str, did_key: &str, pds_endpoint: &str) {
        let multibase = did_key.strip_prefix("did:key:").unwrap_or(did_key);
        let doc = json!({
            "id": did,
            "alsoKnownAs": [format!("at://{did}.test")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase,
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds_endpoint,
            }],
        });
        if let Ok(mut guard) = self.docs.lock() {
            guard.insert(did.to_owned(), doc);
        }
    }

    pub fn did_key_for(&self, did: &str) -> Result<String, ServiceJwtError> {
        let guard = self
            .docs
            .lock()
            .map_err(|_| ServiceJwtError::KeyResolution("fake PLC lock poisoned".to_owned()))?;
        let doc = guard
            .get(did)
            .ok_or_else(|| ServiceJwtError::KeyResolution(format!("unknown DID: {did}")))?;
        let multibase = doc
            .pointer("/verificationMethod/0/publicKeyMultibase")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                ServiceJwtError::KeyResolution(format!("missing publicKeyMultibase for {did}"))
            })?;
        Ok(format!("did:key:{multibase}"))
    }

    pub fn verify_registered_did_key(
        &self,
        did: &str,
        expected_pds_endpoint: &str,
    ) -> Result<String> {
        let guard = self
            .docs
            .lock()
            .map_err(|_| anyhow!("fake PLC lock poisoned"))?;
        let doc = guard
            .get(did)
            .ok_or_else(|| anyhow!("DID {did} not registered in fake PLC"))?;
        let endpoint = doc
            .pointer("/service/0/serviceEndpoint")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing #atproto_pds serviceEndpoint for {did}"))?;
        if endpoint != expected_pds_endpoint {
            bail!(
                "unexpected #atproto_pds endpoint for {did}: got {endpoint}, expected {expected_pds_endpoint}"
            );
        }
        let multibase = doc
            .pointer("/verificationMethod/0/publicKeyMultibase")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow!("missing #atproto publicKeyMultibase for {did}"))?;
        Ok(format!("did:key:{multibase}"))
    }
}

#[async_trait]
impl SigningKeyResolver for FakePlcState {
    async fn resolve_signing_key(
        &self,
        iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        let did = iss.split_once('#').map_or(iss, |(d, _)| d);
        self.did_key_for(did)
    }
}

pub async fn plc_get_did(
    State(state): State<FakePlcState>,
    Path(did): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    let guard = state
        .docs
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    guard
        .get(&did)
        .cloned()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

pub async fn plc_post_op(
    State(state): State<FakePlcState>,
    Path(did): Path<String>,
    Json(op): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let atproto_key = op
        .pointer("/verificationMethods/atproto")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let endpoint = op
        .pointer("/services/atproto_pds/endpoint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?;
    state.register_doc(&did, atproto_key, endpoint);
    Ok(Json(json!({})))
}

pub async fn start_fake_plc(state: FakePlcState) -> Result<u16> {
    let app = Router::new()
        .route("/{did}", get(plc_get_did).post(plc_post_op))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(port)
}

pub async fn wait_for_health(http: &reqwest::Client, base_url: &str, name: &str) -> Result<()> {
    let url = format!("{base_url}/xrpc/_health");
    for _ in 0..160 {
        if let Ok(resp) = http.get(&url).send().await {
            if resp.status().is_success() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("{name} did not become healthy at {url}")
}

pub fn spawn_pds(bin: &FsPath, dir: &FsPath, port: u16, plc_url: &str) -> Result<ChildGuard> {
    std::fs::create_dir_all(dir.join("blobs"))?;
    std::fs::create_dir_all(dir.join("actors"))?;
    std::fs::create_dir_all(dir.join("rsky/locks"))?;

    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("ROCKET_ADDRESS", "127.0.0.1")
        .env("ROCKET_PORT", port.to_string())
        .env("ROCKET_LOG_LEVEL", "critical")
        .env("PDS_HOSTNAME", "localhost")
        .env("PDS_PORT", port.to_string())
        .env("PDS_SERVICE_DID", "did:web:localho.st")
        .env("PDS_SERVICE_HANDLE_DOMAINS", ".test")
        .env("PDS_ADMIN_PASS", PDS_ADMIN_PASS)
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
        .env("PDS_REPAIR_DB", dir.join("rsky/repair.sqlite"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd.spawn().context("spawn rsky-pds")?;
    Ok(ChildGuard { child })
}

pub async fn create_pds_account(
    http: &reqwest::Client,
    pds_url: &str,
    prefix: &str,
) -> Result<(String, String)> {
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("admin:{PDS_ADMIN_PASS}"))
    );
    let invite_resp = http
        .post(format!(
            "{pds_url}/xrpc/com.atproto.server.createInviteCode"
        ))
        .header("Authorization", &basic)
        .json(&json!({ "useCount": 1 }))
        .send()
        .await?;
    if !invite_resp.status().is_success() {
        let body = invite_resp.text().await.unwrap_or_default();
        bail!("createInviteCode failed: {body}");
    }
    let invite_body: Value = invite_resp.json().await?;
    let invite_code = invite_body["code"]
        .as_str()
        .ok_or_else(|| anyhow!("missing invite code"))?;

    let create_resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.server.createAccount"))
        .json(&json!({
            "email": format!("{prefix}@example.test"),
            "handle": format!("{prefix}.test"),
            "password": "wire-e2e-password",
            "inviteCode": invite_code,
        }))
        .send()
        .await?;
    if !create_resp.status().is_success() {
        let body = create_resp.text().await.unwrap_or_default();
        bail!("createAccount for {prefix} failed: {body}");
    }
    let created: Value = create_resp.json().await?;
    let did = created["did"]
        .as_str()
        .ok_or_else(|| anyhow!("missing did in createAccount"))?
        .to_owned();
    let access_jwt = created["accessJwt"]
        .as_str()
        .ok_or_else(|| anyhow!("missing accessJwt in createAccount"))?
        .to_owned();
    Ok((did, access_jwt))
}

pub async fn mint_service_jwt(
    http: &reqwest::Client,
    pds_url: &str,
    access_jwt: &str,
    aud: &str,
    lxm: &str,
) -> Result<String> {
    let resp = http
        .get(format!("{pds_url}/xrpc/com.atproto.server.getServiceAuth"))
        .query(&[("aud", aud), ("lxm", lxm)])
        .header("Authorization", format!("Bearer {access_jwt}"))
        .send()
        .await?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!("getServiceAuth({lxm}) failed: {body}");
    }
    let body: Value = resp.json().await?;
    body["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing token in getServiceAuth response: {body}"))
}

pub fn pg_pool() -> Result<Pool> {
    let url = std::env::var("RSKY_MOD_TEST_DATABASE_URL")
        .context("RSKY_MOD_TEST_DATABASE_URL must be set")?;
    let mut cfg = Config::new();
    cfg.url = Some(url);
    Ok(cfg.create_pool(Some(Runtime::Tokio1), NoTls)?)
}
