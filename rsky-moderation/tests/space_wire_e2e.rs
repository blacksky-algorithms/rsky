#![cfg(feature = "cli")]

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use deadpool_postgres::{Config, Pool, Runtime};
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
use rsky_crypto::utils::encode_did_key;
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::space_remote::outbox_worker::OutboxWorkerConfig;
use rsky_moderation::space_remote::{
    ClientAttestation, CreateRecordOutput, LabelerCallError, LabelerXrpcClient,
    ReporterAccessChecker, SpaceCreateRecord, SpaceDeleteRecord, SpaceGetRecord, SpacesRuntime,
    SpacesRuntimeConfig,
};
use rsky_moderation::store::ozone_pg::OzonePgStore;
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::command::{CreateReportCmd, EmitEventCmd};
use rsky_moderation_core::space_sm::{
    deterministic_label_rkey, EVT_REVERSE_TAKEDOWN, EVT_TAKEDOWN, SPACE_LABEL_COLLECTION,
    TAKEDOWN_LABEL_VAL,
};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DelegatedServiceKind, Did, GrantSpec, ModError, ModSubject, Nsid,
    ReadDecision, SpaceReadFilter, SpaceRef, VerifiedCaller,
};
use rsky_oauth::jwk::{EcCurve, Jwk};
use rsky_oauth::jwt::{sign as sign_jwt, JwtClaims, JwtHeader};
use rsky_space::credential::{decode as decode_space_cred, verify_signature as verify_space_sig};
use rsky_space::space_id::SpaceId;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::NoTls;

const AUTHORITY_DID: &str = "did:plc:spaceauthwire00000000001";
const AUTHORITY_KEY_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PDS_ADMIN_PASS: &str = "wire-e2e-pds-admin-pass";
const DPOP_KEY_BYTES: [u8; 32] = [0x53u8; 32];

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| anyhow!("clock error: {e}"))?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &FsPath {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn free_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn find_workspace_binary(env_var: &str, bin_name: &str) -> Result<PathBuf> {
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
struct FakePlcState {
    docs: Arc<Mutex<HashMap<String, Value>>>,
}

impl FakePlcState {
    fn register_doc(&self, did: &str, did_key: &str, pds_url: &str, space_host_url: Option<&str>) {
        let multibase = did_key.strip_prefix("did:key:").unwrap_or(did_key);
        let mut services = vec![json!({
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds_url,
        })];
        if let Some(sh_url) = space_host_url {
            services.push(json!({
                "id": "#atproto_space_host",
                "type": "AtprotoSpaceHost",
                "serviceEndpoint": sh_url,
            }));
        }
        let doc = json!({
            "id": did,
            "alsoKnownAs": [format!("at://{did}.test")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase,
            }],
            "service": services,
        });
        if let Ok(mut guard) = self.docs.lock() {
            guard.insert(did.to_owned(), doc);
        }
    }
}

async fn plc_get_did(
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

async fn plc_post_op(
    State(state): State<FakePlcState>,
    Path(did): Path<String>,
    Json(op): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let atproto_key = op
        .pointer("/verificationMethods/atproto")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let pds_endpoint = op
        .pointer("/services/atproto_pds/endpoint")
        .and_then(Value::as_str)
        .unwrap_or("http://127.0.0.1:1");
    if !atproto_key.is_empty() {
        state.register_doc(&did, atproto_key, pds_endpoint, None);
    }
    Ok(Json(json!({})))
}

async fn start_fake_plc(state: FakePlcState) -> Result<u16> {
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

async fn wait_for_health(http: &reqwest::Client, base_url: &str, name: &str) -> Result<()> {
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

fn spawn_pds(bin: &FsPath, dir: &FsPath, port: u16, plc_url: &str) -> Result<ChildGuard> {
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

fn spawn_space_host(
    bin: &FsPath,
    dir: &FsPath,
    port: u16,
    plc_url: &str,
    members_csv: &str,
) -> Result<(ChildGuard, String)> {
    std::fs::create_dir_all(dir)?;
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .env("SPACEHOST_AUTHORITY_DID", AUTHORITY_DID)
        .env("SPACEHOST_SIGNING_KEY_HEX", AUTHORITY_KEY_HEX)
        .env("SPACEHOST_POLICY", "memberspace")
        .env("SPACEHOST_MEMBERS", members_csv)
        .env("SPACEHOST_DB_PATH", dir.join("space_host.db"))
        .env("SPACEHOST_PLC_URL", plc_url)
        .env("SPACEHOST_BIND", format!("127.0.0.1:{port}"))
        .env("SPACEHOST_PUBLIC_URL", format!("http://127.0.0.1:{port}"))
        .env("SPACEHOST_DEV_MODE", "true")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("spawn rsky-space-host")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("rsky-space-host stdout missing"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("rsky-space-host stderr missing"))?;

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let err_buf = Arc::new(Mutex::new(String::new()));
    let err_buf_clone = Arc::clone(&err_buf);
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if let Ok(mut buf) = err_buf_clone.lock() {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
    });
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if let Some(pos) = line.find("space=") {
                let tail = &line[pos + "space=".len()..];
                let uri = tail
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_owned();
                if !uri.is_empty() {
                    let _ = tx.send(uri);
                }
            }
        }
    });

    let space_alpha_uri = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(uri) => uri,
        Err(e) => {
            let err_text = err_buf.lock().map(|g| g.clone()).unwrap_or_default();
            bail!("read startup space URI from rsky-space-host failed ({e}); stderr: {err_text}");
        }
    };

    Ok((ChildGuard { child }, space_alpha_uri))
}

async fn create_pds_account(
    http: &reqwest::Client,
    pds_url: &str,
    prefix: &str,
) -> Result<(String, String)> {
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("admin:{PDS_ADMIN_PASS}"))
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

struct RealSpaceWireClient {
    http: reqwest::Client,
    pds_url: String,
    pds_public_url: String,
    space_host_url: String,
    authority_did_key: String,
    labeler_access_jwt: String,
    dpop_key: Jwk,
    proof_seq: AtomicU64,
    cached_cred: Mutex<Option<(String, u64)>>,
}

impl RealSpaceWireClient {
    fn new(
        http: reqwest::Client,
        pds_url: String,
        pds_public_url: String,
        space_host_url: String,
        authority_did_key: String,
        labeler_access_jwt: String,
    ) -> Result<Self> {
        let dpop_key = Jwk::from_private_key_bytes(EcCurve::P256, &DPOP_KEY_BYTES)
            .map_err(|e| anyhow!("dpop key init failed: {e}"))?;
        Ok(Self {
            http,
            pds_url,
            pds_public_url,
            space_host_url,
            authority_did_key,
            labeler_access_jwt,
            dpop_key,
            proof_seq: AtomicU64::new(1),
            cached_cred: Mutex::new(None),
        })
    }

    fn sign_dpop(&self, method: &str, htu: &str, access_token: Option<&str>) -> Result<String> {
        let mut header = JwtHeader::new("ES256");
        header.typ = Some("dpop+jwt".to_owned());
        header.jwk = Some(self.dpop_key.to_public());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| anyhow!("clock error: {e}"))?
            .as_secs();
        let seq = self.proof_seq.fetch_add(1, Ordering::Relaxed);
        let mut claims = JwtClaims {
            iat: Some(now),
            jti: Some(format!("wire-dpop-{seq}")),
            ..Default::default()
        };
        claims.extra.insert("htm".to_owned(), json!(method));
        claims.extra.insert("htu".to_owned(), json!(htu));
        if let Some(tok) = access_token {
            let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
            claims.extra.insert("ath".to_owned(), json!(ath));
        }
        sign_jwt(&header, &claims, &self.dpop_key)
            .map_err(|e| anyhow!("sign dpop proof failed: {e}"))
    }

    async fn fetch_and_verify_space_credential(
        &self,
        labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(guard) = self.cached_cred.lock() {
            if let Some((ref cred, exp)) = *guard {
                if now + 15 < exp {
                    return Ok(cred.clone());
                }
            }
        }

        let delegation = self.get_delegation_token(labeler_did, space).await?;
        let space_id = SpaceId::parse(&space.to_string())
            .map_err(|e| LabelerCallError::Permanent(format!("invalid space ref: {e}")))?;
        let alpha_space_uri = space_id.uri();
        let path = "/xrpc/com.atproto.space.getSpaceCredential";
        let htu = format!("{}{path}", self.space_host_url);
        let proof = self
            .sign_dpop("POST", &htu, None)
            .map_err(|e| LabelerCallError::Permanent(e.to_string()))?;

        let resp = self
            .http
            .post(&htu)
            .header("Authorization", format!("Bearer {delegation}"))
            .header("DPoP", proof)
            .json(&json!({ "space": alpha_space_uri }))
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("space-host request failed: {e}")))?;

        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("bad space-host json: {e}")))?;
        if !status.is_success() {
            return Err(if status == StatusCode::FORBIDDEN {
                LabelerCallError::SpaceForbidden
            } else if status == StatusCode::UNAUTHORIZED {
                LabelerCallError::SessionInvalid
            } else {
                LabelerCallError::Permanent(format!("getSpaceCredential HTTP {status}: {body}"))
            });
        }

        let cred = body["credential"]
            .as_str()
            .ok_or_else(|| LabelerCallError::Permanent("missing credential field".to_owned()))?
            .to_owned();

        // Cryptographically verify the credential minted by rsky-space-host
        // using rsky_space::credential against the authority's did:key.
        let decoded = decode_space_cred(&cred)
            .map_err(|e| LabelerCallError::Permanent(format!("decode credential failed: {e}")))?;
        verify_space_sig(&decoded, &self.authority_did_key)
            .map_err(|e| LabelerCallError::Permanent(format!("verify credential failed: {e}")))?;

        if let Ok(mut guard) = self.cached_cred.lock() {
            *guard = Some((cred.clone(), decoded.claims.exp));
        }
        Ok(cred)
    }
}

#[async_trait]
impl LabelerXrpcClient for RealSpaceWireClient {
    async fn get_delegation_token(
        &self,
        _labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        let space_id = SpaceId::parse(&space.to_string())
            .map_err(|e| LabelerCallError::Permanent(format!("invalid space ref: {e}")))?;
        let resp = self
            .http
            .get(format!(
                "{}/xrpc/com.atproto.space.getDelegationToken",
                self.pds_url
            ))
            .query(&[("space", space_id.uri())])
            .header(
                "Authorization",
                format!("Bearer {}", self.labeler_access_jwt),
            )
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds delegation failed: {e}")))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("bad delegation json: {e}")))?;
        if !status.is_success() {
            return Err(LabelerCallError::SessionInvalid);
        }
        body["token"]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| LabelerCallError::Permanent("missing delegation token".to_owned()))
    }

    async fn get_client_attestation(
        &self,
        _aud: &str,
    ) -> Result<ClientAttestation, LabelerCallError> {
        Err(LabelerCallError::Permanent(
            "client attestation not required for open memberspace".to_owned(),
        ))
    }

    async fn space_create_record(
        &self,
        labeler_did: &Did,
        req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        let resp = self
            .http
            .post(format!(
                "{}/xrpc/com.atproto.space.createRecord",
                self.pds_url
            ))
            .header(
                "Authorization",
                format!("Bearer {}", self.labeler_access_jwt),
            )
            .json(&json!({
                "space": req.space,
                "repo": labeler_did.as_str(),
                "collection": req.collection,
                "rkey": req.rkey,
                "record": req.record,
            }))
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds createRecord failed: {e}")))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("bad createRecord json: {e}")))?;
        if !status.is_success() {
            let err_code = body["error"].as_str().unwrap_or_default();
            return Err(
                if err_code == "InvalidSwap" || status == StatusCode::CONFLICT {
                    LabelerCallError::AlreadyExists
                } else {
                    LabelerCallError::Permanent(format!("createRecord HTTP {status}: {body}"))
                },
            );
        }
        Ok(CreateRecordOutput {
            uri: body["uri"].as_str().unwrap_or_default().to_owned(),
            cid: body["cid"].as_str().unwrap_or_default().to_owned(),
        })
    }

    async fn space_delete_record(
        &self,
        labeler_did: &Did,
        req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        let resp = self
            .http
            .post(format!(
                "{}/xrpc/com.atproto.space.deleteRecord",
                self.pds_url
            ))
            .header(
                "Authorization",
                format!("Bearer {}", self.labeler_access_jwt),
            )
            .json(&json!({
                "space": req.space,
                "repo": labeler_did.as_str(),
                "collection": req.collection,
                "rkey": req.rkey,
            }))
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds deleteRecord failed: {e}")))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        Err(LabelerCallError::Permanent(format!(
            "deleteRecord HTTP {status}: {body}"
        )))
    }

    async fn space_get_record(
        &self,
        labeler_did: &Did,
        req: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError> {
        let space_ref = SpaceRef::parse(&req.space)
            .map_err(|e| LabelerCallError::Permanent(format!("invalid space ref: {e}")))?;
        let cred = self
            .fetch_and_verify_space_credential(labeler_did, &space_ref)
            .await?;
        let path = "/xrpc/com.atproto.space.getRecord";
        let htu = format!("{}{path}", self.pds_public_url);
        let proof = self
            .sign_dpop("GET", &htu, Some(&cred))
            .map_err(|e| LabelerCallError::Permanent(e.to_string()))?;

        let resp = self
            .http
            .get(format!("{}{path}", self.pds_url))
            .query(&[
                ("space", req.space.as_str()),
                ("repo", req.repo.as_str()),
                ("collection", req.collection.as_str()),
                ("rkey", req.rkey.as_str()),
            ])
            .header("Authorization", format!("DPoP {cred}"))
            .header("DPoP", proof)
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds getRecord failed: {e}")))?;

        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("bad getRecord json: {e}")))?;
        if status == StatusCode::NOT_FOUND
            || (status == StatusCode::BAD_REQUEST
                && body["error"].as_str() == Some("RecordNotFound"))
        {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(LabelerCallError::Permanent(format!(
                "getRecord HTTP {status}: {body}"
            )));
        }
        Ok(Some(body))
    }
}

struct AllowAllSpaceAuthorizer;

#[async_trait]
impl ModerationAuthorizer for AllowAllSpaceAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
        _event_type: Option<&str>,
    ) -> Result<AuthzDecision, ModError> {
        let actor_did = match caller {
            VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did.clone()),
            VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
            VerifiedCaller::LegacyBasicAdmin | VerifiedCaller::Public => None,
        };
        Ok(AuthzDecision::Allow(GrantSpec {
            actor_did,
            allowed_label_vals: None,
        }))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: false,
            space_access: SpaceReadFilter::None,
        })
    }
}

struct AllowMemberReporter {
    allowed_did: Did,
}

#[async_trait]
impl ReporterAccessChecker for AllowMemberReporter {
    async fn can_report(
        &self,
        reporter: &Did,
        _subject: &ModSubject,
        _is_appeal: bool,
    ) -> Result<bool, ModError> {
        Ok(reporter == &self.allowed_did)
    }
}

fn pg_pool() -> Result<Pool> {
    let url = std::env::var("RSKY_MOD_TEST_DATABASE_URL")
        .context("RSKY_MOD_TEST_DATABASE_URL must be set")?;
    let mut cfg = Config::new();
    cfg.url = Some(url);
    Ok(cfg.create_pool(Some(Runtime::Tokio1), NoTls)?)
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn pg_real_space_host_and_pds_wire_e2e() -> Result<()> {
    let pds_bin = find_workspace_binary("RSKY_PDS_BIN", "rsky-pds")?;
    let sh_bin = find_workspace_binary("RSKY_SPACE_HOST_BIN", "rsky-space-host")?;

    let tmp = TempDirGuard::create("rsky-mod-space-wire")?;
    let pds_port = free_port()?;
    let sh_port = free_port()?;
    let pds_url = format!("http://127.0.0.1:{pds_port}");
    let pds_public_url = format!("http://localhost:{pds_port}");
    let sh_url = format!("http://127.0.0.1:{sh_port}");

    let authority_sk = secret_key_from_hex(AUTHORITY_KEY_HEX)?;
    let authority_pk = public_key_from_secret(&authority_sk);
    let authority_did_key = encode_did_key(&authority_pk);

    let plc_state = FakePlcState::default();
    plc_state.register_doc(AUTHORITY_DID, &authority_did_key, &pds_url, Some(&sh_url));
    let plc_port = start_fake_plc(plc_state).await?;
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    let _pds_guard = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    wait_for_health(&http, &pds_url, "rsky-pds").await?;

    let (author_did_str, author_jwt) = create_pds_account(&http, &pds_url, "author").await?;
    let (labeler_did_str, labeler_jwt) = create_pds_account(&http, &pds_url, "labeler").await?;
    let labeler_did = Did::parse(labeler_did_str.clone())?;
    let reporter_did = Did::parse(author_did_str.clone())?;

    let members_csv = format!("{author_did_str},{labeler_did_str}");
    let (_sh_guard, space_alpha_uri) = spawn_space_host(
        &sh_bin,
        &tmp.path().join("space-host"),
        sh_port,
        &plc_url,
        &members_csv,
    )?;
    wait_for_health(&http, &sh_url, "rsky-space-host").await?;

    let space_id = SpaceId::parse(&space_alpha_uri)
        .map_err(|e| anyhow!("invalid space uri from rsky-space-host: {e}"))?;
    let space_ref =
        SpaceRef::parse(&space_id.space_ref()).map_err(|e| anyhow!("invalid space ref: {e}"))?;

    // 1. Author writes a real post into the permissioned space on rsky-pds.
    let post_rkey = "3kwirepost001";
    let post_resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.space.createRecord"))
        .header("Authorization", format!("Bearer {author_jwt}"))
        .json(&json!({
            "space": space_ref.to_string(),
            "repo": author_did_str,
            "collection": "app.bsky.feed.post",
            "rkey": post_rkey,
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "hello real permissioned space wire",
                "createdAt": "2026-12-18T12:00:00.000Z"
            }
        }))
        .send()
        .await?;
    if !post_resp.status().is_success() {
        let body = post_resp.text().await.unwrap_or_default();
        bail!("author space createRecord failed: {body}");
    }
    let post_body: Value = post_resp.json().await?;
    let post_cid = post_body["cid"]
        .as_str()
        .ok_or_else(|| anyhow!("missing cid in author post response"))?
        .to_owned();

    // 2. Wire real HTTP LabelerXrpcClient + SpacesRuntime + OzoneHost against Postgres.
    let wire_client = Arc::new(RealSpaceWireClient::new(
        http.clone(),
        pds_url.clone(),
        pds_public_url,
        sh_url,
        authority_did_key,
        labeler_jwt,
    )?);

    // 2a. Explicitly verify credential issuance & cryptographic verification against rsky-space-host.
    let cred = wire_client
        .fetch_and_verify_space_credential(&labeler_did, &space_ref)
        .await
        .map_err(|e| anyhow!("credential issuance failed: {e}"))?;
    let decoded_cred =
        decode_space_cred(&cred).map_err(|e| anyhow!("decode minted credential failed: {e}"))?;
    assert_eq!(decoded_cred.claims.iss, AUTHORITY_DID);
    assert_eq!(decoded_cred.claims.sub, space_alpha_uri);
    assert!(decoded_cred.claims.cnf.is_some());

    let pool = pg_pool()?;
    let ozone_store = Arc::new(OzonePgStore::new(pool.clone()));
    let clock: Arc<dyn rsky_moderation::clock::Clock> = Arc::new(SystemClock);

    let runtime = SpacesRuntime::build(SpacesRuntimeConfig {
        pool: pool.clone(),
        labeler_did: labeler_did.clone(),
        clock: Arc::clone(&clock),
        public_authorizer: Arc::new(OzoneMemberAuthorizer::with_store(Arc::clone(&ozone_store))),
        delegated_authorizer: Arc::new(AllowAllSpaceAuthorizer),
        peer_mod_policy: PeerModPolicy::default(),
        reporter_checker: Arc::new(AllowMemberReporter {
            allowed_did: reporter_did.clone(),
        }),
        labeler_client: wire_client.clone(),
        outbox_config: OutboxWorkerConfig {
            tenant_dids: Some(vec![labeler_did.to_string()]),
            ..OutboxWorkerConfig::default()
        },
    });

    let tenant = TenantConfig {
        labeler_did: labeler_did.clone(),
        public_url: "http://localhost".to_owned(),
        appview_url: None,
        appview_did: None,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens::default(),
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = OzoneHost::new(
        tenant,
        runtime.authorizer.clone(),
        clock,
        ModerationStorage::Postgres { ozone: ozone_store },
    )
    .with_space_report_gate(runtime.report_gate.clone());

    let subject_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/{post_rkey}");
    let subject = ModSubject::parse_record_uri(&subject_uri, Some(post_cid.clone()))?;
    let raw_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": subject_uri,
        "cid": post_cid,
    });

    // 3. SpaceReportGate hydrates the real space post from rsky-pds using the signed space credential.
    let reporter_caller = VerifiedCaller::ServiceAuth {
        did: reporter_did.clone(),
        lxm: Nsid::parse("com.atproto.moderation.createReport")?,
    };
    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: subject.clone(),
            raw_subject: raw_subject.clone(),
            reason_type: "com.atproto.moderation.defs#reasonSpam".to_owned(),
            reason: Some("wire e2e report".to_owned()),
        },
    )
    .await?;

    let pg = pool.get().await?;
    let hydrated_row = pg
        .query_one(
            "SELECT snapshot_json FROM rsky_mod.space_report \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?;
    let hydrated: Option<Value> = hydrated_row.get(0);
    let hydrated_val = hydrated.ok_or_else(|| anyhow!("expected snapshot_json"))?;
    assert_eq!(
        hydrated_val.pointer("/value/text").and_then(Value::as_str),
        Some("hello real permissioned space wire")
    );

    // 4. modEventTakedown -> SpaceLabelOutboxWorker -> real rsky-pds com.atproto.space.createRecord.
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: labeler_did.clone(),
    };
    host.emit_event(
        &mod_caller,
        EmitEventCmd {
            subject: subject.clone(),
            event: json!({
                "$type": EVT_TAKEDOWN,
                "comment": "wire e2e takedown"
            }),
            raw_subject: raw_subject.clone(),
            created_by: labeler_did.clone(),
            subject_blob_cids: Vec::new(),
        },
    )
    .await?;

    let drained = runtime.outbox_worker.drain_once().await?;
    assert_eq!(drained, 1, "expected 1 outbox create item drained");

    let outbox_status: String = pg
        .query_one(
            "SELECT status FROM rsky_mod.space_label_outbox \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?
        .get(0);
    assert_eq!(outbox_status, "delivered");

    // 5. Read the persisted com.atproto.label.record back from real rsky-pds and verify every field.
    let expected_rkey = deterministic_label_rkey(
        &space_ref.to_string(),
        &subject.canonical_key(),
        TAKEDOWN_LABEL_VAL,
    );
    let persisted = wire_client
        .space_get_record(
            &labeler_did,
            SpaceGetRecord {
                space: space_ref.to_string(),
                repo: labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: expected_rkey.clone(),
            },
        )
        .await
        .map_err(|e| anyhow!("read persisted label record failed: {e}"))?
        .ok_or_else(|| anyhow!("expected persisted label record on rsky-pds"))?;

    assert_eq!(
        persisted.pointer("/value/$type").and_then(Value::as_str),
        Some(SPACE_LABEL_COLLECTION)
    );
    assert_eq!(
        persisted.pointer("/value/val").and_then(Value::as_str),
        Some(TAKEDOWN_LABEL_VAL)
    );
    assert_eq!(
        persisted
            .pointer("/value/subject/uri")
            .and_then(Value::as_str),
        Some(subject_uri.as_str())
    );
    assert_eq!(
        persisted
            .pointer("/value/subject/cid")
            .and_then(Value::as_str),
        Some(post_cid.as_str())
    );

    // 6. modEventReverseTakedown -> SpaceLabelOutboxWorker -> real rsky-pds com.atproto.space.deleteRecord.
    host.emit_event(
        &mod_caller,
        EmitEventCmd {
            subject: subject.clone(),
            event: json!({
                "$type": EVT_REVERSE_TAKEDOWN,
                "comment": "wire e2e reverse takedown"
            }),
            raw_subject,
            created_by: labeler_did.clone(),
            subject_blob_cids: Vec::new(),
        },
    )
    .await?;

    let drained_rev = runtime.outbox_worker.drain_once().await?;
    assert_eq!(drained_rev, 1, "expected 1 outbox delete item drained");

    let rev_status: String = pg
        .query_one(
            "SELECT status FROM rsky_mod.space_label_outbox \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?
        .get(0);
    assert_eq!(rev_status, "delivered");

    // 7. Confirm the label record was deleted on rsky-pds at the identical rkey.
    let after_delete = wire_client
        .space_get_record(
            &labeler_did,
            SpaceGetRecord {
                space: space_ref.to_string(),
                repo: labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: expected_rkey,
            },
        )
        .await
        .map_err(|e| anyhow!("verify deleted label record failed: {e}"))?;
    assert!(
        after_delete.is_none(),
        "expected label record to be deleted on rsky-pds after reverseTakedown"
    );

    Ok(())
}
