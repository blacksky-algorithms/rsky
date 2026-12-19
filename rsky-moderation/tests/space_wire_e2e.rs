//! Wire-level end-to-end test for permissioned space moderation against a real
//! `rsky-pds` process acting as both repo host and space host.
//!
//! # Authorization Fidelity Ladder
//!
//! 1. **Full OAuth `space:` scopes** (proposal §OAuth-scopes: `getDelegationToken`
//!    requires a covering `read` grant) — highest fidelity, not yet exercised here
//!    because it requires an OAuth client/consent flow.
//! 2. **Dev-mode account sessions (active in this test):** the labeler authenticates
//!    to `com.atproto.space.getDelegationToken` using a standard `createAccount`
//!    `accessJwt` bearer session, which `rsky-pds` accepts for full account sessions.
//!    *Known gap:* this does not exercise OAuth `space:` scope attenuation or
//!    rejection of under-scoped OAuth tokens.
//! 3. **Env-pinned standalone space host (removed):** previously pinned space keys
//!    and members via environment variables; replaced by real lexicon provisioning
//!    (`com.atproto.space.createSpace` + `com.atproto.memberspace.putMember`) on
//!    `rsky-pds`.

#![cfg(feature = "cli")]

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use deadpool_postgres::{Config, Pool, Runtime};
use http_body_util::BodyExt as _;
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::space_remote::outbox_worker::OutboxWorkerConfig;
use rsky_moderation::space_remote::{
    ClientAttestation, CreateRecordOutput, LabelerCallError, LabelerXrpcClient,
    ReporterAccessChecker, SpaceBlob, SpaceCreateRecord, SpaceDeleteRecord, SpaceGetBlob,
    SpaceGetRecord, SpacesRuntime, SpacesRuntimeConfig,
};
use rsky_moderation::store::ozone_pg::OzonePgStore;
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::command::{CreateReportCmd, EmitEventCmd};
use rsky_moderation_core::space_sm::{
    deterministic_label_rkey, SpaceLabelRecord, EVT_REVERSE_TAKEDOWN, EVT_TAKEDOWN,
    SPACE_LABEL_COLLECTION, TAKEDOWN_LABEL_VAL,
};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DelegatedServiceKind, Did, GrantSpec, ModError, ModSubject, Nsid,
    ReadDecision, SpaceReadFilter, SpaceRef, VerifiedCaller,
};
use rsky_oauth::jwk::{EcCurve, Jwk};
use rsky_oauth::jwt::{sign as sign_jwt, JwtClaims, JwtHeader};
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use rsky_space::credential::{decode as decode_space_cred, verify_signature as verify_space_sig};
use rsky_space::space_id::SpaceId;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::NoTls;
use tower::ServiceExt as _;

const PDS_ADMIN_PASS: &str = "wire-e2e-pds-admin-pass";
const DPOP_KEY_BYTES: [u8; 32] = [0x53u8; 32];
const PNG_ATTACHED: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0,
    0, 0, 144, 119, 83, 222, 0, 0, 0, 12, 73, 68, 65, 84, 120, 156, 99, 248, 207, 192, 0, 0, 3, 1,
    1, 0, 201, 254, 146, 239, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];
const PNG_UNREFERENCED: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0,
    0, 0, 144, 119, 83, 222, 0, 0, 0, 12, 73, 68, 65, 84, 120, 156, 99, 96, 96, 248, 15, 0, 1, 3,
    1, 0, 8, 137, 194, 236, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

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

#[derive(Clone)]
struct FakePlcState {
    pds_url: String,
    docs: Arc<Mutex<HashMap<String, Value>>>,
}

impl FakePlcState {
    fn new(pds_url: String) -> Self {
        Self {
            pds_url,
            docs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn register_doc(&self, did: &str, did_key: &str, pds_url: &str) {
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
                "serviceEndpoint": pds_url,
            }],
        });
        if let Ok(mut guard) = self.docs.lock() {
            guard.insert(did.to_owned(), doc);
        }
    }

    fn verify_registered_did_key(&self, did: &str, expected_pds_endpoint: &str) -> Result<String> {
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
    if !atproto_key.is_empty() {
        state.register_doc(&did, atproto_key, &state.pds_url);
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
        authority_did_key: String,
        labeler_access_jwt: String,
    ) -> Result<Self> {
        let dpop_key = Jwk::from_private_key_bytes(EcCurve::P256, &DPOP_KEY_BYTES)
            .map_err(|e| anyhow!("dpop key init failed: {e}"))?;
        Ok(Self {
            http,
            pds_url,
            pds_public_url,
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
        let htu = format!("{}{path}", self.pds_public_url);
        let proof = self
            .sign_dpop("POST", &htu, None)
            .map_err(|e| LabelerCallError::Permanent(e.to_string()))?;

        let resp = self
            .http
            .post(format!("{}{path}", self.pds_url))
            .header("Authorization", format!("Bearer {delegation}"))
            .header("DPoP", proof)
            .json(&json!({ "space": alpha_space_uri }))
            .send()
            .await
            .map_err(|e| {
                LabelerCallError::Transient(format!("pds getSpaceCredential failed: {e}"))
            })?;

        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| {
            LabelerCallError::Transient(format!("bad getSpaceCredential json: {e}"))
        })?;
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

        // Cryptographically verify the credential minted by rsky-pds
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

    async fn space_get_blob(
        &self,
        labeler_did: &Did,
        req: SpaceGetBlob,
    ) -> Result<Option<SpaceBlob>, LabelerCallError> {
        let space_ref = SpaceRef::parse(&req.space)
            .map_err(|e| LabelerCallError::Permanent(format!("invalid space ref: {e}")))?;
        let cred = self
            .fetch_and_verify_space_credential(labeler_did, &space_ref)
            .await?;
        let path = "/xrpc/com.atproto.space.getBlob";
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
                ("cid", req.cid.as_str()),
            ])
            .header("Authorization", format!("DPoP {cred}"))
            .header("DPoP", proof)
            .send()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds getBlob failed: {e}")))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds getBlob body failed: {e}")))?;
        if status == StatusCode::BAD_REQUEST {
            if let Ok(err_json) = serde_json::from_slice::<Value>(&bytes) {
                if err_json["error"].as_str() == Some("BlobNotFound") {
                    return Ok(None);
                }
            }
        }
        if !status.is_success() {
            return Err(LabelerCallError::Permanent(format!(
                "getBlob HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        Ok(Some(SpaceBlob {
            bytes: bytes.to_vec(),
            content_type,
        }))
    }
}

struct DummyKeyResolver;

#[async_trait]
impl SigningKeyResolver for DummyKeyResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        Err(ServiceJwtError::KeyResolution("unused".to_owned()))
    }
}

struct ScopedSpaceAuthorizer {
    authorized_mod_did: Did,
    allowed_space_uri: String,
}

#[async_trait]
impl ModerationAuthorizer for ScopedSpaceAuthorizer {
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
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        match caller {
            VerifiedCaller::DelegatedService { acting_did, .. }
                if acting_did == &self.authorized_mod_did =>
            {
                Ok(ReadDecision {
                    can_read_public: false,
                    space_access: SpaceReadFilter::Allow {
                        allowed_authority_types: Vec::new(),
                        allowed_space_uris: vec![self.allowed_space_uri.clone()],
                    },
                })
            }
            VerifiedCaller::DelegatedService { .. } => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::Allow {
                    allowed_authority_types: Vec::new(),
                    allowed_space_uris: vec![
                        "at:space/did:plc:otherspace00000000000001/community/other".to_owned(),
                    ],
                },
            }),
            _ => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::None,
            }),
        }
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

    let tmp = TempDirGuard::create("rsky-mod-space-wire")?;
    let pds_port = free_port()?;
    let pds_url = format!("http://127.0.0.1:{pds_port}");
    let pds_public_url = format!("http://localhost:{pds_port}");

    let plc_state = FakePlcState::new(pds_url.clone());
    let plc_port = start_fake_plc(plc_state.clone()).await?;
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    let _pds_guard = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    wait_for_health(&http, &pds_url, "rsky-pds").await?;

    // 0. Create 4 accounts on rsky-pds (space authority, author, labeler, moderator)
    // and confirm each is registered in fake PLC with #atproto_pds and #atproto key.
    let (authority_did_str, authority_jwt) =
        create_pds_account(&http, &pds_url, "authority").await?;
    let (author_did_str, author_jwt) = create_pds_account(&http, &pds_url, "author").await?;
    let (labeler_did_str, labeler_jwt) = create_pds_account(&http, &pds_url, "labeler").await?;
    let (moderator_did_str, _moderator_jwt) =
        create_pds_account(&http, &pds_url, "moderator").await?;

    let authority_did_key = plc_state.verify_registered_did_key(&authority_did_str, &pds_url)?;
    let _ = plc_state.verify_registered_did_key(&author_did_str, &pds_url)?;
    let _ = plc_state.verify_registered_did_key(&labeler_did_str, &pds_url)?;
    let _ = plc_state.verify_registered_did_key(&moderator_did_str, &pds_url)?;

    let labeler_did = Did::parse(labeler_did_str.clone())?;
    let reporter_did = Did::parse(author_did_str.clone())?;
    let moderator_did = Did::parse(moderator_did_str.clone())?;

    // 0b. Space authority provisions a real memberspace via com.atproto.space.createSpace.
    let space_type = "com.example.community";
    let create_space_resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.space.createSpace"))
        .header("Authorization", format!("Bearer {authority_jwt}"))
        .json(&json!({
            "spaceType": space_type,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publishPolicy": true,
                "publishMembers": true,
            }
        }))
        .send()
        .await?;
    if !create_space_resp.status().is_success() {
        let body = create_space_resp.text().await.unwrap_or_default();
        bail!("com.atproto.space.createSpace failed: {body}");
    }
    let create_space_body: Value = create_space_resp.json().await?;
    let space_alpha_uri = create_space_body["uri"]
        .as_str()
        .ok_or_else(|| anyhow!("missing uri in createSpace response: {create_space_body}"))?
        .to_owned();
    let space_beta_ref = create_space_body["space"]
        .as_str()
        .ok_or_else(|| anyhow!("missing space in createSpace response: {create_space_body}"))?
        .to_owned();

    let space_id = SpaceId::parse(&space_beta_ref)
        .map_err(|e| anyhow!("invalid space ref from createSpace: {e}"))?;
    assert!(!space_id.skey.is_empty());
    assert_eq!(space_id.authority, authority_did_str);
    assert_eq!(space_id.space_type, space_type);
    assert_eq!(
        space_alpha_uri,
        format!(
            "at://{authority_did_str}/space/{space_type}/{}",
            space_id.skey
        )
    );
    assert_eq!(
        space_beta_ref,
        format!(
            "at:space/{authority_did_str}/{space_type}/{}",
            space_id.skey
        )
    );
    let space_ref =
        SpaceRef::parse(&space_beta_ref).map_err(|e| anyhow!("invalid space ref: {e}"))?;

    // 0c. Space authority grants author and labeler read+write access via memberspace.putMember.
    for member_did in [&author_did_str, &labeler_did_str] {
        let put_resp = http
            .post(format!("{pds_url}/xrpc/com.atproto.memberspace.putMember"))
            .header("Authorization", format!("Bearer {authority_jwt}"))
            .json(&json!({
                "space": space_beta_ref,
                "did": member_did,
                "read": true,
                "write": true,
            }))
            .send()
            .await?;
        if !put_resp.status().is_success() {
            let body = put_resp.text().await.unwrap_or_default();
            bail!("memberspace.putMember for {member_did} failed: {body}");
        }
    }

    // 1. Author uploads two real PNG blobs to rsky-pds and writes a space post referencing ONLY blob_attached.
    let upload_blob = |bytes: &'static [u8]| {
        let http = http.clone();
        let url = format!("{pds_url}/xrpc/com.atproto.repo.uploadBlob");
        let jwt = author_jwt.clone();
        async move {
            let resp = http
                .post(&url)
                .header("Authorization", format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "image/png")
                .body(bytes)
                .send()
                .await?;
            if !resp.status().is_success() {
                let body = resp.text().await.unwrap_or_default();
                bail!("uploadBlob failed: {body}");
            }
            let body: Value = resp.json().await?;
            let blob = body["blob"].clone();
            let cid = blob
                .pointer("/ref/$link")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing blob ref.$link in uploadBlob response: {body}"))?
                .to_owned();
            Ok::<(Value, String), anyhow::Error>((blob, cid))
        }
    };
    let (blob_attached_ref, blob_attached_cid) = upload_blob(PNG_ATTACHED).await?;
    let (blob_unreferenced_ref, blob_unreferenced_cid) = upload_blob(PNG_UNREFERENCED).await?;
    assert_ne!(blob_attached_cid, blob_unreferenced_cid);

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
                "createdAt": "2026-12-18T12:00:00.000Z",
                "embed": {
                    "$type": "app.bsky.embed.images",
                    "images": [{
                        "alt": "attached wire test png",
                        "image": blob_attached_ref,
                    }]
                }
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

    // Also attach blob_unreferenced to a second, unreported space post so rsky-pds genuinely
    // considers it a valid blob in this space; CID-binding in rsky-moderation must still block it.
    let other_post_resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.space.createRecord"))
        .header("Authorization", format!("Bearer {author_jwt}"))
        .json(&json!({
            "space": space_ref.to_string(),
            "repo": author_did_str,
            "collection": "app.bsky.feed.post",
            "rkey": "3kwirepost002",
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "unreported space post with separate blob",
                "createdAt": "2026-12-18T12:00:01.000Z",
                "embed": {
                    "$type": "app.bsky.embed.images",
                    "images": [{
                        "alt": "unreferenced wire test png",
                        "image": blob_unreferenced_ref,
                    }]
                }
            }
        }))
        .send()
        .await?;
    if !other_post_resp.status().is_success() {
        let body = other_post_resp.text().await.unwrap_or_default();
        bail!("author second space createRecord failed: {body}");
    }

    // Also create a public post by the same author via com.atproto.repo.createRecord on the same PDS.
    let public_post_rkey = "3kpublicpost01";
    let public_post_resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.repo.createRecord"))
        .header("Authorization", format!("Bearer {author_jwt}"))
        .json(&json!({
            "repo": author_did_str,
            "collection": "app.bsky.feed.post",
            "rkey": public_post_rkey,
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "hello public post alongside permissioned space",
                "createdAt": "2026-12-18T12:00:02.000Z",
            }
        }))
        .send()
        .await?;
    if !public_post_resp.status().is_success() {
        let body = public_post_resp.text().await.unwrap_or_default();
        bail!("author public repo createRecord failed: {body}");
    }
    let public_post_body: Value = public_post_resp.json().await?;
    assert_eq!(
        public_post_body["uri"].as_str(),
        Some(format!("at://{author_did_str}/app.bsky.feed.post/{public_post_rkey}").as_str())
    );
    assert!(
        public_post_body["cid"]
            .as_str()
            .is_some_and(|c| !c.is_empty()),
        "expected non-empty cid in public repo createRecord response"
    );

    // 2. Wire real HTTP LabelerXrpcClient + SpacesRuntime + OzoneHost against Postgres.
    let wire_client = Arc::new(RealSpaceWireClient::new(
        http.clone(),
        pds_url.clone(),
        pds_public_url,
        authority_did_key,
        labeler_jwt,
    )?);

    // 2a. Explicitly verify credential issuance & cryptographic verification against rsky-pds.
    let cred = wire_client
        .fetch_and_verify_space_credential(&labeler_did, &space_ref)
        .await
        .map_err(|e| anyhow!("credential issuance failed: {e}"))?;
    let decoded_cred =
        decode_space_cred(&cred).map_err(|e| anyhow!("decode minted credential failed: {e}"))?;
    assert_eq!(decoded_cred.claims.iss, authority_did_str);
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
        delegated_authorizer: Arc::new(ScopedSpaceAuthorizer {
            authorized_mod_did: moderator_did.clone(),
            allowed_space_uri: space_ref.to_string(),
        }),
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

    let mod_service_token = "wire-e2e-mod-token";
    let admin_password = "wire-e2e-basic-admin-pass";
    let tenant = TenantConfig {
        labeler_did: labeler_did.clone(),
        public_url: "http://localhost".to_owned(),
        appview_url: None,
        appview_did: None,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens {
            moderator_app_token: Some(mod_service_token.to_owned()),
            peer_moderator_token: None,
            legacy_basic_admin_password: Some(admin_password.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(
        OzoneHost::new(
            tenant,
            runtime.authorizer.clone(),
            clock,
            ModerationStorage::Postgres { ozone: ozone_store },
        )
        .with_space_report_gate(runtime.report_gate.clone()),
    );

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

    // 3b. Private space blob preview via HTTP GET /internal/space/blob against real rsky-pds.
    let app = build_router(AppState {
        host: Arc::clone(&host),
        key_resolver: Arc::new(DummyKeyResolver),
        sequencer: None,
    })?;

    let blob_url = |cid: &str| {
        format!(
            "/internal/space/blob?subjectUri={}&cid={cid}",
            url::form_urlencoded::byte_serialize(subject_uri.as_bytes()).collect::<String>()
        )
    };

    // Happy path: authorized moderator fetches attached blob -> 200 + exact PNG bytes + security headers.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", moderator_did.as_str())
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        ok_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'")
    );
    let body_bytes = ok_resp.into_body().collect().await?.to_bytes();
    assert_eq!(body_bytes.as_ref(), PNG_ATTACHED);

    // Negative (a): CID-binding rejects a real blob in the same space not referenced by the reported post.
    let unref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_unreferenced_cid))
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", moderator_did.as_str())
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(unref_resp.status(), StatusCode::NOT_FOUND);

    // Negative (b): Public (no auth) and LegacyBasicAdmin are rejected.
    let public_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(public_resp.status(), StatusCode::UNAUTHORIZED);

    let basic_header = format!(
        "Basic {}",
        STANDARD.encode(format!("admin:{admin_password}"))
    );
    let basic_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header(header::AUTHORIZATION, basic_header)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(basic_resp.status(), StatusCode::FORBIDDEN);

    // Negative (c): Out-of-scope space moderator is rejected with identical anti-oracle 404.
    let outsider_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", "did:plc:outsidermod0000000000001")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(outsider_resp.status(), StatusCode::NOT_FOUND);

    // Negative (d): XRPC getRecord answers 400 RecordNotFound, identically for a hidden record
    // and for one that does not exist.
    let missing_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/3kmissing0001");
    let mut not_found_bodies = Vec::new();
    for (uri, acting_did) in [
        (&subject_uri, "did:plc:outsidermod0000000000001"),
        (&missing_uri, moderator_did.as_str()),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/xrpc/tools.ozone.moderation.getRecord?uri={}",
                        url::form_urlencoded::byte_serialize(uri.as_bytes()).collect::<String>()
                    ))
                    .header("x-mod-service-token", mod_service_token)
                    .header("x-moderator-did", acting_did)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: Value = serde_json::from_slice(&resp.into_body().collect().await?.to_bytes())?;
        assert_eq!(body["error"], "RecordNotFound");
        not_found_bodies.push(body);
    }
    assert_eq!(not_found_bodies[0], not_found_bodies[1]);

    // 4. modEventTakedown -> SpaceLabelOutboxWorker -> real rsky-pds com.atproto.space.createRecord.
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: moderator_did.clone(),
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
            created_by: moderator_did.clone(),
            subject_blob_cids: Vec::new(),
            mod_tool: None,
            external_id: None,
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
        persisted.pointer("/value/uri").and_then(Value::as_str),
        Some(subject_uri.as_str())
    );
    assert_eq!(
        persisted.pointer("/value/cid").and_then(Value::as_str),
        Some(post_cid.as_str())
    );
    let label: SpaceLabelRecord = serde_json::from_value(persisted["value"].clone())?;
    assert_eq!(label.typ, SPACE_LABEL_COLLECTION);
    assert_eq!(label.val, TAKEDOWN_LABEL_VAL);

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
            created_by: moderator_did,
            subject_blob_cids: Vec::new(),
            mod_tool: None,
            external_id: None,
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
