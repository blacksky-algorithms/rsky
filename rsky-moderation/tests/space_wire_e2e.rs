//! Wire-level end-to-end tests for permissioned space and public moderation against
//! a real `rsky-pds` process acting as both repo host and space host.
//!
//! # Authorization Fidelity Ladder
//!
//! 1. **Full OAuth `space:` scopes** (proposal §OAuth-scopes: `getDelegationToken`
//!    requires a covering `read` grant) — highest fidelity, not yet exercised here
//!    because it requires an OAuth client/consent flow.
//! 2. **Real `getServiceAuth` Bearer JWTs + dev-mode account sessions (active here):**
//!    - Moderator HTTP calls (`community.blacksky.moderation.getSpaceBlob`, `tools.ozone.moderation.getRecord`,
//!      `tools.ozone.moderation.getRepo`) authenticate with real service JWTs minted by
//!      `rsky-pds` via `com.atproto.server.getServiceAuth` and verified against the
//!      `FakePlcState`-backed `SigningKeyResolver` (checking both valid and wrong `lxm`).
//!    - The labeler authenticates to `com.atproto.space.getDelegationToken` using a
//!      standard `createAccount` `accessJwt` bearer session, which `rsky-pds` accepts
//!      for full account sessions. *Known gap:* this does not exercise OAuth `space:`
//!      scope attenuation or rejection of under-scoped OAuth tokens.
//! 3. **Env-pinned standalone space host (removed):** previously pinned space keys
//!    and members via environment variables; replaced by real lexicon provisioning
//!    (`com.atproto.space.createSpace` + `com.atproto.memberspace.putMember`) on
//!    `rsky-pds`.

#![cfg(feature = "cli")]
#![expect(
    clippy::disallowed_methods,
    reason = "space wire E2E integration test client and mock server"
)]

mod common;

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use common::pds_harness::{
    create_pds_account, db_test_lock, find_workspace_binary, free_port, mint_service_jwt, pg_pool,
    spawn_pds, start_fake_plc, wait_for_health, FakePlcState, TempDirGuard,
    EXPECTED_PLC_PDS_ENDPOINT,
};
use futures::StreamExt as _;
use http_body_util::BodyExt as _;
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex, verify_dag_cbor};
use rsky_common::stream::{decode_frame, DecodedFrame};
use rsky_moderation::authz::ozone_member::{OzoneMemberAuthorizer, ROLE_MODERATOR};
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::{Clock, FakeClock, SystemClock};
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::daemons::{DaemonRun, DaemonRunner};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::sequencer::{LabelSequencer, PgLabelSource, SequencerConfig};
use rsky_moderation::space_remote::outbox_worker::{
    OutboxMetrics, OutboxWorkerConfig, STATUS_DELIVERED, STATUS_FAILED_PERMANENT,
};
use rsky_moderation::space_remote::{
    ClientAttestation, CreateRecordOutput, LabelerCallError, LabelerXrpcClient,
    ReporterAccessChecker, ReporterStanding, SpaceBlob, SpaceCreateRecord, SpaceDeleteRecord,
    SpaceGetBlob, SpaceGetRecord, SpacePutRecord, SpaceReportGate, SpacesRuntime,
    SpacesRuntimeConfig,
};
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::command::{CreateReportCmd, EmitEventCmd};
use rsky_moderation_core::space_sm::{
    deterministic_label_rkey, SpaceLabelRecord, EVT_ACKNOWLEDGE, EVT_COMMENT, EVT_ESCALATE,
    EVT_LABEL, EVT_MUTE, EVT_REVERSE_TAKEDOWN, EVT_TAG, EVT_TAKEDOWN, EVT_UNMUTE, REVIEW_CLOSED,
    REVIEW_ESCALATED, SPACE_LABEL_COLLECTION, TAKEDOWN_LABEL_VAL,
};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DelegatedServiceKind, DenyReason, Did, GrantSpec, ModError,
    ModSubject, Nsid, ReadDecision, SpaceReadFilter, SpaceRef, VerifiedCaller,
};
use rsky_oauth::jwk::{EcCurve, Jwk};
use rsky_oauth::jwt::{sign as sign_jwt, JwtClaims, JwtHeader};
use rsky_space::credential::{decode as decode_space_cred, verify_signature as verify_space_sig};
use rsky_space::space_id::SpaceId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::OwnedMutexGuard;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt as _;

const DPOP_KEY_BYTES: [u8; 32] = [0x53u8; 32];
const LABELER_SIGNING_KEY_HEX: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
const LXM_GET_RECORD: &str = "tools.ozone.moderation.getRecord";
const LXM_GET_SPACE_BLOB: &str = "community.blacksky.moderation.getSpaceBlob";
const LXM_GET_REPO: &str = "tools.ozone.moderation.getRepo";
const LXM_EMIT_EVENT: &str = "tools.ozone.moderation.emitEvent";
const LXM_CREATE_REPORT: &str = "com.atproto.moderation.createReport";
const REASON_SPAM: &str = "com.atproto.moderation.defs#reasonSpam";
const REASON_APPEAL: &str = "com.atproto.moderation.defs#reasonAppeal";
const NO_SPACE_ACCESS_MSG: &str = "caller does not have access to this space";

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

async fn provision_memberspace(
    http: &reqwest::Client,
    pds_url: &str,
    authority_jwt: &str,
    space_type: &str,
    members: &[&str],
) -> Result<(String, String, SpaceRef)> {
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
    let space_beta_ref = create_space_body["space"]
        .as_str()
        .ok_or_else(|| anyhow!("missing space in createSpace response: {create_space_body}"))?
        .to_owned();
    let space_ref =
        SpaceRef::parse(&space_beta_ref).map_err(|e| anyhow!("invalid space ref: {e}"))?;
    // `createSpace` answers `space` alone, the one output field its lexicon
    // declares. It used to send an undeclared `uri` beside it -- the alpha
    // spelling of the same space -- and this helper read that and bailed
    // without it. Derive it from the ref the server did send, which carries
    // the skey the server assigned (this call sends none, so it is a TID).
    let space_alpha_uri = format!(
        "at://{}/space/{}/{}",
        space_ref.space_did, space_ref.space_type, space_ref.skey
    );

    for member_did in members {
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
    Ok((space_alpha_uri, space_beta_ref, space_ref))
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

    async fn space_put_record(
        &self,
        labeler_did: &Did,
        req: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        let resp = self
            .http
            .post(format!("{}/xrpc/com.atproto.space.putRecord", self.pds_url))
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
            .map_err(|e| LabelerCallError::Transient(format!("pds putRecord failed: {e}")))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("bad putRecord json: {e}")))?;
        if !status.is_success() {
            let err_code = body["error"].as_str().unwrap_or_default();
            return Err(
                if err_code == "InvalidSwap" || status == StatusCode::CONFLICT {
                    LabelerCallError::AlreadyExists
                } else {
                    LabelerCallError::Permanent(format!("putRecord HTTP {status}: {body}"))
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
        let max_bytes = if req.max_bytes == 0 {
            usize::MAX
        } else {
            req.max_bytes
        };
        if resp
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return Err(LabelerCallError::TooLarge);
        }
        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| LabelerCallError::Transient(format!("pds getBlob body failed: {e}")))?
        {
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(LabelerCallError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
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
        Ok(Some(SpaceBlob::raw(bytes, content_type)))
    }
}

struct FaultInjectingWireClient {
    inner: Arc<RealSpaceWireClient>,
    fail_create_permanent: AtomicBool,
}

impl FaultInjectingWireClient {
    fn new(inner: Arc<RealSpaceWireClient>) -> Self {
        Self {
            inner,
            fail_create_permanent: AtomicBool::new(false),
        }
    }

    fn set_fail_create_permanent(&self, enabled: bool) {
        self.fail_create_permanent.store(enabled, Ordering::SeqCst);
    }
}

#[async_trait]
impl LabelerXrpcClient for FaultInjectingWireClient {
    async fn get_delegation_token(
        &self,
        labeler_did: &Did,
        space: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        self.inner.get_delegation_token(labeler_did, space).await
    }

    async fn get_client_attestation(
        &self,
        aud: &str,
    ) -> Result<ClientAttestation, LabelerCallError> {
        self.inner.get_client_attestation(aud).await
    }

    async fn space_create_record(
        &self,
        labeler_did: &Did,
        req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        if self.fail_create_permanent.load(Ordering::SeqCst) {
            return Err(LabelerCallError::Permanent(
                "injected permanent test error".to_owned(),
            ));
        }
        self.inner.space_create_record(labeler_did, req).await
    }

    async fn space_put_record(
        &self,
        labeler_did: &Did,
        req: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        if self.fail_create_permanent.load(Ordering::SeqCst) {
            return Err(LabelerCallError::Permanent(
                "injected permanent test error".to_owned(),
            ));
        }
        self.inner.space_put_record(labeler_did, req).await
    }

    async fn space_delete_record(
        &self,
        labeler_did: &Did,
        req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        self.inner.space_delete_record(labeler_did, req).await
    }

    async fn space_get_record(
        &self,
        labeler_did: &Did,
        req: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError> {
        self.inner.space_get_record(labeler_did, req).await
    }

    async fn space_get_blob(
        &self,
        labeler_did: &Did,
        req: SpaceGetBlob,
    ) -> Result<Option<SpaceBlob>, LabelerCallError> {
        self.inner.space_get_blob(labeler_did, req).await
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
        action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        let actor_did = match caller {
            VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did.clone()),
            VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
            VerifiedCaller::LegacyBasicAdmin | VerifiedCaller::Public => None,
        };
        if action == ActionKind::CreateReport {
            return match actor_did {
                Some(did) => Ok(AuthzDecision::Allow(GrantSpec {
                    actor_did: Some(did),
                    allowed_label_vals: None,
                })),
                None => Ok(AuthzDecision::Deny(DenyReason::Unauthenticated)),
            };
        }
        let Some(acting_did) = actor_did else {
            return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
        };
        if acting_did != self.authorized_mod_did {
            return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
        }
        if let Some(subj) = subject {
            let space_uri = match subj {
                ModSubject::SpaceRecord { space, .. }
                | ModSubject::SpaceMember { space, .. }
                | ModSubject::Space(space) => Some(space.to_string()),
                ModSubject::Account(_)
                | ModSubject::PublicRecord { .. }
                | ModSubject::ChatMessage { .. } => None,
            };
            if let Some(uri) = space_uri {
                if uri != self.allowed_space_uri {
                    return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
                }
            }
        }
        Ok(AuthzDecision::Allow(GrantSpec {
            actor_did: Some(acting_did),
            allowed_label_vals: None,
        }))
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        let actor_did = match caller {
            VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did),
            VerifiedCaller::ServiceAuth { did, .. } => Some(did),
            VerifiedCaller::LegacyBasicAdmin | VerifiedCaller::Public => None,
        };
        match actor_did {
            Some(did) if did == &self.authorized_mod_did => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::Allow {
                    allowed_authority_types: Vec::new(),
                    allowed_space_uris: vec![self.allowed_space_uri.clone()],
                },
            }),
            Some(_) => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::Allow {
                    allowed_authority_types: Vec::new(),
                    allowed_space_uris: vec![
                        "at:space/did:plc:otherspace00000000000001/community/other".to_owned(),
                    ],
                },
            }),
            None => Ok(ReadDecision {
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
    ) -> Result<ReporterStanding, ModError> {
        Ok(if reporter == &self.allowed_did {
            ReporterStanding::Verified
        } else {
            ReporterStanding::Denied
        })
    }
}

struct CidCapabilityReporter;

#[async_trait]
impl ReporterAccessChecker for CidCapabilityReporter {
    async fn can_report(
        &self,
        _reporter: &Did,
        _subject: &ModSubject,
        _is_appeal: bool,
    ) -> Result<ReporterStanding, ModError> {
        Ok(ReporterStanding::CidCapabilityRequired)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireLabel {
    ver: u8,
    src: String,
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cid: Option<String>,
    val: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    neg: Option<bool>,
    cts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<String>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SubscribeLabelsMsg {
    seq: i64,
    labels: Vec<WireLabel>,
}

async fn truncate_test_tables(pg: &deadpool_postgres::Object) -> Result<()> {
    pg.batch_execute(
        "TRUNCATE TABLE
            rsky_mod.space_report,
            rsky_mod.space_moderation_event,
            rsky_mod.space_subject_status,
            rsky_mod.space_label_record,
            rsky_mod.space_label_outbox,
            rsky_mod.space_bans,
            public.label,
            public.signing_key,
            public.moderation_event,
            public.moderation_subject_status,
            public.account_strike,
            public.member
         RESTART IDENTITY CASCADE;",
    )
    .await?;
    Ok(())
}

async fn assert_space_label_on_pds(
    wire_client: &RealSpaceWireClient,
    labeler_did: &Did,
    space_ref: &SpaceRef,
    subject: &ModSubject,
    expected_label_uri: &str,
    expected_cid: Option<&str>,
    val: &str,
) -> Result<String> {
    let expected_rkey =
        deterministic_label_rkey(&space_ref.to_string(), &subject.canonical_key(), val);
    let persisted = wire_client
        .space_get_record(
            labeler_did,
            SpaceGetRecord {
                space: space_ref.to_string(),
                repo: labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: expected_rkey.clone(),
            },
        )
        .await
        .map_err(|e| anyhow!("read persisted label record `{val}` failed: {e}"))?
        .ok_or_else(|| anyhow!("expected persisted label record `{val}` on rsky-pds"))?;

    let label: SpaceLabelRecord = serde_json::from_value(persisted["value"].clone())?;
    assert_eq!(label.typ, SPACE_LABEL_COLLECTION);
    assert_eq!(label.uri, expected_label_uri);
    assert_eq!(label.cid.as_deref(), expected_cid);
    assert_eq!(label.val, val);
    assert!(!label.cts.is_empty());
    Ok(expected_rkey)
}

async fn assert_space_label_absent_on_pds(
    wire_client: &RealSpaceWireClient,
    labeler_did: &Did,
    space_ref: &SpaceRef,
    rkey: &str,
) -> Result<()> {
    let after_delete = wire_client
        .space_get_record(
            labeler_did,
            SpaceGetRecord {
                space: space_ref.to_string(),
                repo: labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: rkey.to_owned(),
            },
        )
        .await
        .map_err(|e| anyhow!("verify deleted label record failed: {e}"))?;
    assert!(
        after_delete.is_none(),
        "expected label record {rkey} to be deleted on rsky-pds"
    );
    Ok(())
}

async fn emit_space_event(
    host: &OzoneHost,
    caller: &VerifiedCaller,
    moderator_did: &Did,
    subject: &ModSubject,
    raw_subject: &Value,
    event: Value,
) -> Result<Value> {
    host.emit_event(
        caller,
        EmitEventCmd::new(
            event,
            subject.clone(),
            raw_subject.clone(),
            moderator_did.clone(),
            Vec::new(),
            None,
            None,
        )
        .map_err(|e| anyhow!("emit_event cmd invalid: {e}"))?,
    )
    .await
    .map_err(|e| anyhow!("emit_event failed: {e}"))
}

struct SpaceSubjectMatrixCtx<'a> {
    host: &'a OzoneHost,
    runtime: &'a SpacesRuntime,
    wire_client: &'a RealSpaceWireClient,
    pg: &'a deadpool_postgres::Object,
    labeler_did: &'a Did,
    moderator_did: &'a Did,
    mod_caller: &'a VerifiedCaller,
    space_ref: &'a SpaceRef,
}

async fn exercise_space_subject_matrix(
    ctx: &SpaceSubjectMatrixCtx<'_>,
    subject: &ModSubject,
    raw_subject: &Value,
    expected_label_uri: &str,
    expected_cid: Option<&str>,
    custom_label: &str,
) -> Result<()> {
    let key = subject.canonical_key();

    // Escalate -> reviewEscalated
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_ESCALATE, "comment": "matrix escalate" }),
    )
    .await?;
    let rev_state: String = ctx
        .pg
        .query_one(
            "SELECT review_state FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert_eq!(rev_state, REVIEW_ESCALATED);

    // Acknowledge -> reviewClosed
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_ACKNOWLEDGE, "comment": "matrix ack" }),
    )
    .await?;
    let rev_state: String = ctx
        .pg
        .query_one(
            "SELECT review_state FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert_eq!(rev_state, REVIEW_CLOSED);

    // Comment
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_COMMENT, "comment": "matrix internal note" }),
    )
    .await?;

    // Tag add + remove
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_TAG, "add": ["wire-tag"], "remove": [] }),
    )
    .await?;
    let tags: Vec<String> = ctx
        .pg
        .query_one(
            "SELECT tags FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert_eq!(tags, vec!["wire-tag"]);

    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_TAG, "add": [], "remove": ["wire-tag"] }),
    )
    .await?;
    let tags: Vec<String> = ctx
        .pg
        .query_one(
            "SELECT tags FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert!(!tags.iter().any(|t| t == "wire-tag"));

    // Mute + Unmute
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_MUTE, "durationInHours": 2, "comment": "matrix mute" }),
    )
    .await?;
    let mute_until: Option<String> = ctx
        .pg
        .query_one(
            "SELECT mute_until FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert!(mute_until.is_some());

    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_UNMUTE, "comment": "matrix unmute" }),
    )
    .await?;
    let mute_until: Option<String> = ctx
        .pg
        .query_one(
            "SELECT mute_until FROM rsky_mod.space_subject_status WHERE tenant_did = $1 AND subject_key = $2",
            &[&ctx.labeler_did.as_str(), &key],
        )
        .await?
        .get(0);
    assert!(mute_until.is_none());

    // Label create -> re-apply upsert (updated exp + updated cid on record) -> negate -> deleted on PDS
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [custom_label],
            "negateLabelVals": [],
            "durationInHours": 24,
            "comment": "matrix label create"
        }),
    )
    .await?;
    assert_eq!(ctx.runtime.outbox_worker.drain_once().await?, 1);
    let label_rkey = assert_space_label_on_pds(
        ctx.wire_client,
        ctx.labeler_did,
        ctx.space_ref,
        subject,
        expected_label_uri,
        expected_cid,
        custom_label,
    )
    .await?;
    let first_persisted = ctx
        .wire_client
        .space_get_record(
            ctx.labeler_did,
            SpaceGetRecord {
                space: ctx.space_ref.to_string(),
                repo: ctx.labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: label_rkey.clone(),
            },
        )
        .await
        .map_err(|e| anyhow!("read initial persisted label failed: {e}"))?
        .ok_or_else(|| anyhow!("missing initial persisted label"))?;
    let first_label: SpaceLabelRecord = serde_json::from_value(first_persisted["value"].clone())?;
    let first_exp = first_label
        .exp
        .clone()
        .ok_or_else(|| anyhow!("expected exp on timed space label"))?;

    let (reapply_subject, reapply_raw_subject, reapply_expected_cid) = match subject {
        ModSubject::SpaceRecord {
            space,
            author,
            collection,
            rkey,
            ..
        } => {
            let updated_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
            let mut raw = raw_subject.clone();
            if let Some(obj) = raw.as_object_mut() {
                obj.insert("cid".to_owned(), json!(updated_cid));
            }
            (
                ModSubject::SpaceRecord {
                    space: space.clone(),
                    author: author.clone(),
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid: Some(updated_cid.to_owned()),
                },
                raw,
                Some(updated_cid),
            )
        }
        _ => (subject.clone(), raw_subject.clone(), expected_cid),
    };
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        &reapply_subject,
        &reapply_raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [custom_label],
            "negateLabelVals": [],
            "durationInHours": 48,
            "comment": "matrix label reapply upsert"
        }),
    )
    .await?;
    assert_eq!(ctx.runtime.outbox_worker.drain_once().await?, 1);
    let reapply_rkey = assert_space_label_on_pds(
        ctx.wire_client,
        ctx.labeler_did,
        ctx.space_ref,
        &reapply_subject,
        expected_label_uri,
        reapply_expected_cid,
        custom_label,
    )
    .await?;
    assert_eq!(reapply_rkey, label_rkey);
    let updated_persisted = ctx
        .wire_client
        .space_get_record(
            ctx.labeler_did,
            SpaceGetRecord {
                space: ctx.space_ref.to_string(),
                repo: ctx.labeler_did.to_string(),
                collection: SPACE_LABEL_COLLECTION.to_owned(),
                rkey: label_rkey.clone(),
            },
        )
        .await
        .map_err(|e| anyhow!("read updated persisted label failed: {e}"))?
        .ok_or_else(|| anyhow!("missing updated persisted label"))?;
    let updated_label: SpaceLabelRecord =
        serde_json::from_value(updated_persisted["value"].clone())?;
    let updated_exp = updated_label
        .exp
        .clone()
        .ok_or_else(|| anyhow!("expected exp on re-applied space label"))?;
    assert!(
        updated_exp > first_exp,
        "re-applied label must upsert exp in place on rsky-pds: first={first_exp}, updated={updated_exp}"
    );
    assert_ne!(
        updated_persisted["cid"], first_persisted["cid"],
        "re-applied label record CID must advance after putRecord upsert"
    );

    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [],
            "negateLabelVals": [custom_label],
            "comment": "matrix label negate"
        }),
    )
    .await?;
    assert_eq!(ctx.runtime.outbox_worker.drain_once().await?, 1);
    assert_space_label_absent_on_pds(ctx.wire_client, ctx.labeler_did, ctx.space_ref, &label_rkey)
        .await?;

    // Takedown -> outbox -> on-PDS !takedown -> reverse -> deleted on PDS
    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_TAKEDOWN, "comment": "matrix takedown" }),
    )
    .await?;
    assert_eq!(ctx.runtime.outbox_worker.drain_once().await?, 1);
    let td_rkey = assert_space_label_on_pds(
        ctx.wire_client,
        ctx.labeler_did,
        ctx.space_ref,
        subject,
        expected_label_uri,
        expected_cid,
        TAKEDOWN_LABEL_VAL,
    )
    .await?;

    emit_space_event(
        ctx.host,
        ctx.mod_caller,
        ctx.moderator_did,
        subject,
        raw_subject,
        json!({ "$type": EVT_REVERSE_TAKEDOWN, "comment": "matrix reverse takedown" }),
    )
    .await?;
    assert_eq!(ctx.runtime.outbox_worker.drain_once().await?, 1);
    assert_space_label_absent_on_pds(ctx.wire_client, ctx.labeler_did, ctx.space_ref, &td_rkey)
        .await?;

    Ok(())
}

async fn fetch_json_with_bearer(
    app: &Router,
    uri: &str,
    bearer_jwt: &str,
) -> Result<(StatusCode, Value)> {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {bearer_jwt}"))
                .body(Body::empty())?,
        )
        .await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let body: Value = serde_json::from_slice(&bytes)?;
    Ok((status, body))
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn pg_real_space_host_and_pds_wire_e2e() -> Result<()> {
    let _lock: OwnedMutexGuard<()> = db_test_lock().lock_owned().await;
    let pds_bin = find_workspace_binary("RSKY_PDS_BIN", "rsky-pds")?;

    let tmp = TempDirGuard::create("rsky-mod-space-wire")?;
    let pds_port = free_port()?;
    let pds_url = format!("http://127.0.0.1:{pds_port}");
    let pds_public_url = format!("http://localhost:{pds_port}");

    let plc_state = FakePlcState::new();
    let plc_port = start_fake_plc(plc_state.clone()).await?;
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    let _pds_guard = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    wait_for_health(&http, &pds_url, "rsky-pds").await?;

    // 0. Create 5 accounts on rsky-pds and verify each submitted its real #atproto_pds
    // endpoint and #atproto key to fake PLC (no silent endpoint substitution).
    let (authority_did_str, authority_jwt) =
        create_pds_account(&http, &pds_url, "authority").await?;
    let (author_did_str, author_jwt) = create_pds_account(&http, &pds_url, "author").await?;
    let (labeler_did_str, labeler_jwt) = create_pds_account(&http, &pds_url, "labeler").await?;
    let (moderator_did_str, moderator_jwt) =
        create_pds_account(&http, &pds_url, "moderator").await?;
    let (outsider_did_str, outsider_jwt) = create_pds_account(&http, &pds_url, "outsider").await?;

    let authority_did_key =
        plc_state.verify_registered_did_key(&authority_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;
    let _ = plc_state.verify_registered_did_key(&author_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;
    let _ = plc_state.verify_registered_did_key(&labeler_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;
    let _ = plc_state.verify_registered_did_key(&moderator_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;
    let _ = plc_state.verify_registered_did_key(&outsider_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;

    let labeler_did = Did::parse(labeler_did_str.clone())?;
    let reporter_did = Did::parse(author_did_str.clone())?;
    let moderator_did = Did::parse(moderator_did_str.clone())?;
    let outsider_did = Did::parse(outsider_did_str.clone())?;

    // 0b. Space authority provisions a real memberspace via com.atproto.space.createSpace
    // and grants author and labeler read+write access via memberspace.putMember.
    let space_type = "com.example.community";
    let (space_alpha_uri, space_beta_ref, space_ref) = provision_memberspace(
        &http,
        &pds_url,
        &authority_jwt,
        space_type,
        &[&author_did_str, &labeler_did_str],
    )
    .await?;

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

    // Attach blob_unreferenced to a second, unreported space post so rsky-pds genuinely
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

    // Create a public post by the same author via com.atproto.repo.createRecord on the same PDS.
    let public_post_rkey = "3kpublicpost01";
    let public_post_uri = format!("at://{author_did_str}/app.bsky.feed.post/{public_post_rkey}");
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
        Some(public_post_uri.as_str())
    );
    let public_post_cid = public_post_body["cid"]
        .as_str()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| anyhow!("expected non-empty cid in public repo createRecord response"))?
        .to_owned();

    // 2. Wire real HTTP LabelerXrpcClient + SpacesRuntime + LabelSigner + LabelSequencer + OzoneHost.
    let wire_client = Arc::new(RealSpaceWireClient::new(
        http.clone(),
        pds_url.clone(),
        pds_public_url.clone(),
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
    let pg = pool.get().await?;
    truncate_test_tables(&pg).await?;

    // Grant moderator public permissions via public.member (roleModerator).
    pg.execute(
        r#"INSERT INTO public.member (did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy")
           VALUES ($1, $2, FALSE, NOW(), NOW(), $1)"#,
        &[&moderator_did_str, &ROLE_MODERATOR],
    )
    .await?;

    let mod_service_token = "wire-e2e-mod-token";
    let admin_password = "wire-e2e-basic-admin-pass";
    let tenant = TenantConfig {
        labeler_did: labeler_did.clone(),
        public_url: "http://localhost".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: Some(LABELER_SIGNING_KEY_HEX.to_owned()),
        service_tokens: ServiceTokens {
            moderator_app_token: Some(mod_service_token.to_owned()),
            peer_moderator_token: None,
            legacy_basic_admin_password: Some(admin_password.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };

    let mut ozone_store_raw = OzonePgStore::new(pool.clone());
    let label_signer = LabelSigner::provision(&ozone_store_raw, &tenant)
        .await?
        .ok_or_else(|| anyhow!("expected label signer when signing_key_hex is set"))?;
    ozone_store_raw = ozone_store_raw.with_label_signer(label_signer.clone());
    let ozone_store = Arc::new(ozone_store_raw);

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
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

    let host = Arc::new(
        OzoneHost::new(
            tenant,
            runtime.authorizer.clone(),
            clock,
            ModerationStorage::Postgres { ozone: ozone_store },
        )
        .with_space_report_gate(runtime.report_gate.clone()),
    );

    let label_source = PgLabelSource::new(pool.clone()).with_signer(label_signer);
    let sequencer = Arc::new(LabelSequencer::new(
        SequencerConfig::default(),
        Arc::new(label_source),
    )?);

    let app = build_router(AppState {
        host: Arc::clone(&host),
        key_resolver: Arc::new(plc_state.clone()),
        sequencer: Some(Arc::clone(&sequencer)),
    })?;

    // Mint real service JWTs from rsky-pds for HTTP auth matrix and detail views.
    let mod_jwt_get_record = mint_service_jwt(
        &http,
        &pds_url,
        &moderator_jwt,
        &labeler_did_str,
        LXM_GET_RECORD,
    )
    .await?;
    let mod_jwt_get_space_blob = mint_service_jwt(
        &http,
        &pds_url,
        &moderator_jwt,
        &labeler_did_str,
        LXM_GET_SPACE_BLOB,
    )
    .await?;
    let mod_jwt_get_repo = mint_service_jwt(
        &http,
        &pds_url,
        &moderator_jwt,
        &labeler_did_str,
        LXM_GET_REPO,
    )
    .await?;
    let mod_jwt_wrong_lxm = mint_service_jwt(
        &http,
        &pds_url,
        &moderator_jwt,
        &labeler_did_str,
        LXM_EMIT_EVENT,
    )
    .await?;
    let outsider_jwt_get_space_blob = mint_service_jwt(
        &http,
        &pds_url,
        &outsider_jwt,
        &labeler_did_str,
        LXM_GET_SPACE_BLOB,
    )
    .await?;

    let subject_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/{post_rkey}");
    let subject = ModSubject::parse_record_uri(&subject_uri, Some(post_cid.clone()))?;
    let raw_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": subject_uri,
        "cid": post_cid,
    });
    let member_subject = ModSubject::SpaceMember {
        space: space_ref.clone(),
        member: reporter_did.clone(),
    };
    let raw_member_subject = json!({
        "$type": "com.atproto.admin.defs#repoRef",
        "did": author_did_str,
    });
    let space_subject = ModSubject::Space(space_ref.clone());
    let raw_space_subject = json!({
        "$type": "com.atproto.admin.defs#repoRef",
        "did": authority_did_str,
    });

    // 3. Report gating & anti-oracle: member can report SpaceRecord, SpaceMember, and Space;
    // non-member gets identical Forbidden anti-oracle error on existing and missing subjects.
    let reporter_caller = VerifiedCaller::ServiceAuth {
        did: reporter_did.clone(),
        lxm: Nsid::parse(LXM_CREATE_REPORT)?,
    };
    let outsider_caller = VerifiedCaller::ServiceAuth {
        did: outsider_did.clone(),
        lxm: Nsid::parse(LXM_CREATE_REPORT)?,
    };

    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: subject.clone(),
            raw_subject: raw_subject.clone(),
            reason_type: REASON_SPAM.to_owned(),
            reason: Some("wire e2e record report".to_owned()),
        },
    )
    .await?;
    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: member_subject.clone(),
            raw_subject: raw_member_subject.clone(),
            reason_type: REASON_SPAM.to_owned(),
            reason: Some("wire e2e member report".to_owned()),
        },
    )
    .await?;
    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: space_subject.clone(),
            raw_subject: raw_space_subject.clone(),
            reason_type: REASON_SPAM.to_owned(),
            reason: Some("wire e2e space report".to_owned()),
        },
    )
    .await?;

    let missing_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/3kmissing0001");
    let missing_subject = ModSubject::parse_record_uri(&missing_uri, None)?;
    let outsider_existing_err = host
        .create_report(
            &outsider_caller,
            CreateReportCmd {
                subject: subject.clone(),
                raw_subject: raw_subject.clone(),
                reason_type: REASON_SPAM.to_owned(),
                reason: Some("outsider probe existing".to_owned()),
            },
        )
        .await
        .err()
        .ok_or_else(|| anyhow!("expected outsider report on existing record to fail"))?;
    let outsider_missing_err = host
        .create_report(
            &outsider_caller,
            CreateReportCmd {
                subject: missing_subject,
                raw_subject: json!({
                    "$type": "com.atproto.repo.strongRef",
                    "uri": missing_uri,
                    "cid": "",
                }),
                reason_type: REASON_SPAM.to_owned(),
                reason: Some("outsider probe missing".to_owned()),
            },
        )
        .await
        .err()
        .ok_or_else(|| anyhow!("expected outsider report on missing record to fail"))?;
    match (&outsider_existing_err, &outsider_missing_err) {
        (ModError::Forbidden(a), ModError::Forbidden(b)) => {
            assert_eq!(a, NO_SPACE_ACCESS_MSG);
            assert_eq!(a, b);
        }
        other => bail!("expected identical Forbidden anti-oracle errors, got {other:?}"),
    }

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

    // 3b. /xrpc/community.blacksky.moderation.getSpaceBlob auth & binding matrix against real rsky-pds.
    let blob_url = |cid: &str| {
        format!(
            "/xrpc/community.blacksky.moderation.getSpaceBlob?subjectUri={}&cid={cid}",
            url::form_urlencoded::byte_serialize(subject_uri.as_bytes()).collect::<String>()
        )
    };

    let assert_blob_ok = |resp: axum::response::Response| async move {
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/png")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'none'")
        );
        let body_bytes = resp.into_body().collect().await?.to_bytes();
        assert_eq!(body_bytes.as_ref(), PNG_ATTACHED);
        Ok::<(), anyhow::Error>(())
    };

    // Happy path (a): delegated moderator token -> 200 + exact PNG bytes + security headers.
    let ok_delegated = app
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
    assert_blob_ok(ok_delegated).await?;

    // Happy path (b): right-lxm Bearer service JWT minted by rsky-pds -> 200 + exact PNG bytes + security headers.
    let ok_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {mod_jwt_get_space_blob}"),
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_blob_ok(ok_bearer).await?;

    // Negative (a): wrong-lxm Bearer service JWTs (including getRecord) -> 401 Unauthorized.
    for wrong_jwt in [&mod_jwt_wrong_lxm, &mod_jwt_get_record] {
        let wrong_lxm_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(blob_url(&blob_attached_cid))
                    .header(header::AUTHORIZATION, format!("Bearer {wrong_jwt}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(wrong_lxm_resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Negative (b): CID-binding rejects a real blob in the same space not referenced by the reported post.
    let unref_delegated = app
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
    assert_eq!(unref_delegated.status(), StatusCode::NOT_FOUND);

    let unref_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_unreferenced_cid))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {mod_jwt_get_space_blob}"),
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(unref_bearer.status(), StatusCode::NOT_FOUND);

    // Negative (c): Public (no auth) -> 401 and LegacyBasicAdmin -> 403.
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
                .header(header::AUTHORIZATION, &basic_header)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(basic_resp.status(), StatusCode::FORBIDDEN);

    // Negative (d): Out-of-scope moderator (both delegated and Bearer service JWT) -> 404 anti-oracle.
    let outsider_delegated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", outsider_did.as_str())
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(outsider_delegated.status(), StatusCode::NOT_FOUND);

    let outsider_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(blob_url(&blob_attached_cid))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {outsider_jwt_get_space_blob}"),
                )
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(outsider_bearer.status(), StatusCode::NOT_FOUND);

    // Negative (e): XRPC getRecord answers 400 RecordNotFound, identically for a hidden record
    // and for one that does not exist.
    let mut not_found_bodies = Vec::new();
    for (uri, acting_did) in [
        (&subject_uri, outsider_did.as_str()),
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

    // Negative (f): outsider emitEvent is rejected with 403 Forbidden under strict authorizer.
    let outsider_emit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/tools.ozone.moderation.emitEvent")
                .header("content-type", "application/json")
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", outsider_did.as_str())
                .body(Body::from(
                    json!({
                        "event": { "$type": EVT_ACKNOWLEDGE, "comment": "outsider attempt" },
                        "subject": raw_subject,
                        "createdBy": outsider_did.as_str(),
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(outsider_emit_resp.status(), StatusCode::FORBIDDEN);

    // Mixed getRecords batch: allowed space URI + forbidden space URI + public URI returns 200
    // with recordViewNotFound for the out-of-scope space URI without poisoning the batch.
    let forbidden_space_uri = format!(
        "at:space/did:plc:forbiddenspace0000000001/app.bsky.feed.post/other/{author_did_str}/app.bsky.feed.post/3kforbid0001"
    );
    let mixed_query = [&subject_uri, &forbidden_space_uri, &public_post_uri]
        .iter()
        .map(|u| {
            format!(
                "uris={}",
                url::form_urlencoded::byte_serialize(u.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let mixed_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/tools.ozone.moderation.getRecords?{mixed_query}"
                ))
                .header("x-mod-service-token", mod_service_token)
                .header("x-moderator-did", moderator_did.as_str())
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(mixed_resp.status(), StatusCode::OK);
    let mixed_body: Value =
        serde_json::from_slice(&mixed_resp.into_body().collect().await?.to_bytes())?;
    let mixed_records = mixed_body["records"]
        .as_array()
        .ok_or_else(|| anyhow!("expected records array in mixed getRecords: {mixed_body}"))?;
    assert_eq!(mixed_records.len(), 3, "mixed getRecords: {mixed_body}");
    assert_eq!(
        mixed_records[0]["$type"],
        "tools.ozone.moderation.defs#recordViewDetail"
    );
    assert_eq!(mixed_records[0]["uri"], subject_uri);
    assert_eq!(
        mixed_records[1]["$type"],
        "tools.ozone.moderation.defs#recordViewNotFound"
    );
    assert_eq!(mixed_records[1]["uri"], forbidden_space_uri);
    assert_eq!(
        mixed_records[2]["$type"],
        "tools.ozone.moderation.defs#recordViewDetail"
    );
    assert_eq!(mixed_records[2]["uri"], public_post_uri);

    // 4. Full action matrix across SpaceRecord, SpaceMember, and Space + on-PDS label verification.
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: moderator_did.clone(),
    };
    let matrix_ctx = SpaceSubjectMatrixCtx {
        host: &host,
        runtime: &runtime,
        wire_client: &wire_client,
        pg: &pg,
        labeler_did: &labeler_did,
        moderator_did: &moderator_did,
        mod_caller: &mod_caller,
        space_ref: &space_ref,
    };

    exercise_space_subject_matrix(
        &matrix_ctx,
        &subject,
        &raw_subject,
        &subject_uri,
        Some(post_cid.as_str()),
        "space-record-label",
    )
    .await?;
    exercise_space_subject_matrix(
        &matrix_ctx,
        &member_subject,
        &raw_member_subject,
        &author_did_str,
        None,
        "space-member-label",
    )
    .await?;
    exercise_space_subject_matrix(
        &matrix_ctx,
        &space_subject,
        &raw_space_subject,
        &space_ref.to_string(),
        None,
        "space-root-label",
    )
    .await?;

    // 4b. Detail view `labels` hydration for space post via HTTP getRecord.
    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &subject,
        &raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": ["space-detail-label"],
            "negateLabelVals": [],
            "comment": "hydrate space detail label"
        }),
    )
    .await?;
    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);

    let space_get_record_uri = format!(
        "/xrpc/tools.ozone.moderation.getRecord?uri={}",
        url::form_urlencoded::byte_serialize(subject_uri.as_bytes()).collect::<String>()
    );
    let (st, rec_after_label) =
        fetch_json_with_bearer(&app, &space_get_record_uri, &mod_jwt_get_record).await?;
    assert_eq!(st, StatusCode::OK);
    let space_labels = rec_after_label["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("expected labels array in space getRecord: {rec_after_label}"))?;
    assert!(
        space_labels
            .iter()
            .any(|l| l["val"].as_str() == Some("space-detail-label")),
        "expected space-detail-label in space getRecord labels: {space_labels:?}"
    );

    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &subject,
        &raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [],
            "negateLabelVals": ["space-detail-label"],
            "comment": "negate space detail label"
        }),
    )
    .await?;
    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);

    let (st, rec_after_negate) =
        fetch_json_with_bearer(&app, &space_get_record_uri, &mod_jwt_get_record).await?;
    assert_eq!(st, StatusCode::OK);
    let space_labels_after = rec_after_negate["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("expected labels array after negate: {rec_after_negate}"))?;
    assert!(
        space_labels_after.is_empty(),
        "expected empty labels after negate, got: {space_labels_after:?}"
    );

    // 5. SpaceMember takedown & ban lifecycle + banned-member rejection + own-ban appeal.
    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &member_subject,
        &raw_member_subject,
        json!({
            "$type": EVT_TAKEDOWN,
            "durationInHours": 2,
            "comment": "temp space member ban"
        }),
    )
    .await?;
    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);
    let member_td_rkey = assert_space_label_on_pds(
        &wire_client,
        &labeler_did,
        &space_ref,
        &member_subject,
        &author_did_str,
        None,
        TAKEDOWN_LABEL_VAL,
    )
    .await?;

    let ban_row = pg
        .query_one(
            "SELECT banned_by, reason, expires_at FROM rsky_mod.space_bans \
             WHERE tenant_did = $1 AND space_uri = $2 AND member_did = $3",
            &[
                &labeler_did.as_str(),
                &space_ref.to_string(),
                &author_did_str,
            ],
        )
        .await?;
    let banned_by: String = ban_row.get("banned_by");
    let ban_reason: Option<String> = ban_row.get("reason");
    let ban_expires_at: Option<String> = ban_row.get("expires_at");
    assert_eq!(banned_by, moderator_did_str);
    assert_eq!(ban_reason.as_deref(), Some("temp space member ban"));
    let member_suspend_until: Option<String> = pg
        .query_one(
            "SELECT suspend_until FROM rsky_mod.space_subject_status \
             WHERE tenant_did = $1 AND subject_key = $2",
            &[&labeler_did.as_str(), &member_subject.canonical_key()],
        )
        .await?
        .get(0);
    assert!(ban_expires_at.is_some());
    assert_eq!(ban_expires_at, member_suspend_until);

    // Banned member's non-appeal report is rejected with anti-oracle Forbidden.
    let banned_report_err = host
        .create_report(
            &reporter_caller,
            CreateReportCmd {
                subject: subject.clone(),
                raw_subject: raw_subject.clone(),
                reason_type: REASON_SPAM.to_owned(),
                reason: Some("banned member report attempt".to_owned()),
            },
        )
        .await
        .err()
        .ok_or_else(|| anyhow!("expected banned member non-appeal report to fail"))?;
    match banned_report_err {
        ModError::Forbidden(msg) => assert_eq!(msg, NO_SPACE_ACCESS_MSG),
        other => bail!("expected Forbidden anti-oracle error for banned member, got {other:?}"),
    }

    // Banned member's own-ban appeal on their own SpaceMember subject is allowed.
    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: member_subject.clone(),
            raw_subject: raw_member_subject.clone(),
            reason_type: REASON_APPEAL.to_owned(),
            reason: Some("appealing my space ban".to_owned()),
        },
    )
    .await?;
    let appeal_row = pg
        .query_one(
            "SELECT appealed, review_state FROM rsky_mod.space_subject_status \
             WHERE tenant_did = $1 AND subject_key = $2",
            &[&labeler_did.as_str(), &member_subject.canonical_key()],
        )
        .await?;
    assert_eq!(appeal_row.get::<_, Option<bool>>("appealed"), Some(true));
    assert_eq!(
        appeal_row.get::<_, String>("review_state"),
        REVIEW_ESCALATED
    );

    // Reverse takedown removes the ban row, deletes the on-PDS !takedown record, and allows reporting again.
    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &member_subject,
        &raw_member_subject,
        json!({ "$type": EVT_REVERSE_TAKEDOWN, "comment": "unban member" }),
    )
    .await?;
    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);
    assert_space_label_absent_on_pds(&wire_client, &labeler_did, &space_ref, &member_td_rkey)
        .await?;

    let ban_count: i64 = pg
        .query_one(
            "SELECT COUNT(*) FROM rsky_mod.space_bans \
             WHERE tenant_did = $1 AND space_uri = $2 AND member_did = $3",
            &[
                &labeler_did.as_str(),
                &space_ref.to_string(),
                &author_did_str,
            ],
        )
        .await?
        .get(0);
    assert_eq!(ban_count, 0, "expected space_bans row removed on unban");

    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: subject.clone(),
            raw_subject: raw_subject.clone(),
            reason_type: REASON_SPAM.to_owned(),
            reason: Some("report after unban".to_owned()),
        },
    )
    .await?;

    // 6. Active moderation on the public post + signed subscribeLabels WS verification +
    // getRecord / getRepo `labels` hydration.
    let public_subject =
        ModSubject::parse_record_uri(&public_post_uri, Some(public_post_cid.clone()))?;
    let raw_public_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": public_post_uri,
        "cid": public_post_cid,
    });
    let public_mod_caller = VerifiedCaller::ServiceAuth {
        did: moderator_did.clone(),
        lxm: Nsid::parse(LXM_EMIT_EVENT)?,
    };

    host.create_report(
        &reporter_caller,
        CreateReportCmd {
            subject: public_subject.clone(),
            raw_subject: raw_public_subject.clone(),
            reason_type: REASON_SPAM.to_owned(),
            reason: Some("wire e2e public post report".to_owned()),
        },
    )
    .await?;

    for ev in [
        json!({ "$type": EVT_ESCALATE, "comment": "public escalate" }),
        json!({ "$type": EVT_ACKNOWLEDGE, "comment": "public ack" }),
        json!({ "$type": EVT_COMMENT, "comment": "public note" }),
        json!({ "$type": EVT_TAG, "add": ["pub-tag"], "remove": [] }),
        json!({ "$type": EVT_TAG, "add": [], "remove": ["pub-tag"] }),
        json!({ "$type": EVT_MUTE, "durationInHours": 2, "comment": "public mute" }),
        json!({ "$type": EVT_UNMUTE, "comment": "public unmute" }),
        json!({ "$type": EVT_TAKEDOWN, "comment": "public takedown" }),
        json!({ "$type": EVT_REVERSE_TAKEDOWN, "comment": "public reverse takedown" }),
    ] {
        emit_space_event(
            &host,
            &public_mod_caller,
            &moderator_did,
            &public_subject,
            &raw_public_subject,
            ev,
        )
        .await?;
    }

    // Emit a signed label on the public post.
    let public_label_val = "wire-public-label";
    emit_space_event(
        &host,
        &public_mod_caller,
        &moderator_did,
        &public_subject,
        &raw_public_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [public_label_val],
            "negateLabelVals": [],
            "comment": "public wire label"
        }),
    )
    .await?;

    let pub_label_row = pg
        .query_one(
            "SELECT uri, cid, val, neg, sig FROM public.label WHERE uri = $1 AND val = $2",
            &[&public_post_uri, &public_label_val],
        )
        .await?;
    assert_eq!(pub_label_row.get::<_, String>("uri"), public_post_uri);
    assert_eq!(pub_label_row.get::<_, String>("cid"), public_post_cid);
    assert_eq!(pub_label_row.get::<_, String>("val"), public_label_val);
    assert!(!pub_label_row.get::<_, bool>("neg"));
    assert!(pub_label_row.get::<_, Option<Vec<u8>>>("sig").is_some());

    // Serve the router on an ephemeral loopback port and verify com.atproto.label.subscribeLabels
    // streams the signed DAG-CBOR label frame matching the tenant's public key.
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let ws_port = ws_listener.local_addr()?.port();
    let app_for_ws = app.clone();
    let ws_server = tokio::spawn(async move {
        let _ = axum::serve(ws_listener, app_for_ws).await;
    });

    let ws_url =
        format!("ws://127.0.0.1:{ws_port}/xrpc/com.atproto.label.subscribeLabels?cursor=0");
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await?;

    let expected_pk = public_key_from_secret(&secret_key_from_hex(LABELER_SIGNING_KEY_HEX)?);
    let mut verified_ws_label = false;
    for _ in 0..16 {
        let next = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
            .await
            .map_err(|_| anyhow!("timed out waiting for subscribeLabels frame"))?;
        let Some(Ok(Message::Binary(bytes))) = next else {
            bail!("expected binary CBOR frame on subscribeLabels");
        };
        let decoded: DecodedFrame<SubscribeLabelsMsg> = decode_frame(&bytes)
            .map_err(|e| anyhow!("decode subscribeLabels frame failed: {e}"))?;
        let DecodedFrame::Message { t, body } = decoded else {
            bail!("unexpected error frame on subscribeLabels");
        };
        assert_eq!(t.as_deref(), Some("#labels"));
        for lbl in body.labels {
            if lbl.uri == public_post_uri && lbl.val == public_label_val {
                assert_eq!(lbl.src, labeler_did_str);
                assert_eq!(lbl.cid.as_deref(), Some(public_post_cid.as_str()));
                assert_ne!(lbl.neg, Some(true));
                let sig_bytes = lbl
                    .sig
                    .clone()
                    .ok_or_else(|| anyhow!("expected signature on streamed label"))?;
                let sig_arr: [u8; 64] = sig_bytes
                    .try_into()
                    .map_err(|_| anyhow!("expected 64-byte secp256k1 signature"))?;
                let mut unsigned = lbl;
                unsigned.sig = None;
                assert!(
                    verify_dag_cbor(&unsigned, &sig_arr, &expected_pk)?,
                    "subscribeLabels DAG-CBOR label signature must verify against tenant public key"
                );
                verified_ws_label = true;
                break;
            }
        }
        if verified_ws_label {
            break;
        }
    }
    assert!(
        verified_ws_label,
        "did not observe {public_label_val} on subscribeLabels stream"
    );
    drop(ws_stream);
    ws_server.abort();

    // Detail view `labels` hydration for public post via HTTP getRecord.
    let public_get_record_uri = format!(
        "/xrpc/tools.ozone.moderation.getRecord?uri={}",
        url::form_urlencoded::byte_serialize(public_post_uri.as_bytes()).collect::<String>()
    );
    let (st, pub_rec_view) =
        fetch_json_with_bearer(&app, &public_get_record_uri, &mod_jwt_get_record).await?;
    assert_eq!(st, StatusCode::OK);
    let pub_rec_labels = pub_rec_view["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("expected labels array in public getRecord: {pub_rec_view}"))?;
    assert!(
        pub_rec_labels
            .iter()
            .any(|l| l["val"].as_str() == Some(public_label_val)),
        "expected {public_label_val} in public getRecord labels: {pub_rec_labels:?}"
    );

    emit_space_event(
        &host,
        &public_mod_caller,
        &moderator_did,
        &public_subject,
        &raw_public_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [],
            "negateLabelVals": [public_label_val],
            "comment": "negate public wire label"
        }),
    )
    .await?;
    let (st, pub_rec_after) =
        fetch_json_with_bearer(&app, &public_get_record_uri, &mod_jwt_get_record).await?;
    assert_eq!(st, StatusCode::OK);
    let pub_rec_labels_after = pub_rec_after["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("expected labels array after negate: {pub_rec_after}"))?;
    assert!(
        pub_rec_labels_after.is_empty(),
        "expected empty labels on public getRecord after negate, got: {pub_rec_labels_after:?}"
    );

    // Detail view `labels` hydration for author DID via HTTP getRepo.
    let author_account_subject = ModSubject::Account(reporter_did.clone());
    let raw_author_subject = json!({
        "$type": "com.atproto.admin.defs#repoRef",
        "did": author_did_str,
    });
    let repo_label_val = "wire-repo-label";
    emit_space_event(
        &host,
        &public_mod_caller,
        &moderator_did,
        &author_account_subject,
        &raw_author_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [repo_label_val],
            "negateLabelVals": [],
            "comment": "repo wire label"
        }),
    )
    .await?;

    let get_repo_uri = format!(
        "/xrpc/tools.ozone.moderation.getRepo?did={}",
        url::form_urlencoded::byte_serialize(author_did_str.as_bytes()).collect::<String>()
    );
    let (st, repo_view) = fetch_json_with_bearer(&app, &get_repo_uri, &mod_jwt_get_repo).await?;
    assert_eq!(st, StatusCode::OK);
    let repo_labels = repo_view["labels"]
        .as_array()
        .ok_or_else(|| anyhow!("expected labels array in getRepo: {repo_view}"))?;
    assert!(
        repo_labels
            .iter()
            .any(|l| l["val"].as_str() == Some(repo_label_val)),
        "expected {repo_label_val} in getRepo labels: {repo_labels:?}"
    );

    emit_space_event(
        &host,
        &public_mod_caller,
        &moderator_did,
        &author_account_subject,
        &raw_author_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": [],
            "negateLabelVals": [repo_label_val],
            "comment": "negate repo wire label"
        }),
    )
    .await?;
    let (st, repo_view_after) =
        fetch_json_with_bearer(&app, &get_repo_uri, &mod_jwt_get_repo).await?;
    assert_eq!(st, StatusCode::OK);
    let repo_labels_after = repo_view_after["labels"].as_array().ok_or_else(|| {
        anyhow!("expected labels array in getRepo after negate: {repo_view_after}")
    })?;
    assert!(
        repo_labels_after.is_empty(),
        "expected empty labels on getRepo after negate, got: {repo_labels_after:?}"
    );

    // 10. Tiered ReporterStanding::CidCapabilityRequired against real rsky-pds.
    let cid_cap_gate = Arc::new(SpaceReportGate::new(
        Arc::new(CidCapabilityReporter),
        Some((wire_client.clone(), labeler_did.clone())),
    ));
    let cid_cap_host = OzoneHost::new(
        host.tenant().clone(),
        runtime.authorizer.clone(),
        Arc::new(SystemClock),
        ModerationStorage::Postgres {
            ozone: Arc::new(OzonePgStore::new(pool.clone())),
        },
    )
    .with_space_report_gate(cid_cap_gate);
    let cidless_subject = ModSubject::parse_record_uri(&subject_uri, None)?;
    let wrong_cid_subject =
        ModSubject::parse_record_uri(&subject_uri, Some("bafyreiwrongwirecid00000001".to_owned()))?;
    let missing_cid_subject = ModSubject::parse_record_uri(&missing_uri, Some(post_cid.clone()))?;
    let mut cap_denials = Vec::new();
    for (denied_subject, denied_raw) in [
        (
            cidless_subject,
            json!({ "$type": "com.atproto.repo.strongRef", "uri": subject_uri }),
        ),
        (space_subject.clone(), raw_space_subject.clone()),
        (
            wrong_cid_subject,
            json!({ "$type": "com.atproto.repo.strongRef", "uri": subject_uri, "cid": "bafyreiwrongwirecid00000001" }),
        ),
        (
            missing_cid_subject,
            json!({ "$type": "com.atproto.repo.strongRef", "uri": missing_uri, "cid": post_cid }),
        ),
    ] {
        let err = cid_cap_host
            .create_report(
                &outsider_caller,
                CreateReportCmd {
                    subject: denied_subject,
                    raw_subject: denied_raw,
                    reason_type: "com.atproto.moderation.defs#reasonSpam".to_owned(),
                    reason: Some("cid cap denial".to_owned()),
                },
            )
            .await
            .expect_err("CID-capability fallback must fail closed");
        assert!(matches!(err, ModError::Forbidden(_)), "{err:?}");
        cap_denials.push(err.client_message());
    }
    assert!(
        cap_denials.windows(2).all(|w| w[0] == w[1]),
        "all CID-capability denials must be byte-identical: {cap_denials:?}"
    );

    let cap_ok = cid_cap_host
        .create_report(
            &outsider_caller,
            CreateReportCmd {
                subject: subject.clone(),
                raw_subject: raw_subject.clone(),
                reason_type: "com.atproto.moderation.defs#reasonSpam".to_owned(),
                reason: Some("cid cap ok".to_owned()),
            },
        )
        .await?;
    let cap_ok_json = serde_json::to_value(&cap_ok)?;
    assert!(
        !cap_ok_json
            .to_string()
            .contains("hello real permissioned space wire"),
        "createReport response must never leak hydrated record content: {cap_ok_json}"
    );
    let cap_snap: Option<Value> = pg
        .query_one(
            "SELECT snapshot_json FROM rsky_mod.space_report \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?
        .get(0);
    assert_eq!(
        cap_snap
            .as_ref()
            .and_then(|v| v.pointer("/cid"))
            .and_then(Value::as_str),
        Some(post_cid.as_str())
    );

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn pg_space_takedown_duration_auto_reversal_e2e() -> Result<()> {
    let _lock: OwnedMutexGuard<()> = db_test_lock().lock_owned().await;
    let pds_bin = find_workspace_binary("RSKY_PDS_BIN", "rsky-pds")?;

    let tmp = TempDirGuard::create("rsky-mod-space-reverser")?;
    let pds_port = free_port()?;
    let pds_url = format!("http://127.0.0.1:{pds_port}");
    let pds_public_url = format!("http://localhost:{pds_port}");

    let plc_state = FakePlcState::new();
    let plc_port = start_fake_plc(plc_state.clone()).await?;
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    let _pds_guard = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    wait_for_health(&http, &pds_url, "rsky-pds").await?;

    let (authority_did_str, authority_jwt) =
        create_pds_account(&http, &pds_url, "rev-authority").await?;
    let (author_did_str, author_jwt) = create_pds_account(&http, &pds_url, "rev-author").await?;
    let (labeler_did_str, labeler_jwt) = create_pds_account(&http, &pds_url, "rev-labeler").await?;
    let (moderator_did_str, _moderator_jwt) =
        create_pds_account(&http, &pds_url, "rev-moderator").await?;

    let authority_did_key =
        plc_state.verify_registered_did_key(&authority_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;

    let (_alpha, _beta, space_ref) = provision_memberspace(
        &http,
        &pds_url,
        &authority_jwt,
        "com.example.community",
        &[&author_did_str, &labeler_did_str],
    )
    .await?;

    let post_rkey = "3krevpost0001";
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
                "text": "temporary takedown target",
                "createdAt": "2026-12-18T12:00:00.000Z",
            }
        }))
        .send()
        .await?;
    if !post_resp.status().is_success() {
        let body = post_resp.text().await.unwrap_or_default();
        bail!("createRecord failed: {body}");
    }
    let post_body: Value = post_resp.json().await?;
    let post_cid = post_body["cid"]
        .as_str()
        .ok_or_else(|| anyhow!("missing cid"))?
        .to_owned();

    let labeler_did = Did::parse(labeler_did_str)?;
    let reporter_did = Did::parse(author_did_str.clone())?;
    let moderator_did = Did::parse(moderator_did_str)?;

    let wire_client = Arc::new(RealSpaceWireClient::new(
        http,
        pds_url,
        pds_public_url,
        authority_did_key,
        labeler_jwt,
    )?);

    let pool = pg_pool()?;
    let pg = pool.get().await?;
    truncate_test_tables(&pg).await?;

    // Start FakeClock 2 hours in the past so advancing +2h lands on real wall-clock time,
    // keeping real rsky-pds delegation token expiry checks valid on both create and delete.
    let fake_clock = Arc::new(FakeClock::new(
        SystemClock.now() - chrono::Duration::hours(2),
    ));
    let clock: Arc<dyn Clock> = Arc::clone(&fake_clock) as Arc<dyn Clock>;
    let ozone_store = Arc::new(OzonePgStore::new(pool.clone()));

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
            allowed_did: reporter_did,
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
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens::default(),
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(
        OzoneHost::new(
            tenant,
            runtime.authorizer.clone(),
            Arc::clone(&clock),
            ModerationStorage::Postgres { ozone: ozone_store },
        )
        .with_space_report_gate(runtime.report_gate.clone()),
    );
    let runner = DaemonRunner::new(DaemonConfig::default(), Arc::clone(&host))?;

    let subject_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/{post_rkey}");
    let subject = ModSubject::parse_record_uri(&subject_uri, Some(post_cid.clone()))?;
    let raw_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": subject_uri,
        "cid": post_cid,
    });
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: moderator_did.clone(),
    };

    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &subject,
        &raw_subject,
        json!({
            "$type": EVT_TAKEDOWN,
            "durationInHours": 1,
            "comment": "auto-reversing space takedown"
        }),
    )
    .await?;

    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);
    let rkey = assert_space_label_on_pds(
        &wire_client,
        &labeler_did,
        &space_ref,
        &subject,
        &subject_uri,
        Some(post_cid.as_str()),
        TAKEDOWN_LABEL_VAL,
    )
    .await?;

    // Before expiry: event reverser does nothing.
    assert_eq!(runner.run_event_reverser_once().await?, DaemonRun::Ran(0));

    // Advance past durationInHours (1h) -> event reverser reverses takedown & enqueues outbox delete.
    fake_clock.advance(chrono::Duration::hours(2));
    assert_eq!(runner.run_event_reverser_once().await?, DaemonRun::Ran(1));

    let status_row = pg
        .query_one(
            "SELECT takendown, suspend_until FROM rsky_mod.space_subject_status \
             WHERE tenant_did = $1 AND subject_key = $2",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?;
    assert!(!status_row.get::<_, bool>("takendown"));
    assert!(status_row
        .get::<_, Option<String>>("suspend_until")
        .is_none());

    // Drain outbox -> real rsky-pds deleteRecord removes the com.atproto.label.record.
    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);
    let last_status: String = pg
        .query_one(
            "SELECT status FROM rsky_mod.space_label_outbox \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?
        .get(0);
    assert_eq!(last_status, STATUS_DELIVERED);
    assert_space_label_absent_on_pds(&wire_client, &labeler_did, &space_ref, &rkey).await?;

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn pg_space_outbox_permanent_failure_e2e() -> Result<()> {
    let _lock: OwnedMutexGuard<()> = db_test_lock().lock_owned().await;
    let pds_bin = find_workspace_binary("RSKY_PDS_BIN", "rsky-pds")?;

    let tmp = TempDirGuard::create("rsky-mod-space-outbox-perm")?;
    let pds_port = free_port()?;
    let pds_url = format!("http://127.0.0.1:{pds_port}");
    let pds_public_url = format!("http://localhost:{pds_port}");

    let plc_state = FakePlcState::new();
    let plc_port = start_fake_plc(plc_state.clone()).await?;
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    let _pds_guard = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    wait_for_health(&http, &pds_url, "rsky-pds").await?;

    let (authority_did_str, authority_jwt) =
        create_pds_account(&http, &pds_url, "perm-authority").await?;
    let (author_did_str, _author_jwt) = create_pds_account(&http, &pds_url, "perm-author").await?;
    let (labeler_did_str, labeler_jwt) =
        create_pds_account(&http, &pds_url, "perm-labeler").await?;
    let (moderator_did_str, _moderator_jwt) =
        create_pds_account(&http, &pds_url, "perm-moderator").await?;

    let authority_did_key =
        plc_state.verify_registered_did_key(&authority_did_str, EXPECTED_PLC_PDS_ENDPOINT)?;
    let (_alpha, _beta, space_ref) = provision_memberspace(
        &http,
        &pds_url,
        &authority_jwt,
        "com.example.community",
        &[&author_did_str, &labeler_did_str],
    )
    .await?;

    let labeler_did = Did::parse(labeler_did_str)?;
    let reporter_did = Did::parse(author_did_str.clone())?;
    let moderator_did = Did::parse(moderator_did_str)?;

    let wire_client = Arc::new(RealSpaceWireClient::new(
        http,
        pds_url,
        pds_public_url,
        authority_did_key,
        labeler_jwt,
    )?);
    let fault_client = Arc::new(FaultInjectingWireClient::new(wire_client));
    fault_client.set_fail_create_permanent(true);

    let pool = pg_pool()?;
    let pg = pool.get().await?;
    truncate_test_tables(&pg).await?;

    let ozone_store = Arc::new(OzonePgStore::new(pool.clone()));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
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
            allowed_did: reporter_did,
        }),
        labeler_client: fault_client,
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
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens::default(),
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

    let subject_uri = format!("{space_ref}/{author_did_str}/app.bsky.feed.post/3kpermpost001");
    let subject = ModSubject::parse_record_uri(&subject_uri, None)?;
    let raw_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": subject_uri,
        "cid": "",
    });
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: moderator_did.clone(),
    };

    let metrics = runtime.outbox_worker.metrics();
    let before = OutboxMetrics::get(&metrics.failed_permanent_total);

    emit_space_event(
        &host,
        &mod_caller,
        &moderator_did,
        &subject,
        &raw_subject,
        json!({
            "$type": EVT_LABEL,
            "createLabelVals": ["perm-fail-label"],
            "negateLabelVals": [],
            "comment": "trigger permanent outbox error"
        }),
    )
    .await?;

    assert_eq!(runtime.outbox_worker.drain_once().await?, 1);

    let outbox_row = pg
        .query_one(
            "SELECT status, last_error, attempts FROM rsky_mod.space_label_outbox \
             WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&labeler_did.as_str(), &subject.canonical_key()],
        )
        .await?;
    let status: String = outbox_row.get("status");
    let last_error: Option<String> = outbox_row.get("last_error");
    let attempts: i32 = outbox_row.get("attempts");
    assert_eq!(status, STATUS_FAILED_PERMANENT);
    assert_eq!(attempts, 1);
    assert!(
        last_error
            .as_deref()
            .is_some_and(|m| m.contains("injected permanent test error")),
        "expected injected permanent error in last_error, got: {last_error:?}"
    );
    assert_eq!(
        OutboxMetrics::get(&metrics.failed_permanent_total),
        before + 1
    );

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn space_get_blob_aborts_streaming_oversize_body_without_buffering() -> Result<()> {
    use std::sync::atomic::AtomicUsize;

    let chunks_sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&chunks_sent);
    let app = Router::new().route(
        "/xrpc/com.atproto.space.getBlob",
        get(move || {
            let counter = Arc::clone(&counter);
            async move {
                let stream = futures::stream::unfold((0usize, counter), |(i, c)| async move {
                    if i >= 64 {
                        return None;
                    }
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let chunk: Result<Vec<u8>, std::io::Error> = Ok(vec![0xab; 1024]);
                    Some((chunk, (i + 1, c)))
                });
                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "image/png")
                    .body(axum::body::Body::from_stream(stream))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let wire = RealSpaceWireClient::new(
        reqwest::Client::new(),
        base.clone(),
        base,
        "did:key:unused".to_owned(),
        "unused".to_owned(),
    )?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .saturating_add(3600);
    if let Ok(mut guard) = wire.cached_cred.lock() {
        *guard = Some(("dummy-cred".to_owned(), far_future));
    }

    let labeler = Did::parse("did:plc:labeleroversize00000001")?;
    let err = wire
        .space_get_blob(
            &labeler,
            SpaceGetBlob {
                space: "at:space/did:plc:authoversize00000000001/app.bsky.feed.post/s1".to_owned(),
                repo: "did:plc:authoroversize000000001".to_owned(),
                cid: "bafkreioversize".to_owned(),
                max_bytes: 1024,
                subject_uri: None,
            },
        )
        .await
        .err()
        .ok_or_else(|| anyhow!("expected TooLarge error"))?;
    server.abort();
    assert!(matches!(err, LabelerCallError::TooLarge), "got {err:?}");
    let sent = chunks_sent.load(Ordering::SeqCst);
    assert!(
        sent < 16,
        "expected stream to abort well before all 64 chunks, sent {sent}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres-and-space-binaries"]
async fn space_report_http_returns_429_when_rate_limit_exceeded() -> Result<()> {
    use chrono::TimeZone;
    use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
    use rsky_crypto::constants::SECP256K1_JWT_ALG;
    use rsky_crypto::did::format_did_key;
    use rsky_moderation::space_remote::{
        ReportRateLimit, ReporterAccessChecker, ReporterStanding, SpaceReportGate,
    };
    use rsky_oauth::service_jwt::{
        create_service_jwt, ServiceJwtError, ServiceJwtPayload, SigningKeyResolver,
    };
    use tower::ServiceExt as _;

    const LABELER_DID: &str = "did:plc:rl429labeler0000000001";
    const REPORTER_DID: &str = "did:plc:rl429reporter000000001";
    const SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    struct AllowReporter;
    #[async_trait]
    impl ReporterAccessChecker for AllowReporter {
        async fn can_report(
            &self,
            _reporter: &Did,
            _subject: &ModSubject,
            _is_appeal: bool,
        ) -> Result<ReporterStanding, ModError> {
            Ok(ReporterStanding::Verified)
        }
    }

    struct AllowWithActor;
    #[async_trait]
    impl ModerationAuthorizer for AllowWithActor {
        async fn authorize_command(
            &self,
            caller: &VerifiedCaller,
            _tenant: &TenantView,
            _action: ActionKind,
            _subject: Option<&ModSubject>,
        ) -> Result<AuthzDecision, ModError> {
            let actor_did = match caller {
                VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
                VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did.clone()),
                _ => None,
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
                can_read_public: true,
                space_access: SpaceReadFilter::AllForTenant,
            })
        }
    }

    struct StaticKey(String);
    #[async_trait]
    impl SigningKeyResolver for StaticKey {
        async fn resolve_signing_key(
            &self,
            _iss: &str,
            _force_refresh: bool,
        ) -> Result<String, ServiceJwtError> {
            Ok(self.0.clone())
        }
    }

    let db_mutex = db_test_lock();
    let _lock = db_mutex.lock().await;
    let pool = pg_pool()?;
    rsky_moderation::store::space_pg::run_space_migrations(&pool).await?;
    let ozone = Arc::new(OzonePgStore::new(pool));
    let clock = Arc::new(FakeClock::new(
        chrono::Utc
            .timestamp_opt(1_800_000_050, 0)
            .single()
            .ok_or_else(|| anyhow!("invalid ts"))?,
    ));
    let gate = Arc::new(SpaceReportGate::with_clock_and_rate_limit(
        Arc::new(AllowReporter),
        None,
        clock.clone(),
        ReportRateLimit {
            max_requests: 1,
            window_secs: 60,
            max_tracked_reporters: 16,
        },
    ));
    let tenant = TenantConfig {
        labeler_did: Did::parse(LABELER_DID)?,
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens::default(),
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(
        OzoneHost::new(
            tenant,
            Arc::new(AllowWithActor),
            clock,
            ModerationStorage::Postgres { ozone },
        )
        .with_space_report_gate(gate),
    );
    let sk = secret_key_from_hex(SK_HEX).map_err(|e| anyhow!("{e}"))?;
    let pk = public_key_from_secret(&sk);
    let did_key = format_did_key(
        SECP256K1_JWT_ALG.to_owned(),
        pk.serialize_uncompressed().to_vec(),
    )
    .map_err(|e| anyhow!("{e}"))?;
    let jwt = create_service_jwt(
        &ServiceJwtPayload {
            iss: REPORTER_DID.to_owned(),
            aud: LABELER_DID.to_owned(),
            exp: 1_800_000_600,
            iat: Some(1_800_000_000),
            lxm: Some("com.atproto.moderation.createReport".to_owned()),
            jti: Some("rl429-jti".to_owned()),
        },
        SECP256K1_JWT_ALG,
        |msg| {
            rsky_common::sign::sign_sha256_bytes(msg, &sk)
                .map(|sig| sig.to_vec())
                .map_err(|_| ServiceJwtError::BadJwtSignature)
        },
    )
    .map_err(|e| anyhow!("{e}"))?;
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKey(did_key)),
        sequencer: None,
    })?;
    let body = json!({
        "reasonType": "com.atproto.moderation.defs#reasonSpam",
        "subject": {
            "$type": "com.atproto.repo.strongRef",
            "uri": format!("at:space/did:plc:rl429auth000000000000001/app.bsky.feed.post/s1/did:plc:rl429author00000000001/app.bsky.feed.post/p{}", std::process::id()),
            "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
        }
    })
    .to_string();

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.moderation.createReport")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from(body.clone()))?,
        )
        .await?;
    assert_eq!(first.status(), StatusCode::OK);

    let second = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.moderation.createReport")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from(body))?,
        )
        .await?;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = second.into_body().collect().await?.to_bytes();
    let err: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(err["error"], "RateLimitExceeded");
    Ok(())
}
