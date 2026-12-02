//! Group creation, identity, activation, deactivation, deletion, domains,
//! recovery keys, the public repo, live migration, and account import.

pub mod handlers;
pub mod identity;
pub mod import;
pub mod migration;
pub mod outbound;
pub mod plc;
pub mod recovery;
pub mod repo;

use crate::error::{GroupHostError, Result};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use crate::store::lifecycle::{GroupDetail, GroupStatus};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsky_space_host::signing::Signer;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const NS: &str = "org.atgrp";
const SERVICE_JWT_TTL_SECS: i64 = 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(identity::routes())
        .merge(handlers::routes())
        .merge(recovery::routes())
        .merge(repo::routes())
        .merge(migration::routes())
        .merge(import::routes())
}

/// An XRPC error carrying the lexicon's own error name.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }

    pub fn bad(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }
}

/// Storage-layer errors name a lexicon error by prefixing their message
/// with it, as `RecordNotFound: a.b.c/1`.
fn named_code(message: &str) -> Option<(&str, &str)> {
    let (code, rest) = message.split_once(": ")?;
    let named = code.len() > 1
        && code.starts_with(|c: char| c.is_ascii_uppercase())
        && code.chars().all(|c| c.is_ascii_alphanumeric());
    named.then_some((code, rest))
}

impl From<GroupHostError> for ApiError {
    fn from(e: GroupHostError) -> Self {
        let message = e.to_string();
        let plain = matches!(
            e,
            GroupHostError::BadRequest(_)
                | GroupHostError::NotFound(_)
                | GroupHostError::Conflict(_)
        );
        match named_code(&message).filter(|_| plain) {
            Some((code, rest)) => Self::new(e.status(), code, rest),
            None => Self::new(e.status(), e.code(), message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(error = %self.code, message = %self.message, "request failed");
        }
        let body = json!({ "error": self.code, "message": self.message });
        (self.status, Json(body)).into_response()
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<&str> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| GroupHostError::Unauthorized("authorization required".into()))?;
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("DPoP "))
        .ok_or_else(|| GroupHostError::Unauthorized("unsupported authorization scheme".into()))
}

/// The DID of whoever is calling. No token is accepted until a verifier
/// that checks its signature is wired in here.
#[cfg(not(test))]
pub fn extract_actor_did(headers: &HeaderMap) -> Result<String> {
    bearer_token(headers)?;
    Err(GroupHostError::Unauthorized(
        "no verifier accepts this token".into(),
    ))
}

/// The DID a test bearer token names: the acting member (`act.sub`), a
/// service token's issuer (`iss`, when it names an `lxm`), or the subject.
#[cfg(test)]
pub fn extract_actor_did(headers: &HeaderMap) -> Result<String> {
    let claims = jwt_claims(bearer_token(headers)?)?;
    if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
        if exp < chrono::Utc::now().timestamp() {
            return Err(GroupHostError::OAuth("token expired".into()));
        }
    }
    let did = claims
        .pointer("/act/sub")
        .or_else(|| claims.get("lxm").and(claims.get("iss")))
        .or_else(|| claims.get("sub"))
        .and_then(Value::as_str)
        .filter(|d| d.starts_with("did:"))
        .ok_or_else(|| GroupHostError::OAuth("token names no caller".into()))?;
    Ok(did.to_string())
}

pub fn optional_actor(headers: &HeaderMap) -> Option<String> {
    extract_actor_did(headers).ok()
}

/// The claims of a compact JWT, unverified.
pub fn jwt_claims(token: &str) -> Result<Value> {
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| GroupHostError::OAuth("malformed token".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| GroupHostError::OAuth("malformed token payload".into()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| GroupHostError::OAuth("malformed token claims".into()))
}

/// Fails unless the policy lets `actor` perform `action` on `group`.
pub async fn require(
    state: &AppState,
    group: &str,
    actor: &str,
    action: GroupAction,
) -> Result<()> {
    match state
        .policy
        .can_perform_action(group, actor, &action)
        .await?
    {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } => Err(GroupHostError::Forbidden(reason)),
    }
}

pub async fn group_detail(state: &AppState, did: &str) -> Result<GroupDetail> {
    state
        .lifecycle_store
        .get_group_detail(did)
        .await?
        .filter(|g| g.record.status != GroupStatus::Deleted)
        .ok_or_else(|| GroupHostError::GroupNotFound(did.to_string()))
}

pub async fn active_group(state: &AppState, did: &str) -> Result<GroupDetail> {
    let group = group_detail(state, did).await?;
    match group.record.status {
        GroupStatus::Active => Ok(group),
        _ => Err(GroupHostError::GroupDeactivated(did.to_string())),
    }
}

pub async fn audit(
    state: &AppState,
    group: &str,
    actor: Option<&str>,
    action: &str,
    detail: Value,
) {
    if let Err(e) = state
        .lifecycle_store
        .append_audit(group, actor, action, &detail)
        .await
    {
        tracing::warn!(group, action, error = %e, "audit log write failed");
    }
}

/// A secp256k1 key the host holds, by its 32 secret bytes.
#[derive(Clone)]
pub struct HostKey {
    secret: Vec<u8>,
    signer: Signer,
}

impl HostKey {
    pub fn generate() -> Self {
        loop {
            let secret: [u8; 32] = rand::random();
            if let Ok(key) = Self::from_bytes(&secret) {
                return key;
            }
        }
    }

    pub fn from_bytes(secret: &[u8]) -> Result<Self> {
        let signer = Signer::from_hex(&hex::encode(secret))
            .map_err(|e| GroupHostError::Internal(format!("unusable key: {e}")))?;
        Ok(Self {
            secret: secret.to_vec(),
            signer,
        })
    }

    pub fn from_hex(hex_key: &str) -> Result<Self> {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|e| GroupHostError::Internal(format!("unusable key: {e}")))?;
        Self::from_bytes(&bytes)
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    pub fn did_key(&self) -> String {
        self.signer.did_key().to_string()
    }

    /// A low-S compact signature over sha256(`input`).
    pub fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.signer
            .sign(input)
            .expect("secp256k1 signing over a digest cannot fail")
    }
}

/// The group's own PLC rotation key, kept apart from its signing key.
pub fn rotation_key(group: &GroupDetail) -> Result<HostKey> {
    let bytes = group.rotation_key.as_deref().ok_or_else(|| {
        GroupHostError::BadRequest(
            "NotController: this host holds no rotation key for the group".into(),
        )
    })?;
    HostKey::from_bytes(bytes)
}

/// A P-256 key for `#atproto_kem`, by its 32 secret bytes.
#[derive(Clone)]
pub struct KemKey {
    secret: [u8; 32],
    did_key: String,
}

impl KemKey {
    pub fn generate() -> Self {
        loop {
            if let Ok(key) = Self::from_bytes(&rand::random::<[u8; 32]>()) {
                return key;
            }
        }
    }

    pub fn from_bytes(secret: &[u8]) -> Result<Self> {
        let unusable = |e: String| GroupHostError::Internal(format!("unusable KEM key: {e}"));
        let jwk =
            rsky_oauth::jwk::Jwk::from_private_key_bytes(rsky_oauth::jwk::EcCurve::P256, secret)
                .map_err(|e| unusable(e.to_string()))?;
        let point = jwk
            .to_sec1_uncompressed()
            .map_err(|e| unusable(e.to_string()))?;
        let compressed = rsky_crypto::p256::encoding::compress_pubkey(point)
            .map_err(|e| unusable(e.to_string()))?;
        let did_key = rsky_crypto::did::format_did_key(
            rsky_crypto::constants::P256_JWT_ALG.to_string(),
            compressed,
        )
        .map_err(|e| unusable(e.to_string()))?;
        let secret: [u8; 32] = secret
            .try_into()
            .map_err(|_| unusable("not 32 bytes".into()))?;
        Ok(Self { secret, did_key })
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    pub fn did_key(&self) -> String {
        self.did_key.clone()
    }
}

/// Commits to one repo run one at a time on this host; the store's
/// compare-and-swap catches any that do not.
pub async fn repo_lock(group: &str, space_key: &str) -> tokio::sync::OwnedMutexGuard<()> {
    static LOCKS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::LazyLock::new(Default::default);
    let lock = {
        let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry(format!("{group} {space_key}"))
            .or_default()
            .clone()
    };
    lock.lock_owned().await
}

/// A service-auth token from `iss`, signed by `key`.
pub fn service_jwt(key: &HostKey, iss: &str, aud: &str, lxm: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let header = json!({ "alg": "ES256K", "typ": "JWT" });
    let claims = json!({
        "iss": iss,
        "aud": aud,
        "lxm": lxm,
        "iat": now,
        "exp": now + SERVICE_JWT_TTL_SECS,
        "jti": hex::encode(rand::random::<[u8; 16]>()),
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

/// Checks a service-auth token's signature against `did_key`, its audience,
/// method, and expiry; returns its claims.
pub fn verify_service_jwt(token: &str, did_key: &str, aud: &str, lxm: &str) -> Result<Value> {
    let invalid = |m: &str| GroupHostError::OAuth(m.to_string());
    let (input, sig) = token
        .rsplit_once('.')
        .ok_or_else(|| invalid("malformed token"))?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| invalid("malformed signature"))?;
    let digest = Sha256::digest(input.as_bytes());
    let ok =
        rsky_crypto::verify::verify_signature_digest(&did_key.to_string(), &digest, &sig, None)
            .unwrap_or(false);
    if !ok {
        return Err(invalid("bad token signature"));
    }
    let claims = jwt_claims(token)?;
    if claims["aud"].as_str() != Some(aud) {
        return Err(invalid("token is for another audience"));
    }
    if claims["lxm"].as_str() != Some(lxm) {
        return Err(invalid("token is for another method"));
    }
    if claims["exp"].as_i64().unwrap_or(0) < chrono::Utc::now().timestamp() {
        return Err(invalid("token expired"));
    }
    Ok(claims)
}

/// RFC 4648 base32, lowercase, unpadded.
pub fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn timestamp_in(secs: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(secs))
        .format(rsky_common::RFC3339_VARIANT)
        .to_string()
}

pub fn random_token() -> String {
    hex::encode(rand::random::<[u8; 24]>())
}

pub fn dag_cbor_cid(value: &Value) -> Result<String> {
    rsky_common::ipld::cid_for_cbor(value)
        .map(|c| c.to_string())
        .map_err(|e| GroupHostError::BadRequest(format!("record cannot be encoded: {e}")))
}

pub fn raw_cid(bytes: &[u8]) -> String {
    rsky_common::ipld::sha256_to_cid(Sha256::digest(bytes).to_vec()).to_string()
}

pub fn meta_space(did: &str) -> String {
    format!("at://{did}/space/{NS}.meta/self")
}

pub fn members_space(did: &str) -> String {
    format!("at://{did}/space/{NS}.members/self")
}

/// A DID as a record key: a record key holds no `%`.
pub fn did_rkey(did: &str) -> String {
    did.replace("%3A", ":")
}

pub fn str_field<'a>(body: &'a Value, name: &str) -> Result<&'a str> {
    body.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| GroupHostError::BadRequest(format!("{name} is required")))
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use crate::config::GroupHostConfig;
    use crate::policy::GroupPolicy;
    use crate::store::{SqliteStores, Stores};
    use crate::sync_hook::LocalSyncHook;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    pub const FOUNDER: &str = "did:plc:founder";
    pub const STRANGER: &str = "did:plc:stranger";

    /// Allows everything except for `STRANGER`.
    pub struct TestPolicy;

    #[async_trait]
    impl GroupPolicy for TestPolicy {
        async fn can_perform_action(
            &self,
            _group_did: &str,
            actor_did: &str,
            action: &GroupAction,
        ) -> Result<PolicyDecision> {
            Ok(if actor_did == STRANGER {
                PolicyDecision::deny(format!("{action:?}"))
            } else {
                PolicyDecision::Allow
            })
        }
        async fn is_banned(&self, _g: &str, _a: &str) -> Result<bool> {
            Ok(false)
        }
        async fn grantable_scopes(&self, _g: &str, _a: &str, r: &[String]) -> Result<Vec<String>> {
            Ok(r.to_vec())
        }
    }

    #[derive(Default)]
    pub struct RecordingHook(pub Mutex<Vec<String>>);

    #[async_trait]
    impl LocalSyncHook for RecordingHook {
        async fn on_space_commit(&self, group_did: &str, space_id: &str, rev: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("commit {group_did} {space_id} {rev}"));
            Ok(())
        }
        async fn on_credentials_revoked(
            &self,
            group_did: &str,
            space_id: &str,
            revoked: &[String],
        ) -> Result<()> {
            self.0.lock().unwrap().push(format!(
                "revoked {group_did} {space_id} {}",
                revoked.join(",")
            ));
            Ok(())
        }
    }

    /// A PLC directory in memory, served over HTTP.
    #[derive(Clone, Default)]
    pub struct MockPlc {
        pub ops: Arc<Mutex<HashMap<String, Vec<Value>>>>,
        pub fail: Arc<Mutex<bool>>,
    }

    impl MockPlc {
        pub async fn serve(&self) -> String {
            use axum::extract::{Path, State};
            use axum::routing::{get, post};
            async fn submit(
                State(plc): State<MockPlc>,
                Path(did): Path<String>,
                axum::Json(op): axum::Json<Value>,
            ) -> StatusCode {
                if *plc.fail.lock().unwrap() {
                    return StatusCode::BAD_REQUEST;
                }
                plc.ops.lock().unwrap().entry(did).or_default().push(op);
                StatusCode::OK
            }
            async fn last(
                State(plc): State<MockPlc>,
                Path(did): Path<String>,
            ) -> std::result::Result<axum::Json<Value>, StatusCode> {
                let ops = plc.ops.lock().unwrap();
                let op = ops.get(&did).and_then(|o| o.last()).cloned();
                op.map(axum::Json).ok_or(StatusCode::NOT_FOUND)
            }
            async fn doc(
                State(plc): State<MockPlc>,
                Path(did): Path<String>,
            ) -> std::result::Result<axum::Json<Value>, StatusCode> {
                let ops = plc.ops.lock().unwrap();
                let op = ops.get(&did).and_then(|o| o.last()).cloned();
                op.map(|op| axum::Json(super::plc::document(&did, &op)))
                    .ok_or(StatusCode::NOT_FOUND)
            }
            let app = axum::Router::new()
                .route("/:did", post(submit).get(doc))
                .route("/:did/log/last", get(last))
                .with_state(self.clone());
            serve(app).await
        }

        pub fn last(&self, did: &str) -> Option<Value> {
            self.ops
                .lock()
                .unwrap()
                .get(did)
                .and_then(|o| o.last())
                .cloned()
        }

        pub fn set_fail(&self, fail: bool) {
            *self.fail.lock().unwrap() = fail;
        }
    }

    pub async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{addr}")
    }

    pub struct Harness {
        pub state: AppState,
        pub hook: Arc<RecordingHook>,
    }

    pub fn config(hostname: &str, plc_url: &str) -> GroupHostConfig {
        let mut config = GroupHostConfig::for_test(hostname);
        config.plc_url = plc_url.to_string();
        config
    }

    pub fn harness_with(config: GroupHostConfig) -> Harness {
        let hook = Arc::new(RecordingHook::default());
        let stores: Stores = SqliteStores::open_in_memory().unwrap().into();
        let state = AppState::with_components(config, stores, Arc::new(TestPolicy), hook.clone());
        Harness { state, hook }
    }

    pub fn harness() -> Harness {
        harness_with(config("groups.test", "local"))
    }

    /// An unsigned bearer token naming `did` as its subject.
    pub fn bearer(did: &str) -> String {
        let claims = json!({ "sub": did, "exp": chrono::Utc::now().timestamp() + 600 });
        format!(
            "Bearer e30.{}.sig",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    pub async fn send(
        state: &AppState,
        method: &str,
        uri: &str,
        actor: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (status, bytes, _) = send_raw(
            state,
            method,
            uri,
            actor,
            body.map(|b| ("application/json", b.to_string().into_bytes())),
        )
        .await;
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    pub async fn send_raw(
        state: &AppState,
        method: &str,
        uri: &str,
        actor: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
    ) -> (StatusCode, Vec<u8>, HeaderMap) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(actor) = actor {
            req = req.header("authorization", bearer(actor));
        }
        let req = match body {
            Some((mime, bytes)) => req.header("content-type", mime).body(Body::from(bytes)),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = crate::build_router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, bytes, headers)
    }

    /// Creates a group named `label` under the host's domain; returns its DID.
    pub async fn create_group(state: &AppState, label: &str) -> String {
        let handle = format!("{label}.{}", state.config.hostname);
        let (status, body) = send(
            state,
            "POST",
            "/xrpc/org.atgrp.internal.createGroup",
            Some(FOUNDER),
            Some(json!({ "handle": handle, "displayName": label })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["did"].as_str().unwrap().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(auth: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", auth.parse().unwrap());
        h
    }

    fn token(claims: Value) -> String {
        format!(
            "Bearer e30.{}.x",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn actor_extraction_prefers_act_then_service_iss_then_sub() {
        let act = json!({ "sub": "did:plc:group", "act": { "sub": "did:plc:member" } });
        assert_eq!(
            extract_actor_did(&headers(&token(act))).unwrap(),
            "did:plc:member"
        );
        let svc = json!({ "iss": "did:plc:svc", "lxm": "x.y.z", "sub": "did:plc:other" });
        assert_eq!(
            extract_actor_did(&headers(&token(svc))).unwrap(),
            "did:plc:svc"
        );
        let sub = json!({ "iss": "did:plc:issuer", "sub": "did:plc:sub" });
        assert_eq!(
            extract_actor_did(&headers(&token(sub)).clone()).unwrap(),
            "did:plc:sub"
        );
        let dpop = token(json!({ "sub": "did:plc:d" })).replacen("Bearer", "DPoP", 1);
        assert_eq!(extract_actor_did(&headers(&dpop)).unwrap(), "did:plc:d");
    }

    #[test]
    fn actor_extraction_rejects_bad_tokens() {
        assert!(matches!(
            extract_actor_did(&HeaderMap::new()),
            Err(GroupHostError::Unauthorized(_))
        ));
        assert!(matches!(
            extract_actor_did(&headers("Basic abc")),
            Err(GroupHostError::Unauthorized(_))
        ));
        for bad in [
            "Bearer nodots".to_string(),
            "Bearer a.!!!.c".to_string(),
            format!("Bearer a.{}.c", URL_SAFE_NO_PAD.encode("not json")),
            token(json!({ "sub": "not-a-did" })),
            token(json!({ "sub": "did:plc:x", "exp": 1 })),
        ] {
            assert!(
                matches!(
                    extract_actor_did(&headers(&bad)),
                    Err(GroupHostError::OAuth(_))
                ),
                "{bad}"
            );
        }
        assert!(optional_actor(&HeaderMap::new()).is_none());
    }

    #[tokio::test]
    async fn api_errors_carry_lexicon_names() {
        use http_body_util::BodyExt;
        let e: ApiError = GroupHostError::NotFound("RecordNotFound: a/b".into()).into();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (StatusCode::NOT_FOUND, "RecordNotFound", "a/b")
        );
        let e: ApiError = GroupHostError::BadRequest("plain words: here".into()).into();
        assert_eq!(e.code, "InvalidRequest");
        let e: ApiError = GroupHostError::Storage("Disk: full".into()).into();
        assert_eq!(e.code, "InternalServerError");
        let res = ApiError::new(StatusCode::BAD_GATEWAY, "UpstreamFailure", "x").into_response();
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
        let body = ApiError::not_found("Nope", "gone")
            .into_response()
            .into_body();
        let json: Value =
            serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(json, json!({ "error": "Nope", "message": "gone" }));
        assert_eq!(ApiError::bad("X", "y").status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn service_jwt_roundtrip() {
        let key = HostKey::generate();
        let jwt = service_jwt(&key, "did:plc:g", "did:web:dest", "a.b.c");
        let claims = verify_service_jwt(&jwt, &key.did_key(), "did:web:dest", "a.b.c").unwrap();
        assert_eq!(claims["iss"], "did:plc:g");
        let other = HostKey::generate();
        for (k, aud, lxm) in [
            (other.did_key(), "did:web:dest", "a.b.c"),
            (key.did_key(), "did:web:else", "a.b.c"),
            (key.did_key(), "did:web:dest", "x.y.z"),
        ] {
            assert!(verify_service_jwt(&jwt, &k, aud, lxm).is_err());
        }
        assert!(verify_service_jwt("nodot", &key.did_key(), "a", "b").is_err());
        assert!(verify_service_jwt("a.b.!!", &key.did_key(), "a", "b").is_err());
    }

    #[test]
    fn keys_and_encodings() {
        let key = HostKey::generate();
        let again = HostKey::from_bytes(key.secret()).unwrap();
        assert_eq!(key.did_key(), again.did_key());
        assert!(key.did_key().starts_with("did:key:z"));
        assert!(HostKey::from_bytes(&[0; 32]).is_err());
        assert!(HostKey::from_hex("zz").is_err());
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_lower(b""), "");
        assert!(timestamp_in(60) > rsky_common::now());
        assert!(timestamp_in(60).ends_with('Z'));
        assert_eq!(random_token().len(), 48);
        assert!(dag_cbor_cid(&json!({ "a": 1 }))
            .unwrap()
            .starts_with("bafyrei"));
        assert!(raw_cid(b"").starts_with("bafkrei"));
        assert_eq!(did_rkey("did:web:a%3A80"), "did:web:a:80");
        assert_eq!(
            meta_space("did:plc:g"),
            "at://did:plc:g/space/org.atgrp.meta/self"
        );
        assert!(str_field(&json!({}), "x").is_err());
    }

    #[test]
    fn rotation_key_is_only_the_stored_one() {
        let mut g = GroupDetail {
            record: crate::store::lifecycle::GroupRecord {
                did: "d".into(),
                handle: "h".into(),
                status: GroupStatus::Active,
                created_at: String::new(),
                updated_at: String::new(),
            },
            address: None,
            signing_key: HostKey::generate().secret().to_vec(),
            kem_key: None,
            rotation_key: None,
            plc_op: None,
            rev: None,
            head_cid: None,
            created_by: String::new(),
            moved_to: None,
            deactivated_at: None,
            deleted_at: None,
        };
        let err: ApiError = rotation_key(&g).err().unwrap().into();
        assert_eq!(err.code, "NotController");
        let stored = HostKey::generate();
        g.rotation_key = Some(stored.secret().to_vec());
        assert_eq!(rotation_key(&g).unwrap().did_key(), stored.did_key());
    }

    #[test]
    fn kem_keys_are_p256() {
        let kem = KemKey::generate();
        assert!(kem.did_key().starts_with("did:key:zDn"));
        let parsed = rsky_crypto::did::parse_did_key(&kem.did_key()).unwrap();
        assert_eq!(parsed.jwt_alg, rsky_crypto::constants::P256_JWT_ALG);
        assert_eq!(
            KemKey::from_bytes(kem.secret()).unwrap().did_key(),
            kem.did_key()
        );
        assert!(KemKey::from_bytes(&[0; 32]).is_err());
        assert!(KemKey::from_bytes(&[1; 31]).is_err());
    }

    #[tokio::test]
    async fn repo_lock_serializes_one_repo() {
        let held = repo_lock("g", "").await;
        let other =
            tokio::time::timeout(std::time::Duration::from_millis(20), repo_lock("g", "x")).await;
        assert!(other.is_ok());
        let same =
            tokio::time::timeout(std::time::Duration::from_millis(20), repo_lock("g", "")).await;
        assert!(same.is_err());
        drop(held);
        repo_lock("g", "").await;
    }
}
