//! Programmable in-process 0016-beta space host / repo host mock for tests.

use crate::{
    Clock, DaemonError, Did, IdentityResolver, InMemoryStore, NoopAuthProvider, NoopMetrics,
    NotifyConfig, NotifyToken, ResolvedIdentity, SpaceId, SpaceSyncer, SpaceSyncerConfig,
    SyncerResources,
};
use async_trait::async_trait;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_lexicon::com::atproto::space::{
    AuthorizeSpaceSyncInput, AuthorizeSpaceSyncOutput, ConfirmRegistrationInput,
    ConfirmRegistrationOutput, GetBlobParams, GetRepoParams, ListBlobsOutput, ListBlobsParams,
    ListRepoOpsParams, ListWritersOutput, ListWritersParams, RepoOp, SpaceCommit,
    SpaceRepoOpsOutput, WriterEntry,
};
use rsky_space::car::cid_for_block;
use rsky_space::credential::{self, Confirmation, JwtHeader, SpaceClaims, CREDENTIAL_TYP};
use rsky_space::http_signature::{
    credential_from_authorization, verify_credential_use, SignedRequest,
};
use rsky_space::kem::decapsulate;
use rsky_space::lthash::{element as lthash_element, LtHash};
use rsky_space::mac::{commit_mac_headers, parse_mac_request, CommitFields, MacProfile};
use rsky_space::star::{
    canonical_cbor_to_json, encode_repo_star, json_to_canonical_cbor, StarFraming,
};
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use url::Url;

pub struct MockClock {
    now: RwLock<DateTime<Utc>>,
}

impl MockClock {
    pub fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: RwLock::new(start),
        }
    }

    pub fn advance(&self, delta: ChronoDuration) {
        let mut guard = self.now.write().unwrap();
        *guard += delta;
    }
}

impl Clock for MockClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.read().unwrap()
    }
}

#[derive(Default)]
pub struct MockIdentityResolver {
    cached: RwLock<HashMap<String, ResolvedIdentity>>,
    live: RwLock<HashMap<String, ResolvedIdentity>>,
    outage: AtomicBool,
    refresh_count: AtomicUsize,
}

impl MockIdentityResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        did: &str,
        pds_url: Url,
        kem_key: Option<String>,
        signing_key: Option<String>,
    ) {
        let doc = ResolvedIdentity {
            pds_url,
            kem_key,
            signing_key,
        };
        self.cached
            .write()
            .unwrap()
            .insert(did.to_string(), doc.clone());
        self.live.write().unwrap().insert(did.to_string(), doc);
    }

    /// Updates the upstream (live) KEM key while leaving the cached doc stale
    /// until `resolve(did, true)` is called.
    pub fn rotate_kem_key(&self, did: &str, new_kem_key: String) {
        if let Some(doc) = self.live.write().unwrap().get_mut(did) {
            doc.kem_key = Some(new_kem_key);
        }
    }

    /// Moves the DID to another host, which a cached document does not show yet.
    pub fn move_pds(&self, did: &str, new_pds_url: Url) {
        if let Some(doc) = self.live.write().unwrap().get_mut(did) {
            doc.pds_url = new_pds_url;
        }
    }

    /// Updates both cached and live PDS URL (representing a live migration).
    pub fn migrate_pds(&self, did: &str, new_pds_url: Url) {
        if let Some(doc) = self.live.write().unwrap().get_mut(did) {
            doc.pds_url = new_pds_url.clone();
        }
        if let Some(doc) = self.cached.write().unwrap().get_mut(did) {
            doc.pds_url = new_pds_url;
        }
    }

    pub fn set_outage(&self, down: bool) {
        self.outage.store(down, Ordering::SeqCst);
    }

    pub fn refresh_count(&self) -> usize {
        self.refresh_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl IdentityResolver for MockIdentityResolver {
    async fn resolve(
        &self,
        did: &Did,
        force_refresh: bool,
    ) -> Result<ResolvedIdentity, DaemonError> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(DaemonError::Identity("mock PLC outage".into()));
        }
        if force_refresh {
            self.refresh_count.fetch_add(1, Ordering::SeqCst);
            let live = self
                .live
                .read()
                .unwrap()
                .get(did.as_str())
                .cloned()
                .ok_or_else(|| DaemonError::Identity(format!("unknown did {}", did.as_str())))?;
            self.cached
                .write()
                .unwrap()
                .insert(did.as_str().to_string(), live.clone());
            return Ok(live);
        }
        self.cached
            .read()
            .unwrap()
            .get(did.as_str())
            .cloned()
            .ok_or_else(|| DaemonError::Identity(format!("unknown did {}", did.as_str())))
    }
}

pub fn format_p256_did_key(secret: &p256::SecretKey) -> String {
    rsky_crypto::did::format_did_key(
        rsky_crypto::constants::P256_JWT_ALG.to_string(),
        secret
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    )
    .expect("p256 did:key")
}

pub fn format_k256_did_key(secret: &SecretKey) -> String {
    let secp = Secp256k1::new();
    let pk = secp256k1::PublicKey::from_secret_key(&secp, secret);
    rsky_crypto::did::format_did_key(
        rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
        pk.serialize().to_vec(),
    )
    .expect("k256 did:key")
}

#[derive(Clone)]
pub struct RepoData {
    pub rev: String,
    pub records: BTreeMap<(String, String), Vec<u8>>,
    pub ops: Vec<RepoOp>,
    pub lthash: LtHash,
    pub blobs: HashMap<String, Vec<u8>>,
    pub kem_secret: p256::SecretKey,
}

impl RepoData {
    pub fn new(rev: &str) -> Self {
        Self {
            rev: rev.to_string(),
            records: BTreeMap::new(),
            ops: Vec::new(),
            lthash: LtHash::new(),
            blobs: HashMap::new(),
            kem_secret: p256::SecretKey::random(&mut rand::rngs::OsRng),
        }
    }

    pub fn kem_did_key(&self) -> String {
        format_p256_did_key(&self.kem_secret)
    }

    pub fn rotate_kem(&mut self) -> String {
        self.kem_secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
        self.kem_did_key()
    }

    pub fn put_record(&mut self, rev: &str, collection: &str, rkey: &str, value: &Value) -> String {
        let cbor = json_to_canonical_cbor(value).expect("valid record json");
        let cid = cid_for_block(0x71, &cbor).to_string();
        let key = (collection.to_string(), rkey.to_string());
        let prev = self.records.get(&key).map(|old| {
            let old_cid = cid_for_block(0x71, old).to_string();
            self.lthash
                .remove(&lthash_element(collection, rkey, &old_cid));
            old_cid
        });
        // Drop value on any earlier superseded op for the same path (0016 §Incremental sync).
        for earlier in &mut self.ops {
            if earlier.collection == collection && earlier.rkey == rkey {
                earlier.value = None;
            }
        }
        self.lthash.add(&lthash_element(collection, rkey, &cid));
        self.records.insert(key, cbor.clone());
        self.rev = rev.to_string();
        self.ops.push(RepoOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: Some(cid.clone()),
            prev,
            value: Some(canonical_cbor_to_json(&cbor).unwrap()),
        });
        cid
    }

    pub fn delete_record(&mut self, rev: &str, collection: &str, rkey: &str) {
        let key = (collection.to_string(), rkey.to_string());
        let old = self.records.remove(&key).expect("a record to delete");
        let prev = cid_for_block(0x71, &old).to_string();
        for earlier in &mut self.ops {
            if earlier.collection == collection && earlier.rkey == rkey {
                earlier.value = None;
            }
        }
        self.lthash.remove(&lthash_element(collection, rkey, &prev));
        self.rev = rev.to_string();
        self.ops.push(RepoOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: None,
            prev: Some(prev),
            value: None,
        });
    }

    pub fn put_blob(&mut self, bytes: Vec<u8>) -> String {
        let cid = rsky_common::ipld::sha256_to_cid(Sha256::digest(&bytes).to_vec()).to_string();
        self.blobs.insert(cid.clone(), bytes);
        cid
    }
}

/// Holds back an answer that is made until it is let go.
#[derive(Default)]
pub struct Gate {
    pub reached: Notify,
    pub opened: Notify,
}

async fn hold(state: &RwLock<MockPdsState>, repo: &str) {
    let gate = state.read().unwrap().gates.get(repo).cloned();
    if let Some(gate) = gate {
        gate.reached.notify_one();
        gate.opened.notified().await;
    }
}

pub struct FaultConfig {
    pub reject_old_kids: HashSet<String>,
    pub tamper_mac: bool,
    pub oplog_page_size: usize,
    pub tamper_op_json_body: bool,
    pub corrupt_oplog_final_data: bool,
    pub serve_unframed_star: bool,
    pub star_header_mismatch: bool,
    pub star_delay_ms: u64,
    pub space_deleted: bool,
    pub auth_500: bool,
    pub app_not_authorized: bool,
    pub writer_errors: HashMap<String, (u16, String)>,
    pub blob_cursor_cycle: bool,
    pub corrupt_blob_cid: Option<String>,
    pub redirect_to_private: bool,
    pub credential_ttl_secs: u64,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            reject_old_kids: HashSet::new(),
            tamper_mac: false,
            oplog_page_size: 100,
            tamper_op_json_body: false,
            corrupt_oplog_final_data: false,
            serve_unframed_star: false,
            star_header_mismatch: false,
            star_delay_ms: 0,
            space_deleted: false,
            auth_500: false,
            app_not_authorized: false,
            writer_errors: HashMap::new(),
            blob_cursor_cycle: false,
            corrupt_blob_cid: None,
            redirect_to_private: false,
            credential_ttl_secs: 600,
        }
    }
}

pub struct MockPdsState {
    pub pds_did: String,
    pub authority_did: String,
    pub authority_secret: SecretKey,
    pub space: SpaceId,
    pub space_rev: Option<String>,
    pub writers: Vec<WriterEntry>,
    pub repos: HashMap<String, RepoData>,
    pub issued_kids: Vec<String>,
    pub authorizations: Vec<AuthorizeSpaceSyncInput>,
    /// What `getRepoStatus` says of an account, other than that it is active. A
    /// number is an HTTP status to fail with.
    pub account_statuses: HashMap<String, Value>,
    pub status_requests: Vec<String>,
    /// Answers about these repos are held back.
    pub gates: HashMap<String, Arc<Gate>>,
    pub list_writers_cursors: Vec<Option<String>>,
    pub faults: FaultConfig,
    pub in_flight_recoveries: AtomicUsize,
    pub max_in_flight_recoveries: AtomicUsize,
    pub clock: Arc<MockClock>,
}

pub struct MockPds {
    pub url: Url,
    pub state: Arc<RwLock<MockPdsState>>,
}

impl MockPds {
    pub async fn start(
        pds_did: &str,
        authority_did: &str,
        space: SpaceId,
        clock: Arc<MockClock>,
    ) -> Self {
        let authority_secret = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let state = Arc::new(RwLock::new(MockPdsState {
            pds_did: pds_did.to_string(),
            authority_did: authority_did.to_string(),
            authority_secret,
            space,
            space_rev: None,
            writers: Vec::new(),
            repos: HashMap::new(),
            issued_kids: Vec::new(),
            authorizations: Vec::new(),
            account_statuses: HashMap::new(),
            status_requests: Vec::new(),
            gates: HashMap::new(),
            list_writers_cursors: Vec::new(),
            faults: FaultConfig::default(),
            in_flight_recoveries: AtomicUsize::new(0),
            max_in_flight_recoveries: AtomicUsize::new(0),
            clock,
        }));
        let router = Router::new()
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post(handle_authorize),
            )
            .route(
                "/xrpc/com.atproto.space.listWriters",
                get(handle_list_writers),
            )
            .route(
                "/xrpc/com.atproto.space.listRepoOps",
                get(hold_list_repo_ops),
            )
            .route("/xrpc/com.atproto.space.getRepo", get(hold_get_repo))
            .route("/xrpc/com.atproto.space.listBlobs", get(handle_list_blobs))
            .route("/xrpc/com.atproto.space.getBlob", get(hold_get_blob))
            .route(
                "/xrpc/com.atproto.sync.getRepoStatus",
                get(hold_repo_status),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            url: Url::parse(&format!("http://{addr}")).unwrap(),
            state,
        }
    }

    pub fn authority_signing_key(&self) -> String {
        format_k256_did_key(&self.state.read().unwrap().authority_secret)
    }

    pub fn add_writer(&self, did: &str, repo: RepoData, space_rev: &str) {
        let mut guard = self.state.write().unwrap();
        let entry = WriterEntry::RepoWrite {
            repo: did.to_string(),
            repo_rev: repo.rev.clone(),
            data: repo.lthash.hash().to_vec(),
            space_rev: space_rev.to_string(),
        };
        guard.writers.retain(|w| match w {
            WriterEntry::RepoWrite { repo: r, .. } | WriterEntry::RepoRemoved { repo: r, .. } => {
                r != did
            }
        });
        guard.writers.push(entry);
        guard.repos.insert(did.to_string(), repo);
        guard.space_rev = Some(space_rev.to_string());
    }

    pub fn mark_writer_removed(&self, did: &str, space_rev: &str) {
        let mut guard = self.state.write().unwrap();
        guard.writers.retain(|w| match w {
            WriterEntry::RepoWrite { repo: r, .. } | WriterEntry::RepoRemoved { repo: r, .. } => {
                r != did
            }
        });
        guard.writers.push(WriterEntry::RepoRemoved {
            repo: did.to_string(),
            space_rev: space_rev.to_string(),
        });
        guard.space_rev = Some(space_rev.to_string());
    }
}

fn xrpc_error(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({"error": code, "message": msg}))).into_response()
}

fn verify_space_auth(
    state: &MockPdsState,
    headers: &HeaderMap,
    expected_aud: &str,
    space_param: &str,
) -> Result<(), Response> {
    if space_param != state.space.space_ref() {
        return Err(xrpc_error(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "space parameter must use canonical 0016-beta at:space/ form",
        ));
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| xrpc_error(StatusCode::UNAUTHORIZED, "AuthMissing", "missing auth"))?;
    let jwt = credential_from_authorization(auth)
        .ok_or_else(|| xrpc_error(StatusCode::UNAUTHORIZED, "InvalidToken", "wrong scheme"))?;
    let aud = headers
        .get("atproto-space-audience")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| xrpc_error(StatusCode::UNAUTHORIZED, "InvalidToken", "missing audience"))?;
    if aud != expected_aud {
        return Err(xrpc_error(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "audience mismatch",
        ));
    }
    let sig_input = headers
        .get("signature-input")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = state.clock.now().timestamp() as u64;
    let authority_key = format_k256_did_key(&state.authority_secret);
    let binding = credential::verify_space_credential_binding(
        jwt,
        &state.space.space_ref(),
        &state.authority_did,
        &authority_key,
        now,
    )
    .map_err(|e| xrpc_error(StatusCode::UNAUTHORIZED, "InvalidToken", &e.to_string()))?;
    let kid = binding.kid.as_deref().ok_or_else(|| {
        xrpc_error(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "credential missing cnf.kid",
        )
    })?;
    if state.faults.reject_old_kids.contains(kid) {
        return Err(xrpc_error(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "credential key rejected",
        ));
    }
    let req = SignedRequest {
        authorization: auth,
        audience: aud,
        signature_input: sig_input,
        signature: sig,
    };
    verify_credential_use(&req, kid)
        .map_err(|e| xrpc_error(StatusCode::UNAUTHORIZED, "InvalidToken", &e.to_string()))
}

async fn hold_repo_status(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let did = format!("status of {}", query["did"]);
    let answer = handle_get_repo_status(State(state.clone()), Query(query)).await;
    hold(&state, &did).await;
    answer
}

async fn handle_get_repo_status(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let did = &query["did"];
    let mut state = state.write().unwrap();
    state.status_requests.push(did.clone());
    match state.account_statuses.get(did) {
        Some(Value::Number(code)) => {
            let code = StatusCode::from_u16(code.as_u64().unwrap() as u16).unwrap();
            xrpc_error(code, "InternalServerError", "injected status error")
        }
        Some(Value::Null) => xrpc_error(StatusCode::BAD_REQUEST, "RepoNotFound", "no such repo"),
        Some(status) => Json(status.clone()).into_response(),
        None => Json(json!({ "did": did, "active": true })).into_response(),
    }
}

async fn handle_authorize(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    Json(input): Json<AuthorizeSpaceSyncInput>,
) -> Response {
    state.write().unwrap().authorizations.push(input.clone());
    let (space_deleted, auth_500, app_denied, notify, ttl, now, auth_did, auth_secret, space_rev) = {
        let guard = state.read().unwrap();
        (
            guard.faults.space_deleted,
            guard.faults.auth_500,
            guard.faults.app_not_authorized,
            input.notify.clone(),
            guard.faults.credential_ttl_secs,
            guard.clock.now().timestamp() as u64,
            guard.authority_did.clone(),
            guard.authority_secret,
            guard.space_rev.clone(),
        )
    };
    if space_deleted {
        return xrpc_error(StatusCode::GONE, "SpaceDeleted", "space deleted");
    }
    if auth_500 {
        return xrpc_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "simulated 500",
        );
    }
    if app_denied {
        return xrpc_error(
            StatusCode::FORBIDDEN,
            "AppNotAuthorized",
            "app not authorized",
        );
    }
    if let Some(n) = notify {
        let challenge = "chal-mock-123".to_string();
        let url = format!(
            "{}/xrpc/com.atproto.space.confirmRegistration",
            n.endpoint.trim_end_matches('/')
        );
        let resp = reqwest::Client::new()
            .post(url)
            .json(&ConfirmRegistrationInput {
                space: input.space.clone(),
                token: n.token.clone(),
                challenge: challenge.clone(),
            })
            .send()
            .await;
        let ok = match resp {
            Ok(r) if r.status().is_success() => r
                .json::<ConfirmRegistrationOutput>()
                .await
                .map(|o| o.challenge == challenge)
                .unwrap_or(false),
            _ => false,
        };
        if !ok {
            return xrpc_error(
                StatusCode::BAD_REQUEST,
                "RegistrationNotConfirmed",
                "challenge mismatch",
            );
        }
    }
    let cnf = match Confirmation::kid(&input.credential_key) {
        Ok(c) => c,
        Err(e) => return xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", &e.to_string()),
    };
    let header = JwtHeader {
        typ: CREDENTIAL_TYP.to_string(),
        alg: "ES256K".to_string(),
        kid: Some("#atproto".to_string()),
    };
    let claims = SpaceClaims {
        iss: auth_did,
        sub: input.space,
        aud: None,
        iat: now,
        exp: now + ttl,
        jti: format!("jti-{now}-{}", state.read().unwrap().issued_kids.len()),
        cnf: Some(cnf),
    };
    let secp = Secp256k1::new();
    let jwt = credential::encode(&header, &claims, |msg| {
        let digest = Sha256::digest(msg);
        let m = Message::from_digest_slice(&digest).map_err(|e| e.to_string())?;
        Ok(secp
            .sign_ecdsa(&m, &auth_secret)
            .serialize_compact()
            .to_vec())
    })
    .unwrap();
    state
        .write()
        .unwrap()
        .issued_kids
        .push(input.credential_key);
    Json(AuthorizeSpaceSyncOutput {
        credential: jwt,
        space_rev,
    })
    .into_response()
}

async fn handle_list_writers(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<ListWritersParams>,
) -> Response {
    let mut guard = state.write().unwrap();
    let expected_aud = guard.authority_did.clone();
    if let Err(r) = verify_space_auth(&guard, &headers, &expected_aud, &params.space) {
        return r;
    }
    guard.list_writers_cursors.push(params.cursor.clone());
    let repos: Vec<WriterEntry> = guard
        .writers
        .iter()
        .filter(|w| match (&params.cursor, w) {
            (None, _) => true,
            (Some(c), WriterEntry::RepoWrite { space_rev, .. })
            | (Some(c), WriterEntry::RepoRemoved { space_rev, .. }) => {
                space_rev.as_str() > c.as_str()
            }
        })
        .cloned()
        .collect();
    Json(ListWritersOutput {
        cursor: None,
        repos,
    })
    .into_response()
}

fn attach_commit_mac(
    headers_in: &HeaderMap,
    kem_secret: &p256::SecretKey,
    fields: &CommitFields,
    tamper: bool,
    out: &mut HeaderMap,
) -> Result<(), Response> {
    let accept = headers_in
        .get("accept-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", "missing mac req"))?;
    let req = parse_mac_request(accept, MacProfile::Commit)
        .map_err(|e| xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", &e.to_string()))?
        .ok_or_else(|| xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", "no commit mac"))?;
    let mut ss = decapsulate(kem_secret, &req.key_share)
        .map_err(|e| xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", &e.to_string()))?;
    if tamper {
        ss[0] ^= 0xff;
    }
    let mac_headers = commit_mac_headers(fields, &req, &ss).map_err(|e| {
        xrpc_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &e.to_string(),
        )
    })?;
    out.insert(
        "atproto-space-commit",
        HeaderValue::from_str(&mac_headers.covered).unwrap(),
    );
    out.insert(
        "signature-input",
        HeaderValue::from_str(&mac_headers.signature_input).unwrap(),
    );
    out.insert(
        "signature",
        HeaderValue::from_str(&mac_headers.signature).unwrap(),
    );
    Ok(())
}

async fn hold_list_repo_ops(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<ListRepoOpsParams>,
) -> Response {
    let repo = params.repo.clone();
    let answer = handle_list_repo_ops(State(state.clone()), headers, Query(params)).await;
    hold(&state, &repo).await;
    answer
}

async fn handle_list_repo_ops(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<ListRepoOpsParams>,
) -> Response {
    let guard = state.read().unwrap();
    if let Err(r) = verify_space_auth(&guard, &headers, &params.repo, &params.space) {
        return r;
    }
    if guard.faults.redirect_to_private {
        return (
            StatusCode::FOUND,
            [("location", "http://169.254.169.254/latest/meta-data")],
        )
            .into_response();
    }
    if let Some((status, code)) = guard.faults.writer_errors.get(&params.repo) {
        return xrpc_error(
            StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_REQUEST),
            code,
            "injected writer error",
        );
    }
    let tamper_mac = guard.faults.tamper_mac;
    let page_size = guard.faults.oplog_page_size.max(1);
    let tamper_body = guard.faults.tamper_op_json_body;
    let corrupt_data = guard.faults.corrupt_oplog_final_data;
    let space_ref = guard.space.space_ref();
    let Some(repo) = guard.repos.get(&params.repo) else {
        return xrpc_error(StatusCode::NOT_FOUND, "RepoNotFound", "repo not found");
    };
    let filtered: Vec<RepoOp> = repo
        .ops
        .iter()
        .filter(|op| match &params.since {
            Some(since) => op.rev.as_str() > since.as_str(),
            None => true,
        })
        .cloned()
        .collect();
    let start: usize = params
        .cursor
        .as_deref()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let end = (start + page_size).min(filtered.len());
    let mut page_ops = filtered[start..end].to_vec();
    if tamper_body {
        if let Some(op) = page_ops.first_mut() {
            op.value = Some(json!({"$type": "com.example.post", "text": "TAMPERED"}));
        }
    }
    let next_cursor = (end < filtered.len()).then(|| end.to_string());
    let mut data = repo.lthash.hash();
    if corrupt_data {
        data[0] ^= 0x01;
    }
    let commit = SpaceCommit {
        ver: 1,
        repo: params.repo.clone(),
        space: space_ref.clone(),
        rev: repo.rev.clone(),
        data: data.to_vec(),
    };
    let fields = CommitFields {
        ver: 1,
        repo: params.repo.clone(),
        space: space_ref,
        rev: repo.rev.clone(),
        data,
    };
    let mut resp_headers = HeaderMap::new();
    if let Err(r) = attach_commit_mac(
        &headers,
        &repo.kem_secret,
        &fields,
        tamper_mac,
        &mut resp_headers,
    ) {
        return r;
    }
    let body = SpaceRepoOpsOutput {
        cursor: next_cursor,
        ops: page_ops,
        commit: Some(commit),
    };
    (StatusCode::OK, resp_headers, Json(body)).into_response()
}

async fn hold_get_repo(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<GetRepoParams>,
) -> Response {
    let repo = format!("all of {}", params.repo);
    let answer = handle_get_repo(State(state.clone()), headers, Query(params)).await;
    hold(&state, &repo).await;
    answer
}

async fn handle_get_repo(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<GetRepoParams>,
) -> Response {
    let delay_ms = {
        let guard = state.read().unwrap();
        let cur = guard.in_flight_recoveries.fetch_add(1, Ordering::SeqCst) + 1;
        guard
            .max_in_flight_recoveries
            .fetch_max(cur, Ordering::SeqCst);
        guard.faults.star_delay_ms
    };
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    let result = {
        let guard = state.read().unwrap();
        guard.in_flight_recoveries.fetch_sub(1, Ordering::SeqCst);
        if let Err(r) = verify_space_auth(&guard, &headers, &params.repo, &params.space) {
            return r;
        }
        let Some(repo) = guard.repos.get(&params.repo) else {
            return xrpc_error(StatusCode::NOT_FOUND, "RepoNotFound", "repo not found");
        };
        let framing = if guard.faults.serve_unframed_star {
            StarFraming::Unframed
        } else {
            StarFraming::Framed
        };
        let pairs: Vec<(String, Vec<u8>)> = repo
            .records
            .iter()
            .map(|((c, r), v)| (format!("{c}/{r}"), v.clone()))
            .collect();
        let data = repo.lthash.hash();
        let space_ref = guard.space.space_ref();
        let star = encode_repo_star(framing, &space_ref, &params.repo, &repo.rev, &data, pairs)
            .expect("encode star");
        let mut mac_data = data;
        if guard.faults.star_header_mismatch {
            mac_data[0] ^= 0xff;
        }
        let fields = CommitFields {
            ver: 1,
            repo: params.repo.clone(),
            space: space_ref,
            rev: repo.rev.clone(),
            data: mac_data,
        };
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            "content-type",
            HeaderValue::from_static("application/vnd.dasl.star"),
        );
        if let Err(r) = attach_commit_mac(
            &headers,
            &repo.kem_secret,
            &fields,
            false,
            &mut resp_headers,
        ) {
            return r;
        }
        (StatusCode::OK, resp_headers, star).into_response()
    };
    result
}

async fn handle_list_blobs(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<ListBlobsParams>,
) -> Response {
    let guard = state.read().unwrap();
    if let Err(r) = verify_space_auth(&guard, &headers, &params.repo, &params.space) {
        return r;
    }
    let Some(repo) = guard.repos.get(&params.repo) else {
        return xrpc_error(StatusCode::NOT_FOUND, "RepoNotFound", "repo not found");
    };
    let cids: Vec<String> = repo.blobs.keys().cloned().collect();
    let cursor = if guard.faults.blob_cursor_cycle {
        Some("cycle-cursor".to_string())
    } else {
        None
    };
    Json(ListBlobsOutput { cursor, cids }).into_response()
}

async fn handle_get_blob(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<GetBlobParams>,
) -> Response {
    let guard = state.read().unwrap();
    if let Err(r) = verify_space_auth(&guard, &headers, &params.repo, &params.space) {
        return r;
    }
    let Some(repo) = guard.repos.get(&params.repo) else {
        return xrpc_error(StatusCode::NOT_FOUND, "RepoNotFound", "repo not found");
    };
    let Some(bytes) = repo.blobs.get(&params.cid) else {
        return xrpc_error(StatusCode::NOT_FOUND, "BlobNotFound", "blob not found");
    };
    let mut out = bytes.clone();
    if guard.faults.corrupt_blob_cid.as_deref() == Some(params.cid.as_str()) && !out.is_empty() {
        out[0] ^= 0xff;
    }
    (StatusCode::OK, out).into_response()
}

async fn hold_get_blob(
    State(state): State<Arc<RwLock<MockPdsState>>>,
    headers: HeaderMap,
    Query(params): Query<GetBlobParams>,
) -> Response {
    let repo = format!("blob of {}", params.repo);
    let answer = handle_get_blob(State(state.clone()), headers, Query(params)).await;
    hold(&state, &repo).await;
    answer
}

pub fn build_syncer(
    space: SpaceId,
    resolver: Arc<MockIdentityResolver>,
    clock: Arc<MockClock>,
    notify: Option<NotifyConfig>,
    policy: NetworkPolicy,
) -> (SpaceSyncer<InMemoryStore>, Arc<InMemoryStore>) {
    let store = Arc::new(InMemoryStore::new(space.clone()));
    let mut cfg = SpaceSyncerConfig::new(space);
    cfg.clock = clock;
    cfg.notify = notify;
    let resources = SyncerResources {
        recovery_limiter: Arc::new(Semaphore::new(1)),
        blob_transfer_limiter: Arc::new(Semaphore::new(4)),
        safe_http: SafeClient::new(policy, Duration::from_secs(5)).unwrap(),
        resolver,
        metrics: Arc::new(NoopMetrics),
        max_blob_bytes: crate::DEFAULT_MAX_BLOB_BYTES,
    };
    let syncer = SpaceSyncer::new(cfg, store.clone(), Arc::new(NoopAuthProvider), resources);
    (syncer, store)
}

pub async fn start_confirm_server(space: SpaceId, token: NotifyToken) -> NotifyConfig {
    let state = Arc::new((space, token.clone()));
    let router = Router::new()
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(
                |State(st): State<Arc<(SpaceId, NotifyToken)>>,
                 Json(input): Json<ConfirmRegistrationInput>| async move {
                    match crate::confirm_registration(&st.0, &st.1, &input) {
                        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
                        Err(e) => {
                            xrpc_error(StatusCode::BAD_REQUEST, "InvalidRequest", &e.to_string())
                        }
                    }
                },
            ),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    NotifyConfig {
        endpoint: Url::parse(&format!("http://{addr}")).unwrap(),
        token,
    }
}
