//! A group's public repo: record reads and writes as the group, blobs, and
//! the `com.atproto.sync.*` reads, with commits built as an MST signed by
//! the group's key.

use super::{active_group, dag_cbor_cid, raw_cid, str_field, ApiError, ApiResult, HostKey};
use crate::auth::Xrpc;
use crate::error::{GroupHostError, Result};
use crate::policy::PolicyDecision;
use crate::state::AppState;
use crate::store::lifecycle::{
    GroupDetail, GroupStatus, RecordWrite, RepoCommit, StoredBlob, StoredRecord, PUBLIC_REPO,
};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_repo::block_map::BlockMap;
use rsky_repo::data_diff::DataDiff;
use rsky_repo::mst::MST;
use rsky_repo::storage::memory_blockstore::MemoryBlockstore;
use rsky_repo::storage::types::RepoStorage;
use rsky_repo::types::{Commit, UnsignedCommit};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

const CAR_MIME: &str = "application/vnd.ipld.car";
const DEFAULT_LIMIT: usize = 50;
pub const MAX_BLOB_BYTES: usize = 50 * 1024 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/xrpc/com.atproto.repo.describeRepo", get(describe_repo))
        .route("/xrpc/com.atproto.repo.getRecord", get(get_record))
        .route("/xrpc/com.atproto.repo.listRecords", get(list_records))
        .route("/xrpc/com.atproto.repo.createRecord", post(create_record))
        .route("/xrpc/com.atproto.repo.putRecord", post(put_record))
        .route("/xrpc/com.atproto.repo.deleteRecord", post(delete_record))
        .route("/xrpc/com.atproto.repo.applyWrites", post(apply_writes))
        .route(
            "/xrpc/com.atproto.repo.uploadBlob",
            post(upload_blob).layer(axum::extract::DefaultBodyLimit::max(MAX_BLOB_BYTES)),
        )
        .route("/xrpc/com.atproto.sync.getRepo", get(sync_get_repo))
        .route(
            "/xrpc/com.atproto.sync.getLatestCommit",
            get(sync_latest_commit),
        )
        .route("/xrpc/com.atproto.sync.getRecord", get(sync_get_record))
        .route("/xrpc/com.atproto.sync.getBlob", get(sync_get_blob))
        .route("/xrpc/com.atproto.sync.listBlobs", get(sync_list_blobs))
        .route("/xrpc/com.atproto.sync.listRepos", get(sync_list_repos))
}

/// One change to a repo; `value` absent deletes.
#[derive(Debug, Clone, PartialEq)]
pub struct Write {
    pub collection: String,
    pub rkey: String,
    pub value: Option<Value>,
    /// Fails a create whose key already holds a record.
    pub create: bool,
}

impl Write {
    pub fn put(collection: &str, rkey: &str, value: Value) -> Self {
        Self {
            collection: collection.into(),
            rkey: rkey.into(),
            value: Some(value),
            create: false,
        }
    }
}

/// A repo built whole: its commit's CID and every block it holds.
pub struct Built {
    pub cid: String,
    pub blocks: BlockMap,
    pub record_cids: HashSet<String>,
}

fn internal(e: impl std::fmt::Display) -> GroupHostError {
    GroupHostError::Internal(format!("building repo: {e}"))
}

/// Builds the MST over `records` (keyed `collection/rkey`) and a commit
/// over it signed by `key`.
pub async fn build_repo(
    did: &str,
    key: &HostKey,
    rev: &str,
    records: &BTreeMap<String, Value>,
) -> Result<Built> {
    let storage: Arc<RwLock<dyn RepoStorage>> = Arc::new(RwLock::new(MemoryBlockstore::default()));
    let mut mst = MST::create(storage, None, None).await.map_err(internal)?;
    let mut blocks = BlockMap::new();
    let mut record_cids = HashSet::new();
    for (path, value) in records {
        let cid = blocks.add(value).map_err(internal)?;
        record_cids.insert(cid.to_string());
        mst = mst.add(path, cid, None).await.map_err(internal)?;
    }
    let root = mst.get_pointer().await.map_err(internal)?;
    let diff = DataDiff::of(&mut mst, None).await.map_err(internal)?;
    blocks.add_map(diff.new_mst_blocks).map_err(internal)?;
    let unsigned = UnsignedCommit {
        did: did.to_string(),
        rev: rev.to_string(),
        data: root,
        prev: None,
        version: 3,
    };
    let bytes = rsky_common::struct_to_cbor(&unsigned).map_err(internal)?;
    let commit = Commit {
        did: unsigned.did,
        rev: unsigned.rev,
        data: unsigned.data,
        prev: None,
        version: 3,
        sig: key.sign(&bytes),
    };
    let cid = blocks.add(commit).map_err(internal)?.to_string();
    Ok(Built {
        cid,
        blocks,
        record_cids,
    })
}

pub async fn car_bytes(built: Built) -> Result<Vec<u8>> {
    let root = built
        .blocks
        .clone()
        .into_iter()
        .find(|e| e.cid.to_string() == built.cid)
        .map(|e| e.cid)
        .ok_or_else(|| internal("commit block missing"))?;
    rsky_repo::car::blocks_to_car_file(Some(&root), built.blocks)
        .await
        .map_err(internal)
}

fn record_map(records: &[StoredRecord]) -> Result<BTreeMap<String, Value>> {
    records
        .iter()
        .map(|r| {
            let value = serde_json::from_str(&r.value_json)
                .map_err(|e| GroupHostError::Storage(format!("stored record: {e}")))?;
            Ok((format!("{}/{}", r.collection, r.rkey), value))
        })
        .collect()
}

pub fn next_rev(prev: Option<&str>) -> Result<String> {
    rsky_common::tid::TID::next_str(prev.map(str::to_string)).map_err(internal)
}

/// The commit a new repo starts with, holding `writes`.
pub async fn initial_commit(
    did: &str,
    key: &HostKey,
    rev: &str,
    writes: &[Write],
) -> Result<RepoCommit> {
    let records: BTreeMap<String, Value> = writes
        .iter()
        .filter_map(|w| Some((format!("{}/{}", w.collection, w.rkey), w.value.clone()?)))
        .collect();
    let built = build_repo(did, key, rev, &records).await?;
    to_commit(did, rev, writes, built)
}

fn to_commit(did: &str, rev: &str, writes: &[Write], built: Built) -> Result<RepoCommit> {
    let writes = writes
        .iter()
        .map(|w| {
            Ok(RecordWrite {
                collection: w.collection.clone(),
                rkey: w.rkey.clone(),
                value: match &w.value {
                    Some(v) => Some((dag_cbor_cid(v)?, v.to_string())),
                    None => None,
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let blocks = built
        .blocks
        .map
        .iter()
        .filter(|(cid, _)| !built.record_cids.contains(*cid))
        .map(|(cid, bytes)| (cid.clone(), bytes.0.clone()))
        .collect();
    Ok(RepoCommit {
        group_did: did.to_string(),
        space_key: PUBLIC_REPO.to_string(),
        rev: rev.to_string(),
        prev_rev: None,
        head: built.cid,
        writes,
        blocks,
    })
}

pub struct Committed {
    pub cid: String,
    pub rev: String,
    pub record_cids: Vec<Option<String>>,
}

/// Applies `writes` to the group's public repo as one commit, built on
/// its head as it is once this host's other commits to it are done.
pub async fn commit(
    state: &AppState,
    group: &GroupDetail,
    writes: Vec<Write>,
) -> Result<Committed> {
    let did = &group.record.did;
    let _turn = super::repo_lock(did, PUBLIC_REPO).await;
    let group = &state
        .lifecycle_store
        .get_group_detail(did)
        .await?
        .ok_or_else(|| GroupHostError::GroupNotFound(did.clone()))?;
    let current = state.lifecycle_store.all_records(did, PUBLIC_REPO).await?;
    let mut records = record_map(&current)?;
    for w in &writes {
        let path = format!("{}/{}", w.collection, w.rkey);
        match &w.value {
            Some(v) => {
                if w.create && records.contains_key(&path) {
                    return Err(GroupHostError::Conflict(format!("{path} already exists")));
                }
                records.insert(path, v.clone());
            }
            None => {
                if records.remove(&path).is_none() {
                    return Err(GroupHostError::NotFound(format!("RecordNotFound: {path}")));
                }
            }
        }
    }
    let rev = next_rev(group.rev.as_deref())?;
    let key = HostKey::from_bytes(&group.signing_key)?;
    let built = build_repo(did, &key, &rev, &records).await?;
    let mut commit = to_commit(did, &rev, &writes, built)?;
    commit.prev_rev = group.rev.clone();
    let record_cids = commit
        .writes
        .iter()
        .map(|w| w.value.as_ref().map(|(cid, _)| cid.clone()))
        .collect();
    let cid = commit.head.clone();
    state.lifecycle_store.apply_commit(commit).await?;
    Ok(Committed {
        cid,
        rev,
        record_cids,
    })
}

/// The group's whole public repo as a CAR.
pub async fn export(state: &AppState, group: &GroupDetail) -> Result<Vec<u8>> {
    let records = state
        .lifecycle_store
        .all_records(&group.record.did, PUBLIC_REPO)
        .await?;
    let rev = group.rev.clone().unwrap_or_else(|| "2222222222222".into());
    let key = HostKey::from_bytes(&group.signing_key)?;
    let built = build_repo(&group.record.did, &key, &rev, &record_map(&records)?).await?;
    car_bytes(built).await
}

/// A group by DID or handle.
pub async fn resolve_repo(state: &AppState, repo: &str) -> Result<GroupDetail> {
    let did = if repo.starts_with("did:") {
        repo.to_string()
    } else {
        state
            .lifecycle_store
            .get_group_by_handle(repo)
            .await?
            .map(|g| g.did)
            .ok_or_else(|| GroupHostError::BadRequest(format!("RepoNotFound: {repo}")))?
    };
    active_group(state, &did).await
}

/// The member acting as the group `repo` names through a group token that
/// grants `scopes`, once the policy lets them write each of `collections`.
async fn writer(
    state: &AppState,
    xrpc: &Xrpc,
    headers: &HeaderMap,
    repo: &str,
    collections: &[&str],
    scopes: &[String],
) -> Result<(GroupDetail, String)> {
    let caller = xrpc.acting(state, headers).await?;
    let group = resolve_repo(state, repo).await?;
    if caller.group_did != group.record.did {
        return Err(GroupHostError::Forbidden(
            "a token writes only its own group's repo".into(),
        ));
    }
    if let Some(missing) = scopes.iter().find(|s| !caller.has_scope(s)) {
        return Err(GroupHostError::Forbidden(format!(
            "the token does not grant {missing}"
        )));
    }
    for collection in collections {
        if let PolicyDecision::Deny { reason } = state
            .policy
            .can_write_as_group(&group.record.did, &caller.actor_did, collection)
            .await?
        {
            return Err(GroupHostError::Forbidden(reason));
        }
    }
    Ok((group, caller.actor_did))
}

/// What a write does, as a scope names it.
pub fn write_action(write: &Write) -> &'static str {
    match (&write.value, write.create) {
        (None, _) => "delete",
        (Some(_), true) => "create",
        (Some(_), false) => "update",
    }
}

fn repo_scope(collection: &str, action: &str) -> String {
    format!("repo:{collection}?action={action}")
}

fn at_uri(did: &str, collection: &str, rkey: &str) -> String {
    format!("at://{did}/{collection}/{rkey}")
}

fn with_type(mut record: Value, collection: &str) -> Result<Value> {
    let obj = record
        .as_object_mut()
        .ok_or_else(|| GroupHostError::BadRequest("record must be an object".into()))?;
    obj.entry("$type").or_insert_with(|| json!(collection));
    Ok(record)
}

fn check_nsid(collection: &str) -> Result<()> {
    rsky_syntax::nsid::ensure_valid_nsid(collection)
        .map_err(|_| GroupHostError::BadRequest(format!("invalid collection {collection}")))
}

fn check_rkey(rkey: &str) -> Result<()> {
    rsky_syntax::record_key::ensure_valid_record_key(rkey)
        .map_err(|_| GroupHostError::BadRequest(format!("invalid record key {rkey}")))
}

#[derive(Deserialize)]
struct RepoParams {
    repo: String,
}

async fn describe_repo(
    State(state): State<AppState>,
    Query(p): Query<RepoParams>,
) -> ApiResult<Json<Value>> {
    let group = resolve_repo(&state, &p.repo).await?;
    let did = &group.record.did;
    let collections = state
        .lifecycle_store
        .list_collections(did, PUBLIC_REPO)
        .await?;
    let doc = super::plc::resolve(&state, did, group.plc_op.as_deref())
        .await
        .unwrap_or(Value::Null);
    Ok(Json(json!({
        "handle": group.record.handle,
        "did": did,
        "didDoc": doc,
        "collections": collections,
        "handleIsCorrect": true,
    })))
}

#[derive(Deserialize)]
struct RecordParams {
    repo: String,
    collection: String,
    rkey: String,
    cid: Option<String>,
}

async fn get_record(
    State(state): State<AppState>,
    Query(p): Query<RecordParams>,
) -> ApiResult<Json<Value>> {
    let group = resolve_repo(&state, &p.repo).await?;
    let did = &group.record.did;
    let record = state
        .lifecycle_store
        .get_record(did, PUBLIC_REPO, &p.collection, &p.rkey)
        .await?
        .filter(|r| p.cid.as_ref().is_none_or(|c| *c == r.cid))
        .ok_or_else(|| {
            GroupHostError::NotFound(format!("RecordNotFound: {}/{}", p.collection, p.rkey))
        })?;
    Ok(Json(record_view(did, &record)?))
}

fn record_view(did: &str, r: &StoredRecord) -> Result<Value> {
    let value: Value = serde_json::from_str(&r.value_json)
        .map_err(|e| GroupHostError::Storage(format!("stored record: {e}")))?;
    Ok(json!({ "uri": at_uri(did, &r.collection, &r.rkey), "cid": r.cid, "value": value }))
}

#[derive(Deserialize)]
struct ListParams {
    repo: String,
    collection: String,
    limit: Option<usize>,
    cursor: Option<String>,
    reverse: Option<bool>,
}

async fn list_records(
    State(state): State<AppState>,
    Query(p): Query<ListParams>,
) -> ApiResult<Json<Value>> {
    let group = resolve_repo(&state, &p.repo).await?;
    let did = &group.record.did;
    let cursor = p.cursor.map(|c| format!("{}/{c}", p.collection));
    let page = state
        .lifecycle_store
        .list_records(
            did,
            PUBLIC_REPO,
            Some(&p.collection),
            cursor.as_deref(),
            p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, 100),
            p.reverse.unwrap_or(false),
        )
        .await?;
    let records = page
        .items
        .iter()
        .map(|r| record_view(did, r))
        .collect::<Result<Vec<_>>>()?;
    let cursor = page
        .cursor
        .and_then(|c| c.rsplit('/').next().map(str::to_string));
    Ok(Json(json!({ "records": records, "cursor": cursor })))
}

fn commit_view(c: &Committed) -> Value {
    json!({ "cid": c.cid, "rev": c.rev })
}

async fn create_record(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let collection = str_field(&body, "collection")?;
    check_nsid(collection)?;
    let scopes = [repo_scope(collection, "create")];
    let repo = str_field(&body, "repo")?;
    let (group, actor) = writer(&state, &xrpc, &headers, repo, &[collection], &scopes).await?;
    let rkey = match body.get("rkey").and_then(Value::as_str) {
        Some(r) => r.to_string(),
        None => next_rev(None)?,
    };
    check_rkey(&rkey)?;
    let record = with_type(
        body.get("record").cloned().unwrap_or(Value::Null),
        collection,
    )?;
    let mut write = Write::put(collection, &rkey, record);
    write.create = true;
    let done = commit(&state, &group, vec![write]).await?;
    tracing::info!(group = %group.record.did, actor, collection, rkey, "record created");
    Ok(Json(json!({
        "uri": at_uri(&group.record.did, collection, &rkey),
        "cid": done.record_cids[0],
        "commit": commit_view(&done),
        "validationStatus": "unknown",
    })))
}

async fn put_record(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let collection = str_field(&body, "collection")?;
    check_nsid(collection)?;
    let rkey = str_field(&body, "rkey")?;
    check_rkey(rkey)?;
    let scopes = [repo_scope(collection, "update")];
    let repo = str_field(&body, "repo")?;
    let (group, _) = writer(&state, &xrpc, &headers, repo, &[collection], &scopes).await?;
    let record = with_type(
        body.get("record").cloned().unwrap_or(Value::Null),
        collection,
    )?;
    let done = commit(&state, &group, vec![Write::put(collection, rkey, record)]).await?;
    Ok(Json(json!({
        "uri": at_uri(&group.record.did, collection, rkey),
        "cid": done.record_cids[0],
        "commit": commit_view(&done),
        "validationStatus": "unknown",
    })))
}

async fn delete_record(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let collection = str_field(&body, "collection")?;
    let rkey = str_field(&body, "rkey")?;
    let scopes = [repo_scope(collection, "delete")];
    let repo = str_field(&body, "repo")?;
    let (group, _) = writer(&state, &xrpc, &headers, repo, &[collection], &scopes).await?;
    let write = Write {
        collection: collection.into(),
        rkey: rkey.into(),
        value: None,
        create: false,
    };
    let done = commit(&state, &group, vec![write]).await?;
    Ok(Json(json!({ "commit": commit_view(&done) })))
}

/// Parses `com.atproto.repo.applyWrites#create|update|delete` entries.
pub fn parse_writes(writes: &[Value]) -> Result<Vec<Write>> {
    writes
        .iter()
        .map(|w| {
            let kind = w["$type"].as_str().unwrap_or_default();
            let collection = str_field(w, "collection")?;
            check_nsid(collection)?;
            let rkey = match w.get("rkey").and_then(Value::as_str) {
                Some(r) => r.to_string(),
                None if kind.ends_with("#create") => next_rev(None)?,
                None => return Err(GroupHostError::BadRequest("rkey is required".into())),
            };
            check_rkey(&rkey)?;
            let value = match kind.rsplit('#').next() {
                Some("create") | Some("update") => Some(with_type(
                    w.get("value").cloned().unwrap_or(Value::Null),
                    collection,
                )?),
                Some("delete") => None,
                _ => return Err(GroupHostError::BadRequest(format!("unknown write {kind}"))),
            };
            Ok(Write {
                collection: collection.into(),
                rkey,
                value,
                create: kind.ends_with("#create"),
            })
        })
        .collect()
}

pub fn write_results(did: &str, writes: &[Write], cids: &[Option<String>]) -> Vec<Value> {
    writes
        .iter()
        .zip(cids)
        .map(|(w, cid)| match (&w.value, cid) {
            (Some(_), Some(cid)) => json!({
                "$type": if w.create { "com.atproto.repo.applyWrites#createResult" } else { "com.atproto.repo.applyWrites#updateResult" },
                "uri": at_uri(did, &w.collection, &w.rkey),
                "cid": cid,
                "validationStatus": "unknown",
            }),
            _ => json!({ "$type": "com.atproto.repo.applyWrites#deleteResult" }),
        })
        .collect()
}

async fn apply_writes(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let writes = parse_writes(
        body["writes"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default(),
    )?;
    if writes.is_empty() {
        return Err(ApiError::bad("InvalidRequest", "writes is required"));
    }
    let collections: Vec<&str> = writes.iter().map(|w| w.collection.as_str()).collect();
    let scopes: Vec<String> = writes
        .iter()
        .map(|w| repo_scope(&w.collection, write_action(w)))
        .collect();
    let repo = str_field(&body, "repo")?;
    let (group, _) = writer(&state, &xrpc, &headers, repo, &collections, &scopes).await?;
    let done = commit(&state, &group, writes.clone()).await?;
    Ok(Json(json!({
        "commit": commit_view(&done),
        "results": write_results(&group.record.did, &writes, &done.record_cids),
    })))
}

#[derive(Deserialize)]
struct UploadParams {
    repo: Option<String>,
}

pub fn blob_ref(cid: &str, mime: &str, size: usize) -> Value {
    json!({ "$type": "blob", "ref": { "$link": cid }, "mimeType": mime, "size": size })
}

pub fn content_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string()
}

async fn upload_blob(
    State(state): State<AppState>,
    xrpc: Xrpc,
    Query(p): Query<UploadParams>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let mime = content_type(&headers);
    let repo = match p.repo {
        Some(repo) => repo,
        None if crate::auth::presents_group_token(&headers) => {
            xrpc.acting(&state, &headers).await?.group_did
        }
        None => return Err(GroupHostError::BadRequest("repo is required".into()).into()),
    };
    let scopes = [format!("blob:{mime}")];
    let uploading = ["com.atproto.repo.uploadBlob"];
    let (group, _) = writer(&state, &xrpc, &headers, &repo, &uploading, &scopes).await?;
    if body.len() > MAX_BLOB_BYTES {
        return Err(ApiError::bad("BlobTooLarge", "the blob is too large"));
    }
    let cid = raw_cid(&body);
    state
        .lifecycle_store
        .put_blob(
            &group.record.did,
            PUBLIC_REPO,
            StoredBlob {
                cid: cid.clone(),
                mime_type: mime.clone(),
                bytes: body.to_vec(),
            },
        )
        .await?;
    Ok(Json(json!({ "blob": blob_ref(&cid, &mime, body.len()) })))
}

#[derive(Deserialize)]
struct DidParams {
    did: String,
}

pub fn car_response(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, CAR_MIME)], bytes).into_response()
}

async fn sync_get_repo(
    State(state): State<AppState>,
    Query(p): Query<DidParams>,
) -> ApiResult<Response> {
    let group = active_group(&state, &p.did).await?;
    Ok(car_response(export(&state, &group).await?))
}

async fn sync_latest_commit(
    State(state): State<AppState>,
    Query(p): Query<DidParams>,
) -> ApiResult<Json<Value>> {
    let group = active_group(&state, &p.did).await?;
    match (group.head_cid, group.rev) {
        (Some(cid), Some(rev)) => Ok(Json(json!({ "cid": cid, "rev": rev }))),
        _ => Err(ApiError::bad(
            "RepoNotFound",
            format!("{} has no commit", p.did),
        )),
    }
}

#[derive(Deserialize)]
struct SyncRecordParams {
    did: String,
    collection: String,
    rkey: String,
}

async fn sync_get_record(
    State(state): State<AppState>,
    Query(p): Query<SyncRecordParams>,
) -> ApiResult<Response> {
    let group = active_group(&state, &p.did).await?;
    let did = &group.record.did;
    let records = state.lifecycle_store.all_records(did, PUBLIC_REPO).await?;
    let target = records
        .iter()
        .find(|r| r.collection == p.collection && r.rkey == p.rkey)
        .map(|r| r.cid.clone())
        .ok_or_else(|| {
            GroupHostError::NotFound(format!("RecordNotFound: {}/{}", p.collection, p.rkey))
        })?;
    let rev = group.rev.clone().unwrap_or_default();
    let key = HostKey::from_bytes(&group.signing_key)?;
    let mut built = build_repo(did, &key, &rev, &record_map(&records)?).await?;
    let others: Vec<String> = built
        .record_cids
        .iter()
        .filter(|c| **c != target)
        .cloned()
        .collect();
    for cid in others {
        built.blocks.map.remove(&cid);
    }
    Ok(car_response(car_bytes(built).await?))
}

#[derive(Deserialize)]
struct BlobParams {
    did: String,
    cid: String,
}

pub fn blob_response(blob: StoredBlob) -> Response {
    (
        [
            (header::CONTENT_TYPE, blob.mime_type),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox".to_string(),
            ),
        ],
        blob.bytes,
    )
        .into_response()
}

async fn sync_get_blob(
    State(state): State<AppState>,
    Query(p): Query<BlobParams>,
) -> ApiResult<Response> {
    let group = active_group(&state, &p.did).await?;
    let blob = state
        .lifecycle_store
        .get_blob(&group.record.did, PUBLIC_REPO, &p.cid)
        .await?
        .ok_or_else(|| GroupHostError::NotFound(format!("BlobNotFound: {}", p.cid)))?;
    Ok(blob_response(blob))
}

#[derive(Deserialize)]
struct ListBlobsParams {
    did: String,
    limit: Option<usize>,
    cursor: Option<String>,
}

async fn sync_list_blobs(
    State(state): State<AppState>,
    Query(p): Query<ListBlobsParams>,
) -> ApiResult<Json<Value>> {
    let group = active_group(&state, &p.did).await?;
    let page = state
        .lifecycle_store
        .list_blobs(
            &group.record.did,
            PUBLIC_REPO,
            p.cursor.as_deref(),
            p.limit.unwrap_or(500).clamp(1, 1000),
        )
        .await?;
    Ok(Json(json!({ "cids": page.items, "cursor": page.cursor })))
}

#[derive(Deserialize)]
struct ListReposParams {
    limit: Option<usize>,
    cursor: Option<String>,
}

async fn sync_list_repos(
    State(state): State<AppState>,
    Query(p): Query<ListReposParams>,
) -> ApiResult<Json<Value>> {
    let page = state
        .lifecycle_store
        .list_groups(p.cursor.as_deref(), p.limit.unwrap_or(500).clamp(1, 1000))
        .await?;
    let mut repos = Vec::new();
    for g in page
        .items
        .iter()
        .filter(|g| g.status != GroupStatus::Deleted)
    {
        let detail = state.lifecycle_store.get_group_detail(&g.did).await?;
        let (head, rev) = detail.map(|d| (d.head_cid, d.rev)).unwrap_or_default();
        let mut repo = json!({
            "did": g.did,
            "head": head,
            "rev": rev,
            "active": g.status == GroupStatus::Active,
        });
        if g.status != GroupStatus::Active {
            repo["status"] = json!(g.status.as_str());
        }
        repos.push(repo);
    }
    Ok(Json(json!({ "repos": repos, "cursor": page.cursor })))
}

#[cfg(test)]
mod tests;
