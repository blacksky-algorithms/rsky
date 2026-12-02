//! Group-scoped permissioned spaces: the group as their authority, and the
//! group's own repo in each.

pub mod credential;
pub mod repo;
pub mod wire_compat;

use crate::error::GroupHostError;
use crate::lifecycle::repo::{next_rev, parse_writes, write_results};
use crate::lifecycle::{
    active_group, audit, extract_actor_did, str_field, ApiError, ApiResult, HostKey,
};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use crate::store::lifecycle::{GroupDetail, GroupSpace, SpaceDetail, StoredRecord};
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use tower::ServiceExt;

const DEFAULT_LIMIT: usize = 50;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/xrpc/com.atproto.space.createSpace", post(create_space))
        .route("/xrpc/com.atproto.space.updateSpace", post(update_space))
        .route("/xrpc/com.atproto.space.deleteSpace", post(delete_space))
        .route("/xrpc/com.atproto.space.getSpace", get(get_space))
        .route("/xrpc/com.atproto.space.createRecord", post(create_record))
        .route("/xrpc/com.atproto.space.putRecord", post(put_record))
        .route("/xrpc/com.atproto.space.deleteRecord", post(delete_record))
        .route("/xrpc/com.atproto.space.applyWrites", post(apply_writes))
        .route("/xrpc/com.atproto.space.getRecord", get(get_record))
        .route("/xrpc/com.atproto.space.listRecords", get(list_records))
        .route("/xrpc/com.atproto.space.getRepo", get(get_repo))
        .route(
            "/xrpc/com.atproto.space.getLatestCommit",
            get(get_latest_commit),
        )
        .route("/xrpc/com.atproto.space.listRepoOps", get(list_repo_ops))
        .route("/xrpc/com.atproto.space.getBlob", get(get_blob))
        .route("/xrpc/com.atproto.space.listBlobs", get(list_blobs))
        .route(
            "/xrpc/org.atgrp.internal.listSpaceRecords",
            get(list_space_records),
        )
        .route("/xrpc/org.atgrp.internal.getSpaceBlob", get(get_space_blob))
        .merge(wire_compat::routes())
}

pub fn parse_space(uri: &str) -> ApiResult<SpaceId> {
    SpaceId::parse(uri)
        .map_err(|_| ApiError::bad("InvalidRequest", format!("{uri} is not a space")))
}

fn space_not_found(uri: &str) -> ApiError {
    ApiError::not_found("SpaceNotFound", format!("no space {uri}"))
}

/// A space this host is the authority for, with its group.
pub struct Hosted {
    pub id: SpaceId,
    pub group: GroupDetail,
    pub detail: SpaceDetail,
}

impl Hosted {
    pub fn key(&self) -> String {
        repo::space_key(&self.id)
    }

    pub fn uri(&self) -> String {
        self.id.uri()
    }

    pub fn policy(&self) -> Value {
        serde_json::from_str(&self.detail.policy_json).unwrap_or(Value::Null)
    }

    pub fn public_read(&self) -> bool {
        self.policy()["publicRead"].as_bool().unwrap_or(false)
    }

    pub fn did(&self) -> &str {
        &self.group.record.did
    }
}

/// The hosted space `uri` names, if this host is its authority.
pub async fn find(state: &AppState, uri: &str) -> ApiResult<Option<Hosted>> {
    let id = parse_space(uri)?;
    let Some(group) = state
        .lifecycle_store
        .get_group_detail(&id.authority)
        .await?
    else {
        return Ok(None);
    };
    let detail = state
        .lifecycle_store
        .get_space_detail(&id.authority, &id.space_type, &id.skey)
        .await?;
    Ok(detail.map(|detail| Hosted { id, group, detail }))
}

pub async fn hosted(state: &AppState, uri: &str) -> ApiResult<Hosted> {
    let space = find(state, uri)
        .await?
        .ok_or_else(|| space_not_found(uri))?;
    active_group(state, space.did()).await?;
    Ok(space)
}

fn deny(decision: PolicyDecision) -> ApiResult<()> {
    match decision {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            reason,
        )),
    }
}

/// Reads are open for a `publicRead` space, otherwise for who may read the group.
pub async fn require_read(state: &AppState, space: &Hosted, headers: &HeaderMap) -> ApiResult<()> {
    if credential::presented(state, space, headers, space.did()).await? {
        return Ok(());
    }
    if space.public_read() {
        return Ok(());
    }
    let actor = extract_actor_did(headers)?;
    deny(state.policy.can_read_as_group(space.did(), &actor).await?)
}

async fn require_manage(state: &AppState, group: &str, headers: &HeaderMap) -> ApiResult<String> {
    let actor = extract_actor_did(headers)?;
    deny(
        state
            .policy
            .can_perform_action(group, &actor, &GroupAction::ManageSpaces)
            .await?,
    )?;
    Ok(actor)
}

/// Hands the request to the mounted space host, if there is one.
pub async fn forward(state: &AppState, req: Request<Body>) -> Option<Response> {
    let space_host = state.space_host_state.clone()?;
    let router = rsky_space_host::http::router(space_host);
    Some(match router.oneshot(req).await {
        Ok(res) => res,
        Err(never) => match never {},
    })
}

pub fn rebuild(method: Method, uri: &str, headers: &HeaderMap, body: Bytes) -> Request<Body> {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(h) = req.headers_mut() {
        *h = headers.clone();
    }
    req.body(Body::from(body))
        .expect("a request rebuilt from a valid one is valid")
}

fn validate_policy(policy: &Value) -> ApiResult<()> {
    const KNOWN: [&str; 3] = [
        "com.atproto.personalspace.policy",
        "com.atproto.memberspace.policy",
        "com.atproto.managedspace.policy",
    ];
    match policy["$type"].as_str() {
        Some(t) if KNOWN.contains(&t) => Ok(()),
        _ => Err(ApiError::bad(
            "UnsupportedPolicy",
            "the policy is not one this host supports",
        )),
    }
}

/// The group a request acts for: `group` in its body, else the token's subject.
fn group_of(body: &Value, headers: &HeaderMap) -> ApiResult<String> {
    if let Some(g) = body["group"].as_str() {
        return Ok(g.to_string());
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|a| a.split_whitespace().nth(1))
        .and_then(|t| crate::lifecycle::jwt_claims(t).ok());
    auth.filter(|c| c.get("act").is_some())
        .and_then(|c| c["sub"].as_str().map(str::to_string))
        .ok_or_else(|| ApiError::bad("InvalidRequest", "group is required"))
}

async fn create_space(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let group = group_of(&body, &headers)?;
    let detail = active_group(&state, &group).await?;
    let actor = require_manage(&state, &group, &headers).await?;
    let space_type = str_field(&body, "spaceType")?;
    rsky_syntax::nsid::ensure_valid_nsid(space_type)
        .map_err(|_| ApiError::bad("InvalidRequest", "spaceType is not an NSID"))?;
    let policy = body.get("policy").cloned().unwrap_or(Value::Null);
    validate_policy(&policy)?;
    let skey = match body["skey"].as_str() {
        Some(s) => s.to_string(),
        None => next_rev(None)?,
    };
    rsky_syntax::record_key::ensure_valid_record_key(skey.as_str())
        .map_err(|_| ApiError::bad("InvalidRequest", "skey is not a record key"))?;
    let store = &state.lifecycle_store;
    if store
        .get_space_detail(&group, space_type, &skey)
        .await?
        .is_some()
    {
        return Err(ApiError::bad(
            "SpaceAlreadyExists",
            "the space exists already",
        ));
    }
    store
        .put_space_detail(SpaceDetail {
            space: GroupSpace {
                group_did: group.clone(),
                space_type: space_type.to_string(),
                skey: skey.clone(),
                created_at: rsky_common::now(),
            },
            managing_app_did: body["managingApp"].as_str().map(str::to_string),
            policy_json: policy.to_string(),
            rev: None,
            head_hash: None,
        })
        .await?;
    let uri = SpaceId::new(detail.record.did, space_type, skey).uri();
    audit(
        &state,
        &group,
        Some(&actor),
        "createSpace",
        json!({ "space": uri }),
    )
    .await;
    Ok(Json(json!({ "space": uri, "uri": uri })))
}

async fn update_space(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let space = hosted(&state, str_field(&body, "space")?).await?;
    let actor = require_manage(&state, space.did(), &headers).await?;
    let policy = body.get("policy").cloned().unwrap_or(Value::Null);
    validate_policy(&policy)?;
    let mut detail = space.detail.clone();
    detail.policy_json = policy.to_string();
    state.lifecycle_store.put_space_detail(detail).await?;
    audit(
        &state,
        space.did(),
        Some(&actor),
        "updateSpace",
        json!({ "space": space.uri() }),
    )
    .await;
    Ok(Json(json!({})))
}

async fn delete_space(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let space = hosted(&state, str_field(&body, "space")?).await?;
    let actor = require_manage(&state, space.did(), &headers).await?;
    state
        .lifecycle_store
        .delete_space(space.did(), &space.id.space_type, &space.id.skey)
        .await?;
    audit(
        &state,
        space.did(),
        Some(&actor),
        "deleteSpace",
        json!({ "space": space.uri() }),
    )
    .await;
    Ok(Json(json!({})))
}

async fn get_space(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request<Body>,
) -> ApiResult<Response> {
    let params: Query<HashMap<String, String>> = Query::try_from_uri(req.uri())
        .map_err(|e| ApiError::bad("InvalidRequest", e.to_string()))?;
    let uri = params
        .get("space")
        .ok_or_else(|| ApiError::bad("InvalidRequest", "space is required"))?;
    let Some(space) = find(&state, uri).await? else {
        return match forward(&state, req).await {
            Some(res) => Ok(res),
            None => Err(space_not_found(uri)),
        };
    };
    active_group(&state, space.did()).await?;
    require_read(&state, &space, &headers).await?;
    let uri = space.uri();
    Ok(Json(json!({ "space": uri, "uri": uri, "policy": space.policy() })).into_response())
}

/// Applies `writes` to the group's repo in `space` and tells the sync hook.
pub async fn commit_space(
    state: &AppState,
    space: &Hosted,
    writes: &[(String, String, Option<Value>)],
    creates: &[bool],
) -> ApiResult<(String, Vec<Option<String>>)> {
    let key_name = space.key();
    let _turn = crate::lifecycle::repo_lock(space.did(), &key_name).await;
    let detail = state
        .lifecycle_store
        .get_space_detail(space.did(), &space.id.space_type, &space.id.skey)
        .await?
        .ok_or_else(|| space_not_found(&space.uri()))?;
    let current = state
        .lifecycle_store
        .all_records(space.did(), &key_name)
        .await?;
    for (i, (collection, rkey, value)) in writes.iter().enumerate() {
        let exists = current
            .iter()
            .any(|r| r.collection == *collection && r.rkey == *rkey);
        if exists && creates.get(i).copied().unwrap_or(false) {
            return Err(ApiError::bad(
                "RecordAlreadyExists",
                format!("{collection}/{rkey}"),
            ));
        }
        if value.is_none() && !exists {
            return Err(ApiError::not_found(
                "RecordNotFound",
                format!("{collection}/{rkey}"),
            ));
        }
    }
    let rev = next_rev(detail.rev.as_deref())?;
    let key = HostKey::from_bytes(&space.group.signing_key)?;
    let (mut commit, _) = repo::commit(space.did(), &space.id, &key, &rev, &current, writes)?;
    commit.prev_rev = detail.rev;
    let cids = commit
        .writes
        .iter()
        .map(|w| w.value.as_ref().map(|(cid, _)| cid.clone()))
        .collect();
    state.lifecycle_store.apply_commit(commit).await?;
    crate::lifecycle::handlers::announce(state, space.did(), &space.uri(), &rev).await;
    Ok((rev, cids))
}

async fn writable(
    state: &AppState,
    headers: &HeaderMap,
    body: &Value,
    collections: &[&str],
) -> ApiResult<Hosted> {
    let actor = extract_actor_did(headers)?;
    let space = hosted(state, str_field(body, "space")?).await?;
    for collection in collections {
        deny(
            state
                .policy
                .can_write_as_group(space.did(), &actor, collection)
                .await?,
        )?;
    }
    Ok(space)
}

fn record_value(body: &Value, collection: &str) -> ApiResult<Value> {
    let mut record = body.get("record").cloned().unwrap_or(Value::Null);
    let obj = record
        .as_object_mut()
        .ok_or_else(|| ApiError::bad("InvalidRequest", "record must be an object"))?;
    obj.entry("$type").or_insert_with(|| json!(collection));
    Ok(record)
}

async fn write_one(
    state: &AppState,
    headers: &HeaderMap,
    body: &Value,
    create: bool,
) -> ApiResult<Json<Value>> {
    let collection = str_field(body, "collection")?;
    rsky_syntax::nsid::ensure_valid_nsid(collection)
        .map_err(|_| ApiError::bad("InvalidRequest", "collection is not an NSID"))?;
    let space = writable(state, headers, body, &[collection]).await?;
    let rkey = match body["rkey"].as_str() {
        Some(r) => r.to_string(),
        None if create => next_rev(None)?,
        None => return Err(ApiError::bad("InvalidRequest", "rkey is required")),
    };
    rsky_syntax::record_key::ensure_valid_record_key(rkey.as_str())
        .map_err(|_| ApiError::bad("InvalidRequest", "rkey is not a record key"))?;
    let value = record_value(body, collection)?;
    let (rev, cids) = commit_space(
        state,
        &space,
        &[(collection.to_string(), rkey.clone(), Some(value))],
        &[create],
    )
    .await?;
    Ok(Json(json!({
        "uri": space.id.record_uri(space.did(), collection, &rkey),
        "cid": cids[0],
        "commit": { "rev": rev },
    })))
}

async fn create_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    write_one(&state, &headers, &body, true).await
}

async fn put_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    write_one(&state, &headers, &body, false).await
}

async fn delete_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let collection = str_field(&body, "collection")?;
    let rkey = str_field(&body, "rkey")?;
    let space = writable(&state, &headers, &body, &[collection]).await?;
    let (rev, _) = commit_space(
        &state,
        &space,
        &[(collection.to_string(), rkey.to_string(), None)],
        &[false],
    )
    .await?;
    Ok(Json(json!({ "commit": { "rev": rev } })))
}

async fn apply_writes(
    State(state): State<AppState>,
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
    let space = writable(&state, &headers, &body, &collections).await?;
    let tuples: Vec<(String, String, Option<Value>)> = writes
        .iter()
        .map(|w| (w.collection.clone(), w.rkey.clone(), w.value.clone()))
        .collect();
    let creates: Vec<bool> = writes.iter().map(|w| w.create).collect();
    let (rev, cids) = commit_space(&state, &space, &tuples, &creates).await?;
    let mut results = write_results(space.did(), &writes, &cids);
    for (result, w) in results.iter_mut().zip(&writes) {
        if result.get("uri").is_some() {
            result["uri"] = json!(space.id.record_uri(space.did(), &w.collection, &w.rkey));
        }
    }
    Ok(Json(
        json!({ "commit": { "rev": rev }, "results": results }),
    ))
}

#[derive(Deserialize)]
struct RepoParams {
    space: String,
    repo: String,
}

/// A readable hosted space and the group's repo in it.
async fn readable(
    state: &AppState,
    headers: &HeaderMap,
    space: &str,
    repo: &str,
) -> ApiResult<Hosted> {
    let space = hosted(state, space).await?;
    require_read(state, &space, headers).await?;
    if repo != space.did() {
        return Err(ApiError::not_found(
            "RepoNotFound",
            format!("{repo} keeps no repo here"),
        ));
    }
    Ok(space)
}

fn parse_value(r: &StoredRecord) -> ApiResult<Value> {
    serde_json::from_str(&r.value_json)
        .map_err(|e| GroupHostError::Storage(format!("stored record: {e}")).into())
}

#[derive(Deserialize)]
struct RecordParams {
    space: String,
    repo: String,
    collection: String,
    rkey: String,
}

async fn get_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<RecordParams>,
) -> ApiResult<Json<Value>> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let record = state
        .lifecycle_store
        .get_record(space.did(), &space.key(), &p.collection, &p.rkey)
        .await?
        .ok_or_else(|| {
            ApiError::not_found("RecordNotFound", format!("{}/{}", p.collection, p.rkey))
        })?;
    Ok(Json(json!({
        "uri": space.id.record_uri(space.did(), &p.collection, &p.rkey),
        "cid": record.cid,
        "value": parse_value(&record)?,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    space: String,
    repo: String,
    collection: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    exclude_values: Option<bool>,
}

async fn list_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ListParams>,
) -> ApiResult<Json<Value>> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let page = state
        .lifecycle_store
        .list_records(
            space.did(),
            &space.key(),
            p.collection.as_deref(),
            p.cursor.as_deref(),
            p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, 100),
            true,
        )
        .await?;
    let records = page
        .items
        .iter()
        .map(|r| {
            let mut out = json!({ "collection": r.collection, "rkey": r.rkey, "cid": r.cid });
            if !p.exclude_values.unwrap_or(false) {
                out["value"] = parse_value(r)?;
            }
            Ok(out)
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(json!({ "records": records, "cursor": page.cursor })))
}

async fn get_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<RepoParams>,
) -> ApiResult<Response> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let records = state
        .lifecycle_store
        .all_records(space.did(), &space.key())
        .await?;
    let key = HostKey::from_bytes(&space.group.signing_key)?;
    let rev = space.detail.rev.clone().unwrap_or_default();
    let car = repo::car(&space.id, space.did(), &key, &rev, &records).await?;
    Ok(crate::lifecycle::repo::car_response(car))
}

async fn get_latest_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<RepoParams>,
) -> ApiResult<Json<Value>> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let rev = space
        .detail
        .rev
        .clone()
        .ok_or_else(|| ApiError::not_found("RepoNotFound", "the repo has no commit yet"))?;
    let records = state
        .lifecycle_store
        .all_records(space.did(), &space.key())
        .await?;
    let key = HostKey::from_bytes(&space.group.signing_key)?;
    let signed = repo::signed_commit(
        &space.id,
        space.did(),
        &key,
        &rev,
        repo::records_digest(&records),
    )?;
    let commit = rsky_lexicon::com::atproto::space::SignedCommit {
        ver: i64::from(signed.ver),
        hash: signed.hash.to_vec(),
        ikm: signed.ikm.to_vec(),
        sig: signed.sig.to_vec(),
        mac: signed.mac.to_vec(),
        rev: signed.rev,
    };
    Ok(Json(json!({ "commit": commit })))
}

#[derive(Deserialize)]
struct OpsParams {
    space: String,
    repo: String,
    cursor: Option<String>,
    limit: Option<usize>,
}

async fn list_repo_ops(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<OpsParams>,
) -> ApiResult<Json<Value>> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let since = match p.cursor.as_deref() {
        Some(c) => Some(
            c.parse::<i64>()
                .map_err(|_| ApiError::bad("InvalidRequest", "bad cursor"))?,
        ),
        None => None,
    };
    let limit = p.limit.unwrap_or(100).clamp(1, 1000);
    let ops = state
        .lifecycle_store
        .list_repo_ops(space.did(), &space.key(), since, limit)
        .await?;
    let cursor = (ops.len() == limit)
        .then(|| ops.last().map(|o| o.seq.to_string()))
        .flatten();
    let ops: Vec<Value> = ops
        .into_iter()
        .map(|o| json!({ "rev": o.rev, "collection": o.collection, "rkey": o.rkey, "cid": o.cid, "prev": o.prev }))
        .collect();
    Ok(Json(json!({ "ops": ops, "cursor": cursor })))
}

#[derive(Deserialize)]
struct BlobParams {
    space: String,
    repo: String,
    cid: String,
}

async fn get_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<BlobParams>,
) -> ApiResult<Response> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    blob(&state, &space, &p.cid).await
}

async fn blob(state: &AppState, space: &Hosted, cid: &str) -> ApiResult<Response> {
    let blob = state
        .lifecycle_store
        .get_blob(space.did(), &space.key(), cid)
        .await?
        .ok_or_else(|| ApiError::not_found("BlobNotFound", format!("no blob {cid}")))?;
    Ok(crate::lifecycle::repo::blob_response(blob))
}

#[derive(Deserialize)]
struct ListBlobsParams {
    space: String,
    repo: String,
    limit: Option<usize>,
    cursor: Option<String>,
}

async fn list_blobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ListBlobsParams>,
) -> ApiResult<Json<Value>> {
    let space = readable(&state, &headers, &p.space, &p.repo).await?;
    let page = state
        .lifecycle_store
        .list_blobs(
            space.did(),
            &space.key(),
            p.cursor.as_deref(),
            p.limit.unwrap_or(500).clamp(1, 1000),
        )
        .await?;
    Ok(Json(json!({ "cids": page.items, "cursor": page.cursor })))
}

#[derive(Deserialize)]
struct SpaceRecordsParams {
    group: String,
    space: String,
    collection: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    field: Option<String>,
    equals: Option<String>,
    uri: Option<String>,
}

fn field_matches(value: &Value, field: &str, equals: &str) -> bool {
    let pointer = format!("/{}", field.replace('.', "/"));
    match value.pointer(&pointer) {
        Some(Value::String(s)) => s == equals,
        Some(other) => serde_json::from_str::<Value>(equals).is_ok_and(|e| e == *other),
        None => false,
    }
}

async fn list_space_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<SpaceRecordsParams>,
) -> ApiResult<Json<Value>> {
    let space = hosted(&state, &p.space).await?;
    if space.did() != p.group {
        return Err(space_not_found(&p.space));
    }
    require_read(&state, &space, &headers).await?;
    let view = |r: &StoredRecord| -> ApiResult<Value> {
        Ok(json!({
            "uri": space.id.record_uri(space.did(), &r.collection, &r.rkey),
            "repo": space.did(),
            "cid": r.cid,
            "value": parse_value(r)?,
        }))
    };
    if let Some(uri) = &p.uri {
        let id = rsky_space::RecordId::parse(uri)
            .map_err(|_| ApiError::bad("InvalidRequest", "uri is not a space record"))?;
        let found = state
            .lifecycle_store
            .get_record(space.did(), &space.key(), &id.collection, &id.rkey)
            .await?;
        let records = found.iter().map(view).collect::<ApiResult<Vec<_>>>()?;
        return Ok(Json(json!({ "records": records })));
    }
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, 100);
    let page = state
        .lifecycle_store
        .list_records(
            space.did(),
            &space.key(),
            p.collection.as_deref(),
            p.cursor.as_deref(),
            limit,
            false,
        )
        .await?;
    let mut records = Vec::new();
    for r in &page.items {
        let v = view(r)?;
        let keep = match (&p.field, &p.equals) {
            (Some(f), Some(e)) => field_matches(&v["value"], f, e),
            _ => true,
        };
        if keep {
            records.push(v);
        }
    }
    Ok(Json(json!({ "records": records, "cursor": page.cursor })))
}

#[derive(Deserialize)]
struct SpaceBlobParams {
    group: String,
    space: String,
    repo: String,
    cid: String,
}

async fn get_space_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<SpaceBlobParams>,
) -> ApiResult<Response> {
    let space = hosted(&state, &p.space).await?;
    if space.did() != p.group {
        return Err(space_not_found(&p.space));
    }
    if let Err(e) = require_read(&state, &space, &headers).await {
        return Err(ApiError::new(e.status, "NotAuthorized", e.message));
    }
    if p.repo != space.did() {
        return Err(ApiError::not_found(
            "NotFound",
            format!("{} keeps no files here", p.repo),
        ));
    }
    blob(&state, &space, &p.cid).await
}

#[cfg(test)]
mod tests;
