//! Turning an existing account into a group on this host: its records and
//! files are copied in while it stays where it is, then its DID is
//! repointed here.

use super::handlers::{founding_state, seat_stewards, Founding};
use super::identity::{domain_did, name_taken, normalize_handle};
use super::migration::{arriving_address, recommended_creds};
use super::repo::{initial_commit, next_rev, Write};
use super::{
    audit, members_space, meta_space, outbound, plc, str_field, ApiError, ApiResult, HostKey,
    KemKey,
};
use crate::auth::Xrpc;
use crate::spaces;
use crate::state::AppState;
use crate::store::lifecycle::{
    GroupBootstrap, GroupStatus, MigrationJob, NewGroup, StoredBlob, PUBLIC_REPO,
};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

const IMPORT: &str = "import";
const IMPORT_LXM: &str = "com.atproto.server.createAccount";
const RECORDS_AT_MOST: usize = 100_000;
const MOVE_SESSION: &str = "move_session";
const PAGE: &str = "100";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/xrpc/org.atgrp.internal.checkImport", get(check_import))
        .route(
            "/xrpc/org.atgrp.internal.importAccount",
            post(import_account),
        )
        .route(
            "/xrpc/org.atgrp.internal.importAccountSpace",
            post(import_account_space).layer(axum::extract::DefaultBodyLimit::max(
                super::repo::MAX_BLOB_BYTES,
            )),
        )
        .route(
            "/xrpc/org.atgrp.internal.completeImport",
            post(complete_import),
        )
        .route(
            "/xrpc/org.atgrp.internal.startAccountMove",
            post(start_account_move),
        )
        .route(
            "/xrpc/org.atgrp.internal.finishAccountMove",
            post(finish_account_move),
        )
        .route(
            "/xrpc/org.atgrp.internal.cancelAccountMove",
            post(cancel_account_move),
        )
        .route(
            "/xrpc/org.atgrp.internal.getAccountMove",
            get(get_account_move),
        )
}

/// An account elsewhere, as its DID document names it.
struct Account {
    did: String,
    doc: Value,
    handle: String,
    pds: String,
}

async fn account(state: &AppState, did: &str) -> ApiResult<Account> {
    let doc = plc::resolve(state, did, None).await?;
    let handle = plc::doc_handle(&doc).unwrap_or_default();
    let pds = plc::doc_pds(&doc)
        .ok_or_else(|| ApiError::bad("NotFound", "the account names no server"))?;
    Ok(Account {
        did: did.to_string(),
        doc,
        handle,
        pds,
    })
}

/// Where the account lands here: its address, and its handle once moved.
struct Landing {
    address: String,
    label: String,
    handle: String,
    keeps: bool,
}

async fn landing(state: &AppState, acct: &Account, label: Option<&str>) -> ApiResult<Landing> {
    let label = label.map(str::to_string).unwrap_or_else(|| {
        acct.handle
            .split('.')
            .next()
            .unwrap_or_default()
            .to_string()
    });
    let address = arriving_address(state, &label)?;
    let own_domain =
        !acct.handle.is_empty() && super::identity::host_domain(state, &acct.handle).is_none();
    let keeps =
        own_domain && domain_did(state, &acct.handle).await.as_deref() == Some(acct.did.as_str());
    let handle = if keeps {
        normalize_handle(&acct.handle)?
    } else {
        address.clone()
    };
    for name in [&address, &handle] {
        if name_taken(state, name).await? {
            return Err(ApiError::bad(
                "HandleNotAvailable",
                format!("{name} is taken"),
            ));
        }
    }
    Ok(Landing {
        address,
        label,
        handle,
        keeps,
    })
}

#[derive(Deserialize)]
struct CheckParams {
    did: String,
    address: Option<String>,
}

async fn check_import(
    State(state): State<AppState>,
    Query(p): Query<CheckParams>,
) -> ApiResult<Json<Value>> {
    let acct = account(&state, &p.did).await?;
    let mut out = json!({ "did": acct.did, "from": acct.handle, "pds": acct.pds });
    match landing(&state, &acct, p.address.as_deref()).await {
        Ok(l) => {
            out["handle"] = json!(l.handle);
            out["address"] = json!(l.address);
            out["label"] = json!(l.label);
            out["keeps"] = json!(l.keeps);
        }
        Err(e) => {
            out["handle"] = json!(acct.handle);
            out["address"] = Value::Null;
            out["label"] = json!(p.address.unwrap_or_default());
            out["keeps"] = json!(false);
            out["refused"] = json!({ "error": e.code, "message": e.message });
        }
    }
    Ok(Json(out))
}

async fn pds_json(pds: &str, nsid: &str, query: &[(&str, &str)]) -> ApiResult<Value> {
    let res = outbound::get(&format!("{pds}/xrpc/{nsid}"), query).await?;
    outbound::json(res).await
}

/// Every public record and file the account's server holds for it.
async fn pull_account(acct: &Account) -> ApiResult<(Vec<Write>, Vec<StoredBlob>)> {
    let did = acct.did.as_str();
    let described = pds_json(&acct.pds, "com.atproto.repo.describeRepo", &[("repo", did)]).await?;
    let mut writes = Vec::new();
    for collection in described["collections"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let mut cursor: Option<String> = None;
        loop {
            let mut q = vec![("repo", did), ("collection", collection), ("limit", PAGE)];
            if let Some(c) = cursor.as_deref() {
                q.push(("cursor", c));
            }
            let page = pds_json(&acct.pds, "com.atproto.repo.listRecords", &q).await?;
            for r in page["records"].as_array().into_iter().flatten() {
                let rkey = r["uri"]
                    .as_str()
                    .and_then(|u| u.rsplit('/').next())
                    .unwrap_or_default();
                writes.push(Write::put(collection, rkey, r["value"].clone()));
            }
            if writes.len() > RECORDS_AT_MOST {
                return Err(ApiError::bad(
                    "InvalidArchive",
                    "the account holds too many records to move",
                ));
            }
            cursor = page["cursor"].as_str().map(str::to_string);
            if cursor.is_none() || page["records"].as_array().is_none_or(Vec::is_empty) {
                break;
            }
        }
    }
    let listed = pds_json(&acct.pds, "com.atproto.sync.listBlobs", &[("did", did)]).await?;
    let mut blobs = Vec::new();
    for cid in listed["cids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let url = format!("{}/xrpc/com.atproto.sync.getBlob", acct.pds);
        let res = outbound::get(&url, &[("did", did), ("cid", cid)]).await?;
        let mime = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = outbound::body(res, outbound::BLOB_AT_MOST).await?;
        if super::raw_cid(&bytes) != cid {
            return Err(ApiError::bad(
                "InvalidArchive",
                format!("file {cid} does not match its CID"),
            ));
        }
        blobs.push(StoredBlob {
            cid: cid.to_string(),
            mime_type: mime,
            bytes,
        });
    }
    Ok((writes, blobs))
}

fn display_name(writes: &[Write], fallback: &str) -> String {
    writes
        .iter()
        .find(|w| w.collection == "app.bsky.actor.profile" && w.rkey == "self")
        .and_then(|w| {
            w.value.as_ref()?["displayName"]
                .as_str()
                .map(str::to_string)
        })
        .unwrap_or_else(|| fallback.to_string())
}

/// Copies the account in, switched off, and remembers the move as `kind`.
async fn stage(
    state: &AppState,
    acct: &Account,
    steward: &str,
    label: Option<&str>,
    kind: &str,
) -> ApiResult<Value> {
    let did = acct.did.as_str();
    if state.lifecycle_store.get_group_detail(did).await?.is_some() {
        return Err(ApiError::bad(
            "AlreadyExists",
            format!("{did} is here already"),
        ));
    }
    let land = landing(state, acct, label).await?;
    let (writes, blobs) = pull_account(acct).await?;
    let name = display_name(&writes, &land.label);
    let (signing, kem, rotation) = (HostKey::generate(), KemKey::generate(), HostKey::generate());
    let founding = Founding {
        display_name: name.clone(),
        description: None,
        join_policy: "approval".into(),
        public: true,
        stewards: vec![steward.to_string()],
    };
    let (space_details, mut commits) = founding_state(did, &signing, &founding).await?;
    let mut public: Vec<Write> = writes.clone();
    public.extend(commits[0].writes.iter().filter_map(|w| {
        Some(Write::put(
            &w.collection,
            &w.rkey,
            serde_json::from_str(&w.value.as_ref()?.1).ok()?,
        ))
    }));
    commits[0] = initial_commit(did, &signing, &next_rev(None)?, &public).await?;
    state
        .lifecycle_store
        .bootstrap_group(GroupBootstrap {
            group: NewGroup {
                did: did.to_string(),
                handle: land.handle.clone(),
                signing_key: signing.secret().to_vec(),
                created_by: steward.to_string(),
            },
            address: Some(land.address.clone()),
            status: GroupStatus::Deactivated,
            kem_key: Some(kem.secret().to_vec()),
            rotation_key: Some(rotation.secret().to_vec()),
            plc_op: None,
            spaces: space_details,
            commits,
        })
        .await?;
    for blob in &blobs {
        state
            .lifecycle_store
            .put_blob(did, PUBLIC_REPO, blob.clone())
            .await?;
    }
    let creds = recommended_creds(state, &land.handle, &signing, &kem, &rotation)?;
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{IMPORT}:{did}"),
            kind: kind.to_string(),
            group_did: did.to_string(),
            actor_did: Some(steward.to_string()),
            state: "staged".into(),
            token: None,
            detail_json: json!({ "recommendedCreds": creds, "pds": acct.pds }).to_string(),
            expires_at: None,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    audit(
        state,
        did,
        Some(steward),
        kind,
        json!({ "records": writes.len(), "blobs": blobs.len() }),
    )
    .await;
    Ok(json!({
        "did": did,
        "handle": land.handle,
        "address": land.address,
        "displayName": name,
        "records": writes.len(),
        "blobs": blobs.len(),
        "recommendedCreds": creds,
    }))
}

async fn import_account(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let jwt = str_field(&body, "serviceJwt")?;
    let did = super::jwt_claims(jwt)?["iss"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ApiError::bad("InvalidToken", "the service token names no account"))?;
    let acct = account(&state, &did).await?;
    let key = plc::doc_key(&acct.doc, "atproto").unwrap_or_default();
    super::verify_service_jwt(jwt, &key, &state.config.service_did, IMPORT_LXM)?;
    let steward = xrpc
        .optional_member(&state, &headers)
        .await?
        .unwrap_or_else(|| did.clone());
    Ok(Json(
        stage(&state, &acct, &steward, body["address"].as_str(), IMPORT).await?,
    ))
}

/// The staged import of `did` the caller made.
async fn staged(state: &AppState, did: &str, actor: &str) -> ApiResult<MigrationJob> {
    state
        .lifecycle_store
        .get_job(&format!("{IMPORT}:{did}"))
        .await?
        .filter(|j| j.actor_did.as_deref() == Some(actor))
        .ok_or_else(|| ApiError::bad("NotFound", format!("no move of {did} here by the caller")))
}

#[derive(Deserialize)]
struct SpaceParams {
    did: String,
    part: String,
    space: Option<String>,
}

async fn import_account_space(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<SpaceParams>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
    staged(&state, &p.did, &actor).await?;
    let group = state
        .lifecycle_store
        .get_group_detail(&p.did)
        .await?
        .ok_or_else(|| ApiError::bad("NotFound", "the account has not arrived"))?;
    let key = HostKey::from_bytes(&group.signing_key)?;
    let invalid = |e: serde_json::Error| ApiError::bad("InvalidArchive", e.to_string());
    match p.part.as_str() {
        "meta" => {
            let meta: Value = serde_json::from_slice(&body).map_err(invalid)?;
            let (detail, commit) = super::migration::space_from_meta(&p.did, &key, &meta)?;
            let uri = rsky_space::SpaceId::new(
                p.did.as_str(),
                detail.space.space_type.as_str(),
                detail.space.skey.as_str(),
            )
            .uri();
            let records = commit.writes.len();
            state
                .lifecycle_store
                .create_space_with_commit(detail, commit)
                .await?;
            Ok(Json(json!({ "space": uri, "records": records })))
        }
        "repo" => {
            let archive: Value = serde_json::from_slice(&body).map_err(invalid)?;
            let uri = str_field(&archive, "space")?;
            let space = spaces::find(&state, uri)
                .await?
                .filter(|s| s.did() == p.did)
                .ok_or_else(|| {
                    ApiError::bad("NotSpaceOwner", format!("{uri} is not the account's"))
                })?;
            let writes: Vec<(String, String, Option<Value>)> = archive["records"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    Ok((
                        str_field(r, "collection")?.to_string(),
                        str_field(r, "rkey")?.to_string(),
                        Some(r["value"].clone()),
                    ))
                })
                .collect::<ApiResult<_>>()?;
            let creates = vec![false; writes.len()];
            spaces::commit_space(&state, &space, &writes, &creates).await?;
            Ok(Json(json!({ "space": uri, "records": writes.len() })))
        }
        "blob" => {
            let cid = super::raw_cid(&body);
            let space_key = match &p.space {
                Some(uri) => spaces::find(&state, uri)
                    .await?
                    .filter(|s| s.did() == p.did)
                    .ok_or_else(|| {
                        ApiError::bad("NotSpaceOwner", format!("{uri} is not the account's"))
                    })?
                    .key(),
                None => PUBLIC_REPO.to_string(),
            };
            let blob = StoredBlob {
                cid: cid.clone(),
                mime_type: super::repo::content_type(&headers),
                bytes: body.to_vec(),
            };
            state
                .lifecycle_store
                .put_blob(&p.did, &space_key, blob)
                .await?;
            Ok(Json(json!({ "cid": cid })))
        }
        other => Err(ApiError::bad(
            "InvalidRequest",
            format!("unknown part {other}"),
        )),
    }
}

/// Publishes `op` repointing the account here and switches the group on.
async fn finish(state: &AppState, job: &MigrationJob, op: &Value) -> ApiResult<Value> {
    let did = job.group_did.as_str();
    let group = state
        .lifecycle_store
        .get_group_detail(did)
        .await?
        .ok_or_else(|| ApiError::bad("NotFound", "the account has not arrived"))?;
    let key = HostKey::from_bytes(&group.signing_key)?.did_key();
    let doc = plc::document(did, op);
    let here = plc::doc_pds(&doc).as_deref() == Some(state.config.public_url.trim_end_matches('/'));
    if !here || plc::doc_key(&doc, "atproto").as_deref() != Some(key.as_str()) {
        return Err(ApiError::bad(
            "InvalidOperation",
            "the operation does not name this host and the group's key",
        ));
    }
    plc::submit(state, did, op).await?;
    let store = &state.lifecycle_store;
    store.set_plc_op(did, &op.to_string()).await?;
    store.set_status(did, GroupStatus::Active).await?;
    let steward = job.actor_did.clone().unwrap_or_default();
    seat_stewards(state, did, &[steward.clone()]).await?;
    for s in store.list_space_details(did).await? {
        let uri = rsky_space::SpaceId::new(did, s.space.space_type, s.space.skey).uri();
        super::handlers::announce(state, did, &uri, &s.rev.unwrap_or_default()).await;
    }
    store.delete_job(&job.id).await?;
    audit(state, did, Some(&steward), "completeImport", json!({})).await;
    tracing::info!(did, "account imported as a group");
    Ok(json!({
        "did": did,
        "handle": group.record.handle,
        "address": group.address,
        "meta": meta_space(did),
        "members": members_space(did),
    }))
}

async fn complete_import(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
    let job = staged(&state, str_field(&body, "did")?, &actor).await?;
    Ok(Json(finish(&state, &job, &body["operation"]).await?))
}

#[derive(Deserialize)]
struct MoveBody {
    address: Option<String>,
}

/// Keeps the session the caller signed in to their account's server
/// with, for the move to act on it there.
pub async fn put_move_session(state: &AppState, did: &str, access_jwt: &str) -> ApiResult<()> {
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{MOVE_SESSION}:{did}"),
            kind: MOVE_SESSION.into(),
            group_did: did.to_string(),
            actor_did: Some(did.to_string()),
            state: "signed_in".into(),
            token: Some(access_jwt.to_string()),
            detail_json: "{}".into(),
            expires_at: None,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    Ok(())
}

async fn move_session(state: &AppState, did: &str) -> ApiResult<String> {
    state
        .lifecycle_store
        .get_job(&format!("{MOVE_SESSION}:{did}"))
        .await?
        .and_then(|j| j.token)
        .ok_or_else(|| ApiError::bad("SignInAgain", "sign in to the account's server again"))
}

/// Calls `nsid` on the account's server as the account.
async fn as_account(pds: &str, session: &str, nsid: &str, body: &Value) -> ApiResult<Value> {
    let url = outbound::checked(&format!("{pds}/xrpc/{nsid}"))?;
    let res = outbound::client()
        .post(url)
        .bearer_auth(session)
        .json(body)
        .send()
        .await
        .map_err(outbound::upstream)?;
    if !res.status().is_success() {
        return Err(outbound::upstream(format!(
            "{nsid}: the account's server answered {}",
            res.status()
        )));
    }
    let bytes = outbound::body(res, outbound::JSON_AT_MOST).await?;
    Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn start_account_move(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<MoveBody>,
) -> ApiResult<Json<Value>> {
    let did = xrpc.member(&state, &headers).await?;
    let session = move_session(&state, &did).await?;
    let acct = account(&state, &did).await?;
    let staged = stage(&state, &acct, &did, body.address.as_deref(), "account_move").await?;
    as_account(
        &acct.pds,
        &session,
        "com.atproto.identity.requestPlcOperationSignature",
        &Value::Null,
    )
    .await?;
    Ok(Json(staged))
}

async fn finish_account_move(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let did = xrpc.member(&state, &headers).await?;
    let job = staged(&state, &did, &did)
        .await
        .map_err(|_| ApiError::bad("NotStarted", "the move is not started (startAccountMove)"))?;
    let session = move_session(&state, &did).await?;
    let code = str_field(&body, "code")?.trim();
    let detail: Value = serde_json::from_str(&job.detail_json).unwrap_or_default();
    let mut request = detail["recommendedCreds"].clone();
    request["token"] = json!(code);
    let pds = detail["pds"].as_str().unwrap_or_default();
    let signed = as_account(
        pds,
        &session,
        "com.atproto.identity.signPlcOperation",
        &request,
    )
    .await?;
    let done = finish(&state, &job, &signed["operation"]).await?;
    state
        .lifecycle_store
        .delete_job(&format!("{MOVE_SESSION}:{did}"))
        .await?;
    Ok(Json(done))
}

async fn cancel_account_move(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let did = xrpc.member(&state, &headers).await?;
    if let Ok(job) = staged(&state, &did, &did).await {
        state.lifecycle_store.delete_job(&job.id).await?;
        let pending = state
            .lifecycle_store
            .get_group_detail(&did)
            .await?
            .is_some_and(|g| g.record.status == GroupStatus::Deactivated);
        if pending {
            state.lifecycle_store.purge_group(&did).await?;
        }
    }
    state
        .lifecycle_store
        .delete_job(&format!("{MOVE_SESSION}:{did}"))
        .await?;
    Ok(Json(json!({})))
}

async fn get_account_move(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let did = xrpc.member(&state, &headers).await?;
    let started = staged(&state, &did, &did).await.is_ok();
    let acct = account(&state, &did).await?;
    Ok(Json(json!({
        "did": did,
        "handle": acct.handle,
        "pds": acct.pds,
        "started": started,
    })))
}

#[cfg(test)]
mod tests;
