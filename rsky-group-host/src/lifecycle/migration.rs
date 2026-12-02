//! Moving a live group between hosts: the source prepares and exports it,
//! the destination receives it switched off, the source repoints its DID
//! and lets go, and the destination switches it on.

use super::handlers::seat_stewards;
use super::identity::{name_taken, normalize_handle};
use super::repo::{initial_commit, next_rev, Write};
use super::{
    audit, did_rkey, extract_actor_did, group_detail, new_rotation_key, plc, random_token, require,
    str_field, timestamp_in, ApiError, ApiResult, HostKey, NS,
};
use crate::policy::GroupAction;
use crate::spaces::{self, Hosted};
use crate::state::AppState;
use crate::store::lifecycle::{
    GroupBootstrap, GroupDetail, GroupSpace, GroupStatus, MigrationJob, NewGroup, RepoCommit,
    SpaceDetail, StoredBlob, PUBLIC_REPO,
};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const MIGRATE_OUT: &str = "migrate_out";
const MIGRATE_IN: &str = "migrate_in";
const EXPORT_TTL_SECS: i64 = 60 * 60;
const RECEIVE_LXM: &str = "org.atgrp.internal.migrateReceive";
const PULL_TIMEOUT: Duration = Duration::from_secs(60);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/xrpc/org.atgrp.internal.migratePrepare",
            post(migrate_prepare),
        )
        .route(
            "/xrpc/org.atgrp.internal.migrateExport",
            get(migrate_export),
        )
        .route(
            "/xrpc/org.atgrp.internal.migrateReceive",
            post(migrate_receive),
        )
        .route(
            "/xrpc/org.atgrp.internal.migrateActivate",
            post(migrate_activate),
        )
        .route(
            "/xrpc/org.atgrp.internal.migrateComplete",
            post(migrate_complete),
        )
        .route(
            "/xrpc/org.atgrp.internal.exportSpaceMeta",
            get(export_space_meta),
        )
        .route(
            "/xrpc/org.atgrp.internal.importSpaceMeta",
            post(import_space_meta),
        )
}

/// What this host keeps of a space as its authority, with the group's
/// records in it.
pub async fn space_meta(state: &AppState, space: &Hosted) -> ApiResult<Value> {
    let records = state
        .lifecycle_store
        .all_records(space.did(), &space.key())
        .await?;
    let records: Vec<Value> = records
        .iter()
        .map(|r| {
            let value: Value = serde_json::from_str(&r.value_json).unwrap_or(Value::Null);
            json!({ "collection": r.collection, "rkey": r.rkey, "value": value })
        })
        .collect();
    Ok(json!({
        "$type": format!("{NS}.internal.defs#spaceMeta"),
        "space": space.uri(),
        "spaceType": space.id.space_type,
        "skey": space.id.skey,
        "policy": space.policy(),
        "managingApp": space.detail.managing_app_did,
        "rev": space.detail.rev,
        "records": records,
    }))
}

/// The space and commit a space meta archive makes for `group`, signed by `key`.
pub fn space_from_meta(
    group: &str,
    key: &HostKey,
    meta: &Value,
) -> ApiResult<(SpaceDetail, RepoCommit)> {
    let space_type = str_field(meta, "spaceType")?;
    let skey = str_field(meta, "skey")?;
    let id = SpaceId::new(group, space_type, skey);
    let writes: Vec<(String, String, Option<Value>)> = meta["records"]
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
    let rev = next_rev(meta["rev"].as_str())?;
    let (commit, _) = spaces::repo::commit(group, &id, key, &rev, &[], &writes)?;
    let detail = SpaceDetail {
        space: GroupSpace {
            group_did: group.to_string(),
            space_type: space_type.to_string(),
            skey: skey.to_string(),
            created_at: rsky_common::now(),
        },
        managing_app_did: meta["managingApp"].as_str().map(str::to_string),
        policy_json: meta["policy"].to_string(),
        rev: Some(rev),
        head_hash: None,
    };
    Ok((detail, commit))
}

async fn migrate_prepare(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let group = group_detail(&state, str_field(&body, "group")?).await?;
    let did = group.record.did.clone();
    require(&state, &did, &actor, GroupAction::ManageLifecycle).await?;
    let dest = str_field(&body, "destDid")?;
    let token = random_token();
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{MIGRATE_OUT}:{did}"),
            kind: MIGRATE_OUT.into(),
            group_did: did.clone(),
            actor_did: Some(actor.clone()),
            state: "prepared".into(),
            token: Some(token.clone()),
            detail_json: json!({ "destDid": dest }).to_string(),
            expires_at: Some(timestamp_in(EXPORT_TTL_SECS)),
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    let key = HostKey::from_bytes(&group.signing_key)?;
    let spaces: Vec<String> = state
        .lifecycle_store
        .list_spaces(&did)
        .await?
        .into_iter()
        .map(|s| SpaceId::new(did.as_str(), s.space_type, s.skey).uri())
        .collect();
    audit(
        &state,
        &did,
        Some(&actor),
        "migratePrepare",
        json!({ "destDid": dest }),
    )
    .await;
    Ok(Json(json!({
        "serviceJwt": super::service_jwt(&key, &did, dest, RECEIVE_LXM),
        "snapshot": { "handle": group.record.handle, "address": group.address, "spaces": spaces },
        "exportToken": token,
    })))
}

#[derive(Deserialize)]
struct ExportParams {
    group: String,
    token: String,
    part: String,
    space: Option<String>,
    cid: Option<String>,
}

async fn migrate_export(
    State(state): State<AppState>,
    Query(p): Query<ExportParams>,
) -> ApiResult<Response> {
    let job = state
        .lifecycle_store
        .get_job(&format!("{MIGRATE_OUT}:{}", p.group))
        .await?;
    let live = job.is_some_and(|j| {
        j.token.as_deref() == Some(p.token.as_str())
            && j.expires_at.is_some_and(|e| e > rsky_common::now())
    });
    if !live {
        return Err(ApiError::bad(
            "InvalidToken",
            "the export token is not live for this group",
        ));
    }
    let group = group_detail(&state, &p.group).await?;
    let space =
        match &p.space {
            Some(uri) => {
                let hosted = spaces::find(&state, uri).await?;
                Some(hosted.filter(|s| s.did() == p.group).ok_or_else(|| {
                    ApiError::not_found("SpaceNotFound", format!("no space {uri}"))
                })?)
            }
            None => None,
        };
    let space_key = space.as_ref().map(Hosted::key).unwrap_or_default();
    match (p.part.as_str(), &space) {
        ("meta", Some(space)) => Ok(Json(space_meta(&state, space).await?).into_response()),
        ("meta", None) => Ok(Json(group_meta(&state, &group).await?).into_response()),
        ("repo", Some(space)) => {
            let records = state
                .lifecycle_store
                .all_records(space.did(), &space_key)
                .await?;
            let key = HostKey::from_bytes(&group.signing_key)?;
            let rev = space.detail.rev.clone().unwrap_or_default();
            let car = spaces::repo::car(&space.id, space.did(), &key, &rev, &records).await?;
            Ok(super::repo::car_response(car))
        }
        ("repo", None) => Ok(super::repo::car_response(
            super::repo::export(&state, &group).await?,
        )),
        ("blobs", _) => {
            let page = state
                .lifecycle_store
                .list_blobs(&p.group, &space_key, None, 1000)
                .await?;
            Ok(Json(json!({ "cids": page.items })).into_response())
        }
        ("blob", _) => {
            let cid = p
                .cid
                .as_deref()
                .ok_or_else(|| ApiError::bad("InvalidRequest", "cid is required"))?;
            let blob = state
                .lifecycle_store
                .get_blob(&p.group, &space_key, cid)
                .await?
                .ok_or_else(|| ApiError::bad("BlobNotFound", format!("no file {cid}")))?;
            Ok(super::repo::blob_response(blob))
        }
        (other, _) => Err(ApiError::bad(
            "InvalidRequest",
            format!("unknown part {other}"),
        )),
    }
}

async fn group_meta(state: &AppState, group: &GroupDetail) -> ApiResult<Value> {
    let did = &group.record.did;
    let keys: Vec<String> = state
        .lifecycle_store
        .list_recovery_keys(did)
        .await?
        .into_iter()
        .map(|k| k.key_did)
        .collect();
    let spaces: Vec<String> = state
        .lifecycle_store
        .list_spaces(did)
        .await?
        .into_iter()
        .map(|s| SpaceId::new(did.as_str(), s.space_type, s.skey).uri())
        .collect();
    Ok(json!({
        "did": did,
        "handle": group.record.handle,
        "address": group.address,
        "recoveryKeys": keys,
        "spaces": spaces,
    }))
}

/// Pulls one part of `group` from the host it is leaving.
struct Source<'a> {
    state: &'a AppState,
    url: String,
    group: &'a str,
    token: &'a str,
}

impl Source<'_> {
    async fn get(&self, query: &[(&str, &str)]) -> ApiResult<reqwest::Response> {
        let res = self
            .state
            .http_client
            .get(format!(
                "{}/xrpc/org.atgrp.internal.migrateExport",
                self.url
            ))
            .query(&[("group", self.group), ("token", self.token)])
            .query(query)
            .timeout(PULL_TIMEOUT)
            .send()
            .await
            .map_err(|e| {
                ApiError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "UpstreamFailure",
                    e.to_string(),
                )
            })?;
        if !res.status().is_success() {
            let said = res.text().await.unwrap_or_default();
            return Err(ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "UpstreamFailure",
                said,
            ));
        }
        Ok(res)
    }

    async fn json(&self, query: &[(&str, &str)]) -> ApiResult<Value> {
        self.get(query).await?.json().await.map_err(|e| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "UpstreamFailure",
                e.to_string(),
            )
        })
    }

    async fn bytes(&self, query: &[(&str, &str)]) -> ApiResult<(String, Vec<u8>)> {
        let res = self.get(query).await?;
        let mime = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = res.bytes().await.map_err(|e| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "UpstreamFailure",
                e.to_string(),
            )
        })?;
        Ok((mime, bytes.to_vec()))
    }

    async fn blobs(&self, space: Option<&str>) -> ApiResult<Vec<StoredBlob>> {
        let mut query = vec![("part", "blobs")];
        if let Some(s) = space {
            query.push(("space", s));
        }
        let listed = self.json(&query).await?;
        let mut out = Vec::new();
        for cid in listed["cids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let mut q = vec![("part", "blob"), ("cid", cid)];
            if let Some(s) = space {
                q.push(("space", s));
            }
            let (mime, bytes) = self.bytes(&q).await?;
            if super::raw_cid(&bytes) != cid {
                return Err(ApiError::bad(
                    "InvalidArchive",
                    format!("file {cid} does not match its CID"),
                ));
            }
            out.push(StoredBlob {
                cid: cid.to_string(),
                mime_type: mime,
                bytes,
            });
        }
        Ok(out)
    }
}

/// The public repo's records from a CAR, checked against `signing_key`.
pub async fn public_records(did: &str, signing_key: &str, car: Vec<u8>) -> ApiResult<Vec<Write>> {
    let invalid = |e: String| ApiError::bad("InvalidArchive", e);
    let parsed = rsky_repo::car::read_car_with_root(car)
        .await
        .map_err(|e| invalid(e.to_string()))?;
    let mut blocks = parsed.blocks;
    let verified = rsky_repo::sync::consumer::verify_repo(
        &mut blocks,
        parsed.root,
        Some(&did.to_string()),
        Some(&signing_key.to_string()),
        None,
    )
    .await
    .map_err(|e| invalid(e.to_string()))?;
    verified
        .creates
        .into_iter()
        .map(|c| {
            let bytes = blocks
                .get(c.cid)
                .cloned()
                .ok_or_else(|| invalid(format!("missing block for {}/{}", c.collection, c.rkey)))?;
            let value: Value =
                rsky_common::cbor_to_struct(bytes).map_err(|e| invalid(e.to_string()))?;
            Ok(Write::put(&c.collection, &c.rkey, value))
        })
        .collect()
}

/// Whether `actor` is an admin by the members space records in `commits`.
fn admin_by_records(commits: &[RepoCommit], group: &str, actor: &str) -> bool {
    let members = format!("{NS}.members/self");
    commits
        .iter()
        .filter(|c| c.group_did == group && c.space_key == members)
        .flat_map(|c| &c.writes)
        .filter(|w| w.collection == format!("{NS}.membership") && w.rkey == did_rkey(actor))
        .filter_map(|w| w.value.as_ref())
        .filter_map(|(_, json)| serde_json::from_str::<Value>(json).ok())
        .any(|v| {
            v["roles"]
                .as_array()
                .is_some_and(|r| r.iter().any(|x| x == "admin"))
        })
}

/// The address this host gives a group arriving with `address` elsewhere.
pub fn arriving_address(state: &AppState, address: &str) -> ApiResult<String> {
    let label = address.split('.').next().unwrap_or_default();
    let domain = state
        .config
        .handle_domains
        .first()
        .ok_or_else(|| ApiError::bad("InvalidHandle", "this host has no handle domain"))?;
    normalize_handle(&format!("{label}{domain}"))
}

pub fn recommended_creds(
    state: &AppState,
    handle: &str,
    signing: &HostKey,
    kem: &HostKey,
) -> ApiResult<Value> {
    let rotation = new_rotation_key(state)?.unwrap_or_else(|| signing.clone());
    Ok(json!({
        "rotationKeys": [rotation.did_key()],
        "alsoKnownAs": [format!("at://{handle}")],
        "verificationMethods": { "atproto": signing.did_key(), "atproto_kem": kem.did_key() },
        "services": {
            "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": state.config.public_url }
        },
    }))
}

async fn migrate_receive(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let did = str_field(&body, "did")?.to_string();
    if state
        .lifecycle_store
        .get_group_detail(&did)
        .await?
        .is_some()
    {
        return Err(ApiError::bad(
            "AlreadyExists",
            format!("{did} is here already"),
        ));
    }
    let doc = plc::resolve(&state, &did, None).await?;
    let old_key = plc::doc_key(&doc, "atproto")
        .ok_or_else(|| ApiError::bad("InvalidRequest", "the group's document names no key"))?;
    let claims = super::verify_service_jwt(
        str_field(&body, "serviceJwt")?,
        &old_key,
        &state.config.service_did,
        RECEIVE_LXM,
    )?;
    if claims["iss"].as_str() != Some(did.as_str()) {
        return Err(ApiError::bad(
            "InvalidToken",
            "the service token is not the group's",
        ));
    }
    let source = Source {
        state: &state,
        url: plc::doc_pds(&doc)
            .ok_or_else(|| ApiError::bad("InvalidRequest", "the group's document names no host"))?,
        group: &did,
        token: str_field(&body, "exportToken")?,
    };
    let snapshot = &body["snapshot"];
    let old_address = snapshot["address"].as_str().unwrap_or_default();
    let address = arriving_address(&state, old_address)?;
    let old_handle = str_field(snapshot, "handle")?;
    let handle = if old_handle == old_address {
        address.clone()
    } else {
        normalize_handle(old_handle)?
    };
    for name in [&address, &handle] {
        if name_taken(&state, name).await? {
            return Err(ApiError::bad(
                "HandleNotAvailable",
                format!("{name} is taken"),
            ));
        }
    }

    let (signing, kem) = (HostKey::generate(), HostKey::generate());
    let (car_mime, car) = source.bytes(&[("part", "repo")]).await?;
    tracing::debug!(did, car_mime, bytes = car.len(), "pulled public repo");
    let writes = public_records(&did, &old_key, car).await?;
    let rev = next_rev(None)?;
    let mut commits = vec![initial_commit(&did, &signing, &rev, &writes).await?];
    let mut space_details = Vec::new();
    let mut blobs: Vec<(String, StoredBlob)> = source
        .blobs(None)
        .await?
        .into_iter()
        .map(|b| (PUBLIC_REPO.to_string(), b))
        .collect();
    let mut records = writes.len();
    for uri in snapshot["spaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let meta = source.json(&[("part", "meta"), ("space", uri)]).await?;
        let (detail, commit) = space_from_meta(&did, &signing, &meta)?;
        records += commit.writes.len();
        let key = commit.space_key.clone();
        for blob in source.blobs(Some(uri)).await? {
            blobs.push((key.clone(), blob));
        }
        space_details.push(detail);
        commits.push(commit);
    }
    if !admin_by_records(&commits, &did, &actor) {
        return Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "Forbidden",
            "the caller does not run the group",
        ));
    }
    let spaces = space_details.len();
    state
        .lifecycle_store
        .bootstrap_group(GroupBootstrap {
            group: NewGroup {
                did: did.clone(),
                handle: handle.clone(),
                signing_key: signing.secret().to_vec(),
                created_by: actor.clone(),
            },
            address: Some(address),
            status: GroupStatus::Deactivated,
            kem_key: Some(kem.secret().to_vec()),
            rotation_key: None,
            plc_op: None,
            spaces: space_details,
            commits,
        })
        .await?;
    for (key, blob) in &blobs {
        state
            .lifecycle_store
            .put_blob(&did, key, blob.clone())
            .await?;
    }
    let creds = recommended_creds(&state, &handle, &signing, &kem)?;
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{MIGRATE_IN}:{did}"),
            kind: MIGRATE_IN.into(),
            group_did: did.clone(),
            actor_did: Some(actor.clone()),
            state: "received".into(),
            token: None,
            detail_json: json!({ "source": source.url, "recommendedCreds": creds }).to_string(),
            expires_at: None,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    audit(
        &state,
        &did,
        Some(&actor),
        "migrateReceive",
        json!({ "records": records, "blobs": blobs.len() }),
    )
    .await;
    tracing::info!(did, records, blobs = blobs.len(), spaces, "group received");
    Ok(Json(json!({
        "recommendedCreds": creds,
        "records": records,
        "blobs": blobs.len(),
        "spaces": spaces,
    })))
}

async fn migrate_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let group = group_detail(&state, str_field(&body, "group")?).await?;
    let did = group.record.did.clone();
    require(&state, &did, &actor, GroupAction::ManageLifecycle).await?;
    let job_id = format!("{MIGRATE_OUT}:{did}");
    if state.lifecycle_store.get_job(&job_id).await?.is_none() {
        return Err(ApiError::bad(
            "NotPrepared",
            "the move was not prepared (migratePrepare)",
        ));
    }
    let creds = &body["recommendedCreds"];
    let moved_to = creds
        .pointer("/services/atproto_pds/endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad("InvalidRequest", "recommendedCreds names no host"))?
        .to_string();
    let mut changes = creds.clone();
    let mut keys: Vec<Value> = state
        .lifecycle_store
        .list_recovery_keys(&did)
        .await?
        .into_iter()
        .map(|k| json!(k.key_did))
        .collect();
    keys.extend(
        creds["rotationKeys"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    );
    changes["rotationKeys"] = json!(keys);
    let op = super::recovery::signed_operation(&state, &group, &changes).await?;
    plc::submit(&state, &did, &op).await?;
    let store = &state.lifecycle_store;
    store.set_plc_op(&did, &op.to_string()).await?;
    store.set_moved_to(&did, &moved_to).await?;
    store.set_status(&did, GroupStatus::Deactivated).await?;
    store.delete_job(&job_id).await?;
    audit(
        &state,
        &did,
        Some(&actor),
        "migrateComplete",
        json!({ "movedTo": moved_to }),
    )
    .await;
    tracing::info!(did, moved_to, "group moved away");
    Ok(Json(json!({ "movedTo": moved_to })))
}

/// Switches a received group on once its DID names this host and its key.
pub async fn activate_arrived(state: &AppState, did: &str) -> ApiResult<usize> {
    let group = state
        .lifecycle_store
        .get_group_detail(did)
        .await?
        .ok_or_else(|| ApiError::bad("NotFound", format!("{did} has not arrived")))?;
    let doc = plc::resolve(state, did, None).await?;
    let key = HostKey::from_bytes(&group.signing_key)?.did_key();
    let here = plc::doc_pds(&doc).as_deref() == Some(state.config.public_url.trim_end_matches('/'));
    if !here || plc::doc_key(&doc, "atproto").as_deref() != Some(key.as_str()) {
        return Err(ApiError::bad(
            "NotPointing",
            "the group's DID does not name this host yet",
        ));
    }
    let op = plc::last_op(state, did).await?;
    let store = &state.lifecycle_store;
    store.set_plc_op(did, &op.to_string()).await?;
    store.set_status(did, GroupStatus::Active).await?;
    let spaces = store.list_spaces(did).await?;
    for s in &spaces {
        let uri = SpaceId::new(did, s.space_type.as_str(), s.skey.as_str()).uri();
        let detail = store.get_space_detail(did, &s.space_type, &s.skey).await?;
        let rev = detail.and_then(|d| d.rev).unwrap_or_default();
        state.sync_hook.on_space_commit(did, &uri, &rev).await?;
    }
    Ok(spaces.len())
}

async fn migrate_activate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let did = str_field(&body, "did")?;
    let job_id = format!("{MIGRATE_IN}:{did}");
    let job = state
        .lifecycle_store
        .get_job(&job_id)
        .await?
        .ok_or_else(|| ApiError::bad("NotFound", format!("no move of {did} here")))?;
    if job.actor_did.as_deref() != Some(actor.as_str()) {
        return Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "Forbidden",
            "another steward's move",
        ));
    }
    let spaces = activate_arrived(&state, did).await?;
    seat_stewards(&state, did, &[actor.clone()]).await?;
    state.lifecycle_store.delete_job(&job_id).await?;
    audit(
        &state,
        did,
        Some(&actor),
        "migrateActivate",
        json!({ "spaces": spaces }),
    )
    .await;
    Ok(Json(json!({ "spaces": spaces })))
}

#[derive(Deserialize)]
struct SpaceMetaParams {
    space: String,
}

async fn export_space_meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<SpaceMetaParams>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let space = spaces::hosted(&state, &p.space).await?;
    require(&state, space.did(), &actor, GroupAction::ManageSpaces).await?;
    Ok(Json(space_meta(&state, &space).await?))
}

async fn import_space_meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = extract_actor_did(&headers)?;
    let group = super::active_group(&state, str_field(&body, "group")?).await?;
    let did = group.record.did.clone();
    require(&state, &did, &actor, GroupAction::ManageSpaces).await?;
    let meta = &body["meta"];
    let (space_type, skey) = (str_field(meta, "spaceType")?, str_field(meta, "skey")?);
    if state
        .lifecycle_store
        .get_space_detail(&did, space_type, skey)
        .await?
        .is_some()
    {
        return Err(ApiError::bad(
            "SpaceAlreadyExists",
            "the space exists already",
        ));
    }
    let key = HostKey::from_bytes(&group.signing_key)?;
    let (detail, commit) = space_from_meta(&did, &key, meta)?;
    let uri = SpaceId::new(did.as_str(), space_type, skey).uri();
    let rev = commit.rev.clone();
    let records = commit.writes.len();
    state.lifecycle_store.put_space_detail(detail).await?;
    state.lifecycle_store.apply_commit(commit).await?;
    state.sync_hook.on_space_commit(&did, &uri, &rev).await?;
    audit(
        &state,
        &did,
        Some(&actor),
        "importSpaceMeta",
        json!({ "space": uri }),
    )
    .await;
    Ok(Json(json!({ "space": uri, "records": records })))
}

#[cfg(test)]
mod tests;
