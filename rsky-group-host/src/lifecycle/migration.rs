//! Moving a live group between hosts: the source prepares and exports it,
//! the destination receives it switched off, the source repoints its DID
//! and lets go, and the destination switches it on.

use super::handlers::seat_stewards;
use super::identity::{name_taken, normalize_handle};
use super::outbound;
use super::repo::{initial_commit, next_rev, Write};
use super::{
    audit, did_rkey, group_detail, plc, random_token, require, str_field, timestamp_in, ApiError,
    ApiResult, HostKey, KemKey, NS,
};
use crate::auth::Xrpc;
use crate::members::writes::MemberWrite;
use crate::policy::GroupAction;
use crate::spaces::{self, Hosted};
use crate::state::AppState;
use crate::store::lifecycle::{
    GroupBootstrap, GroupDetail, GroupSpace, GroupStatus, MigrationJob, NewGroup, RepoCommit,
    SpaceDetail, StoredBlob, PUBLIC_REPO,
};
use crate::store::moderation::LabelDefinition;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_lexicon::org::atgrp::membership::RoleRecord;
use rsky_lexicon::org::atgrp::moderation::LabelValueDefinition;
use rsky_space::lthash::{element as lt_element, LtHash};
use rsky_space::star::{
    Drisl, PROFILE_SPACE_META, PROFILE_SPACE_REPO, REPO_COMMIT_VERSION, STAR_MAGIC,
};
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MIGRATE_OUT: &str = "migrate_out";
const MIGRATE_IN: &str = "migrate_in";
const EXPORT_TTL_SECS: i64 = 60 * 60;
const RECEIVE_LXM: &str = "org.atgrp.internal.migrateReceive";
const STAR_MIME: &str = "application/vnd.dasl.star";

fn cbor_bytes_cid(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut cid_bytes = Vec::with_capacity(4 + 32);
    cid_bytes.extend_from_slice(&[0x01, 0x71, 0x12, 0x20]);
    cid_bytes.extend_from_slice(&hash);
    format!("b{}", super::base32_lower(&cid_bytes))
}

fn write_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> ApiResult<usize> {
    let (mut val, mut shift) = (0u64, 0u32);
    loop {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| ApiError::bad("InvalidArchive", "truncated STAR varint"))?;
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return usize::try_from(val)
                .map_err(|_| ApiError::bad("InvalidArchive", "STAR length overflow"));
        }
        shift += 7;
        if shift >= 64 {
            return Err(ApiError::bad("InvalidArchive", "STAR varint too long"));
        }
    }
}

fn write_star_v1(metadata: &Drisl, pairs: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&STAR_MAGIC);
    let meta = metadata.encode_to_vec();
    write_varint(meta.len() as u64, &mut out);
    out.extend_from_slice(&meta);
    for (k, v) in pairs {
        out.push(0x01);
        write_varint(k.len() as u64, &mut out);
        out.extend_from_slice(k.as_bytes());
        write_varint(v.len() as u64, &mut out);
        out.extend_from_slice(v);
    }
    out.push(0x00);
    out
}

type StarParts = (Drisl, Vec<(String, Vec<u8>)>);
type DecodedSpaceRepo = (String, Vec<(String, String, Option<Value>)>);

fn read_star_v1(bytes: &[u8]) -> ApiResult<StarParts> {
    if bytes.len() < 4 || bytes[..4] != STAR_MAGIC {
        return Err(ApiError::bad("InvalidArchive", "not a STAR archive"));
    }
    let mut pos = 4;
    let meta_len = read_varint(bytes, &mut pos)?;
    let meta_end = pos
        .checked_add(meta_len)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| ApiError::bad("InvalidArchive", "truncated STAR metadata"))?;
    let mut mpos = 0;
    let metadata = Drisl::decode(&bytes[pos..meta_end], &mut mpos)
        .map_err(|e| ApiError::bad("InvalidArchive", format!("STAR metadata: {e}")))?;
    pos = meta_end;
    let mut pairs = Vec::new();
    loop {
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| ApiError::bad("InvalidArchive", "STAR archive missing end marker"))?;
        pos += 1;
        match tag {
            0x00 => {
                if pos != bytes.len() {
                    return Err(ApiError::bad(
                        "InvalidArchive",
                        "trailing bytes after STAR end",
                    ));
                }
                return Ok((metadata, pairs));
            }
            0x01 => {
                let klen = read_varint(bytes, &mut pos)?;
                let kend = pos
                    .checked_add(klen)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| ApiError::bad("InvalidArchive", "truncated STAR key"))?;
                let key = std::str::from_utf8(&bytes[pos..kend])
                    .map_err(|_| ApiError::bad("InvalidArchive", "STAR key is not UTF-8"))?
                    .to_string();
                pos = kend;
                let vlen = read_varint(bytes, &mut pos)?;
                let vend = pos
                    .checked_add(vlen)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| ApiError::bad("InvalidArchive", "truncated STAR value"))?;
                let val = bytes[pos..vend].to_vec();
                pos = vend;
                pairs.push((key, val));
            }
            _ => {
                return Err(ApiError::bad(
                    "InvalidArchive",
                    "STAR entry does not start with 0x01",
                ));
            }
        }
    }
}

fn star_response(archive: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, STAR_MIME)], archive).into_response()
}

fn encode_space_meta_star(space: &Hosted) -> ApiResult<Vec<u8>> {
    let meta = Drisl::Map(vec![
        ("$type".into(), Drisl::Str(PROFILE_SPACE_META.into())),
        ("ver".into(), Drisl::Int(REPO_COMMIT_VERSION)),
        ("space".into(), Drisl::Str(space.uri())),
    ]);
    let policy_drisl = Drisl::from_json(&space.policy())
        .map_err(|e| ApiError::bad("InvalidArchive", format!("space policy drisl: {e}")))?;
    let pairs = vec![("policy".into(), policy_drisl.encode_to_vec())];
    Ok(write_star_v1(&meta, &pairs))
}

fn encode_space_repo_star(
    space: &Hosted,
    rev: &str,
    records: &[crate::store::lifecycle::StoredRecord],
) -> ApiResult<Vec<u8>> {
    let mut hash = LtHash::new();
    let mut pairs = Vec::with_capacity(records.len());
    for rec in records {
        let val: Value = serde_json::from_str(&rec.value_json)
            .map_err(|e| ApiError::bad("InvalidArchive", format!("record json: {e}")))?;
        let drisl = Drisl::from_json(&val)
            .map_err(|e| ApiError::bad("InvalidArchive", format!("record drisl: {e}")))?;
        let bytes = drisl.encode_to_vec();
        let cid = cbor_bytes_cid(&bytes);
        hash.add(&lt_element(&rec.collection, &rec.rkey, &cid));
        pairs.push((format!("{}/{}", rec.collection, rec.rkey), bytes));
    }
    pairs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let digest = hash.hash();
    let metadata = Drisl::Map(vec![
        ("$type".into(), Drisl::Str(PROFILE_SPACE_REPO.into())),
        ("ver".into(), Drisl::Int(REPO_COMMIT_VERSION)),
        ("repo".into(), Drisl::Str(space.did().to_string())),
        ("space".into(), Drisl::Str(space.uri())),
        ("rev".into(), Drisl::Str(rev.to_string())),
        ("data".into(), Drisl::Bytes(digest.to_vec())),
    ]);
    Ok(write_star_v1(&metadata, &pairs))
}

fn drisl_field<'a>(map: &'a Drisl, key: &str) -> Option<&'a Drisl> {
    match map {
        Drisl::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn decode_space_meta_star(bytes: &[u8], expected_space: &str) -> ApiResult<Value> {
    let (metadata, pairs) = read_star_v1(bytes)?;
    let kind = match drisl_field(&metadata, "$type") {
        Some(Drisl::Str(s)) => s.as_str(),
        _ => "",
    };
    if kind != PROFILE_SPACE_META {
        return Err(ApiError::bad(
            "InvalidArchive",
            format!("expected {PROFILE_SPACE_META}, got {kind}"),
        ));
    }
    if let Some(Drisl::Str(s)) = drisl_field(&metadata, "space") {
        if s != expected_space {
            return Err(ApiError::bad(
                "InvalidArchive",
                format!("space meta is for {s}, expected {expected_space}"),
            ));
        }
    }
    let policy_bytes = pairs
        .iter()
        .find(|(k, _)| k == "policy")
        .map(|(_, v)| v.as_slice())
        .ok_or_else(|| ApiError::bad("InvalidArchive", "space meta missing policy"))?;
    let mut pos = 0;
    let policy_drisl = Drisl::decode(policy_bytes, &mut pos)
        .map_err(|e| ApiError::bad("InvalidArchive", format!("space policy decode: {e}")))?;
    Ok(policy_drisl.to_json())
}

fn decode_space_repo_star(
    bytes: &[u8],
    expected_repo: &str,
    expected_space: &str,
) -> ApiResult<DecodedSpaceRepo> {
    let (metadata, pairs) = read_star_v1(bytes)?;
    let kind = match drisl_field(&metadata, "$type") {
        Some(Drisl::Str(s)) => s.as_str(),
        _ => "",
    };
    if kind != PROFILE_SPACE_REPO {
        return Err(ApiError::bad(
            "InvalidArchive",
            format!("expected {PROFILE_SPACE_REPO}, got {kind}"),
        ));
    }
    let repo = match drisl_field(&metadata, "repo") {
        Some(Drisl::Str(s)) => s.as_str(),
        _ => "",
    };
    let space = match drisl_field(&metadata, "space") {
        Some(Drisl::Str(s)) => s.as_str(),
        _ => "",
    };
    let rev = match drisl_field(&metadata, "rev") {
        Some(Drisl::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let expected_data = match drisl_field(&metadata, "data") {
        Some(Drisl::Bytes(b)) if b.len() == 32 => b.as_slice(),
        _ => {
            return Err(ApiError::bad(
                "InvalidArchive",
                "space repo star missing 32-byte data digest",
            ));
        }
    };
    if repo != expected_repo || space != expected_space {
        return Err(ApiError::bad(
            "InvalidArchive",
            format!("space repo archive is for {repo} in {space}"),
        ));
    }
    let mut hash = LtHash::new();
    let mut writes = Vec::with_capacity(pairs.len());
    for (path, raw) in &pairs {
        let Some((collection, rkey)) = path.split_once('/') else {
            return Err(ApiError::bad(
                "InvalidArchive",
                format!("bad record path {path}"),
            ));
        };
        let cid = cbor_bytes_cid(raw);
        hash.add(&lt_element(collection, rkey, &cid));
        let mut pos = 0;
        let drisl = Drisl::decode(raw, &mut pos)
            .map_err(|e| ApiError::bad("InvalidArchive", format!("record drisl {path}: {e}")))?;
        writes.push((
            collection.to_string(),
            rkey.to_string(),
            Some(drisl.to_json()),
        ));
    }
    if hash.hash().as_slice() != expected_data {
        return Err(ApiError::bad(
            "InvalidArchive",
            "space repo archive digest does not match its records",
        ));
    }
    Ok((rev, writes))
}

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
        rev: None,
        head_hash: None,
    };
    Ok((detail, commit))
}

async fn migrate_prepare(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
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
            token: Some(token_hash(&token)),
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

/// What is kept of an export token: its hash, never the token.
fn token_hash(token: &str) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()))
}

#[derive(Deserialize)]
struct ExportParams {
    group: String,
    token: Option<String>,
    part: String,
    space: Option<String>,
    cid: Option<String>,
}

async fn migrate_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ExportParams>,
) -> ApiResult<Response> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|a| a.strip_prefix("Bearer "));
    let token = p.token.as_deref().or(bearer).unwrap_or_default();
    let job = state
        .lifecycle_store
        .get_job(&format!("{MIGRATE_OUT}:{}", p.group))
        .await?;
    let live = job.is_some_and(|j| {
        j.token.as_deref() == Some(token_hash(token).as_str())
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
        ("meta", Some(space)) => Ok(star_response(encode_space_meta_star(space)?)),
        ("meta", None) => Ok(Json(group_meta(&state, &group).await?).into_response()),
        ("repo", Some(space)) => {
            let records = state
                .lifecycle_store
                .all_records(space.did(), &space_key)
                .await?;
            let rev = space.detail.rev.clone().unwrap_or_default();
            Ok(star_response(encode_space_repo_star(
                space, &rev, &records,
            )?))
        }
        ("repo", None) => Ok(super::repo::car_response(
            super::repo::export(&state, &group).await?,
        )),
        ("blobs", _) => {
            let page = state
                .lifecycle_store
                .list_blobs(&p.group, &space_key, None, 1000)
                .await?;
            let mut blobs = Vec::with_capacity(page.items.len());
            for cid in &page.items {
                let mime = state
                    .lifecycle_store
                    .get_blob(&p.group, &space_key, cid)
                    .await?
                    .map(|b| b.mime_type)
                    .unwrap_or_else(|| "application/octet-stream".into());
                blobs.push(json!({ "cid": cid, "mimeType": mime }));
            }
            Ok(Json(json!({ "blobs": blobs, "cids": page.items })).into_response())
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
    url: String,
    group: &'a str,
    token: &'a str,
}

impl Source<'_> {
    async fn get(&self, query: &[(&str, &str)]) -> ApiResult<reqwest::Response> {
        let mut all = vec![("group", self.group), ("token", self.token)];
        all.extend_from_slice(query);
        let url = format!("{}/xrpc/org.atgrp.internal.migrateExport", self.url);
        let url = outbound::checked(&url)?;
        let res = outbound::client()
            .get(url)
            .query(&all)
            .send()
            .await
            .map_err(outbound::upstream)?;
        if !res.status().is_success() {
            let said = outbound::body(res, 4096).await.unwrap_or_default();
            return Err(outbound::upstream(String::from_utf8_lossy(&said)));
        }
        Ok(res)
    }

    async fn json(&self, query: &[(&str, &str)]) -> ApiResult<Value> {
        outbound::json(self.get(query).await?).await
    }

    async fn bytes(&self, query: &[(&str, &str)], at_most: usize) -> ApiResult<(String, Vec<u8>)> {
        let res = self.get(query).await?;
        let mime = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok((mime, outbound::body(res, at_most).await?))
    }

    async fn public_repo(&self) -> ApiResult<(String, Vec<u8>)> {
        let url = format!("{}/xrpc/com.atproto.sync.getRepo", self.url);
        let url = outbound::checked(&url)?;
        let res = outbound::client()
            .get(url)
            .query(&[("did", self.group)])
            .send()
            .await
            .map_err(outbound::upstream)?;
        if !res.status().is_success() {
            let said = outbound::body(res, 4096).await.unwrap_or_default();
            return Err(outbound::upstream(String::from_utf8_lossy(&said)));
        }
        let mime = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/vnd.ipld.car")
            .to_string();
        Ok((mime, outbound::body(res, outbound::CAR_AT_MOST).await?))
    }

    async fn blobs(&self, space: Option<&str>) -> ApiResult<Vec<StoredBlob>> {
        let mut query = vec![("part", "blobs")];
        if let Some(s) = space {
            query.push(("space", s));
        }
        let listed = self.json(&query).await?;
        let mut cids: Vec<String> = Vec::new();
        if let Some(arr) = listed["blobs"].as_array() {
            for item in arr {
                if let Some(cid) = item["cid"].as_str() {
                    cids.push(cid.to_string());
                }
            }
        } else if let Some(arr) = listed["cids"].as_array() {
            for item in arr {
                if let Some(cid) = item.as_str() {
                    cids.push(cid.to_string());
                }
            }
        }
        let mut out = Vec::new();
        for cid in &cids {
            let mut q = vec![("part", "blob"), ("cid", cid.as_str())];
            if let Some(s) = space {
                q.push(("space", s));
            }
            let (mime, bytes) = self.bytes(&q, outbound::BLOB_AT_MOST).await?;
            if super::raw_cid(&bytes) != *cid {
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
    kem: &KemKey,
    rotation: &HostKey,
) -> ApiResult<Value> {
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
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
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

    let (signing, kem, rotation) = (HostKey::generate(), KemKey::generate(), HostKey::generate());
    let (car_mime, car) = source.public_repo().await?;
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
        let space_id = SpaceId::parse(uri)
            .map_err(|e| ApiError::bad("InvalidRequest", format!("bad space {uri}: {e}")))?;
        let (_, meta_bytes) = source
            .bytes(&[("part", "meta"), ("space", uri)], outbound::CAR_AT_MOST)
            .await?;
        let policy = decode_space_meta_star(&meta_bytes, uri)?;
        let (_, repo_bytes) = source
            .bytes(&[("part", "repo"), ("space", uri)], outbound::CAR_AT_MOST)
            .await?;
        let (space_rev, space_writes) = decode_space_repo_star(&repo_bytes, &did, uri)?;
        let rev = next_rev((!space_rev.is_empty()).then_some(space_rev.as_str()))?;
        let (commit, _) =
            spaces::repo::commit(&did, &space_id, &signing, &rev, &[], &space_writes)?;
        let detail = SpaceDetail {
            space: GroupSpace {
                group_did: did.clone(),
                space_type: space_id.space_type.clone(),
                skey: space_id.skey.clone(),
                created_at: rsky_common::now(),
            },
            managing_app_did: None,
            policy_json: policy.to_string(),
            rev: None,
            head_hash: None,
        };
        records += commit.writes.len();
        let key = commit.space_key.clone();
        if let Ok(space_blobs) = source.blobs(Some(uri)).await {
            for blob in space_blobs {
                blobs.push((key.clone(), blob));
            }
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
            rotation_key: Some(rotation.secret().to_vec()),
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
    let creds = recommended_creds(&state, &handle, &signing, &kem, &rotation)?;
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
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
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
    let mut keys: Vec<Value> = super::recovery::steward_keys(&state, &group)
        .await?
        .into_iter()
        .map(Value::String)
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

/// Hydrates membership roles, members, and label definitions from a group's
/// migrated control-space records so queries and policy immediately see them.
async fn hydrate_group_from_spaces(state: &AppState, did: &str) -> ApiResult<()> {
    let members_key = format!("{NS}.members/self");
    let member_records = state.lifecycle_store.all_records(did, &members_key).await?;
    let now = rsky_common::now();
    let mut writes: Vec<MemberWrite> = Vec::new();
    for rec in &member_records {
        let Ok(val) = serde_json::from_str::<Value>(&rec.value_json) else {
            continue;
        };
        if rec.collection == format!("{NS}.role") {
            if let Ok(record) = serde_json::from_value::<RoleRecord>(val) {
                writes.push(MemberWrite::PutRole {
                    key: rec.rkey.clone(),
                    record,
                });
            }
        }
    }
    for rec in &member_records {
        let Ok(val) = serde_json::from_str::<Value>(&rec.value_json) else {
            continue;
        };
        if rec.collection == format!("{NS}.membership") {
            let roles: Vec<String> = val["roles"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            if !roles.is_empty() {
                writes.push(MemberWrite::PutMembership {
                    member: rec.rkey.clone(),
                    roles,
                });
            }
        }
    }
    if !writes.is_empty() {
        if let Err(e) = state
            .membership_store
            .apply_member_writes(did, None, writes, true)
            .await
        {
            tracing::warn!(did, error = %e, "could not hydrate migrated roles/members");
        }
    }
    let meta_key = format!("{NS}.meta/self");
    let meta_records = state.lifecycle_store.all_records(did, &meta_key).await?;
    if let Some(labeler) = meta_records
        .iter()
        .find(|r| r.collection == format!("{NS}.labeler") && r.rkey == "self")
    {
        if let Ok(val) = serde_json::from_str::<Value>(&labeler.value_json) {
            for def in val
                .pointer("/policies/labelValueDefinitions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Ok(definition) = serde_json::from_value::<LabelValueDefinition>(def.clone())
                {
                    let ld = LabelDefinition {
                        group_did: did.to_string(),
                        definition,
                        created_at: now.clone(),
                    };
                    if let Err(e) = state.moderation_store.put_label_definition(ld).await {
                        tracing::warn!(did, error = %e, "could not hydrate label definition");
                    }
                }
            }
        }
    }
    Ok(())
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
    hydrate_group_from_spaces(state, did).await?;
    let spaces = store.list_spaces(did).await?;
    for s in &spaces {
        let uri = SpaceId::new(did, s.space_type.as_str(), s.skey.as_str()).uri();
        let detail = store.get_space_detail(did, &s.space_type, &s.skey).await?;
        let rev = detail.and_then(|d| d.rev).unwrap_or_default();
        super::handlers::announce(state, did, &uri, &rev).await;
    }
    Ok(spaces.len())
}

async fn migrate_activate(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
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
    if state
        .membership_store
        .get_member(did, &actor)
        .await?
        .is_none()
    {
        seat_stewards(&state, did, &[actor.clone()]).await?;
    }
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

#[cfg(test)]
mod tests;
