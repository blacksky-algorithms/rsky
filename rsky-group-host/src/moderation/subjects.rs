//! The queue: its subjects, their history, resolving them, and reviewing
//! the records and blobs they name.

use super::fetch::{get, get_json, reach, safe_media_type, MAX_BLOB_BYTES};
use super::{audit, event_view, public_of, subject_of, subject_view};
use crate::auth::Xrpc;
use crate::members::{page_limit, require, ApiError, ApiResult};
use crate::spaces::repo::space_key;
use crate::state::AppState;
use crate::store::lifecycle::{StoredBlob, PUBLIC_REPO};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use rsky_lexicon::org::atgrp::moderation::{
    GetModSubjectBlobParams, GetModSubjectHistoryOutput, GetModSubjectHistoryParams,
    ListModSubjectsOutput, ListModSubjectsParams, ModRecordView, ModSubjectView,
    ResolveModSubjectInput, STATUS_ESCALATED, STATUS_EVENT, STATUS_OPEN, STATUS_RESOLVED,
};
use serde_json::{json, Value};

const CURSOR_SEP: char = '|';

fn invalid_cursor() -> ApiError {
    ApiError::bad("InvalidCursor", "the cursor isn't one this host gave")
}

fn subject_not_found() -> ApiError {
    ApiError::bad("SubjectNotFound", "the subject has never been reported")
}

pub async fn list_mod_subjects(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<ListModSubjectsParams>,
) -> ApiResult<Json<ListModSubjectsOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &p.group, &me, "mod.read").await?;
    let status = p.status.as_deref().unwrap_or(STATUS_OPEN);
    if ![STATUS_OPEN, STATUS_ESCALATED, STATUS_RESOLVED].contains(&status) {
        return Err(ApiError::invalid(format!("unknown status {status}")));
    }
    let before = match &p.cursor {
        None => None,
        Some(c) => {
            let (at, subject) = c.split_once(CURSOR_SEP).ok_or_else(invalid_cursor)?;
            Some((at.to_string(), subject.to_string()))
        }
    };
    let limit = page_limit(p.limit);
    let found = state
        .moderation_store
        .list_subjects(&p.group, status, before, limit)
        .await?;
    let cursor = found
        .last()
        .filter(|_| found.len() == limit)
        .map(|s| format!("{}{CURSOR_SEP}{}", s.last_event_at, s.subject));
    let mut subjects = Vec::with_capacity(found.len());
    for s in found {
        subjects.push(subject_view(&state, s).await?);
    }
    Ok(Json(ListModSubjectsOutput { cursor, subjects }))
}

/// A public record subject as its author's PDS serves it: its CID and value.
async fn fetch_record(state: &AppState, uri: &str) -> ApiResult<(String, Value)> {
    let did = public_of(uri).ok_or_else(|| ApiError::bad("NotFound", "no such record here"))?;
    let parts: Vec<&str> = uri.trim_start_matches("at://").split('/').collect();
    let pds = pds_of(state, did).await?;
    let mut url = reqwest::Url::parse(&format!("{pds}/xrpc/com.atproto.repo.getRecord"))
        .map_err(|e| ApiError::bad("NotFound", e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("repo", did)
        .append_pair("collection", parts[1])
        .append_pair("rkey", parts[2]);
    let got = get_json(url.as_str(), reach()).await?;
    let cid = got["cid"].as_str().unwrap_or_default().to_string();
    Ok((cid, got["value"].clone()))
}

/// The PDS endpoint `did`'s document names.
async fn pds_of(state: &AppState, did: &str) -> ApiResult<String> {
    let url = if did.starts_with("did:plc:") {
        format!("{}/{did}", state.config.plc_url.trim_end_matches('/'))
    } else if let Some(host) = did
        .strip_prefix("did:web:")
        .filter(|h| !h.contains([':', '%', '/']))
    {
        format!("https://{host}/.well-known/did.json")
    } else {
        return Err(ApiError::bad("NotFound", format!("cannot resolve {did}")));
    };
    let doc = get_json(&url, reach()).await?;
    pds_endpoint(&doc).ok_or_else(|| ApiError::bad("NotFound", "no PDS in the DID document"))
}

/// The PDS endpoint in a DID document.
pub fn pds_endpoint(doc: &Value) -> Option<String> {
    doc["service"]
        .as_array()?
        .iter()
        .find(|s| {
            s["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#atproto_pds"))
        })
        .and_then(|s| s["serviceEndpoint"].as_str())
        .map(|s| s.trim_end_matches('/').to_string())
}

/// The CIDs of the blobs a record references.
pub fn blob_refs(record: &Value) -> Vec<String> {
    fn collect(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Array(items) => items.iter().for_each(|v| collect(v, found)),
            Value::Object(map) => {
                if map.get("$type").and_then(Value::as_str) == Some("blob") {
                    if let Some(link) = map
                        .get("ref")
                        .and_then(|r| r.get("$link"))
                        .and_then(Value::as_str)
                    {
                        found.push(link.to_string());
                    }
                }
                map.values().for_each(|v| collect(v, found));
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    collect(record, &mut found);
    found.sort();
    found.dedup();
    found
}

/// Whether `cid` is written as a CID is: multibase base32, lowercase.
pub fn is_cid(cid: &str) -> bool {
    cid.len() >= 8
        && cid.len() <= 128
        && cid.starts_with('b')
        && cid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

pub async fn get_mod_subject_history(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GetModSubjectHistoryParams>,
) -> ApiResult<Json<GetModSubjectHistoryOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &p.group, &me, "mod.read").await?;
    subject_of(&p.group, &p.subject)?;
    let page = state
        .moderation_store
        .subject_history(
            &p.group,
            &p.subject,
            p.cid.as_deref(),
            p.cursor.as_deref(),
            page_limit(p.limit),
        )
        .await
        .map_err(|_| invalid_cursor())?;
    let mut events = Vec::with_capacity(page.items.len());
    for e in page.items {
        events.extend(event_view(&state, e).await?);
    }
    let record = review(&state, &p.group, &p.subject).await;
    Ok(Json(GetModSubjectHistoryOutput {
        cursor: page.cursor,
        events,
        record,
    }))
}

/// A record subject as a moderator reviews it, when it can be read.
async fn review(state: &AppState, group: &str, subject: &str) -> Option<ModRecordView> {
    public_of(subject)?;
    let queued = state
        .moderation_store
        .get_subject(group, subject)
        .await
        .ok()??;
    match fetch_record(state, subject).await {
        Ok((cid, value)) => Some(ModRecordView {
            uri: subject.into(),
            cid,
            value,
            created_at: queued.created_at,
            taken_down: queued.takedown,
        }),
        Err(e) => {
            tracing::warn!(group, subject, error = %e.message, "could not read subject record");
            None
        }
    }
}

pub async fn resolve_mod_subject(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<ResolveModSubjectInput>,
) -> ApiResult<Json<ModSubjectView>> {
    let me = xrpc.member(&state, &headers).await?;
    let group = input.group.as_str();
    require(&state, group, &me, "mod.resolve").await?;
    subject_of(group, &input.subject)?;
    if ![STATUS_RESOLVED, STATUS_ESCALATED].contains(&input.status.as_str()) {
        return Err(ApiError::invalid(format!(
            "unknown status {}",
            input.status
        )));
    }
    let mut s = state
        .moderation_store
        .get_subject(group, &input.subject)
        .await?
        .ok_or_else(subject_not_found)?;
    let cid = input
        .cid
        .clone()
        .filter(|_| !input.subject.starts_with("did:"));
    audit(
        &state,
        group,
        &input.subject,
        &me,
        "status",
        json!({"$type": STATUS_EVENT, "status": input.status, "note": input.note}),
        cid,
    )
    .await?;
    s.status = input.status.clone();
    s.last_event_at = rsky_common::now();
    state.moderation_store.update_subject(s.clone()).await?;
    tracing::info!(group, subject = %input.subject, status = %input.status, by = %me, "subject resolved");
    Ok(Json(subject_view(&state, s).await?))
}

fn no_file() -> ApiError {
    ApiError::bad("NotFound", "no such file here")
}

/// A blob a record subject references, for a moderator reviewing it: only
/// one the record names, served so a browser neither runs nor sniffs it.
pub async fn get_mod_subject_blob(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GetModSubjectBlobParams>,
) -> ApiResult<Response> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &p.group, &me, "mod.read").await?;
    subject_of(&p.group, &p.subject)?;
    if !is_cid(&p.cid) {
        return Err(ApiError::invalid("cid is not a CID"));
    }
    state
        .moderation_store
        .get_subject(&p.group, &p.subject)
        .await?
        .ok_or_else(no_file)?;
    if let Some(kept) = local_blob(&state, &p.subject, &p.cid).await? {
        let blob = kept.ok_or_else(no_file)?;
        return Ok(served(safe_media_type(Some(&blob.mime_type)), blob.bytes));
    }
    let did = public_of(&p.subject).ok_or_else(no_file)?;
    let (_, record) = fetch_record(&state, &p.subject)
        .await
        .map_err(|_| no_file())?;
    if !blob_refs(&record).contains(&p.cid) {
        return Err(no_file());
    }
    let pds = pds_of(&state, did).await.map_err(|_| no_file())?;
    let mut url = reqwest::Url::parse(&format!("{pds}/xrpc/com.atproto.sync.getBlob"))
        .map_err(|_| no_file())?;
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("cid", &p.cid);
    let (claimed, bytes) = get(url.as_str(), MAX_BLOB_BYTES, reach())
        .await
        .map_err(|_| no_file())?;
    Ok(served(safe_media_type(claimed.as_deref()), bytes))
}

/// Where a record subject is kept here, in a group's public repo or one of
/// its spaces: the group, the repo's key, the collection, and the record key.
fn kept_at(subject: &str) -> Option<(String, String, String, String)> {
    if let Some(did) = public_of(subject) {
        let mut parts = subject.rsplit('/');
        let rkey = parts.next()?.to_string();
        let collection = parts.next()?.to_string();
        return Some((did.to_string(), PUBLIC_REPO.to_string(), collection, rkey));
    }
    let id = rsky_space::RecordId::parse(subject).ok()?;
    (id.author == id.space.authority).then(|| {
        let key = space_key(&id.space);
        (id.space.authority, key, id.collection, id.rkey)
    })
}

/// A blob `cid` a record subject kept here references: `None` when the
/// subject is kept elsewhere, `Some(None)` when it is here but names no
/// such blob.
async fn local_blob(
    state: &AppState,
    subject: &str,
    cid: &str,
) -> ApiResult<Option<Option<StoredBlob>>> {
    let Some((group, repo, collection, rkey)) = kept_at(subject) else {
        return Ok(None);
    };
    if state.lifecycle_store.get_group(&group).await?.is_none() {
        return Ok(None);
    }
    let record = state
        .lifecycle_store
        .get_record(&group, &repo, &collection, &rkey)
        .await?;
    let referenced = record
        .and_then(|r| serde_json::from_str::<Value>(&r.value_json).ok())
        .is_some_and(|value| blob_refs(&value).iter().any(|c| c == cid));
    if !referenced {
        return Ok(Some(None));
    }
    Ok(Some(
        state.lifecycle_store.get_blob(&group, &repo, cid).await?,
    ))
}

/// Bytes served so a browser shows, never runs, them.
pub fn served(media_type: &str, bytes: Vec<u8>) -> Response {
    Response::builder()
        .header(CONTENT_TYPE, media_type)
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(CONTENT_SECURITY_POLICY, "default-src 'none'; sandbox")
        .header(CACHE_CONTROL, "private, max-age=3600")
        .body(Body::from(bytes))
        .expect("static headers are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_cids_and_blob_refs() {
        let doc = json!({"service": [
            {"id": "#other", "serviceEndpoint": "https://x"},
            {"id": "did:plc:a#atproto_pds", "serviceEndpoint": "https://pds.test/"}
        ]});
        assert_eq!(pds_endpoint(&doc).as_deref(), Some("https://pds.test"));
        assert_eq!(pds_endpoint(&json!({})), None);
        assert!(is_cid(
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
        ));
        for bad in [
            "",
            "Qm123456789",
            "bafy/../x",
            "BAFKREI12345678",
            "b1234567",
        ] {
            assert!(!is_cid(bad), "{bad}");
        }
        let record = json!({"embed": {"images": [
            {"image": {"$type": "blob", "ref": {"$link": "bafyb"}, "mimeType": "image/png"}},
            {"image": {"$type": "blob", "ref": {"$link": "bafya"}}},
            {"image": {"$type": "notblob", "ref": {"$link": "bafyc"}}}
        ]}});
        assert_eq!(blob_refs(&record), ["bafya", "bafyb"]);
    }

    #[tokio::test]
    async fn a_groups_own_blobs_are_served_from_here() {
        use crate::lifecycle::testkit::*;
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let upload = format!("/xrpc/com.atproto.repo.uploadBlob?repo={did}");
        let png = vec![0x89, b'P', b'N', b'G', 1, 2, 3];
        let (status, out, _) = send_raw(
            &h.state,
            "POST",
            &upload,
            Some(FOUNDER),
            Some(("image/png", png.clone())),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let blob: Value = serde_json::from_slice(&out).unwrap();
        let cid = blob["blob"]["ref"]["$link"].as_str().unwrap().to_string();
        let record = json!({ "text": "look", "embed": { "image": blob["blob"] } });
        let (status, out) = send(
            &h.state,
            "POST",
            "/xrpc/com.atproto.repo.createRecord",
            Some(FOUNDER),
            Some(json!({ "repo": did, "collection": "org.atgrp.post", "rkey": "p1", "record": record })),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{out}");
        let subject = format!("at://{did}/org.atgrp.post/p1");
        h.state
            .moderation_store
            .ensure_subject(&did, &subject)
            .await
            .unwrap();
        let ask = |cid: &str| {
            format!("/xrpc/org.atgrp.internal.getModSubjectBlob?group={did}&subject={subject}&cid={cid}")
        };
        let (status, bytes, headers) =
            send_raw(&h.state, "GET", &ask(&cid), Some(FOUNDER), None).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(bytes, png);
        assert_eq!(headers["content-type"], "image/png");
        let other = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let (status, _, _) = send_raw(&h.state, "GET", &ask(other), Some(FOUNDER), None).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(kept_at("at://did:plc:a/space/x.y/s/did:plc:b/x.y/1").is_none());
        assert_eq!(
            kept_at(&format!(
                "at://{did}/space/org.atgrp.forum/main/{did}/org.atgrp.post/1"
            )),
            Some((
                did.clone(),
                "org.atgrp.forum/main".into(),
                "org.atgrp.post".into(),
                "1".into()
            ))
        );
    }

    #[test]
    fn served_blobs_are_inert() {
        let res = served("image/png", b"x".to_vec());
        let h = res.headers();
        assert_eq!(h[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[CONTENT_SECURITY_POLICY], "default-src 'none'; sandbox");
        assert_eq!(h[CONTENT_TYPE], "image/png");
    }
}
