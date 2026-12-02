//! The moderation queue: listing subjects, their history, resolving them,
//! and fetching the blobs they reference.

use super::labels::record_label;
use super::takedown::ban;
use super::{audit, extract_actor_did, subject_owner, subject_view};
use crate::error::{GroupHostError, Result};
use crate::members::{authorize, page_limit};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::moderation::{ModSubject, SubjectFilter, SUBJECT_ACCOUNT};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use rsky_lexicon::org::atgrp::moderation::{
    GetModSubjectBlobParams, GetModSubjectHistoryOutput, GetModSubjectHistoryParams,
    ListModSubjectsOutput, ListModSubjectsParams, ModSubjectView, ModerationEventView,
    ResolveAction, ResolveModSubjectInput, STATUS_ESCALATED, STATUS_EVENT, STATUS_OPEN,
    STATUS_RESOLVED, TAKEDOWN_LABEL,
};
use serde_json::json;

async fn known_subject(state: &AppState, group_did: &str, subject: &str) -> Result<ModSubject> {
    state
        .moderation_store
        .get_subject(group_did, subject)
        .await?
        .ok_or_else(|| GroupHostError::NotFound(format!("no moderation subject {subject}")))
}

pub async fn list_mod_subjects(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ListModSubjectsParams>,
) -> Result<Json<ListModSubjectsOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageModeration).await?;
    let status = p.status.unwrap_or_else(|| STATUS_OPEN.into());
    if ![STATUS_OPEN, STATUS_ESCALATED, STATUS_RESOLVED].contains(&status.as_str()) {
        return Err(GroupHostError::BadRequest(format!(
            "unknown status {status}"
        )));
    }
    let filter = SubjectFilter {
        status: Some(status),
        takedown: p.takedown,
        appealed: p.appealed,
    };
    let page = state
        .moderation_store
        .list_subjects(&p.group, filter, p.cursor.as_deref(), page_limit(p.limit))
        .await?;
    Ok(Json(ListModSubjectsOutput {
        cursor: page.cursor,
        subjects: page.items.into_iter().map(subject_view).collect(),
    }))
}

pub async fn get_mod_subject_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GetModSubjectHistoryParams>,
) -> Result<Json<GetModSubjectHistoryOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageModeration).await?;
    subject_owner(&p.subject)?;
    let page = state
        .moderation_store
        .subject_history(
            &p.group,
            &p.subject,
            p.cursor.as_deref(),
            page_limit(p.limit),
        )
        .await?;
    Ok(Json(GetModSubjectHistoryOutput {
        cursor: page.cursor,
        events: page
            .items
            .into_iter()
            .map(|e| ModerationEventView {
                id: e.id,
                created_at: e.created_at,
                created_by: Some(e.actor_did),
                event: e.detail,
            })
            .collect(),
    }))
}

/// Sets a subject's status and carries out the chosen action.
pub async fn resolve_mod_subject(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ResolveModSubjectInput>,
) -> Result<Json<ModSubjectView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    authorize(&state, group, &actor, GroupAction::ManageModeration).await?;
    if ![STATUS_RESOLVED, STATUS_ESCALATED].contains(&input.status.as_str()) {
        return Err(GroupHostError::BadRequest(format!(
            "unknown status {}",
            input.status
        )));
    }
    let subject = input.subject.as_str();
    known_subject(&state, group, subject).await?;

    let (label, neg) = match input.action {
        ResolveAction::Label => (
            input
                .label
                .clone()
                .ok_or_else(|| GroupHostError::BadRequest("label is required".into()))?,
            false,
        ),
        ResolveAction::Takedown => (TAKEDOWN_LABEL.to_string(), false),
        ResolveAction::Restore => (TAKEDOWN_LABEL.to_string(), true),
        _ => (String::new(), false),
    };
    match input.action {
        ResolveAction::Label | ResolveAction::Takedown | ResolveAction::Restore => {
            record_label(&state, group, subject, &label, neg, group, &actor).await?;
        }
        ResolveAction::Ban => {
            let s = known_subject(&state, group, subject).await?;
            if s.subject_type != SUBJECT_ACCOUNT {
                return Err(GroupHostError::BadRequest(
                    "only accounts can be banned".into(),
                ));
            }
            ban(&state, group, subject, &actor, input.note.clone(), None).await?;
        }
        ResolveAction::Acknowledge | ResolveAction::AppealResolve => {}
    }

    let mut s = known_subject(&state, group, subject).await?;
    s.status = input.status.clone();
    if input.action == ResolveAction::AppealResolve {
        s.appealed = false;
    }
    s.last_event_at = rsky_common::now();
    state.moderation_store.update_subject(s.clone()).await?;
    audit(
        &state,
        group,
        subject,
        &actor,
        json!({"$type": STATUS_EVENT, "status": input.status, "note": input.note}),
    )
    .await?;
    tracing::info!(group, subject, action = ?input.action, status = %input.status, by = %actor, "subject resolved");
    Ok(Json(subject_view(s)))
}

/// The PDS endpoint in a DID document.
fn pds_endpoint(doc: &serde_json::Value) -> Option<String> {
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

fn did_document_url(plc_url: &str, did: &str) -> Result<String> {
    if did.starts_with("did:plc:") {
        return Ok(format!("{}/{did}", plc_url.trim_end_matches('/')));
    }
    match did.strip_prefix("did:web:") {
        Some(host) => Ok(format!("https://{host}/.well-known/did.json")),
        None => Err(GroupHostError::BadRequest(format!("unsupported DID {did}"))),
    }
}

fn unavailable(e: impl std::fmt::Display) -> GroupHostError {
    GroupHostError::NotFound(format!("blob unavailable: {e}"))
}

/// Fetches a blob a subject references from its owner's PDS, for review.
pub async fn get_mod_subject_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GetModSubjectBlobParams>,
) -> Result<Response> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ManageModeration).await?;
    known_subject(&state, &p.group, &p.subject).await?;
    let owner = subject_owner(&p.subject)?;
    let doc_url = did_document_url(&state.config.plc_url, &owner)?;
    let doc: serde_json::Value = state
        .http_client
        .get(&doc_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(unavailable)?
        .json()
        .await
        .map_err(unavailable)?;
    let pds = pds_endpoint(&doc).ok_or_else(|| unavailable("no PDS in DID document"))?;
    let res = state
        .http_client
        .get(format!("{pds}/xrpc/com.atproto.sync.getBlob"))
        .query(&[("did", owner.as_str()), ("cid", p.cid.as_str())])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(unavailable)?;
    let content_type = res
        .headers()
        .get(CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".parse().expect("valid header"));
    let bytes = res.bytes().await.map_err(unavailable)?;
    Response::builder()
        .header(CONTENT_TYPE, content_type)
        .body(Body::from(bytes))
        .map_err(|e| GroupHostError::Internal(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_documents_and_endpoints() {
        assert_eq!(
            did_document_url("https://plc.test/", "did:plc:a").unwrap(),
            "https://plc.test/did:plc:a"
        );
        assert_eq!(
            did_document_url("x", "did:web:example.com").unwrap(),
            "https://example.com/.well-known/did.json"
        );
        assert!(did_document_url("x", "did:key:z").is_err());
        let doc = json!({"service": [
            {"id": "#other", "serviceEndpoint": "https://x"},
            {"id": "did:plc:a#atproto_pds", "serviceEndpoint": "https://pds.test/"}
        ]});
        assert_eq!(pds_endpoint(&doc).as_deref(), Some("https://pds.test"));
        assert_eq!(pds_endpoint(&json!({})), None);
    }
}
