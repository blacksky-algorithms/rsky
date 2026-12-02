//! Reports, and appeals by the account a subject belongs to.

use super::{audit, extract_actor_did, subject_owner, subject_view};
use crate::error::{GroupHostError, Result};
use crate::members::{ensure_active_group, next_tid};
use crate::state::AppState;
use crate::store::moderation::Report;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::moderation::{
    AppealModSubjectInput, CreateReportInput, CreateReportOutput, ModSubjectView, REASON_APPEAL,
    REPORT_EVENT, STATUS_OPEN,
};
use serde_json::json;

const MAX_REASON_TYPE: usize = 256;

/// Files a report. Anyone the group has not banned may report; a banned
/// account may still appeal what concerns it.
pub async fn create_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateReportInput>,
) -> Result<Json<CreateReportOutput>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    ensure_active_group(&state, group).await?;
    let owner = subject_owner(&input.subject)?;
    if input.reason_type.is_empty() || input.reason_type.len() > MAX_REASON_TYPE {
        return Err(GroupHostError::BadRequest("invalid reasonType".into()));
    }
    let appeal = input.reason_type == REASON_APPEAL;
    if appeal && owner != actor {
        return Err(GroupHostError::Forbidden(
            "only the subject may appeal".into(),
        ));
    }
    if !appeal && state.policy.is_banned(group, &actor).await? {
        return Err(GroupHostError::Banned(actor));
    }

    let report = Report {
        id: next_tid(),
        group_did: group.to_string(),
        reporter_did: actor.clone(),
        subject: input.subject.clone(),
        reason_type: input.reason_type.clone(),
        reason: input.reason.clone(),
        created_at: rsky_common::now(),
    };
    state.moderation_store.create_report(report.clone()).await?;
    if appeal {
        mark_appealed(&state, group, &input.subject).await?;
    }
    audit(
        &state,
        group,
        &input.subject,
        &actor,
        json!({"$type": REPORT_EVENT, "reasonType": input.reason_type,
               "reason": input.reason, "rule": input.rule}),
    )
    .await?;
    tracing::info!(group, subject = %input.subject, reason_type = %report.reason_type, "report filed");
    Ok(Json(CreateReportOutput {
        id: report.id,
        created_at: report.created_at,
    }))
}

async fn mark_appealed(state: &AppState, group_did: &str, subject: &str) -> Result<ModSubjectView> {
    let mut s = state
        .moderation_store
        .get_subject(group_did, subject)
        .await?
        .ok_or_else(|| GroupHostError::NotFound(format!("no moderation subject {subject}")))?;
    s.appealed = true;
    s.status = STATUS_OPEN.into();
    s.last_event_at = rsky_common::now();
    state.moderation_store.update_subject(s.clone()).await?;
    Ok(subject_view(s))
}

/// Appeals a decision about the caller or one of their records.
pub async fn appeal_mod_subject(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AppealModSubjectInput>,
) -> Result<Json<ModSubjectView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    ensure_active_group(&state, group).await?;
    if subject_owner(&input.subject)? != actor {
        return Err(GroupHostError::Forbidden(
            "only the subject may appeal".into(),
        ));
    }
    let view = mark_appealed(&state, group, &input.subject).await?;
    audit(
        &state,
        group,
        &input.subject,
        &actor,
        json!({"$type": REPORT_EVENT, "reasonType": REASON_APPEAL, "reason": input.reason}),
    )
    .await?;
    Ok(Json(view))
}
