//! Reports into a group's queue. An appeal is a report only its subject
//! files: the account, or the record's author, who may have been put out
//! since.

use super::{account_of, audit, invalid_subject, meta_space, space_of, subject_of};
use crate::auth::Xrpc;
use crate::error::GroupHostError;
use crate::members::{ensure_active_group, next_tid, ApiError, ApiResult};
use crate::state::AppState;
use crate::store::moderation::Report;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::moderation::{
    CreateReportInput, CreateReportOutput, REASON_APPEAL, REPORT_EVENT, STATUS_OPEN,
};
use serde_json::json;

const MAX_REASON_TYPE: usize = 256;

pub async fn create_report(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<CreateReportInput>,
) -> ApiResult<Json<CreateReportOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    let group = input.group.as_str();
    ensure_active_group(&state, group).await?;
    if input.reason_type.is_empty() || input.reason_type.len() > MAX_REASON_TYPE {
        return Err(ApiError::invalid("reasonType is 1 to 256 characters"));
    }
    let meta = meta_space(group);
    if let Some(rule) = &input.rule {
        if space_of(rule).is_none_or(|(space, _)| space != meta) {
            return Err(ApiError::invalid(
                "rule is a rule in the group's meta space",
            ));
        }
    }
    subject_of(group, &input.subject)?;
    let subject = input.subject.as_str();
    let cid = input.cid.clone().filter(|_| !subject.starts_with("did:"));
    let appeal = input.reason_type == REASON_APPEAL;
    if appeal && account_of(subject) != me {
        return Err(ApiError::invalid("only its subject may appeal"));
    }
    let queued = state.moderation_store.get_subject(group, subject).await?;
    let appealed = appeal && queued.is_some();
    if !appealed {
        if state.policy.is_banned(group, &me).await? {
            return Err(GroupHostError::Banned(me).into());
        }
        let members = &state.membership_store;
        let account = account_of(subject);
        if space_of(subject).is_none() && members.get_member(group, account).await?.is_none() {
            return Err(invalid_subject("not a member of this group"));
        }
        if members.get_member(group, &me).await?.is_none() {
            return Err(invalid_subject("not in a space you can read"));
        }
    }
    let report = Report {
        id: next_tid(),
        group_did: group.into(),
        reporter_did: me.clone(),
        subject: subject.into(),
        reason_type: input.reason_type.clone(),
        reason: input.reason.clone(),
        created_at: rsky_common::now(),
    };
    state.moderation_store.create_report(report.clone()).await?;
    if appealed {
        let mut s = state
            .moderation_store
            .ensure_subject(group, subject)
            .await?;
        s.appealed = true;
        s.status = STATUS_OPEN.into();
        state.moderation_store.update_subject(s).await?;
    }
    audit(
        &state,
        group,
        subject,
        &me,
        "report",
        json!({"$type": REPORT_EVENT, "reasonType": input.reason_type,
               "reason": input.reason, "rule": input.rule}),
        cid,
    )
    .await?;
    tracing::info!(group, subject, reason_type = %report.reason_type, appealed, "report filed");
    Ok(Json(CreateReportOutput {
        id: report.id,
        created_at: report.created_at,
    }))
}
