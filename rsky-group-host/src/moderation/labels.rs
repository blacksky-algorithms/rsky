//! Label definitions, external labeler policies, and applying labels.

use super::{audit, extract_actor_did, subject_owner};
use crate::error::{GroupHostError, Result};
use crate::members::{authorize, ensure_active_group, next_tid};
use crate::policy::{covers, GroupAction};
use crate::state::AppState;
use crate::store::moderation::{Label, LabelDefinition, LabelerPolicy, ModSubject};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::{EmptyOutput, GroupInput};
use rsky_lexicon::org::atgrp::moderation::{
    ApplyLabelInput, DeleteLabelDefinitionInput, DeleteLabelerPolicyInput, LabelLocale,
    LabelValueDefinition, LabelView, LabelerPolicyView, ListLabelDefinitionsOutput,
    PutLabelDefinitionInput, PutLabelerPolicyInput, LABEL_EVENT, TAKEDOWN_LABEL,
};
use serde_json::json;

const LABEL_COLLECTION: &str = "com.atproto.label.record";
const MAX_LABEL: usize = 100;

pub async fn put_label_definition(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PutLabelDefinitionInput>,
) -> Result<Json<LabelValueDefinition>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageModeration).await?;
    if input.label.is_empty() || input.label.len() > MAX_LABEL || input.label.starts_with('!') {
        return Err(GroupHostError::BadRequest(format!(
            "invalid label value: {}",
            input.label
        )));
    }
    let definition = LabelValueDefinition {
        identifier: input.label,
        severity: input.severity.unwrap_or_else(|| "inform".into()),
        blurs: input.blurs.unwrap_or_else(|| "none".into()),
        default_setting: input.default_setting,
        adult_only: input.adult_only,
        locales: vec![LabelLocale {
            lang: input.lang.unwrap_or_else(|| "en".into()),
            name: input.name,
            description: input.description,
        }],
    };
    state
        .moderation_store
        .put_label_definition(LabelDefinition {
            group_did: input.group,
            definition: definition.clone(),
            created_at: rsky_common::now(),
        })
        .await?;
    Ok(Json(definition))
}

pub async fn delete_label_definition(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteLabelDefinitionInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageModeration).await?;
    if !state
        .moderation_store
        .delete_label_definition(&input.group, &input.label)
        .await?
    {
        return Err(GroupHostError::NotFound(format!(
            "no label {}",
            input.label
        )));
    }
    Ok(Json(EmptyOutput {}))
}

pub async fn list_label_definitions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupInput>,
) -> Result<Json<ListLabelDefinitionsOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &p.group, &actor, GroupAction::ReadGroup).await?;
    let definitions = state
        .moderation_store
        .list_label_definitions(&p.group)
        .await?
        .into_iter()
        .map(|d| d.definition)
        .collect();
    Ok(Json(ListLabelDefinitionsOutput { definitions }))
}

pub async fn put_labeler_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PutLabelerPolicyInput>,
) -> Result<Json<LabelerPolicyView>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageModeration).await?;
    if !input.labeler.starts_with("did:") || input.labeler == input.group {
        return Err(GroupHostError::BadRequest(
            "labeler must be another account's DID".into(),
        ));
    }
    let policy = LabelerPolicy {
        group_did: input.group,
        labeler_did: input.labeler,
        allowed_vals: input.allowed_vals,
        created_at: rsky_common::now(),
    };
    state
        .moderation_store
        .put_labeler_policy(policy.clone())
        .await?;
    Ok(Json(LabelerPolicyView {
        labeler: policy.labeler_did,
        allowed_vals: policy.allowed_vals,
        created_at: policy.created_at,
    }))
}

pub async fn delete_labeler_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<DeleteLabelerPolicyInput>,
) -> Result<Json<EmptyOutput>> {
    let actor = extract_actor_did(&headers)?;
    authorize(&state, &input.group, &actor, GroupAction::ManageModeration).await?;
    if !state
        .moderation_store
        .delete_labeler_policy(&input.group, &input.labeler)
        .await?
    {
        return Err(GroupHostError::NotFound(format!(
            "no policy for {}",
            input.labeler
        )));
    }
    Ok(Json(EmptyOutput {}))
}

/// Fails unless `caller` may apply `val` as `applied_by`: the group's own
/// labels need a moderator and a defined (or `!`-prefixed) value; an
/// external labeler must be the caller and hold `val` in its policy.
async fn ensure_may_label(
    state: &AppState,
    group_did: &str,
    caller: &str,
    applied_by: &str,
    val: &str,
) -> Result<()> {
    if applied_by == group_did {
        authorize(state, group_did, caller, GroupAction::ManageModeration).await?;
        let defined = val.starts_with('!')
            || state
                .moderation_store
                .get_label_definition(group_did, val)
                .await?
                .is_some();
        return match defined {
            true => Ok(()),
            false => Err(GroupHostError::BadRequest(format!("undefined label {val}"))),
        };
    }
    ensure_active_group(state, group_did).await?;
    if caller != applied_by {
        return Err(GroupHostError::Forbidden(
            "appliedBy does not match the caller".into(),
        ));
    }
    let policy = state
        .moderation_store
        .get_labeler_policy(group_did, applied_by)
        .await?
        .ok_or_else(|| {
            GroupHostError::Forbidden(format!("{applied_by} may not label in this group"))
        })?;
    if !policy.allowed_vals.iter().any(|v| covers(v, val)) {
        return Err(GroupHostError::Forbidden(format!(
            "{applied_by} may not apply {val}"
        )));
    }
    Ok(())
}

/// Stores a label, updates the subject (a `!takedown` label takes it down,
/// its negation restores it), and records the event.
pub async fn record_label(
    state: &AppState,
    group_did: &str,
    subject: &str,
    val: &str,
    neg: bool,
    applied_by: &str,
    actor_did: &str,
) -> Result<(LabelView, ModSubject)> {
    let mut s = state
        .moderation_store
        .ensure_subject(group_did, subject)
        .await?;
    let label = Label {
        id: next_tid(),
        group_did: group_did.to_string(),
        subject: subject.to_string(),
        val: val.to_string(),
        neg,
        applied_by: applied_by.to_string(),
        created_at: rsky_common::now(),
    };
    state.moderation_store.apply_label(label.clone()).await?;
    if val == TAKEDOWN_LABEL {
        s.takedown = !neg;
    }
    s.last_event_at = label.created_at.clone();
    state.moderation_store.update_subject(s.clone()).await?;
    let uri = format!("at://{group_did}/{LABEL_COLLECTION}/{}", label.id);
    audit(
        state,
        group_did,
        subject,
        actor_did,
        json!({"$type": LABEL_EVENT, "uri": uri, "val": val, "deleted": neg}),
    )
    .await?;
    tracing::info!(
        group = group_did,
        subject,
        val,
        neg,
        applied_by,
        "label applied"
    );
    Ok((
        LabelView {
            id: label.id,
            subject: label.subject,
            val: label.val,
            neg,
            applied_by: label.applied_by,
            created_at: label.created_at,
        },
        s,
    ))
}

pub async fn apply_label(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ApplyLabelInput>,
) -> Result<Json<LabelView>> {
    let actor = extract_actor_did(&headers)?;
    let group = input.group.as_str();
    subject_owner(&input.subject)?;
    let applied_by = input.applied_by.as_deref().unwrap_or(group);
    ensure_may_label(&state, group, &actor, applied_by, &input.val).await?;
    let (view, _) = record_label(
        &state,
        group,
        &input.subject,
        &input.val,
        input.neg,
        applied_by,
        &actor,
    )
    .await?;
    Ok(Json(view))
}
