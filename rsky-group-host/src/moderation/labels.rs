//! Labels: the group's own label definitions, `com.atproto.label.record`
//! writes by the group's members, and labels from external labelers the
//! group lets in, each held to its policy's values.

use super::{audit, members_space, subject_of};
use crate::auth::Xrpc;
use crate::members::{ensure_active_group, next_tid, require, ApiError, ApiResult};
use crate::policy::NS;
use crate::state::AppState;
use crate::store::moderation::{Label, LabelDefinition, LabelerPolicy, ModSubject};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use rsky_lexicon::org::atgrp::common::EmptyOutput;
use rsky_lexicon::org::atgrp::moderation::{
    DeleteLabelDefinitionInput, LabelLocale, LabelValueDefinition, PutLabelDefinitionInput,
    LABEL_COLLECTION, LABEL_EVENT, TAKEDOWN_LABEL,
};
use serde_json::json;

/// A label a group defines for itself: lowercase letters and hyphens;
/// never one of the values atproto defines, which start with `!`.
pub fn is_own_label(label: &str) -> bool {
    !label.is_empty() && label.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

async fn sync_labeler_record(state: &AppState, group_did: &str) {
    let Ok(Some(group)) = state.lifecycle_store.get_group_detail(group_did).await else {
        return;
    };
    let Ok(key) = crate::lifecycle::HostKey::from_bytes(&group.signing_key) else {
        return;
    };
    let meta = rsky_space::SpaceId::new(group_did, format!("{NS}.meta"), "self");
    let space_key = crate::spaces::repo::space_key(&meta);
    let Ok(Some(detail)) = state
        .lifecycle_store
        .get_space_detail(group_did, &meta.space_type, &meta.skey)
        .await
    else {
        return;
    };
    let defs = state
        .moderation_store
        .list_label_definitions(group_did)
        .await
        .unwrap_or_default();
    let mut vals: Vec<String> = vec!["!hide".into(), "!takedown".into()];
    let mut val_defs = Vec::with_capacity(defs.len());
    for d in defs {
        if !vals.contains(&d.definition.identifier) {
            vals.push(d.definition.identifier.clone());
        }
        if let Ok(v) = serde_json::to_value(&d.definition) {
            val_defs.push(v);
        }
    }
    let labeler = serde_json::json!({
        "$type": format!("{NS}.labeler"),
        "policies": {
            "labelValues": vals,
            "labelValueDefinitions": val_defs,
        },
        "reasonTypes": ["spam", "violation", "misleading", "nsfw", "rude", "other", "appeal"],
        "subjectTypes": ["account", "record"],
    });
    let Ok(current) = state
        .lifecycle_store
        .all_records(group_did, &space_key)
        .await
    else {
        return;
    };
    let Ok(rev) = crate::lifecycle::repo::next_rev(detail.rev.as_deref()) else {
        return;
    };
    let writes = vec![(format!("{NS}.labeler"), "self".to_string(), Some(labeler))];
    if let Ok((mut commit, _)) =
        crate::spaces::repo::commit(group_did, &meta, &key, &rev, &current, &writes)
    {
        commit.prev_rev = detail.rev;
        let _ = state.lifecycle_store.apply_commit(commit).await;
    }
}

/// Defines one of the group's own labels, or changes one, replacing only
/// the name and description in the given language.
pub async fn put_label_definition(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<PutLabelDefinitionInput>,
) -> ApiResult<Json<LabelValueDefinition>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &input.group, &me, "group.configure").await?;
    if !is_own_label(&input.label) {
        return Err(ApiError::invalid("label is lowercase letters and hyphens"));
    }
    let lang = input.lang.unwrap_or_else(|| "en".into());
    let mut locales = state
        .moderation_store
        .get_label_definition(&input.group, &input.label)
        .await?
        .map(|d| d.definition.locales)
        .unwrap_or_default();
    let locale = LabelLocale {
        lang: lang.clone(),
        name: input.name,
        description: input.description,
    };
    match locales.iter_mut().find(|l| l.lang == lang) {
        Some(same) => *same = locale,
        None => locales.push(locale),
    }
    let definition = LabelValueDefinition {
        identifier: input.label,
        severity: input.severity.unwrap_or_else(|| "inform".into()),
        blurs: input.blurs.unwrap_or_else(|| "none".into()),
        default_setting: Some(input.default_setting.unwrap_or_else(|| "warn".into())),
        adult_only: input.adult_only.filter(|a| *a),
        locales,
    };
    let group_did = input.group.clone();
    state
        .moderation_store
        .put_label_definition(LabelDefinition {
            group_did: input.group,
            definition: definition.clone(),
            created_at: rsky_common::now(),
        })
        .await?;
    sync_labeler_record(&state, &group_did).await;
    Ok(Json(definition))
}

/// Stops defining one of the group's own labels; labels applied stay.
pub async fn delete_label_definition(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<DeleteLabelDefinitionInput>,
) -> ApiResult<Json<EmptyOutput>> {
    let me = xrpc.member(&state, &headers).await?;
    require(&state, &input.group, &me, "group.configure").await?;
    if !is_own_label(&input.label) {
        return Err(ApiError::invalid("label is lowercase letters and hyphens"));
    }
    state
        .moderation_store
        .delete_label_definition(&input.group, &input.label)
        .await?;
    sync_labeler_record(&state, &input.group).await;
    Ok(Json(EmptyOutput {}))
}

/// Stores a label, updates its subject (`!takedown` takes it down, its
/// negation restores it), and records the event.
pub async fn record_label(
    state: &AppState,
    group_did: &str,
    subject: &str,
    val: &str,
    neg: bool,
    applied_by: &str,
    actor_did: &str,
) -> ApiResult<(Label, ModSubject)> {
    let mut s = state
        .moderation_store
        .ensure_subject(group_did, subject)
        .await?;
    let label = Label {
        id: next_tid(),
        group_did: group_did.into(),
        subject: subject.into(),
        val: val.into(),
        neg,
        applied_by: applied_by.into(),
        created_at: rsky_common::now(),
    };
    let uri = format!(
        "{}/{group_did}/{LABEL_COLLECTION}/{}",
        members_space(group_did),
        label.id
    );
    let kind = if neg { "negate" } else { "label" };
    audit(
        state,
        group_did,
        subject,
        actor_did,
        kind,
        json!({"$type": LABEL_EVENT, "uri": uri, "val": val, "deleted": neg}),
        None,
    )
    .await?;
    state.moderation_store.apply_label(label.clone()).await?;
    if val == TAKEDOWN_LABEL {
        s.takedown = !neg;
    }
    s.last_event_at = label.created_at.clone();
    state.moderation_store.update_subject(s.clone()).await?;
    tracing::info!(
        group = group_did,
        subject,
        val,
        neg,
        applied_by,
        "label applied"
    );
    Ok((label, s))
}

fn label_value_ok(val: &str) -> bool {
    is_own_label(val) || (val.len() > 1 && val.starts_with('!') && is_own_label(&val[1..]))
}

/// A label written as the group by a member whose roles grant `label`: one
/// of the group's own values, defined, or an atproto `!` value.
pub async fn write_label(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    subject: &str,
    val: &str,
    neg: bool,
) -> ApiResult<Label> {
    require(state, group_did, writer_did, "label").await?;
    subject_of(group_did, subject)?;
    if !label_value_ok(val) {
        return Err(ApiError::invalid(format!("not a label value: {val}")));
    }
    let defined = val.starts_with('!')
        || state
            .moderation_store
            .get_label_definition(group_did, val)
            .await?
            .is_some();
    if !defined {
        return Err(ApiError::invalid(format!(
            "the group does not define {val}"
        )));
    }
    Ok(
        record_label(state, group_did, subject, val, neg, group_did, writer_did)
            .await?
            .0,
    )
}

/// Whether the pattern `allowed` covers the label value `val`: exactly, or
/// with a trailing `*` at a hyphen boundary, so `nsfw*` covers `nsfw` and
/// `nsfw-graphic` but not `nsfwx`.
fn label_covers(allowed: &str, val: &str) -> bool {
    let Some(prefix) = allowed.strip_suffix('*') else {
        return allowed == val;
    };
    let Some(rest) = val.strip_prefix(prefix) else {
        return false;
    };
    prefix.is_empty() || prefix.ends_with('-') || rest.is_empty() || rest.starts_with('-')
}

/// Whether a labeler allowed `allowed` may apply `val`. A `!` value only by
/// naming it exactly: no pattern ever reaches one.
pub fn labeler_may(allowed: &[String], val: &str) -> bool {
    match val.starts_with('!') {
        true => allowed.iter().any(|a| a == val),
        false => allowed
            .iter()
            .filter(|a| !a.starts_with('!'))
            .any(|a| label_covers(a, val)),
    }
}

/// Refuses a labeler policy's values unless each is a label value or a
/// pattern of them; a `!` value only exactly.
pub fn validate_allowed_vals(allowed: &[String]) -> ApiResult<()> {
    if allowed.is_empty() {
        return Err(ApiError::invalid("allowedVals names at least one value"));
    }
    for v in allowed {
        let ok = match v.strip_prefix('!') {
            Some(rest) => is_own_label(rest),
            None => {
                let body = v.strip_suffix('*').unwrap_or(v);
                v == "*" || is_own_label(body)
            }
        };
        if !ok {
            return Err(ApiError::invalid(format!(
                "not a label value or pattern: {v:?}"
            )));
        }
    }
    Ok(())
}

/// Lets the external labeler `labeler_did` apply `allowed_vals` in the
/// group, for a writer holding `group.configure`.
pub async fn put_labeler_policy(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    labeler_did: &str,
    allowed_vals: Vec<String>,
) -> ApiResult<LabelerPolicy> {
    require(state, group_did, writer_did, "group.configure").await?;
    if !labeler_did.starts_with("did:") || labeler_did == group_did {
        return Err(ApiError::invalid("labeler is another account's DID"));
    }
    validate_allowed_vals(&allowed_vals)?;
    let policy = LabelerPolicy {
        group_did: group_did.into(),
        labeler_did: labeler_did.into(),
        allowed_vals,
        created_at: rsky_common::now(),
    };
    state
        .moderation_store
        .put_labeler_policy(policy.clone())
        .await?;
    Ok(policy)
}

pub async fn delete_labeler_policy(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    labeler_did: &str,
) -> ApiResult<()> {
    require(state, group_did, writer_did, "group.configure").await?;
    if !state
        .moderation_store
        .delete_labeler_policy(group_did, labeler_did)
        .await?
    {
        return Err(ApiError::invalid(format!("no policy for {labeler_did}")));
    }
    Ok(())
}

/// A label from an external labeler: `caller_did` must be `applied_by`, the
/// group must let that labeler in, and its policy must hold `val`.
pub async fn apply_external_label(
    state: &AppState,
    group_did: &str,
    caller_did: &str,
    applied_by: &str,
    subject: &str,
    val: &str,
    neg: bool,
) -> ApiResult<Label> {
    ensure_active_group(state, group_did).await?;
    if caller_did != applied_by {
        return Err(ApiError::forbidden("appliedBy does not match the caller"));
    }
    subject_of(group_did, subject)?;
    let policy = state
        .moderation_store
        .get_labeler_policy(group_did, applied_by)
        .await?
        .ok_or_else(|| ApiError::forbidden(format!("{applied_by} may not label in this group")))?;
    if !labeler_may(&policy.allowed_vals, val) {
        return Err(ApiError::forbidden(format!(
            "{applied_by} may not apply {val}"
        )));
    }
    Ok(
        record_label(state, group_did, subject, val, neg, applied_by, caller_did)
            .await?
            .0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn wildcards_never_reach_system_labels() {
        let every = vals(&["*"]);
        assert!(labeler_may(&every, "spam"));
        for system in ["!takedown", "!hide", "!suspend", "!warn"] {
            assert!(!labeler_may(&every, system), "{system}");
            assert!(!labeler_may(&vals(&["!*"]), system), "{system}");
        }
        assert!(labeler_may(&vals(&["!hide"]), "!hide"));
        assert!(!labeler_may(&vals(&["!hide"]), "!takedown"));
        assert!(labeler_may(&vals(&["nsfw*"]), "nsfw-graphic"));
        assert!(!labeler_may(&vals(&["nsfw*"]), "nsfwx"));
        assert!(!labeler_may(&vals(&["spam"]), "spammy"));
    }

    #[test]
    fn labeler_policies_hold_values_or_patterns() {
        validate_allowed_vals(&vals(&["spam", "nsfw-*", "*", "!hide"])).unwrap();
        for bad in [
            vec![],
            vals(&["!"]),
            vals(&["!*"]),
            vals(&["!take*"]),
            vals(&[""]),
            vals(&["Spam"]),
            vals(&["a b"]),
        ] {
            assert!(validate_allowed_vals(&bad).is_err(), "{bad:?}");
        }
        assert!(is_own_label("spoiler-alert") && !is_own_label("!takedown") && !is_own_label(""));
        assert!(label_value_ok("!takedown") && label_value_ok("spam") && !label_value_ok("!"));
    }
}
