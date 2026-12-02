//! Space-native moderation: reports, subjects, labels, takedowns, bans, and
//! the audit log.

pub mod labels;
pub mod reports;
pub mod revocation;
pub mod subjects;
pub mod takedown;
#[cfg(test)]
mod tests;

use crate::error::{GroupHostError, Result};
use crate::members::{mount, next_tid};
use crate::state::AppState;
use crate::store::moderation::{subject_type, ModSubject, ModerationEvent};
use axum::routing::{get, post, MethodRouter};
use axum::Router;
use rsky_lexicon::org::atgrp::moderation::ModSubjectView;
use rsky_syntax::aturi::AtUri;

pub use crate::members::extract_actor_did;

pub fn routes() -> Router<AppState> {
    let routes: [(&str, &str, MethodRouter<AppState>); 15] = [
        (
            "org.atgrp.createReport",
            "org.atgrp.mod.createReport",
            post(reports::create_report),
        ),
        (
            "org.atgrp.listModSubjects",
            "org.atgrp.mod.listModSubjects",
            get(subjects::list_mod_subjects),
        ),
        (
            "org.atgrp.getModSubjectHistory",
            "org.atgrp.mod.getModSubjectHistory",
            get(subjects::get_mod_subject_history),
        ),
        (
            "org.atgrp.resolveModSubject",
            "org.atgrp.mod.resolveModSubject",
            post(subjects::resolve_mod_subject),
        ),
        (
            "org.atgrp.internal.getModSubjectBlob",
            "",
            get(subjects::get_mod_subject_blob),
        ),
        (
            "org.atgrp.internal.appealModSubject",
            "",
            post(reports::appeal_mod_subject),
        ),
        (
            "org.atgrp.internal.putLabelDefinition",
            "",
            post(labels::put_label_definition),
        ),
        (
            "org.atgrp.internal.deleteLabelDefinition",
            "",
            post(labels::delete_label_definition),
        ),
        (
            "org.atgrp.internal.listLabelDefinitions",
            "",
            get(labels::list_label_definitions),
        ),
        (
            "org.atgrp.internal.putLabelerPolicy",
            "",
            post(labels::put_labeler_policy),
        ),
        (
            "org.atgrp.internal.deleteLabelerPolicy",
            "",
            post(labels::delete_labeler_policy),
        ),
        (
            "org.atgrp.internal.applyLabel",
            "",
            post(labels::apply_label),
        ),
        (
            "org.atgrp.internal.banMember",
            "",
            post(takedown::ban_member),
        ),
        (
            "org.atgrp.internal.unbanMember",
            "",
            post(takedown::unban_member),
        ),
        ("org.atgrp.internal.listBans", "", get(takedown::list_bans)),
    ];
    mount(routes)
}

pub fn subject_view(s: ModSubject) -> ModSubjectView {
    ModSubjectView {
        subject: s.subject,
        subject_type: s.subject_type,
        status: s.status,
        takedown: s.takedown,
        appealed: s.appealed,
        report_count: s.report_count,
        created_at: s.created_at,
        updated_at: s.last_event_at,
    }
}

/// The account a subject is, or whose record it is.
pub fn subject_owner(subject: &str) -> Result<String> {
    match subject_type(subject) {
        Some(_) if subject.starts_with("did:") => Ok(subject.to_string()),
        Some(_) => AtUri::new(subject.to_string(), None)
            .ok()
            .map(|u| u.get_hostname().clone())
            .filter(|host| host.starts_with("did:"))
            .ok_or_else(|| GroupHostError::BadRequest(format!("invalid subject: {subject}"))),
        None => Err(GroupHostError::BadRequest(format!(
            "subject must be a DID or at:// URI: {subject}"
        ))),
    }
}

/// Appends one event to the audit log; `detail` carries its `$type`.
pub async fn audit(
    state: &AppState,
    group_did: &str,
    subject: &str,
    actor_did: &str,
    detail: serde_json::Value,
) -> Result<()> {
    let event_type = detail["$type"].as_str().unwrap_or_default().to_string();
    state
        .moderation_store
        .append_event(ModerationEvent {
            id: next_tid(),
            group_did: group_did.to_string(),
            subject: subject.to_string(),
            actor_did: actor_did.to_string(),
            event_type,
            detail,
            created_at: rsky_common::now(),
        })
        .await
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn owners_of_subjects() {
        assert_eq!(subject_owner("did:plc:a").unwrap(), "did:plc:a");
        assert_eq!(
            subject_owner("at://did:plc:a/app.bsky.feed.post/1").unwrap(),
            "did:plc:a"
        );
        assert!(subject_owner("https://x").is_err());
        assert!(subject_owner("at://").is_err());
    }
}
