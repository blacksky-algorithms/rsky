//! Space-native moderation: reports, the queue, labels, takedowns, bans,
//! and the audit log. The XRPC surface is the reference group host's;
//! labels, labeler policies, and bans are written through the domain
//! functions in [`labels`] and [`takedown`].

pub mod fetch;
pub mod labels;
pub mod reports;
pub mod revocation;
pub mod subjects;
pub mod takedown;
#[cfg(test)]
mod tests;

use crate::members::{actor_view, mount, ApiError, ApiResult};
use crate::policy::NS;
use crate::state::AppState;
use crate::store::moderation::{ModSubject, ModerationEvent};
use axum::routing::{get, post, MethodRouter};
use axum::Router;
use rsky_lexicon::org::atgrp::common::ActorView;
use rsky_lexicon::org::atgrp::moderation::{ModSubjectView, ModerationEventView};

pub fn routes() -> Router<AppState> {
    let routes: [(&str, MethodRouter<AppState>); 7] = [
        ("createReport", post(reports::create_report)),
        ("listModSubjects", get(subjects::list_mod_subjects)),
        (
            "getModSubjectHistory",
            get(subjects::get_mod_subject_history),
        ),
        ("resolveModSubject", post(subjects::resolve_mod_subject)),
        (
            "internal.getModSubjectBlob",
            get(subjects::get_mod_subject_blob),
        ),
        (
            "internal.putLabelDefinition",
            post(labels::put_label_definition),
        ),
        (
            "internal.deleteLabelDefinition",
            post(labels::delete_label_definition),
        ),
    ];
    mount(routes)
}

fn is_did(s: &str) -> bool {
    rsky_syntax::did::ensure_valid_did(s).is_ok()
}

fn is_nsid(s: &str) -> bool {
    rsky_syntax::nsid::ensure_valid_nsid(s).is_ok()
}

fn is_rkey(s: &str) -> bool {
    rsky_syntax::record_key::is_valid_record_key(s)
}

/// The space a record's URI is in, `at://<authority>/space/<type>/<skey>`,
/// and its authority, for a URI of a record inside one.
pub fn space_of(uri: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = uri.strip_prefix("at://")?.split('/').collect();
    let [authority, "space", kind, skey, repo, collection, rkey] = parts[..] else {
        return None;
    };
    let valid = is_did(authority)
        && is_did(repo)
        && is_nsid(kind)
        && is_nsid(collection)
        && is_rkey(skey)
        && is_rkey(rkey);
    valid.then(|| {
        (
            format!("at://{authority}/space/{kind}/{skey}"),
            authority.to_string(),
        )
    })
}

/// The account a public record's URI is in, `at://<did>/<collection>/<rkey>`.
pub fn public_of(uri: &str) -> Option<&str> {
    let parts: Vec<&str> = uri.strip_prefix("at://")?.split('/').collect();
    let [did, collection, rkey] = parts[..] else {
        return None;
    };
    (is_did(did) && is_nsid(collection) && is_rkey(rkey)).then_some(did)
}

pub fn invalid_subject(message: &str) -> ApiError {
    ApiError::bad("InvalidSubject", message)
}

/// Refuses a subject that is neither an account's DID nor a record's URI
/// in one of `group`'s spaces or in a public repo.
pub fn subject_of(group: &str, subject: &str) -> ApiResult<()> {
    if is_did(subject) {
        return Ok(());
    }
    let ours = space_of(subject).is_some_and(|(_, authority)| authority == group);
    if !ours && public_of(subject).is_none() {
        return Err(invalid_subject(
            "not a record in one of this group's spaces, nor in a public repo",
        ));
    }
    Ok(())
}

/// The account a subject is, or whose record it is.
pub fn account_of(key: &str) -> &str {
    let Some(path) = key.strip_prefix("at://") else {
        return key;
    };
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() == 3 {
        parts[0]
    } else {
        parts.get(4).copied().unwrap_or(key)
    }
}

/// The group's members space, where accounts and public records are
/// moderated.
pub fn members_space(group: &str) -> String {
    format!("at://{group}/space/{NS}.members/self")
}

pub fn meta_space(group: &str) -> String {
    format!("at://{group}/space/{NS}.meta/self")
}

/// `did` as a view names them: with the handle this host knows, if any.
pub async fn actor_of(state: &AppState, did: &str) -> ApiResult<ActorView> {
    let mut handle = state
        .membership_store
        .find_actor(did)
        .await?
        .and_then(|a| a.handle);
    if handle.is_none() && state.config.plc_url != crate::lifecycle::plc::LOCAL_PLC {
        if let Ok(doc) = crate::lifecycle::plc::resolve(state, did, None).await {
            handle = doc["alsoKnownAs"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .and_then(|s| s.strip_prefix("at://"))
                .map(String::from);
        }
    }
    Ok(actor_view(did.into(), handle))
}

pub async fn subject_view(state: &AppState, s: ModSubject) -> ApiResult<ModSubjectView> {
    let actor = actor_of(state, account_of(&s.subject)).await?;
    Ok(ModSubjectView {
        subject: s.subject,
        cid: None,
        actor: Some(actor),
        status: s.status,
        created_at: s.created_at,
        updated_at: s.last_event_at,
        report_count: s.report_count,
    })
}

/// An event as the history answers it, if the lexicon's union has a member
/// for it.
pub async fn event_view(
    state: &AppState,
    e: ModerationEvent,
) -> ApiResult<Option<ModerationEventView>> {
    if !e.detail.get("$type").is_some_and(|t| t.is_string()) {
        return Ok(None);
    }
    let creator = actor_of(state, &e.actor_did).await?;
    let mut event = e.detail;
    if let Some(fields) = event.as_object_mut() {
        fields.retain(|_, v| !v.is_null());
    }
    Ok(Some(ModerationEventView {
        id: e.id,
        created_at: e.created_at,
        created_by: Some(e.actor_did),
        creator: Some(creator),
        cid: e.cid,
        event,
    }))
}

/// Appends one event to the audit log.
pub async fn audit(
    state: &AppState,
    group_did: &str,
    subject: &str,
    actor_did: &str,
    kind: &str,
    detail: serde_json::Value,
    cid: Option<String>,
) -> ApiResult<()> {
    state
        .moderation_store
        .append_event(ModerationEvent {
            id: crate::members::next_tid(),
            group_did: group_did.into(),
            subject: subject.into(),
            actor_did: actor_did.into(),
            event_type: kind.into(),
            detail,
            cid,
            created_at: rsky_common::now(),
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    const G: &str = "did:plc:group";

    #[test]
    fn subjects_are_accounts_or_records_here_or_in_public() {
        let public = "at://did:plc:a/app.bsky.feed.post/3k";
        let ours = format!("at://{G}/space/org.atgrp.meta/self/did:plc:a/app.bsky.feed.post/3k");
        let theirs = "at://did:plc:x/space/org.atgrp.meta/self/did:plc:a/app.bsky.feed.post/3k";
        subject_of(G, "did:plc:a").unwrap();
        subject_of(G, public).unwrap();
        subject_of(G, &ours).unwrap();
        for bad in [
            theirs,
            "https://x",
            "at://",
            "at://did:plc:a/x",
            "at://nope/app.bsky.feed.post/1",
        ] {
            assert_eq!(
                subject_of(G, bad).unwrap_err().error,
                "InvalidSubject",
                "{bad}"
            );
        }
        assert_eq!(account_of(public), "did:plc:a");
        assert_eq!(account_of(&ours), "did:plc:a");
        assert_eq!(account_of("did:plc:z"), "did:plc:z");
        assert_eq!(public_of(public), Some("did:plc:a"));
        assert_eq!(
            space_of(&ours).unwrap().0,
            format!("at://{G}/space/org.atgrp.meta/self")
        );
        assert_eq!(meta_space(G), format!("at://{G}/space/org.atgrp.meta/self"));
        assert_eq!(
            members_space(G),
            format!("at://{G}/space/org.atgrp.members/self")
        );
    }
}
