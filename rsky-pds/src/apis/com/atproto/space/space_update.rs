//! Telling registered syncers of updates to a space with notifySpaceUpdate
//! (0016 beta, proposal §Write notifications, §Registering for notifications,
//! §Space deletion). The request carries the token the syncer registered,
//! not service auth.
//!
//! - A `repoWrite` goes to each active registration, best effort.
//! - A lapsed registration is sent `registrationExpired` in place of the
//!   next update, once, and then nothing until it reauthorizes; that notice
//!   is retried.
//! - `spaceDeleted` goes to every registration, lapsed or not, retried, and
//!   the registration is dropped once its notice is kept.
//!
//! The retried notices go through the outbox ([`crate::notice_outbox`]), for
//! the 72 hours the proposal asks for.

use crate::actor_store::space::{SpaceStore, SyncRegistration};
use crate::apis::com::atproto::space::delivery::{with_retries, Backoff, WRITE_NOTICE_BACKOFF};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use rsky_space::space_id::SpaceId;
use serde_json::{json, Value};
use std::time::Duration;

pub const NOTIFY_SPACE_UPDATE: &str = "com.atproto.space.notifySpaceUpdate";

/// One try: a `repoWrite` is reasonable effort.
const ONCE: Backoff = Backoff {
    first: Duration::from_secs(1),
    max_delay: Duration::from_secs(1),
    attempts: 1,
};

/// What happened to the space.
#[derive(Debug, Clone)]
pub enum SpaceUpdate {
    RepoWrite {
        repo: String,
        repo_rev: String,
        data: Vec<u8>,
        space_rev: String,
        prev_space_rev: Option<String>,
    },
    RepoRemoved {
        repo: String,
        space_rev: String,
        prev_space_rev: Option<String>,
    },
    SpaceDeleted,
}

impl SpaceUpdate {
    /// The space revision the update was sequenced at, if it was.
    fn space_rev(&self) -> Option<&str> {
        match self {
            SpaceUpdate::RepoWrite { space_rev, .. }
            | SpaceUpdate::RepoRemoved { space_rev, .. } => Some(space_rev),
            SpaceUpdate::SpaceDeleted => None,
        }
    }
}

/// Notices are best effort: a store fault is logged, and the notice it
/// would have produced is skipped.
pub(crate) fn warn_store_fault(error: &anyhow::Error) {
    tracing::warn!(%error, "write notice step skipped on a store fault");
}

fn active(registration: &SyncRegistration) -> bool {
    chrono::DateTime::parse_from_rfc3339(&registration.expires_at)
        .map(|expires_at| expires_at > chrono::Utc::now())
        .unwrap_or(false)
}

/// Tell each syncer registered for `space` of `update`, as its registration
/// calls for.
pub async fn notify_registered_syncers(
    space_store: &SpaceStore,
    space: &SpaceId,
    update: SpaceUpdate,
) {
    let registrations = space_store
        .sync_registrations(&space.uri())
        .await
        .inspect_err(warn_store_fault)
        .unwrap_or_default();
    for registration in registrations {
        // Each notice, and whether it is one to deliver reliably.
        let (body, reliable) = match &update {
            SpaceUpdate::SpaceDeleted => (
                json!({"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}),
                true,
            ),
            SpaceUpdate::RepoWrite {
                repo,
                repo_rev,
                data,
                space_rev,
                prev_space_rev,
            } if active(&registration) => {
                let mut write = json!({
                    "$type": "com.atproto.space.defs#repoWrite",
                    "repo": repo,
                    "repoRev": repo_rev,
                    "data": {"$bytes": STANDARD_NO_PAD.encode(data)},
                    "spaceRev": space_rev,
                });
                if let Some(prev) = prev_space_rev {
                    write["prevSpaceRev"] = json!(prev);
                }
                (write, false)
            }
            SpaceUpdate::RepoRemoved {
                repo,
                space_rev,
                prev_space_rev,
            } if active(&registration) => {
                let mut removed = json!({
                    "$type": "com.atproto.space.defs#repoRemoved",
                    "repo": repo,
                    "spaceRev": space_rev,
                });
                if let Some(prev) = prev_space_rev {
                    removed["prevSpaceRev"] = json!(prev);
                }
                (removed, false)
            }
            SpaceUpdate::RepoWrite { .. } | SpaceUpdate::RepoRemoved { .. } => {
                let space_rev = update.space_rev().unwrap_or_default();
                // Lapsed: tell it once, and nothing more until it reauthorizes.
                match space_store
                    .mark_expiry_notified(&space.uri(), &registration.endpoint, &registration.token)
                    .await
                    .inspect_err(warn_store_fault)
                {
                    Ok(true) => (
                        json!({
                            "$type": "com.atproto.space.notifySpaceUpdate#registrationExpired",
                            "spaceRev": space_rev,
                        }),
                        true,
                    ),
                    _ => continue,
                }
            }
        };
        let notice = json!({
            "space": space.space_ref(),
            "token": registration.token,
            "update": body,
        });
        // An expiry or deletion notice is to be delivered reliably, for 72
        // hours: through the outbox, which survives a restart, when the
        // server has one.
        match (space_store.outbox(), reliable) {
            (Some(outbox), true) => {
                let kept = outbox
                    .enqueue_and_send(&registration.endpoint, notice)
                    .await
                    .inspect_err(warn_store_fault);
                // A deleted space's registration is owed this notice and
                // nothing else, and the outbox holds it now.
                if kept.is_ok() && matches!(update, SpaceUpdate::SpaceDeleted) {
                    let _ = space_store
                        .drop_sync_registration(
                            &space.uri(),
                            &registration.endpoint,
                            &registration.token,
                        )
                        .await
                        .inspect_err(warn_store_fault);
                }
            }
            _ => spawn_space_update(
                registration.endpoint,
                notice,
                if reliable { WRITE_NOTICE_BACKOFF } else { ONCE },
            ),
        }
    }
}

fn spawn_space_update(endpoint: String, body: Value, backoff: Backoff) {
    tokio::spawn(async move {
        let client = crate::outbound::client();
        let url = format!(
            "{}/xrpc/{NOTIFY_SPACE_UPDATE}",
            endpoint.trim_end_matches('/')
        );
        let outcome = with_retries(&backoff, |_| {
            let (url, body) = (url.clone(), body.clone());
            async move {
                let url = client.checked(&url).map_err(|error| error.to_string())?;
                client
                    .transport()
                    .post(url)
                    .timeout(Duration::from_secs(10))
                    .json(&body)
                    .send()
                    .await
                    .map(|response| response.status().as_u16())
                    .map_err(|error| error.to_string())
            }
        })
        .await;
        tracing::debug!(%endpoint, ?outcome, "notifySpaceUpdate");
    });
}

/// Remove `did` from the space's writer set, sequenced (proposal §The sync
/// boundary), and tell registered syncers with a `repoRemoved`. Answers
/// whether it was in the writer set.
pub async fn remove_writer_and_notify(
    space_store: &SpaceStore,
    space: &SpaceId,
    did: &str,
) -> anyhow::Result<bool> {
    let Some(advance) = space_store.remove_writer(&space.uri(), did).await? else {
        return Ok(false);
    };
    notify_registered_syncers(
        space_store,
        space,
        SpaceUpdate::RepoRemoved {
            repo: did.to_string(),
            space_rev: advance.space_rev,
            prev_space_rev: advance.prev_space_rev,
        },
    )
    .await;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_sequenced_update_has_a_space_rev() {
        assert_eq!(SpaceUpdate::SpaceDeleted.space_rev(), None);
        let removed = SpaceUpdate::RepoRemoved {
            repo: "did:plc:writer".to_string(),
            space_rev: "3kspacerev".to_string(),
            prev_space_rev: None,
        };
        assert_eq!(removed.space_rev(), Some("3kspacerev"));
        warn_store_fault(&anyhow::anyhow!("database is locked"));
    }
}
