//! Checks whether the accounts whose records or spaces the daemon holds still
//! exist. An account's PDS announces a status change on a relay, as it does
//! for public repos. The daemon then asks that PDS directly, because a relay
//! also passes on events from a PDS the account has left. The daemon also
//! asks the PDS after it refuses to serve a repo for a space, and after the
//! daemon loses its position on a relay.

use crate::client::account::status_at_pds;
use crate::error::DaemonError;
use crate::host::db::{self, Wake};
use crate::host::outbox::HOUR_SECS;
use crate::host::store::{forget_author, forget_owner, recall_owner, OWNED};
use crate::host::stream::log::{Log, ACTIVE, DELETED, INACTIVE};
use crate::host::{lock, rows, Host};
use crate::store::sqlite::db_err;
use crate::types::Did;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::sync::Arc;
use tokio::task::JoinSet;

const AT_ONCE: usize = 16;

impl Host {
    /// Ask the PDS of each account that is due for a check, one batch per
    /// call. Returns how many accounts were due.
    pub async fn check_accounts(self: &Arc<Self>) -> Result<usize, DaemonError> {
        let now = self.now();
        // The next check, unless this one succeeds.
        let pending = now + HOUR_SECS;
        let due: Vec<(String, Option<String>)> = self
            .db
            .write(move |tx| {
                let due: Vec<(String, Option<String>)> = rows(
                    tx,
                    &format!(
                        "SELECT did, heard FROM accounts WHERE ask_at <= {now}
                         ORDER BY ask_at LIMIT {AT_ONCE}"
                    ),
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                for (did, _) in &due {
                    tx.execute(
                        "UPDATE accounts SET ask_at = ?2 WHERE did = ?1",
                        params![did, pending],
                    )
                    .map_err(db_err)?;
                }
                Ok(due)
            })
            .await?;
        let count = due.len();
        let mut checks = JoinSet::new();
        for (did, heard) in due {
            let host = self.clone();
            checks.spawn(async move {
                if let Err(error) = host.check_account(&did, heard, pending).await {
                    tracing::error!(did, %error, "could not note the state of an account");
                }
            });
        }
        while checks.join_next().await.is_some() {}
        Ok(count)
    }

    async fn check_account(
        &self,
        did: &str,
        heard: Option<String>,
        pending: i64,
    ) -> Result<(), DaemonError> {
        let state = match self.account_state(&Did::parse(did)?, heard).await {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(did, %error, "could not ask about an account, so it stays as it was");
                return Ok(());
            }
        };
        let is_back = self.note_account(did, state, pending).await?;
        if is_back {
            self.welcome_back(did).await?;
        }
        self.written.notify_waiters();
        Ok(())
    }

    /// Store the account's status, if the check learnt one. Returns whether
    /// the account became active again or was undeleted.
    async fn note_account(
        &self,
        did: &str,
        state: Option<String>,
        pending: i64,
    ) -> Result<bool, DaemonError> {
        let (did, now) = (did.to_string(), self.clock.now());
        let projectors = self.projectors();
        self.db
            .write(move |tx| {
                let Some(log) = Log::of(tx, now)? else {
                    return Ok(false);
                };
                // A newer event arrived while this answer was awaited, so the
                // answer may be stale. The account is checked again.
                let is_asked_anew = tx
                    .query_row(
                        "SELECT ask_at IS NOT ?2 FROM accounts WHERE did = ?1",
                        params![did, pending],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(db_err)?;
                if is_asked_anew.unwrap_or(true) {
                    return Ok(false);
                }
                let before = log.standing(&did)?.0;
                let state = state.unwrap_or_else(|| before.clone());
                let has_changed = log.account(&did, &state)?;
                if has_changed {
                    tracing::info!(did, before, state, "an account changed");
                }
                if has_changed && state == DELETED {
                    tracing::warn!(did, "an account is deleted, and what it held with it");
                    forget_author(tx, &did, &projectors)?;
                    forget_owner(tx, log, &did)?;
                } else if has_changed && before == DELETED {
                    recall_owner(tx, &did, now.timestamp())?;
                }
                tx.execute(
                    "UPDATE accounts SET ask_at = NULL, heard = NULL WHERE did = ?1",
                    [&did],
                )
                .map_err(db_err)?;
                tx.execute(
                    &format!(
                        "DELETE FROM accounts WHERE did = ?1 AND status = ?2 AND epoch = 0
                         AND NOT EXISTS (SELECT 1 FROM repo_heads WHERE repo = ?1)
                         AND NOT EXISTS (SELECT 1 FROM spaces WHERE {OWNED})"
                    ),
                    params![did, ACTIVE],
                )
                .map_err(db_err)?;
                Ok(has_changed && (state == ACTIVE || before == DELETED))
            })
            .await
    }

    /// Sync the spaces of an account that is back. A full writer listing
    /// finds the repos its PDS refused to serve while it was away.
    async fn welcome_back(&self, did: &str) -> Result<(), DaemonError> {
        let (did, now) = (did.to_string(), self.now());
        let spaces: Vec<i64> = self
            .db
            .read(move |tx| {
                let mut ids = tx
                    .prepare(&format!(
                        "SELECT space_id FROM repo_heads WHERE repo = ?1
                         UNION SELECT id FROM spaces WHERE {OWNED}"
                    ))
                    .map_err(db_err)?;
                let ids = ids.query_map([did], |row| row.get(0)).map_err(db_err)?;
                ids.collect::<Result<_, _>>().map_err(db_err)
            })
            .await?;
        lock(&self.live).retain(|id, _| !spaces.contains(id));
        self.db
            .write(move |tx| {
                for id in spaces {
                    db::wake(tx, id, Wake::Sweep, now)?;
                }
                Ok(())
            })
            .await?;
        self.due.notify_one();
        Ok(())
    }

    /// The account's status according to its current PDS.
    ///
    /// The account counts as not found when the PDS has no such account, the
    /// DID directory has no such DID, or the DID document names no PDS. The
    /// status a relay gave is then used. Without one nothing changes, because
    /// the PDS may have lost the account.
    ///
    /// When the PDS cannot be asked, the status a relay gave is used unless it
    /// is "deleted". A failure never deletes an account.
    async fn account_state(
        &self,
        did: &Did,
        heard: Option<String>,
    ) -> Result<Option<String>, DaemonError> {
        let said = match self.resolver.current_pds(did).await {
            Ok(Some(pds_url)) => status_at_pds(&self.resources.safe_http, &pds_url, did).await,
            Ok(None) => Err(DaemonError::RepoNotFound),
            Err(error) => Err(error),
        };
        let did = did.as_str();
        match (said, heard) {
            (Ok(answer), _) => Ok(Some(state_of(answer.active, &answer.status))),
            (Err(DaemonError::RepoNotFound), None) => {
                tracing::warn!(did, "an account that no relay said is deleted is not found");
                Ok(None)
            }
            (Err(error), Some(heard))
                if heard != DELETED || matches!(error, DaemonError::RepoNotFound) =>
            {
                tracing::info!(did, %error, heard, "what a relay said of an account stands");
                Ok(Some(heard))
            }
            (Err(error), _) => Err(error),
        }
    }
}

/// The status of an account as its PDS or a relay gives it.
pub(crate) fn state_of(is_active: bool, reason: &impl Serialize) -> String {
    if is_active {
        return ACTIVE.into();
    }
    let reason = serde_json::to_value(reason).unwrap_or_default();
    reason.as_str().unwrap_or(INACTIVE).to_string()
}
