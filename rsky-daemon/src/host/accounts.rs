//! Whether the accounts whose records or spaces are held still exist. An
//! account's host says on a relay when that changes, as it does for public
//! repos, and is then asked itself: a relay also passes on what a former host
//! says. It is asked as well after it refuses to serve a repo, which is about
//! one space only, and after a relay could not be heard from where it was left.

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
    /// Ask about the accounts there is reason to ask about, some at a time.
    /// Returns how many.
    pub async fn check_accounts(self: &Arc<Self>) -> Result<usize, DaemonError> {
        let now = self.now();
        // When it is asked about again, unless this check succeeds.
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

    /// Note the state of an account, if any was learnt. Returns whether the
    /// account has come back.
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
                // An answer awaited while there came reason to ask again says
                // nothing of the account as it now is.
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

    /// Sync the spaces of an account that has come back. What was refused of
    /// it meanwhile is found by listing all their writers.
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

    /// What the account's present host says of it. Where it has no such
    /// account, its directory no such DID, or its document names no host,
    /// what a relay said stands, and nothing changes if no relay said
    /// anything: the host may have lost it.
    /// Where it cannot be asked, what a relay said stands unless that is that
    /// the account is deleted, which no failure may bring about.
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

/// The state of an account as its host or a relay gives it.
pub(crate) fn state_of(is_active: bool, reason: &impl Serialize) -> String {
    if is_active {
        return ACTIVE.into();
    }
    let reason = serde_json::to_value(reason).unwrap_or_default();
    reason.as_str().unwrap_or(INACTIVE).to_string()
}
