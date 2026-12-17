//! Whether the accounts whose records or spaces are held still exist. A refusal
//! to serve a repo is about one space, so each account's host is asked about it
//! now and again, and at once after such a refusal.

use crate::client::account::{read_status, status_at_pds, status_url};
use crate::error::DaemonError;
use crate::host::db::{self, Wake};
use crate::host::outbox::HOUR_SECS;
use crate::host::source::failed;
use crate::host::store::{forget_author, forget_owner, recall_owner, OWNED};
use crate::host::stream::log::{Log, ACTIVE, DELETED, INACTIVE};
use crate::host::{lock, rows, Host};
use crate::store::sqlite::db_err;
use crate::types::Did;
use rsky_lexicon::com::atproto::sync::GetRepoStatusOutput;
use rusqlite::params;
use std::sync::Arc;
use tokio::task::JoinSet;
use url::Url;

const AT_ONCE: usize = 16;

impl Host {
    /// Check the accounts that are due, some at a time. Returns how many.
    pub async fn check_accounts(self: &Arc<Self>) -> Result<usize, DaemonError> {
        let interval = self.config.account_check_hours * HOUR_SECS;
        let before = self.now() - interval;
        // When it was last checked, as noted until this check has succeeded.
        let pending = before + HOUR_SECS.min(interval);
        let due: Vec<String> = self
            .db
            .write(move |tx| {
                let due: Vec<String> = rows(
                    tx,
                    &format!(
                        "SELECT did FROM accounts WHERE checked_at <= {before}
                         ORDER BY checked_at LIMIT {AT_ONCE}"
                    ),
                    |row| row.get(0),
                )?;
                for did in &due {
                    tx.execute(
                        "UPDATE accounts SET checked_at = ?2 WHERE did = ?1",
                        params![did, pending],
                    )
                    .map_err(db_err)?;
                }
                Ok(due)
            })
            .await?;
        let count = due.len();
        let mut checks = JoinSet::new();
        for did in due {
            let host = self.clone();
            checks.spawn(async move {
                if let Err(error) = host.check_account(&did, pending).await {
                    tracing::error!(did, %error, "could not note the state of an account");
                }
            });
        }
        while checks.join_next().await.is_some() {}
        Ok(count)
    }

    async fn check_account(&self, did: &str, pending: i64) -> Result<(), DaemonError> {
        let state = match self.account_state(&Did::parse(did)?).await {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(did, %error, "could not check an account, so it stays as it was");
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

    /// Returns whether the account has come back.
    async fn note_account(
        &self,
        did: &str,
        state: String,
        pending: i64,
    ) -> Result<bool, DaemonError> {
        let (did, now) = (did.to_string(), self.clock.now());
        let projectors = self.projectors();
        self.db
            .write(move |tx| {
                let Some(log) = Log::of(tx, now)? else {
                    return Ok(false);
                };
                let before = log.standing(&did)?.0;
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
                // Left alone if there was reason for another check meanwhile.
                tx.execute(
                    "UPDATE accounts SET checked_at = ?2 WHERE did = ?1 AND checked_at = ?3",
                    params![did, now.timestamp(), pending],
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

    /// What the account's present host says. That it is deleted, or that there
    /// is no such account, counts only if the second host says it is deleted:
    /// a host that has lost its accounts answers the same.
    async fn account_state(&self, did: &Did) -> Result<String, DaemonError> {
        let pds_url = self.resolver.current_pds(did).await?;
        let http = &self.resources.safe_http;
        let said = status_at_pds(http, &pds_url, did).await.map(state_of);
        match &said {
            Err(DaemonError::RepoNotFound) => {}
            Ok(state) if state == DELETED => {}
            _ => return said,
        }
        let Some(second) = &self.config.account_status_host else {
            tracing::warn!(did = did.as_str(), pds = %pds_url, "an account is gone, and no host is set that could confirm it");
            return Err(DaemonError::RepoNotFound);
        };
        let confirmed = self.status_at_second_host(did, second).await?;
        if confirmed == DELETED {
            return Ok(confirmed);
        }
        Err(DaemonError::Identity(format!(
            "its host no longer has the account, which is {confirmed} elsewhere"
        )))
    }

    /// The host is a setting, so unlike a PDS it may be on a private network.
    async fn status_at_second_host(&self, did: &Did, host: &Url) -> Result<String, DaemonError> {
        let request = self.http.get(status_url(host, did)?);
        let answer = request.send().await.map_err(failed)?;
        let status = answer.status().as_u16();
        read_status(did, status, &answer.bytes().await.map_err(failed)?).map(state_of)
    }
}

fn state_of(answer: GetRepoStatusOutput) -> String {
    if answer.active {
        return ACTIVE.into();
    }
    let reason = serde_json::to_value(&answer.status).unwrap_or_default();
    reason.as_str().unwrap_or(INACTIVE).to_string()
}
