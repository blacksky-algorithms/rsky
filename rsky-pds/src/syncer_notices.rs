//! Telling a space's registered syncers what happens in it, with
//! `notifySpaceUpdate` (0016 beta, §Write notifications, §Registering for
//! notifications, §Space deletion).
//!
//! Each active registration is told once of a write or of a repo's removal;
//! a syncer that misses one sees the gap in `prevSpaceRev`. Two notices are
//! owed reliably instead: that the registration has lapsed, in place of the
//! next update, and that the space was deleted. They are kept in
//! `account.sqlite`, so a restart does not lose them, and retried until they
//! are taken, refused, or 72 hours old. One that no longer holds is dropped
//! unsent, and those of a suspended authority wait until it is back.
//!
//! The syncers registered with the alpha's `registerNotify` are told once of
//! a write or of the deletion, with the alpha's methods.

use crate::account_manager::AccountManager;
use crate::actor_store::space::{SpaceStore, SyncRegistration, WriterAdvance};
use crate::actor_store::{local_table_exists, ActorStore};
use crate::apis::com::atproto::repo::{assert_repo_availability, RepoUnavailable};
use crate::apis::com::atproto::space::delivery::{
    answer, attempt_all, is_transient, post, waiting, BestEffort, Resting, Undelivered,
    CONCURRENCY, FIRST_ATTEMPT, FIRST_RETRY, MAX_REST, MAX_RETRY, RETENTION,
};
use crate::apis::com::atproto::space::host::require_authority_active;
use crate::background::BackgroundQueue;
use crate::db::sqlite::Db;
use crate::metrics;
use crate::space_auth::{mint_space_service_token, NOTIFY_SPACE_DELETED_LXM};
use anyhow::Result;
use chrono::{DateTime, Utc};
use rsky_lexicon::com::atproto::space::{NotifySpaceUpdateInput, SpaceUpdateEvent};
use rsky_space::space_id::SpaceId;
use rusqlite::params;
use secp256k1::Keypair;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const NOTIFY_SPACE_UPDATE: &str = "com.atproto.space.notifySpaceUpdate";
/// How many due notices a pass reads at a time.
const BATCH: i64 = 200;
/// How long a notice is retried for: 72 hours, then as long as an endpoint
/// that does not answer is left alone, so the last attempt is not before them.
const WINDOW: Duration = RETENTION.saturating_add(MAX_REST);

/// What a syncer is owed word of.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Notice {
    /// Its registration lapsed at `lapsed_at`, and the space has been updated
    /// since, to `space_rev`.
    Expired {
        lapsed_at: String,
        space_rev: String,
    },
    /// The space was deleted.
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeptNotice {
    space: SpaceId,
    endpoint: String,
    token: String,
    notice: Notice,
    attempts: u32,
    give_up_at: DateTime<Utc>,
}

impl KeptNotice {
    /// What tells a registration's notices apart: when it lapsed, or nothing
    /// for the deletion of the space.
    fn lapsed_at(&self) -> &str {
        match &self.notice {
            Notice::Expired { lapsed_at, .. } => lapsed_at,
            Notice::Deleted => "",
        }
    }

    fn request(&self) -> NotifySpaceUpdateInput {
        let update = match &self.notice {
            Notice::Expired { space_rev, .. } => SpaceUpdateEvent::RegistrationExpired {
                space_rev: Some(space_rev.clone()),
            },
            Notice::Deleted => SpaceUpdateEvent::SpaceDeleted,
        };
        request(&self.space, self.token.clone(), update)
    }
}

/// Whether a kept notice still holds.
enum Standing {
    Owed,
    /// The space's authority is suspended: syncers hear nothing until it is
    /// back, and keep their registrations (§Deactivation & deletion).
    Held,
    Moot,
}

/// A store fault is logged rather than raised: what the notice tells of stands.
pub(crate) fn warn_store_fault(error: &anyhow::Error) {
    tracing::warn!(%error, "space notice step skipped on a store fault");
}

#[derive(Clone)]
pub struct SyncerNotices {
    accounts: AccountManager,
    stores: ActorStore,
    /// The first attempts. Not waited for at shutdown, as a kept notice is
    /// sent after the restart.
    first_attempts: BackgroundQueue,
    /// Sends the notices that are not retried.
    best_effort: BestEffort,
    resting: Arc<Resting>,
    /// Passes run one at a time.
    pass: Arc<tokio::sync::Mutex<()>>,
}

impl SyncerNotices {
    pub fn new(accounts: AccountManager, stores: ActorStore) -> Self {
        let resting = Arc::<Resting>::default();
        SyncerNotices {
            accounts,
            stores,
            first_attempts: BackgroundQueue::new(CONCURRENCY),
            best_effort: BestEffort::new(resting.clone()),
            resting,
            pass: Arc::default(),
        }
    }

    /// Tell the syncers registered for `space`, whose authority's store is
    /// `store`, of `update`, which took it to `space_rev`. One whose
    /// registration has lapsed is told of that instead, and then of nothing
    /// more until it registers again. Waits for none of them.
    pub async fn tell(
        &self,
        store: &SpaceStore,
        space: &SpaceId,
        space_rev: &str,
        update: SpaceUpdateEvent,
    ) {
        if !self.may_tell(space).await {
            return;
        }
        let now = Utc::now();
        let (active, lapsed): (Vec<_>, Vec<_>) = registered(store, space)
            .await
            .into_iter()
            .partition(|registration| is_active(registration, now));
        for registration in lapsed.into_iter().filter(|r| !r.expiry_notified) {
            let notice = Notice::Expired {
                lapsed_at: registration.expires_at.clone(),
                space_rev: space_rev.to_string(),
            };
            self.owe(store, space, registration, notice).await;
        }
        let requests = active.into_iter().map(|registration| {
            let endpoint = registration.endpoint.clone();
            let request = request(space, registration.token, update.clone());
            (registration.endpoint, async move {
                post(&endpoint, NOTIFY_SPACE_UPDATE, None, &request).await
            })
        });
        self.best_effort.send(&space.authority, requests.collect());
    }

    /// Tell the syncers registered for `space` with the alpha's
    /// `registerNotify`, with the alpha's method `lxm` saying `body`: issued
    /// by the authority, whose key `keypair` is, and addressed to the service
    /// each registered as. Waits for none of them.
    pub async fn tell_subscribers(
        &self,
        store: &SpaceStore,
        keypair: Keypair,
        space: &SpaceId,
        lxm: &'static str,
        body: Value,
    ) {
        let subscribers = store
            .subscribers(&space.uri())
            .await
            .inspect_err(warn_store_fault)
            .unwrap_or_default();
        if subscribers.is_empty() || !self.may_tell(space).await {
            return;
        }
        let requests = subscribers.into_iter().map(|subscriber| {
            let (authority, body) = (space.authority.clone(), body.clone());
            let endpoint = subscriber.endpoint.clone();
            (subscriber.endpoint, async move {
                let token =
                    mint_space_service_token(&keypair, &authority, &subscriber.service, lxm)
                        .map_err(|error| error.to_string())?;
                post(&endpoint, lxm, Some(token), &body).await
            })
        });
        self.best_effort.send(&space.authority, requests.collect());
    }

    /// Tell the syncers registered for `space` that it was deleted, whether
    /// or not their registrations have lapsed, which end with it. Waits for
    /// none of them.
    pub async fn tell_deleted(&self, store: &SpaceStore, keypair: Keypair, space: &SpaceId) {
        for registration in registered(store, space).await {
            self.owe(store, space, registration, Notice::Deleted).await;
        }
        let body = json!({ "space": space.uri() });
        self.tell_subscribers(store, keypair, space, NOTIFY_SPACE_DELETED_LXM, body)
            .await;
        let _ = store
            .clear_subscribers(&space.uri())
            .await
            .inspect_err(warn_store_fault);
    }

    /// Whether the syncers of `space` may be told of it. Those of a suspended
    /// authority hear nothing (§Deactivation & deletion), and find what they
    /// were not told of in the writer set once it is back.
    async fn may_tell(&self, space: &SpaceId) -> bool {
        require_authority_active(&self.accounts, space)
            .await
            .inspect_err(
                |reason| tracing::debug!(%reason, space = %space.uri(), "syncers not told"),
            )
            .is_ok()
    }

    /// A syncer at `endpoint` has just registered, so it is there to be told
    /// again if it was not before.
    pub fn heard_from(&self, endpoint: &str) {
        self.resting.wake(endpoint);
    }

    /// Remove `did` from the space's writer set, sequenced (§The sync
    /// boundary), and tell the syncers.
    pub async fn remove_writer(
        &self,
        store: &SpaceStore,
        space: &SpaceId,
        did: &str,
    ) -> Result<()> {
        let held = self.stores.transact_space(&space.authority).await?;
        let removed = held.space.remove_writer(&space.uri(), did).await?;
        drop(held);
        if let Some(advance) = removed {
            self.tell_removed(store, space, did, advance).await;
        }
        Ok(())
    }

    /// Tell the syncers that `did` was removed from the writer set.
    pub async fn tell_removed(
        &self,
        store: &SpaceStore,
        space: &SpaceId,
        did: &str,
        advance: WriterAdvance,
    ) {
        let update = SpaceUpdateEvent::RepoRemoved {
            repo: did.to_string(),
            space_rev: advance.space_rev.clone(),
            prev_space_rev: advance.prev_space_rev,
        };
        self.tell(store, space, &advance.space_rev, update).await;
    }

    /// Keep `notice` for `registration` and make a first attempt. On a store
    /// fault the registration stays as it was, to be told another time.
    async fn owe(
        &self,
        store: &SpaceStore,
        space: &SpaceId,
        registration: SyncRegistration,
        notice: Notice,
    ) {
        let now = Utc::now();
        let kept = KeptNotice {
            space: space.clone(),
            endpoint: registration.endpoint,
            token: registration.token,
            notice,
            attempts: 0,
            give_up_at: now + WINDOW,
        };
        let claimed = async {
            keep(self.db(), kept.clone(), now + FIRST_ATTEMPT).await?;
            let (uri, endpoint, token) = (space.uri(), &kept.endpoint, &kept.token);
            match &kept.notice {
                Notice::Expired { lapsed_at, .. } => {
                    store
                        .mark_expiry_notified(&uri, endpoint, token, lapsed_at)
                        .await
                }
                // It is owed nothing else.
                Notice::Deleted => store
                    .drop_sync_registration(&uri, endpoint, token)
                    .await
                    .map(|()| true),
            }
        };
        if claimed.await.inspect_err(warn_store_fault).unwrap_or(false) {
            let notices = self.clone();
            self.first_attempts
                .add(async move { notices.deliver(kept, Utc::now()).await });
        }
    }

    /// Attempt every notice due at `now`.
    pub async fn deliver_due(&self, now: DateTime<Utc>) -> Result<()> {
        let _pass = self.pass.lock().await;
        self.resting.forget_old(now);
        attempt_all(
            || due(self.db(), self.resting.at(now), now),
            |kept| self.deliver(kept, now),
        )
        .await?;
        metrics::set_space_syncer_notices_waiting(self.pending().await?);
        Ok(())
    }

    /// How many notices are waiting.
    pub async fn pending(&self) -> Result<usize> {
        waiting(self.db(), TABLE).await
    }

    /// Wait for the first attempts under way, and for the notices sent once.
    pub async fn first_attempts_made(&self) {
        self.first_attempts.process_all().await;
        self.best_effort.sent().await;
    }

    fn db(&self) -> &Db {
        &self.accounts.db
    }

    /// Attempt `kept`, then drop it or leave it for a later attempt. The last
    /// attempt is the first one to fail once its time is up.
    async fn deliver(&self, kept: KeptNotice, now: DateTime<Utc>) -> Result<()> {
        let outcome = match self.standing(&kept).await {
            Ok(Standing::Owed) => self.send(&kept, now).await,
            Ok(Standing::Moot) => return settle(self.db(), kept).await,
            Ok(Standing::Held) => {
                let held = KeptNotice {
                    attempts: 0,
                    give_up_at: now + WINDOW,
                    ..kept
                };
                return leave(self.db(), held, now + MAX_RETRY).await;
            }
            Err(error) => Err(error.into()),
        };
        metrics::record_space_syncer_notice(
            outcome.as_ref().map_or_else(|e| e.label(), |()| "told"),
        );
        let (space, endpoint) = (kept.space.uri(), &kept.endpoint);
        let wait = FIRST_RETRY.saturating_mul(1 << kept.attempts.min(16));
        let (attempts, next_attempt_at) = match outcome {
            Ok(()) => return settle(self.db(), kept).await,
            Err(reason) if matches!(reason, Undelivered::Dropped(_)) || now >= kept.give_up_at => {
                tracing::warn!(%space, %endpoint, ?reason, "syncer notice dropped");
                let _ = self.unregister(&kept).await.inspect_err(warn_store_fault);
                return settle(self.db(), kept).await;
            }
            Err(Undelivered::Resting { .. }) => (kept.attempts, now),
            Err(reason) => {
                tracing::warn!(%space, %endpoint, ?reason, "syncer notice not delivered");
                let longest = match reason {
                    Undelivered::Unanswered { .. } => MAX_REST,
                    _ => MAX_RETRY,
                };
                (kept.attempts + 1, now + wait.min(longest))
            }
        };
        leave(self.db(), KeptNotice { attempts, ..kept }, next_attempt_at).await
    }

    async fn standing(&self, kept: &KeptNotice) -> Result<Standing> {
        let authority = &kept.space.authority;
        if let Err(error) = assert_repo_availability(authority, false, &self.accounts).await {
            return Ok(match error.downcast::<RepoUnavailable>()? {
                // Its spaces went with it, as syncers learn from the account.
                RepoUnavailable::NotFound(_) => Standing::Moot,
                _ => Standing::Held,
            });
        }
        let store = self.stores.read_space(authority).await?;
        let mut registrations = store.sync_registrations(&kept.space.uri()).await?;
        registrations.retain(|registration| registration.endpoint == kept.endpoint);
        let owed = match &kept.notice {
            Notice::Expired { lapsed_at, .. } => registrations.iter().any(|registration| {
                registration.token == kept.token && registration.expires_at == *lapsed_at
            }),
            // One that has registered since is syncing the space made anew.
            Notice::Deleted => {
                let space = store.get_space_def(&kept.space.uri()).await?;
                registrations.is_empty() || space.is_some_and(|space| space.deleted)
            }
        };
        Ok(if owed { Standing::Owed } else { Standing::Moot })
    }

    async fn send(&self, kept: &KeptNotice, now: DateTime<Utc>) -> Result<(), Undelivered> {
        if crate::outbound::client().checked(&kept.endpoint).is_err() {
            return Err(Undelivered::Dropped("not an endpoint to call".to_string()));
        }
        let request = kept.request();
        let sent =
            async { answer(post(&kept.endpoint, NOTIFY_SPACE_UPDATE, None, &request).await?) };
        match self.resting.ask(&kept.endpoint, now, sent).await? {
            200..=299 => Ok(()),
            status if is_transient(status) => {
                Err(Undelivered::Failed(format!("answered {status}")))
            }
            status => Err(Undelivered::Dropped(format!("refused: {status}"))),
        }
    }

    /// A syncer that refuses word that its registration lapsed, or cannot be
    /// reached with it, is unregistered, unless it has registered again since
    /// (§Registering for notifications). Any other lapsed registration stays,
    /// to be told if the space is deleted.
    async fn unregister(&self, kept: &KeptNotice) -> Result<()> {
        let Notice::Expired { lapsed_at, .. } = &kept.notice else {
            return Ok(());
        };
        let held = self.stores.transact_space(&kept.space.authority).await?;
        held.space
            .remove_lapsed_sync_registration(
                &kept.space.uri(),
                &kept.endpoint,
                &kept.token,
                lapsed_at,
            )
            .await
    }
}

async fn registered(store: &SpaceStore, space: &SpaceId) -> Vec<SyncRegistration> {
    store
        .sync_registrations(&space.uri())
        .await
        .inspect_err(warn_store_fault)
        .unwrap_or_default()
}

fn is_active(registration: &SyncRegistration, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(&registration.expires_at).is_ok_and(|expires_at| expires_at > now)
}

fn request(space: &SpaceId, token: String, update: SpaceUpdateEvent) -> NotifySpaceUpdateInput {
    NotifySpaceUpdateInput {
        space: space.space_ref(),
        token,
        update,
    }
}

/// Created by the first notice rather than at startup, as
/// `rsky_space_write_notice` is. A deletion's `lapsed_at` is empty and its
/// `space_rev` null. Times are in milliseconds.
const TABLE: &str = "rsky_space_syncer_notice";
const CREATE_TABLE: &str = "\
    CREATE TABLE IF NOT EXISTS rsky_space_syncer_notice (\
        space TEXT NOT NULL, \
        endpoint TEXT NOT NULL, \
        token TEXT NOT NULL, \
        lapsed_at TEXT NOT NULL, \
        space_rev TEXT, \
        attempts INTEGER NOT NULL, \
        next_attempt_at INTEGER NOT NULL, \
        give_up_at INTEGER NOT NULL, \
        PRIMARY KEY (space, endpoint, token, lapsed_at)\
    )";

/// Keep a notice until `next_attempt_at`, unless it is kept already.
async fn keep(db: &Db, kept: KeptNotice, next_attempt_at: DateTime<Utc>) -> Result<()> {
    db.tx(move |tx| {
        let space_rev = match &kept.notice {
            Notice::Expired { space_rev, .. } => Some(space_rev),
            Notice::Deleted => None,
        };
        tx.execute(CREATE_TABLE, [])?;
        tx.execute(
            "INSERT OR IGNORE INTO rsky_space_syncer_notice \
             (space, endpoint, token, lapsed_at, space_rev, attempts, next_attempt_at, give_up_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                kept.space.uri(),
                kept.endpoint,
                kept.token,
                kept.lapsed_at(),
                space_rev,
                kept.attempts,
                next_attempt_at.timestamp_millis(),
                kept.give_up_at.timestamp_millis()
            ],
        )?;
        Ok(())
    })
    .await
}

/// The notices due at `now`, the longest due first: none for an endpoint in
/// `resting`, unless its time is up.
async fn due(db: &Db, resting: Vec<String>, now: DateTime<Utc>) -> Result<Vec<KeptNotice>> {
    let resting = serde_json::to_string(&resting)?;
    db.run(move |conn| {
        if !local_table_exists(conn, TABLE)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT space, endpoint, token, lapsed_at, space_rev, attempts, give_up_at \
             FROM rsky_space_syncer_notice \
             WHERE give_up_at <= ?1 OR (next_attempt_at <= ?1 \
                 AND endpoint NOT IN (SELECT value FROM json_each(?2))) \
             ORDER BY next_attempt_at LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![now.timestamp_millis(), resting, BATCH])?;
        let mut due = Vec::new();
        while let Some(row) = rows.next()? {
            let lapsed_at = row.get(3)?;
            let notice = row
                .get::<_, Option<String>>(4)?
                .map_or(Notice::Deleted, |space_rev| Notice::Expired {
                    lapsed_at,
                    space_rev,
                });
            due.push(KeptNotice {
                space: SpaceId::parse(&row.get::<_, String>(0)?)?,
                endpoint: row.get(1)?,
                token: row.get(2)?,
                notice,
                attempts: row.get(5)?,
                give_up_at: DateTime::from_timestamp_millis(row.get(6)?).unwrap_or_default(),
            });
        }
        Ok(due)
    })
    .await
}

async fn settle(db: &Db, kept: KeptNotice) -> Result<()> {
    db.run(move |conn| {
        conn.execute(
            "DELETE FROM rsky_space_syncer_notice \
             WHERE space = ?1 AND endpoint = ?2 AND token = ?3 AND lapsed_at = ?4",
            params![
                kept.space.uri(),
                kept.endpoint,
                kept.token,
                kept.lapsed_at()
            ],
        )?;
        Ok(())
    })
    .await
}

/// Leave `kept` until `next_attempt_at`.
async fn leave(db: &Db, kept: KeptNotice, next_attempt_at: DateTime<Utc>) -> Result<()> {
    db.run(move |conn| {
        conn.execute(
            "UPDATE rsky_space_syncer_notice \
             SET attempts = ?5, next_attempt_at = ?6, give_up_at = ?7 \
             WHERE space = ?1 AND endpoint = ?2 AND token = ?3 AND lapsed_at = ?4",
            params![
                kept.space.uri(),
                kept.endpoint,
                kept.token,
                kept.lapsed_at(),
                kept.attempts,
                next_attempt_at.timestamp_millis(),
                kept.give_up_at.timestamp_millis()
            ],
        )?;
        Ok(())
    })
    .await
}
