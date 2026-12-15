//! Telling a space's host that a repo in the space advanced (0016 beta,
//! §Write notifications): "Repo hosts are responsible for reliably updating
//! the space host with the latest repo state".
//!
//! When the space is hosted here and its authority's store is enough to
//! decide who may write, the writer set is updated before the write is
//! answered. Any other notice waits on another server: the space's host, or
//! the app that manages the space. It is kept in `account.sqlite` first and
//! sent in the background, so the write does not wait for that server and a
//! restart does not lose the notice. It is retried until it is taken,
//! refused, or 72 hours old. One notice is kept for each repo and space, with
//! the repo's latest revision.
//!
//! A server that does not answer is left alone for a while, longer each time,
//! so it does not hold up the notices for other servers, and is not asked
//! once for every notice that waits on it.

use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{SpaceCommitResult, SpacePolicy, SpaceStore, WriterAdvance};
use crate::actor_store::{local_table_exists, ActorStore};
use crate::apis::com::atproto::repo::{assert_repo_availability, RepoUnavailable};
use crate::apis::com::atproto::space::delivery::{
    is_transient, post_write_notice, spawn_write_notice,
};
use crate::apis::com::atproto::space::get_space_credential::host_error;
use crate::apis::com::atproto::space::host::{
    def_policy, local_space_def, require_authority_active, HostedSpace,
};
use crate::apis::com::atproto::space::space_update::{
    notify_registered_syncers, warn_store_fault, SpaceUpdate,
};
use crate::apis::com::atproto::space::{deliver_notifications, space_error, syncer_notice_body};
use crate::apis::ApiError;
use crate::background::BackgroundQueue;
use crate::db::sqlite::Db;
use crate::metrics;
use crate::notice_outbox::{warn_pass_failed, RETENTION};
use crate::space_auth::NOTIFY_WRITE_LXM;
use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::stream::{self, TryStreamExt};
use rocket::State;
use rsky_identity::did::did_resolver::DidResolver;
use rsky_lexicon::com::atproto::managedspace::Access;
use rsky_lexicon::com::atproto::space::NotifyWriteInput;
use rsky_space::space_id::SpaceId;
use rsky_space_host::keys::service_endpoint_from_doc;
use rsky_space_host::managing_app::split_service_id;
use rsky_space_host::signing::Signer;
use rusqlite::{params, Transaction};
use secp256k1::Keypair;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The wait before the first retry; it doubles from there.
const FIRST_RETRY: Duration = Duration::from_secs(5);
/// The longest a server that did not answer is left alone.
const MAX_REST: Duration = Duration::from_secs(600);
/// The longest wait between attempts for any other reason.
const MAX_RETRY: Duration = Duration::from_secs(3600);
/// How long a new notice is left to its first attempt before a pass takes it.
const FIRST_ATTEMPT: Duration = Duration::from_secs(60);
/// How often the background pass runs.
pub const PASS_INTERVAL: Duration = Duration::from_secs(5);
/// How many notices are attempted at once.
const CONCURRENCY: usize = 16;
/// How many due notices a pass reads at a time.
const BATCH: i64 = 200;

/// That `repo` advanced to `repo_rev` in `space`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteNotice {
    pub space: SpaceId,
    pub repo: String,
    pub repo_rev: String,
    /// `sha256` of the repo's LtHash state. An alpha host may leave it out.
    pub data: Option<Vec<u8>>,
}

/// A notice that waits on another server.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeptNotice {
    notice: WriteNotice,
    /// The server that did not answer the last time it was needed.
    waits_on: Option<String>,
    attempts: u32,
    give_up_at: DateTime<Utc>,
}

/// Why an attempt did not deliver a notice.
#[derive(Debug, PartialEq, Eq)]
enum Undelivered {
    /// It was refused, it is too old, or the account or the space it is about
    /// is gone: a later attempt would go the same way.
    Dropped(String),
    /// `server` did not answer.
    Unanswered { server: String, reason: String },
    /// Not attempted, because `server` did not answer a short while ago.
    Resting { server: String },
    /// Something else, which says nothing of the server's other notices.
    Failed(String),
}

impl From<anyhow::Error> for Undelivered {
    fn from(error: anyhow::Error) -> Self {
        Undelivered::Failed(error.to_string())
    }
}

impl Undelivered {
    fn label(&self) -> &'static str {
        match self {
            Undelivered::Dropped(_) => "dropped",
            Undelivered::Unanswered { .. } => "unanswered",
            Undelivered::Resting { .. } => "resting",
            Undelivered::Failed(_) => "failed",
        }
    }
}

/// How long a server that did not answer is left alone.
#[derive(Debug, Clone, Copy)]
struct Rest {
    until: DateTime<Utc>,
    length: Duration,
}

/// The servers that did not answer. A managing app is named by its DID, and a
/// space host by its endpoint.
#[derive(Default)]
struct Resting(Mutex<HashMap<String, Rest>>);

impl Resting {
    /// Make a request of `server`, unless it did not answer a short while
    /// ago. `request` answers why `server` did not, when it does not.
    async fn ask<T>(
        &self,
        server: &str,
        now: DateTime<Utc>,
        request: impl Future<Output = Result<T, String>>,
    ) -> Result<T, Undelivered> {
        let server = server.to_string();
        if self.at(now).contains(&server) {
            return Err(Undelivered::Resting { server });
        }
        match request.await {
            Ok(answer) => {
                self.rests().remove(&server);
                Ok(answer)
            }
            Err(reason) => {
                let mut rests = self.rests();
                let length = match rests.get(&server) {
                    // Another request made at the same time failed first.
                    Some(rest) if rest.until > now => rest.length,
                    Some(rest) => (rest.length * 2).min(MAX_REST),
                    None => FIRST_RETRY,
                };
                let until = now + length;
                rests.insert(server.clone(), Rest { until, length });
                Err(Undelivered::Unanswered { server, reason })
            }
        }
    }

    /// The servers to leave alone at `now`.
    fn at(&self, now: DateTime<Utc>) -> Vec<String> {
        self.rests()
            .iter()
            .filter(|(_, rest)| rest.until > now)
            .map(|(server, _)| server.clone())
            .collect()
    }

    /// Forget each server whose rest ended so long ago that no notice still
    /// waits on it.
    fn forget_old(&self, now: DateTime<Utc>) {
        self.rests().retain(|_, rest| rest.until + MAX_REST > now);
    }

    fn rests(&self) -> MutexGuard<'_, HashMap<String, Rest>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone)]
pub struct WriteNotices {
    accounts: AccountManager,
    stores: ActorStore,
    blobstores: BlobstoreFactory,
    resolver: DidResolver,
    public_url: String,
    /// The first attempts. Not waited for at shutdown, as a kept notice is
    /// sent after the restart.
    first_attempts: BackgroundQueue,
    resting: Arc<Resting>,
    /// Passes run one at a time.
    pass: Arc<tokio::sync::Mutex<()>>,
}

impl WriteNotices {
    pub fn new(
        accounts: AccountManager,
        stores: ActorStore,
        blobstores: BlobstoreFactory,
        resolver: DidResolver,
        public_url: String,
    ) -> Self {
        WriteNotices {
            accounts,
            stores,
            blobstores,
            resolver,
            public_url,
            first_attempts: BackgroundQueue::new(CONCURRENCY),
            resting: Arc::default(),
            pass: Arc::default(),
        }
    }

    /// Tell the space's host, and the repo's own subscribers, that `writer`'s
    /// repo in `space` advanced to `commit`. Waits for no other server.
    pub async fn tell(&self, writer: &SpaceStore, space: &SpaceId, commit: &SpaceCommitResult) {
        let notice = WriteNotice {
            space: space.clone(),
            repo: writer.did.clone(),
            repo_rev: commit.rev.clone(),
            data: Some(commit.hash.to_vec()),
        };
        let _ = self
            .tell_subscribers(writer, &notice)
            .await
            .inspect_err(warn_store_fault);
        if self.settled_here(&notice).await {
            return;
        }
        let now = Utc::now();
        let kept = KeptNotice {
            notice,
            waits_on: None,
            attempts: 0,
            give_up_at: now + RETENTION,
        };
        if let Err(error) = keep(self.db(), &kept, now + FIRST_ATTEMPT).await {
            tracing::error!(%error, space = %space.uri(), "write notice not kept, so not retried");
        }
        let notices = self.clone();
        self.first_attempts
            .add(async move { notices.deliver(kept, Utc::now()).await });
    }

    /// Update the writer set of a space whose authority's store is here and
    /// is enough to decide. Answers whether that settled `notice`.
    async fn settled_here(&self, notice: &WriteNotice) -> bool {
        if !self.active_here(&notice.space.authority).await {
            return false;
        }
        let outcome = match self.hosted_space(&notice.space).await {
            Ok((def, ..)) if app_to_ask(&def.policy, notice).is_some() => return false,
            Ok(hosted) => self.record(hosted, notice).await,
            Err(error) => Err(error),
        };
        let outcome = taken(outcome);
        tracing::debug!(?outcome, space = %notice.space.uri(), repo = %notice.repo, "write notice");
        matches!(outcome, Ok(()) | Err(Undelivered::Dropped(_)))
    }

    /// The space host's part of a write notice: when the space's policy lets
    /// the repo write, record its latest revision in the writer set and tell
    /// the registered syncers. Answers whether the policy did.
    ///
    /// A suspended authority's writer set is kept current, but its syncers
    /// hear nothing until it is back (§Deactivation & deletion).
    pub async fn record(
        &self,
        (def, store, keypair): HostedSpace,
        notice: &WriteNotice,
    ) -> Result<bool, ApiError> {
        let WriteNotice {
            space,
            repo,
            repo_rev,
            data,
        } = notice;
        let signer = Signer::from_secret(keypair.secret_key());
        let authorized = def_policy(&def, &store, signer, &space.authority, &self.resolver)
            .authorizes(&space.uri(), Some(repo), Access::Write, None)
            .await
            .map_err(host_error)?;
        if !authorized {
            return Ok(false);
        }
        let advance = store
            .upsert_writer(
                &space.uri(),
                repo,
                repo_rev,
                data.as_deref().map(hex::encode),
            )
            .await
            .map_err(space_error)?;
        let Some(advance) = advance else {
            tracing::debug!(space = %space.uri(), %repo, %repo_rev, "write notice does not advance the writer");
            return Ok(true);
        };
        match require_authority_active(&self.accounts, space).await {
            Ok(()) => self.tell_syncers(&store, keypair, notice, advance).await,
            Err(reason) => {
                tracing::debug!(%reason, space = %space.uri(), "syncers not told of a write");
            }
        }
        Ok(true)
    }

    async fn tell_syncers(
        &self,
        store: &SpaceStore,
        keypair: Keypair,
        notice: &WriteNotice,
        advance: WriterAdvance,
    ) {
        let WriteNotice {
            space,
            repo,
            repo_rev,
            data,
        } = notice;
        // A notice without its data, which the alpha allows, cannot make the
        // beta's repoWrite.
        if let Some(data) = data {
            let update = SpaceUpdate::RepoWrite {
                repo: repo.clone(),
                repo_rev: repo_rev.clone(),
                data: data.clone(),
                space_rev: advance.space_rev.clone(),
                prev_space_rev: advance.prev_space_rev.clone(),
            };
            notify_registered_syncers(store, space, update).await;
        }
        let subscribers = store
            .host_notify_endpoints(&space.uri(), &rsky_common::now())
            .await
            .inspect_err(warn_store_fault)
            .unwrap_or_default();
        if subscribers.is_empty() {
            return;
        }
        let authority = space.authority.clone();
        let body = syncer_notice_body(&NotifyWriteInput {
            space: space.uri(),
            repo: repo.clone(),
            rev: repo_rev.clone(),
            data: data.clone(),
            space_rev: Some(advance.space_rev),
            prev_space_rev: advance.prev_space_rev,
        });
        self.stores.background_queue.add(async move {
            deliver_notifications(
                &keypair,
                &authority,
                &authority,
                NOTIFY_WRITE_LXM,
                &subscribers,
                &body,
            )
            .await;
            Ok(())
        });
    }

    /// The alpha's subscribers to the repo itself (`registerNotify`), best
    /// effort. The space's host is not one of them, as it is told reliably,
    /// and neither is a subscriber the space's host tells.
    async fn tell_subscribers(&self, writer: &SpaceStore, notice: &WriteNotice) -> Result<()> {
        let authority = &notice.space.authority;
        let (space, now) = (notice.space.uri(), rsky_common::now());
        let mut subscribers = writer.repo_notify_endpoints(&space, &now).await?;
        subscribers.retain(|subscriber| subscriber.service.as_ref() != Some(authority));
        if subscribers.is_empty() {
            return Ok(());
        }
        if self.active_here(authority).await {
            if let Ok((_, store, _)) = self.hosted_space(&notice.space).await {
                let told = store.host_notify_endpoints(&space, &now).await?;
                subscribers.retain(|s| told.iter().all(|t| t.endpoint != s.endpoint));
            }
        }
        let keypair = self.stores.keypair(&notice.repo).await?;
        for subscriber in subscribers {
            let aud = subscriber.service.unwrap_or_else(|| authority.clone());
            spawn_write_notice(keypair, notice.clone(), aud, subscriber.endpoint);
        }
        Ok(())
    }

    /// Attempt every notice due at `now`.
    pub async fn deliver_due(&self, now: DateTime<Utc>) -> Result<()> {
        let _pass = self.pass.lock().await;
        self.resting.forget_old(now);
        loop {
            let due = due(self.db(), self.resting.at(now), now).await?;
            if due.is_empty() {
                break;
            }
            stream::iter(due.into_iter().map(Ok))
                .try_for_each_concurrent(CONCURRENCY, |kept| self.deliver(kept, now))
                .await?;
        }
        metrics::set_space_write_notices_waiting(self.pending().await?);
        Ok(())
    }

    /// How many notices are waiting.
    pub async fn pending(&self) -> Result<usize> {
        self.db()
            .run(|conn| {
                if !local_table_exists(conn, TABLE)? {
                    return Ok(0);
                }
                let count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM rsky_space_write_notice", [], |row| {
                        row.get(0)
                    })?;
                Ok(count as usize)
            })
            .await
    }

    /// Wait for the first attempts under way.
    pub async fn first_attempts_made(&self) {
        self.first_attempts.process_all().await;
    }

    fn db(&self) -> &Db {
        &self.accounts.db
    }

    /// Attempt `kept`, then drop it or leave it for a later attempt.
    async fn deliver(&self, kept: KeptNotice, now: DateTime<Utc>) -> Result<()> {
        let outcome = self.attempt(&kept, now).await;
        metrics::record_space_write_notice(
            outcome.as_ref().map_or_else(|e| e.label(), |()| "told"),
        );
        let (space, repo) = (kept.notice.space.uri(), &kept.notice.repo);
        let attempts = kept.attempts + 1;
        let wait = FIRST_RETRY.saturating_mul(1 << kept.attempts.min(16));
        let (waits_on, attempts, next_attempt_at) = match outcome {
            Ok(()) => {
                tracing::debug!(%space, %repo, attempts, "write notice delivered");
                return settle(self.db(), kept.notice).await;
            }
            Err(Undelivered::Dropped(reason)) => {
                tracing::warn!(%space, %repo, attempts, %reason, "write notice dropped");
                return settle(self.db(), kept.notice).await;
            }
            Err(Undelivered::Unanswered { server, reason }) => {
                tracing::warn!(%space, %repo, attempts, %server, %reason, "write notice unanswered");
                (Some(server), attempts, now + wait.min(MAX_REST))
            }
            Err(Undelivered::Failed(reason)) => {
                tracing::warn!(%space, %repo, attempts, %reason, "write notice not delivered");
                (None, attempts, now + wait.min(MAX_RETRY))
            }
            Err(Undelivered::Resting { server }) => (Some(server), kept.attempts, now),
        };
        let left = KeptNotice {
            waits_on,
            attempts,
            ..kept.clone()
        };
        if left == kept {
            return Ok(());
        }
        leave(self.db(), left, next_attempt_at).await
    }

    async fn attempt(&self, kept: &KeptNotice, now: DateTime<Utc>) -> Result<(), Undelivered> {
        let notice = &kept.notice;
        if now >= kept.give_up_at {
            return Err(Undelivered::Dropped("72 hours old".to_string()));
        }
        assert_repo_availability(&notice.repo, false, &self.accounts)
            .await
            .map_err(|error| match error.downcast_ref() {
                Some(RepoUnavailable::NotFound(_)) => Undelivered::Dropped(error.to_string()),
                _ => error.into(),
            })?;
        if self.hosted_here(&notice.space.authority).await? {
            self.take(notice, now).await
        } else {
            self.send(notice, kept.attempts > 0, now).await
        }
    }

    /// Handle `notice` as the host of its space, asking the app that manages
    /// the space if it has one.
    async fn take(&self, notice: &WriteNotice, now: DateTime<Utc>) -> Result<(), Undelivered> {
        let hosted = match self.hosted_space(&notice.space).await {
            Ok(hosted) => hosted,
            Err(error) => return taken(Err(error)),
        };
        let Some(app) = app_to_ask(&hosted.0.policy, notice) else {
            return taken(self.record(hosted, notice).await);
        };
        let request = async {
            match self.record(hosted, notice).await {
                Err(error @ ApiError::UpstreamResponse(..)) => Err(error.to_string()),
                outcome => Ok(outcome),
            }
        };
        taken(self.resting.ask(&app, now, request).await?)
    }

    /// Send `notice` to the host the authority's DID document names. A first
    /// attempt goes by the document held here; a retry, or a refusal, reads
    /// it again, as the authority may have moved.
    async fn send(
        &self,
        notice: &WriteNotice,
        again: bool,
        now: DateTime<Utc>,
    ) -> Result<(), Undelivered> {
        let authority = &notice.space.authority;
        let keypair = self.stores.keypair(&notice.repo).await?;
        let mut refused: Option<(String, u16)> = None;
        for fresh in [again, true] {
            let Some(host) = self.host_of(authority, fresh).await? else {
                return Err(Undelivered::Failed(format!("{authority} names no host")));
            };
            if matches!(&refused, Some((tried, _)) if *tried == host) {
                break;
            }
            let request = async {
                match post_write_notice(&keypair, notice, authority, &host).await? {
                    status @ (429 | 502..=504) => Err(format!("answered {status}")),
                    status => Ok(status),
                }
            };
            match self.resting.ask(&host, now, request).await? {
                200..=299 => return Ok(()),
                status if is_transient(status) => {
                    return Err(Undelivered::Failed(format!("{host} answered {status}")))
                }
                status => refused = Some((host, status)),
            }
        }
        Err(Undelivered::Dropped(format!("refused: {refused:?}")))
    }

    async fn hosted_space(&self, space: &SpaceId) -> Result<HostedSpace, ApiError> {
        local_space_def(
            <&State<_>>::from(&self.stores),
            <&State<_>>::from(&self.blobstores),
            space,
        )
        .await
    }

    /// Whether `did` is an active account with its store here.
    async fn active_here(&self, did: &str) -> bool {
        matches!(self.stores.exists(did).await, Ok(true))
            && assert_repo_availability(did, false, &self.accounts)
                .await
                .is_ok()
    }

    /// Whether `authority`'s spaces are hosted here: its store is here, and
    /// its account is active or its DID document still names this host. An
    /// account that moved to another host leaves its store here, deactivated;
    /// its spaces are the new host's then. A document that names no host does
    /// not show a move.
    async fn hosted_here(&self, authority: &str) -> Result<bool> {
        if !self.stores.exists(authority).await? {
            return Ok(false);
        }
        if self.active_here(authority).await {
            return Ok(true);
        }
        let host = self.host_of(authority, true).await?;
        Ok(host.is_none_or(|endpoint| {
            endpoint.trim_end_matches('/') == self.public_url.trim_end_matches('/')
        }))
    }

    /// The endpoint of the space host `authority`'s DID document names: its
    /// `#atproto_pds`, or else its `#atproto_space_host` (spec §Space
    /// authority). `fresh` reads the document past the cache.
    async fn host_of(&self, authority: &str, fresh: bool) -> Result<Option<String>> {
        let doc = self
            .resolver
            .ensure_resolve(&authority.to_string(), Some(fresh))
            .await?;
        Ok(["atproto_pds", "atproto_space_host"]
            .iter()
            .find_map(|fragment| service_endpoint_from_doc(&doc, fragment).ok()))
    }
}

/// What a space hosted here made of a notice ([`WriteNotices::record`]).
fn taken(outcome: Result<bool, ApiError>) -> Result<(), Undelivered> {
    match outcome {
        Ok(true) => Ok(()),
        Ok(false) => Err(Undelivered::Dropped(
            "the space's policy does not let it write".to_string(),
        )),
        Err(error @ ApiError::BadRequest(..)) => Err(Undelivered::Dropped(error.to_string())),
        Err(error) => Err(Undelivered::Failed(error.to_string())),
    }
}

/// The app that has to be asked whether `notice`'s repo may write, by DID.
/// The authority may always write to its own space.
fn app_to_ask(policy: &SpacePolicy, notice: &WriteNotice) -> Option<String> {
    match policy {
        SpacePolicy::Managedspace(managed) if notice.repo != notice.space.authority => {
            let (did, _) = split_service_id(&managed.managing_app).ok()?;
            Some(did.to_string())
        }
        _ => None,
    }
}

/// Run a pass every `interval`, for the life of the process.
pub fn spawn_passes(notices: WriteNotices, interval: Duration) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let _ = notices
                .deliver_due(Utc::now())
                .await
                .inspect_err(warn_pass_failed);
        }
    });
}

/// Created by the first notice rather than at startup, as the syncer outbox's
/// table is, so a host serving a reference PDS's data leaves its schema alone
/// until a notice is kept. Times are in milliseconds.
const TABLE: &str = "rsky_space_write_notice";
const CREATE_TABLE: &str = "\
    CREATE TABLE IF NOT EXISTS rsky_space_write_notice (\
        repo TEXT NOT NULL, \
        space TEXT NOT NULL, \
        repo_rev TEXT NOT NULL, \
        data BLOB, \
        waits_on TEXT, \
        attempts INTEGER NOT NULL, \
        next_attempt_at INTEGER NOT NULL, \
        give_up_at INTEGER NOT NULL, \
        PRIMARY KEY (repo, space)\
    )";

/// Keep a new notice until `next_attempt_at`. It takes the place of an
/// earlier revision's, and starts over.
async fn keep(db: &Db, kept: &KeptNotice, next_attempt_at: DateTime<Utc>) -> Result<()> {
    let KeptNotice {
        notice,
        waits_on,
        attempts,
        give_up_at,
    } = kept.clone();
    db.tx(move |tx| {
        tx.execute(CREATE_TABLE, [])?;
        tx.execute(
            "INSERT INTO rsky_space_write_notice \
             (repo, space, repo_rev, data, waits_on, attempts, next_attempt_at, give_up_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (repo, space) DO UPDATE SET \
             repo_rev = excluded.repo_rev, data = excluded.data, \
             waits_on = excluded.waits_on, attempts = excluded.attempts, \
             next_attempt_at = excluded.next_attempt_at, give_up_at = excluded.give_up_at \
             WHERE excluded.repo_rev > rsky_space_write_notice.repo_rev",
            params![
                notice.repo,
                notice.space.uri(),
                notice.repo_rev,
                notice.data,
                waits_on,
                attempts,
                next_attempt_at.timestamp_millis(),
                give_up_at.timestamp_millis()
            ],
        )?;
        Ok(())
    })
    .await
}

/// The notices due at `now`, the longest due first: none that waits on a
/// server in `resting`, unless it is too old to keep.
async fn due(db: &Db, resting: Vec<String>, now: DateTime<Utc>) -> Result<Vec<KeptNotice>> {
    let resting = serde_json::to_string(&resting)?;
    db.run(move |conn| {
        if !local_table_exists(conn, TABLE)? {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT space, repo, repo_rev, data, waits_on, attempts, give_up_at \
             FROM rsky_space_write_notice \
             WHERE give_up_at <= ?1 OR (next_attempt_at <= ?1 AND \
                 (waits_on IS NULL OR waits_on NOT IN (SELECT value FROM json_each(?2)))) \
             ORDER BY next_attempt_at LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![now.timestamp_millis(), resting, BATCH])?;
        let mut due = Vec::new();
        while let Some(row) = rows.next()? {
            due.push(KeptNotice {
                notice: WriteNotice {
                    space: SpaceId::parse(&row.get::<_, String>(0)?)?,
                    repo: row.get(1)?,
                    repo_rev: row.get(2)?,
                    data: row.get(3)?,
                },
                waits_on: row.get(4)?,
                attempts: row.get(5)?,
                give_up_at: DateTime::from_timestamp_millis(row.get(6)?).unwrap_or_default(),
            });
        }
        Ok(due)
    })
    .await
}

/// Drop `notice`, and any for an earlier revision. A later one stays.
async fn settle(db: &Db, notice: WriteNotice) -> Result<()> {
    change(db, move |tx| {
        tx.execute(
            "DELETE FROM rsky_space_write_notice \
             WHERE repo = ?1 AND space = ?2 AND repo_rev <= ?3",
            params![notice.repo, notice.space.uri(), notice.repo_rev],
        )
    })
    .await
}

/// Leave `kept` until `next_attempt_at`.
async fn leave(db: &Db, kept: KeptNotice, next_attempt_at: DateTime<Utc>) -> Result<()> {
    change(db, move |tx| {
        let KeptNotice {
            notice,
            waits_on,
            attempts,
            ..
        } = &kept;
        tx.execute(
            "UPDATE rsky_space_write_notice \
             SET waits_on = ?4, attempts = ?5, next_attempt_at = ?6 \
             WHERE repo = ?1 AND space = ?2 AND repo_rev = ?3",
            params![
                notice.repo,
                notice.space.uri(),
                notice.repo_rev,
                waits_on,
                attempts,
                next_attempt_at.timestamp_millis()
            ],
        )
    })
    .await
}

/// Run one statement on the table. There is none when keeping the notice
/// failed.
async fn change<F>(db: &Db, statement: F) -> Result<()>
where
    F: Fn(&Transaction) -> rusqlite::Result<usize> + Send + 'static,
{
    db.tx(move |tx| {
        if local_table_exists(tx, TABLE)? {
            statement(tx)?;
        }
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_lexicon::com::atproto::{managedspace, memberspace};

    const HOST: &str = "https://host.test";
    const AUTHORITY: &str = "did:plc:authority";
    const WRITER: &str = "did:plc:writer";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    /// Ask `HOST` at `now`: it answers, or it does not.
    async fn ask(resting: &Resting, now: i64, answers: bool) -> Result<(), &'static str> {
        let answer = answers.then_some(()).ok_or_else(|| "timed out".to_string());
        let asked = resting.ask(HOST, at(now), async { answer }).await;
        asked.map_err(|undelivered| undelivered.label())
    }

    #[tokio::test]
    async fn a_server_is_left_alone_longer_each_time_it_does_not_answer() {
        let resting = Resting::default();
        let mut now = 0;
        for rest in [5, 10, 20, 40, 80, 160, 320, 600, 600] {
            assert_eq!(ask(&resting, now, false).await, Err("unanswered"));
            assert_eq!(resting.at(at(now + rest - 1)), [HOST]);
            assert_eq!(
                ask(&resting, now + rest - 1, true).await,
                Err("resting"),
                "asked again before {rest} seconds had passed"
            );
            now += rest;
            assert!(resting.at(at(now)).is_empty(), "still resting at {rest}");
        }
        // Once it answers, it starts over.
        assert_eq!(ask(&resting, now, true).await, Ok(()));
        assert_eq!(ask(&resting, now, false).await, Err("unanswered"));
        assert!(resting.at(at(now + 5)).is_empty());
    }

    #[tokio::test]
    async fn requests_that_fail_at_the_same_time_count_once() {
        let resting = Resting::default();
        let request = || async {
            let failure = async {
                tokio::task::yield_now().await;
                Err::<(), _>("timed out".to_string())
            };
            resting.ask(HOST, at(0), failure).await.unwrap_err().label()
        };
        assert_eq!(
            tokio::join!(request(), request()),
            ("unanswered", "unanswered")
        );
        assert!(resting.at(at(5)).is_empty());
    }

    #[tokio::test]
    async fn a_server_no_notice_waits_on_any_more_is_forgotten() {
        let resting = Resting::default();
        assert_eq!(ask(&resting, 0, false).await, Err("unanswered"));
        resting.forget_old(at(5 + 599));
        assert_eq!(resting.rests().len(), 1);
        resting.forget_old(at(5 + 600));
        assert!(resting.rests().is_empty());
    }

    fn space() -> SpaceId {
        SpaceId::new(AUTHORITY, "com.example.forum", "main")
    }

    fn kept(repo_rev: &str) -> KeptNotice {
        KeptNotice {
            notice: WriteNotice {
                space: space(),
                repo: WRITER.to_string(),
                repo_rev: repo_rev.to_string(),
                data: Some(vec![7; 32]),
            },
            waits_on: None,
            attempts: 0,
            give_up_at: at(1000),
        }
    }

    async fn kept_revisions(db: &Db, resting: &[&str], now: i64) -> Vec<String> {
        let resting = resting.iter().map(ToString::to_string).collect();
        let due = due(db, resting, at(now)).await.unwrap();
        due.into_iter().map(|kept| kept.notice.repo_rev).collect()
    }

    /// What became of an attempt says nothing of a later revision kept while
    /// it was made.
    #[tokio::test]
    async fn a_later_revision_takes_an_earlier_ones_place() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("account.sqlite")).unwrap();
        let second = kept("3k2");
        keep(&db, &second, at(0)).await.unwrap();
        keep(&db, &kept("3k1"), at(0)).await.unwrap();
        let tried = KeptNotice {
            waits_on: Some(HOST.to_string()),
            attempts: 3,
            ..second.clone()
        };
        leave(&db, tried.clone(), at(10)).await.unwrap();
        assert_eq!(due(&db, vec![], at(9)).await.unwrap(), []);
        assert_eq!(due(&db, vec![], at(10)).await.unwrap(), [tried.clone()]);

        let third = kept("3k3");
        keep(&db, &third, at(0)).await.unwrap();
        leave(&db, tried, at(20)).await.unwrap();
        settle(&db, second.notice).await.unwrap();
        assert_eq!(due(&db, vec![], at(0)).await.unwrap(), [third.clone()]);

        settle(&db, third.notice).await.unwrap();
        assert_eq!(due(&db, vec![], at(0)).await.unwrap(), []);
    }

    /// A notice is not due while the server it waits on rests, until it is
    /// too old to keep.
    #[tokio::test]
    async fn a_notice_is_due_once_the_server_it_waits_on_has_rested() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("account.sqlite")).unwrap();
        let mut waiting = kept("3k1");
        waiting.waits_on = Some(HOST.to_string());
        keep(&db, &waiting, at(5)).await.unwrap();
        let mut other = kept("3k2");
        other.notice.repo = "did:plc:other".to_string();
        keep(&db, &other, at(3)).await.unwrap();

        assert_eq!(kept_revisions(&db, &[HOST], 5).await, ["3k2"]);
        assert_eq!(kept_revisions(&db, &[], 5).await, ["3k2", "3k1"]);
        assert_eq!(kept_revisions(&db, &[HOST], 1000).await, ["3k2", "3k1"]);
    }

    #[test]
    fn only_a_managed_spaces_app_is_asked_and_not_about_the_authority() {
        let managed_by = |app: &str| {
            SpacePolicy::Managedspace(managedspace::Policy {
                managing_app: app.to_string(),
                publish_policy: None,
            })
        };
        let by_writer = kept("3k1").notice;
        let by_authority = WriteNotice {
            repo: AUTHORITY.to_string(),
            ..by_writer.clone()
        };
        let app = managed_by("did:web:app.test#managing_app");
        assert_eq!(
            app_to_ask(&app, &by_writer).as_deref(),
            Some("did:web:app.test")
        );
        assert_eq!(app_to_ask(&app, &by_authority), None);
        assert_eq!(app_to_ask(&managed_by("app.test"), &by_writer), None);
        let members = SpacePolicy::Memberspace(memberspace::Policy::default());
        assert_eq!(app_to_ask(&members, &by_writer), None);
    }

    #[test]
    fn a_notice_this_host_failed_to_take_is_not_dropped() {
        let outcome = |taken: Result<(), Undelivered>| taken.map_err(|u| u.label());
        assert_eq!(outcome(taken(Ok(true))), Ok(()));
        assert_eq!(outcome(taken(Ok(false))), Err("dropped"));
        let gone = ApiError::BadRequest("SpaceNotFound".to_string(), String::new());
        assert_eq!(outcome(taken(Err(gone))), Err("dropped"));
        assert_eq!(outcome(taken(Err(ApiError::RuntimeError))), Err("failed"));
    }
}
