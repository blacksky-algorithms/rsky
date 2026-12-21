//! A service that syncs many spaces and tells other services what changed.

pub mod accounts;
pub mod config;
pub mod db;
pub mod deliver;
pub mod identity;
pub mod import;
pub mod metrics;
pub mod outbox;
pub mod relay;
pub mod server;
pub mod source;
pub mod store;
pub mod stream;

use crate::driver::{FailureAction, FailurePolicy, FailureState};
use crate::error::DaemonError;
use crate::host::config::HostConfig;
use crate::host::db::{Db, Wake};
use crate::host::deliver::Destination;
use crate::host::identity::ServiceIdentity;
use crate::host::metrics::HostMetrics;
use crate::host::outbox::{Projector, HOUR_SECS};
use crate::host::source::{Binding, SpaceSource, Stage, Tools, ACTIVE, DELETING, REGISTERED};
use crate::host::store::SpaceHandle;
use crate::host::stream::log::{self, Cause, Log, DELETED};
use crate::identity::{IdentityResolver, RskyIdentityResolver};
use crate::store::sqlite::db_err;
use crate::sync::{SpaceSyncer, SweepReport, SyncerResources, DEFAULT_MAX_BLOB_BYTES};
use crate::types::{Clock, Did, NotifyConfig, SpaceSyncerConfig};
use bytes::Bytes;
use lexicon_cid::Cid;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_space::SpaceId;
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// How long a space stays in use after a notice or a change. Only then is its
/// registration renewed: one that lapses is told of by the authority once the
/// space changes.
pub(crate) const HOT_SECS: i64 = 1800;
/// When a space is taken up again whose sync never ended.
const LEASE_SECS: i64 = 900;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_WAIT: Duration = Duration::from_secs(1);
const ACCOUNTS_WAIT: Duration = Duration::from_secs(60);
/// Blob fetches allowed per PDS at once, so one slow PDS cannot use them all.
const BLOBS_PER_HOST: usize = 2;

const STATIC: i64 = 1;
const LISTED: i64 = 2;

type Syncer = SpaceSyncer<SpaceHandle>;

pub struct Host {
    config: HostConfig,
    db: Db,
    clock: Arc<dyn Clock>,
    http: reqwest::Client,
    identity: Arc<ServiceIdentity>,
    source: Arc<dyn SpaceSource>,
    notify_secret: Vec<u8>,
    resources: SyncerResources,
    resolver: Arc<RskyIdentityResolver>,
    metrics: Arc<HostMetrics>,
    destinations: Vec<Arc<Destination>>,
    /// Whether the database keeps the stream, whether or not it is served.
    keeps_stream: bool,
    /// The syncers of the spaces in use, with their credentials.
    live: Mutex<HashMap<i64, Arc<Syncer>>>,
    /// Limits how many blobs are in memory at once. A permit is held until
    /// its blob is sent.
    blob_room: Arc<Semaphore>,
    /// Blob fetches in progress, per PDS.
    blob_turns: Mutex<HashMap<String, usize>>,
    running: Mutex<HashSet<i64>>,
    /// Whether the spaces were listed since the start.
    listed: AtomicBool,
    due: Notify,
    /// Notified when a relay event names an account the daemon holds.
    doubted: Notify,
    rediscover: Arc<Notify>,
    written: Arc<Notify>,
}

/// The outcome of a blob request.
pub(crate) enum Blob {
    Found(Bytes),
    Missing,
    Busy,
}

/// A space taken up to be synced.
struct Job {
    id: i64,
    space: SpaceId,
    generation: i64,
    life: i64,
    wake: Wake,
    lease: i64,
    hot_until: i64,
    failures: (u32, u32),
    unacknowledged: bool,
}

/// Marks a space as being synced until dropped.
struct Running<'a>(&'a Mutex<HashSet<i64>>, i64);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        lock(self.0).remove(&self.1);
    }
}

/// One blob fetch in progress at a PDS, counted until it is dropped.
struct Turn<'a>(&'a Mutex<HashMap<String, usize>>, String);

impl<'a> Turn<'a> {
    fn take(turns: &'a Mutex<HashMap<String, usize>>, host: String) -> Option<Self> {
        let mut taken = lock(turns);
        if taken.get(&host) == Some(&BLOBS_PER_HOST) {
            return None;
        }
        *taken.entry(host.clone()).or_default() += 1;
        Some(Self(turns, host))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut taken = lock(self.0);
        let left = taken.get(&self.1).map_or(0, |held| held - 1);
        if left == 0 {
            taken.remove(&self.1);
        } else {
            taken.insert(self.1.clone(), left);
        }
    }
}

/// A blob with its permit, which is released once the blob is sent.
struct Kept {
    blob: Bytes,
    _room: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Kept {
    fn as_ref(&self) -> &[u8] {
        &self.blob
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Host {
    pub async fn open(config: HostConfig, clock: Arc<dyn Clock>) -> Result<Arc<Self>, DaemonError> {
        let identity = Arc::new(ServiceIdentity::new(
            &config.service_did,
            &config.signing_key,
        )?);
        let policy = if config.permissive_network {
            NetworkPolicy::PERMISSIVE
        } else {
            NetworkPolicy::PUBLIC
        };
        let metrics = Arc::new(HostMetrics::default());
        let resolver = Arc::new(RskyIdentityResolver::with_clock(
            config.plc_url.clone(),
            policy,
            clock.clone(),
        ));
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(2)),
            // Sized like `blob_room`, so a fetch that was let in never waits
            // here.
            blob_transfer_limiter: Arc::new(Semaphore::new(config.blobs_at_once.into())),
            safe_http: SafeClient::new(policy, HTTP_TIMEOUT)?,
            resolver: resolver.clone(),
            metrics: metrics.clone(),
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| DaemonError::Store(error.to_string()))?;
        let rediscover = Arc::new(Notify::new());
        let tools = Tools {
            http: http.clone(),
            identity: identity.clone(),
            clock: clock.clone(),
            rediscover: rediscover.clone(),
        };
        let source = source::open(&config, tools)?;
        let mut destinations = Vec::new();
        for (projector, url, audience) in [
            (Projector::Feeds, &config.feeds_url, &config.feeds_did),
            (Projector::AppView, &config.appview_url, &config.appview_did),
        ] {
            let Some(url) = url else { continue };
            if audience.is_empty() {
                let name = projector.name();
                return Err(DaemonError::Identity(format!(
                    "{name} has a URL but no DID"
                )));
            }
            destinations.push(Arc::new(Destination::new(projector, url, audience)));
        }

        if let Some(bind) = config.stream_bind {
            if !stream::is_private(bind.ip()) {
                let message = format!("the stream may not be served on {bind}");
                return Err(DaemonError::Identity(message));
            }
            if config.stream_subscribers.is_empty() {
                let message = "the stream has an address but no subscribers";
                return Err(DaemonError::Identity(message.into()));
            }
            if config.relay_urls.is_empty() {
                let message = "the stream has an address but no relay to hear of accounts on";
                return Err(DaemonError::Identity(message.into()));
            }
        }

        let db = Db::open(&config.db_path)?;
        if let Some(index) = config.index_db_path.clone().filter(|path| path.exists()) {
            let named = db.write(move |tx| import::import(tx, &index)).await?;
            tracing::info!(named, "read the earlier index");
        }
        if config.stream_bind.is_some() {
            let now = clock.now();
            let filled = db.write(move |tx| Log::create(tx, now)).await?;
            tracing::info!(filled, "the stream is kept");
        }
        let time = clock.now();
        let now = time.timestamp();
        let fixed = config.space.as_deref().map(SpaceId::parse).transpose()?;
        db.write(move |tx| {
            tx.execute("UPDATE spaces SET sources = sources & ~?1", [STATIC])
                .map_err(db_err)?;
            if let Some(space) = fixed {
                tx.execute(
                    "INSERT INTO spaces (space, sources, due_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (space) DO UPDATE SET sources = sources | ?2,
                     status = 'wanted', absent_since = NULL, due_at = ?3",
                    params![space.space_ref(), STATIC, now],
                )
                .map_err(db_err)?;
            }
            // Notices were missed while the daemon was down.
            tx.execute("UPDATE spaces SET due_at = ?1 WHERE hot_until > ?1", [now])
                .map_err(db_err)?;
            if let Some(log) = Log::of(tx, time)? {
                let wanted = "SELECT space FROM spaces WHERE status = 'wanted'";
                for space in rows(tx, wanted, |row| row.get::<_, String>(0))? {
                    log.author(&SpaceId::parse(&space)?.authority)?;
                }
            }
            Ok(())
        })
        .await?;
        let keeps_stream = db.read(move |tx| Ok(Log::of(tx, time)?.is_some())).await?;

        Ok(Arc::new(Self {
            notify_secret: match &config.notify_secret {
                Some(secret) => secret.clone().into_bytes(),
                None => identity.notify_secret(),
            },
            listed: AtomicBool::new(config.spaces_url.is_none()),
            blob_room: Arc::new(Semaphore::new(config.blobs_at_once.into())),
            config,
            db,
            clock,
            http,
            identity,
            source,
            resources,
            resolver,
            metrics,
            destinations,
            keeps_stream,
            live: Mutex::default(),
            blob_turns: Mutex::default(),
            running: Mutex::default(),
            due: Notify::new(),
            doubted: Notify::new(),
            rediscover,
            written: Arc::new(Notify::new()),
        }))
    }

    pub(crate) fn now(&self) -> i64 {
        self.clock.now().timestamp()
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.listed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn destinations(&self) -> &[Arc<Destination>] {
        &self.destinations
    }

    fn projectors(&self) -> Arc<[Projector]> {
        self.destinations.iter().map(|to| to.projector).collect()
    }

    /// Run until `stop`, then finish what is under way.
    pub async fn run(self: &Arc<Self>, stop: CancellationToken) {
        let mut loops = JoinSet::new();
        let (host, stopped) = (self.clone(), stop.clone());
        loops.spawn(async move { host.keep_listing(stopped).await });
        let (host, stopped) = (self.clone(), stop.clone());
        loops.spawn(async move { host.keep_syncing(stopped).await });
        if self.keeps_stream {
            let (host, stopped) = (self.clone(), stop.clone());
            loops.spawn(async move { host.keep_checking_accounts(stopped).await });
            let relays: BTreeSet<_> = self.config.relay_urls.iter().cloned().collect();
            if relays.is_empty() {
                tracing::warn!("no relay is named, so no account is known to be deleted");
            }
            for relay in relays {
                let (host, stopped) = (self.clone(), stop.clone());
                loops.spawn(async move { host.keep_hearing(relay, stopped).await });
            }
        }
        for destination in &self.destinations {
            let (host, to, stopped) = (self.clone(), destination.clone(), stop.clone());
            loops.spawn(async move { host.keep_delivering(&to, stopped).await });
        }
        while loops.join_next().await.is_some() {
            stop.cancel();
        }
    }

    async fn keep_listing(&self, stop: CancellationToken) {
        let interval = Duration::from_secs(self.config.sweep_interval_secs.unsigned_abs());
        while !stop.is_cancelled() {
            if let Err(error) = self.discover().await {
                tracing::error!(%error, "could not list the spaces");
            }
            tokio::select! {
                () = stop.cancelled() => {}
                () = self.rediscover.notified() => tokio::time::sleep(IDLE_WAIT).await,
                () = tokio::time::sleep(interval) => {}
            }
        }
    }

    async fn keep_syncing(self: Arc<Self>, stop: CancellationToken) {
        let mut jobs = JoinSet::new();
        while !stop.is_cancelled() {
            let free = usize::from(self.config.workers).saturating_sub(jobs.len());
            match self.take_due(free).await {
                Ok(taken) => {
                    for job in taken {
                        let host = self.clone();
                        jobs.spawn(async move { host.sync(job).await });
                    }
                }
                Err(error) => tracing::error!(%error, "could not read which spaces are due"),
            }
            tokio::select! {
                () = stop.cancelled() => {}
                Some(_) = jobs.join_next() => {}
                () = self.due.notified(), if free > 0 => {}
                () = tokio::time::sleep(IDLE_WAIT) => {}
            }
        }
        while jobs.join_next().await.is_some() {}
    }

    async fn keep_checking_accounts(self: Arc<Self>, stop: CancellationToken) {
        while !stop.is_cancelled() {
            let wait = match self.check_accounts().await {
                Ok(0) => ACCOUNTS_WAIT,
                Ok(_) => IDLE_WAIT,
                Err(error) => {
                    tracing::error!(%error, "could not check the accounts");
                    ACCOUNTS_WAIT
                }
            };
            tokio::select! {
                () = stop.cancelled() => {}
                () = self.doubted.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn keep_delivering(&self, to: &Destination, stop: CancellationToken) {
        let pace = Duration::from_millis(self.config.request_interval_ms);
        while !stop.is_cancelled() {
            let written = self.written.notified();
            let wait = match self.deliver(to).await {
                Ok(true) => {
                    tokio::time::sleep(pace).await;
                    continue;
                }
                Ok(false) => IDLE_WAIT,
                Err(error) => {
                    tracing::error!(%error, destination = to.projector.name(), "could not deliver");
                    IDLE_WAIT
                }
            };
            tokio::select! {
                () = stop.cancelled() => {}
                () = written => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// List the spaces from the source and start syncing the new ones. If the
    /// source can end spaces, also stop syncing those it withdrew.
    /// A listing that fails changes nothing.
    pub async fn discover(&self) -> Result<(), DaemonError> {
        let listing = self.source.list().await;
        self.metrics.discovery(listing.is_ok());
        let Some(listing) = listing? else {
            return Ok(());
        };
        let (now, grace) = (self.now(), self.config.absent_grace_secs);
        let (ends_spaces, time) = (self.source.ends_spaces(), self.clock.now());
        let (gone, owed) = self
            .db
            .write(move |tx| {
                let log = Log::of(tx, time)?;
                for binding in &listing {
                    take_binding(tx, log, binding, now)?;
                }
                let listed: HashSet<String> = listing
                    .iter()
                    .map(|binding| binding.space.space_ref())
                    .collect();
                let held: Vec<(i64, String, Option<i64>)> = rows(
                    tx,
                    "SELECT id, space, absent_since FROM spaces
                     WHERE sources & 1 = 0 AND status = 'wanted'",
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                let mut gone = Vec::new();
                for (id, space, absent_since) in held {
                    match absent_since {
                        _ if !ends_spaces || listed.contains(&space) => {}
                        Some(since) if now - since > grace => {
                            tracing::warn!(space, "deleting the copy of a space no longer listed");
                            db::purge(tx, log, id, Cause::Catalogue)?;
                            gone.push(id);
                        }
                        _ => {
                            tx.execute(
                                "UPDATE spaces SET absent_since = COALESCE(absent_since, ?2)
                                 WHERE id = ?1",
                                params![id, now],
                            )
                            .map_err(db_err)?;
                        }
                    }
                }
                let owed: Vec<(i64, String, i64, bool)> = rows(
                    tx,
                    &format!(
                        "SELECT id, space, generation, acorn_state = '{DELETING}' FROM spaces
                         WHERE absent_since IS NULL AND (acorn_state = '{DELETING}'
                         OR (acorn_state = '{REGISTERED}' AND last_synced_at IS NOT NULL))"
                    ),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?;
                gone.extend(
                    owed.iter()
                        .filter(|(.., is_deleting)| *is_deleting)
                        .map(|(id, ..)| id),
                );
                Ok((gone, owed))
            })
            .await?;
        self.listed.store(true, Ordering::Release);
        self.due.notify_one();
        self.written.notify_waiters();
        lock(&self.live).retain(|id, _| !gone.contains(id));
        for (id, space, generation, is_deleting) in owed {
            let stage = if is_deleting {
                Stage::Deleted
            } else {
                Stage::Observed
            };
            let space = SpaceId::parse(&space)?;
            self.report(stage, id, &space, generation).await;
        }
        Ok(())
    }

    /// Acknowledge a stage of a space's life. It is acknowledged again each
    /// time the spaces are listed, until it has moved on.
    async fn report(&self, stage: Stage, id: i64, space: &SpaceId, generation: i64) {
        let noted = match self.source.acknowledge(stage, space, generation).await {
            Ok(()) => {
                self.db
                    .write(move |tx| {
                        tx.execute(
                            "UPDATE spaces SET acorn_state = ?3
                             WHERE id = ?1 AND generation = ?2 AND acorn_state = ?4",
                            params![id, generation, ACTIVE, REGISTERED],
                        )
                        .map_err(db_err)?;
                        Ok(())
                    })
                    .await
            }
            Err(error) => Err(error),
        };
        match noted {
            Ok(()) => {
                tracing::info!(space = %space.space_ref(), generation, ?stage, "acknowledged")
            }
            Err(error) => {
                tracing::warn!(space = %space.space_ref(), generation, ?stage, %error, "not acknowledged");
            }
        }
    }

    /// Sync every space that is due, and wait for them.
    pub async fn sync_due(self: &Arc<Self>) -> Result<usize, DaemonError> {
        let taken = self.take_due(usize::from(self.config.workers)).await?;
        let count = taken.len();
        let mut jobs = JoinSet::new();
        for job in taken {
            let host = self.clone();
            jobs.spawn(async move { host.sync(job).await });
        }
        while jobs.join_next().await.is_some() {}
        Ok(count)
    }

    async fn take_due(&self, most: usize) -> Result<Vec<Job>, DaemonError> {
        let running = lock(&self.running).clone();
        let time = self.clock.now();
        let now = time.timestamp();
        let jobs = self
            .db
            .write(move |tx| {
                let log = Log::of(tx, time)?;
                let due: Vec<(Job, String)> = rows(
                    tx,
                    &format!(
                        "SELECT id, space, generation, wake, hot_until, transient_failures,
                         permanent_failures, acorn_state = '{REGISTERED}'
                         FROM spaces WHERE due_at <= {now} AND COALESCE(retry_at, 0) <= {now}
                         AND status = 'wanted' AND absent_since IS NULL AND sources != 0
                         ORDER BY due_at LIMIT {}",
                        most + running.len()
                    ),
                    |row| {
                        let job = Job {
                            id: row.get(0)?,
                            space: SpaceId::new("", "", ""),
                            generation: row.get(2)?,
                            life: 0,
                            wake: Wake::from_number(row.get(3)?),
                            lease: now + LEASE_SECS,
                            hot_until: row.get(4)?,
                            failures: (row.get(5)?, row.get(6)?),
                            unacknowledged: row.get::<_, Option<bool>>(7)?.unwrap_or(false),
                        };
                        Ok((job, row.get(1)?))
                    },
                )?;
                let mut jobs = Vec::new();
                for (mut job, space) in due {
                    if running.contains(&job.id) || jobs.len() == most {
                        continue;
                    }
                    job.space = SpaceId::parse(&space)?;
                    if let Some(log) = log {
                        job.life = log.life(job.id)?;
                    }
                    tx.execute(
                        "UPDATE spaces SET due_at = ?2 WHERE id = ?1",
                        params![job.id, job.lease],
                    )
                    .map_err(db_err)?;
                    jobs.push(job);
                }
                Ok(jobs)
            })
            .await?;
        lock(&self.running).extend(jobs.iter().map(|job| job.id));
        Ok(jobs)
    }

    async fn sync(&self, job: Job) {
        let _running = Running(&self.running, job.id);
        if job.wake == Wake::Deleted && self.keeps_stream {
            // The space may have been recreated since. Dropping its syncer
            // makes the next sync list all its writers again.
            lock(&self.live).remove(&job.id);
        }
        let syncer = self.syncer(job.id, &job.space, job.generation, job.life);
        let outcome = bring_up_to_date(&syncer, job.wake).await;
        if let Err(error) = self.finish(&job, &syncer, outcome).await {
            tracing::error!(space = %job.space.space_ref(), %error, "could not note a sync");
        }
    }

    /// Fetch a writer's blob in a synced space from the writer's PDS. The
    /// daemon stores none of it.
    pub(crate) async fn blob(
        &self,
        space: &SpaceId,
        repo: &Did,
        cid: &Cid,
    ) -> Result<Blob, DaemonError> {
        let Ok(room) = self.blob_room.clone().try_acquire_owned() else {
            return Ok(Blob::Busy);
        };
        let Some((id, generation, life)) = self.in_use(space).await? else {
            return Ok(Blob::Missing);
        };
        let host = self.resolver.resolve(repo, false).await?.pds_url;
        let Some(_turn) = Turn::take(&self.blob_turns, host.authority().to_string()) else {
            return Ok(Blob::Busy);
        };
        let syncer = self.syncer(id, space, generation, life);
        match syncer.fetch_blob_from(&host, repo, cid).await {
            Ok(blob) => Ok(Blob::Found(Bytes::from_owner(Kept { blob, _room: room }))),
            Err(DaemonError::BlobNotFound(_) | DaemonError::RepoNotFound) => Ok(Blob::Missing),
            Err(error) => Err(error),
        }
    }

    /// The id, generation and life of a space, if it is being synced.
    async fn in_use(&self, space: &SpaceId) -> Result<Option<(i64, i64, i64)>, DaemonError> {
        let (space, time) = (space.space_ref(), self.clock.now());
        self.db
            .read(move |tx| {
                let found: Option<(i64, i64)> = tx
                    .query_row(
                        "SELECT id, generation FROM spaces WHERE space = ?1
                         AND status = 'wanted' AND absent_since IS NULL AND sources != 0",
                        [space],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(db_err)?;
                let Some((id, generation)) = found else {
                    return Ok(None);
                };
                let life = match Log::of(tx, time)? {
                    Some(log) => log.life(id)?,
                    None => 0,
                };
                Ok(Some((id, generation, life)))
            })
            .await
    }

    fn syncer(&self, id: i64, space: &SpaceId, generation: i64, life: i64) -> Arc<Syncer> {
        let mut live = lock(&self.live);
        if let Some(syncer) = live.get(&id) {
            let store = syncer.store();
            if (store.generation, store.life) == (generation, life) {
                return syncer.clone();
            }
        }
        let mut config = SpaceSyncerConfig::new(space.clone());
        config.clock = self.clock.clone();
        if self.keeps_stream {
            config.confirms_empty = true;
            config.relist_after = Some(chrono::Duration::hours(self.config.cold_sweep_hours));
        }
        config.notify = self
            .config
            .notify_endpoint
            .clone()
            .map(|endpoint| NotifyConfig {
                endpoint,
                token: self.notify_token(space),
            });
        let handle = SpaceHandle {
            db: self.db.clone(),
            id,
            generation,
            life,
            space: space.clone(),
            projectors: self.projectors(),
            written: self.written.clone(),
            clock: self.clock.clone(),
            epochs: Arc::default(),
        };
        let syncer = Arc::new(SpaceSyncer::new(
            config,
            Arc::new(handle),
            self.source.auth_provider(generation),
            self.resources.clone(),
        ));
        live.insert(id, syncer.clone());
        syncer
    }

    /// Decide when the space is due next.
    async fn finish(
        &self,
        job: &Job,
        syncer: &Syncer,
        outcome: Result<SweepReport, DaemonError>,
    ) -> Result<(), DaemonError> {
        let now = self.now();
        let space = job.space.space_ref();
        let mut failures = FailureState::restore(FailurePolicy::default(), job.failures);
        let mut hot_until = job.hot_until;
        let mut is_kept = true;
        let (next, retry_at) = match &outcome {
            Ok(report) => {
                failures.record_success();
                if report.writers_synced + report.writers_removed > 0 {
                    hot_until = now + HOT_SECS;
                }
                let is_polled = self.config.notify_endpoint.is_none() || !syncer.is_registered();
                let soon = now + self.config.sweep_interval_secs;
                let next = if hot_until > now {
                    let renewal = syncer.cached_credential().await;
                    renewal.map_or(soon, |held| soon.min(held.renew_at() as i64))
                } else if is_polled || report.writers_failed > 0 {
                    soon
                } else {
                    is_kept = false;
                    now + self.config.cold_sweep_hours * HOUR_SECS
                };
                tracing::info!(space, ?report, "swept");
                (Some(next.max(now + 1)), None)
            }
            // The space was bound again or reopened meanwhile, and its next
            // sync is already due.
            Err(DaemonError::LeaseLost(_)) => return Ok(()),
            Err(error) => {
                self.resources.metrics.record_error(error.disposition());
                let action = failures.record_error(error.disposition(), self.clock.now());
                tracing::warn!(space, %error, ?action, "could not sync");
                match action {
                    FailureAction::Backoff { next_retry_at: at }
                    | FailureAction::Parked { next_probe_at: at } => {
                        (Some(at.timestamp()), Some(at.timestamp()))
                    }
                    FailureAction::Halt => {
                        is_kept = false;
                        (None, Some(now + HOUR_SECS))
                    }
                }
            }
        };
        if !is_kept {
            lock(&self.live).remove(&job.id);
        }
        let is_swept = outcome.is_ok();
        let (id, lease, generation) = (job.id, job.lease, job.generation);
        self.db
            .write(move |tx| {
                // A notice that came meanwhile has moved the due time.
                tx.execute(
                    "UPDATE spaces SET
                     wake = IIF(?3 AND due_at = ?2, 0, wake),
                     due_at = IIF(due_at = ?2, ?4, due_at),
                     retry_at = ?5, hot_until = MAX(hot_until, ?6),
                     transient_failures = ?7, permanent_failures = ?8
                     WHERE id = ?1 AND generation = ?9",
                    params![
                        id,
                        lease,
                        is_swept,
                        next,
                        retry_at,
                        hot_until,
                        failures.consecutive_transient(),
                        failures.consecutive_permanent(),
                        generation
                    ],
                )
                .map_err(db_err)?;
                Ok(())
            })
            .await?;
        if is_swept && job.unacknowledged {
            self.report(Stage::Observed, job.id, &job.space, job.generation)
                .await;
        }
        Ok(())
    }

    /// Bring the gauges up to date.
    pub(crate) async fn measure(&self) -> Result<(), DaemonError> {
        let time = self.clock.now();
        let (spaces, outbox, head) = self
            .db
            .read(move |tx| {
                let spaces: Vec<(String, i64)> = rows(
                    tx,
                    "SELECT CASE WHEN status = 'wanted' AND absent_since IS NOT NULL
                     THEN 'absent' WHEN transient_failures + permanent_failures > 0
                     THEN 'failing' ELSE status END AS state, COUNT(*)
                     FROM spaces GROUP BY state",
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let outbox: Vec<(String, String, i64)> = rows(
                    tx,
                    "SELECT projector, COALESCE(reason, 'due'), COUNT(*)
                     FROM outbox GROUP BY 1, 2",
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                let head = match Log::of(tx, time)? {
                    Some(_) => Some(log::next_seq(tx)? - 1),
                    None => None,
                };
                Ok((spaces, outbox, head))
            })
            .await?;
        if let Some(head) = head {
            self.metrics.stream.with_label_values(&["head"]).set(head);
        }
        self.metrics.spaces.reset();
        for (state, count) in spaces {
            self.metrics.spaces.with_label_values(&[&state]).set(count);
        }
        self.metrics.outbox.reset();
        for (destination, reason, count) in outbox {
            self.metrics
                .outbox
                .with_label_values(&[&destination, &reason])
                .set(count);
        }
        Ok(())
    }
}

async fn bring_up_to_date(syncer: &Syncer, wake: Wake) -> Result<SweepReport, DaemonError> {
    match wake {
        Wake::Deleted if syncer.confirm_deleted().await? => return Err(DaemonError::SpaceDeleted),
        Wake::Reauthorize => {
            syncer.authorize().await?;
        }
        Wake::Deleted | Wake::Sweep => {}
    }
    syncer.sweep().await
}

fn rows<T>(
    tx: &rusqlite::Transaction<'_>,
    query: &str,
    read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, DaemonError> {
    let mut statement = tx.prepare(query).map_err(db_err)?;
    let rows = statement.query_map([], read).map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Note what the listing says of one space.
fn take_binding(
    tx: &rusqlite::Transaction<'_>,
    log: Option<Log<'_>>,
    binding: &Binding,
    now: i64,
) -> Result<(), DaemonError> {
    let space = binding.space.space_ref();
    let known: Option<(i64, i64, i64, String, Option<i64>)> = tx
        .query_row(
            "SELECT id, generation, sources, status, retry_at FROM spaces WHERE space = ?1",
            [&space],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?;
    let id = match &known {
        Some((id, ..)) => *id,
        None => {
            tx.execute("INSERT INTO spaces (space) VALUES (?1)", [&space])
                .map_err(db_err)?;
            tx.last_insert_rowid()
        }
    };
    tx.execute(
        "UPDATE spaces SET sources = sources | ?2, acorn_state = ?3, absent_since = NULL
         WHERE id = ?1",
        params![id, LISTED, binding.state],
    )
    .map_err(db_err)?;
    if binding.state == DELETING {
        tx.execute(
            "UPDATE spaces SET generation = ?2 WHERE id = ?1",
            params![id, binding.generation],
        )
        .map_err(db_err)?;
        return db::purge(tx, log, id, Cause::Catalogue);
    }
    if let Some(log) = log {
        let owner = &binding.space.authority;
        if log.standing(owner)?.0 == DELETED {
            return Ok(());
        }
        log.author(owner)?;
    }
    let (is_rebound, is_first_listed, is_deleted, retry_at) = match known {
        Some((_, generation, sources, status, retry_at)) => (
            generation != binding.generation,
            sources & LISTED == 0,
            status != "wanted",
            retry_at.unwrap_or(0),
        ),
        None => (true, true, false, 0),
    };
    if is_rebound {
        // Nothing held is certain to be of the new binding's space.
        tx.execute(
            "UPDATE spaces SET generation = ?2, status = 'wanted', last_synced_at = NULL,
             space_rev = NULL, retry_at = NULL, transient_failures = 0,
             permanent_failures = 0 WHERE id = ?1",
            params![id, binding.generation],
        )
        .map_err(db_err)?;
        tx.execute("UPDATE repo_heads SET rev = NULL WHERE space_id = ?1", [id])
            .map_err(db_err)?;
    } else if is_deleted && retry_at <= now {
        tx.execute("UPDATE spaces SET status = 'wanted' WHERE id = ?1", [id])
            .map_err(db_err)?;
    } else if is_deleted || !is_first_listed {
        return Ok(());
    }
    db::wake(tx, id, Wake::Sweep, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_given_two_turns_and_is_forgotten_once_they_end() {
        let turns = Mutex::default();
        let take = |host: &str| Turn::take(&turns, host.to_string());
        let (first, second) = (take("slow.test"), take("slow.test"));
        assert!(first.is_some() && second.is_some());
        assert!(take("slow.test").is_none());
        let other = take("other.test");
        assert!(other.is_some());
        assert_eq!(lock(&turns).len(), 2);

        drop(first);
        assert_eq!(lock(&turns).get("slow.test"), Some(&1));
        let again = take("slow.test");
        assert!(again.is_some());
        assert!(take("slow.test").is_none());
        drop((second, again, other));
        assert!(lock(&turns).is_empty());
    }
}
