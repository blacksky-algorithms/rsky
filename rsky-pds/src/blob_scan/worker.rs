use super::client::{BlobScanRequest, ScanClientError, ScanVerdict};
use super::queue::ScanJob;
use super::BlobScans;
use crate::actor_store::blob::ScanRejection;
use crate::actor_store::blobstore::{BlobNotFoundError, BlobStore, BlobstoreFactory, ObjectKind};
use crate::actor_store::ActorStore;
use crate::metrics;
use anyhow::Result;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use lexicon_cid::Cid;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
pub const STOP_GRACE: Duration = Duration::from_secs(3);
const BATCH: usize = 64;
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
const CIRCUIT_BREAKER_PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// A blob the scanner can never answer for is given up on rather than
/// retried for ever; three days outlasts any scanner outage worth waiting
/// out.
const MAX_ATTEMPTS: u32 = 300;
const MAX_AGE: Duration = Duration::from_secs(72 * 60 * 60);

#[derive(Debug, Default)]
struct CircuitBreaker {
    consecutive_failures: u32,
    open_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BreakerState {
    Closed,
    HalfOpen,
    Open,
}

impl CircuitBreaker {
    fn poll(&self, now: DateTime<Utc>) -> BreakerState {
        match self.open_until {
            None => BreakerState::Closed,
            Some(until) if now < until => BreakerState::Open,
            Some(_) => BreakerState::HalfOpen,
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        if self.open_until.take().is_some() {
            tracing::info!("blob scanner answered again; scanning resumed");
        }
    }

    fn record_scanner_failure(&mut self, now: DateTime<Utc>) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD || self.open_until.is_some() {
            let paused_until = now + CIRCUIT_BREAKER_PROBE_INTERVAL;
            if self.open_until.replace(paused_until).is_none() {
                tracing::warn!(%paused_until, "blob scanner keeps failing; scanning paused");
            }
        }
    }
}

/// The scanner may ask for a longer wait than the backoff, never a shorter
/// one.
pub fn retry_delay(attempts: u32, retry_after: Option<Duration>) -> Duration {
    let backoff = FIRST_RETRY
        .saturating_mul(2u32.saturating_pow(attempts))
        .min(MAX_RETRY);
    backoff.max(retry_after.unwrap_or_default().min(MAX_RETRY_AFTER))
}

fn given_up(job: &ScanJob, now: DateTime<Utc>) -> bool {
    let age = DateTime::parse_from_rfc3339(&job.queued_at)
        .ok()
        .and_then(|queued| (now - queued.with_timezone(&Utc)).to_std().ok());
    job.attempts + 1 >= MAX_ATTEMPTS || age.is_some_and(|age| age >= MAX_AGE)
}

pub struct Scanner {
    pub scans: BlobScans,
    pub actor_store: ActorStore,
    pub blobstores: BlobstoreFactory,
    pub stop: CancellationToken,
    permits: Arc<Semaphore>,
    breaker: Mutex<CircuitBreaker>,
}

pub struct Running {
    stop: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Running {
    /// A scan still in flight after `grace` is abandoned; its job stays
    /// queued.
    pub async fn stop(&self, grace: Duration) -> bool {
        self.stop.cancel();
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut task) = task else {
            return true;
        };
        let stopped = tokio::time::timeout(grace, &mut task).await.is_ok();
        if !stopped {
            tracing::warn!(?grace, "blob scan worker did not stop in time");
            task.abort();
        }
        stopped
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

enum ScanFailure {
    Scanner(ScanClientError),
    Local(anyhow::Error),
}

impl Scanner {
    pub fn new(
        scans: BlobScans,
        actor_store: ActorStore,
        blobstores: BlobstoreFactory,
        max_concurrency: usize,
    ) -> Self {
        Scanner {
            scans,
            actor_store,
            blobstores,
            stop: CancellationToken::new(),
            permits: Arc::new(Semaphore::new(max_concurrency.max(1))),
            breaker: Mutex::new(CircuitBreaker::default()),
        }
    }

    pub fn spawn(self) -> Running {
        let stop = self.stop.clone();
        let task = tokio::spawn(Arc::new(self).run(SWEEP_INTERVAL));
        Running {
            stop,
            task: Mutex::new(Some(task)),
        }
    }

    async fn run(self: Arc<Self>, sweep: Duration) {
        loop {
            if let Err(error) = self.pass().await {
                tracing::error!(%error, "blob scan pass failed");
            }
            tokio::select! {
                _ = self.stop.cancelled() => return,
                _ = self.scans.wake.notified() => {}
                _ = tokio::time::sleep(sweep) => {}
            }
        }
    }

    pub async fn pass(self: &Arc<Self>) -> Result<usize> {
        self.pass_at(Utc::now).await
    }

    /// Scans every job that comes due while the pass runs and answers how
    /// many it attempted. The clock is read for each batch and each
    /// settlement, so a long pass never schedules from a stale time.
    pub async fn pass_at(
        self: &Arc<Self>,
        clock: impl Fn() -> DateTime<Utc> + Clone + Send + 'static,
    ) -> Result<usize> {
        let mut attempted = 0;
        let mut failure = None;
        while failure.is_none() && !self.stop.is_cancelled() {
            let now = clock();
            let breaker_state = self
                .breaker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .poll(now);
            let limit = match breaker_state {
                BreakerState::Open => {
                    if attempted == 0 {
                        let depth = self.scans.queue.depth().await?;
                        metrics::set_blob_scan_queue_depth(depth.pending, depth.failed);
                    }
                    break;
                }
                BreakerState::HalfOpen => 1,
                BreakerState::Closed => BATCH,
            };
            let jobs = self.scans.queue.due(now, limit).await?;
            if jobs.is_empty() {
                if attempted == 0 {
                    let depth = self.scans.queue.depth().await?;
                    metrics::set_blob_scan_queue_depth(depth.pending, depth.failed);
                }
                break;
            }
            let mut tasks = JoinSet::new();
            for job in jobs {
                let permit = tokio::select! {
                    _ = self.stop.cancelled() => break,
                    permit = self.permits.clone().acquire_owned() => permit?,
                };
                if self
                    .breaker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .poll(clock())
                    == BreakerState::Open
                {
                    drop(permit);
                    break;
                }
                let (scanner, clock) = (self.clone(), clock.clone());
                attempted += 1;
                tasks.spawn(async move {
                    let settled = scanner.process(job, clock).await;
                    drop(permit);
                    settled
                });
            }
            while let Some(settled) = tasks.join_next().await {
                if let Err(error) = settled
                    .map_err(anyhow::Error::from)
                    .and_then(|settled| settled)
                {
                    failure = Some(error);
                }
            }
            let depth = self.scans.queue.depth().await?;
            metrics::set_blob_scan_queue_depth(depth.pending, depth.failed);
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(attempted),
        }
    }

    /// An error means the row could not be settled, so the job is still due.
    async fn process(&self, job: ScanJob, clock: impl Fn() -> DateTime<Utc>) -> Result<()> {
        let queue = &self.scans.queue;
        let outcome = match self.scan(&job).await {
            Ok(outcome) => {
                if outcome != "gone" {
                    self.breaker
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .record_success();
                }
                queue.complete(&job).await?;
                outcome
            }
            Err(err) => {
                let now = clock();
                let client_err = match err {
                    ScanFailure::Scanner(client_err) => {
                        match &client_err {
                            ScanClientError::Transient {
                                rate_limited: false,
                                ..
                            } => {
                                self.breaker
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .record_scanner_failure(now);
                            }
                            ScanClientError::Transient {
                                rate_limited: true, ..
                            }
                            | ScanClientError::Permanent(_) => {}
                        }
                        client_err
                    }
                    ScanFailure::Local(error) => ScanClientError::Transient {
                        message: error.to_string(),
                        retry_after: None,
                        rate_limited: false,
                    },
                };
                match client_err {
                    ScanClientError::Transient {
                        message,
                        retry_after,
                        ..
                    } if !given_up(&job, now) => {
                        let delay = retry_delay(job.attempts, retry_after);
                        tracing::warn!(did = %job.did, cid = %job.cid, attempts = job.attempts, ?delay, %message, "blob scan will be retried");
                        queue.retry(&job, now + delay, &message, now).await?;
                        metrics::record_blob_scan_outcome("retry");
                        return Ok(());
                    }
                    ScanClientError::Transient { message, .. }
                    | ScanClientError::Permanent(message) => {
                        tracing::error!(did = %job.did, cid = %job.cid, attempts = job.attempts, %message, "blob scan given up; the blob stays unscanned");
                        queue.fail(&job, &message, now).await?;
                        "failed"
                    }
                }
            }
        };
        metrics::record_blob_scan_outcome(outcome);
        let blobstore = self.blobstores.blobstore(job.did.clone());
        // If the account was deleted while this scan was pending and no other
        // scans remain for it, finish sweeping blocks/, tmp/, and quarantine/
        // (scan-quarantine/ is untouched by delete_all).
        if !self.actor_store.exists(&job.did).await.unwrap_or(true)
            && !queue.has_pending_for_did(&job.did).await.unwrap_or(true)
        {
            if let Some(delete_all) = blobstore.delete_all() {
                if let Err(error) = delete_all.await {
                    tracing::warn!(%error, did = %job.did, "failed to sweep blobs for deleted actor");
                }
            }
        } else {
            // a deletion held back for this scan can go ahead now
            self.actor_store.queue_blob_work(&job.did, blobstore);
        }
        Ok(())
    }

    async fn scan(&self, job: &ScanJob) -> Result<&'static str, ScanFailure> {
        let cid = Cid::from_str(&job.cid).map_err(|error| {
            ScanFailure::Scanner(ScanClientError::Permanent(format!(
                "unreadable cid: {error}"
            )))
        })?;
        let blobstore = self.blobstores.blobstore(job.did.clone());
        let Some(bytes) = self
            .read(&blobstore, job, cid)
            .await
            .map_err(ScanFailure::Local)?
        else {
            tracing::info!(did = %job.did, cid = %job.cid, "blob was removed before it was scanned");
            return Ok("gone");
        };
        let request = BlobScanRequest {
            did: job.did.clone(),
            cid,
            mime_type: job.mime_type.clone(),
            caller_ip: job.caller_ip.clone(),
            uploaded_at: job.uploaded_at.clone(),
        };
        let started = Instant::now();
        let result = self.scans.client.scan(&request, Bytes::from(bytes)).await;
        metrics::METRICS
            .blob_scan_duration
            .observe(started.elapsed().as_secs_f64());
        let result = result.map_err(ScanFailure::Scanner)?;
        match result.verdict {
            ScanVerdict::Allow => {
                self.cleanup_deleted_actor_blob(job, cid, &blobstore).await;
                return Ok("allow");
            }
            ScanVerdict::Skipped => {
                self.cleanup_deleted_actor_blob(job, cid, &blobstore).await;
                return Ok("skipped");
            }
            ScanVerdict::Reject => {}
        };
        let rejection = self
            .reject(job, cid, blobstore, &result.scan_id)
            .await
            .map_err(ScanFailure::Local)?;
        tracing::warn!(scan_id = %result.scan_id, ?rejection, "blob rejected by the scanner");
        Ok(match rejection {
            Some(ScanRejection::Applied) => "reject",
            Some(ScanRejection::Superseded) => "superseded",
            None => "gone",
        })
    }

    async fn cleanup_deleted_actor_blob(
        &self,
        job: &ScanJob,
        cid: Cid,
        blobstore: &Arc<dyn BlobStore>,
    ) {
        if self.actor_store.exists(&job.did).await.unwrap_or(true) {
            return;
        }
        if let Some(temp_key) = &job.temp_key {
            if let Err(error) = blobstore.delete_temp(temp_key.clone()).await {
                tracing::warn!(%error, did = %job.did, cid = %job.cid, "failed to clean temp blob for deleted actor");
            }
        }
        if let Err(error) = blobstore.delete(cid).await {
            tracing::warn!(%error, did = %job.did, cid = %job.cid, "failed to clean stored blob for deleted actor");
        }
    }

    /// Applied as a worker rather than as a client write, so an actor that
    /// is draining or under maintenance still has its rejected blob taken
    /// down. If the account was already unlinked, the physical blob is still
    /// quarantined for preservation.
    async fn reject(
        &self,
        job: &ScanJob,
        cid: Cid,
        blobstore: Arc<dyn BlobStore>,
        scan_id: &str,
    ) -> Result<Option<ScanRejection>> {
        if !self.actor_store.exists(&job.did).await? {
            let mut quarantined = false;
            if let Some(temp_key) = &job.temp_key {
                if blobstore.has_temp(temp_key.clone()).await? {
                    blobstore.preserve_temp(temp_key, cid).await?;
                    quarantined = true;
                }
            }
            if blobstore.has_stored(cid).await? {
                blobstore.preserve(cid).await?;
                quarantined = true;
            }
            return Ok(quarantined.then_some(ScanRejection::Applied));
        }
        let actor = self
            .actor_store
            .transact_worker(job.did.clone(), blobstore)
            .await?;
        let rejection = actor
            .blob
            .reject_scanned(
                cid,
                job.temp_key.clone(),
                job.mod_version,
                scan_id.to_owned(),
                job.mime_type.clone(),
                job.size,
            )
            .await?;
        Ok(Some(rejection))
    }

    /// The bytes from wherever they are now: where this upload left them,
    /// where the registration names them, or permanent storage. If a temp
    /// read fails (for example S3 returning 403 for a missing key after
    /// promotion), permanent storage is still tried before giving up.
    async fn read(
        &self,
        blobstore: &Arc<dyn BlobStore>,
        job: &ScanJob,
        cid: Cid,
    ) -> Result<Option<Vec<u8>>> {
        let mut temp_keys: Vec<String> = job.temp_key.iter().cloned().collect();
        if self.actor_store.exists(&job.did).await? {
            let actor = self
                .actor_store
                .read(job.did.clone(), blobstore.clone())
                .await?;
            temp_keys.extend(actor.blob.temp_key_of(cid).await?);
        }
        let mut temp_error: Option<anyhow::Error> = None;
        for temp_key in temp_keys {
            let key = blobstore.object_key(ObjectKind::Temp, &temp_key, 0);
            match present(blobstore.get_object(key).await) {
                Ok(Some(bytes)) => return Ok(Some(bytes)),
                Ok(None) => {}
                Err(error) => {
                    if temp_error.is_none() {
                        temp_error = Some(error);
                    }
                }
            }
        }
        match present(blobstore.get_bytes(cid).await) {
            Ok(Some(bytes)) => Ok(Some(bytes)),
            Ok(None) => match temp_error {
                Some(error) => Err(error),
                None => Ok(None),
            },
            Err(error) => Err(error),
        }
    }
}

fn present(read: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match read {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.downcast_ref::<BlobNotFoundError>().is_some() => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
