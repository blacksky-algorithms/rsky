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
/// A blob the scanner can never answer for is given up on rather than
/// retried for ever; three days outlasts any scanner outage worth waiting
/// out.
const MAX_ATTEMPTS: u32 = 300;
const MAX_AGE: Duration = Duration::from_secs(72 * 60 * 60);

/// The scanner may ask for a longer wait than the backoff, never a shorter
/// one.
pub fn retry_delay(attempts: u32, retry_after: Option<Duration>) -> Duration {
    let backoff = FIRST_RETRY
        .saturating_mul(2u32.saturating_pow(attempts))
        .min(MAX_RETRY);
    backoff.max(retry_after.unwrap_or_default().min(MAX_RETRY_AFTER))
}

fn given_up(job: &ScanJob, now: DateTime<Utc>) -> bool {
    let age = DateTime::parse_from_rfc3339(&job.uploaded_at)
        .ok()
        .and_then(|uploaded| (now - uploaded.with_timezone(&Utc)).to_std().ok());
    job.attempts + 1 >= MAX_ATTEMPTS || age.is_some_and(|age| age >= MAX_AGE)
}

pub struct Scanner {
    pub scans: BlobScans,
    pub actor_store: ActorStore,
    pub blobstores: BlobstoreFactory,
    pub stop: CancellationToken,
    permits: Arc<Semaphore>,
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
            let jobs = self.scans.queue.due(clock(), BATCH).await?;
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
                queue.complete(&job).await?;
                outcome
            }
            Err(ScanClientError::Transient {
                message,
                retry_after,
            }) if !given_up(&job, clock()) => {
                let delay = retry_delay(job.attempts, retry_after);
                tracing::warn!(did = %job.did, cid = %job.cid, attempts = job.attempts, ?delay, %message, "blob scan will be retried");
                let now = clock();
                queue.retry(&job, now + delay, &message, now).await?;
                metrics::record_blob_scan_outcome("retry");
                return Ok(());
            }
            Err(
                ScanClientError::Transient { message, .. } | ScanClientError::Permanent(message),
            ) => {
                tracing::error!(did = %job.did, cid = %job.cid, attempts = job.attempts, %message, "blob scan given up; the blob stays unscanned");
                queue.fail(&job, &message, clock()).await?;
                "failed"
            }
        };
        metrics::record_blob_scan_outcome(outcome);
        // a deletion held back for this scan can go ahead now
        self.actor_store
            .queue_blob_work(&job.did, self.blobstores.blobstore(job.did.clone()));
        Ok(())
    }

    async fn scan(&self, job: &ScanJob) -> Result<&'static str, ScanClientError> {
        let local = |error: anyhow::Error| ScanClientError::Transient {
            message: error.to_string(),
            retry_after: None,
        };
        let cid = Cid::from_str(&job.cid)
            .map_err(|error| ScanClientError::Permanent(format!("unreadable cid: {error}")))?;
        let blobstore = self.blobstores.blobstore(job.did.clone());
        let Some(bytes) = self.read(&blobstore, job, cid).await.map_err(local)? else {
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
        let result = result?;
        let (reason, rule) = match result.verdict {
            ScanVerdict::Allow => return Ok("allow"),
            ScanVerdict::Skipped => return Ok("skipped"),
            ScanVerdict::Reject { reason, rule, .. } => (reason, rule),
        };
        let rejection = self
            .reject(job, cid, blobstore, &result.scan_id)
            .await
            .map_err(local)?;
        tracing::warn!(did = %job.did, cid = %job.cid, scan_id = %result.scan_id, %reason, ?rule, ?rejection, "blob rejected by the scanner");
        Ok(match rejection {
            Some(ScanRejection::Applied) => "reject",
            Some(ScanRejection::Superseded) => "superseded",
            None => "gone",
        })
    }

    /// Applied as a worker rather than as a client write, so an actor that
    /// is draining or under maintenance still has its rejected blob taken
    /// down.
    async fn reject(
        &self,
        job: &ScanJob,
        cid: Cid,
        blobstore: Arc<dyn BlobStore>,
        scan_id: &str,
    ) -> Result<Option<ScanRejection>> {
        if !self.actor_store.exists(&job.did).await? {
            return Ok(None);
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
    /// where the registration names them, or permanent storage. Each place
    /// is read rather than asked about first, because a promotion can move
    /// the object between the question and the read.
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
        for temp_key in temp_keys {
            let key = blobstore.object_key(ObjectKind::Temp, &temp_key, 0);
            if let Some(bytes) = present(blobstore.get_object(key).await)? {
                return Ok(Some(bytes));
            }
        }
        if !blobstore.has_stored(cid).await? {
            return Ok(None);
        }
        present(blobstore.get_bytes(cid).await)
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
