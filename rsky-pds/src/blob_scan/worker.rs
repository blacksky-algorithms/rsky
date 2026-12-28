//! The worker that sends queued blobs to the scanner and applies its
//! verdicts. It has its own bound on how many scans run at once, so a slow
//! scanner never takes capacity from anything else, and it resumes from the
//! queue after a restart.

use super::client::{BlobScanRequest, ScanClientError, ScanVerdict};
use super::queue::ScanJob;
use super::BlobScans;
use crate::actor_store::blob::ScanRejection;
use crate::actor_store::blobstore::{BlobStore, BlobstoreFactory, ObjectKind};
use crate::actor_store::ActorStore;
use crate::metrics;
use anyhow::Result;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use lexicon_cid::Cid;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

/// How often the queue is read for jobs whose retry came due.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// How long shutdown waits for scans in flight.
pub const STOP_GRACE: Duration = Duration::from_secs(3);
const BATCH: usize = 64;
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);
const MIN_RETRY_AFTER: Duration = Duration::from_secs(1);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// How long a job waits before its next attempt: what the scanner asked
/// for, or twice as long as last time.
pub fn retry_delay(attempts: u32, retry_after: Option<Duration>) -> Duration {
    match retry_after {
        Some(asked) => asked.clamp(MIN_RETRY_AFTER, MAX_RETRY_AFTER),
        None => FIRST_RETRY
            .saturating_mul(2u32.saturating_pow(attempts))
            .min(MAX_RETRY),
    }
}

pub struct Scanner {
    pub scans: BlobScans,
    pub actor_store: ActorStore,
    pub blobstores: BlobstoreFactory,
    pub stop: CancellationToken,
    permits: Arc<Semaphore>,
}

/// A started worker, kept by the server so that shutdown stops it.
pub struct Running {
    stop: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Running {
    /// Stops the worker and says whether it stopped within `grace`. A scan
    /// still in flight by then is abandoned; its job stays queued.
    pub async fn stop(&self, grace: Duration) -> bool {
        self.stop.cancel();
        let task = self.task.lock().expect("scan worker task poisoned").take();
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
        self.pass_at(Utc::now()).await
    }

    /// Scans every job that is due at `now` and answers how many it
    /// attempted.
    pub async fn pass_at(self: &Arc<Self>, now: DateTime<Utc>) -> Result<usize> {
        let mut attempted = 0;
        let mut failure = None;
        while failure.is_none() && !self.stop.is_cancelled() {
            let jobs = self.scans.queue.due(now, BATCH).await?;
            if jobs.is_empty() {
                break;
            }
            let mut tasks = JoinSet::new();
            for job in jobs {
                let permit = tokio::select! {
                    _ = self.stop.cancelled() => break,
                    permit = self.permits.clone().acquire_owned() => permit?,
                };
                let scanner = self.clone();
                attempted += 1;
                tasks.spawn(async move {
                    let settled = scanner.process(job, now).await;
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
        }
        let depth = self.scans.queue.depth().await?;
        metrics::set_blob_scan_queue_depth(depth.pending, depth.failed);
        match failure {
            Some(error) => Err(error),
            None => Ok(attempted),
        }
    }

    /// Scans one job and settles its row. An error means the row could not
    /// be settled, so the job is still due.
    async fn process(&self, job: ScanJob, now: DateTime<Utc>) -> Result<()> {
        let queue = &self.scans.queue;
        let outcome = match self.scan(&job).await {
            Ok(outcome) => {
                queue.complete(&job.did, &job.cid).await?;
                outcome
            }
            Err(ScanClientError::Transient {
                message,
                retry_after,
            }) => {
                let delay = retry_delay(job.attempts, retry_after);
                tracing::warn!(did = %job.did, cid = %job.cid, attempts = job.attempts, ?delay, %message, "blob scan will be retried");
                queue
                    .retry(&job.did, &job.cid, now + delay, &message, now)
                    .await?;
                "retry"
            }
            Err(ScanClientError::Permanent(message)) => {
                tracing::error!(did = %job.did, cid = %job.cid, %message, "blob scan refused; the blob stays unscanned");
                queue.fail(&job.did, &job.cid, &message, now).await?;
                "failed"
            }
        };
        metrics::record_blob_scan_outcome(outcome);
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
        let Some(bytes) = read(blobstore.as_ref(), job, cid).await.map_err(local)? else {
            tracing::info!(did = %job.did, cid = %job.cid, "blob was removed before it was scanned");
            return Ok("gone");
        };
        let request = BlobScanRequest {
            did: job.did.clone(),
            cid,
            mime_type: job.mime_type.clone(),
            caller_ip: job.caller_ip.clone(),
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

    /// Takes the rejected blob down under the actor's write lock, or does
    /// nothing when the actor no longer exists.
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
            .transact(job.did.clone(), blobstore)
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
}

/// The blob's bytes from where the upload left them or, once promoted, from
/// permanent storage; nothing when it is in neither.
async fn read(blobstore: &dyn BlobStore, job: &ScanJob, cid: Cid) -> Result<Option<Vec<u8>>> {
    if let Some(temp_key) = &job.temp_key {
        if blobstore.has_temp(temp_key.clone()).await? {
            let key = blobstore.object_key(ObjectKind::Temp, temp_key, 0);
            return Ok(Some(blobstore.get_object(key).await?));
        }
    }
    if blobstore.has_stored(cid).await? {
        return Ok(Some(blobstore.get_bytes(cid).await?));
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
