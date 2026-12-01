mod tests;

use crate::SHUTDOWN;
use crate::config::{WORKERS_BACKFILLER, backfiller_timeout};
use crate::storage::Storage;
use crate::types::{BackfillJob, IndexJob, WintermuteError, WriteAction};
use dashmap::DashMap;
use iroh_car::CarReader;
use rsky_identity::IdResolver;
use rsky_identity::safe_fetch::{Redirects, SafeClient};
use rsky_identity::types::IdentityResolverOpts;
use rsky_repo::parse::get_and_parse_record;
use rsky_repo::readable_repo::ReadableRepo;
use rsky_repo::storage::memory_blockstore::MemoryBlockstore;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub struct BackfillerManager {
    workers: usize,
    storage: Arc<Storage>,
    http_client: SafeClient,
    pds_cache: Arc<DashMap<String, String>>,
    /// Where the actor generations are read before each fetch.
    generations: Option<deadpool_postgres::Pool>,
}

/// RAII guard that decrements `BACKFILLER_REPOS_RUNNING` on drop.
/// Prevents metric leaks when `process_job` returns early via `?`.
struct RepoRunningGuard;

impl RepoRunningGuard {
    fn new() -> Self {
        crate::metrics::BACKFILLER_REPOS_RUNNING.inc();
        Self
    }
}

impl Drop for RepoRunningGuard {
    fn drop(&mut self) {
        crate::metrics::BACKFILLER_REPOS_RUNNING.dec();
    }
}

impl BackfillerManager {
    pub fn new(storage: Arc<Storage>) -> Result<Self, WintermuteError> {
        let workers = *WORKERS_BACKFILLER;
        let http_client = crate::outbound::client()?;

        tracing::info!(
            "backfiller config: workers={}, channel_cap={}, timeout={:?}",
            workers,
            workers * 2,
            backfiller_timeout()
        );

        Ok(Self {
            workers,
            storage,
            http_client,
            generations: None,
            pds_cache: Arc::new(DashMap::new()),
        })
    }

    /// Stamps every job with the actor's generation read from `pool` when
    /// the fetch starts, so work obtained before a reconciliation is
    /// refused after it.
    #[must_use]
    pub fn with_generations(mut self, pool: deadpool_postgres::Pool) -> Self {
        self.generations = Some(pool);
        self
    }

    pub fn run(self) -> Result<(), WintermuteError> {
        if self.workers == 0 {
            tracing::info!("backfiller disabled (workers=0), skipping");
            while !SHUTDOWN.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(5));
            }
            return Ok(());
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(self.workers)
            .enable_all()
            .build()
            .map_err(|e| WintermuteError::Other(format!("failed to create runtime: {e}")))?;

        rt.block_on(async {
            self.process_loop().await;
        });

        Ok(())
    }

    /// Continuous pipeline: a dequeue task feeds jobs into a channel,
    /// N worker tasks consume from the channel and process repos independently.
    /// No batch barriers -- each worker immediately picks up the next job when done.
    async fn process_loop(&self) {
        const MAX_EMPTY_BACKOFF_MS: u64 = 5000;
        // Channel capacity = workers * 2: enough to keep workers fed without buffering
        // thousands of dequeued items that would be lost on crash.
        let channel_cap = self.workers * 2;
        let (tx, rx) = tokio::sync::mpsc::channel::<(Vec<u8>, BackfillJob)>(channel_cap);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        tracing::info!(
            "backfiller starting continuous pipeline with {} workers",
            self.workers
        );

        // Spawn worker tasks -- each loops forever, pulling from the channel
        let mut worker_handles = Vec::with_capacity(self.workers);
        for worker_id in 0..self.workers {
            let rx = Arc::clone(&rx);
            let storage = Arc::clone(&self.storage);
            let http_client = self.http_client.clone();
            let pds_cache = Arc::clone(&self.pds_cache);
            let generations = self.generations.clone();

            worker_handles.push(tokio::spawn(async move {
                loop {
                    // Acquire the next job from the channel
                    let job_opt = {
                        let mut guard = rx.lock().await;
                        guard.recv().await
                    };

                    let Some((_key, job)) = job_opt else {
                        tracing::info!("worker {worker_id}: channel closed, exiting");
                        break;
                    };

                    match Self::process_job_with(
                        &storage,
                        &http_client,
                        &pds_cache,
                        &job,
                        generations.as_ref(),
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            tracing::error!("worker {worker_id}: failed {}: {e}", job.did);
                            if job.retry_count < 2 {
                                let mut retry_job = job;
                                retry_job.retry_count += 1;
                                crate::metrics::BACKFILLER_RETRIES_ATTEMPTED_TOTAL.inc();
                                drop(storage.enqueue_backfill(&retry_job));
                            } else {
                                tracing::error!(
                                    "worker {worker_id}: exceeded retries: {}",
                                    job.did
                                );
                                crate::metrics::BACKFILLER_REPOS_DEAD_LETTERED_TOTAL.inc();
                            }
                        }
                    }
                }
            }));
        }

        // Dequeue task: continuously feed the channel from Fjall
        let dequeue_storage = Arc::clone(&self.storage);
        let dequeue_handle = tokio::spawn(async move {
            let mut empty_backoff_ms = 100u64;

            loop {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    tracing::info!("dequeue task: shutdown requested");
                    break;
                }

                // Dequeue in small batches proportional to channel capacity to avoid
                // removing thousands of items from Fjall that would be lost on crash.
                let batch_size = channel_cap;
                let jobs = match dequeue_storage.dequeue_backfill_batch(batch_size) {
                    Ok(jobs) => jobs,
                    Err(e) => {
                        tracing::error!("dequeue task: failed to dequeue: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };

                if jobs.is_empty() {
                    tokio::time::sleep(Duration::from_millis(empty_backoff_ms)).await;
                    empty_backoff_ms = (empty_backoff_ms * 2).min(MAX_EMPTY_BACKOFF_MS);
                    continue;
                }

                empty_backoff_ms = 100;
                let count = jobs.len();

                for job in jobs {
                    if tx.send(job).await.is_err() {
                        tracing::info!("dequeue task: channel closed, exiting");
                        return;
                    }
                }

                tracing::debug!("dequeue task: sent {count} jobs to workers");
            }

            // Drop sender to signal workers to exit
            drop(tx);
        });

        // Wait for dequeue task to finish (on shutdown)
        drop(dequeue_handle.await);

        // Workers will exit when channel is closed
        for handle in worker_handles {
            drop(handle.await);
        }

        tracing::info!("backfiller pipeline stopped");
    }

    pub async fn process_job(
        storage: &Storage,
        http_client: &SafeClient,
        pds_cache: &DashMap<String, String>,
        job: &BackfillJob,
    ) -> Result<(), WintermuteError> {
        Self::process_job_with(storage, http_client, pds_cache, job, None).await
    }

    pub async fn process_job_with(
        storage: &Storage,
        http_client: &SafeClient,
        pds_cache: &DashMap<String, String>,
        job: &BackfillJob,
        generations: Option<&deadpool_postgres::Pool>,
    ) -> Result<(), WintermuteError> {
        use crate::metrics;

        // Guard decrements BACKFILLER_REPOS_RUNNING on drop, even on early ? returns.
        let _running_guard = RepoRunningGuard::new();

        let did = &job.did;
        // the acquisition identity is fixed before any data is fetched
        let generation = match generations {
            Some(pool) => crate::reconcile::current_generation(pool, did).await?,
            None => None,
        };
        let fetched_at = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();

        // Check PDS endpoint cache first to avoid repeated DID resolution
        let pds_endpoint = if let Some(cached) = pds_cache.get(did) {
            cached.value().clone()
        } else {
            // PLC_URL names the PLC directory, as for the ingester, so a
            // network with its own directory can be backfilled; unset, the
            // public one.
            let resolver_opts = IdentityResolverOpts {
                timeout: None,
                plc_url: std::env::var("PLC_URL").ok(),
                did_cache: None,
                backup_nameservers: None,
            };
            let resolver = IdResolver::new(resolver_opts);
            let Ok(Some(doc)) = resolver.did.resolve(did.to_string(), None).await else {
                metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
                return Err(WintermuteError::Other(format!(
                    "did resolution failed for: {did}"
                )));
            };

            let mut endpoint = None;
            if let Some(services) = &doc.service {
                for service in services {
                    if service.r#type == "AtprotoPersonalDataServer" || service.id == "#atproto_pds"
                    {
                        endpoint = Some(service.service_endpoint.clone());
                        break;
                    }
                }
            }

            let Some(pds_url) = endpoint else {
                metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
                return Err(WintermuteError::Other(format!("no pds found: {did}")));
            };

            pds_cache.insert(did.to_owned(), pds_url.clone());
            pds_url
        };

        let repo_url = format!("{pds_endpoint}/xrpc/com.atproto.sync.getRepo?did={did}");
        let repo_url = match http_client.checked(&repo_url) {
            Ok(url) => url,
            Err(e) => {
                metrics::BACKFILLER_CAR_FETCH_ERRORS_TOTAL.inc();
                metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
                return Err(WintermuteError::Other(format!("refused: {e}")));
            }
        };
        let response = match http_client.get(repo_url, Redirects::Follow(3)).await {
            Ok(r) => r,
            Err(e) => {
                metrics::BACKFILLER_CAR_FETCH_ERRORS_TOTAL.inc();
                metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
                return Err(WintermuteError::Other(format!("http error: {e}")));
            }
        };

        if !response.status().is_success() {
            metrics::BACKFILLER_CAR_FETCH_ERRORS_TOTAL.inc();
            metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
            return Err(WintermuteError::Other(format!(
                "http error: {}",
                response.status()
            )));
        }

        let car_bytes = response.bytes().await?;
        let provenance = crate::reconcile::Provenance {
            generation,
            source: crate::reconcile::Source::Backfill {
                host: pds_endpoint.clone(),
                fetched_at,
            },
        };
        Self::process_car_bytes(storage, did, &car_bytes, job.priority, Some(provenance)).await?;

        metrics::BACKFILLER_REPOS_PROCESSED_TOTAL.inc();

        Ok(())
    }

    pub async fn process_car_bytes(
        storage: &Storage,
        did: &str,
        car_bytes: &[u8],
        priority: bool,
        provenance: Option<crate::reconcile::Provenance>,
    ) -> Result<usize, WintermuteError> {
        use crate::metrics;

        let mut reader = match CarReader::new(Cursor::new(car_bytes.to_vec())).await {
            Ok(r) => r,
            Err(e) => {
                metrics::BACKFILLER_CAR_PARSE_ERRORS_TOTAL.inc();
                metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
                return Err(WintermuteError::Repo(format!("car read failed: {e}")));
            }
        };

        let root = *reader
            .header()
            .roots()
            .first()
            .ok_or_else(|| WintermuteError::Repo("no root cid".into()))?;

        let mut blocks = rsky_repo::block_map::BlockMap::new();
        while let Some((cid, data)) = reader
            .next_block()
            .await
            .map_err(|e| WintermuteError::Repo(format!("read block failed: {e}")))?
        {
            blocks.set(cid, data.clone());
        }

        let blockstore = MemoryBlockstore::new(Some(blocks))
            .await
            .map_err(|e| WintermuteError::Repo(format!("blockstore failed: {e}")))?;
        let storage_arc = Arc::new(tokio::sync::RwLock::new(blockstore));

        let mut repo = ReadableRepo::load(storage_arc, root)
            .await
            .map_err(|e| WintermuteError::Repo(format!("repo load failed: {e}")))?;

        if repo.did() != did {
            metrics::BACKFILLER_VERIFICATION_ERRORS_TOTAL.inc();
            metrics::BACKFILLER_REPOS_FAILED_TOTAL.inc();
            return Err(WintermuteError::Repo(format!(
                "did mismatch: expected {did}, got {}",
                repo.did()
            )));
        }

        let leaves = repo
            .data
            .list(None, None, None)
            .await
            .map_err(|e| WintermuteError::Repo(format!("list failed: {e}")))?;

        let blocks_result = {
            let storage_guard = repo.storage.read().await;
            storage_guard
                .get_blocks(leaves.iter().map(|e| e.value).collect())
                .await
                .map_err(|e| WintermuteError::Repo(format!("get blocks failed: {e}")))?
        };

        let rev = repo.commit.rev.clone();
        let now = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();

        let mut batch_jobs: Vec<IndexJob> = Vec::with_capacity(leaves.len());

        for entry in &leaves {
            // entry.key is "collection/rkey" from MST -- split directly, skip regex
            let Some((collection, _)) = entry.key.split_once('/') else {
                continue;
            };

            if !crate::config::ingest_collection_allowed(collection) {
                metrics::BACKFILLER_RECORDS_FILTERED_TOTAL.inc();
                continue;
            }

            if let Ok(parsed) = get_and_parse_record(&blocks_result.blocks, entry.value) {
                metrics::BACKFILLER_RECORDS_EXTRACTED_TOTAL.inc();
                let record_json_raw = serde_json::to_value(&parsed.record)
                    .map_err(|e| WintermuteError::Serialization(format!("json failed: {e}")))?;
                let record_json = convert_record_to_ipld(&record_json_raw);

                let uri_string = crate::types::path_uri(did, &entry.key).to_string();
                let cid = entry.value.to_string();

                batch_jobs.push(IndexJob {
                    uri: uri_string,
                    cid,
                    action: WriteAction::Create,
                    record: Some(record_json),
                    indexed_at: now.clone(),
                    rev: rev.clone(),
                    provenance: provenance.clone(),
                });
            }
        }

        if !batch_jobs.is_empty() {
            if priority {
                storage.enqueue_firehose_backfill_priority_batch(&batch_jobs)?;
            } else {
                storage.enqueue_firehose_backfill_batch(&batch_jobs)?;
            }
        }

        Ok(batch_jobs.len())
    }
}

pub fn convert_record_to_ipld(record_json: &serde_json::Value) -> serde_json::Value {
    use base64::Engine;

    match record_json {
        serde_json::Value::Object(map) => {
            let mut new_map = serde_json::Map::new();
            for (k, v) in map {
                new_map.insert(k.clone(), convert_record_to_ipld(v));
            }
            serde_json::Value::Object(new_map)
        }
        serde_json::Value::Array(arr) => {
            let is_byte_array = arr.iter().all(|v| {
                matches!(v, serde_json::Value::Number(n) if n.as_u64().is_some_and(|num| num <= 255))
            });

            if is_byte_array && !arr.is_empty() {
                let bytes: Vec<u8> = arr
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect();

                if let Ok(cid) = lexicon_cid::Cid::try_from(&bytes[..]) {
                    return serde_json::json!({"$link": cid.to_string()});
                }

                // Non-CID byte array: encode as $bytes (AT Protocol IPLD format)
                let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
                return serde_json::json!({"$bytes": encoded});
            }

            serde_json::Value::Array(arr.iter().map(convert_record_to_ipld).collect())
        }
        other => other.clone(),
    }
}
