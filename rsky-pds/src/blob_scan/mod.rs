//! Scanning uploaded blobs with an operator's scanner, off unless
//! configured.
//!
//! An upload is queued and answered at once; a worker sends each queued blob
//! to the scanner and takes down the ones it rejects. Nothing here knows
//! what the scanner looks for.

pub mod client;
pub mod queue;
pub mod worker;

use crate::actor_store::blob::BlobMetadata;
use crate::metrics;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use client::{BlobScanClient, HttpBlobScanClient};
use queue::{ScanJob, ScanQueue};
use rsky_common::env::{env_bool, env_int, env_str};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use zeroize::Zeroizing;

const DEFAULT_MAX_SIZE_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY: usize = 4;
const DEFAULT_TIMEOUT_MS: usize = 15_000;

/// What a blob's readers see while its scan is outstanding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServePolicy {
    /// The blob is served until a scan rejects it.
    Optimistic,
}

#[derive(Debug, Default)]
pub struct BlobScanEnv {
    pub enabled: Option<bool>,
    pub url: Option<String>,
    pub api_key: Option<String>,
    pub max_size_bytes: Option<usize>,
    pub serve_policy: Option<String>,
    pub max_concurrency: Option<usize>,
    pub timeout_ms: Option<usize>,
    pub forward_ip: Option<bool>,
}

impl BlobScanEnv {
    pub fn from_env() -> Self {
        BlobScanEnv {
            enabled: env_bool("RSKY_BLOB_SCAN_ENABLED"),
            url: env_str("RSKY_BLOB_SCAN_URL"),
            api_key: env_str("RSKY_BLOB_SCAN_API_KEY"),
            max_size_bytes: env_int("RSKY_BLOB_SCAN_MAX_SIZE_BYTES"),
            serve_policy: env_str("RSKY_BLOB_SCAN_SERVE_POLICY"),
            max_concurrency: env_int("RSKY_BLOB_SCAN_MAX_CONCURRENCY"),
            timeout_ms: env_int("RSKY_BLOB_SCAN_TIMEOUT_MS"),
            forward_ip: env_bool("RSKY_BLOB_SCAN_FORWARD_IP"),
        }
    }
}

pub struct BlobScanConfig {
    pub url: String,
    pub api_key: Zeroizing<String>,
    pub max_size_bytes: u64,
    pub serve_policy: ServePolicy,
    pub max_concurrency: usize,
    pub timeout: Duration,
    pub forward_ip: bool,
}

/// The scanning configuration, or nothing when scanning is off. Scanning
/// that is turned on but cannot run is an error rather than silently off.
pub fn config_from(env: BlobScanEnv) -> Result<Option<BlobScanConfig>> {
    if !env.enabled.unwrap_or(false) {
        return Ok(None);
    }
    let url = env
        .url
        .context("RSKY_BLOB_SCAN_ENABLED is set without RSKY_BLOB_SCAN_URL")?;
    let api_key = Zeroizing::new(
        env.api_key
            .context("RSKY_BLOB_SCAN_ENABLED is set without RSKY_BLOB_SCAN_API_KEY")?,
    );
    let serve_policy = match env.serve_policy.as_deref() {
        None | Some("optimistic") => ServePolicy::Optimistic,
        Some(other) => bail!("RSKY_BLOB_SCAN_SERVE_POLICY {other:?} is not supported"),
    };
    Ok(Some(BlobScanConfig {
        url,
        api_key,
        max_size_bytes: env.max_size_bytes.unwrap_or(DEFAULT_MAX_SIZE_BYTES) as u64,
        serve_policy,
        max_concurrency: env
            .max_concurrency
            .unwrap_or(DEFAULT_MAX_CONCURRENCY)
            .max(1),
        timeout: Duration::from_millis(env.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS) as u64),
        forward_ip: env.forward_ip.unwrap_or(true),
    }))
}

/// The queue an upload is added to and the scanner its worker asks.
#[derive(Clone)]
pub struct BlobScans {
    pub(crate) queue: ScanQueue,
    pub(crate) client: Arc<dyn BlobScanClient>,
    pub(crate) wake: Arc<Notify>,
    forward_ip: bool,
}

impl BlobScans {
    pub fn new(queue: ScanQueue, client: Arc<dyn BlobScanClient>, forward_ip: bool) -> Self {
        BlobScans {
            queue,
            client,
            wake: Arc::default(),
            forward_ip,
        }
    }

    pub fn from_config(queue: ScanQueue, cfg: &BlobScanConfig) -> Result<Self> {
        let client = HttpBlobScanClient::new(
            cfg.url.clone(),
            cfg.api_key.clone(),
            cfg.max_size_bytes,
            cfg.timeout,
        )?;
        Ok(Self::new(queue, Arc::new(client), cfg.forward_ip))
    }

    /// Queues an upload for a scan and wakes the worker. A blob the scanner
    /// does not take is counted and left unscanned.
    pub async fn enqueue(
        &self,
        did: &str,
        upload: &BlobMetadata,
        mod_version: i64,
        caller_ip: &str,
    ) -> Result<()> {
        if !self.client.accepts(upload.size.max(0) as u64) {
            metrics::record_blob_scan_outcome("oversize");
            return Ok(());
        }
        let job = ScanJob {
            did: did.to_owned(),
            cid: upload.cid.to_string(),
            temp_key: Some(upload.temp_key.clone()),
            mime_type: upload.mime_type.clone(),
            size: upload.size,
            mod_version,
            attempts: 0,
            caller_ip: caller_ip
                .parse::<IpAddr>()
                .ok()
                .filter(|_| self.forward_ip)
                .map(|ip| ip.to_string()),
        };
        self.queue.enqueue(job, Utc::now()).await?;
        metrics::METRICS.blob_scan_enqueued.inc();
        self.wake.notify_one();
        Ok(())
    }

    /// Withdraws a queued upload that was not accepted after all.
    pub async fn withdraw(&self, did: &str, cid: &str) {
        if let Err(error) = self.queue.complete(did, cid).await {
            tracing::error!(%error, did, cid, "could not withdraw a queued blob scan");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> BlobScanEnv {
        BlobScanEnv {
            enabled: Some(true),
            url: Some("https://scanner.test/v1/scans".to_owned()),
            api_key: Some("bsk_scan_k_secret".to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn scanning_is_off_unless_enabled() {
        assert!(config_from(BlobScanEnv::default()).unwrap().is_none());
        let configured_but_off = BlobScanEnv {
            enabled: Some(false),
            ..enabled()
        };
        assert!(config_from(configured_but_off).unwrap().is_none());
        // the process environment of a test run sets none of the variables
        assert!(config_from(BlobScanEnv::from_env()).unwrap().is_none());
    }

    #[test]
    fn an_enabled_scanner_has_defaults_and_takes_overrides() {
        let cfg = config_from(enabled()).unwrap().unwrap();
        assert_eq!(cfg.url, "https://scanner.test/v1/scans");
        assert_eq!(cfg.api_key.as_str(), "bsk_scan_k_secret");
        assert_eq!(cfg.max_size_bytes, 10 * 1024 * 1024);
        assert_eq!(cfg.serve_policy, ServePolicy::Optimistic);
        assert_eq!(cfg.max_concurrency, 4);
        assert_eq!(cfg.timeout, Duration::from_secs(15));
        assert!(cfg.forward_ip);

        let cfg = config_from(BlobScanEnv {
            max_size_bytes: Some(1024),
            serve_policy: Some("optimistic".to_owned()),
            max_concurrency: Some(0),
            timeout_ms: Some(250),
            forward_ip: Some(false),
            ..enabled()
        })
        .unwrap()
        .unwrap();
        assert_eq!(cfg.max_size_bytes, 1024);
        assert_eq!(cfg.max_concurrency, 1);
        assert_eq!(cfg.timeout, Duration::from_millis(250));
        assert!(!cfg.forward_ip);
    }

    #[test]
    fn an_enabled_scanner_that_cannot_run_is_refused() {
        for (broken, names) in [
            (
                BlobScanEnv {
                    url: None,
                    ..enabled()
                },
                "RSKY_BLOB_SCAN_URL",
            ),
            (
                BlobScanEnv {
                    api_key: None,
                    ..enabled()
                },
                "RSKY_BLOB_SCAN_API_KEY",
            ),
            (
                BlobScanEnv {
                    serve_policy: Some("quarantine".to_owned()),
                    ..enabled()
                },
                "RSKY_BLOB_SCAN_SERVE_POLICY",
            ),
        ] {
            let error = config_from(broken).map(drop).unwrap_err().to_string();
            assert!(error.contains(names), "{error}");
            assert!(!error.contains("bsk_scan_k_secret"));
        }
    }
}
