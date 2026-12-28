pub mod client;
pub mod queue;
pub mod worker;

use crate::actor_store::blob::BlobMetadata;
use crate::metrics;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use client::{BlobScanClient, HttpBlobScanClient};
use queue::{stamp, ScanJob, ScanQueue};
use rsky_common::env::{env_bool, env_int, env_str};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use zeroize::Zeroizing;

const DEFAULT_MAX_SIZE_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY: usize = 4;
const DEFAULT_TIMEOUT_MS: usize = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServePolicy {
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
    pub allow_http: Option<bool>,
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
            allow_http: env_bool("RSKY_BLOB_SCAN_ALLOW_HTTP"),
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

/// Scanning that is turned on but cannot run is an error rather than
/// silently off.
pub fn config_from(env: BlobScanEnv) -> Result<Option<BlobScanConfig>> {
    if !env.enabled.unwrap_or(false) {
        return Ok(None);
    }
    let url = env
        .url
        .context("RSKY_BLOB_SCAN_ENABLED is set without RSKY_BLOB_SCAN_URL")?;
    assert_scanner_url(&url, env.allow_http.unwrap_or(false))?;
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
        forward_ip: env.forward_ip.unwrap_or(false),
    }))
}

/// Uploads and the key leave the host in this request, so it goes over TLS
/// unless the scanner is on this machine or plain HTTP was asked for.
fn assert_scanner_url(raw: &str, allow_http: bool) -> Result<()> {
    let url = url::Url::parse(raw).context("RSKY_BLOB_SCAN_URL is not a URL")?;
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback || allow_http => Ok(()),
        _ => bail!("RSKY_BLOB_SCAN_URL must be https"),
    }
}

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

    /// Answers the queued job, or nothing for a blob that is not scanned:
    /// an empty one, or one larger than the scanner takes.
    pub async fn enqueue(
        &self,
        did: &str,
        upload: &BlobMetadata,
        mod_version: i64,
        caller_ip: &str,
    ) -> Result<Option<ScanJob>> {
        if upload.size <= 0 {
            return Ok(None);
        }
        if !self.client.accepts(upload.size as u64) {
            metrics::record_blob_scan_outcome("oversize");
            return Ok(None);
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
            uploaded_at: stamp(Utc::now()),
        };
        self.queue.enqueue(job.clone()).await?;
        metrics::METRICS.blob_scan_enqueued.inc();
        self.wake.notify_one();
        Ok(Some(job))
    }

    pub async fn withdraw(&self, job: &ScanJob) {
        if let Err(error) = self.queue.complete(job).await {
            tracing::error!(%error, did = %job.did, cid = %job.cid, "could not withdraw a queued blob scan");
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
    }

    #[test]
    fn an_enabled_scanner_has_defaults_and_takes_overrides() {
        let cfg = config_from(enabled()).unwrap().unwrap();
        assert_eq!(cfg.url, "https://scanner.test/v1/scans");
        assert_eq!(cfg.api_key.as_str(), "bsk_scan_k_secret");
        assert_eq!(cfg.max_size_bytes, 10 * 1024 * 1024);
        assert_eq!(cfg.serve_policy, ServePolicy::Optimistic);
        assert_eq!(cfg.max_concurrency, 4);
        assert_eq!(cfg.timeout, Duration::from_secs(30));
        assert!(!cfg.forward_ip);

        let cfg = config_from(BlobScanEnv {
            max_size_bytes: Some(1024),
            serve_policy: Some("optimistic".to_owned()),
            max_concurrency: Some(0),
            timeout_ms: Some(250),
            forward_ip: Some(true),
            ..enabled()
        })
        .unwrap()
        .unwrap();
        assert_eq!(cfg.max_size_bytes, 1024);
        assert_eq!(cfg.max_concurrency, 1);
        assert_eq!(cfg.timeout, Duration::from_millis(250));
        assert!(cfg.forward_ip);
    }

    #[test]
    fn the_scanner_is_reached_over_tls_unless_it_is_local_or_plain_http_is_asked_for() {
        let with_url = |url: &str, allow_http| {
            config_from(BlobScanEnv {
                url: Some(url.to_owned()),
                allow_http,
                ..enabled()
            })
            .map(|cfg| cfg.is_some())
        };
        for local in [
            "http://127.0.0.1:8080/v1/scans",
            "http://localhost/v1/scans",
            "http://[::1]:8080/v1/scans",
        ] {
            assert!(with_url(local, None).unwrap(), "{local}");
        }
        for refused in [
            "http://scanner.test/v1/scans",
            "http://10.0.0.8/v1/scans",
            "ftp://scanner.test/v1/scans",
            "data:text/plain,hi",
            "scanner.test/v1/scans",
        ] {
            let error = with_url(refused, None).unwrap_err().to_string();
            assert!(error.contains("RSKY_BLOB_SCAN_URL"), "{refused}: {error}");
        }
        assert!(with_url("http://scanner.test/v1/scans", Some(true)).unwrap());
        assert!(with_url("ftp://scanner.test/v1/scans", Some(true)).is_err());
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

    struct AcceptAll;

    #[async_trait::async_trait]
    impl BlobScanClient for AcceptAll {
        fn accepts(&self, _size: u64) -> bool {
            true
        }
        async fn scan(
            &self,
            _req: &client::BlobScanRequest,
            _body: bytes::Bytes,
        ) -> std::result::Result<client::ScanResult, client::ScanClientError> {
            Ok(client::ScanResult {
                scan_id: "scn".to_owned(),
                verdict: client::ScanVerdict::Allow,
            })
        }
    }

    #[tokio::test]
    async fn enqueue_skips_empty_and_withdraw_logs_queue_errors() {

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("scans.sqlite");
        let queue = ScanQueue::open(&db_path).await.unwrap();
        let scans = BlobScans::new(queue.clone(), Arc::new(AcceptAll), false);
        let empty = BlobMetadata {
            temp_key: "t0".to_owned(),
            size: 0,
            cid: rsky_common::ipld::sha256_to_cid(vec![0; 32]),
            mime_type: "image/jpeg".to_owned(),
            width: None,
            height: None,
        };
        assert!(scans
            .enqueue("did:plc:alice", &empty, 0, "127.0.0.1")
            .await
            .unwrap()
            .is_none());

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DROP TABLE blob_scan_job", []).unwrap();
        drop(conn);
        let job = ScanJob {
            did: "did:plc:alice".to_owned(),
            cid: empty.cid.to_string(),
            temp_key: Some("t0".to_owned()),
            mime_type: "image/jpeg".to_owned(),
            size: 1,
            mod_version: 0,
            attempts: 0,
            caller_ip: None,
            uploaded_at: "2026-12-28T00:00:00Z".to_owned(),
        };
        scans.withdraw(&job).await;
    }
}
