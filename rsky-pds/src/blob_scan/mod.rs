pub mod client;
pub mod queue;
pub mod worker;

use crate::actor_store::blob::BlobMetadata;
use crate::metrics;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use client::{BlobScanClient, HttpBlobScanClient, PdsServiceSigner};
use queue::{stamp, ScanJob, ScanQueue};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const DEFAULT_MAX_SIZE_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY: usize = 4;
const DEFAULT_TIMEOUT_MS: usize = 30_000;
const DEFAULT_MIME_TYPES: &str = "image/*";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServePolicy {
    Optimistic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MimePattern {
    Any,
    TypePrefix(String),
    Exact(String),
}

impl MimePattern {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed == "*/*" {
            return Ok(MimePattern::Any);
        }
        let Some((ty, sub)) = trimmed.split_once('/') else {
            bail!("invalid MIME pattern {raw:?} (expected type/subtype, type/*, or */*)");
        };
        if ty.is_empty() || sub.is_empty() || ty == "*" || sub.contains('/') {
            bail!("invalid MIME pattern {raw:?} (expected type/subtype, type/*, or */*)");
        }
        if sub == "*" {
            Ok(MimePattern::TypePrefix(format!("{ty}/")))
        } else {
            Ok(MimePattern::Exact(trimmed))
        }
    }

    fn matches(&self, mime: &str) -> bool {
        let base = mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match self {
            MimePattern::Any => !base.is_empty(),
            MimePattern::TypePrefix(prefix) => base.starts_with(prefix),
            MimePattern::Exact(exact) => base == *exact,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimeAllowlist(Vec<MimePattern>);

impl MimeAllowlist {
    pub fn all() -> Self {
        MimeAllowlist(vec![MimePattern::Any])
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let patterns: Vec<MimePattern> = raw
            .split(',')
            .map(MimePattern::parse)
            .collect::<Result<Vec<_>>>()?;
        Ok(MimeAllowlist(patterns))
    }

    pub fn matches(&self, mime: &str) -> bool {
        self.0.iter().any(|pattern| pattern.matches(mime))
    }
}

#[derive(Default)]
pub struct BlobScanEnv {
    pub enabled: Option<String>,
    pub url: Option<String>,
    pub did: Option<String>,
    pub max_size_bytes: Option<String>,
    pub mime_types: Option<String>,
    pub serve_policy: Option<String>,
    pub max_concurrency: Option<String>,
    pub timeout_ms: Option<String>,
    pub forward_ip: Option<String>,
    pub allow_http: Option<String>,
    pub signing_key: Option<String>,
    pub quarantine_retention_days: Option<String>,
}

fn raw_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

impl BlobScanEnv {
    pub fn from_env() -> Self {
        BlobScanEnv {
            enabled: raw_env("PDS_BLOB_SCAN_ENABLED"),
            url: raw_env("PDS_BLOB_SCAN_URL"),
            did: raw_env("PDS_BLOB_SCAN_DID"),
            max_size_bytes: raw_env("PDS_BLOB_SCAN_MAX_SIZE_BYTES"),
            mime_types: raw_env("PDS_BLOB_SCAN_MIME_TYPES"),
            serve_policy: raw_env("PDS_BLOB_SCAN_SERVE_POLICY"),
            max_concurrency: raw_env("PDS_BLOB_SCAN_MAX_CONCURRENCY"),
            timeout_ms: raw_env("PDS_BLOB_SCAN_TIMEOUT_MS"),
            forward_ip: raw_env("PDS_BLOB_SCAN_FORWARD_IP"),
            allow_http: raw_env("PDS_BLOB_SCAN_ALLOW_HTTP"),
            signing_key: raw_env("PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX"),
            quarantine_retention_days: raw_env("PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlobScanConfig {
    pub url: String,
    pub did: String,
    pub signing_key: Keypair,
    pub max_size_bytes: u64,
    pub mime_types: MimeAllowlist,
    pub serve_policy: ServePolicy,
    pub max_concurrency: usize,
    pub timeout: Duration,
    pub forward_ip: bool,
    pub quarantine_retention_days: u64,
}

fn parse_bool_strict(name: &str, raw: Option<&str>) -> Result<bool> {
    match raw {
        None => Ok(false),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => {
            bail!("{name} has invalid boolean value {other:?} (expected true, false, 1, or 0)")
        }
    }
}

fn parse_positive_usize_strict(name: &str, raw: Option<&str>, default: usize) -> Result<usize> {
    match raw {
        None => Ok(default),
        Some(value) => {
            let parsed: usize = value
                .parse()
                .with_context(|| format!("{name} has invalid integer value {value:?}"))?;
            if parsed == 0 {
                bail!("{name} must be greater than 0");
            }
            Ok(parsed)
        }
    }
}

fn parse_non_empty_strict(name: &str, raw: Option<String>) -> Result<Option<String>> {
    match raw {
        None => Ok(None),
        Some(value) if value.trim().is_empty() => bail!("{name} must not be empty"),
        Some(value) => Ok(Some(value)),
    }
}

/// Scanning that is turned on (or misconfigured with an unreadable setting)
/// is an error rather than silently off.
pub fn config_from(env: BlobScanEnv) -> Result<Option<BlobScanConfig>> {
    if !parse_bool_strict("PDS_BLOB_SCAN_ENABLED", env.enabled.as_deref())? {
        return Ok(None);
    }
    let allow_http = parse_bool_strict("PDS_BLOB_SCAN_ALLOW_HTTP", env.allow_http.as_deref())?;
    let url = parse_non_empty_strict("PDS_BLOB_SCAN_URL", env.url)?
        .context("PDS_BLOB_SCAN_ENABLED is set without PDS_BLOB_SCAN_URL")?;
    assert_scanner_url(&url, allow_http)?;
    let did = parse_non_empty_strict("PDS_BLOB_SCAN_DID", env.did)?
        .context("PDS_BLOB_SCAN_ENABLED is set without PDS_BLOB_SCAN_DID")?;
    if !did.starts_with("did:") || did.len() <= 4 || did.chars().any(char::is_whitespace) {
        bail!("PDS_BLOB_SCAN_DID {did:?} is not a valid DID");
    }
    let signing_key = parse_non_empty_strict(
        "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
        env.signing_key,
    )?
    .context("PDS_BLOB_SCAN_ENABLED is set without PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX")?;
    let signing_key = hex::decode(signing_key.trim())
        .ok()
        .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
        .map(|secret| Keypair::from_secret_key(&Secp256k1::new(), &secret))
        .context(
            "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX is not a secp256k1 private key in hex",
        )?;
    let retention = parse_non_empty_strict(
        "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
        env.quarantine_retention_days,
    )?
    .context("PDS_BLOB_SCAN_ENABLED is set without PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS")?;
    let quarantine_retention_days = parse_positive_usize_strict(
        "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
        Some(&retention),
        0,
    )? as u64;
    let serve_policy =
        match parse_non_empty_strict("PDS_BLOB_SCAN_SERVE_POLICY", env.serve_policy)?.as_deref() {
            None | Some("optimistic") => ServePolicy::Optimistic,
            Some(other) => bail!("PDS_BLOB_SCAN_SERVE_POLICY {other:?} is not supported"),
        };
    let mime_raw = parse_non_empty_strict("PDS_BLOB_SCAN_MIME_TYPES", env.mime_types)?;
    let mime_types = MimeAllowlist::parse(mime_raw.as_deref().unwrap_or(DEFAULT_MIME_TYPES))
        .context("PDS_BLOB_SCAN_MIME_TYPES is invalid")?;
    let max_size_bytes = parse_positive_usize_strict(
        "PDS_BLOB_SCAN_MAX_SIZE_BYTES",
        env.max_size_bytes.as_deref(),
        DEFAULT_MAX_SIZE_BYTES,
    )? as u64;
    let max_concurrency = parse_positive_usize_strict(
        "PDS_BLOB_SCAN_MAX_CONCURRENCY",
        env.max_concurrency.as_deref(),
        DEFAULT_MAX_CONCURRENCY,
    )?;
    let timeout_ms = parse_positive_usize_strict(
        "PDS_BLOB_SCAN_TIMEOUT_MS",
        env.timeout_ms.as_deref(),
        DEFAULT_TIMEOUT_MS,
    )?;
    let forward_ip = parse_bool_strict("PDS_BLOB_SCAN_FORWARD_IP", env.forward_ip.as_deref())?;
    Ok(Some(BlobScanConfig {
        url,
        did,
        signing_key,
        max_size_bytes,
        mime_types,
        serve_policy,
        max_concurrency,
        timeout: Duration::from_millis(timeout_ms as u64),
        forward_ip,
        quarantine_retention_days,
    }))
}

/// Uploads and the service token leave the host in this request, so it goes
/// over TLS unless the scanner is on this machine or plain HTTP was asked for.
fn assert_scanner_url(raw: &str, allow_http: bool) -> Result<()> {
    let url = url::Url::parse(raw).context("PDS_BLOB_SCAN_URL is not a URL")?;
    if url.query().is_some() || url.fragment().is_some() {
        bail!("PDS_BLOB_SCAN_URL must be a base URL without query or fragment");
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback || allow_http => Ok(()),
        _ => bail!("PDS_BLOB_SCAN_URL must be https"),
    }
}

#[derive(Clone)]
pub struct BlobScans {
    pub(crate) queue: ScanQueue,
    pub(crate) client: Arc<dyn BlobScanClient>,
    pub(crate) wake: Arc<Notify>,
    mime_types: MimeAllowlist,
    forward_ip: bool,
}

impl BlobScans {
    pub fn new(queue: ScanQueue, client: Arc<dyn BlobScanClient>, forward_ip: bool) -> Self {
        BlobScans {
            queue,
            client,
            wake: Arc::default(),
            mime_types: MimeAllowlist::all(),
            forward_ip,
        }
    }

    pub fn with_mime_types(mut self, mime_types: MimeAllowlist) -> Self {
        self.mime_types = mime_types;
        self
    }

    pub fn from_config(
        queue: ScanQueue,
        cfg: &BlobScanConfig,
        service_did: String,
    ) -> Result<Self> {
        let client = HttpBlobScanClient::new(
            cfg.url.clone(),
            cfg.did.clone(),
            Arc::new(PdsServiceSigner::new(service_did, cfg.signing_key)),
            cfg.max_size_bytes,
            cfg.timeout,
        )?;
        Ok(Self::new(queue, Arc::new(client), cfg.forward_ip)
            .with_mime_types(cfg.mime_types.clone()))
    }

    /// Answers the queued job, or nothing for a blob that is not scanned:
    /// an empty one, an excluded MIME type, or one larger than the scanner takes.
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
        if !self.mime_types.matches(&upload.mime_type) {
            metrics::record_blob_scan_outcome("unmatched_mime");
            return Ok(None);
        }
        if !self.client.accepts(upload.size as u64) {
            tracing::info!(
                did,
                cid = %upload.cid,
                size = upload.size,
                mime_type = %upload.mime_type,
                "skipping blob scan: exceeds max size"
            );
            metrics::record_blob_scan_outcome("oversize");
            return Ok(None);
        }
        let now = stamp(Utc::now());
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
            uploaded_at: now.clone(),
            queued_at: now,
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
            enabled: Some("true".to_owned()),
            url: Some("https://scanner.test".to_owned()),
            did: Some("did:web:scanner.test".to_owned()),
            signing_key: Some("22".repeat(32)),
            quarantine_retention_days: Some("365".to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn scanning_is_off_unless_enabled() {
        assert!(config_from(BlobScanEnv::default()).unwrap().is_none());
        let configured_but_off = BlobScanEnv {
            enabled: Some("false".to_owned()),
            ..enabled()
        };
        assert!(config_from(configured_but_off).unwrap().is_none());
    }

    #[test]
    fn an_enabled_scanner_has_defaults_and_takes_overrides() {
        let cfg = config_from(enabled()).unwrap().unwrap();
        assert_eq!(cfg.url, "https://scanner.test");
        assert_eq!(cfg.did, "did:web:scanner.test");
        assert_eq!(
            cfg.signing_key.secret_key(),
            SecretKey::from_slice(&[0x22; 32]).unwrap()
        );
        assert_eq!(cfg.max_size_bytes, 10 * 1024 * 1024);
        assert!(cfg.mime_types.matches("image/jpeg"));
        assert!(!cfg.mime_types.matches("video/mp4"));
        assert_eq!(cfg.serve_policy, ServePolicy::Optimistic);
        assert_eq!(cfg.max_concurrency, 4);
        assert_eq!(cfg.timeout, Duration::from_secs(30));
        assert!(!cfg.forward_ip);
        assert_eq!(cfg.quarantine_retention_days, 365);

        let cfg = config_from(BlobScanEnv {
            max_size_bytes: Some("1024".to_owned()),
            mime_types: Some("image/jpeg, video/*".to_owned()),
            serve_policy: Some("optimistic".to_owned()),
            max_concurrency: Some("2".to_owned()),
            timeout_ms: Some("250".to_owned()),
            forward_ip: Some("true".to_owned()),
            ..enabled()
        })
        .unwrap()
        .unwrap();
        assert_eq!(cfg.max_size_bytes, 1024);
        assert!(cfg.mime_types.matches("image/jpeg"));
        assert!(!cfg.mime_types.matches("image/png"));
        assert!(cfg.mime_types.matches("video/mp4"));
        assert_eq!(cfg.max_concurrency, 2);
        assert_eq!(cfg.timeout, Duration::from_millis(250));
        assert!(cfg.forward_ip);
    }

    #[test]
    fn typos_zeros_and_empty_values_refuse_to_start() {
        for (bad_env, expected_var) in [
            (
                BlobScanEnv {
                    enabled: Some("True".to_owned()),
                    ..Default::default()
                },
                "PDS_BLOB_SCAN_ENABLED",
            ),
            (
                BlobScanEnv {
                    enabled: Some("yes".to_owned()),
                    ..Default::default()
                },
                "PDS_BLOB_SCAN_ENABLED",
            ),
            (
                BlobScanEnv {
                    timeout_ms: Some("0".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_TIMEOUT_MS",
            ),
            (
                BlobScanEnv {
                    max_size_bytes: Some("0".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_MAX_SIZE_BYTES",
            ),
            (
                BlobScanEnv {
                    max_size_bytes: Some("10MB".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_MAX_SIZE_BYTES",
            ),
            (
                BlobScanEnv {
                    max_concurrency: Some("0".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_MAX_CONCURRENCY",
            ),
            (
                BlobScanEnv {
                    did: Some("".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_DID",
            ),
            (
                BlobScanEnv {
                    did: Some("not-a-did".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_DID",
            ),
            (
                BlobScanEnv {
                    mime_types: Some("image".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_MIME_TYPES",
            ),
            (
                BlobScanEnv {
                    forward_ip: Some("yes".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_FORWARD_IP",
            ),
            (
                BlobScanEnv {
                    allow_http: Some("TRUE".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_ALLOW_HTTP",
            ),
            (
                BlobScanEnv {
                    signing_key: None,
                    ..enabled()
                },
                "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            ),
            (
                BlobScanEnv {
                    signing_key: Some(" ".to_owned()),
                    ..enabled()
                },
                "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            ),
            (
                BlobScanEnv {
                    signing_key: Some("not-a-key".to_owned()),
                    ..enabled()
                },
                "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            ),
            (
                BlobScanEnv {
                    signing_key: Some("00".repeat(32)),
                    ..enabled()
                },
                "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            ),
            (
                BlobScanEnv {
                    quarantine_retention_days: Some("".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
            ),
            (
                BlobScanEnv {
                    quarantine_retention_days: Some("0".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
            ),
            (
                BlobScanEnv {
                    quarantine_retention_days: Some("abc".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
            ),
        ] {
            let error = config_from(bad_env).err().unwrap().to_string();
            assert!(error.contains(expected_var), "{expected_var}: {error}");
        }
    }

    #[test]
    fn the_scanner_is_reached_over_tls_unless_it_is_local_or_plain_http_is_asked_for() {
        let with_url = |url: &str, allow_http: Option<&str>| {
            config_from(BlobScanEnv {
                url: Some(url.to_owned()),
                allow_http: allow_http.map(str::to_owned),
                ..enabled()
            })
            .map(|cfg| cfg.is_some())
        };
        for local in [
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:8080",
        ] {
            assert!(with_url(local, None).unwrap(), "{local}");
        }
        assert!(with_url("http://scanner.internal", Some("true")).unwrap());
        for refused in [
            "http://scanner.internal",
            "ftp://scanner.test",
            "not a url",
            "data:text/plain,hi",
            "https://scanner.test?foo=bar",
        ] {
            let error = with_url(refused, None).unwrap_err().to_string();
            assert!(error.contains("PDS_BLOB_SCAN_URL"), "{refused}: {error}");
        }
    }

    #[test]
    fn missing_or_unsupported_settings_are_rejected_with_their_names() {
        for (bad, expected) in [
            (
                BlobScanEnv {
                    url: None,
                    ..enabled()
                },
                "PDS_BLOB_SCAN_URL",
            ),
            (
                BlobScanEnv {
                    did: None,
                    ..enabled()
                },
                "PDS_BLOB_SCAN_DID",
            ),
            (
                BlobScanEnv {
                    quarantine_retention_days: None,
                    ..enabled()
                },
                "PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS",
            ),
            (
                BlobScanEnv {
                    serve_policy: Some("hold".to_owned()),
                    ..enabled()
                },
                "PDS_BLOB_SCAN_SERVE_POLICY",
            ),
        ] {
            let error = config_from(bad).err().unwrap().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[tokio::test]
    async fn enqueue_filters_empty_and_mime_and_withdraw_logs_queue_errors() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use rsky_common::ipld::sha256_to_cid;
        use sha2::{Digest, Sha256};

        struct AcceptAll;
        #[async_trait]
        impl BlobScanClient for AcceptAll {
            fn accepts(&self, _size: u64) -> bool {
                true
            }
            async fn scan(
                &self,
                _req: &client::BlobScanRequest,
                _body: Bytes,
            ) -> Result<client::ScanResult, client::ScanClientError> {
                unreachable!()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("blob-scans.sqlite");
        let queue = ScanQueue::open(&db_path).await.unwrap();
        let scans = BlobScans::new(queue.clone(), Arc::new(AcceptAll), false)
            .with_mime_types(MimeAllowlist::parse("image/*").unwrap());

        let empty = BlobMetadata {
            temp_key: "tmp-empty".to_owned(),
            size: 0,
            cid: sha256_to_cid(Sha256::digest(b"").to_vec()),
            mime_type: "image/jpeg".to_owned(),
            width: None,
            height: None,
        };
        assert!(scans
            .enqueue("did:plc:alice", &empty, 0, "127.0.0.1")
            .await
            .unwrap()
            .is_none());

        let video = BlobMetadata {
            temp_key: "tmp-video".to_owned(),
            size: 1024,
            cid: sha256_to_cid(Sha256::digest(b"mp4").to_vec()),
            mime_type: "video/mp4".to_owned(),
            width: None,
            height: None,
        };
        assert!(scans
            .enqueue("did:plc:alice", &video, 0, "127.0.0.1")
            .await
            .unwrap()
            .is_none());

        let upload = BlobMetadata {
            temp_key: "tmp-1".to_owned(),
            size: 4,
            cid: sha256_to_cid(Sha256::digest(b"test").to_vec()),
            mime_type: "image/png".to_owned(),
            width: None,
            height: None,
        };
        let job = scans
            .enqueue("did:plc:alice", &upload, 0, "127.0.0.1")
            .await
            .unwrap()
            .unwrap();

        let raw_db = crate::db::sqlite::Db::open(&db_path).unwrap();
        raw_db
            .run(|conn| {
                conn.execute("DROP TABLE blob_scan_job", [])?;
                Ok(())
            })
            .await
            .unwrap();
        scans.withdraw(&job).await;

        let any = MimeAllowlist::parse("*/*").unwrap();
        assert!(any.matches("application/octet-stream"));
        assert!(MimeAllowlist::parse("*/png").is_err());
        assert!(MimeAllowlist::parse("image/png/extra").is_err());
    }
}
