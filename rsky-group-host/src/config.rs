//! Service configuration, read once from the environment.

use crate::error::{GroupHostError, Result};
use std::net::SocketAddr;
use std::path::PathBuf;

pub const DEFAULT_MAX_RECOVERY_KEYS: usize = 4;
const DEFAULT_BIND_ADDR: &str = "0.0.0.0:2600";
const DEFAULT_PLC_URL: &str = "https://plc.directory";
const DEFAULT_DATA_DIR: &str = "data";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupHostConfig {
    pub bind_addr: SocketAddr,
    pub public_url: String,
    pub service_did: String,
    pub hostname: String,
    pub handle_domains: Vec<String>,
    pub plc_url: String,
    pub sqlite_path: PathBuf,
    pub data_dir: PathBuf,
    pub max_recovery_keys: usize,
    pub service_key_hex: Option<String>,
    pub oauth_issuer_url: Option<String>,
    pub sync_ack_timeout_ms: Option<u64>,
    pub handle_resolvers: Vec<String>,
    pub allow_local_http: bool,
}

impl GroupHostConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// Reads `GROUP_HOST_*` variables through `var`. Only `GROUP_HOST_PUBLIC_URL`
    /// is required; everything else derives from it or has a default.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |name: &str| {
            var(&format!("GROUP_HOST_{name}"))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let invalid = |name: &str, why: String| {
            GroupHostError::BadRequest(format!("GROUP_HOST_{name}: {why}"))
        };

        let public_url = get("PUBLIC_URL")
            .ok_or_else(|| invalid("PUBLIC_URL", "required".into()))?
            .trim_end_matches('/')
            .to_string();
        let url_host = hostname_of(&public_url)
            .ok_or_else(|| invalid("PUBLIC_URL", format!("no host in {public_url}")))?;
        let hostname = get("HOSTNAME").unwrap_or(url_host);
        let bind_addr = get("BIND_ADDR")
            .unwrap_or_else(|| DEFAULT_BIND_ADDR.into())
            .parse()
            .map_err(|e| invalid("BIND_ADDR", format!("{e}")))?;
        let service_did = get("SERVICE_DID")
            .unwrap_or_else(|| format!("did:web:{}", hostname.replace(':', "%3A")));
        let handle_domains = match get("HANDLE_DOMAINS") {
            Some(list) => list
                .split(',')
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .collect(),
            None => {
                let host_without_port = hostname.split(':').next().unwrap_or(&hostname);
                vec![format!(".{host_without_port}")]
            }
        };
        let data_dir: PathBuf = get("DATA_DIR")
            .unwrap_or_else(|| DEFAULT_DATA_DIR.into())
            .into();
        let sqlite_path = get("SQLITE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("group-host.sqlite"));
        let max_recovery_keys = match get("MAX_RECOVERY_KEYS") {
            Some(n) => n
                .parse()
                .map_err(|e| invalid("MAX_RECOVERY_KEYS", format!("{e}")))?,
            None => DEFAULT_MAX_RECOVERY_KEYS,
        };
        let sync_ack_timeout_ms = get("SYNC_ACK_TIMEOUT_MS")
            .map(|n| {
                n.parse()
                    .map_err(|e| invalid("SYNC_ACK_TIMEOUT_MS", format!("{e}")))
            })
            .transpose()?;

        let handle_resolvers = match get("HANDLE_RESOLVERS") {
            Some(list) => list
                .split(',')
                .map(|r| r.trim().trim_end_matches('/').to_string())
                .filter(|r| !r.is_empty())
                .collect(),
            None => Vec::new(),
        };
        let allow_local_http = matches!(get("DID_WEB_SCHEME").as_deref(), Some("http"))
            || matches!(
                get("ALLOW_LOCAL_HTTP").as_deref(),
                Some("1" | "true" | "TRUE" | "yes")
            );

        Ok(Self {
            bind_addr,
            public_url,
            service_did,
            hostname,
            handle_domains,
            plc_url: get("PLC_URL").unwrap_or_else(|| DEFAULT_PLC_URL.into()),
            sqlite_path,
            data_dir,
            max_recovery_keys,
            service_key_hex: get("SERVICE_KEY_HEX"),
            oauth_issuer_url: get("OAUTH_ISSUER_URL"),
            sync_ack_timeout_ms,
            handle_resolvers,
            allow_local_http,
        })
    }

    pub fn for_test(hostname: &str) -> Self {
        Self {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            public_url: format!("https://{hostname}"),
            service_did: format!("did:web:{hostname}"),
            hostname: hostname.to_string(),
            handle_domains: vec![format!(".{hostname}")],
            plc_url: crate::lifecycle::plc::LOCAL_PLC.into(),
            sqlite_path: PathBuf::from(":memory:"),
            data_dir: std::env::temp_dir(),
            max_recovery_keys: DEFAULT_MAX_RECOVERY_KEYS,
            service_key_hex: None,
            oauth_issuer_url: None,
            sync_ack_timeout_ms: None,
            handle_resolvers: Vec::new(),
            allow_local_http: false,
        }
    }
}

fn hostname_of(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let host = rest.split('/').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn from(pairs: &[(&str, &str)]) -> Result<GroupHostConfig> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (format!("GROUP_HOST_{k}"), v.to_string()))
            .collect();
        GroupHostConfig::from_vars(|k| map.get(k).cloned())
    }

    #[test]
    fn defaults_derive_from_public_url() {
        let c = from(&[("PUBLIC_URL", "https://groups.example.com/")]).unwrap();
        assert_eq!(c.public_url, "https://groups.example.com");
        assert_eq!(c.hostname, "groups.example.com");
        assert_eq!(c.service_did, "did:web:groups.example.com");
        assert_eq!(c.handle_domains, vec![".groups.example.com"]);
        assert_eq!(c.bind_addr.to_string(), DEFAULT_BIND_ADDR);
        assert_eq!(c.sqlite_path, PathBuf::from("data/group-host.sqlite"));
        assert_eq!(c.max_recovery_keys, 4);
        assert_eq!(c.plc_url, DEFAULT_PLC_URL);
        assert_eq!(c.service_key_hex, None);
        assert_eq!(c.sync_ack_timeout_ms, None);

        let local = from(&[("PUBLIC_URL", "http://localhost:2600")]).unwrap();
        assert_eq!(local.service_did, "did:web:localhost%3A2600");
        assert_eq!(local.handle_domains, vec![".localhost"]);
    }

    #[test]
    fn explicit_values_win() {
        let c = from(&[
            ("PUBLIC_URL", "http://localhost:2600"),
            ("HOSTNAME", "localhost:2600"),
            ("BIND_ADDR", "127.0.0.1:9000"),
            ("HANDLE_DOMAINS", ".a.test, .b.test,"),
            ("SQLITE_PATH", "/tmp/g.sqlite"),
            ("MAX_RECOVERY_KEYS", "2"),
            ("SERVICE_KEY_HEX", "ab"),
            ("OAUTH_ISSUER_URL", "https://issuer.test"),
            ("SYNC_ACK_TIMEOUT_MS", "250"),
        ])
        .unwrap();
        assert_eq!(c.service_did, "did:web:localhost%3A2600");
        assert_eq!(c.bind_addr.port(), 9000);
        assert_eq!(c.handle_domains, vec![".a.test", ".b.test"]);
        assert_eq!(c.sqlite_path, PathBuf::from("/tmp/g.sqlite"));
        assert_eq!(c.max_recovery_keys, 2);
        assert_eq!(c.service_key_hex.as_deref(), Some("ab"));
        assert_eq!(c.oauth_issuer_url.as_deref(), Some("https://issuer.test"));
        assert_eq!(c.sync_ack_timeout_ms, Some(250));
    }

    #[test]
    fn invalid_values_are_rejected() {
        assert!(from(&[]).is_err());
        assert!(from(&[("PUBLIC_URL", "https://")]).is_err());
        assert!(from(&[("PUBLIC_URL", "groups.test")]).is_err());
        for (k, v) in [
            ("BIND_ADDR", "nope"),
            ("MAX_RECOVERY_KEYS", "x"),
            ("SYNC_ACK_TIMEOUT_MS", "-1"),
        ] {
            assert!(
                from(&[("PUBLIC_URL", "https://h.test"), (k, v)]).is_err(),
                "{k}"
            );
        }
    }

    #[test]
    fn for_test_is_self_consistent() {
        let c = GroupHostConfig::for_test("groups.test");
        assert_eq!(c.public_url, "https://groups.test");
        assert_eq!(c.service_did, "did:web:groups.test");
    }
}
