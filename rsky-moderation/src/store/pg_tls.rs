use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Timeouts};
use rsky_moderation_core::ModError;
use rustls::RootCertStore;
use std::io::BufReader;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::config::SslMode;
use tokio_postgres::NoTls;
use tokio_postgres_rustls::MakeRustlsConnect;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PgTlsMode {
    #[default]
    Disable,
    Require {
        ca_cert_pem: Option<String>,
    },
}

impl PgTlsMode {
    pub fn from_settings(
        url: &str,
        ssl_mode: Option<&str>,
        ca_cert_pem: Option<String>,
    ) -> Result<Self, ModError> {
        let mode_from_url = url.split_once('?').and_then(|(_, q)| {
            q.split('&')
                .find_map(|kv| kv.strip_prefix("sslmode="))
                .map(str::to_ascii_lowercase)
        });
        let raw = ssl_mode
            .map(str::to_ascii_lowercase)
            .or(mode_from_url)
            .unwrap_or_else(|| "disable".to_owned());
        match raw.as_str() {
            "disable" => Ok(Self::Disable),
            "prefer" | "require" | "verify-ca" | "verify-full" => Ok(Self::Require { ca_cert_pem }),
            other => Err(ModError::InvalidRequest(format!(
                "unsupported Postgres sslmode: {other}"
            ))),
        }
    }
}

pub fn strip_sslmode_param(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_owned();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| {
            !kv.is_empty()
                && !kv
                    .split_once('=')
                    .is_some_and(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
        })
        .collect();
    if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

pub fn parse_pg_config(
    url: &str,
    tls_mode: &PgTlsMode,
) -> Result<tokio_postgres::Config, ModError> {
    let cleaned = strip_sslmode_param(url);
    let mut cfg = tokio_postgres::Config::from_str(&cleaned)
        .map_err(|e| ModError::InvalidRequest(format!("invalid Postgres URL: {e}")))?;
    match tls_mode {
        PgTlsMode::Disable => {
            cfg.ssl_mode(SslMode::Disable);
        }
        PgTlsMode::Require { .. } => {
            cfg.ssl_mode(SslMode::Require);
        }
    }
    Ok(cfg)
}

pub(crate) fn build_root_cert_store(ca_cert_pem: Option<&str>) -> Result<RootCertStore, ModError> {
    let mut root_store = RootCertStore::empty();
    match ca_cert_pem {
        Some(pem) => {
            let mut reader = BufReader::new(pem.as_bytes());
            let certs = rustls_pemfile::certs(&mut reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ModError::InvalidRequest(format!("invalid Postgres CA PEM: {e}")))?;
            if certs.is_empty() {
                return Err(ModError::InvalidRequest(
                    "Postgres CA PEM contains no certificates".to_owned(),
                ));
            }
            for cert in certs {
                root_store.add(cert).map_err(|e| {
                    ModError::InvalidRequest(format!("invalid Postgres CA cert: {e}"))
                })?;
            }
        }
        None => {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    Ok(root_store)
}

pub fn build_rustls_connector(ca_cert_pem: Option<&str>) -> Result<MakeRustlsConnect, ModError> {
    let root_store = build_root_cert_store(ca_cert_pem)?;
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| ModError::Internal(format!("rustls protocol config error: {e}")))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_config))
}

pub const DEFAULT_PG_POOL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn default_pool_timeouts() -> Timeouts {
    Timeouts {
        wait: Some(DEFAULT_PG_POOL_WAIT_TIMEOUT),
        create: Some(Duration::from_secs(10)),
        recycle: Some(Duration::from_secs(5)),
    }
}

pub fn create_pg_pool(url: &str, tls_mode: &PgTlsMode) -> Result<Pool, ModError> {
    let pg_cfg = parse_pg_config(url, tls_mode)?;
    let mgr_cfg = ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    };
    let timeouts = default_pool_timeouts();
    match tls_mode {
        PgTlsMode::Disable => {
            let mgr = Manager::from_config(pg_cfg, NoTls, mgr_cfg);
            Pool::builder(mgr)
                .max_size(16)
                .timeouts(timeouts)
                .runtime(deadpool_postgres::Runtime::Tokio1)
                .build()
                .map_err(|e| ModError::Unavailable(format!("postgres pool init failed: {e}")))
        }
        PgTlsMode::Require { ca_cert_pem } => {
            let connector = build_rustls_connector(ca_cert_pem.as_deref())?;
            let mgr = Manager::from_config(pg_cfg, connector, mgr_cfg);
            Pool::builder(mgr)
                .max_size(16)
                .timeouts(timeouts)
                .runtime(deadpool_postgres::Runtime::Tokio1)
                .build()
                .map_err(|e| ModError::Unavailable(format!("postgres TLS pool init failed: {e}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_mode_parses_env_and_url_and_overrides_config() {
        assert_eq!(
            PgTlsMode::from_settings("postgres://localhost/db", None, None).ok(),
            Some(PgTlsMode::Disable)
        );
        assert_eq!(
            PgTlsMode::from_settings("postgres://localhost/db?sslmode=verify-full", None, None)
                .ok(),
            Some(PgTlsMode::Require { ca_cert_pem: None })
        );
        assert_eq!(
            PgTlsMode::from_settings(
                "postgres://localhost/db?sslmode=require",
                Some("disable"),
                None
            )
            .ok(),
            Some(PgTlsMode::Disable)
        );
        let cfg_req = parse_pg_config(
            "postgres://u:p@localhost:5432/db?sslmode=disable&application_name=test",
            &PgTlsMode::Require { ca_cert_pem: None },
        )
        .expect("parse require");
        assert_eq!(cfg_req.get_ssl_mode(), SslMode::Require);
        let cfg_vf = parse_pg_config(
            "postgres://u:p@localhost:5432/db?sslmode=verify-full",
            &PgTlsMode::Require { ca_cert_pem: None },
        )
        .expect("parse verify-full");
        assert_eq!(cfg_vf.get_ssl_mode(), SslMode::Require);
        let cfg_dis = parse_pg_config(
            "postgres://u:p@localhost:5432/db?sslmode=require",
            &PgTlsMode::Disable,
        )
        .expect("parse disable");
        assert_eq!(cfg_dis.get_ssl_mode(), SslMode::Disable);
        assert!(build_rustls_connector(None).is_ok());
        assert!(default_pool_timeouts().wait.is_some());
        let pool =
            create_pg_pool("postgres://u:p@localhost:5432/db", &PgTlsMode::Disable).expect("pool");
        assert!(pool.timeouts().wait.is_some());
    }

    #[test]
    fn root_cert_store_pins_strictly_to_custom_ca_and_rejects_empty_pem() {
        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIC9jCCAd6gAwIBAgIUf88aFgKzMXS3cyDvZoEVZFAp0JswDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQcnNreS1tb2QtdGVzdC1jYTAeFw0yNjEyMjAyMDI1NTZa
Fw0zNjEyMTcyMDI1NTZaMBsxGTAXBgNVBAMMEHJza3ktbW9kLXRlc3QtY2EwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQChz2nhtdwVn+M7TibkCZvun4cz
iOFKwSsTXbqpE5NfUcxwXxnMJKSzMQYPPJFlYXEfi12BKvePDZhOBjWCGiiEAScd
eynQ9lW9vnG82+B6wOcBgN1N1IQZN7fEsCw0eCAq31jjQ4M2fXVvum2DaEFEFD2r
/lEqokoUXTZQJRePbTNzuWGw4ohFhlxDcEogStJrzTjBnpEcUfpaBEVmX2f4M1fC
h4t1v39LQwozNgOqUkqxDB50FhRnTzzzygtrfZxuM1DoH3v2JeHN+22K/PUHZyl2
XeIklRvX4c6Paq5Ml1eVotkp003d1rAR+QVaNo+0pmxZc53bGer8Bcsg2VHFAgMB
AAGjMjAwMB0GA1UdDgQWBBRRtfkBXaldk6LXepKkLgYOZIeiEDAPBgNVHRMBAf8E
BTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBehJOsRAr5N4XXPRQaeqFvRZiAX1kf
qXZnDQLr17l4elaNBUnacOzcvoqMhvGIgx0couas7Vmn2jVO1Sj0tze8oOa/4rY+
LbgcLpZyJHhj1EIvpZ8NE4DHc1G4ekdp8fzzWW3j9gWCMxPNLVae3t3zoELGdDZI
jJJsQWonVXCv9Xmj+cn1HmyhCP39XJftjGxzJ4dUE2X9q2NJTdIeDfdC9Wh1agST
qH8Dp0Zgjzxs8SHMNk7qj7xO8VfoR/4GGMNipuwnTWPCBO2OU4hjrbdQnlcDJHfk
Gj0RkXIHWMChPHyr+i4Iw4xxMczkUhFwXP+rI6q/JqZolXmHvHw+a/60
-----END CERTIFICATE-----
";

        let default_store = build_root_cert_store(None).expect("default webpki roots");
        assert!(default_store.len() > 10);

        for empty in ["", "# comment only\n   \n"] {
            assert!(matches!(
                build_root_cert_store(Some(empty)),
                Err(ModError::InvalidRequest(ref m)) if m.contains("no certificates")
            ));
        }

        let pinned = build_root_cert_store(Some(TEST_CA_PEM)).expect("custom ca store");
        assert_eq!(pinned.len(), 1);
        assert!(build_rustls_connector(Some(TEST_CA_PEM)).is_ok());
    }
}
