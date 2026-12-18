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

pub fn build_rustls_connector(ca_cert_pem: Option<&str>) -> Result<MakeRustlsConnect, ModError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_cert_pem {
        let mut reader = BufReader::new(pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ModError::InvalidRequest(format!("invalid Postgres CA PEM: {e}")))?;
        for cert in certs {
            root_store
                .add(cert)
                .map_err(|e| ModError::InvalidRequest(format!("invalid Postgres CA cert: {e}")))?;
        }
    }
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
}
