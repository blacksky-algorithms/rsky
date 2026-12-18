use deadpool_postgres::{Config, Pool, Runtime};
use rsky_moderation_core::ModError;
use rustls::RootCertStore;
use std::io::BufReader;
use std::sync::Arc;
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

pub fn create_pg_pool(url: &str, tls_mode: &PgTlsMode) -> Result<Pool, ModError> {
    let mut cfg = Config::new();
    cfg.url = Some(url.to_owned());
    match tls_mode {
        PgTlsMode::Disable => cfg
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .map_err(|e| ModError::Unavailable(format!("postgres pool init failed: {e}"))),
        PgTlsMode::Require { ca_cert_pem } => {
            let connector = build_rustls_connector(ca_cert_pem.as_deref())?;
            cfg.create_pool(Some(Runtime::Tokio1), connector)
                .map_err(|e| ModError::Unavailable(format!("postgres TLS pool init failed: {e}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_mode_parses_env_and_url() {
        assert_eq!(
            PgTlsMode::from_settings("postgres://localhost/db", None, None).ok(),
            Some(PgTlsMode::Disable)
        );
        assert_eq!(
            PgTlsMode::from_settings("postgres://localhost/db?sslmode=require", None, None).ok(),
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
        assert!(build_rustls_connector(None).is_ok());
    }
}
