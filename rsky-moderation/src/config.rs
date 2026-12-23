use rsky_moderation_core::{Did, ModError};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Default)]
pub struct ServiceTokens {
    pub moderator_app_token: Option<String>,
    pub peer_moderator_token: Option<String>,
    pub legacy_basic_admin_password: Option<String>,
}

impl fmt::Debug for ServiceTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTokens")
            .field(
                "moderator_app_token",
                &self.moderator_app_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "peer_moderator_token",
                &self.peer_moderator_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "legacy_basic_admin_password",
                &self
                    .legacy_basic_admin_password
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PeerModPolicy {
    pub allowed_label_vals: BTreeSet<String>,
    pub allowed_space_uris: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub enable_daemons: bool,
    pub event_pusher_interval_ms: u64,
    pub event_reverser_interval_ms: u64,
    pub strike_expiry_interval_ms: u64,
    pub mv_refresher_interval_ms: u64,
    pub queue_router_interval_ms: u64,
}

pub const DEFAULT_MV_REFRESHER_INTERVAL_MS: u64 = 1_800_000;

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enable_daemons: false,
            event_pusher_interval_ms: 5_000,
            event_reverser_interval_ms: 15_000,
            strike_expiry_interval_ms: 60_000,
            mv_refresher_interval_ms: DEFAULT_MV_REFRESHER_INTERVAL_MS,
            queue_router_interval_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TenantView {
    pub labeler_did: Did,
    pub peer_mod_policy: PeerModPolicy,
}

#[derive(Clone)]
pub struct TenantConfig {
    pub labeler_did: Did,
    pub public_url: String,
    pub appview_url: Option<String>,
    pub appview_did: Option<String>,
    pub appview_push_events: bool,
    pub pds_url: Option<String>,
    pub pds_did: Option<String>,
    pub signing_key_hex: Option<String>,
    pub service_tokens: ServiceTokens,
    pub peer_mod_policy: PeerModPolicy,
    pub daemons: DaemonConfig,
}

impl TenantConfig {
    pub fn view(&self) -> TenantView {
        TenantView {
            labeler_did: self.labeler_did.clone(),
            peer_mod_policy: self.peer_mod_policy.clone(),
        }
    }

    pub fn pds_target(&self) -> Option<crate::daemons::XrpcServiceTarget> {
        Some(crate::daemons::XrpcServiceTarget {
            url: self.pds_url.clone()?,
            did: self.pds_did.clone()?,
        })
    }

    pub fn appview_target(&self) -> Option<crate::daemons::XrpcServiceTarget> {
        Some(crate::daemons::XrpcServiceTarget {
            url: self.appview_url.clone()?,
            did: self.appview_did.clone()?,
        })
    }

    pub fn has_appview_push_target(&self) -> bool {
        self.appview_push_events && self.appview_target().is_some()
    }

    pub fn resolve_takedown_push_targets(&self, requested: &[String]) -> Vec<&'static str> {
        let has_pds = self.pds_target().is_some();
        let has_appview = self.has_appview_push_target();
        if requested.is_empty() {
            let mut out = Vec::with_capacity(2);
            if has_pds {
                out.push("pds_takedown");
            }
            if has_appview {
                out.push("appview_takedown");
            }
            out
        } else {
            let mut out = Vec::with_capacity(2);
            for svc in requested {
                let mapped = match svc.as_str() {
                    "pds" if has_pds => Some("pds_takedown"),
                    "appview" if has_appview => Some("appview_takedown"),
                    _ => None,
                };
                if let Some(et) = mapped {
                    if !out.contains(&et) {
                        out.push(et);
                    }
                }
            }
            out
        }
    }
}

impl fmt::Debug for TenantConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantConfig")
            .field("labeler_did", &self.labeler_did)
            .field("public_url", &self.public_url)
            .field("appview_url", &self.appview_url)
            .field("appview_did", &self.appview_did)
            .field("appview_push_events", &self.appview_push_events)
            .field("pds_url", &self.pds_url)
            .field("pds_did", &self.pds_did)
            .field(
                "signing_key_hex",
                &self.signing_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("service_tokens", &self.service_tokens)
            .field("peer_mod_policy", &self.peer_mod_policy)
            .field("daemons", &self.daemons)
            .finish()
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "config.rs is the single sanctioned location to read process environment variables"
)]
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn parse_bool_value(value: Option<&str>, default: bool) -> bool {
    match value {
        Some("1") | Some("true") | Some("TRUE") | Some("yes") => true,
        Some("0") | Some("false") | Some("FALSE") | Some("no") => false,
        _ => default,
    }
}

fn parse_bool_env(key: &str, default: bool) -> bool {
    parse_bool_value(non_empty_env(key).as_deref(), default)
}

fn parse_u64_env(key: &str, default: u64) -> u64 {
    non_empty_env(key)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

pub fn is_sslmode_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("sslmode")
}

pub fn extract_url_sslmode(url: &str) -> Option<String> {
    url.split_once('?').and_then(|(_, q)| {
        q.split('&').find_map(|kv| {
            kv.split_once('=')
                .filter(|(k, v)| is_sslmode_key(k) && !v.trim().is_empty())
                .map(|(_, v)| v.trim().to_ascii_lowercase())
        })
    })
}

/// Resolves PostgreSQL SSL mode with precedence:
/// `OZONE_DB_SSL_MODE > URL ?sslmode= > PGSSLMODE > None` (default `disable`).
pub fn resolve_ssl_mode(
    url: &str,
    explicit_env: Option<&str>,
    pgsslmode_env: Option<&str>,
) -> Option<String> {
    explicit_env
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| extract_url_sslmode(url))
        .or_else(|| {
            pgsslmode_env
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_ascii_lowercase)
        })
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub database_url: String,
    pub db_ssl_mode: Option<String>,
    pub db_ca_cert_path: Option<String>,
    pub port: u16,
    pub did_plc_url: String,
    pub sequencer_subscriber_buffer: usize,
    pub allow_loopback_http: bool,
    pub allow_pending_scheduled_actions: bool,
}

impl fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("database_url", &"[REDACTED]")
            .field("db_ssl_mode", &self.db_ssl_mode)
            .field("db_ca_cert_path", &self.db_ca_cert_path)
            .field("port", &self.port)
            .field("did_plc_url", &self.did_plc_url)
            .field(
                "sequencer_subscriber_buffer",
                &self.sequencer_subscriber_buffer,
            )
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field(
                "allow_pending_scheduled_actions",
                &self.allow_pending_scheduled_actions,
            )
            .finish()
    }
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, ModError> {
        let database_url = non_empty_env("OZONE_DB_POSTGRES_URL")
            .or_else(|| non_empty_env("DATABASE_URL"))
            .ok_or_else(|| {
                ModError::InvalidRequest(
                    "OZONE_DB_POSTGRES_URL or DATABASE_URL is required".to_owned(),
                )
            })?;
        let port = non_empty_env("OZONE_PORT")
            .map(|p| {
                p.parse::<u16>()
                    .map_err(|_| ModError::InvalidRequest("OZONE_PORT must be a u16".to_owned()))
            })
            .transpose()?
            .unwrap_or(3000);
        let sequencer_subscriber_buffer =
            usize::try_from(parse_u64_env("RSKY_MOD_SEQ_SUBSCRIBER_BUFFER", 1024))
                .unwrap_or(1024)
                .max(2);
        let db_ssl_mode = resolve_ssl_mode(
            &database_url,
            non_empty_env("OZONE_DB_SSL_MODE").as_deref(),
            non_empty_env("PGSSLMODE").as_deref(),
        );
        Ok(Self {
            database_url,
            db_ssl_mode,
            db_ca_cert_path: non_empty_env("OZONE_DB_CA_CERT_PATH")
                .or_else(|| non_empty_env("PGSSLROOTCERT")),
            port,
            did_plc_url: non_empty_env("OZONE_DID_PLC_URL")
                .unwrap_or_else(|| "https://plc.directory".to_owned()),
            sequencer_subscriber_buffer,
            allow_loopback_http: parse_bool_env("RSKY_MOD_ALLOW_LOOPBACK_HTTP", false),
            allow_pending_scheduled_actions: parse_bool_env(
                "RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS",
                false,
            ),
        })
    }
}

impl TenantConfig {
    pub fn from_env() -> Result<Self, ModError> {
        let did_str = non_empty_env("OZONE_SERVER_DID")
            .ok_or_else(|| ModError::InvalidRequest("OZONE_SERVER_DID is required".to_owned()))?;
        let labeler_did = Did::parse(did_str)?;
        let public_url =
            non_empty_env("OZONE_PUBLIC_URL").unwrap_or_else(|| "http://localhost:3000".to_owned());
        let default_daemons = DaemonConfig::default();
        Ok(Self {
            labeler_did,
            public_url,
            appview_url: non_empty_env("OZONE_APPVIEW_URL"),
            appview_did: non_empty_env("OZONE_APPVIEW_DID"),
            appview_push_events: parse_bool_env("OZONE_APPVIEW_PUSH_EVENTS", false),
            pds_url: non_empty_env("OZONE_PDS_URL"),
            pds_did: non_empty_env("OZONE_PDS_DID"),
            signing_key_hex: non_empty_env("OZONE_SIGNING_KEY_HEX"),
            service_tokens: ServiceTokens {
                moderator_app_token: non_empty_env("RSKY_MOD_MODERATOR_APP_TOKEN"),
                peer_moderator_token: non_empty_env("RSKY_MOD_PEER_MODERATOR_TOKEN"),
                legacy_basic_admin_password: non_empty_env("OZONE_ADMIN_PASSWORD"),
            },
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig {
                enable_daemons: parse_bool_env("RSKY_MOD_ENABLE_DAEMONS", false),
                event_pusher_interval_ms: parse_u64_env(
                    "RSKY_MOD_EVENT_PUSHER_INTERVAL_MS",
                    default_daemons.event_pusher_interval_ms,
                ),
                event_reverser_interval_ms: parse_u64_env(
                    "RSKY_MOD_EVENT_REVERSER_INTERVAL_MS",
                    default_daemons.event_reverser_interval_ms,
                ),
                strike_expiry_interval_ms: parse_u64_env(
                    "RSKY_MOD_STRIKE_EXPIRY_INTERVAL_MS",
                    default_daemons.strike_expiry_interval_ms,
                ),
                mv_refresher_interval_ms: parse_u64_env(
                    "RSKY_MOD_MV_REFRESHER_INTERVAL_MS",
                    default_daemons.mv_refresher_interval_ms,
                ),
                queue_router_interval_ms: parse_u64_env(
                    "RSKY_MOD_QUEUE_ROUTER_INTERVAL_MS",
                    default_daemons.queue_router_interval_ms,
                ),
            },
        })
    }
}

#[cfg(all(test, feature = "postgres"))]
#[expect(
    clippy::disallowed_methods,
    reason = "centralized test database URL lookup"
)]
pub(crate) fn test_database_url() -> Result<String, std::env::VarError> {
    std::env::var("RSKY_MOD_TEST_DATABASE_URL")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_value_defaults_false_and_parses_truthy_and_falsy() {
        assert!(!parse_bool_value(None, false));
        assert!(parse_bool_value(None, true));
        assert!(!parse_bool_value(Some("unexpected"), false));

        for truthy in ["1", "true", "TRUE", "yes"] {
            assert!(
                parse_bool_value(Some(truthy), false),
                "expected {truthy:?} to parse as true"
            );
        }
        for falsy in ["0", "false", "FALSE", "no"] {
            assert!(
                !parse_bool_value(Some(falsy), true),
                "expected {falsy:?} to parse as false"
            );
        }
    }

    #[test]
    fn runtime_config_debug_includes_allow_pending_scheduled_actions_and_redacts_db_url() {
        let cfg = RuntimeConfig {
            database_url: "postgres://user:secret@localhost/ozone".to_owned(),
            db_ssl_mode: None,
            db_ca_cert_path: None,
            port: 3000,
            did_plc_url: "https://plc.directory".to_owned(),
            sequencer_subscriber_buffer: 256,
            allow_loopback_http: false,
            allow_pending_scheduled_actions: parse_bool_env(
                "RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS_UNSET_TEST_KEY",
                false,
            ),
        };
        assert!(!cfg.allow_pending_scheduled_actions);
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("allow_pending_scheduled_actions: false"));
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn resolve_takedown_push_targets_gates_appview_and_requires_did_pairs() -> Result<(), ModError>
    {
        let mut t = TenantConfig {
            labeler_did: Did::parse("did:plc:d2mkddsbmnrgr3domzg5qexf")?,
            public_url: "https://mod.example.test".to_owned(),
            appview_url: Some("https://appview.example.test".to_owned()),
            appview_did: Some("did:web:appview.example.test".to_owned()),
            appview_push_events: false,
            pds_url: Some("https://pds.example.test".to_owned()),
            pds_did: Some("did:web:pds.example.test".to_owned()),
            signing_key_hex: None,
            service_tokens: ServiceTokens::default(),
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        };

        assert_eq!(t.resolve_takedown_push_targets(&[]), vec!["pds_takedown"]);
        assert!(t
            .resolve_takedown_push_targets(&["appview".to_owned()])
            .is_empty());

        t.appview_push_events = true;
        assert_eq!(
            t.resolve_takedown_push_targets(&[]),
            vec!["pds_takedown", "appview_takedown"]
        );
        assert_eq!(
            t.resolve_takedown_push_targets(&[
                "appview".to_owned(),
                "pds".to_owned(),
                "appview".to_owned()
            ]),
            vec!["appview_takedown", "pds_takedown"]
        );

        t.appview_did = None;
        assert_eq!(t.resolve_takedown_push_targets(&[]), vec!["pds_takedown"]);
        t.pds_did = None;
        assert!(t.resolve_takedown_push_targets(&[]).is_empty());
        Ok(())
    }

    #[test]
    fn resolve_ssl_mode_enforces_explicit_then_url_then_pgsslmode_precedence() {
        let url_vf = "postgres://u:p@host/db?SSLMODE=verify-full";
        let url_plain = "postgres://u:p@host/db";
        assert_eq!(
            resolve_ssl_mode(url_vf, Some("require"), Some("no-verify")).as_deref(),
            Some("require")
        );
        assert_eq!(
            resolve_ssl_mode(url_vf, None, Some("no-verify")).as_deref(),
            Some("verify-full")
        );
        assert_eq!(
            resolve_ssl_mode(url_plain, None, Some("require")).as_deref(),
            Some("require")
        );
        assert_eq!(resolve_ssl_mode(url_plain, None, None), None);
    }

    #[test]
    fn mv_refresher_defaults_to_thirty_minutes() {
        assert_eq!(DaemonConfig::default().mv_refresher_interval_ms, 1_800_000);
    }
}
