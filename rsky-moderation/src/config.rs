use rsky_moderation_core::{Did, ModError};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default)]
pub struct ServiceTokens {
    pub acorn_web_token: Option<String>,
    pub appview_peer_mod_token: Option<String>,
    pub legacy_basic_admin_password: Option<String>,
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

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enable_daemons: false,
            event_pusher_interval_ms: 5_000,
            event_reverser_interval_ms: 15_000,
            strike_expiry_interval_ms: 60_000,
            mv_refresher_interval_ms: 60_000,
            queue_router_interval_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TenantConfig {
    pub labeler_did: Did,
    pub public_url: String,
    pub appview_url: Option<String>,
    pub appview_did: Option<String>,
    pub pds_url: Option<String>,
    pub pds_did: Option<String>,
    pub signing_key_hex: Option<String>,
    pub service_tokens: ServiceTokens,
    pub peer_mod_policy: PeerModPolicy,
    pub daemons: DaemonConfig,
}

impl TenantConfig {
    #[expect(
        clippy::disallowed_methods,
        reason = "config.rs is the single sanctioned location to read process environment variables"
    )]
    pub fn from_env() -> Result<Self, ModError> {
        let did_str = std::env::var("OZONE_SERVER_DID")
            .map_err(|_| ModError::InvalidRequest("OZONE_SERVER_DID is required".to_owned()))?;
        let labeler_did = Did::parse(did_str)?;
        let public_url = std::env::var("OZONE_PUBLIC_URL")
            .unwrap_or_else(|_| "http://localhost:3000".to_owned());
        Ok(Self {
            labeler_did,
            public_url,
            appview_url: std::env::var("OZONE_APPVIEW_URL").ok(),
            appview_did: std::env::var("OZONE_APPVIEW_DID").ok(),
            pds_url: std::env::var("OZONE_PDS_URL").ok(),
            pds_did: std::env::var("OZONE_PDS_DID").ok(),
            signing_key_hex: std::env::var("OZONE_SIGNING_KEY_HEX").ok(),
            service_tokens: ServiceTokens {
                acorn_web_token: std::env::var("RSKY_MOD_ACORN_WEB_TOKEN").ok(),
                appview_peer_mod_token: std::env::var("RSKY_MOD_APPVIEW_PEER_MOD_TOKEN").ok(),
                legacy_basic_admin_password: std::env::var("OZONE_ADMIN_PASSWORD").ok(),
            },
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        })
    }
}
