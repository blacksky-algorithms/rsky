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

#[derive(Clone)]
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

impl fmt::Debug for TenantConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantConfig")
            .field("labeler_did", &self.labeler_did)
            .field("public_url", &self.public_url)
            .field("appview_url", &self.appview_url)
            .field("appview_did", &self.appview_did)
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

impl TenantConfig {
    pub fn from_env() -> Result<Self, ModError> {
        let did_str = non_empty_env("OZONE_SERVER_DID")
            .ok_or_else(|| ModError::InvalidRequest("OZONE_SERVER_DID is required".to_owned()))?;
        let labeler_did = Did::parse(did_str)?;
        let public_url =
            non_empty_env("OZONE_PUBLIC_URL").unwrap_or_else(|| "http://localhost:3000".to_owned());
        Ok(Self {
            labeler_did,
            public_url,
            appview_url: non_empty_env("OZONE_APPVIEW_URL"),
            appview_did: non_empty_env("OZONE_APPVIEW_DID"),
            pds_url: non_empty_env("OZONE_PDS_URL"),
            pds_did: non_empty_env("OZONE_PDS_DID"),
            signing_key_hex: non_empty_env("OZONE_SIGNING_KEY_HEX"),
            service_tokens: ServiceTokens {
                moderator_app_token: non_empty_env("RSKY_MOD_MODERATOR_APP_TOKEN"),
                peer_moderator_token: non_empty_env("RSKY_MOD_PEER_MODERATOR_TOKEN"),
                legacy_basic_admin_password: non_empty_env("OZONE_ADMIN_PASSWORD"),
            },
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        })
    }
}
