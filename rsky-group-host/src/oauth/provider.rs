//! The group host's [`OAuthProvider`] and its policy-backed scope narrower.

use super::outbound::Outbound;
use super::{scopes, OAuthDeps};
use crate::error::GroupHostError;
use crate::policy::{GroupAction, GroupPolicy, PolicyDecision};
use crate::state::AppState;
use crate::store::auth::{AuthStoreReplay, OAuthStoreAdapter, TokenMeta};
use async_trait::async_trait;
use rsky_oauth::dpop::DEFAULT_ROTATION_INTERVAL;
use rsky_oauth::jwk::{EcCurve, Jwk, JwkSet, SigningKey};
use rsky_oauth::types::SCOPE_ATPROTO;
use rsky_oauth::{
    ClientMetadataFetcher, DpopManager, DpopNonce, OAuthClientMetadata, OAuthError, OAuthProvider,
    OAuthProviderConfig, ScopeNarrower, TokenData,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};

/// The client a `getGroupAuth` token is issued to: the host itself.
pub const GROUP_AUTH_CLIENT: &str = "getGroupAuth";
/// Prefix of the client an app-password session is issued to.
pub const APP_PASSWORD_CLIENT: &str = "appPassword";
/// The `kid` of the console's client key.
pub const CONSOLE_KID: &str = "console";

fn root_secret(state: &AppState) -> [u8; 32] {
    static EPHEMERAL: OnceLock<[u8; 32]> = OnceLock::new();
    let configured = state
        .config
        .service_key_hex
        .as_deref()
        .and_then(|hex_key| hex::decode(hex_key).ok());
    match configured {
        Some(bytes) => Sha256::digest(bytes).into(),
        None => *EPHEMERAL.get_or_init(|| {
            tracing::warn!("no service key configured; OAuth keys last until restart");
            rand::random()
        }),
    }
}

/// A keyed digest of `value` under this host's secret, as hex.
pub fn keyed_hash(state: &AppState, label: &str, value: &str) -> String {
    hex::encode(rsky_oauth::jwt::hmac_sha256(
        &derive(state, label, 0),
        value.as_bytes(),
    ))
}

fn derive(state: &AppState, label: &str, counter: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update([counter]);
    hasher.update(root_secret(state));
    hasher.finalize().into()
}

fn derive_key(state: &AppState, label: &str) -> Jwk {
    (0..=u8::MAX)
        .find_map(|counter| {
            Jwk::from_private_key_bytes(EcCurve::P256, &derive(state, label, counter)).ok()
        })
        .expect("a valid P-256 scalar within 256 attempts")
}

pub fn signing_key(state: &AppState) -> SigningKey {
    SigningKey::Ec(derive_key(state, "group-host oauth signing key"))
}

pub fn console_key(state: &AppState) -> Jwk {
    let mut key = derive_key(state, "group-host console client key");
    key.kid = Some(CONSOLE_KID.to_string());
    key.alg = Some("ES256".to_string());
    key
}

pub fn console_jwks(state: &AppState) -> JwkSet {
    JwkSet {
        keys: vec![console_key(state).to_public()],
    }
}

pub fn issuer(state: &AppState) -> String {
    state
        .config
        .oauth_issuer_url
        .clone()
        .unwrap_or_else(|| state.config.public_url.clone())
        .trim_end_matches('/')
        .to_string()
}

/// What a stored token records about its issuance, from its client.
pub fn token_meta(data: &TokenData) -> TokenMeta {
    let source = if data.client_id == GROUP_AUTH_CLIENT {
        GROUP_AUTH_CLIENT
    } else if data.client_id.starts_with(APP_PASSWORD_CLIENT) {
        APP_PASSWORD_CLIENT
    } else {
        "oauth"
    };
    let space_id = (source == GROUP_AUTH_CLIENT)
        .then(|| scopes::spaces(&scopes::split(data.granted_scope())))
        .and_then(|spaces| spaces.into_iter().next());
    TokenMeta {
        source: source.to_string(),
        space_id,
    }
}

/// The provider over this host's state; `with_nonce` enables DPoP nonces.
pub fn build_provider(state: &AppState, deps: &OAuthDeps, with_nonce: bool) -> OAuthProvider {
    let narrower = Arc::new(PolicyScopeNarrower::new(state.policy.clone()));
    provider_with(state, deps, with_nonce, Some(narrower))
}

/// A provider that issues what it is asked, as a token issued before the
/// policy changed would hold.
#[cfg(test)]
pub fn build_unnarrowed_provider(state: &AppState) -> OAuthProvider {
    provider_with(state, &OAuthDeps::default(), false, None)
}

fn provider_with(
    state: &AppState,
    deps: &OAuthDeps,
    with_nonce: bool,
    scope_narrower: Option<Arc<dyn ScopeNarrower>>,
) -> OAuthProvider {
    let nonce = with_nonce.then(|| {
        DpopNonce::new(
            derive(state, "group-host dpop nonce", 0),
            DEFAULT_ROTATION_INTERVAL,
        )
        .expect("a valid rotation interval")
    });
    OAuthProvider::new(OAuthProviderConfig {
        issuer: issuer(state),
        audience: state.config.service_did.clone(),
        signing_key: signing_key(state),
        fetcher: deps.fetcher(),
        store: Arc::new(OAuthStoreAdapter::new(
            state.auth_store.clone(),
            Arc::new(token_meta),
        )),
        dpop: DpopManager::new(
            nonce,
            Box::new(AuthStoreReplay::new(state.auth_store.clone())),
        ),
        trusted_clients: Vec::new(),
        scope_expander: None,
        scope_narrower,
        allow_bearer: true,
        sessions_since: None,
    })
}

fn policy_failure(e: GroupHostError) -> OAuthError {
    match e {
        GroupHostError::GroupNotFound(_)
        | GroupHostError::GroupDeactivated(_)
        | GroupHostError::Banned(_)
        | GroupHostError::NotMember(_)
        | GroupHostError::Forbidden(_) => OAuthError::InvalidGrant(e.to_string()),
        other => {
            tracing::error!(error = %other, "group policy failed");
            OAuthError::ServerError(other.to_string())
        }
    }
}

/// Bounds a group session by the group's live policy: the acting member must
/// be allowed to hold a group token, and keeps only the scopes their roles
/// may grant.
pub struct PolicyScopeNarrower {
    policy: Arc<dyn GroupPolicy>,
}

impl PolicyScopeNarrower {
    pub fn new(policy: Arc<dyn GroupPolicy>) -> Self {
        Self { policy }
    }

    /// What `actor_did` may hold of `requested` as `group_did`.
    pub async fn grantable(
        &self,
        group_did: &str,
        actor_did: &str,
        requested: &[String],
    ) -> Result<Vec<String>, OAuthError> {
        if self
            .policy
            .is_banned(group_did, actor_did)
            .await
            .map_err(policy_failure)?
        {
            return Err(OAuthError::InvalidGrant(format!(
                "{actor_did} is banned from the group"
            )));
        }
        let spaces = scopes::spaces(requested);
        let action = GroupAction::IssueGroupToken {
            space_id: match spaces.as_slice() {
                [only] => Some(only.clone()),
                _ => None,
            },
        };
        if let PolicyDecision::Deny { reason } = self
            .policy
            .can_perform_action(group_did, actor_did, &action)
            .await
            .map_err(policy_failure)?
        {
            return Err(OAuthError::InvalidGrant(reason));
        }
        let allowed = self
            .policy
            .grantable_scopes(group_did, actor_did, requested)
            .await
            .map_err(policy_failure)?;
        let mut granted = scopes::intersect(requested, &allowed);
        if requested.iter().any(|scope| scope == SCOPE_ATPROTO)
            && !granted.iter().any(|scope| scope == SCOPE_ATPROTO)
        {
            granted.insert(0, SCOPE_ATPROTO.to_string());
        }
        Ok(granted)
    }
}

#[async_trait]
impl ScopeNarrower for PolicyScopeNarrower {
    async fn narrow_scope(
        &self,
        did: &str,
        actor_did: Option<&str>,
        _client_id: &str,
        requested: &str,
    ) -> Result<String, OAuthError> {
        let Some(actor) = actor_did else {
            return Err(OAuthError::InvalidGrant(
                "a group session needs an acting member".to_string(),
            ));
        };
        Ok(self
            .grantable(did, actor, &scopes::split(requested))
            .await?
            .join(" "))
    }
}

/// Fetches client metadata documents and key sets through [`Outbound`].
pub struct HttpClientMetadataFetcher {
    outbound: Outbound,
}

impl HttpClientMetadataFetcher {
    pub fn new(outbound: Outbound) -> Self {
        Self { outbound }
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, OAuthError> {
        let refused = |why: String| {
            tracing::info!(url, why, "client metadata fetch failed");
            OAuthError::InvalidClient(format!("could not fetch {url}"))
        };
        let value = self.outbound.get_json(url).await.map_err(refused)?;
        serde_json::from_value(value).map_err(|e| refused(e.to_string()))
    }
}

#[async_trait]
impl ClientMetadataFetcher for HttpClientMetadataFetcher {
    async fn fetch_client_metadata(&self, url: &str) -> Result<OAuthClientMetadata, OAuthError> {
        self.get(url).await
    }

    async fn fetch_jwks(&self, url: &str) -> Result<JwkSet, OAuthError> {
        self.get(url).await
    }
}
