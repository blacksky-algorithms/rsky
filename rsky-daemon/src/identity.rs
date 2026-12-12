use crate::error::DaemonError;
use crate::types::Did;
use async_trait::async_trait;
use url::Url;

/// Resolved PDS endpoint and keys extracted from an actor's DID document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub pds_url: Url,
    /// P-256 `did:key` from `#atproto_kem`, if published.
    pub kem_key: Option<String>,
    /// Signing `did:key` from `#atproto`, if published.
    pub signing_key: Option<String>,
}

/// Resolves writer and authority DID documents, with forced cache bypass on
/// MAC or key rotation failure.
#[async_trait]
pub trait IdentityResolver: Send + Sync {
    async fn resolve(
        &self,
        did: &Did,
        force_refresh: bool,
    ) -> Result<ResolvedIdentity, DaemonError>;
}
