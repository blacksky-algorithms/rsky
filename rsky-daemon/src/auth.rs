use crate::error::DaemonError;
use crate::types::SecretString;
use async_trait::async_trait;
use rsky_space::SpaceId;

/// External assertions supplied to `authorizeSpaceSync` when required by a space's policy.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncAssertions {
    pub delegation_token: Option<SecretString>,
    pub client_attestation: Option<SecretString>,
}

/// Supplies external assertions required by a space's policy during `authorizeSpaceSync`.
/// `rsky-daemon` owns ephemeral P-256 credential key generation, renewal, and RFC 9421 signing.
#[async_trait]
pub trait SyncAuthProvider: Send + Sync {
    async fn auth_assertions(
        &self,
        space: &SpaceId,
        authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError>;
}

/// Auth provider for `publicRead: true` spaces that require neither a delegation
/// token nor a client attestation.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuthProvider;

#[async_trait]
impl SyncAuthProvider for NoopAuthProvider {
    async fn auth_assertions(
        &self,
        _space: &SpaceId,
        _authority_aud: &str,
    ) -> Result<SyncAssertions, DaemonError> {
        Ok(SyncAssertions::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn noop_auth_provider_returns_empty_assertions() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/pub").unwrap();
        let out = NoopAuthProvider
            .auth_assertions(&space, "did:plc:auth#atproto_pds")
            .await
            .unwrap();
        assert_eq!(out, SyncAssertions::default());
    }
}
