use crate::authz::ModerationAuthorizer;
use crate::config::TenantConfig;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, ModError, ModSubject, ReadDecision, VerifiedCaller,
};

#[derive(Debug, Default, Clone)]
pub struct AcornOpenFgaAuthorizer;

#[async_trait]
impl ModerationAuthorizer for AcornOpenFgaAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        Err(ModError::NotImplemented("AcornOpenFgaAuthorizer"))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Err(ModError::NotImplemented("AcornOpenFgaAuthorizer"))
    }
}
