use crate::authz::ModerationAuthorizer;
use crate::config::TenantConfig;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, ModError, ModSubject, ReadDecision, VerifiedCaller,
};

#[derive(Debug, Default, Clone)]
pub struct CompositeAuthorizer;

#[async_trait]
impl ModerationAuthorizer for CompositeAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        Err(ModError::NotImplemented("CompositeAuthorizer"))
    }

    async fn authorize_emit_event_detail(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _event_type: &str,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        Err(ModError::NotImplemented("CompositeAuthorizer"))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Err(ModError::NotImplemented("CompositeAuthorizer"))
    }
}
