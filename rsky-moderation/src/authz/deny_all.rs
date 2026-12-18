use crate::authz::ModerationAuthorizer;
use crate::config::TenantConfig;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DenyReason, ModError, ModSubject, ReadDecision, SpaceReadFilter,
    VerifiedCaller,
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub struct DenyAllAuthorizer {
    calls: AtomicUsize,
}

impl DenyAllAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ModerationAuthorizer for DenyAllAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
            "denied by DenyAllAuthorizer".to_owned(),
        )))
    }

    async fn authorize_emit_event_detail(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _event_type: &str,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
            "denied by DenyAllAuthorizer".to_owned(),
        )))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ReadDecision {
            can_read_public: false,
            space_access: SpaceReadFilter::None,
        })
    }
}
