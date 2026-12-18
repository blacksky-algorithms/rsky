use crate::authz::ModerationAuthorizer;
use crate::config::TenantView;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DenyReason, ModError, ModSubject, ReadDecision, SpaceReadFilter,
    VerifiedCaller,
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub struct DenyAllAuthorizer {
    invocations: AtomicUsize,
}

impl DenyAllAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn call_count(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ModerationAuthorizer for DenyAllAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
        _event_type: Option<&str>,
    ) -> Result<AuthzDecision, ModError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
            "denied by DenyAllAuthorizer".to_owned(),
        )))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(ReadDecision {
            can_read_public: false,
            space_access: SpaceReadFilter::None,
        })
    }
}
