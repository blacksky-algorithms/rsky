use crate::authz::ModerationAuthorizer;
use crate::config::TenantConfig;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DenyReason, GrantSpec, ModError, ModSubject, ReadDecision,
    SpaceReadFilter, VerifiedCaller,
};

#[derive(Debug, Default, Clone)]
pub struct OzoneMemberAuthorizer;

#[async_trait]
impl ModerationAuthorizer for OzoneMemberAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        match caller {
            VerifiedCaller::LegacyBasicAdmin => Ok(AuthzDecision::Allow(GrantSpec::default())),
            VerifiedCaller::Public => Ok(AuthzDecision::Deny(DenyReason::Unauthenticated)),
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::DelegatedService { .. } => {
                Err(ModError::NotImplemented("OzoneMemberAuthorizer"))
            }
        }
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantConfig,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        match caller {
            VerifiedCaller::LegacyBasicAdmin => Ok(ReadDecision {
                can_read_public: true,
                space_access: SpaceReadFilter::None,
            }),
            VerifiedCaller::Public => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::None,
            }),
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::DelegatedService { .. } => {
                Err(ModError::NotImplemented("OzoneMemberAuthorizer"))
            }
        }
    }
}
