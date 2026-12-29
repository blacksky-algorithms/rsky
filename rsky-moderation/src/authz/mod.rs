pub mod composite;
pub mod deny_all;
pub mod ozone_member;

use crate::config::TenantView;
use async_trait::async_trait;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, Did, GrantSpec, ModError, ModSubject, ReadDecision, SpaceReadFilter,
    VerifiedCaller,
};

pub struct Authorized<C> {
    cmd: C,
    grant: GrantSpec,
}

impl<C> Authorized<C> {
    pub(crate) fn command(&self) -> &C {
        &self.cmd
    }

    pub(crate) fn grant(&self) -> &GrantSpec {
        &self.grant
    }

    pub(crate) fn into_parts(self) -> (C, GrantSpec) {
        (self.cmd, self.grant)
    }
}

pub struct ReadScope {
    pub(crate) tenant_did: Did,
    pub(crate) can_read_public: bool,
    pub(crate) space_access: SpaceReadFilter,
}

impl ReadScope {
    pub fn tenant_did(&self) -> &Did {
        &self.tenant_did
    }

    pub fn can_read_public(&self) -> bool {
        self.can_read_public
    }

    pub fn space_access(&self) -> &SpaceReadFilter {
        &self.space_access
    }
}

pub(crate) fn mint_authorized<C>(cmd: C, grant: GrantSpec) -> Authorized<C> {
    Authorized { cmd, grant }
}

pub(crate) fn mint_read_scope(
    tenant_did: Did,
    can_read_public: bool,
    space_access: SpaceReadFilter,
) -> ReadScope {
    ReadScope {
        tenant_did,
        can_read_public,
        space_access,
    }
}

#[async_trait]
pub trait ModerationAuthorizer: Send + Sync {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantView,
        action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError>;

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantView,
        action: ActionKind,
    ) -> Result<ReadDecision, ModError>;
}
