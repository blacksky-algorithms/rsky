pub(crate) mod aux_handlers;
pub(crate) mod public_handlers;
pub(crate) mod space_handlers;

use crate::authz::{mint_authorized, mint_read_scope, Authorized, ModerationAuthorizer, ReadScope};
use crate::clock::Clock;
use crate::config::TenantConfig;
use crate::store::ModerationStorage;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, ModCommand, ModError, SpaceReadFilter, VerifiedCaller,
};
use std::future::Future;
use std::sync::Arc;

pub struct OzoneHost {
    tenant: TenantConfig,
    authorizer: Arc<dyn ModerationAuthorizer>,
    clock: Arc<dyn Clock>,
    storage: ModerationStorage,
    space_report_gate: Option<Arc<crate::space_remote::SpaceReportGate>>,
    email_sender: Option<Arc<dyn crate::daemons::EmailSender>>,
}

impl OzoneHost {
    pub fn new(
        tenant: TenantConfig,
        authorizer: Arc<dyn ModerationAuthorizer>,
        clock: Arc<dyn Clock>,
        storage: ModerationStorage,
    ) -> Self {
        Self {
            tenant,
            authorizer,
            clock,
            storage,
            space_report_gate: None,
            email_sender: None,
        }
    }

    pub fn with_space_report_gate(
        mut self,
        gate: Arc<crate::space_remote::SpaceReportGate>,
    ) -> Self {
        self.space_report_gate = Some(gate);
        self
    }

    pub fn with_email_sender(mut self, sender: Arc<dyn crate::daemons::EmailSender>) -> Self {
        self.email_sender = Some(sender);
        self
    }

    pub(crate) fn space_report_gate(&self) -> Option<&crate::space_remote::SpaceReportGate> {
        self.space_report_gate.as_deref()
    }

    pub(crate) fn email_sender(&self) -> Option<&dyn crate::daemons::EmailSender> {
        self.email_sender.as_deref()
    }

    pub fn tenant(&self) -> &TenantConfig {
        &self.tenant
    }

    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    pub(crate) fn storage(&self) -> &ModerationStorage {
        &self.storage
    }

    pub(crate) async fn execute<'a, C, F, Fut>(
        &'a self,
        caller: &VerifiedCaller,
        cmd: C,
        handler: F,
    ) -> Result<C::Output, ModError>
    where
        C: ModCommand,
        F: FnOnce(&'a Self, Authorized<C>) -> Fut,
        Fut: Future<Output = Result<C::Output, ModError>> + 'a,
    {
        // Hardcoded non-overridable guard: LegacyBasicAdmin can NEVER touch spaces.
        if matches!(caller, VerifiedCaller::LegacyBasicAdmin) && cmd.touches_spaces() {
            return Err(ModError::Forbidden(
                "basic admin cannot access spaces".to_owned(),
            ));
        }

        let decision = self
            .authorizer
            .authorize_command(
                caller,
                &self.tenant,
                cmd.action_kind(),
                cmd.target_subject(),
            )
            .await?;

        match decision {
            AuthzDecision::Allow(grant) => {
                let authorized = mint_authorized(cmd, grant);
                handler(self, authorized).await
            }
            AuthzDecision::Deny(reason) => Err(ModError::Forbidden(reason.message())),
        }
    }

    pub async fn authorize_read(
        &self,
        caller: &VerifiedCaller,
        action: ActionKind,
    ) -> Result<ReadScope, ModError> {
        let decision = self
            .authorizer
            .read_scope(caller, &self.tenant, action)
            .await?;

        // Hardcoded non-overridable guard: LegacyBasicAdmin never receives space read access.
        let space_access = if matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
            SpaceReadFilter::None
        } else {
            decision.space_access
        };

        if !decision.can_read_public && matches!(space_access, SpaceReadFilter::None) {
            return Err(ModError::Forbidden(
                "caller has no read scope for this action".to_owned(),
            ));
        }

        Ok(mint_read_scope(
            self.tenant.labeler_did.clone(),
            decision.can_read_public,
            space_access,
        ))
    }

    pub async fn create_report(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::CreateReportCmd,
    ) -> Result<rsky_moderation_core::command::CreateReportOutput, ModError> {
        if cmd.touches_spaces() {
            self.execute(caller, cmd, |h, auth| {
                space_handlers::do_space_create_report_gated(h, auth, h.space_report_gate())
            })
            .await
        } else {
            self.execute(caller, cmd, public_handlers::do_create_report)
                .await
        }
    }

    pub async fn emit_event(
        &self,
        caller: &VerifiedCaller,
        mut cmd: rsky_moderation_core::command::EmitEventCmd,
    ) -> Result<serde_json::Value, ModError> {
        // Hardcoded non-overridable guard: LegacyBasicAdmin can NEVER touch spaces.
        if matches!(caller, VerifiedCaller::LegacyBasicAdmin) && cmd.touches_spaces() {
            return Err(ModError::Forbidden(
                "basic admin cannot access spaces".to_owned(),
            ));
        }
        // Bind created_by to the authenticated actor for non-LegacyBasicAdmin callers.
        match caller {
            VerifiedCaller::ServiceAuth { did, .. } => {
                cmd.created_by = did.clone();
            }
            VerifiedCaller::DelegatedService { acting_did, .. } => {
                cmd.created_by = acting_did.clone();
            }
            VerifiedCaller::LegacyBasicAdmin | VerifiedCaller::Public => {}
        }
        let event_type = cmd
            .event
            .get("$type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let decision = self
            .authorizer
            .authorize_emit_event_detail(caller, &self.tenant, event_type, cmd.target_subject())
            .await?;
        let grant = match decision {
            AuthzDecision::Allow(g) => g,
            AuthzDecision::Deny(reason) => return Err(ModError::Forbidden(reason.message())),
        };
        let touches_spaces = cmd.touches_spaces();
        let authorized = mint_authorized(cmd, grant);
        if touches_spaces {
            space_handlers::do_space_emit_event(self, authorized).await
        } else {
            public_handlers::do_emit_event(self, authorized).await
        }
    }

    pub async fn query_statuses(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::QueryStatusesCmd,
    ) -> Result<serde_json::Value, ModError> {
        let scope = self
            .authorize_read(caller, ActionKind::QueryStatuses)
            .await?;
        public_handlers::do_query_statuses(self, scope, cmd).await
    }

    pub async fn query_events(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::QueryEventsCmd,
    ) -> Result<serde_json::Value, ModError> {
        let scope = self.authorize_read(caller, ActionKind::QueryEvents).await?;
        public_handlers::do_query_events(self, scope, cmd).await
    }

    pub async fn get_event(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetEventCmd,
    ) -> Result<serde_json::Value, ModError> {
        if cmd.id < 0 {
            if matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
                return Err(ModError::Forbidden(
                    "basic admin cannot access spaces".to_owned(),
                ));
            }
            let scope = self.authorize_read(caller, ActionKind::GetEvent).await?;
            return space_handlers::do_space_get_event_view(self, &scope, cmd.id).await;
        }
        self.execute(caller, cmd, public_handlers::do_get_event)
            .await
    }

    pub async fn get_repo(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetRepoCmd,
    ) -> Result<serde_json::Value, ModError> {
        self.execute(caller, cmd, public_handlers::do_get_repo)
            .await
    }

    pub async fn get_repos(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetReposCmd,
    ) -> Result<serde_json::Value, ModError> {
        self.execute(caller, cmd, public_handlers::do_get_repos)
            .await
    }

    pub async fn get_record(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetRecordCmd,
    ) -> Result<serde_json::Value, ModError> {
        self.execute(caller, cmd, public_handlers::do_get_record)
            .await
    }

    pub async fn get_records(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetRecordsCmd,
    ) -> Result<serde_json::Value, ModError> {
        self.execute(caller, cmd, public_handlers::do_get_records)
            .await
    }

    pub async fn get_config(&self, caller: &VerifiedCaller) -> Result<serde_json::Value, ModError> {
        self.execute(
            caller,
            rsky_moderation_core::command::GetConfigCmd,
            public_handlers::do_get_config,
        )
        .await
    }

    pub async fn execute_aux(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::AuxCommand,
    ) -> Result<serde_json::Value, ModError> {
        self.execute(caller, cmd, aux_handlers::do_aux_command)
            .await
    }
}
