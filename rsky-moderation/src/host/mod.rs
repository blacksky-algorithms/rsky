pub(crate) mod aux_handlers;
pub(crate) mod public_handlers;
pub(crate) mod space_handlers;

use crate::authz::{mint_authorized, mint_read_scope, Authorized, ModerationAuthorizer, ReadScope};
use crate::clock::Clock;
use crate::config::TenantConfig;
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{AuxCommand, AuxOp, EmitEventCmd};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, GrantSpec, ModCommand, ModError, ModSubject, SpaceReadFilter,
    VerifiedCaller,
};
use std::future::Future;
use std::sync::Arc;

#[cfg(feature = "http")]
pub use public_handlers::AppViewProxy;

pub struct OzoneHost {
    tenant: TenantConfig,
    authorizer: Arc<dyn ModerationAuthorizer>,
    clock: Arc<dyn Clock>,
    storage: ModerationStorage,
    space_report_gate: Option<Arc<crate::space_remote::SpaceReportGate>>,
    space_client: Option<Arc<dyn crate::space_remote::LabelerXrpcClient>>,
    email_sender: Option<Arc<dyn crate::daemons::EmailSender>>,
    #[cfg(feature = "http")]
    appview_proxy: Option<AppViewProxy>,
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
            space_client: None,
            email_sender: None,
            #[cfg(feature = "http")]
            appview_proxy: None,
        }
    }

    pub fn with_space_report_gate(
        mut self,
        gate: Arc<crate::space_remote::SpaceReportGate>,
    ) -> Self {
        self.space_report_gate = Some(gate);
        self
    }

    pub fn with_space_client(
        mut self,
        client: Arc<dyn crate::space_remote::LabelerXrpcClient>,
    ) -> Self {
        self.space_client = Some(client);
        self
    }

    pub fn with_email_sender(mut self, sender: Arc<dyn crate::daemons::EmailSender>) -> Self {
        self.email_sender = Some(sender);
        self
    }

    #[cfg(feature = "http")]
    pub fn with_appview_proxy(mut self, proxy: AppViewProxy) -> Self {
        self.appview_proxy = Some(proxy);
        self
    }

    #[cfg(feature = "postgres")]
    pub fn with_spaces_runtime(mut self, runtime: &crate::space_remote::SpacesRuntime) -> Self {
        self.authorizer = Arc::clone(&runtime.authorizer) as Arc<dyn ModerationAuthorizer>;
        self.space_report_gate = Some(Arc::clone(&runtime.report_gate));
        self
    }

    pub(crate) fn space_report_gate(&self) -> Option<&crate::space_remote::SpaceReportGate> {
        self.space_report_gate.as_deref()
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn space_client(
        &self,
    ) -> Option<(
        &dyn crate::space_remote::LabelerXrpcClient,
        &rsky_moderation_core::Did,
    )> {
        if let Some(client) = self.space_client.as_deref() {
            return Some((client, &self.tenant.labeler_did));
        }
        self.space_report_gate
            .as_deref()
            .and_then(|g| g.hydrator())
            .map(|(c, did)| (c.as_ref(), did))
    }

    pub(crate) fn email_sender(&self) -> Option<&dyn crate::daemons::EmailSender> {
        self.email_sender.as_deref()
    }

    #[cfg(feature = "http")]
    pub fn appview_proxy(&self) -> Option<&AppViewProxy> {
        self.appview_proxy.as_ref()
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

        let tenant_view = self.tenant.view();
        let subjects = cmd.target_subjects();
        let grant = if subjects.is_empty() {
            match self
                .authorizer
                .authorize_command(
                    caller,
                    &tenant_view,
                    cmd.action_kind(),
                    None,
                    cmd.event_type(),
                )
                .await?
            {
                AuthzDecision::Allow(g) => g,
                AuthzDecision::Deny(reason) => return Err(ModError::Forbidden(reason.message())),
            }
        } else {
            let mut merged_grant = GrantSpec::default();
            for subject in subjects {
                match self
                    .authorizer
                    .authorize_command(
                        caller,
                        &tenant_view,
                        cmd.action_kind(),
                        Some(subject),
                        cmd.event_type(),
                    )
                    .await?
                {
                    AuthzDecision::Allow(g) => merged_grant = merged_grant.intersect(g)?,
                    AuthzDecision::Deny(reason) => {
                        return Err(ModError::Forbidden(reason.message()));
                    }
                }
            }
            merged_grant
        };

        let authorized = mint_authorized(cmd, grant);
        handler(self, authorized).await
    }

    pub async fn authorize_read(
        &self,
        caller: &VerifiedCaller,
        action: ActionKind,
    ) -> Result<ReadScope, ModError> {
        let tenant_view = self.tenant.view();
        let decision = self
            .authorizer
            .read_scope(caller, &tenant_view, action)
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

    async fn space_read_scope<C: ModCommand>(
        &self,
        caller: &VerifiedCaller,
        cmd: &C,
    ) -> Result<Option<ReadScope>, ModError> {
        if !cmd.touches_spaces() {
            return Ok(None);
        }
        self.authorize_read(caller, ActionKind::GetRecord)
            .await
            .map(Some)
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
        mut cmd: EmitEventCmd,
    ) -> Result<serde_json::Value, ModError> {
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
        let touches_spaces = cmd.touches_spaces();
        if touches_spaces {
            self.execute(caller, cmd, space_handlers::do_space_emit_event)
                .await
        } else {
            self.execute(caller, cmd, public_handlers::do_emit_event)
                .await
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) async fn execute_system_emit_event(
        &self,
        cmd: EmitEventCmd,
    ) -> Result<serde_json::Value, ModError> {
        let touches_spaces = cmd.touches_spaces();
        let authorized = mint_authorized(
            cmd,
            GrantSpec {
                actor_did: Some(self.tenant.labeler_did.clone()),
                allowed_label_vals: None,
            },
        );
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
        let scope = self.space_read_scope(caller, &cmd).await?;
        self.execute(caller, cmd, |h, auth| {
            public_handlers::do_get_record(h, auth, scope.as_ref())
        })
        .await
    }

    pub async fn get_records(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetRecordsCmd,
    ) -> Result<serde_json::Value, ModError> {
        let scope = self.space_read_scope(caller, &cmd).await?;
        self.execute(caller, cmd, |h, auth| {
            public_handlers::do_get_records(h, auth, scope.as_ref())
        })
        .await
    }

    pub async fn get_space_blob(
        &self,
        caller: &VerifiedCaller,
        subject: ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceBlob, ModError> {
        match caller {
            VerifiedCaller::Public => {
                return Err(ModError::AuthRequired("authentication required".to_owned()));
            }
            VerifiedCaller::LegacyBasicAdmin => {
                return Err(ModError::Forbidden(
                    "basic admin cannot access spaces".to_owned(),
                ));
            }
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::DelegatedService { .. } => {}
        }
        let cid = cid.trim();
        if cid.is_empty() {
            return Err(ModError::InvalidRequest("cid is required".to_owned()));
        }
        let ModSubject::SpaceRecord { ref space, .. } = subject else {
            return Err(ModError::InvalidRequest(
                "space blob requires a space record subject".to_owned(),
            ));
        };
        let scope = self.authorize_read(caller, ActionKind::GetRecord).await?;
        if !scope.space_access().allows_space(space) {
            return Err(space_handlers::space_blob_not_found());
        }
        space_handlers::do_space_get_blob(self, &scope, &subject, cid).await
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
        cmd: AuxCommand,
    ) -> Result<serde_json::Value, ModError> {
        // Cross-actor inbox reads are authorized through ModerationAuthorizer (ActionKind::InboxReadOther)
        // so external authorizers stay authoritative.
        if matches!(
            cmd.op(),
            AuxOp::InboxGetUnreadCount | AuxOp::InboxListNotifications
        ) {
            if let Some(requested_did) = cmd
                .payload()
                .get("did")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let caller_did = match caller {
                    VerifiedCaller::ServiceAuth { did, .. } => Some(did.as_str()),
                    VerifiedCaller::DelegatedService { acting_did, .. } => {
                        Some(acting_did.as_str())
                    }
                    VerifiedCaller::LegacyBasicAdmin | VerifiedCaller::Public => None,
                };
                if caller_did.is_some_and(|actor| actor != requested_did) {
                    let tenant_view = self.tenant.view();
                    match self
                        .authorizer
                        .authorize_command(
                            caller,
                            &tenant_view,
                            ActionKind::InboxReadOther,
                            None,
                            None,
                        )
                        .await?
                    {
                        AuthzDecision::Allow(_) => {}
                        AuthzDecision::Deny(reason) => {
                            return Err(ModError::Forbidden(reason.message()));
                        }
                    }
                }
            }
        }
        self.execute(caller, cmd, aux_handlers::do_aux_command)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantView};
    use async_trait::async_trait;
    use rsky_moderation_core::{Did, ReadDecision};
    use std::collections::BTreeSet;

    struct MultiSubjectCmd {
        subjects: Vec<ModSubject>,
    }

    impl ModCommand for MultiSubjectCmd {
        type Output = GrantSpec;

        fn action_kind(&self) -> ActionKind {
            ActionKind::EmitEvent
        }

        fn target_subjects(&self) -> &[ModSubject] {
            &self.subjects
        }

        fn touches_spaces(&self) -> bool {
            false
        }
    }

    struct PerSubjectGrants(Vec<(ModSubject, GrantSpec)>);

    #[async_trait]
    impl ModerationAuthorizer for PerSubjectGrants {
        async fn authorize_command(
            &self,
            _caller: &VerifiedCaller,
            _tenant: &TenantView,
            _action: ActionKind,
            subject: Option<&ModSubject>,
            _event_type: Option<&str>,
        ) -> Result<AuthzDecision, ModError> {
            self.0
                .iter()
                .find(|(s, _)| Some(s) == subject)
                .map(|(_, g)| AuthzDecision::Allow(g.clone()))
                .ok_or_else(|| ModError::Internal("unexpected subject".to_owned()))
        }

        async fn read_scope(
            &self,
            _caller: &VerifiedCaller,
            _tenant: &TenantView,
            _action: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Err(ModError::Internal("read_scope is unused".to_owned()))
        }
    }

    fn grant(actor: Option<&str>, labels: Option<&[&str]>) -> Result<GrantSpec, ModError> {
        Ok(GrantSpec {
            actor_did: actor.map(Did::parse).transpose()?,
            allowed_label_vals: labels.map(|l| l.iter().map(|v| (*v).to_owned()).collect()),
        })
    }

    /// Returns the grant that `OzoneHost::execute` hands to the command handler.
    async fn delivered_grant(grants: Vec<GrantSpec>) -> Result<GrantSpec, ModError> {
        let mut pairs = Vec::new();
        for (i, g) in grants.into_iter().enumerate() {
            let did = Did::parse(format!("did:plc:subject{i}"))?;
            pairs.push((ModSubject::Account(did), g));
        }
        let subjects = pairs.iter().map(|(s, _)| s.clone()).collect();
        let host = OzoneHost::new(
            TenantConfig {
                labeler_did: Did::parse("did:plc:synthlabeler000000000001")?,
                public_url: "https://mod.example.test".to_owned(),
                appview_url: None,
                appview_did: None,
                pds_url: None,
                pds_did: None,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            },
            Arc::new(PerSubjectGrants(pairs)),
            Arc::new(SystemClock),
            ModerationStorage::InMemoryStub,
        );
        host.execute(
            &VerifiedCaller::Public,
            MultiSubjectCmd { subjects },
            |_, authorized| async move { Ok(authorized.into_parts().1) },
        )
        .await
    }

    #[tokio::test]
    async fn execute_delivers_intersected_label_vals_to_handler() -> Result<(), ModError> {
        let delivered = delivered_grant(vec![
            grant(None, Some(&["spam", "rude", "porn"]))?,
            grant(Some("did:plc:actor1"), None)?,
            grant(None, Some(&["rude", "porn"]))?,
            grant(Some("did:plc:actor1"), Some(&["spam", "rude"]))?,
        ])
        .await?;
        assert_eq!(delivered, grant(Some("did:plc:actor1"), Some(&["rude"]))?);

        let disjoint = delivered_grant(vec![
            grant(None, Some(&["spam"]))?,
            grant(None, Some(&["porn"]))?,
        ])
        .await?;
        assert_eq!(disjoint.allowed_label_vals, Some(BTreeSet::new()));
        Ok(())
    }

    #[tokio::test]
    async fn execute_rejects_conflicting_actor_grants() -> Result<(), ModError> {
        let result = delivered_grant(vec![
            grant(Some("did:plc:actor1"), None)?,
            grant(None, None)?,
            grant(Some("did:plc:actor2"), None)?,
        ])
        .await;
        assert!(matches!(
            result,
            Err(ModError::Forbidden(ref m)) if m == "conflicting actor grants across subjects"
        ));
        Ok(())
    }
}
