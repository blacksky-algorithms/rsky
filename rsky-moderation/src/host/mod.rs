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
        if cmd.touches_spaces()
            && matches!(
                cmd.action_kind(),
                ActionKind::GetRecord
                    | ActionKind::GetEvent
                    | ActionKind::QueryStatuses
                    | ActionKind::QueryEvents
            )
        {
            return Err(ModError::Internal(
                "space reads must authorize via authorize_read".to_owned(),
            ));
        }

        let tenant_view = self.tenant.view();
        let subjects = cmd.target_subjects();
        let grant = if subjects.is_empty() {
            match self
                .authorizer
                .authorize_command(caller, &tenant_view, cmd.action_kind(), None)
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
                    .authorize_command(caller, &tenant_view, cmd.action_kind(), Some(subject))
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

    pub async fn create_report(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::CreateReportCmd,
    ) -> Result<rsky_moderation_core::command::CreateReportOutput, ModError> {
        cmd.subject.validate_write_subject()?;
        let is_space = cmd.touches_spaces();
        self.execute(caller, cmd, move |h, auth| async move {
            let reporter_did = if is_space {
                auth.grant()
                    .actor_did
                    .as_ref()
                    .ok_or_else(|| {
                        ModError::Forbidden(
                            "space reports require an authenticated reporter".to_owned(),
                        )
                    })?
                    .as_str()
            } else {
                auth.grant().actor_did.as_ref().map_or_else(
                    || h.tenant().labeler_did.as_str(),
                    rsky_moderation_core::Did::as_str,
                )
            };
            auth.command().validate_appeal_caller(reporter_did)?;
            if is_space {
                space_handlers::do_space_create_report_gated(h, auth, h.space_report_gate()).await
            } else {
                public_handlers::do_create_report(h, auth).await
            }
        })
        .await
    }

    pub async fn emit_event(
        &self,
        caller: &VerifiedCaller,
        mut cmd: EmitEventCmd,
    ) -> Result<serde_json::Value, ModError> {
        cmd.subject.validate_write_subject()?;
        let parsed_event_type = cmd
            .event
            .get("$type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ModError::InvalidRequest("unsupported event $type".to_owned()))
            .and_then(rsky_moderation_core::ozone_sm::OzoneEventType::parse)?;
        if parsed_event_type != cmd.event_type() {
            return Err(ModError::InvalidRequest(
                "event $type does not match command event type".to_owned(),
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
    pub(crate) async fn execute_system_emit_event_if<P>(
        &self,
        cmd: EmitEventCmd,
        precondition: P,
    ) -> Result<Option<serde_json::Value>, ModError>
    where
        P: FnMut(Option<&crate::store::ozone_pg::events::SubjectStatusRow>) -> bool,
    {
        let authorized = mint_authorized(
            cmd,
            GrantSpec {
                actor_did: Some(self.tenant.labeler_did.clone()),
                allowed_label_vals: None,
            },
        );
        public_handlers::do_emit_event_if(self, authorized, precondition).await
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
        if cmd.subject.is_space() {
            if matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
                return Err(ModError::Forbidden(
                    "basic admin cannot access spaces".to_owned(),
                ));
            }
            let scope = self.authorize_read(caller, ActionKind::GetRecord).await?;
            #[cfg(feature = "postgres")]
            {
                let view =
                    space_handlers::do_space_get_record(self, Some(&scope), &cmd.subject, None)
                        .await?;
                return serde_json::to_value(&view)
                    .map_err(|e| ModError::Internal(format!("view encode failed: {e}")));
            }
            #[cfg(not(feature = "postgres"))]
            {
                let ModSubject::SpaceRecord { space, .. } = &cmd.subject else {
                    return Err(ModError::InvalidRequest(
                        "a space record subject is required".to_owned(),
                    ));
                };
                if !scope.space_access().allows_space(space) {
                    return Err(space_handlers::space_record_not_found());
                }
                return Err(ModError::Unavailable(
                    "moderation storage is not configured for do_get_record".to_owned(),
                ));
            }
        }
        self.execute(caller, cmd, |h, auth| {
            public_handlers::do_get_record(h, auth, None)
        })
        .await
    }

    pub async fn get_records(
        &self,
        caller: &VerifiedCaller,
        cmd: rsky_moderation_core::command::GetRecordsCmd,
    ) -> Result<serde_json::Value, ModError> {
        let touches_spaces = cmd.touches_spaces();
        if touches_spaces && matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
            return Err(ModError::Forbidden(
                "basic admin cannot access spaces".to_owned(),
            ));
        }
        let scope = if touches_spaces {
            Some(self.authorize_read(caller, ActionKind::GetRecord).await?)
        } else {
            None
        };
        let public_subjects: Vec<&ModSubject> =
            cmd.subjects.iter().filter(|s| !s.is_space()).collect();
        let tenant_view = self.tenant.view();
        let merged_grant = if public_subjects.is_empty() {
            if touches_spaces {
                GrantSpec::default()
            } else {
                match self
                    .authorizer
                    .authorize_command(caller, &tenant_view, ActionKind::GetRecord, None)
                    .await?
                {
                    AuthzDecision::Allow(g) => g,
                    AuthzDecision::Deny(reason) => {
                        return Err(ModError::Forbidden(reason.message()));
                    }
                }
            }
        } else {
            let mut grant = GrantSpec::default();
            for subject in public_subjects {
                match self
                    .authorizer
                    .authorize_command(caller, &tenant_view, ActionKind::GetRecord, Some(subject))
                    .await?
                {
                    AuthzDecision::Allow(g) => grant = grant.intersect(g)?,
                    AuthzDecision::Deny(reason) => {
                        return Err(ModError::Forbidden(reason.message()));
                    }
                }
            }
            grant
        };
        let authorized = mint_authorized(cmd, merged_grant);
        public_handlers::do_get_records(self, authorized, scope.as_ref()).await
    }

    pub async fn get_space_blob(
        &self,
        caller: &VerifiedCaller,
        subject: ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceBlob, ModError> {
        let (scope, cid) = self
            .authorize_space_blob_read(caller, &subject, cid)
            .await?;
        space_handlers::do_space_get_blob(self, &scope, &subject, cid).await
    }

    pub async fn get_space_video(
        &self,
        caller: &VerifiedCaller,
        subject: ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceVideo, ModError> {
        let (scope, cid) = self
            .authorize_space_blob_read(caller, &subject, cid)
            .await?;
        space_handlers::do_space_get_video(self, &scope, &subject, cid).await
    }

    async fn authorize_space_blob_read<'a>(
        &self,
        caller: &VerifiedCaller,
        subject: &ModSubject,
        cid: &'a str,
    ) -> Result<(ReadScope, &'a str), ModError> {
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
        let ModSubject::SpaceRecord { space, .. } = subject else {
            return Err(ModError::InvalidRequest(
                "space blob requires a space record subject".to_owned(),
            ));
        };
        let scope = self.authorize_read(caller, ActionKind::GetRecord).await?;
        if !scope.space_access().allows_space(space) {
            return Err(space_handlers::space_blob_not_found());
        }
        Ok((scope, cid))
    }

    pub async fn get_config(&self, caller: &VerifiedCaller) -> Result<serde_json::Value, ModError> {
        let is_legacy_admin = matches!(caller, VerifiedCaller::LegacyBasicAdmin);
        self.execute(
            caller,
            rsky_moderation_core::command::GetConfigCmd,
            move |h, auth| public_handlers::do_get_config(h, auth, is_legacy_admin),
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
                        .authorize_command(caller, &tenant_view, ActionKind::InboxReadOther, None)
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
            ActionKind::EmitEvent(rsky_moderation_core::ozone_sm::OzoneEventType::Comment)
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
                appview_push_events: false,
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

    struct StrictSpaceReadAuthorizer {
        allowed_space_uri: String,
        command_calls: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl StrictSpaceReadAuthorizer {
        fn new(allowed_space_uri: &str) -> Self {
            Self {
                allowed_space_uri: allowed_space_uri.to_owned(),
                command_calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn recorded_calls(&self) -> Vec<Option<String>> {
            self.command_calls
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl ModerationAuthorizer for StrictSpaceReadAuthorizer {
        async fn authorize_command(
            &self,
            _caller: &VerifiedCaller,
            _tenant: &TenantView,
            _action: ActionKind,
            subject: Option<&ModSubject>,
        ) -> Result<AuthzDecision, ModError> {
            if let Ok(mut guard) = self.command_calls.lock() {
                guard.push(subject.map(ModSubject::canonical_key));
            }
            if subject.is_some_and(ModSubject::is_space) {
                return Ok(AuthzDecision::Deny(
                    rsky_moderation_core::DenyReason::NotSpaceModerator,
                ));
            }
            Ok(AuthzDecision::Allow(GrantSpec::default()))
        }

        async fn read_scope(
            &self,
            _caller: &VerifiedCaller,
            _tenant: &TenantView,
            _action: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Ok(ReadDecision {
                can_read_public: true,
                space_access: SpaceReadFilter::Allow {
                    allowed_authority_types: Vec::new(),
                    allowed_space_uris: vec![self.allowed_space_uri.clone()],
                },
            })
        }
    }

    fn host_with(authorizer: Arc<dyn ModerationAuthorizer>) -> Result<OzoneHost, ModError> {
        Ok(OzoneHost::new(
            TenantConfig {
                labeler_did: Did::parse("did:plc:synthlabeler000000000001")?,
                public_url: "https://mod.example.test".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_url: None,
                pds_did: None,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            },
            authorizer,
            Arc::new(SystemClock),
            ModerationStorage::InMemoryStub,
        ))
    }

    #[tokio::test]
    async fn space_get_record_and_get_records_never_call_authorize_command_for_spaces(
    ) -> Result<(), ModError> {
        use rsky_moderation_core::command::{GetRecordCmd, GetRecordsCmd};
        use rsky_moderation_core::DelegatedServiceKind;

        let allowed_space = "at:space/did:plc:spaceauth00000000000001/app.example.space/alpha";
        let forbidden_space = "at:space/did:plc:spaceauth00000000000002/app.example.space/beta";
        let allowed_rec = ModSubject::parse_record_uri(
            &format!("{allowed_space}/did:plc:author000000000000001/app.bsky.feed.post/1"),
            None,
        )?;
        let forbidden_rec = ModSubject::parse_record_uri(
            &format!("{forbidden_space}/did:plc:author000000000000001/app.bsky.feed.post/2"),
            None,
        )?;
        let public_rec = ModSubject::parse_record_uri(
            "at://did:plc:author000000000000001/app.bsky.feed.post/3",
            None,
        )?;

        let authz = Arc::new(StrictSpaceReadAuthorizer::new(allowed_space));
        let host = host_with(authz.clone())?;
        let caller = VerifiedCaller::DelegatedService {
            service: DelegatedServiceKind::ModeratorApp,
            acting_did: Did::parse("did:plc:moduser11111111111111111")?,
        };

        // 1. Out-of-scope space get_record returns RecordNotFound (400), NOT 403, and never calls authorize_command.
        let err = host
            .get_record(
                &caller,
                GetRecordCmd {
                    subject: forbidden_rec.clone(),
                },
            )
            .await
            .expect_err("out-of-scope space get_record must return NotFound");
        assert!(
            matches!(
                err,
                ModError::NotFound {
                    code: "RecordNotFound",
                    ..
                }
            ),
            "expected RecordNotFound, got {err:?}"
        );
        assert!(
            authz.recorded_calls().is_empty(),
            "authorize_command must not be called for space get_record"
        );

        // 2. Space-only get_records never calls authorize_command.
        let res = host
            .get_records(
                &caller,
                GetRecordsCmd {
                    subjects: vec![allowed_rec.clone(), forbidden_rec.clone()],
                },
            )
            .await;
        assert!(
            matches!(res, Err(ModError::Unavailable(_))),
            "expected storage unavailable on InMemoryStub, got {res:?}"
        );
        assert!(
            authz.recorded_calls().is_empty(),
            "authorize_command must not be called for space-only get_records"
        );

        // 3. Mixed get_records calls authorize_command ONLY for public subjects.
        let res = host
            .get_records(
                &caller,
                GetRecordsCmd {
                    subjects: vec![
                        allowed_rec.clone(),
                        forbidden_rec.clone(),
                        public_rec.clone(),
                    ],
                },
            )
            .await;
        assert!(
            matches!(res, Err(ModError::Unavailable(_))),
            "expected storage unavailable on InMemoryStub, got {res:?}"
        );
        assert_eq!(
            authz.recorded_calls(),
            vec![Some(public_rec.canonical_key())],
            "authorize_command must be called only for public subjects in mixed get_records"
        );

        // 4. LegacyBasicAdmin still gets 403 on space get_record and mixed get_records.
        let err = host
            .get_record(
                &VerifiedCaller::LegacyBasicAdmin,
                GetRecordCmd {
                    subject: allowed_rec.clone(),
                },
            )
            .await
            .expect_err("LegacyBasicAdmin must be forbidden on space get_record");
        assert!(matches!(err, ModError::Forbidden(_)));

        let err = host
            .get_records(
                &VerifiedCaller::LegacyBasicAdmin,
                GetRecordsCmd {
                    subjects: vec![public_rec, forbidden_rec],
                },
            )
            .await
            .expect_err("LegacyBasicAdmin must be forbidden on mixed get_records");
        assert!(matches!(err, ModError::Forbidden(_)));

        // 5. Mechanical ratchet: calling execute() directly with a space read command fails closed with Internal.
        let err = host
            .execute(
                &caller,
                GetRecordCmd {
                    subject: allowed_rec,
                },
                |_, _| async { Ok(serde_json::json!({})) },
            )
            .await
            .expect_err("execute() must reject space read commands");
        assert!(
            matches!(err, ModError::Internal(ref m) if m == "space reads must authorize via authorize_read"),
            "expected Internal ratchet error, got {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn get_config_does_not_infer_admin_from_none_actor_did(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct AllowNoActor;
        #[async_trait]
        impl ModerationAuthorizer for AllowNoActor {
            async fn authorize_command(
                &self,
                _caller: &VerifiedCaller,
                _tenant: &TenantView,
                _action: ActionKind,
                _subject: Option<&ModSubject>,
            ) -> Result<AuthzDecision, ModError> {
                Ok(AuthzDecision::Allow(GrantSpec::default()))
            }
            async fn read_scope(
                &self,
                _caller: &VerifiedCaller,
                _tenant: &TenantView,
                _action: ActionKind,
            ) -> Result<ReadDecision, ModError> {
                Ok(ReadDecision {
                    can_read_public: true,
                    space_access: SpaceReadFilter::None,
                })
            }
        }
        let host = OzoneHost::new(
            TenantConfig {
                labeler_did: Did::parse("did:plc:synthlabeler000000000001")?,
                public_url: "https://mod.example.test".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_url: None,
                pds_did: None,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            },
            Arc::new(AllowNoActor),
            Arc::new(SystemClock),
            ModerationStorage::InMemoryStub,
        );
        let delegated = VerifiedCaller::DelegatedService {
            service: rsky_moderation_core::DelegatedServiceKind::ModeratorApp,
            acting_did: Did::parse("did:plc:moduser00000000000000001")?,
        };
        let delegated_cfg = host.get_config(&delegated).await?;
        assert_eq!(
            delegated_cfg["viewer"],
            serde_json::json!({}),
            "non-LegacyBasicAdmin caller with actor_did: None must never get roleAdmin"
        );
        let basic_cfg = host.get_config(&VerifiedCaller::LegacyBasicAdmin).await?;
        assert_eq!(
            basic_cfg["viewer"],
            serde_json::json!({ "role": crate::host::public_handlers::ROLE_ADMIN })
        );
        Ok(())
    }

    #[tokio::test]
    async fn create_report_rejects_non_owner_reason_appeal_for_public_and_space_subjects(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct AllowCaller;
        #[async_trait]
        impl ModerationAuthorizer for AllowCaller {
            async fn authorize_command(
                &self,
                caller: &VerifiedCaller,
                _tenant: &TenantView,
                _action: ActionKind,
                _subject: Option<&ModSubject>,
            ) -> Result<AuthzDecision, ModError> {
                let actor_did = match caller {
                    VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
                    _ => None,
                };
                Ok(AuthzDecision::Allow(GrantSpec {
                    actor_did,
                    allowed_label_vals: None,
                }))
            }
            async fn read_scope(
                &self,
                _caller: &VerifiedCaller,
                _tenant: &TenantView,
                _action: ActionKind,
            ) -> Result<ReadDecision, ModError> {
                Ok(ReadDecision {
                    can_read_public: true,
                    space_access: SpaceReadFilter::AllForTenant,
                })
            }
        }
        let host = OzoneHost::new(
            TenantConfig {
                labeler_did: Did::parse("did:plc:synthlabeler000000000001")?,
                public_url: "https://mod.example.test".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_url: None,
                pds_did: None,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            },
            Arc::new(AllowCaller),
            Arc::new(SystemClock),
            ModerationStorage::InMemoryStub,
        );
        let caller = VerifiedCaller::ServiceAuth {
            did: Did::parse("did:plc:otheruser0000000000000001")?,
            lxm: rsky_moderation_core::Nsid::parse("com.atproto.moderation.createReport")?,
        };
        let pub_acct = rsky_moderation_core::command::CreateReportCmd::new(
            "com.atproto.moderation.defs#reasonAppeal".to_owned(),
            Some("not my account".to_owned()),
            ModSubject::Account(Did::parse("did:plc:targetuser00000000000001")?),
            serde_json::json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:targetuser00000000000001"
            }),
        )?;
        let err = host
            .create_report(&caller, pub_acct)
            .await
            .expect_err("non-owner public appeal must fail");
        assert!(
            matches!(err, ModError::Forbidden(_)),
            "expected Forbidden for non-owner public appeal, got {err:?}"
        );

        let space_rec_uri =
            "at:space/did:plc:space000000000000000001/com.example.forum/self/did:plc:targetuser00000000000001/app.bsky.feed.post/3k2yihcrp6f2c";
        let space_rec = rsky_moderation_core::command::CreateReportCmd::new(
            "com.atproto.moderation.defs#reasonAppeal".to_owned(),
            Some("not my space post".to_owned()),
            ModSubject::parse_record_uri(
                space_rec_uri,
                Some("bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned()),
            )?,
            serde_json::json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": space_rec_uri,
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            }),
        )?;
        let space_err = host
            .create_report(&caller, space_rec)
            .await
            .expect_err("non-owner space appeal must fail");
        assert!(
            matches!(space_err, ModError::Forbidden(_)),
            "expected Forbidden for non-owner space appeal, got {space_err:?}"
        );
        Ok(())
    }
}
