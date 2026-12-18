use crate::authz::ModerationAuthorizer;
use crate::config::{PeerModPolicy, TenantConfig};
use async_trait::async_trait;
use rsky_moderation_core::space_sm::{EVT_COMMENT, EVT_LABEL};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DelegatedServiceKind, DenyReason, GrantSpec, ModError, ModSubject,
    ReadDecision, SpaceReadFilter, VerifiedCaller,
};
use std::sync::Arc;

const DELEGATED_UNAVAILABLE: &str = "delegated authorization is unavailable";

/// Routes each caller kind to exactly one decision source:
/// - `ServiceAuth` / `LegacyBasicAdmin` on public subjects → `public_authorizer`
/// - any caller on a space subject, and `ModeratorApp` always → `delegated_authorizer`
/// - `PeerModerator` → static `PeerModPolicy`
///
/// Every failure of the delegated source surfaces as `Unavailable` (503) and never
/// degrades to an allow.
pub struct CompositeAuthorizer {
    public_authorizer: Arc<dyn ModerationAuthorizer>,
    delegated_authorizer: Option<Arc<dyn ModerationAuthorizer>>,
    peer_mod_policy: PeerModPolicy,
}

impl CompositeAuthorizer {
    pub fn new(
        public_authorizer: Arc<dyn ModerationAuthorizer>,
        delegated_authorizer: Option<Arc<dyn ModerationAuthorizer>>,
        peer_mod_policy: PeerModPolicy,
    ) -> Self {
        Self {
            public_authorizer,
            delegated_authorizer,
            peer_mod_policy,
        }
    }

    fn delegated(&self) -> Result<&Arc<dyn ModerationAuthorizer>, ModError> {
        self.delegated_authorizer
            .as_ref()
            .ok_or_else(|| ModError::Unavailable(DELEGATED_UNAVAILABLE.to_owned()))
    }

    fn peer_subject_allowed(&self, subject: Option<&ModSubject>) -> bool {
        let space_uri = match subject {
            Some(ModSubject::SpaceRecord { space, .. })
            | Some(ModSubject::SpaceMember { space, .. })
            | Some(ModSubject::Space(space)) => space.to_string(),
            _ => return false,
        };
        self.peer_mod_policy.allowed_space_uris.contains(&space_uri)
    }

    fn peer_grant(&self, acting_did: &rsky_moderation_core::Did) -> GrantSpec {
        GrantSpec {
            actor_did: Some(acting_did.clone()),
            allowed_label_vals: Some(self.peer_mod_policy.allowed_label_vals.clone()),
        }
    }
}

fn fail_closed(e: ModError) -> ModError {
    match e {
        ModError::Unavailable(_) | ModError::Internal(_) => {
            ModError::Unavailable(DELEGATED_UNAVAILABLE.to_owned())
        }
        other => other,
    }
}

fn touches_space(subject: Option<&ModSubject>) -> bool {
    subject.is_some_and(ModSubject::is_space)
}

fn peer_action_allowed(action: ActionKind) -> bool {
    matches!(
        action,
        ActionKind::EmitEvent
            | ActionKind::QueryStatuses
            | ActionKind::QueryEvents
            | ActionKind::GetEvent
    )
}

#[async_trait]
impl ModerationAuthorizer for CompositeAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantConfig,
        action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        match caller {
            VerifiedCaller::Public => Ok(AuthzDecision::Deny(DenyReason::Unauthenticated)),
            VerifiedCaller::LegacyBasicAdmin if touches_space(subject) => {
                Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator))
            }
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::LegacyBasicAdmin
                if !touches_space(subject) =>
            {
                self.public_authorizer
                    .authorize_command(caller, tenant, action, subject)
                    .await
            }
            VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::PeerModerator,
                acting_did,
            } => {
                if peer_action_allowed(action) && self.peer_subject_allowed(subject) {
                    Ok(AuthzDecision::Allow(self.peer_grant(acting_did)))
                } else {
                    Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator))
                }
            }
            VerifiedCaller::ServiceAuth { .. }
            | VerifiedCaller::LegacyBasicAdmin
            | VerifiedCaller::DelegatedService { .. } => self
                .delegated()?
                .authorize_command(caller, tenant, action, subject)
                .await
                .map_err(fail_closed),
        }
    }

    async fn authorize_emit_event_detail(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantConfig,
        event_type: &str,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        match caller {
            VerifiedCaller::Public => Ok(AuthzDecision::Deny(DenyReason::Unauthenticated)),
            VerifiedCaller::LegacyBasicAdmin if touches_space(subject) => {
                Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator))
            }
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::LegacyBasicAdmin
                if !touches_space(subject) =>
            {
                self.public_authorizer
                    .authorize_emit_event_detail(caller, tenant, event_type, subject)
                    .await
            }
            VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::PeerModerator,
                acting_did,
            } => {
                if !self.peer_subject_allowed(subject) {
                    return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
                }
                if event_type != EVT_LABEL && event_type != EVT_COMMENT {
                    return Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
                        "event type not allowed by peer moderation policy".to_owned(),
                    )));
                }
                Ok(AuthzDecision::Allow(self.peer_grant(acting_did)))
            }
            VerifiedCaller::ServiceAuth { .. }
            | VerifiedCaller::LegacyBasicAdmin
            | VerifiedCaller::DelegatedService { .. } => self
                .delegated()?
                .authorize_emit_event_detail(caller, tenant, event_type, subject)
                .await
                .map_err(fail_closed),
        }
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantConfig,
        action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        match caller {
            VerifiedCaller::Public => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::None,
            }),
            VerifiedCaller::ServiceAuth { .. } | VerifiedCaller::LegacyBasicAdmin => {
                let decision = self
                    .public_authorizer
                    .read_scope(caller, tenant, action)
                    .await?;
                Ok(ReadDecision {
                    can_read_public: decision.can_read_public,
                    space_access: SpaceReadFilter::None,
                })
            }
            VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::PeerModerator,
                ..
            } => {
                let uris: Vec<String> = self
                    .peer_mod_policy
                    .allowed_space_uris
                    .iter()
                    .cloned()
                    .collect();
                let space_access = if peer_action_allowed(action) && !uris.is_empty() {
                    SpaceReadFilter::Allow {
                        allowed_authority_types: Vec::new(),
                        allowed_space_uris: uris,
                    }
                } else {
                    SpaceReadFilter::None
                };
                Ok(ReadDecision {
                    can_read_public: false,
                    space_access,
                })
            }
            VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::ModeratorApp,
                ..
            } => self
                .delegated()?
                .read_scope(caller, tenant, action)
                .await
                .map_err(fail_closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::deny_all::DenyAllAuthorizer;
    use crate::config::{DaemonConfig, ServiceTokens};
    use rsky_moderation_core::{Did, SpaceRef};
    use std::collections::BTreeSet;

    struct Down;

    #[async_trait]
    impl ModerationAuthorizer for Down {
        async fn authorize_command(
            &self,
            _: &VerifiedCaller,
            _: &TenantConfig,
            _: ActionKind,
            _: Option<&ModSubject>,
        ) -> Result<AuthzDecision, ModError> {
            Err(ModError::Internal(
                "connection refused to authz backend".to_owned(),
            ))
        }
        async fn authorize_emit_event_detail(
            &self,
            _: &VerifiedCaller,
            _: &TenantConfig,
            _: &str,
            _: Option<&ModSubject>,
        ) -> Result<AuthzDecision, ModError> {
            Err(ModError::Unavailable("down".to_owned()))
        }
        async fn read_scope(
            &self,
            _: &VerifiedCaller,
            _: &TenantConfig,
            _: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Err(ModError::Unavailable("down".to_owned()))
        }
    }

    fn tenant() -> TenantConfig {
        TenantConfig {
            labeler_did: Did::parse("did:plc:labelerlabelerlabeler00").expect("did"),
            public_url: "http://localhost".to_owned(),
            appview_url: None,
            appview_did: None,
            pds_url: None,
            pds_did: None,
            signing_key_hex: None,
            service_tokens: ServiceTokens::default(),
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        }
    }

    fn space(skey: &str) -> SpaceRef {
        SpaceRef {
            space_did: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            space_type: "app.bsky.feed.post".to_owned(),
            skey: skey.to_owned(),
        }
    }

    #[tokio::test]
    async fn delegated_outage_is_503_and_peer_policy_is_scoped() {
        let policy = PeerModPolicy {
            allowed_label_vals: BTreeSet::from(["spam".to_owned()]),
            allowed_space_uris: BTreeSet::from([space("a").to_string()]),
        };
        let authz = CompositeAuthorizer::new(
            Arc::new(DenyAllAuthorizer::new()),
            Some(Arc::new(Down)),
            policy,
        );
        let t = tenant();
        let app = VerifiedCaller::DelegatedService {
            service: DelegatedServiceKind::ModeratorApp,
            acting_did: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
        };
        let err = authz
            .authorize_command(&app, &t, ActionKind::EmitEvent, None)
            .await
            .expect_err("must fail closed");
        assert_eq!(err.http_status_code(), 503);
        assert!(!err.client_message().contains("connection refused"));

        let peer = VerifiedCaller::DelegatedService {
            service: DelegatedServiceKind::PeerModerator,
            acting_did: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
        };
        let ok = ModSubject::Space(space("a"));
        let other = ModSubject::Space(space("b"));
        assert!(matches!(
            authz
                .authorize_emit_event_detail(&peer, &t, EVT_LABEL, Some(&ok))
                .await
                .expect("decision"),
            AuthzDecision::Allow(GrantSpec { allowed_label_vals: Some(ref v), .. }) if v.contains("spam")
        ));
        assert!(matches!(
            authz
                .authorize_emit_event_detail(&peer, &t, EVT_LABEL, Some(&other))
                .await
                .expect("decision"),
            AuthzDecision::Deny(_)
        ));
    }
}
