use crate::authz::ModerationAuthorizer;
use crate::config::{PeerModPolicy, TenantView};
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
        tenant: &TenantView,
        action: ActionKind,
        subject: Option<&ModSubject>,
        event_type: Option<&str>,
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
                    .authorize_command(caller, tenant, action, subject, event_type)
                    .await
            }
            VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::PeerModerator,
                acting_did,
            } => {
                if !self.peer_subject_allowed(subject) {
                    return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
                }
                if action == ActionKind::EmitEvent {
                    let Some(ev) = event_type else {
                        return Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
                            "event type is required for emitEvent".to_owned(),
                        )));
                    };
                    if ev != EVT_LABEL && ev != EVT_COMMENT {
                        return Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
                            "event type not allowed by peer moderation policy".to_owned(),
                        )));
                    }
                    return Ok(AuthzDecision::Allow(self.peer_grant(acting_did)));
                }
                if event_type.is_some() {
                    return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
                }
                if peer_action_allowed(action) {
                    Ok(AuthzDecision::Allow(self.peer_grant(acting_did)))
                } else {
                    Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator))
                }
            }
            VerifiedCaller::ServiceAuth { .. }
            | VerifiedCaller::LegacyBasicAdmin
            | VerifiedCaller::DelegatedService { .. } => self
                .delegated()?
                .authorize_command(caller, tenant, action, subject, event_type)
                .await
                .map_err(fail_closed),
        }
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        tenant: &TenantView,
        action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        match caller {
            VerifiedCaller::Public => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::None,
            }),
            VerifiedCaller::LegacyBasicAdmin => {
                let decision = self
                    .public_authorizer
                    .read_scope(caller, tenant, action)
                    .await?;
                Ok(ReadDecision {
                    can_read_public: decision.can_read_public,
                    space_access: SpaceReadFilter::None,
                })
            }
            VerifiedCaller::ServiceAuth { .. } => {
                let public_decision = self
                    .public_authorizer
                    .read_scope(caller, tenant, action)
                    .await?;
                let delegated_space_access = match self.delegated_authorizer.as_ref() {
                    Some(delegated) => {
                        delegated
                            .read_scope(caller, tenant, action)
                            .await
                            .map_err(fail_closed)?
                            .space_access
                    }
                    None => SpaceReadFilter::None,
                };
                Ok(ReadDecision {
                    can_read_public: public_decision.can_read_public,
                    space_access: public_decision.space_access.merge(delegated_space_access),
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
    use rsky_moderation_core::{Did, Nsid, SpaceRef};
    use std::collections::BTreeSet;

    struct Down;

    #[async_trait]
    impl ModerationAuthorizer for Down {
        async fn authorize_command(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
            _: Option<&ModSubject>,
            _: Option<&str>,
        ) -> Result<AuthzDecision, ModError> {
            Err(ModError::Internal(
                "connection refused to authz backend".to_owned(),
            ))
        }
        async fn read_scope(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Err(ModError::Unavailable("down".to_owned()))
        }
    }

    struct SpaceOnlyAllow(String);

    #[async_trait]
    impl ModerationAuthorizer for SpaceOnlyAllow {
        async fn authorize_command(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
            _: Option<&ModSubject>,
            _: Option<&str>,
        ) -> Result<AuthzDecision, ModError> {
            Ok(AuthzDecision::Allow(GrantSpec::default()))
        }
        async fn read_scope(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::Allow {
                    allowed_authority_types: Vec::new(),
                    allowed_space_uris: vec![self.0.clone()],
                },
            })
        }
    }

    fn tenant() -> TenantView {
        TenantView {
            labeler_did: Did::parse("did:plc:labelerlabelerlabeler00").expect("did"),
            peer_mod_policy: PeerModPolicy::default(),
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
            .authorize_command(&app, &t, ActionKind::EmitEvent, None, None)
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
                .authorize_command(&peer, &t, ActionKind::EmitEvent, Some(&ok), Some(EVT_LABEL))
                .await
                .expect("decision"),
            AuthzDecision::Allow(GrantSpec { allowed_label_vals: Some(ref v), .. }) if v.contains("spam")
        ));
        assert!(matches!(
            authz
                .authorize_command(
                    &peer,
                    &t,
                    ActionKind::EmitEvent,
                    Some(&other),
                    Some(EVT_LABEL)
                )
                .await
                .expect("decision"),
            AuthzDecision::Deny(_)
        ));
        assert!(matches!(
            authz
                .authorize_command(&peer, &t, ActionKind::EmitEvent, Some(&ok), None)
                .await
                .expect("decision"),
            AuthzDecision::Deny(DenyReason::PolicyDenied(_))
        ));
    }

    #[tokio::test]
    async fn service_auth_merges_delegated_space_read_scope() {
        let uri = space("a").to_string();
        let authz = CompositeAuthorizer::new(
            Arc::new(DenyAllAuthorizer::new()),
            Some(Arc::new(SpaceOnlyAllow(uri.clone()))),
            PeerModPolicy::default(),
        );
        let t = tenant();
        let svc = VerifiedCaller::ServiceAuth {
            did: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
            lxm: Nsid::parse("tools.ozone.moderation.queryStatuses").expect("nsid"),
        };
        let dec = authz
            .read_scope(&svc, &t, ActionKind::QueryStatuses)
            .await
            .expect("read_scope");
        assert!(!dec.can_read_public);
        assert_eq!(
            dec.space_access,
            SpaceReadFilter::Allow {
                allowed_authority_types: Vec::new(),
                allowed_space_uris: vec![uri],
            }
        );
        let basic = authz
            .read_scope(
                &VerifiedCaller::LegacyBasicAdmin,
                &t,
                ActionKind::QueryStatuses,
            )
            .await
            .expect("basic read_scope");
        assert_eq!(basic.space_access, SpaceReadFilter::None);
    }

    #[tokio::test]
    async fn all_for_tenant_merges_for_service_auth_but_never_for_legacy_basic_admin() {
        struct AllForTenantAuthz;
        #[async_trait]
        impl ModerationAuthorizer for AllForTenantAuthz {
            async fn authorize_command(
                &self,
                _caller: &VerifiedCaller,
                _tenant: &TenantView,
                _action: ActionKind,
                _subject: Option<&ModSubject>,
                _event_type: Option<&str>,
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
                    space_access: SpaceReadFilter::AllForTenant,
                })
            }
        }

        let authz = CompositeAuthorizer::new(
            Arc::new(AllForTenantAuthz),
            Some(Arc::new(AllForTenantAuthz)),
            PeerModPolicy::default(),
        );
        let t = tenant();
        let svc = VerifiedCaller::ServiceAuth {
            did: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
            lxm: Nsid::parse("tools.ozone.moderation.queryStatuses").expect("nsid"),
        };
        let dec = authz
            .read_scope(&svc, &t, ActionKind::QueryStatuses)
            .await
            .expect("service auth read_scope");
        assert!(dec.can_read_public);
        assert_eq!(dec.space_access, SpaceReadFilter::AllForTenant);

        let basic = authz
            .read_scope(
                &VerifiedCaller::LegacyBasicAdmin,
                &t,
                ActionKind::QueryStatuses,
            )
            .await
            .expect("basic read_scope");
        assert_eq!(basic.space_access, SpaceReadFilter::None);
    }
}
