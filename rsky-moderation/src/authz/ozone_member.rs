use crate::authz::ModerationAuthorizer;
use crate::config::TenantView;
#[cfg(feature = "postgres")]
use crate::store::ozone_pg::OzonePgStore;
use async_trait::async_trait;
use rsky_moderation_core::ozone_sm::OzoneEventType;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DenyReason, Did, GrantSpec, ModError, ModSubject, ReadDecision,
    SpaceReadFilter, VerifiedCaller,
};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
pub const ROLE_MODERATOR: &str = "tools.ozone.team.defs#roleModerator";
pub const ROLE_TRIAGE: &str = "tools.ozone.team.defs#roleTriage";
pub const ROLE_VERIFIER: &str = "tools.ozone.team.defs#roleVerifier";

const FEED_GENERATOR_COLLECTION: &str = "app.bsky.feed.generator";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoleFlags {
    pub is_admin: bool,
    pub is_moderator: bool,
    pub is_triage: bool,
    pub is_verifier: bool,
}

impl RoleFlags {
    pub const ADMIN_TOKEN: Self = Self {
        is_admin: true,
        is_moderator: true,
        is_triage: true,
        is_verifier: true,
    };

    pub fn from_role(role: &str) -> Self {
        let is_admin = role == ROLE_ADMIN;
        let is_moderator = is_admin || role == ROLE_MODERATOR;
        let is_triage = is_moderator || role == ROLE_TRIAGE;
        let is_verifier = is_admin || role == ROLE_VERIFIER;
        Self {
            is_admin,
            is_moderator,
            is_triage,
            is_verifier,
        }
    }

    fn is_staff(self) -> bool {
        self.is_triage || self.is_verifier
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRecord {
    pub role: String,
    pub disabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    AnyAuthenticated,
    Staff,
    Moderator,
    Admin,
    Verifier,
}

fn required_access(action: ActionKind) -> Access {
    match action {
        ActionKind::CreateReport | ActionKind::InboxRead | ActionKind::InboxWrite => {
            Access::AnyAuthenticated
        }
        ActionKind::TeamWrite => Access::Admin,
        ActionKind::CommunicationRead
        | ActionKind::CommunicationWrite
        | ActionKind::SafelinkWrite => Access::Moderator,
        ActionKind::VerificationWrite => Access::Verifier,
        ActionKind::EmitEvent
        | ActionKind::InboxReadOther
        | ActionKind::QueryStatuses
        | ActionKind::QueryEvents
        | ActionKind::GetEvent
        | ActionKind::GetRepo
        | ActionKind::GetRecord
        | ActionKind::SearchRepos
        | ActionKind::GetConfig
        | ActionKind::TeamRead
        | ActionKind::AppViewProxy
        | ActionKind::SafelinkRead
        | ActionKind::VerificationRead
        | ActionKind::SettingRead
        | ActionKind::SetRead => Access::Staff,
    }
}

fn check_access(access: Access, member: Option<&MemberRecord>) -> Result<RoleFlags, DenyReason> {
    if member.is_some_and(|m| m.disabled) {
        return Err(DenyReason::InsufficientRole(
            "member is disabled".to_owned(),
        ));
    }
    let flags = member
        .map(|m| RoleFlags::from_role(&m.role))
        .unwrap_or_default();
    let (ok, need) = match access {
        Access::AnyAuthenticated => (true, ""),
        Access::Staff => (flags.is_staff(), "not a moderator account"),
        Access::Moderator => (flags.is_moderator, "must be a full moderator"),
        Access::Admin => (flags.is_admin, "must be an admin"),
        Access::Verifier => (flags.is_verifier, "must be a verifier"),
    };
    if ok {
        Ok(flags)
    } else {
        Err(DenyReason::InsufficientRole(need.to_owned()))
    }
}

fn is_feed_generator(subject: Option<&ModSubject>) -> bool {
    match subject {
        Some(ModSubject::PublicRecord { uri, .. }) => uri.parts().1 == FEED_GENERATOR_COLLECTION,
        _ => false,
    }
}

pub fn check_emit_event(
    flags: RoleFlags,
    event_type: &str,
    subject: Option<&ModSubject>,
) -> Result<(), DenyReason> {
    let deny = |m: &str| Err(DenyReason::InsufficientRole(m.to_owned()));
    if !flags.is_staff() {
        return deny("not a moderator account");
    }
    let kind = OzoneEventType::parse(event_type)
        .map_err(|_| DenyReason::PolicyDenied("unsupported event type".to_owned()))?;
    match kind {
        OzoneEventType::Acknowledge
        | OzoneEventType::Escalate
        | OzoneEventType::Comment
        | OzoneEventType::Tag
        | OzoneEventType::Report
        | OzoneEventType::PriorityScore => Ok(()),
        OzoneEventType::Takedown | OzoneEventType::ReverseTakedown | OzoneEventType::Divert => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to take this type of action");
            }
            if !flags.is_admin && is_feed_generator(subject) {
                return deny("Must be a full admin to take this type of action on feed generators");
            }
            Ok(())
        }
        OzoneEventType::Label => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to label content");
            }
            Ok(())
        }
        OzoneEventType::Email => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to send emails");
            }
            Ok(())
        }
        OzoneEventType::ResolveAppeal => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to resolve appeals");
            }
            Ok(())
        }
        OzoneEventType::Mute
        | OzoneEventType::Unmute
        | OzoneEventType::MuteReporter
        | OzoneEventType::UnmuteReporter => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to mute or unmute subjects");
            }
            Ok(())
        }
        OzoneEventType::ScheduleTakedown | OzoneEventType::CancelScheduledTakedown => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to manage scheduled actions");
            }
            Ok(())
        }
        OzoneEventType::AgeAssurance
        | OzoneEventType::AgeAssuranceOverride
        | OzoneEventType::AgeAssurancePurge => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to manage age assurance");
            }
            Ok(())
        }
        OzoneEventType::Account | OzoneEventType::Record | OzoneEventType::Identity => {
            if !flags.is_moderator {
                return deny("Must be a full moderator to emit lifecycle events");
            }
            Ok(())
        }
        OzoneEventType::RevokeAccountCredentials => {
            if !flags.is_admin {
                return deny("Must be an admin to revoke account credentials");
            }
            Ok(())
        }
    }
}

#[derive(Clone, Default)]
enum MemberSource {
    #[default]
    None,
    InMemory(Arc<HashMap<String, MemberRecord>>),
    #[cfg(feature = "postgres")]
    Postgres(Arc<OzonePgStore>),
}

#[derive(Clone, Default)]
pub struct OzoneMemberAuthorizer {
    source: MemberSource,
}

impl fmt::Debug for OzoneMemberAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match &self.source {
            MemberSource::None => "none",
            MemberSource::InMemory(_) => "in-memory",
            #[cfg(feature = "postgres")]
            MemberSource::Postgres(_) => "postgres",
        };
        f.debug_struct("OzoneMemberAuthorizer")
            .field("source", &source)
            .finish()
    }
}

impl OzoneMemberAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_members(members: impl IntoIterator<Item = (Did, MemberRecord)>) -> Self {
        let map = members
            .into_iter()
            .map(|(did, rec)| (did.as_str().to_owned(), rec))
            .collect();
        Self {
            source: MemberSource::InMemory(Arc::new(map)),
        }
    }

    #[cfg(feature = "postgres")]
    pub fn with_store(store: Arc<OzonePgStore>) -> Self {
        Self {
            source: MemberSource::Postgres(store),
        }
    }

    async fn lookup(&self, did: &Did) -> Result<Option<MemberRecord>, ModError> {
        match &self.source {
            MemberSource::None => Ok(None),
            MemberSource::InMemory(map) => Ok(map.get(did.as_str()).cloned()),
            #[cfg(feature = "postgres")]
            MemberSource::Postgres(store) => {
                Ok(store.get_member(did.as_str()).await?.map(|m| MemberRecord {
                    role: m.role,
                    disabled: m.disabled,
                }))
            }
        }
    }

    async fn caller_flags(
        &self,
        caller: &VerifiedCaller,
        access: Access,
    ) -> Result<Result<(Option<Did>, RoleFlags), DenyReason>, ModError> {
        match caller {
            VerifiedCaller::LegacyBasicAdmin => Ok(Ok((None, RoleFlags::ADMIN_TOKEN))),
            VerifiedCaller::Public => Ok(Err(DenyReason::Unauthenticated)),
            VerifiedCaller::DelegatedService { .. } => Ok(Err(DenyReason::PolicyDenied(
                "delegated service callers are not authorized by ozone team membership".to_owned(),
            ))),
            VerifiedCaller::ServiceAuth { did, .. } => {
                let member = self.lookup(did).await?;
                Ok(check_access(access, member.as_ref()).map(|flags| (Some(did.clone()), flags)))
            }
        }
    }

    pub async fn authorize_emit_event(
        &self,
        caller: &VerifiedCaller,
        event_type: &str,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        let (actor_did, flags) = match self.caller_flags(caller, Access::Staff).await? {
            Ok(v) => v,
            Err(reason) => return Ok(AuthzDecision::Deny(reason)),
        };
        Ok(match check_emit_event(flags, event_type, subject) {
            Ok(()) => AuthzDecision::Allow(grant(actor_did, flags, ActionKind::EmitEvent)),
            Err(reason) => AuthzDecision::Deny(reason),
        })
    }
}

fn grant(actor_did: Option<Did>, flags: RoleFlags, action: ActionKind) -> GrantSpec {
    let allowed_label_vals =
        (action == ActionKind::EmitEvent && !flags.is_moderator).then(BTreeSet::new);
    GrantSpec {
        actor_did,
        allowed_label_vals,
    }
}

#[async_trait]
impl ModerationAuthorizer for OzoneMemberAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        action: ActionKind,
        subject: Option<&ModSubject>,
        event_type: Option<&str>,
    ) -> Result<AuthzDecision, ModError> {
        if subject.is_some_and(ModSubject::is_space) {
            return Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator));
        }
        if action == ActionKind::EmitEvent {
            return match event_type {
                Some(ev) => self.authorize_emit_event(caller, ev, subject).await,
                None => match self.caller_flags(caller, Access::Staff).await? {
                    Ok(_) => Ok(AuthzDecision::Deny(DenyReason::PolicyDenied(
                        "missing event type".to_owned(),
                    ))),
                    Err(reason) => Ok(AuthzDecision::Deny(reason)),
                },
            };
        }
        if matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
            return Ok(AuthzDecision::Allow(GrantSpec::default()));
        }
        Ok(
            match self.caller_flags(caller, required_access(action)).await? {
                Ok((actor_did, flags)) => AuthzDecision::Allow(grant(actor_did, flags, action)),
                Err(reason) => AuthzDecision::Deny(reason),
            },
        )
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        let can_read_public = self
            .caller_flags(caller, required_access(action))
            .await?
            .is_ok();
        Ok(ReadDecision {
            can_read_public,
            space_access: SpaceReadFilter::None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TenantConfig;
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    use crate::config::{DaemonConfig, PeerModPolicy, ServiceTokens};
    use rsky_moderation_core::{AtUri, Nsid};

    const ADMIN: &str = "did:plc:admin0000000000000000000";
    const MODERATOR: &str = "did:plc:moderator000000000000000";
    const TRIAGE: &str = "did:plc:triage000000000000000000";
    const VERIFIER: &str = "did:plc:verifier0000000000000000";
    const DISABLED: &str = "did:plc:disabled0000000000000000";
    const STRANGER: &str = "did:plc:stranger0000000000000000";

    fn did(s: &str) -> Result<Did, ModError> {
        Did::parse(s)
    }

    fn tenant() -> Result<TenantConfig, ModError> {
        Ok(TenantConfig {
            labeler_did: did("did:plc:d2mkddsbmnrgr3domzg5qexf")?,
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
        })
    }

    fn authz() -> Result<OzoneMemberAuthorizer, ModError> {
        let rec = |role: &str, disabled| MemberRecord {
            role: role.to_owned(),
            disabled,
        };
        Ok(OzoneMemberAuthorizer::with_members([
            (did(ADMIN)?, rec(ROLE_ADMIN, false)),
            (did(MODERATOR)?, rec(ROLE_MODERATOR, false)),
            (did(TRIAGE)?, rec(ROLE_TRIAGE, false)),
            (did(VERIFIER)?, rec(ROLE_VERIFIER, false)),
            (did(DISABLED)?, rec(ROLE_ADMIN, true)),
        ]))
    }

    fn svc(d: &str) -> Result<VerifiedCaller, ModError> {
        Ok(VerifiedCaller::ServiceAuth {
            did: did(d)?,
            lxm: Nsid::parse("tools.ozone.moderation.emitEvent")?,
        })
    }

    fn allowed(d: AuthzDecision) -> bool {
        matches!(d, AuthzDecision::Allow(_))
    }

    fn record(collection: &str) -> Result<ModSubject, ModError> {
        Ok(ModSubject::PublicRecord {
            uri: AtUri::parse(format!(
                "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/{collection}/3k2yihcrp6f2c"
            ))?,
            cid: None,
        })
    }

    #[tokio::test]
    async fn action_matrix() -> TestResult {
        let a = authz()?;
        let t = tenant()?;
        let cases: &[(&str, ActionKind, bool)] = &[
            (STRANGER, ActionKind::CreateReport, true),
            (STRANGER, ActionKind::InboxRead, true),
            (STRANGER, ActionKind::QueryStatuses, false),
            (DISABLED, ActionKind::CreateReport, false),
            (DISABLED, ActionKind::QueryEvents, false),
            (TRIAGE, ActionKind::QueryStatuses, true),
            (TRIAGE, ActionKind::TeamRead, true),
            (TRIAGE, ActionKind::TeamWrite, false),
            (TRIAGE, ActionKind::CommunicationWrite, false),
            (TRIAGE, ActionKind::VerificationWrite, false),
            (MODERATOR, ActionKind::TeamWrite, false),
            (MODERATOR, ActionKind::SafelinkWrite, true),
            (MODERATOR, ActionKind::VerificationWrite, false),
            (VERIFIER, ActionKind::VerificationWrite, true),
            (VERIFIER, ActionKind::TeamWrite, false),
            (ADMIN, ActionKind::TeamWrite, true),
            (ADMIN, ActionKind::VerificationWrite, true),
        ];
        for (who, action, expect) in cases {
            let tv = t.view();
            let d = a
                .authorize_command(&svc(who)?, &tv, *action, None, None)
                .await?;
            assert_eq!(allowed(d.clone()), *expect, "{who} {action:?} -> {d:?}");
            if !expect {
                assert!(matches!(
                    d,
                    AuthzDecision::Deny(DenyReason::InsufficientRole(_))
                ));
            }
            let r = a.read_scope(&svc(who)?, &tv, *action).await?;
            assert_eq!(r.can_read_public, *expect);
            assert_eq!(r.space_access, SpaceReadFilter::None);
        }
        Ok(())
    }

    #[tokio::test]
    async fn grant_carries_actor_and_label_restriction() -> TestResult {
        let a = authz()?;
        let t = tenant()?;
        let tv = t.view();
        match a
            .authorize_command(
                &svc(TRIAGE)?,
                &tv,
                ActionKind::EmitEvent,
                None,
                Some(OzoneEventType::Comment.as_str()),
            )
            .await?
        {
            AuthzDecision::Allow(g) => {
                assert_eq!(g.actor_did, Some(did(TRIAGE)?));
                assert_eq!(g.allowed_label_vals, Some(BTreeSet::new()));
            }
            other => return Err(format!("{other:?}").into()),
        }
        match a
            .authorize_command(
                &svc(MODERATOR)?,
                &tv,
                ActionKind::EmitEvent,
                None,
                Some(OzoneEventType::Comment.as_str()),
            )
            .await?
        {
            AuthzDecision::Allow(g) => assert_eq!(g.allowed_label_vals, None),
            other => return Err(format!("{other:?}").into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn emit_event_matrix() -> TestResult {
        let a = authz()?;
        let post = record("app.bsky.feed.post")?;
        let feed = record(FEED_GENERATOR_COLLECTION)?;
        let all_events: &[(OzoneEventType, bool, bool, bool)] = &[
            // (event_type, triage_or_verifier_post, mod_post, mod_feed)
            (OzoneEventType::Acknowledge, true, true, true),
            (OzoneEventType::Escalate, true, true, true),
            (OzoneEventType::Comment, true, true, true),
            (OzoneEventType::Tag, true, true, true),
            (OzoneEventType::Report, true, true, true),
            (OzoneEventType::PriorityScore, true, true, true),
            (OzoneEventType::Takedown, false, true, false),
            (OzoneEventType::ReverseTakedown, false, true, false),
            (OzoneEventType::Divert, false, true, false),
            (OzoneEventType::Label, false, true, true),
            (OzoneEventType::Email, false, true, true),
            (OzoneEventType::ResolveAppeal, false, true, true),
            (OzoneEventType::Mute, false, true, true),
            (OzoneEventType::Unmute, false, true, true),
            (OzoneEventType::MuteReporter, false, true, true),
            (OzoneEventType::UnmuteReporter, false, true, true),
            (OzoneEventType::ScheduleTakedown, false, true, true),
            (OzoneEventType::CancelScheduledTakedown, false, true, true),
            (OzoneEventType::AgeAssurance, false, true, true),
            (OzoneEventType::AgeAssuranceOverride, false, true, true),
            (OzoneEventType::AgeAssurancePurge, false, true, true),
            (OzoneEventType::Account, false, true, true),
            (OzoneEventType::Record, false, true, true),
            (OzoneEventType::Identity, false, true, true),
            (
                OzoneEventType::RevokeAccountCredentials,
                false,
                false,
                false,
            ),
        ];
        assert_eq!(all_events.len(), 25);
        for &(kind, staff_ok, mod_post_ok, mod_feed_ok) in all_events {
            let evt = kind.as_str();
            for (who, subject, expect) in [
                (TRIAGE, &post, staff_ok),
                (VERIFIER, &post, staff_ok),
                (MODERATOR, &post, mod_post_ok),
                (MODERATOR, &feed, mod_feed_ok),
                (ADMIN, &post, true),
                (ADMIN, &feed, true),
                (DISABLED, &post, false),
                (STRANGER, &post, false),
            ] {
                let d = a
                    .authorize_emit_event(&svc(who)?, evt, Some(subject))
                    .await?;
                assert_eq!(allowed(d.clone()), expect, "{who} {evt} -> {d:?}");
                if !expect {
                    assert!(matches!(
                        d,
                        AuthzDecision::Deny(DenyReason::InsufficientRole(_))
                    ));
                }
            }
        }
        let unknown = a
            .authorize_emit_event(
                &svc(ADMIN)?,
                "tools.ozone.moderation.defs#unknownFutureEvent",
                Some(&post),
            )
            .await?;
        assert!(matches!(
            unknown,
            AuthzDecision::Deny(DenyReason::PolicyDenied(_))
        ));
        let admin_token = a
            .authorize_emit_event(
                &VerifiedCaller::LegacyBasicAdmin,
                OzoneEventType::Takedown.as_str(),
                Some(&feed),
            )
            .await?;
        assert!(allowed(admin_token));
        Ok(())
    }

    #[tokio::test]
    async fn non_member_callers() -> TestResult {
        let a = OzoneMemberAuthorizer::new();
        let t = tenant()?;
        let tv = t.view();
        assert_eq!(
            a.authorize_command(
                &VerifiedCaller::LegacyBasicAdmin,
                &tv,
                ActionKind::TeamWrite,
                None,
                None
            )
            .await?,
            AuthzDecision::Allow(GrantSpec::default())
        );
        assert_eq!(
            a.authorize_command(
                &VerifiedCaller::Public,
                &tv,
                ActionKind::QueryEvents,
                None,
                None
            )
            .await?,
            AuthzDecision::Deny(DenyReason::Unauthenticated)
        );
        assert!(!allowed(
            a.authorize_command(&svc(ADMIN)?, &tv, ActionKind::QueryEvents, None, None)
                .await?
        ));
        let delegated = VerifiedCaller::DelegatedService {
            service: rsky_moderation_core::DelegatedServiceKind::ModeratorApp,
            acting_did: did(ADMIN)?,
        };
        assert!(
            !a.read_scope(&delegated, &tv, ActionKind::QueryEvents)
                .await?
                .can_read_public
        );
        assert!(
            a.read_scope(
                &VerifiedCaller::LegacyBasicAdmin,
                &tv,
                ActionKind::QueryEvents
            )
            .await?
            .can_read_public
        );
        Ok(())
    }

    #[tokio::test]
    async fn emit_event_without_event_type_fails_closed() -> TestResult {
        let a = authz()?;
        let t = tenant()?;
        let tv = t.view();
        for staff in [TRIAGE, VERIFIER, MODERATOR, ADMIN] {
            let d = a
                .authorize_command(&svc(staff)?, &tv, ActionKind::EmitEvent, None, None)
                .await?;
            assert!(
                matches!(d, AuthzDecision::Deny(DenyReason::PolicyDenied(_))),
                "{staff} with None event_type must be PolicyDenied, got {d:?}"
            );
        }
        let basic = a
            .authorize_command(
                &VerifiedCaller::LegacyBasicAdmin,
                &tv,
                ActionKind::EmitEvent,
                None,
                None,
            )
            .await?;
        assert!(
            matches!(basic, AuthzDecision::Deny(DenyReason::PolicyDenied(_))),
            "LegacyBasicAdmin with None event_type must be PolicyDenied, got {basic:?}"
        );
        for non_staff in [STRANGER, DISABLED] {
            let d = a
                .authorize_command(&svc(non_staff)?, &tv, ActionKind::EmitEvent, None, None)
                .await?;
            assert!(
                matches!(d, AuthzDecision::Deny(DenyReason::InsufficientRole(_))),
                "{non_staff} with None event_type must be InsufficientRole, got {d:?}"
            );
        }
        Ok(())
    }
}
