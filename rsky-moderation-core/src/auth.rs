use crate::subject::{Did, Nsid};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegatedServiceKind {
    ModeratorApp,
    PeerModerator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedCaller {
    Public,
    ServiceAuth {
        did: Did,
        lxm: Nsid,
    },
    DelegatedService {
        service: DelegatedServiceKind,
        acting_did: Did,
    },
    LegacyBasicAdmin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionKind {
    CreateReport,
    EmitEvent,
    QueryStatuses,
    QueryEvents,
    GetEvent,
    GetRepo,
    GetRecord,
    SearchRepos,
    GetConfig,
    TeamRead,
    TeamWrite,
    AppViewProxy,
    SafelinkRead,
    SafelinkWrite,
    InboxRead,
    InboxWrite,
    CommunicationRead,
    CommunicationWrite,
    VerificationRead,
    VerificationWrite,
    SettingRead,
    SetRead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    Unauthenticated,
    InsufficientRole(String),
    NotSpaceModerator,
    NotSpaceMember,
    LabelValueNotAllowed(String),
    PolicyDenied(String),
}

impl DenyReason {
    pub fn message(&self) -> String {
        match self {
            Self::Unauthenticated => "authentication required".to_owned(),
            Self::InsufficientRole(r) => format!("insufficient role: {r}"),
            Self::NotSpaceModerator => "caller is not a moderator of this space".to_owned(),
            Self::NotSpaceMember => "caller does not have access to this space".to_owned(),
            Self::LabelValueNotAllowed(v) => format!("label value not allowed by policy: {v}"),
            Self::PolicyDenied(m) => m.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDecision {
    Allow(GrantSpec),
    Deny(DenyReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantSpec {
    pub actor_did: Option<Did>,
    pub allowed_label_vals: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDecision {
    pub can_read_public: bool,
    pub space_access: SpaceReadFilter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceReadFilter {
    None,
    Allow {
        allowed_authority_types: Vec<(Did, String)>,
        allowed_space_uris: Vec<String>,
    },
}
