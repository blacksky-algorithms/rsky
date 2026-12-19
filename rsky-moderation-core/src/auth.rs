use crate::subject::{Did, Nsid, SpaceRef};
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
    InboxReadOther,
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
    /// Public Ozone only — zero space rows (always forced for LegacyBasicAdmin).
    None,
    /// Full-labeler T&S moderator — sees all spaces reported to this tenant_did.
    AllForTenant,
    /// Scoped community/group moderator — sees only specific spaces/authorities.
    Allow {
        allowed_authority_types: Vec<(Did, String)>,
        allowed_space_uris: Vec<String>,
    },
}

impl SpaceReadFilter {
    /// Returns true if this filter grants read access to `space`.
    pub fn allows_space(&self, space: &SpaceRef) -> bool {
        match self {
            Self::None => false,
            Self::AllForTenant => true,
            Self::Allow {
                allowed_authority_types,
                allowed_space_uris,
            } => {
                let uri = space.to_string();
                allowed_space_uris.iter().any(|u| u == &uri)
                    || allowed_authority_types
                        .iter()
                        .any(|(d, t)| d.as_str() == space.space_did && t == &space.space_type)
            }
        }
    }

    /// Merges two space read filters, preserving `AllForTenant` if either side grants it.
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::AllForTenant, _) | (_, Self::AllForTenant) => Self::AllForTenant,
            (Self::None, rhs) => rhs,
            (lhs, Self::None) => lhs,
            (
                Self::Allow {
                    mut allowed_authority_types,
                    mut allowed_space_uris,
                },
                Self::Allow {
                    allowed_authority_types: rhs_auth,
                    allowed_space_uris: rhs_uris,
                },
            ) => {
                for entry in rhs_auth {
                    if !allowed_authority_types.contains(&entry) {
                        allowed_authority_types.push(entry);
                    }
                }
                for uri in rhs_uris {
                    if !allowed_space_uris.contains(&uri) {
                        allowed_space_uris.push(uri);
                    }
                }
                Self::Allow {
                    allowed_authority_types,
                    allowed_space_uris,
                }
            }
        }
    }
}

pub fn enforce_label_allowlist(
    event: &serde_json::Value,
    grant: &GrantSpec,
) -> Result<(), crate::error::ModError> {
    let Some(allowed) = grant.allowed_label_vals.as_ref() else {
        return Ok(());
    };
    for key in ["createLabelVals", "negateLabelVals"] {
        if let Some(arr) = event.get(key).and_then(serde_json::Value::as_array) {
            for val in arr.iter().filter_map(serde_json::Value::as_str) {
                if !allowed.contains(val) {
                    return Err(crate::error::ModError::Forbidden(format!(
                        "label value not allowed by policy: {val}"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_read_filter_merge_rules() -> Result<(), crate::error::ModError> {
        let auth = (Did::parse("did:plc:auth1")?, "app.example.space".to_owned());
        let allow_a = SpaceReadFilter::Allow {
            allowed_authority_types: vec![auth.clone()],
            allowed_space_uris: vec!["at:space/did:plc:auth1/app.example.space/main".to_owned()],
        };
        let allow_b = SpaceReadFilter::Allow {
            allowed_authority_types: vec![auth],
            allowed_space_uris: vec!["at:space/did:plc:auth2/app.example.space/main".to_owned()],
        };

        assert_eq!(
            SpaceReadFilter::AllForTenant.merge(allow_a.clone()),
            SpaceReadFilter::AllForTenant
        );
        assert_eq!(
            allow_a.clone().merge(SpaceReadFilter::AllForTenant),
            SpaceReadFilter::AllForTenant
        );
        assert_eq!(
            SpaceReadFilter::None.merge(SpaceReadFilter::AllForTenant),
            SpaceReadFilter::AllForTenant
        );
        assert_eq!(
            SpaceReadFilter::AllForTenant.merge(SpaceReadFilter::None),
            SpaceReadFilter::AllForTenant
        );

        let merged = allow_a.merge(allow_b);
        assert_eq!(
            merged,
            SpaceReadFilter::Allow {
                allowed_authority_types: vec![(
                    Did::parse("did:plc:auth1")?,
                    "app.example.space".to_owned()
                )],
                allowed_space_uris: vec![
                    "at:space/did:plc:auth1/app.example.space/main".to_owned(),
                    "at:space/did:plc:auth2/app.example.space/main".to_owned(),
                ],
            }
        );
        Ok(())
    }
}
