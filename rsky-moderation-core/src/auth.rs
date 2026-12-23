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
    EmitEvent(crate::ozone_sm::OzoneEventType),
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

impl GrantSpec {
    /// Combines grants from several subjects so the result is no broader than any one of them.
    /// `GrantSpec::default()` is the identity element.
    pub fn intersect(self, other: Self) -> Result<Self, crate::error::ModError> {
        let actor_did = match (self.actor_did, other.actor_did) {
            (None, did) | (did, None) => did,
            (Some(a), Some(b)) if a == b => Some(a),
            (Some(_), Some(_)) => {
                return Err(crate::error::ModError::Forbidden(
                    "conflicting actor grants across subjects".to_owned(),
                ))
            }
        };
        let allowed_label_vals = match (self.allowed_label_vals, other.allowed_label_vals) {
            (None, vals) | (vals, None) => vals,
            (Some(a), Some(b)) => Some(a.intersection(&b).cloned().collect()),
        };
        Ok(Self {
            actor_did,
            allowed_label_vals,
        })
    }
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

    fn labels(vals: &[&str]) -> GrantSpec {
        GrantSpec {
            actor_did: None,
            allowed_label_vals: Some(vals.iter().map(|v| (*v).to_owned()).collect()),
        }
    }

    fn actor(did: &str) -> Result<GrantSpec, crate::error::ModError> {
        Ok(GrantSpec {
            actor_did: Some(Did::parse(did)?),
            allowed_label_vals: None,
        })
    }

    #[test]
    fn grant_intersect_label_vals() -> Result<(), crate::error::ModError> {
        let open = GrantSpec::default;
        for (a, b, expected) in [
            (open(), open(), open()),
            (open(), labels(&["spam"]), labels(&["spam"])),
            (labels(&["spam"]), open(), labels(&["spam"])),
            (
                labels(&["spam", "rude"]),
                labels(&["rude", "porn"]),
                labels(&["rude"]),
            ),
            (labels(&["spam"]), labels(&["porn"]), labels(&[])),
            (labels(&[]), open(), labels(&[])),
        ] {
            assert_eq!(a.intersect(b)?, expected);
        }

        let disjoint = labels(&["spam"]).intersect(labels(&["porn"]))?;
        let event = serde_json::json!({ "createLabelVals": ["spam"] });
        assert!(matches!(
            enforce_label_allowlist(&event, &disjoint),
            Err(crate::error::ModError::Forbidden(_))
        ));
        Ok(())
    }

    #[test]
    fn grant_intersect_actor_did() -> Result<(), crate::error::ModError> {
        let a = || actor("did:plc:actor1");
        assert_eq!(a()?.intersect(GrantSpec::default())?, a()?);
        assert_eq!(GrantSpec::default().intersect(a()?)?, a()?);
        assert_eq!(a()?.intersect(a()?)?, a()?);
        assert!(matches!(
            a()?.intersect(actor("did:plc:actor2")?),
            Err(crate::error::ModError::Forbidden(ref m))
                if m == "conflicting actor grants across subjects"
        ));
        Ok(())
    }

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
