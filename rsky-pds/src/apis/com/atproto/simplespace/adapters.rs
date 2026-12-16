//! Translation utilities between old simplespace config format and new policy format.

use crate::actor_store::space::SpacePolicy;
use crate::apis::ApiError;
#[allow(deprecated)]
use rsky_lexicon::com::atproto::simplespace;
use rsky_lexicon::com::atproto::{managedspace, memberspace};

/// The policy of a space made with `config`: a private member-list space open
/// to any app, with `config` over it.
pub fn config_to_policy(config: &simplespace::Config) -> Result<SpacePolicy, ApiError> {
    merge_config(
        SpacePolicy::Memberspace(memberspace::Policy {
            public_read: Some(false),
            public_write: Some(false),
            allowed_apps: None,
            publish_policy: Some(false), // Old API didn't publish
            publish_members: Some(false),
        }),
        config,
    )
}

/// `current` with the fields `config` gives. The rest stay as they are, the
/// settings the old API has no field for among them.
///
/// Mapping:
/// - policy="public" -> memberspace with publicRead=true, publicWrite=true
/// - policy="member-list" -> memberspace with publicRead=false, publicWrite=false
/// - policy="managing-app" -> managedspace with managingApp
pub fn merge_config(
    current: SpacePolicy,
    config: &simplespace::Config,
) -> Result<SpacePolicy, ApiError> {
    let (access, mut allowed_apps, managing_app, publish_policy, publish_members) = match current {
        // Like a member list without members.
        SpacePolicy::Personalspace(_) if *config == simplespace::Config::default() => {
            return Ok(current)
        }
        SpacePolicy::Personalspace(_) => ((Some(false), Some(false)), None, None, None, None),
        SpacePolicy::Memberspace(policy) => (
            (policy.public_read, policy.public_write),
            policy.allowed_apps,
            None,
            policy.publish_policy,
            policy.publish_members,
        ),
        SpacePolicy::Managedspace(policy) => (
            (Some(false), Some(false)),
            policy.allowed_apps,
            Some(policy.managing_app),
            policy.publish_policy,
            None,
        ),
    };
    match &config.app_access {
        Some(simplespace::AppAccess::AllowList(list)) => allowed_apps = Some(list.allowed.clone()),
        Some(simplespace::AppAccess::Open(_)) => allowed_apps = None,
        None => {}
    }
    let publish_policy = publish_policy.or(Some(false));
    let memberspace = |(public_read, public_write), allowed_apps| {
        SpacePolicy::Memberspace(memberspace::Policy {
            public_read,
            public_write,
            allowed_apps,
            publish_policy,
            publish_members: publish_members.or(Some(false)),
        })
    };
    match config.policy.as_deref() {
        Some("public") => Ok(memberspace((Some(true), Some(true)), allowed_apps)),
        Some("member-list") => Ok(memberspace((Some(false), Some(false)), allowed_apps)),
        None if managing_app.is_none() => Ok(memberspace(access, allowed_apps)),
        None | Some("managing-app") => {
            let managing_app = config
                .managing_app
                .clone()
                .or(managing_app)
                .ok_or_else(|| {
                    tracing::warn!("managing-app policy without managingApp");
                    ApiError::InvalidRequest(
                        "managingApp field is required when policy is 'managing-app'".to_string(),
                    )
                })?;
            Ok(SpacePolicy::Managedspace(managedspace::Policy {
                managing_app,
                allowed_apps,
                publish_policy,
            }))
        }
        Some(other) => {
            tracing::warn!(policy = %other, "Translation failed: unknown policy type");
            Err(ApiError::InvalidRequest(format!(
                "Unknown policy type '{}'. Valid values: public, member-list, managing-app",
                other
            )))
        }
    }
}

/// Translate new policy back to old config format (for getSpace response).
///
/// Note: Some information loss occurs (e.g., publishPolicy, publishMembers
/// flags don't exist in old format).
pub fn policy_to_config(policy: &SpacePolicy) -> simplespace::Config {
    match policy {
        SpacePolicy::Personalspace(_) => {
            // Personalspace didn't exist in old API - map to private member-list
            simplespace::Config {
                policy: Some("member-list".to_string()),
                app_access: Some(simplespace::AppAccess::Open(simplespace::AppAccessOpen {})),
                managing_app: None,
            }
        }
        SpacePolicy::Memberspace(policy) => {
            let is_public =
                policy.public_read.unwrap_or(false) && policy.public_write.unwrap_or(false);
            simplespace::Config {
                policy: Some(if is_public {
                    "public".to_string()
                } else {
                    "member-list".to_string()
                }),
                app_access: Some(app_access(&policy.allowed_apps)),
                managing_app: None,
            }
        }
        SpacePolicy::Managedspace(policy) => simplespace::Config {
            policy: Some("managing-app".to_string()),
            app_access: Some(app_access(&policy.allowed_apps)),
            managing_app: Some(policy.managing_app.clone()),
        },
    }
}

/// Any list is an allow-list, the empty one included: it admits no app
/// (reference `isAppAuthorized`), and `open` would admit all.
fn app_access(allowed_apps: &Option<Vec<String>>) -> simplespace::AppAccess {
    match allowed_apps {
        Some(allowed) => simplespace::AppAccess::AllowList(simplespace::AppAccessAllowList {
            allowed: allowed.clone(),
        }),
        None => simplespace::AppAccess::Open(simplespace::AppAccessOpen {}),
    }
}

/// Translate old member (just DID) to new member (DID + read/write).
///
/// Old API granted full access to all members, so default to read=true, write=true.
pub fn old_member_to_new(did: String) -> memberspace::Member {
    memberspace::Member {
        did,
        read: true,
        write: true,
        member_rev: None,
        added_at: None,
    }
}

/// Translate new member to old member format.
///
/// The new memberspace::Member includes both new fields (read/write) and
/// legacy fields (member_rev/added_at). Old clients expect only the legacy fields.
///
/// IMPORTANT: The new Member type already includes member_rev and added_at as
/// optional fields (rsky extensions). The database stores these values, so they
/// will be populated when queried.
///
/// Information preserved: did, member_rev, added_at
/// Information discarded: read, write
pub fn new_member_to_old(member: &memberspace::Member) -> simplespace::Member {
    simplespace::Member {
        did: member.did.clone(),
        // Preserve legacy fields - these are already populated from database
        member_rev: member.member_rev.clone().unwrap_or_default(),
        added_at: member.added_at.clone().unwrap_or_default(),
    }
}

/// Translate a `space.createSpace` error back to the name the legacy API used.
///
/// `space.createSpace` reports a duplicate as `SpaceAlreadyExists`; the old
/// `simplespace.createSpace` reported it as `SpaceExists`, and legacy clients
/// match on that name to treat a retried create as idempotent. Every other
/// error passes through unchanged.
pub fn new_create_error_to_old(error: ApiError) -> ApiError {
    match error {
        ApiError::BadRequest(name, message) if name == "SpaceAlreadyExists" => {
            ApiError::BadRequest("SpaceExists".to_string(), message)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_space_already_exists_maps_to_space_exists() {
        let error = new_create_error_to_old(ApiError::BadRequest(
            "SpaceAlreadyExists".to_string(),
            "a space with this type and key already exists".to_string(),
        ));
        assert!(matches!(
            error,
            ApiError::BadRequest(name, message)
                if name == "SpaceExists"
                    && message == "a space with this type and key already exists"
        ));
    }

    #[test]
    fn test_other_create_errors_pass_through() {
        let error = new_create_error_to_old(ApiError::BadRequest(
            "SpaceNotFound".to_string(),
            "no such space".to_string(),
        ));
        assert!(matches!(error, ApiError::BadRequest(name, _) if name == "SpaceNotFound"));
        assert!(matches!(
            new_create_error_to_old(ApiError::RuntimeError),
            ApiError::RuntimeError
        ));
    }

    #[test]
    fn test_public_config_to_policy() {
        let config = simplespace::Config {
            policy: Some("public".to_string()),
            app_access: Some(simplespace::AppAccess::Open(simplespace::AppAccessOpen {})),
            managing_app: None,
        };

        let policy = config_to_policy(&config).unwrap();
        assert!(matches!(policy, SpacePolicy::Memberspace(_)));

        if let SpacePolicy::Memberspace(p) = policy {
            assert_eq!(p.public_read, Some(true));
            assert_eq!(p.public_write, Some(true));
        }
    }

    #[test]
    fn test_member_list_config_to_policy() {
        let config = simplespace::Config {
            policy: Some("member-list".to_string()),
            app_access: Some(simplespace::AppAccess::AllowList(
                simplespace::AppAccessAllowList {
                    allowed: vec!["https://app.example.com".to_string()],
                },
            )),
            managing_app: None,
        };

        let policy = config_to_policy(&config).unwrap();

        if let SpacePolicy::Memberspace(p) = policy {
            assert_eq!(p.public_read, Some(false));
            assert_eq!(p.public_write, Some(false));
            assert_eq!(
                p.allowed_apps,
                Some(vec!["https://app.example.com".to_string()])
            );
        }
    }

    #[test]
    fn test_managing_app_config_to_policy() {
        let config = simplespace::Config {
            policy: Some("managing-app".to_string()),
            app_access: None,
            managing_app: Some("did:web:app.example.com#svc".to_string()),
        };

        let policy = config_to_policy(&config).unwrap();

        if let SpacePolicy::Managedspace(p) = policy {
            assert_eq!(p.managing_app, "did:web:app.example.com#svc");
        }
    }

    #[test]
    fn test_managing_app_missing_field_error() {
        let config = simplespace::Config {
            policy: Some("managing-app".to_string()),
            app_access: None,
            managing_app: None, // Missing!
        };

        let result = config_to_policy(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_policy_type_error() {
        let config = simplespace::Config {
            policy: Some("invalid-policy".to_string()),
            app_access: None,
            managing_app: None,
        };

        let result = config_to_policy(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_default_config_to_policy() {
        // When config is None/default, should default to member-list
        let config = simplespace::Config::default();

        let policy = config_to_policy(&config).unwrap();

        if let SpacePolicy::Memberspace(p) = policy {
            assert_eq!(p.public_read, Some(false));
            assert_eq!(p.public_write, Some(false));
        }
    }

    /// A legacy update says only what changes.
    #[test]
    fn merging_a_config_keeps_what_it_leaves_out() {
        let allow = |apps: &[&str]| {
            let allowed = apps.iter().map(|app| app.to_string()).collect();
            simplespace::AppAccess::AllowList(simplespace::AppAccessAllowList { allowed })
        };
        let config = |policy: Option<&str>, app_access, managing_app: Option<&str>| {
            let (policy, managing_app) =
                (policy.map(str::to_string), managing_app.map(str::to_string));
            simplespace::Config {
                policy,
                app_access,
                managing_app,
            }
        };
        let memberspace = |public: (bool, bool), apps: Option<&[&str]>, publishes| {
            SpacePolicy::Memberspace(memberspace::Policy {
                public_read: Some(public.0),
                public_write: Some(public.1),
                allowed_apps: apps.map(|apps| apps.iter().map(|app| app.to_string()).collect()),
                publish_policy: Some(publishes),
                publish_members: Some(publishes),
            })
        };
        let managed = |app: &str, apps: Option<&[&str]>| {
            SpacePolicy::Managedspace(managedspace::Policy {
                managing_app: app.to_string(),
                allowed_apps: apps.map(|apps| apps.iter().map(|app| app.to_string()).collect()),
                publish_policy: Some(true),
            })
        };
        let personal =
            || SpacePolicy::Personalspace(rsky_lexicon::com::atproto::personalspace::Policy {});
        let open = || simplespace::AppAccess::Open(simplespace::AppAccessOpen {});

        for (current, config, merged) in [
            (
                memberspace((false, false), Some(&["a"]), true),
                config(Some("member-list"), None, None),
                memberspace((false, false), Some(&["a"]), true),
            ),
            (
                memberspace((true, false), None, true),
                config(None, Some(allow(&["a"])), None),
                memberspace((true, false), Some(&["a"]), true),
            ),
            (
                memberspace((false, false), Some(&["a"]), true),
                config(Some("public"), Some(open()), None),
                memberspace((true, true), None, true),
            ),
            (
                memberspace((false, false), Some(&["a"]), true),
                config(Some("managing-app"), None, Some("did:web:app#app")),
                managed("did:web:app#app", Some(&["a"])),
            ),
            (
                managed("did:web:app#app", Some(&["a"])),
                config(None, None, Some("did:web:new#app")),
                managed("did:web:new#app", Some(&["a"])),
            ),
            (
                managed("did:web:app#app", None),
                config(Some("managing-app"), Some(allow(&["a"])), None),
                managed("did:web:app#app", Some(&["a"])),
            ),
            (personal(), config(None, None, None), personal()),
            (
                personal(),
                config(None, Some(allow(&["a"])), None),
                memberspace((false, false), Some(&["a"]), false),
            ),
        ] {
            assert_eq!(
                merge_config(current, &config).unwrap(),
                merged,
                "{config:?}"
            );
        }
        let unmanaged = memberspace((false, false), None, false);
        assert!(merge_config(unmanaged, &config(Some("managing-app"), None, None)).is_err());
    }

    /// A managing app and an allow-list hold together, both ways.
    #[test]
    fn a_managing_app_and_an_allow_list_are_both_kept() {
        let config = simplespace::Config {
            policy: Some("managing-app".to_string()),
            app_access: Some(simplespace::AppAccess::AllowList(
                simplespace::AppAccessAllowList {
                    allowed: vec!["https://app.example.com".to_string()],
                },
            )),
            managing_app: Some("did:web:app.example.com#svc".to_string()),
        };
        let policy = config_to_policy(&config).unwrap();
        assert_eq!(policy_to_config(&policy), config);
    }

    #[test]
    fn test_policy_to_config_public() {
        let policy = SpacePolicy::Memberspace(memberspace::Policy {
            public_read: Some(true),
            public_write: Some(true),
            allowed_apps: None,
            publish_policy: Some(false),
            publish_members: Some(false),
        });

        let config = policy_to_config(&policy);
        assert_eq!(config.policy, Some("public".to_string()));
    }

    #[test]
    fn test_policy_to_config_member_list() {
        let policy = SpacePolicy::Memberspace(memberspace::Policy {
            public_read: Some(false),
            public_write: Some(false),
            allowed_apps: Some(vec!["https://app.example.com".to_string()]),
            publish_policy: Some(false),
            publish_members: Some(false),
        });

        let config = policy_to_config(&policy);
        assert_eq!(config.policy, Some("member-list".to_string()));
        assert_eq!(
            config.app_access,
            Some(simplespace::AppAccess::AllowList(
                simplespace::AppAccessAllowList {
                    allowed: vec!["https://app.example.com".to_string()],
                }
            ))
        );
    }

    /// The legacy API has no personal space; one reads as a member-list
    /// space open to any app.
    #[test]
    fn test_policy_to_config_maps_a_personal_space_to_member_list() {
        let policy =
            SpacePolicy::Personalspace(rsky_lexicon::com::atproto::personalspace::Policy {});
        assert_eq!(
            policy_to_config(&policy),
            simplespace::Config {
                policy: Some("member-list".to_string()),
                app_access: Some(simplespace::AppAccess::Open(simplespace::AppAccessOpen {})),
                managing_app: None,
            }
        );
    }

    /// `allowedApps: []` admits no app (reference `isAppAuthorized`). As a
    /// legacy `config` it must stay an empty allow-list: reported as `Open`,
    /// a client sending the config back would open the space to every app.
    #[test]
    fn test_policy_to_config_keeps_an_empty_allow_list() {
        let policy = SpacePolicy::Memberspace(memberspace::Policy {
            public_read: Some(false),
            public_write: Some(false),
            allowed_apps: Some(vec![]),
            publish_policy: Some(false),
            publish_members: Some(false),
        });

        let config = policy_to_config(&policy);
        assert_eq!(
            config.app_access,
            Some(simplespace::AppAccess::AllowList(
                simplespace::AppAccessAllowList { allowed: vec![] }
            ))
        );
        // Sent back through the legacy API, it still admits no app.
        assert_eq!(config_to_policy(&config).unwrap(), policy);
    }

    #[test]
    fn test_policy_to_config_managing_app() {
        let policy = SpacePolicy::Managedspace(managedspace::Policy {
            managing_app: "did:web:app.example.com#svc".to_string(),
            allowed_apps: None,
            publish_policy: Some(false),
        });

        let config = policy_to_config(&policy);
        assert_eq!(config.policy, Some("managing-app".to_string()));
        assert_eq!(
            config.managing_app,
            Some("did:web:app.example.com#svc".to_string())
        );
    }

    #[test]
    fn test_policy_to_config_roundtrip() {
        let original_config = simplespace::Config {
            policy: Some("member-list".to_string()),
            app_access: Some(simplespace::AppAccess::Open(simplespace::AppAccessOpen {})),
            managing_app: None,
        };

        let policy = config_to_policy(&original_config).unwrap();
        let converted_config = policy_to_config(&policy);

        assert_eq!(converted_config.policy, Some("member-list".to_string()));
    }

    #[test]
    fn test_old_member_to_new() {
        let member = old_member_to_new("did:plc:example".to_string());
        assert_eq!(member.did, "did:plc:example");
        assert!(member.read);
        assert!(member.write);
    }

    #[test]
    fn test_new_member_to_old() {
        let new_member = memberspace::Member {
            did: "did:plc:example".to_string(),
            read: true,
            write: true,
            member_rev: Some("rev123".to_string()),
            added_at: Some("2026-01-01T00:00:00Z".to_string()),
        };

        let old_member = new_member_to_old(&new_member);
        assert_eq!(old_member.did, "did:plc:example");
        assert_eq!(old_member.member_rev, "rev123");
        assert_eq!(old_member.added_at, "2026-01-01T00:00:00Z");
    }

    #[test]
    fn test_new_member_to_old_with_empty_fields() {
        let new_member = memberspace::Member {
            did: "did:plc:example".to_string(),
            read: false,
            write: true,
            member_rev: None,
            added_at: None,
        };

        let old_member = new_member_to_old(&new_member);
        assert_eq!(old_member.did, "did:plc:example");
        assert_eq!(old_member.member_rev, ""); // Empty string for None
        assert_eq!(old_member.added_at, ""); // Empty string for None
    }
}
