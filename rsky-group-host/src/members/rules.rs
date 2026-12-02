//! Declarative membership rules: validation and evaluation over what is
//! known of an account.

use crate::error::{GroupHostError, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// A declarative condition an account must meet to be admitted without
/// review: the `rule` of a `community.blacksky.group.membershipRule` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MembershipRule {
    /// The account's PDS host is one of `hosts`.
    PdsHost {
        hosts: Vec<String>,
    },
    /// The account is on the list at `list`.
    ListMembership {
        list: String,
    },
    /// The account is a member of the group `group`.
    GroupMembership {
        group: String,
    },
    /// The account's handle is `domain` or a subdomain of it.
    VerifiedDomain {
        domain: String,
    },
    /// The account is at least `min_days` old.
    AccountAge {
        #[serde(rename = "minDays")]
        min_days: u32,
    },
    AllOf {
        rules: Vec<MembershipRule>,
    },
    AnyOf {
        rules: Vec<MembershipRule>,
    },
    Not {
        rule: Box<MembershipRule>,
    },
}

/// The deepest a rule may nest, counting the rule itself.
pub const MAX_DEPTH: usize = 4;

/// What is known of an account when its admission is decided. A rule about
/// an unknown fact does not hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActorFacts {
    pub did: String,
    pub handle: Option<String>,
    pub pds_host: Option<String>,
    pub lists: Vec<String>,
    pub groups: Vec<String>,
    pub created_at: Option<DateTime<Utc>>,
}

/// Rejects a rule nested deeper than [`MAX_DEPTH`], an empty combinator or
/// leaf, or one asking for membership in the group it admits to.
pub fn validate(rule: &MembershipRule, group_did: &str) -> Result<()> {
    validate_at(rule, group_did, 1)
}

fn invalid(msg: impl Into<String>) -> GroupHostError {
    GroupHostError::BadRequest(msg.into())
}

fn validate_at(rule: &MembershipRule, group_did: &str, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid(format!(
            "membership rule nests deeper than {MAX_DEPTH}"
        )));
    }
    match rule {
        MembershipRule::PdsHost { hosts } if hosts.iter().all(|h| h.is_empty()) => {
            Err(invalid("pds_host needs a host"))
        }
        MembershipRule::ListMembership { list } if !list.starts_with("at://") => {
            Err(invalid("list_membership needs an at:// list URI"))
        }
        MembershipRule::GroupMembership { group } if group == group_did => Err(invalid(
            "group_membership cannot require the group it admits to",
        )),
        MembershipRule::GroupMembership { group } if !group.starts_with("did:") => {
            Err(invalid("group_membership needs a group DID"))
        }
        MembershipRule::VerifiedDomain { domain } if domain.is_empty() => {
            Err(invalid("verified_domain needs a domain"))
        }
        MembershipRule::AllOf { rules } | MembershipRule::AnyOf { rules } => {
            if rules.is_empty() {
                return Err(invalid("all_of and any_of need at least one rule"));
            }
            rules
                .iter()
                .try_for_each(|r| validate_at(r, group_did, depth + 1))
        }
        MembershipRule::Not { rule } => validate_at(rule, group_did, depth + 1),
        _ => Ok(()),
    }
}

/// Whether `facts` satisfy `rule` at `now`.
pub fn evaluate(rule: &MembershipRule, facts: &ActorFacts, now: DateTime<Utc>) -> bool {
    match rule {
        MembershipRule::PdsHost { hosts } => facts
            .pds_host
            .as_ref()
            .is_some_and(|h| hosts.iter().any(|want| want.eq_ignore_ascii_case(h))),
        MembershipRule::ListMembership { list } => facts.lists.contains(list),
        MembershipRule::GroupMembership { group } => facts.groups.contains(group),
        MembershipRule::VerifiedDomain { domain } => facts.handle.as_ref().is_some_and(|h| {
            let (h, d) = (h.to_ascii_lowercase(), domain.to_ascii_lowercase());
            h == d || h.ends_with(&format!(".{d}"))
        }),
        MembershipRule::AccountAge { min_days } => facts
            .created_at
            .is_some_and(|at| now - at >= Duration::days(i64::from(*min_days))),
        MembershipRule::AllOf { rules } => rules.iter().all(|r| evaluate(r, facts, now)),
        MembershipRule::AnyOf { rules } => rules.iter().any(|r| evaluate(r, facts, now)),
        MembershipRule::Not { rule } => !evaluate(rule, facts, now),
    }
}

/// Whether `facts` satisfy every rule; false when there are none, so a
/// group with no rules admits no one without review.
pub fn admits(rules: &[MembershipRule], facts: &ActorFacts, now: DateTime<Utc>) -> bool {
    !rules.is_empty() && rules.iter().all(|r| evaluate(r, facts, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use MembershipRule::*;

    const G: &str = "did:plc:group";

    fn nest(depth: usize) -> MembershipRule {
        (1..depth).fold(AccountAge { min_days: 1 }, |r, _| Not { rule: Box::new(r) })
    }

    fn facts() -> ActorFacts {
        ActorFacts {
            did: "did:plc:a".into(),
            handle: Some("alice.Example.com".into()),
            pds_host: Some("pds.example".into()),
            lists: vec!["at://did:plc:l/app.bsky.graph.list/1".into()],
            groups: vec!["did:plc:other".into()],
            created_at: Some("2026-01-01T00:00:00Z".parse().unwrap()),
        }
    }

    #[test]
    fn valid_rules_parse_and_validate() {
        let rule: MembershipRule = serde_json::from_value(serde_json::json!({
            "type": "any_of", "rules": [
                {"type": "pds_host", "hosts": ["pds.example"]},
                {"type": "all_of", "rules": [
                    {"type": "verified_domain", "domain": "example.com"},
                    {"type": "not", "rule": {"type": "group_membership", "group": "did:plc:x"}}
                ]},
                {"type": "list_membership", "list": "at://did:plc:l/app.bsky.graph.list/1"}
            ]
        }))
        .unwrap();
        validate(&rule, G).unwrap();
        validate(&nest(MAX_DEPTH), G).unwrap();
    }

    #[test]
    fn rules_are_tagged_by_type() {
        let rule = AllOf {
            rules: vec![AccountAge { min_days: 30 }],
        };
        let value = serde_json::to_value(&rule).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"type": "all_of", "rules": [{"type": "account_age", "minDays": 30}]})
        );
        assert_eq!(
            serde_json::from_value::<MembershipRule>(value).unwrap(),
            rule
        );
        assert!(
            serde_json::from_value::<MembershipRule>(serde_json::json!({"type": "x"})).is_err()
        );
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let bad = [
            nest(MAX_DEPTH + 1),
            PdsHost { hosts: vec![] },
            ListMembership {
                list: "nope".into(),
            },
            GroupMembership { group: G.into() },
            GroupMembership { group: "x".into() },
            VerifiedDomain { domain: "".into() },
            AllOf { rules: vec![] },
            AnyOf {
                rules: vec![nest(MAX_DEPTH)],
            },
        ];
        for rule in bad {
            assert!(
                matches!(validate(&rule, G), Err(GroupHostError::BadRequest(_))),
                "{rule:?}"
            );
        }
    }

    #[test]
    fn evaluation_over_facts() {
        let now: DateTime<Utc> = "2026-03-01T00:00:00Z".parse().unwrap();
        let f = facts();
        let holds = [
            PdsHost {
                hosts: vec!["PDS.example".into()],
            },
            ListMembership {
                list: f.lists[0].clone(),
            },
            GroupMembership {
                group: "did:plc:other".into(),
            },
            VerifiedDomain {
                domain: "example.com".into(),
            },
            VerifiedDomain {
                domain: "alice.example.com".into(),
            },
            AccountAge { min_days: 30 },
            Not {
                rule: Box::new(AccountAge { min_days: 365 }),
            },
            AnyOf {
                rules: vec![AccountAge { min_days: 365 }, AccountAge { min_days: 1 }],
            },
        ];
        for rule in &holds {
            assert!(evaluate(rule, &f, now), "{rule:?}");
        }
        assert!(!evaluate(
            &VerifiedDomain {
                domain: "ample.com".into()
            },
            &f,
            now
        ));
        assert!(!evaluate(
            &AllOf {
                rules: vec![AccountAge { min_days: 1 }, AccountAge { min_days: 365 }]
            },
            &f,
            now
        ));
        let unknown = ActorFacts::default();
        for rule in &holds[..6] {
            assert!(!evaluate(rule, &unknown, now), "{rule:?}");
        }
        assert!(admits(&holds, &f, now));
        assert!(!admits(&[], &f, now));
        assert!(!admits(&[AccountAge { min_days: 365 }], &f, now));
    }
}
