//! Membership, role, rule, invite, and join request DTOs for `org.atgrp.*`.

use super::common::{ActorView, GroupViewBasic, MemberView};

/// `org.atgrp.defs#joinRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestView {
    pub member: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// `org.atgrp.requestJoin` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestJoinInput {
    pub group: String,
    /// An invite code, or the `at://` URI whose record key is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub const JOIN_PENDING: &str = "pending";
pub const JOIN_ADMITTED: &str = "admitted";

/// `org.atgrp.requestJoin` output; `status` is `pending` or `admitted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestJoinOutput {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<JoinRequestView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<MemberView>,
}

/// Input naming a group and one account in it: `denyJoinRequest`,
/// `approveJoinRequest`, `removeMember`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberInput {
    pub group: String,
    pub member: String,
}

/// `org.atgrp.listJoinRequests` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListJoinRequestsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub requests: Vec<JoinRequestView>,
}

/// `org.atgrp.internal.getJoinRequest` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetJoinRequestOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<JoinRequestView>,
}

/// `org.atgrp.internal.listMembers` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMembersParams {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `org.atgrp.internal.listMembers` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMembersOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub members: Vec<MemberView>,
}

/// `org.atgrp.internal.getActorGroups` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorGroupsParams {
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `org.atgrp.internal.getActorGroups` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorGroupsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub groups: Vec<GroupViewBasic>,
}

/// `org.atgrp.internal.getActor` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorParams {
    pub actor: String,
}

/// `org.atgrp.internal.searchActors` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchActorsParams {
    pub q: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `org.atgrp.internal.searchActors` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchActorsOutput {
    pub actors: Vec<ActorView>,
}

/// `org.atgrp.internal.membershipDefs#inviteView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteView {
    pub code: String,
    pub group: String,
    pub inviter: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// `org.atgrp.internal.createInvite` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteInput {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `org.atgrp.internal.redeemInvite` and `declineInvite` input. `declineInvite`
/// without a code declines every invite addressed to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCodeInput {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// `org.atgrp.internal.getActorInvites` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorInvitesParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// `org.atgrp.internal.listInvites` and `getActorInvites` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListInvitesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub invites: Vec<InviteView>,
}

/// `org.atgrp.internal.putMember` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutMemberInput {
    pub group: String,
    pub member: String,
    pub roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// `org.atgrp.internal.membershipDefs#roleView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleView {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub assignable: bool,
    #[serde(default)]
    pub is_configurer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// `org.atgrp.internal.putRole` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutRoleInput {
    pub group: String,
    pub role: RoleView,
}

/// `org.atgrp.internal.deleteRole` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteRoleInput {
    pub group: String,
    pub id: String,
}

/// `org.atgrp.internal.listRoles` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRolesOutput {
    pub roles: Vec<RoleView>,
}

/// A declarative condition an account must meet to be admitted without
/// review. Combinators nest at most four deep.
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

/// `org.atgrp.internal.membershipDefs#membershipRuleView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipRuleView {
    pub id: String,
    pub rule: MembershipRule,
    pub created_at: String,
}

/// `org.atgrp.internal.putMembershipRule` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutMembershipRuleInput {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub rule: MembershipRule,
}

/// `org.atgrp.internal.deleteMembershipRule` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteMembershipRuleInput {
    pub group: String,
    pub id: String,
}

/// `org.atgrp.internal.listMembershipRules` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMembershipRulesOutput {
    pub rules: Vec<MembershipRuleView>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn membership_rules_are_tagged_by_type() {
        let rule = MembershipRule::AllOf {
            rules: vec![
                MembershipRule::AccountAge { min_days: 30 },
                MembershipRule::Not {
                    rule: Box::new(MembershipRule::PdsHost {
                        hosts: vec!["bad.example".into()],
                    }),
                },
            ],
        };
        let value = serde_json::to_value(&rule).unwrap();
        assert_eq!(
            value,
            json!({"type": "all_of", "rules": [
                {"type": "account_age", "minDays": 30},
                {"type": "not", "rule": {"type": "pds_host", "hosts": ["bad.example"]}}
            ]})
        );
        assert_eq!(
            serde_json::from_value::<MembershipRule>(value).unwrap(),
            rule
        );
        assert!(serde_json::from_value::<MembershipRule>(json!({"type": "nope"})).is_err());
    }

    #[test]
    fn role_view_defaults_missing_lists() {
        let r: RoleView = serde_json::from_value(json!({"id": "mod", "name": "Mod"})).unwrap();
        assert!(r.permissions.is_empty() && r.scopes.is_empty());
        assert!(!r.assignable && !r.is_configurer);
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"id": "mod", "name": "Mod", "permissions": [], "scopes": [],
                   "assignable": false, "isConfigurer": false})
        );
    }

    #[test]
    fn join_outputs_skip_absent_parts() {
        let out = RequestJoinOutput {
            status: JOIN_PENDING.into(),
            request: Some(JoinRequestView {
                member: "did:plc:a".into(),
                created_at: "t".into(),
                message: None,
            }),
            member: None,
        };
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            json!({"status": "pending", "request": {"member": "did:plc:a", "createdAt": "t"}})
        );
        assert_eq!(JOIN_ADMITTED, "admitted");
        let invite: CreateInviteInput =
            serde_json::from_value(json!({"group": "g", "maxUses": 2})).unwrap();
        assert_eq!(invite.max_uses, Some(2));
    }
}
