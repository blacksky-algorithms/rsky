//! Membership, role, invite, and join request DTOs for `org.atgrp.*`.

use super::common::{ActorView, GroupViewBasic, MemberView, StrongRef};

pub const ROLE_COLLECTION: &str = "org.atgrp.role";
pub const MEMBERSHIP_COLLECTION: &str = "org.atgrp.membership";
pub const INVITE_COLLECTION: &str = "org.atgrp.invite";

/// An `org.atgrp.role` record: a role's group-wide grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleRecord {
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bot: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Keys of roles holders may assign, or `*` for every role.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignable: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// An `org.atgrp.membership` record, keyed by the member's DID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipRecord {
    pub roles: Vec<String>,
    pub created_at: String,
}

/// An `org.atgrp.invite` record, written in the invitee's inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// `org.atgrp.defs#joinRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestView {
    pub member: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
}

/// `org.atgrp.requestJoin` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestJoinInput {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub const JOIN_PENDING: &str = "pending";
pub const JOIN_ADMITTED: &str = "admitted";

/// `org.atgrp.requestJoin` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestJoinOutput {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<JoinRequestView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership: Option<StrongRef>,
}

/// `org.atgrp.denyJoinRequest` input.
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

/// `org.atgrp.internal.searchActors#actor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchActor {
    pub did: String,
    pub handle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
}

/// `org.atgrp.internal.searchActors` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchActorsOutput {
    pub actors: Vec<SearchActor>,
}

/// `org.atgrp.internal.defs#inviteView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteView {
    pub uri: String,
    pub invitee: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
}

/// `org.atgrp.internal.listInvites` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListInvitesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub invites: Vec<InviteView>,
}

/// `org.atgrp.internal.getActorInvites#actorInvite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorInvite {
    pub group: GroupViewBasic,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub created_at: String,
}

/// `org.atgrp.internal.getActorInvites` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorInvitesParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// `org.atgrp.internal.getActorInvites` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetActorInvitesOutput {
    pub invites: Vec<ActorInvite>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn role_records_match_the_lexicon() {
        let role: RoleRecord = serde_json::from_value(json!({
            "$type": "org.atgrp.role", "displayName": "Admin", "scopes": ["repo:*"],
            "assignable": ["*"], "createdAt": "2026-01-01T00:00:00.000Z"
        }))
        .unwrap();
        assert_eq!(role.assignable, ["*"]);
        assert!(!role.default && !role.bot);
        assert_eq!(
            serde_json::to_value(&role).unwrap(),
            json!({"displayName": "Admin", "scopes": ["repo:*"], "assignable": ["*"],
                   "createdAt": "2026-01-01T00:00:00.000Z"})
        );
        let member: RoleRecord =
            serde_json::from_value(json!({"displayName": "Member", "default": true})).unwrap();
        assert!(member.default && member.scopes.is_empty());
    }

    #[test]
    fn join_outputs_match_the_lexicon() {
        let out = RequestJoinOutput {
            status: JOIN_ADMITTED.into(),
            request: None,
            membership: Some(StrongRef {
                uri: "at://g".into(),
                cid: "bafy".into(),
            }),
        };
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            json!({"status": "admitted", "membership": {"uri": "at://g", "cid": "bafy"}})
        );
        let pending = RequestJoinOutput {
            status: JOIN_PENDING.into(),
            request: Some(JoinRequestView {
                member: "did:plc:a".into(),
                created_at: "t".into(),
                message: None,
                actor: None,
            }),
            membership: None,
        };
        assert_eq!(
            serde_json::to_value(&pending).unwrap(),
            json!({"status": "pending", "request": {"member": "did:plc:a", "createdAt": "t"}})
        );
        let invite: InviteRecord =
            serde_json::from_value(json!({"createdAt": "t", "expiresAt": "u"})).unwrap();
        assert_eq!(invite.expires_at.as_deref(), Some("u"));
        let shown = ActorInvite {
            group: GroupViewBasic {
                did: "did:plc:g".into(),
                handle: "g.test".into(),
                address: None,
                display_name: None,
                avatar: None,
                url: None,
                member_count: None,
                sample_members: None,
            },
            message: None,
            created_at: "t".into(),
        };
        assert_eq!(
            serde_json::to_value(&shown).unwrap(),
            json!({"group": {"did": "did:plc:g", "handle": "g.test"}, "createdAt": "t"})
        );
    }
}
