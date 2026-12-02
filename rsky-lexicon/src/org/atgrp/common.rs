//! Shared DTOs for `org.atgrp.*`.

/// Input naming only the group, as most `org.atgrp.*` procedures take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInput {
    pub group: String,
}

/// Query parameters for a cursor-paginated listing of one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupPageParams {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// An empty JSON object, the output of procedures that return nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyOutput {}

/// `com.atproto.repo.strongRef`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StrongRef {
    pub uri: String,
    pub cid: String,
}

/// `org.atgrp.internal.defs#actorView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorView {
    pub did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_create_group: Option<bool>,
}

/// `org.atgrp.internal.defs#roleRef`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleRef {
    pub role: String,
}

/// `org.atgrp.internal.defs#memberView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    pub actor: ActorView,
    pub roles: Vec<RoleRef>,
}

/// `org.atgrp.internal.defs#groupViewBasic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupViewBasic {
    pub did: String,
    pub handle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_members: Option<Vec<ActorView>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn member_view_matches_the_lexicon() {
        let view = MemberView {
            actor: ActorView {
                did: "did:plc:a".into(),
                handle: Some("a.test".into()),
                can_create_group: None,
            },
            roles: vec![RoleRef {
                role: "member".into(),
            }],
        };
        let value = serde_json::to_value(&view).unwrap();
        assert_eq!(
            value,
            json!({"actor": {"did": "did:plc:a", "handle": "a.test"}, "roles": [{"role": "member"}]})
        );
        assert_eq!(serde_json::from_value::<MemberView>(value).unwrap(), view);
    }

    #[test]
    fn small_shapes() {
        let p: GroupPageParams = serde_json::from_str(r#"{"group":"did:plc:g"}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"group":"did:plc:g"}"#
        );
        assert_eq!(serde_json::to_string(&EmptyOutput {}).unwrap(), "{}");
        let g: GroupInput = serde_json::from_str(r#"{"group":"did:plc:g"}"#).unwrap();
        assert_eq!(g.group, "did:plc:g");
        let b = GroupViewBasic {
            did: "did:plc:g".into(),
            handle: "g.test".into(),
            address: None,
            display_name: None,
            avatar: None,
            url: None,
            member_count: Some(3),
            sample_members: None,
        };
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            json!({"did": "did:plc:g", "handle": "g.test", "memberCount": 3})
        );
        let s = StrongRef {
            uri: "at://x".into(),
            cid: "bafy".into(),
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            json!({"uri": "at://x", "cid": "bafy"})
        );
    }
}
