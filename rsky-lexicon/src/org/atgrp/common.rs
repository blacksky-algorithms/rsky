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

/// `org.atgrp.internal.defs#actorView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorView {
    pub did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub joined_at: Option<String>,
}

/// `org.atgrp.internal.defs#groupViewBasic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupViewBasic {
    pub did: String,
    pub handle: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_view_round_trips_in_camel_case() {
        let view = MemberView {
            actor: ActorView {
                did: "did:plc:a".into(),
                handle: Some("a.test".into()),
                display_name: None,
            },
            roles: vec![RoleRef {
                role: "member".into(),
            }],
            joined_at: Some("2026-01-01T00:00:00.000Z".into()),
        };
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "actor": {"did": "did:plc:a", "handle": "a.test"},
                "roles": [{"role": "member"}],
                "joinedAt": "2026-01-01T00:00:00.000Z"
            })
        );
        assert_eq!(serde_json::from_value::<MemberView>(json).unwrap(), view);
    }

    #[test]
    fn page_params_omit_absent_fields() {
        let p: GroupPageParams = serde_json::from_str(r#"{"group":"did:plc:g"}"#).unwrap();
        assert_eq!(p.limit, None);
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
        };
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            serde_json::json!({"did": "did:plc:g", "handle": "g.test"})
        );
    }
}
