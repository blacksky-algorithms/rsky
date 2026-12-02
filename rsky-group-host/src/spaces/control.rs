//! Writes to a group's own meta and members spaces. Each keeps only its
//! own collections, and each write to one is checked and enacted as the
//! host's own methods would: roles and memberships under the members
//! space's invariants, labels by who may label, and membership rules by who
//! configures the group.

use super::Hosted;
use crate::lifecycle::{did_rkey, ApiError, ApiResult, NS};
use crate::members::rules::MembershipRule;
use crate::members::writes::{
    delete_membership_rule, put_membership_rule, write_members, MemberWrite,
    MEMBERSHIP_RULE_COLLECTION,
};
use crate::moderation::labels::write_label;
use crate::state::AppState;
use axum::http::StatusCode;
use rsky_lexicon::org::atgrp::membership::{RoleRecord, MEMBERSHIP_COLLECTION};
use rsky_lexicon::org::atgrp::moderation::LABEL_COLLECTION;
use serde_json::Value;

/// One write to a space: collection, record key, and the record, if kept.
pub type SpaceWrite = (String, String, Option<Value>);

/// Which of the group's own spaces `space` is, if either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    Meta,
    Members,
}

fn control_of(space: &Hosted) -> Option<Control> {
    if space.id.authority != space.did() || space.id.skey != "self" {
        return None;
    }
    match space.id.space_type.strip_prefix(NS)? {
        ".meta" => Some(Control::Meta),
        ".members" => Some(Control::Members),
        _ => None,
    }
}

fn keeps(control: Control, collection: &str) -> bool {
    let ns = |name: &str| format!("{NS}.{name}");
    let kept = match control {
        Control::Meta => vec![
            ns("profile"),
            ns("rule"),
            ns("labeler"),
            MEMBERSHIP_RULE_COLLECTION.to_string(),
        ],
        Control::Members => vec![ns("role"), MEMBERSHIP_COLLECTION.to_string()],
    };
    collection == LABEL_COLLECTION || kept.iter().any(|c| c == collection)
}

fn host_error(e: crate::members::ApiError) -> ApiError {
    ApiError::new(e.status, &e.error, e.message)
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad("InvalidRequest", message)
}

/// Refuses what `space` does not keep, then enacts each of `writes` by
/// `actor`; a space other than the group's own two is left alone.
pub async fn enact(
    state: &AppState,
    space: &Hosted,
    actor: &str,
    writes: &[SpaceWrite],
) -> ApiResult<()> {
    let Some(control) = control_of(space) else {
        return Ok(());
    };
    if let Some((collection, ..)) = writes.iter().find(|(c, ..)| !keeps(control, c)) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Forbidden",
            format!("{collection} changes through the host's methods, not as a record"),
        ));
    }
    let group = space.did();
    let members = members_writes(writes)?;
    if !members.is_empty() {
        write_members(state, group, actor, members)
            .await
            .map_err(host_error)?;
    }
    for (collection, rkey, value) in writes {
        if collection == LABEL_COLLECTION {
            label(state, space, actor, rkey, value.as_ref()).await?;
        } else if collection == MEMBERSHIP_RULE_COLLECTION {
            membership_rule(state, group, actor, rkey, value.as_ref()).await?;
        }
    }
    Ok(())
}

/// The roles and memberships among `writes`, as members-space writes.
fn members_writes(writes: &[SpaceWrite]) -> ApiResult<Vec<MemberWrite>> {
    let role = format!("{NS}.role");
    let mut out = Vec::new();
    for (collection, rkey, value) in writes {
        let write = match (collection.as_str(), value) {
            (c, Some(value)) if c == role => MemberWrite::PutRole {
                key: rkey.clone(),
                record: serde_json::from_value::<RoleRecord>(value.clone())
                    .map_err(|e| invalid(format!("not a role: {e}")))?,
            },
            (c, None) if c == role => MemberWrite::DeleteRole { key: rkey.clone() },
            (MEMBERSHIP_COLLECTION, Some(value)) => MemberWrite::PutMembership {
                member: did_rkey(rkey),
                roles: roles_of(value)?,
            },
            (MEMBERSHIP_COLLECTION, None) => MemberWrite::DeleteMembership {
                member: did_rkey(rkey),
            },
            _ => continue,
        };
        out.push(write);
    }
    Ok(out)
}

fn roles_of(membership: &Value) -> ApiResult<Vec<String>> {
    membership["roles"]
        .as_array()
        .ok_or_else(|| invalid("a membership names its roles"))?
        .iter()
        .map(|r| {
            r.as_str()
                .or_else(|| r["role"].as_str())
                .map(str::to_string)
                .ok_or_else(|| invalid("a role is named by its key"))
        })
        .collect()
}

/// A label written, or taken back by deleting the record that wrote it.
async fn label(
    state: &AppState,
    space: &Hosted,
    actor: &str,
    rkey: &str,
    value: Option<&Value>,
) -> ApiResult<()> {
    let group = space.did();
    let (label, neg) = match value {
        Some(value) => (value.clone(), false),
        None => {
            let kept = state
                .lifecycle_store
                .get_record(group, &space.key(), LABEL_COLLECTION, rkey)
                .await?;
            let Some(kept) = kept else {
                return Ok(());
            };
            let label = serde_json::from_str(&kept.value_json).map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                )
            })?;
            (label, true)
        }
    };
    let field = |k: &str| {
        label[k]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| invalid(format!("a label names its {k}")))
    };
    write_label(state, group, actor, &field("uri")?, &field("val")?, neg)
        .await
        .map_err(host_error)?;
    Ok(())
}

async fn membership_rule(
    state: &AppState,
    group: &str,
    actor: &str,
    rkey: &str,
    value: Option<&Value>,
) -> ApiResult<()> {
    match value {
        Some(value) => {
            let rule: MembershipRule = serde_json::from_value(value["rule"].clone())
                .map_err(|e| invalid(format!("not a membership rule: {e}")))?;
            put_membership_rule(state, group, actor, rkey, rule)
                .await
                .map_err(host_error)?;
        }
        None => delete_membership_rule(state, group, actor, rkey)
            .await
            .map_err(host_error)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::lifecycle::testkit::*;
    use axum::http::StatusCode;
    use serde_json::{json, Value};

    async fn write(h: &Harness, nsid: &str, body: Value) -> (StatusCode, Value) {
        send(
            &h.state,
            "POST",
            &format!("/xrpc/com.atproto.space.{nsid}"),
            Some(FOUNDER),
            Some(body),
        )
        .await
    }

    fn space(did: &str, name: &str) -> String {
        format!("at://{did}/space/org.atgrp.{name}/self")
    }

    #[tokio::test]
    async fn own_spaces_keep_only_their_collections() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        for (name, collection) in [("meta", "org.atgrp.post"), ("members", "org.atgrp.profile")] {
            let body = json!({ "space": space(&did, name), "collection": collection, "rkey": "x", "record": {} });
            let (status, out) = write(&h, "createRecord", body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
        }
        let members = space(&did, "members");
        for (collection, record) in [
            ("org.atgrp.role", json!({ "displayName": 5 })),
            ("org.atgrp.membership", json!({})),
            ("org.atgrp.membership", json!({ "roles": [5] })),
        ] {
            let body = json!({ "space": members, "collection": collection, "rkey": "did:plc:x", "record": record });
            let (status, out) = write(&h, "putRecord", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
        }
    }

    #[tokio::test]
    async fn label_records_label_and_their_deletion_negates() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let members = space(&did, "members");
        let subject = "at://did:plc:spammer/app.bsky.feed.post/1";
        let label = json!({ "uri": subject, "val": "!hide", "cts": "2026-12-01T00:00:00.000Z" });
        let body = json!({ "space": members, "collection": "com.atproto.label.record", "rkey": "l1", "record": label });
        let (status, out) = write(&h, "createRecord", body).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let delete = |rkey: &str| json!({ "space": members, "collection": "com.atproto.label.record", "rkey": rkey });
        assert_eq!(
            write(&h, "deleteRecord", delete("l1")).await.0,
            StatusCode::OK
        );
        assert_eq!(
            write(&h, "deleteRecord", delete("never")).await.0,
            StatusCode::NOT_FOUND
        );
        let labels = h
            .state
            .moderation_store
            .list_labels(&did, subject)
            .await
            .unwrap();
        assert_eq!(
            labels.iter().map(|l| l.neg).collect::<Vec<_>>(),
            [false, true]
        );
        let unnamed = json!({ "space": members, "collection": "com.atproto.label.record", "rkey": "l2", "record": { "val": "!hide" } });
        assert_eq!(
            write(&h, "createRecord", unnamed).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn membership_rules_are_written_by_who_configures() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let meta = space(&did, "meta");
        let collection = "community.blacksky.group.membershipRule";
        let rule = json!({ "rule": { "type": "pds_host", "hosts": ["pds.test"] } });
        let body = json!({ "space": meta, "collection": collection, "rkey": "r1", "record": rule });
        let (status, out) = write(&h, "createRecord", body).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let kept = h
            .state
            .membership_store
            .list_membership_rules(&did)
            .await
            .unwrap();
        assert_eq!(kept.len(), 1);
        let bad = json!({ "space": meta, "collection": collection, "rkey": "r2", "record": { "rule": 1 } });
        assert_eq!(
            write(&h, "createRecord", bad).await.0,
            StatusCode::BAD_REQUEST
        );
        let delete = json!({ "space": meta, "collection": collection, "rkey": "r1" });
        assert_eq!(write(&h, "deleteRecord", delete).await.0, StatusCode::OK);
        assert!(h
            .state
            .membership_store
            .list_membership_rules(&did)
            .await
            .unwrap()
            .is_empty());
    }
}
