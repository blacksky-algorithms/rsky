use crate::authz::Authorized;
use crate::host::OzoneHost;
#[cfg(feature = "postgres")]
use crate::store::ModerationStorage;
use rsky_moderation_core::command::AuxCommand;
use rsky_moderation_core::ModError;
#[cfg(feature = "postgres")]
use rsky_moderation_core::{ActionKind, ModCommand};
#[cfg(feature = "postgres")]
use serde_json::json;
use serde_json::Value;

#[cfg(feature = "postgres")]
fn format_member_view(m: &crate::store::ozone_pg::events::MemberRow) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("did".to_owned(), Value::String(m.did.clone()));
    obj.insert("role".to_owned(), Value::String(m.role.clone()));
    obj.insert("disabled".to_owned(), Value::Bool(m.disabled));
    obj.insert(
        "createdAt".to_owned(),
        Value::String(m.created_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
    );
    obj.insert(
        "updatedAt".to_owned(),
        Value::String(m.updated_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
    );
    obj.insert(
        "lastUpdatedBy".to_owned(),
        Value::String(m.last_updated_by.clone()),
    );
    Value::Object(obj)
}

pub(crate) async fn do_aux_command(
    host: &OzoneHost,
    authorized: Authorized<AuxCommand>,
) -> Result<Value, ModError> {
    let (cmd, grant) = authorized.into_parts();
    #[cfg(feature = "postgres")]
    if let ModerationStorage::Postgres { ozone, .. } = host.storage() {
        match cmd.action_kind() {
            ActionKind::TeamRead => {
                let p = cmd.payload();
                let limit = p.get("limit").and_then(Value::as_i64).unwrap_or(50);
                if !(1..=100).contains(&limit) {
                    return Err(ModError::InvalidRequest(
                        "limit must be between 1 and 100".to_owned(),
                    ));
                }
                let cursor = p
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&chrono::Utc));
                let roles: Vec<String> = p
                    .get("roles")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let disabled = p.get("disabled").and_then(Value::as_bool);
                let q = p.get("q").and_then(Value::as_str).map(ToOwned::to_owned);
                let (rows, next_cursor) = ozone
                    .list_members(&crate::store::ozone_pg::events::ListMembersFilter {
                        limit,
                        cursor,
                        roles: (!roles.is_empty()).then_some(roles),
                        disabled,
                        q,
                    })
                    .await?;
                let members: Vec<Value> = rows.iter().map(format_member_view).collect();
                let mut out = serde_json::Map::new();
                if let Some(c) = next_cursor {
                    out.insert("cursor".to_owned(), Value::String(c));
                }
                out.insert("members".to_owned(), Value::Array(members));
                return Ok(Value::Object(out));
            }
            ActionKind::TeamWrite => {
                let p = cmd.payload();
                let op = p.get("_op").and_then(Value::as_str).unwrap_or_default();
                let did = p
                    .get("did")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ModError::InvalidRequest("missing did".to_owned()))?;
                let actor = grant.actor_did.as_ref().map_or_else(
                    || host.tenant().labeler_did.to_string(),
                    ToString::to_string,
                );
                let now = host.clock().now();
                match op {
                    "add" => {
                        let role_str = p
                            .get("role")
                            .and_then(Value::as_str)
                            .ok_or_else(|| ModError::InvalidRequest("missing role".to_owned()))?;
                        let role = crate::store::ozone_pg::events::MemberRole::parse(role_str)
                            .ok_or_else(|| {
                                ModError::InvalidRequest(format!("invalid role: {role_str}"))
                            })?;
                        let member = ozone.add_member(did, role, &actor, now).await?;
                        return Ok(format_member_view(&member));
                    }
                    "update" => {
                        let role = match p.get("role").and_then(Value::as_str) {
                            Some(r) => Some(
                                crate::store::ozone_pg::events::MemberRole::parse(r).ok_or_else(
                                    || ModError::InvalidRequest(format!("invalid role: {r}")),
                                )?,
                            ),
                            None => None,
                        };
                        let disabled = p.get("disabled").and_then(Value::as_bool);
                        let member = ozone
                            .update_member(
                                did,
                                &crate::store::ozone_pg::events::MemberUpdate {
                                    role,
                                    disabled,
                                    last_updated_by: actor,
                                    updated_at: now,
                                },
                            )
                            .await?;
                        return Ok(format_member_view(&member));
                    }
                    "delete" => {
                        ozone.delete_member(did).await?;
                        return Ok(json!({}));
                    }
                    _ => {
                        return Err(ModError::InvalidRequest(
                            "unsupported team write operation".to_owned(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    let _ = (host, cmd, grant);
    Err(ModError::NotImplemented("do_aux_command"))
}
