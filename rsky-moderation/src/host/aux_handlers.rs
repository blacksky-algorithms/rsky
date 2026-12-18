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

pub(crate) async fn do_aux_command(
    host: &OzoneHost,
    authorized: Authorized<AuxCommand>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    #[cfg(feature = "postgres")]
    if let (ActionKind::TeamRead, ModerationStorage::Postgres { ozone, .. }) =
        (cmd.action_kind(), host.storage())
    {
        let limit = cmd
            .payload()
            .get("limit")
            .and_then(Value::as_i64)
            .unwrap_or(50);
        let cursor = cmd
            .payload()
            .get("cursor")
            .and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc));
        let (rows, next_cursor) = ozone
            .list_members(&crate::store::ozone_pg::events::ListMembersFilter {
                limit,
                cursor,
                ..Default::default()
            })
            .await?;
        let members: Vec<Value> = rows
            .iter()
            .map(|m| {
                json!({
                    "did": m.did,
                    "role": m.role,
                    "disabled": m.disabled,
                    "createdAt": m.created_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    "updatedAt": m.updated_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    "lastUpdatedBy": m.last_updated_by,
                })
            })
            .collect();
        let mut out = serde_json::Map::new();
        if let Some(c) = next_cursor {
            out.insert("cursor".to_owned(), Value::String(c));
        }
        out.insert("members".to_owned(), Value::Array(members));
        return Ok(Value::Object(out));
    }
    let _ = (host, cmd);
    Err(ModError::NotImplemented("do_aux_command"))
}
