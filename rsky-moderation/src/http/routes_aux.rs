use crate::http::routes_core::{ParamSpec, QueryParams};
use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use axum::extract::{Extension, RawQuery, State};
use axum::routing::{get, post, MethodRouter};
use axum::Json;
use rsky_moderation_core::command::AuxCommand;
use rsky_moderation_core::{ActionKind, ModError, VerifiedCaller};
use serde_json::Value;

pub(crate) const OP_KEY: &str = "_op";

const INBOX_SPEC: ParamSpec = ParamSpec {
    arrays: &["reasons"],
    integers: &["limit"],
    booleans: &["unreadOnly"],
};
const NO_PARAMS_SPEC: ParamSpec = ParamSpec {
    arrays: &[],
    integers: &[],
    booleans: &[],
};
const VERIFICATIONS_SPEC: ParamSpec = ParamSpec {
    arrays: &["issuers", "subjects"],
    integers: &["limit"],
    booleans: &["isRevoked"],
};
const SETTING_SPEC: ParamSpec = ParamSpec {
    arrays: &["keys"],
    integers: &["limit"],
    booleans: &[],
};
const SET_SPEC: ParamSpec = ParamSpec {
    arrays: &[],
    integers: &["limit"],
    booleans: &[],
};

pub const AUX_ROUTES: &[(&str, &str, ActionKind)] = &[
    (
        "/xrpc/tools.ozone.safelink.queryEvents",
        "safelink.queryEvents",
        ActionKind::SafelinkRead,
    ),
    (
        "/xrpc/tools.ozone.safelink.queryRules",
        "safelink.queryRules",
        ActionKind::SafelinkRead,
    ),
    (
        "/xrpc/tools.ozone.safelink.addRule",
        "safelink.addRule",
        ActionKind::SafelinkWrite,
    ),
    (
        "/xrpc/tools.ozone.safelink.updateRule",
        "safelink.updateRule",
        ActionKind::SafelinkWrite,
    ),
    (
        "/xrpc/tools.ozone.safelink.removeRule",
        "safelink.removeRule",
        ActionKind::SafelinkWrite,
    ),
    (
        "/xrpc/tools.ozone.inbox.getUnreadCount",
        "inbox.getUnreadCount",
        ActionKind::InboxRead,
    ),
    (
        "/xrpc/tools.ozone.inbox.listNotifications",
        "inbox.listNotifications",
        ActionKind::InboxRead,
    ),
    (
        "/xrpc/tools.ozone.inbox.updateSeen",
        "inbox.updateSeen",
        ActionKind::InboxWrite,
    ),
    (
        "/xrpc/tools.ozone.communication.listTemplates",
        "communication.listTemplates",
        ActionKind::CommunicationRead,
    ),
    (
        "/xrpc/tools.ozone.communication.createTemplate",
        "communication.createTemplate",
        ActionKind::CommunicationWrite,
    ),
    (
        "/xrpc/tools.ozone.communication.updateTemplate",
        "communication.updateTemplate",
        ActionKind::CommunicationWrite,
    ),
    (
        "/xrpc/tools.ozone.communication.deleteTemplate",
        "communication.deleteTemplate",
        ActionKind::CommunicationWrite,
    ),
    (
        "/xrpc/tools.ozone.verification.listVerifications",
        "verification.listVerifications",
        ActionKind::VerificationRead,
    ),
    (
        "/xrpc/tools.ozone.verification.grantVerifications",
        "verification.grantVerifications",
        ActionKind::VerificationWrite,
    ),
    (
        "/xrpc/tools.ozone.verification.revokeVerifications",
        "verification.revokeVerifications",
        ActionKind::VerificationWrite,
    ),
    (
        "/xrpc/tools.ozone.setting.listOptions",
        "setting.listOptions",
        ActionKind::SettingRead,
    ),
    (
        "/xrpc/tools.ozone.set.querySets",
        "set.querySets",
        ActionKind::SetRead,
    ),
];

fn query_spec(op: &str) -> Option<&'static ParamSpec> {
    match op {
        "inbox.getUnreadCount" | "inbox.listNotifications" => Some(&INBOX_SPEC),
        "communication.listTemplates" => Some(&NO_PARAMS_SPEC),
        "verification.listVerifications" => Some(&VERIFICATIONS_SPEC),
        "setting.listOptions" => Some(&SETTING_SPEC),
        "set.querySets" => Some(&SET_SPEC),
        _ => None,
    }
}

pub(crate) fn tag_op(payload: Value, op: &'static str) -> Result<Value, ModError> {
    let mut obj = match payload {
        Value::Object(obj) => obj,
        Value::Null => serde_json::Map::new(),
        _ => {
            return Err(ModError::InvalidRequest(
                "request body must be a JSON object".to_owned(),
            ))
        }
    };
    obj.insert(OP_KEY.to_owned(), Value::String(op.to_owned()));
    Ok(Value::Object(obj))
}

fn query_route(
    action: ActionKind,
    op: &'static str,
    spec: &'static ParamSpec,
) -> MethodRouter<AppState> {
    get(
        move |State(state): State<AppState>,
              Extension(caller): Extension<VerifiedCaller>,
              RawQuery(raw): RawQuery| async move {
            let payload = QueryParams::parse(raw.as_deref()).to_json(spec)?;
            run_aux(state, caller, action, op, payload).await
        },
    )
}

fn procedure_route(action: ActionKind, op: &'static str) -> MethodRouter<AppState> {
    post(
        move |State(state): State<AppState>,
              Extension(caller): Extension<VerifiedCaller>,
              Json(payload): Json<Value>| async move {
            run_aux(state, caller, action, op, payload).await
        },
    )
}

pub fn register_aux_routes(mut router: TypedRouter) -> Result<TypedRouter, ModError> {
    for &(path, op, action) in AUX_ROUTES {
        let handler = match query_spec(op) {
            Some(spec) => query_route(action, op, spec),
            None => procedure_route(action, op),
        };
        router = router.mod_command(path, handler);
    }
    Ok(router)
}

async fn run_aux(
    state: AppState,
    caller: VerifiedCaller,
    action: ActionKind,
    op: &'static str,
    payload: Value,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(action, tag_op(payload, op)?)?;
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_aux_route_has_a_unique_op_tag() {
        let mut ops: Vec<&str> = AUX_ROUTES.iter().map(|(_, op, _)| *op).collect();
        ops.sort_unstable();
        ops.dedup();
        assert_eq!(ops.len(), AUX_ROUTES.len());
        for (path, op, _) in AUX_ROUTES {
            assert!(path.ends_with(op), "{path} must end with {op}");
        }
    }

    #[test]
    fn queries_are_get_and_procedures_are_post() {
        let queries: Vec<&str> = AUX_ROUTES
            .iter()
            .filter(|(_, op, _)| query_spec(op).is_some())
            .map(|(_, op, _)| *op)
            .collect();
        assert_eq!(
            queries,
            [
                "inbox.getUnreadCount",
                "inbox.listNotifications",
                "communication.listTemplates",
                "verification.listVerifications",
                "setting.listOptions",
                "set.querySets",
            ]
        );
    }

    #[test]
    fn tag_op_overrides_client_supplied_op() -> Result<(), ModError> {
        let tagged = tag_op(
            json!({"_op": "safelink.removeRule", "url": "x"}),
            "safelink.addRule",
        )?;
        assert_eq!(tagged["_op"], json!("safelink.addRule"));
        assert_eq!(
            tag_op(Value::Null, "set.querySets")?["_op"],
            json!("set.querySets")
        );
        assert!(tag_op(json!([1]), "set.querySets").is_err());
        Ok(())
    }

    #[test]
    fn inbox_query_coerces_arrays_and_booleans() -> Result<(), ModError> {
        let q = QueryParams::parse(Some("reasons=a&reasons=b&unreadOnly=true&limit=5"));
        assert_eq!(
            q.to_json(&INBOX_SPEC)?,
            json!({"reasons": ["a", "b"], "unreadOnly": true, "limit": 5})
        );
        Ok(())
    }
}
