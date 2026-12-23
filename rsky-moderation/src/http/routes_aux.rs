use crate::http::auth_extract::Caller;
use crate::http::routes_core::{ParamSpec, QueryParams};
use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use axum::extract::{RawQuery, State};
use axum::routing::{get, post, MethodRouter};
use axum::Json;
use rsky_moderation_core::command::{AuxCommand, AuxOp};
use rsky_moderation_core::{ModError, VerifiedCaller};
use serde_json::Value;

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

pub const AUX_ROUTES: &[(&str, AuxOp)] = &[
    (
        "/xrpc/tools.ozone.safelink.queryEvents",
        AuxOp::SafelinkQueryEvents,
    ),
    (
        "/xrpc/tools.ozone.safelink.queryRules",
        AuxOp::SafelinkQueryRules,
    ),
    ("/xrpc/tools.ozone.safelink.addRule", AuxOp::SafelinkAddRule),
    (
        "/xrpc/tools.ozone.safelink.updateRule",
        AuxOp::SafelinkUpdateRule,
    ),
    (
        "/xrpc/tools.ozone.safelink.removeRule",
        AuxOp::SafelinkRemoveRule,
    ),
    (
        "/xrpc/tools.ozone.inbox.getUnreadCount",
        AuxOp::InboxGetUnreadCount,
    ),
    (
        "/xrpc/tools.ozone.inbox.listNotifications",
        AuxOp::InboxListNotifications,
    ),
    (
        "/xrpc/tools.ozone.inbox.updateSeen",
        AuxOp::InboxMarkNotificationsSeen,
    ),
    (
        "/xrpc/tools.ozone.communication.listTemplates",
        AuxOp::CommunicationListTemplates,
    ),
    (
        "/xrpc/tools.ozone.communication.createTemplate",
        AuxOp::CommunicationCreateTemplate,
    ),
    (
        "/xrpc/tools.ozone.communication.updateTemplate",
        AuxOp::CommunicationUpdateTemplate,
    ),
    (
        "/xrpc/tools.ozone.communication.deleteTemplate",
        AuxOp::CommunicationDeleteTemplate,
    ),
    (
        "/xrpc/tools.ozone.verification.listVerifications",
        AuxOp::VerificationList,
    ),
    (
        "/xrpc/tools.ozone.verification.grantVerifications",
        AuxOp::VerificationGrant,
    ),
    (
        "/xrpc/tools.ozone.verification.revokeVerifications",
        AuxOp::VerificationRevoke,
    ),
    (
        "/xrpc/tools.ozone.setting.listOptions",
        AuxOp::SettingListOptions,
    ),
    ("/xrpc/tools.ozone.set.querySets", AuxOp::SetQuerySets),
];

fn query_spec(op: AuxOp) -> Option<&'static ParamSpec> {
    match op {
        AuxOp::InboxGetUnreadCount | AuxOp::InboxListNotifications => Some(&INBOX_SPEC),
        AuxOp::CommunicationListTemplates => Some(&NO_PARAMS_SPEC),
        AuxOp::VerificationList => Some(&VERIFICATIONS_SPEC),
        AuxOp::SettingListOptions => Some(&SETTING_SPEC),
        AuxOp::SetQuerySets => Some(&SET_SPEC),
        _ => None,
    }
}

fn ensure_object_payload(payload: Value) -> Result<Value, ModError> {
    match payload {
        Value::Object(obj) => Ok(Value::Object(obj)),
        Value::Null => Ok(Value::Object(serde_json::Map::new())),
        _ => Err(ModError::InvalidRequest(
            "request body must be a JSON object".to_owned(),
        )),
    }
}

fn query_route(op: AuxOp, spec: &'static ParamSpec) -> MethodRouter<AppState> {
    get(
        move |State(state): State<AppState>, Caller(caller): Caller, RawQuery(raw): RawQuery| async move {
            let payload = QueryParams::parse(raw.as_deref()).to_json(spec)?;
            run_aux(state, caller, op, payload).await
        },
    )
}

fn procedure_route(op: AuxOp) -> MethodRouter<AppState> {
    post(
        move |State(state): State<AppState>, Caller(caller): Caller, Json(payload): Json<Value>| async move {
            run_aux(state, caller, op, payload).await
        },
    )
}

pub fn register_aux_routes(mut router: TypedRouter) -> Result<TypedRouter, ModError> {
    for &(path, op) in AUX_ROUTES {
        let handler = match query_spec(op) {
            Some(spec) => query_route(op, spec),
            None => procedure_route(op),
        };
        router = router.mod_command(path, handler)?;
    }
    Ok(router)
}

async fn run_aux(
    state: AppState,
    caller: VerifiedCaller,
    op: AuxOp,
    payload: Value,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(op, ensure_object_payload(payload)?);
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_aux_route_has_a_unique_op() {
        let mut ops: Vec<AuxOp> = AUX_ROUTES.iter().map(|(_, op)| *op).collect();
        let before = ops.len();
        ops.dedup();
        assert_eq!(ops.len(), before);
        let unique: std::collections::HashSet<AuxOp> =
            AUX_ROUTES.iter().map(|(_, op)| *op).collect();
        assert_eq!(unique.len(), AUX_ROUTES.len());
    }

    #[test]
    fn queries_are_get_and_procedures_are_post() {
        let queries: Vec<AuxOp> = AUX_ROUTES
            .iter()
            .filter(|(_, op)| query_spec(*op).is_some())
            .map(|(_, op)| *op)
            .collect();
        assert_eq!(
            queries,
            [
                AuxOp::InboxGetUnreadCount,
                AuxOp::InboxListNotifications,
                AuxOp::CommunicationListTemplates,
                AuxOp::VerificationList,
                AuxOp::SettingListOptions,
                AuxOp::SetQuerySets,
            ]
        );
    }

    #[test]
    fn ensure_object_payload_rejects_non_objects() -> Result<(), ModError> {
        assert_eq!(ensure_object_payload(Value::Null)?, json!({}));
        assert!(ensure_object_payload(json!([1])).is_err());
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
