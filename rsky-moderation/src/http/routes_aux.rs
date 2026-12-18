use crate::host::aux_handlers;
use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use axum::extract::{Extension, Query, State};
use axum::routing::{get, post};
use axum::Json;
use rsky_moderation_core::command::AuxCommand;
use rsky_moderation_core::{ActionKind, ModError, VerifiedCaller};
use serde_json::Value;

pub fn register_aux_routes(router: TypedRouter) -> Result<TypedRouter, ModError> {
    Ok(router
        .mod_command(
            "/xrpc/tools.ozone.safelink.queryEvents",
            post(safelink_read),
        )
        .mod_command("/xrpc/tools.ozone.safelink.queryRules", post(safelink_read))
        .mod_command("/xrpc/tools.ozone.safelink.addRule", post(safelink_write))
        .mod_command(
            "/xrpc/tools.ozone.safelink.updateRule",
            post(safelink_write),
        )
        .mod_command(
            "/xrpc/tools.ozone.safelink.removeRule",
            post(safelink_write),
        )
        .mod_command("/xrpc/tools.ozone.inbox.getUnreadCount", get(inbox_read))
        .mod_command("/xrpc/tools.ozone.inbox.listNotifications", get(inbox_read))
        .mod_command("/xrpc/tools.ozone.inbox.updateSeen", post(inbox_write))
        .mod_command(
            "/xrpc/tools.ozone.communication.listTemplates",
            get(comm_read),
        )
        .mod_command(
            "/xrpc/tools.ozone.communication.createTemplate",
            post(comm_write),
        )
        .mod_command(
            "/xrpc/tools.ozone.communication.updateTemplate",
            post(comm_write),
        )
        .mod_command(
            "/xrpc/tools.ozone.communication.deleteTemplate",
            post(comm_write),
        )
        .mod_command(
            "/xrpc/tools.ozone.verification.listVerifications",
            get(verif_read),
        )
        .mod_command(
            "/xrpc/tools.ozone.verification.grantVerifications",
            post(verif_write),
        )
        .mod_command(
            "/xrpc/tools.ozone.verification.revokeVerifications",
            post(verif_write),
        )
        .mod_command("/xrpc/tools.ozone.setting.listOptions", get(setting_read))
        .mod_command("/xrpc/tools.ozone.set.querySets", get(set_read)))
}

async fn run_aux(
    state: AppState,
    caller: VerifiedCaller,
    action: ActionKind,
    payload: Value,
) -> Result<Json<Value>, ApiError> {
    let out = state
        .host
        .execute(
            &caller,
            AuxCommand { action, payload },
            aux_handlers::do_aux_command,
        )
        .await?;
    Ok(Json(out))
}

async fn safelink_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::SafelinkRead, payload).await
}

async fn safelink_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::SafelinkWrite, payload).await
}

async fn inbox_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(payload): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::InboxRead, payload).await
}

async fn inbox_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::InboxWrite, payload).await
}

async fn comm_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(payload): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::CommunicationRead, payload).await
}

async fn comm_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::CommunicationWrite, payload).await
}

async fn verif_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(payload): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::VerificationRead, payload).await
}

async fn verif_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::VerificationWrite, payload).await
}

async fn setting_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(payload): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::SettingRead, payload).await
}

async fn set_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(payload): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    run_aux(state, caller, ActionKind::SetRead, payload).await
}
