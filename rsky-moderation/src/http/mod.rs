pub mod auth_extract;
pub mod did_resolver;
pub mod routes_aux;
pub mod routes_core;
pub mod typed_router;

pub use did_resolver::{BoundedDidCache, IdResolverSigningKeyResolver};

use crate::host::OzoneHost;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rsky_moderation_core::ModError;
use rsky_oauth::service_jwt::SigningKeyResolver;
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub host: Arc<OzoneHost>,
    pub key_resolver: Arc<dyn SigningKeyResolver>,
}

pub struct ApiError(pub ModError);

impl From<ModError> for ApiError {
    fn from(value: ModError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.http_status_code())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if matches!(self.0, ModError::Internal(_)) {
            tracing::error!(error = %self.0, "internal moderation error");
        }
        let body = json!({
            "error": self.0.xrpc_error_name(),
            "message": self.0.client_message(),
        });
        (status, Json(body)).into_response()
    }
}

pub fn build_router(state: AppState) -> Result<axum::Router, ModError> {
    build_router_with_sequencer(state, None)
}

pub fn build_router_with_sequencer(
    state: AppState,
    sequencer: Option<Arc<crate::sequencer::LabelSequencer>>,
) -> Result<axum::Router, ModError> {
    let mut router = typed_router::TypedRouter::new(state);
    router = routes_core::register_core_routes(router)?;
    router = routes_aux::register_aux_routes(router)?;
    let mut axum_router = router.into_axum_router();
    if let Some(seq) = sequencer {
        axum_router = axum_router.layer(axum::Extension(seq));
    }
    Ok(axum_router)
}
