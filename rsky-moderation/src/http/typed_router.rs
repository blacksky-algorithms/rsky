use crate::http::auth_extract::{extract_mod_command_caller, extract_service_auth_caller};
use crate::http::{ApiError, AppState};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, MethodRouter};
use axum::{Json, Router};
use rsky_moderation_core::{ModError, Nsid, VerifiedCaller};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::{AllowHeaders, Any, CorsLayer};

const XRPC_PREFIX: &str = "/xrpc/";
const CORS_MAX_AGE: Duration = Duration::from_secs(86_400);

pub const PUBLIC_ROUTE_ALLOWLIST: &[&str] = &[
    "/xrpc/_health",
    "/xrpc/com.atproto.label.queryLabels",
    "/xrpc/com.atproto.label.subscribeLabels",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClass {
    Public,
    ServiceAuth,
    ModCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRoute {
    pub path: String,
    pub class: RouteClass,
}

pub struct TypedRouter {
    state: AppState,
    xrpc_inner: Router<AppState>,
    internal_inner: Router<AppState>,
    manifest: Vec<RegisteredRoute>,
}

impl TypedRouter {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            xrpc_inner: Router::new(),
            internal_inner: Router::new(),
            manifest: Vec::new(),
        }
    }

    pub fn manifest(&self) -> &[RegisteredRoute] {
        &self.manifest
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    fn mount(mut self, path: &str, class: RouteClass, sub: Router<AppState>) -> Self {
        if path.starts_with(XRPC_PREFIX) {
            self.xrpc_inner = self.xrpc_inner.merge(sub);
        } else {
            self.internal_inner = self.internal_inner.merge(sub);
        }
        self.manifest.push(RegisteredRoute {
            path: path.to_owned(),
            class,
        });
        self
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    pub fn public(self, path: &str, handler: MethodRouter<AppState>) -> Result<Self, ModError> {
        if !PUBLIC_ROUTE_ALLOWLIST.contains(&path) {
            return Err(ModError::Forbidden(format!(
                "route {path} is not in PUBLIC_ROUTE_ALLOWLIST"
            )));
        }
        let sub = Router::new()
            .route(path, handler)
            .route_layer(middleware::from_fn(inject_public_caller));
        Ok(self.mount(path, RouteClass::Public, sub))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    pub fn service_auth(
        self,
        path: &str,
        expected_lxm: &'static str,
        handler: MethodRouter<AppState>,
    ) -> Result<Self, ModError> {
        let _ = Nsid::parse(expected_lxm).map_err(|_| {
            ModError::InvalidRequest(format!("route {path} has invalid lxm NSID: {expected_lxm}"))
        })?;
        let state = self.state.clone();
        let sub = Router::new()
            .route(path, handler)
            .route_layer(middleware::from_fn_with_state(
                state,
                move |st, req, next| require_service_auth(st, expected_lxm, req, next),
            ));
        Ok(self.mount(path, RouteClass::ServiceAuth, sub))
    }

    /// Registers an `/xrpc/{nsid}` route whose service-auth JWT `lxm` must equal `{nsid}`.
    pub fn mod_command(
        self,
        path: &str,
        handler: MethodRouter<AppState>,
    ) -> Result<Self, ModError> {
        let lxm = path.strip_prefix(XRPC_PREFIX).ok_or_else(|| {
            ModError::InvalidRequest(format!(
                "route {path} is not under {XRPC_PREFIX} and needs an explicit lxm"
            ))
        })?;
        self.mount_mod_command(path, lxm, handler)
    }

    /// Registers a route outside the XRPC namespace, bound to an explicit service-auth `lxm`.
    pub fn mod_command_with_lxm(
        self,
        path: &str,
        expected_lxm: &'static str,
        handler: MethodRouter<AppState>,
    ) -> Result<Self, ModError> {
        if path.starts_with(XRPC_PREFIX) {
            return Err(ModError::InvalidRequest(format!(
                "route {path} is under {XRPC_PREFIX} and must use mod_command"
            )));
        }
        self.mount_mod_command(path, expected_lxm, handler)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    fn mount_mod_command(
        self,
        path: &str,
        expected_lxm: &str,
        handler: MethodRouter<AppState>,
    ) -> Result<Self, ModError> {
        let _ = Nsid::parse(expected_lxm).map_err(|_| {
            ModError::InvalidRequest(format!("route {path} has invalid lxm NSID: {expected_lxm}"))
        })?;
        let state = self.state.clone();
        let expected_lxm: Arc<str> = Arc::from(expected_lxm);
        let sub = Router::new()
            .route(path, handler)
            .route_layer(middleware::from_fn_with_state(
                state,
                move |st, req, next| require_mod_command(st, Arc::clone(&expected_lxm), req, next),
            ));
        Ok(self.mount(path, RouteClass::ModCommand, sub))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration and XRPC CORS boundary"
    )]
    pub fn into_axum_router(self) -> Router {
        let cors = CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::HEAD,
                Method::OPTIONS,
            ])
            .allow_headers(AllowHeaders::mirror_request())
            .max_age(CORS_MAX_AGE);
        let xrpc = self
            .xrpc_inner
            .route("/xrpc/{*rest}", any(xrpc_method_not_implemented))
            .layer(cors);
        xrpc.merge(self.internal_inner).with_state(self.state)
    }
}

async fn xrpc_method_not_implemented() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": "MethodNotImplemented",
            "message": "Method Not Implemented",
        })),
    )
        .into_response()
}

async fn inject_public_caller(mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(VerifiedCaller::Public);
    next.run(req).await
}

async fn require_service_auth(
    State(state): State<AppState>,
    expected_lxm: &'static str,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let caller = extract_service_auth_caller(&state, req.headers(), expected_lxm).await?;
    req.extensions_mut().insert(caller);
    Ok(next.run(req).await)
}

async fn require_mod_command(
    State(state): State<AppState>,
    expected_lxm: Arc<str>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let caller = extract_mod_command_caller(&state, req.headers(), &expected_lxm).await?;
    req.extensions_mut().insert(caller);
    Ok(next.run(req).await)
}
