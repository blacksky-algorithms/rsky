use crate::http::auth_extract::{extract_mod_command_caller, extract_service_auth_caller};
use crate::http::{ApiError, AppState};
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::MethodRouter;
use axum::Router;
use rsky_moderation_core::{ModError, VerifiedCaller};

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
    inner: Router<AppState>,
    manifest: Vec<RegisteredRoute>,
}

impl TypedRouter {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            inner: Router::new(),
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
    pub fn public(mut self, path: &str, handler: MethodRouter<AppState>) -> Result<Self, ModError> {
        if !PUBLIC_ROUTE_ALLOWLIST.contains(&path) {
            return Err(ModError::Forbidden(format!(
                "route {path} is not in PUBLIC_ROUTE_ALLOWLIST"
            )));
        }
        let sub = Router::new()
            .route(path, handler)
            .layer(middleware::from_fn(inject_public_caller));
        self.inner = self.inner.merge(sub);
        self.manifest.push(RegisteredRoute {
            path: path.to_owned(),
            class: RouteClass::Public,
        });
        Ok(self)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    pub fn service_auth(
        mut self,
        path: &str,
        expected_lxm: &'static str,
        handler: MethodRouter<AppState>,
    ) -> Self {
        let state = self.state.clone();
        let sub = Router::new()
            .route(path, handler)
            .layer(middleware::from_fn_with_state(
                state,
                move |st, req, next| require_service_auth(st, expected_lxm, req, next),
            ));
        self.inner = self.inner.merge(sub);
        self.manifest.push(RegisteredRoute {
            path: path.to_owned(),
            class: RouteClass::ServiceAuth,
        });
        self
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "TypedRouter is the single sanctioned axum::Router route registration boundary"
    )]
    pub fn mod_command(mut self, path: &str, handler: MethodRouter<AppState>) -> Self {
        let state = self.state.clone();
        let sub = Router::new()
            .route(path, handler)
            .layer(middleware::from_fn_with_state(state, require_mod_command));
        self.inner = self.inner.merge(sub);
        self.manifest.push(RegisteredRoute {
            path: path.to_owned(),
            class: RouteClass::ModCommand,
        });
        self
    }

    pub fn into_axum_router(self) -> Router {
        self.inner.with_state(self.state)
    }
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
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let lxm = req
        .uri()
        .path()
        .strip_prefix("/xrpc/")
        .unwrap_or_default()
        .to_owned();
    let caller = extract_mod_command_caller(&state, req.headers(), &lxm).await?;
    req.extensions_mut().insert(caller);
    Ok(next.run(req).await)
}
