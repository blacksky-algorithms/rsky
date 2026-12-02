//! The group host's HTTP surface.

use crate::error::GroupHostError;
use crate::state::AppState;
use crate::{lifecycle, members, moderation, oauth, spaces};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub fn router(state: AppState) -> Router {
    router_with(state, oauth::OAuthDeps::default())
}

/// The router, with the OAuth routes' collaborators `oauth_deps`.
pub fn router_with(state: AppState, oauth_deps: oauth::OAuthDeps) -> Router {
    lifecycle::outbound::set_allow_local_http(state.config.allow_local_http);
    let space_host = state
        .space_host_state
        .clone()
        .map(rsky_space_host::http::router);
    Router::new()
        .route("/xrpc/_health", get(health))
        .merge(lifecycle::routes())
        .merge(spaces::routes())
        .merge(oauth::routes_with(oauth_deps))
        .merge(members::routes())
        .merge(moderation::routes())
        .with_state(state)
        .fallback(move |req: Request<Body>| fallback(space_host.clone(), req))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }))
}

/// Unmatched requests go to the mounted space host first; what it does not
/// answer is a method this host lacks.
async fn fallback(space_host: Option<Router>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    if let Some(space_host) = space_host {
        let res = match space_host.oneshot(req).await {
            Ok(res) => res,
            Err(never) => match never {},
        };
        if res.status() != StatusCode::NOT_FOUND {
            return res;
        }
    }
    match path.strip_prefix("/xrpc/") {
        Some(nsid) if !nsid.is_empty() => GroupHostError::not_implemented(nsid).into_response(),
        _ => GroupHostError::NotFound(format!("no route for {path}")).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GroupHostConfig;
    use http_body_util::BodyExt;

    fn app() -> Router {
        router(AppState::new_sqlite(GroupHostConfig::for_test("groups.test")).unwrap())
    }

    async fn call(app: Router, method: &str, uri: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn health_reports_version() {
        let (status, body) = call(app(), "GET", "/xrpc/_health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({ "version": env!("CARGO_PKG_VERSION") })
        );
    }

    #[tokio::test]
    async fn unknown_xrpc_method_is_not_implemented() {
        for method in ["GET", "POST"] {
            let (status, body) = call(app(), method, "/xrpc/org.atgrp.doesNotExist").await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
            assert_eq!(body["error"], "MethodNotImplemented");
            assert_eq!(
                body["message"],
                "org.atgrp.doesNotExist is not a method this host answers"
            );
        }
    }

    #[tokio::test]
    async fn non_xrpc_paths_are_not_found() {
        for uri in ["/nope", "/xrpc/"] {
            let (status, body) = call(app(), "GET", uri).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body["error"], "NotFound");
        }
    }

    #[tokio::test]
    async fn cors_preflight_is_answered() {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/xrpc/_health")
            .header("origin", "https://app.example")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap();
        let res = app().oneshot(req).await.unwrap();
        assert!(res.headers().contains_key("access-control-allow-origin"));
    }

    #[tokio::test]
    async fn space_host_miss_falls_through() {
        let res = fallback(Some(Router::new()), Request::new(Body::empty())).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn space_host_answers_its_routes() {
        let space_host =
            Router::new().route("/xrpc/com.atproto.space.getSpace", get(|| async { "ok" }));
        let req = Request::builder()
            .uri("/xrpc/com.atproto.space.getSpace")
            .body(Body::empty())
            .unwrap();
        let res = fallback(Some(space_host), req).await;
        assert_eq!(res.status(), StatusCode::OK);
    }
}
