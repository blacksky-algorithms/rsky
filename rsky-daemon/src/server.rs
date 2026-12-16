use crate::error::{DaemonError, ErrorDisposition};
use crate::store::SpaceStore;
use crate::sync::{SpaceSyncer, UpdateAction};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_lexicon::com::atproto::space::{ConfirmRegistrationInput, NotifySpaceUpdateInput};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const MAX_NOTIFY_BODY_BYTES: usize = 64 * 1024;

struct ServerState<S: SpaceStore> {
    syncer: Arc<SpaceSyncer<S>>,
    ready: Arc<AtomicBool>,
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": code, "message": message }))).into_response()
}

async fn handle_confirm_registration<S: SpaceStore>(
    State(state): State<Arc<ServerState<S>>>,
    Json(input): Json<ConfirmRegistrationInput>,
) -> Response {
    match state.syncer.confirm_registration(&input) {
        Ok(out) => (StatusCode::OK, Json(out)).into_response(),
        Err(DaemonError::InvalidNotifyToken) => error_response(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "invalid notify token",
        ),
        Err(err) => {
            tracing::warn!(error = %err, "confirmRegistration rejected");
            error_response(StatusCode::BAD_REQUEST, "InvalidRequest", "invalid request")
        }
    }
}

async fn handle_notify_space_update<S: SpaceStore>(
    State(state): State<Arc<ServerState<S>>>,
    Json(input): Json<NotifySpaceUpdateInput>,
) -> Response {
    match state.syncer.handle_space_update(input).await {
        Ok(UpdateAction::SpacePurged) | Err(DaemonError::SpaceDeleted) => {
            state.ready.store(false, Ordering::Release);
            StatusCode::OK.into_response()
        }
        Ok(_) => StatusCode::OK.into_response(),
        Err(DaemonError::InvalidNotifyToken) => error_response(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "invalid notify token",
        ),
        Err(
            err @ (DaemonError::SpaceMismatch { .. }
            | DaemonError::InvalidSyntax { .. }
            | DaemonError::Protocol(rsky_space::SpaceError::InvalidSpaceUri(_))),
        ) => {
            tracing::warn!(error = %err, "notifySpaceUpdate invalid request");
            error_response(StatusCode::BAD_REQUEST, "InvalidRequest", "invalid request")
        }
        Err(err) if err.disposition() == ErrorDisposition::PermanentPark => {
            tracing::warn!(error = %err, "notifySpaceUpdate permanent error");
            error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "permanent sync error",
            )
        }
        Err(err) => {
            tracing::warn!(error = %err, "notifySpaceUpdate temporary failure");
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "TemporarilyUnavailable",
                "temporarily unavailable",
            )
        }
    }
}

async fn handle_live() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn handle_ready<S: SpaceStore>(
    State(state): State<Arc<ServerState<S>>>,
) -> impl IntoResponse {
    if state.ready.load(Ordering::Acquire) {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

/// Build an Axum 0.7 router mounting the 0016-beta notification endpoints and
/// decoupled `/_live` + `/_ready` health probes.
pub fn notify_router<S: SpaceStore + 'static>(
    syncer: Arc<SpaceSyncer<S>>,
    ready: Arc<AtomicBool>,
) -> Router {
    let state = Arc::new(ServerState { syncer, ready });
    Router::new()
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(handle_confirm_registration::<S>),
        )
        .route(
            "/xrpc/com.atproto.space.notifySpaceUpdate",
            post(handle_notify_space_update::<S>),
        )
        .route("/_live", get(handle_live))
        .route("/_ready", get(handle_ready::<S>))
        .layer(DefaultBodyLimit::max(MAX_NOTIFY_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoopAuthProvider;
    use crate::identity::{IdentityResolver, ResolvedIdentity};
    use crate::metrics::NoopMetrics;
    use crate::store::InMemoryStore;
    use crate::sync::SyncerResources;
    use crate::types::{Did, NotifyConfig, NotifyToken, SpaceSyncerConfig};
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::Request;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_space::SpaceId;
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct StaticResolver(Url);
    #[async_trait]
    impl IdentityResolver for StaticResolver {
        async fn resolve(
            &self,
            _did: &Did,
            _force_refresh: bool,
        ) -> Result<ResolvedIdentity, DaemonError> {
            Ok(ResolvedIdentity {
                pds_url: self.0.clone(),
                kem_key: None,
                signing_key: None,
            })
        }
    }

    #[tokio::test]
    async fn notify_router_serves_confirm_update_and_health_probes() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let token = NotifyToken::derive(b"server-secret", &space);

        let mut cfg = SpaceSyncerConfig::new(space.clone());
        cfg.notify = Some(NotifyConfig {
            endpoint: Url::parse("https://notify.example.com").unwrap(),
            token: token.clone(),
        });
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(1)),
            safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap(),
            resolver: Arc::new(StaticResolver(url)),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };
        let syncer = Arc::new(SpaceSyncer::new(
            cfg,
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            resources,
        ));
        let ready = Arc::new(AtomicBool::new(false));
        let app = notify_router(syncer, ready.clone());

        // /_live is always 200.
        let resp = app
            .clone()
            .oneshot(Request::get("/_live").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // /_ready flips 503 -> 200.
        let resp = app
            .clone()
            .oneshot(Request::get("/_ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        ready.store(true, Ordering::Release);
        let resp = app
            .clone()
            .oneshot(Request::get("/_ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // confirmRegistration: 200 OK, 401 bad token, 400 wrong space.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.confirmRegistration")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": token.as_str(),
                            "challenge": "chal-99"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body_json["challenge"], "chal-99");

        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.confirmRegistration")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": "wrong",
                            "challenge": "chal-99"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.confirmRegistration")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": "at:space/did:plc:other/com.example.f/main",
                            "token": token.as_str(),
                            "challenge": "chal-99"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // notifySpaceUpdate: 401 bad token, 400 wrong space, 503 transient upstream error, 200 OK.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": "wrong",
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": "at:space/did:plc:other/com.example.f/main",
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Invalid space URI in notifySpaceUpdate -> 400 Bad Request (not 503).
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": "not-a-space-uri",
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // A refusal that asking again will not change -> 400, so it is not sent again.
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": "AppNotAuthorized", "message": "denied"})),
            )
            .mount(&server)
            .await;
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#registrationExpired"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Authority returns 500 -> 503 Service Unavailable (sanitized message) so space host retries.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(ResponseTemplate::new(500).set_body_string("secret-internal-boom"))
            .mount(&server)
            .await;
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let err_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let err_str = String::from_utf8_lossy(&err_bytes);
        assert!(!err_str.contains("secret-internal-boom"));

        // Non-purging Ok(_) action (DeletionUnconfirmed when space is still live) -> 200 OK.
        server.reset().await;
        let sp_ref_live = space.space_ref();
        let sp_auth_live = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&json!({
                        "iss": sp_auth_live,
                        "sub": sp_ref_live,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 4102444800u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
            })
            .mount(&server)
            .await;
        let resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(ready.load(Ordering::Acquire));

        // Authority confirms SpaceDeleted -> 200 OK and clears /_ready.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .mount(&server)
            .await;
        let resp = app
            .oneshot(
                Request::post("/xrpc/com.atproto.space.notifySpaceUpdate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space.space_ref(),
                            "token": token.as_str(),
                            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!ready.load(Ordering::Acquire));
    }
}
