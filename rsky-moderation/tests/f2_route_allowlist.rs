#![cfg(feature = "http")]

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use rsky_moderation::authz::deny_all::DenyAllAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::routes_aux::register_aux_routes;
use rsky_moderation::http::routes_core::register_core_routes;
use rsky_moderation::http::typed_router::{RouteClass, TypedRouter, PUBLIC_ROUTE_ALLOWLIST};
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::{Did, ModError};
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use std::collections::BTreeSet;
use std::sync::Arc;
use tower::ServiceExt;

struct DummyResolver;

#[async_trait]
impl SigningKeyResolver for DummyResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        Err(ServiceJwtError::KeyResolution("dummy".to_owned()))
    }
}

fn test_state() -> AppState {
    let tenant = TenantConfig {
        labeler_did: Did::parse("did:plc:synthlabeler000000000001").expect("did"),
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens::default(),
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::new(DenyAllAuthorizer::new()),
        Arc::new(SystemClock),
        ModerationStorage::InMemoryStub,
    ));
    AppState {
        host,
        key_resolver: Arc::new(DummyResolver),
        sequencer: None,
    }
}

#[test]
fn f2_typed_router_rejects_non_allowlisted_public_route() {
    let router = TypedRouter::new(test_state());
    let err = router
        .public(
            "/xrpc/tools.ozone.moderation.emitEvent",
            get(|| async { "nope" }),
        )
        .err()
        .expect("must reject non-allowlisted public route");
    assert!(matches!(err, ModError::Forbidden(_)));

    let router = TypedRouter::new(test_state());
    let err = router
        .public(
            "/xrpc/tools.ozone.safelink.queryEvents",
            get(|| async { "nope" }),
        )
        .err()
        .expect("safelink.queryEvents is authenticated in 0.10.9 and must not be public");
    assert!(matches!(err, ModError::Forbidden(_)));
}

#[test]
fn f2_registered_public_routes_match_exact_golden_allowlist() {
    let mut router = TypedRouter::new(test_state());
    router = register_core_routes(router).expect("core routes");
    router = register_aux_routes(router).expect("aux routes");

    let public_paths: BTreeSet<&str> = router
        .manifest()
        .iter()
        .filter(|r| r.class == RouteClass::Public)
        .map(|r| r.path.as_str())
        .collect();

    let expected: BTreeSet<&str> = PUBLIC_ROUTE_ALLOWLIST.iter().copied().collect();
    assert_eq!(public_paths, expected);
}

#[tokio::test]
async fn f2_unauthenticated_requests_rejected_on_protected_routes_and_allowed_on_health() {
    let app = build_router(test_state()).expect("router");

    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/xrpc/_health")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(health.status(), StatusCode::OK);

    for (method, path) in [
        ("POST", "/xrpc/com.atproto.moderation.createReport"),
        ("POST", "/xrpc/tools.ozone.moderation.emitEvent"),
        ("GET", "/xrpc/tools.ozone.moderation.queryStatuses"),
        ("GET", "/xrpc/tools.ozone.moderation.queryEvents"),
        ("POST", "/xrpc/tools.ozone.safelink.queryEvents"),
        ("GET", "/xrpc/tools.ozone.inbox.getUnreadCount"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "route {method} {path} must reject unauthenticated callers"
        );
    }
}
