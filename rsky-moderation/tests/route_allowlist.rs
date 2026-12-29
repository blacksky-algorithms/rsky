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
use rsky_moderation::http::typed_router::{RouteClass, TypedRouter};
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

#[expect(
    clippy::expect_used,
    reason = "test fixture builder for route allowlist tests"
)]
fn test_state() -> AppState {
    let tenant = TenantConfig {
        labeler_did: Did::parse("did:plc:synthlabeler000000000001").expect("did"),
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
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
fn typed_router_rejects_non_allowlisted_public_route() {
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

    let router = TypedRouter::new(test_state());
    let err = router
        .public("/internal/space/blob", get(|| async { "nope" }))
        .err()
        .expect("/internal/space/blob must not be registered as public");
    assert!(matches!(err, ModError::Forbidden(_)));

    for path in [
        "/xrpc/community.blacksky.moderation.getSpaceBlob",
        "/xrpc/community.blacksky.moderation.getSpaceVideo",
    ] {
        let router = TypedRouter::new(test_state());
        let err = router
            .public(path, get(|| async { "nope" }))
            .err()
            .expect("space media routes must not be registered as public");
        assert!(matches!(err, ModError::Forbidden(_)), "{path}");
    }
}

const GOLDEN_PUBLIC_ROUTES: &[&str] = &[
    "/xrpc/_health",
    "/xrpc/com.atproto.label.queryLabels",
    "/xrpc/com.atproto.label.subscribeLabels",
];

const GOLDEN_MANIFEST: &[(&str, RouteClass)] = &[
    ("/xrpc/_health", RouteClass::Public),
    ("/xrpc/com.atproto.label.queryLabels", RouteClass::Public),
    (
        "/xrpc/com.atproto.label.subscribeLabels",
        RouteClass::Public,
    ),
    (
        "/xrpc/com.atproto.moderation.createReport",
        RouteClass::ServiceAuth,
    ),
    (
        "/xrpc/tools.ozone.moderation.emitEvent",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.queryStatuses",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.queryEvents",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.getEvent",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.getRepo",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.getRepos",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.getRecord",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.getRecords",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.moderation.searchRepos",
        RouteClass::ModCommand,
    ),
    ("/xrpc/tools.ozone.server.getConfig", RouteClass::ModCommand),
    ("/xrpc/tools.ozone.team.listMembers", RouteClass::ModCommand),
    ("/xrpc/tools.ozone.team.addMember", RouteClass::ModCommand),
    (
        "/xrpc/tools.ozone.team.updateMember",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.team.deleteMember",
        RouteClass::ModCommand,
    ),
    ("/xrpc/app.bsky.actor.getProfiles", RouteClass::ModCommand),
    ("/xrpc/app.bsky.feed.getAuthorFeed", RouteClass::ModCommand),
    (
        "/xrpc/community.blacksky.moderation.getSpaceBlob",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/community.blacksky.moderation.getSpaceVideo",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.safelink.queryEvents",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.safelink.queryRules",
        RouteClass::ModCommand,
    ),
    ("/xrpc/tools.ozone.safelink.addRule", RouteClass::ModCommand),
    (
        "/xrpc/tools.ozone.safelink.updateRule",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.safelink.removeRule",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.inbox.getUnreadCount",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.inbox.listNotifications",
        RouteClass::ModCommand,
    ),
    ("/xrpc/tools.ozone.inbox.updateSeen", RouteClass::ModCommand),
    (
        "/xrpc/tools.ozone.communication.listTemplates",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.communication.createTemplate",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.communication.updateTemplate",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.communication.deleteTemplate",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.verification.listVerifications",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.verification.grantVerifications",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.verification.revokeVerifications",
        RouteClass::ModCommand,
    ),
    (
        "/xrpc/tools.ozone.setting.listOptions",
        RouteClass::ModCommand,
    ),
    ("/xrpc/tools.ozone.set.querySets", RouteClass::ModCommand),
];

#[test]
fn registered_public_routes_match_exact_golden_allowlist() {
    let mut router = TypedRouter::new(test_state());
    router = register_core_routes(router).expect("core routes");
    router = register_aux_routes(router).expect("aux routes");

    let public_paths: BTreeSet<&str> = router
        .manifest()
        .iter()
        .filter(|r| r.class == RouteClass::Public)
        .map(|r| r.path.as_str())
        .collect();
    let expected_public: BTreeSet<&str> = GOLDEN_PUBLIC_ROUTES.iter().copied().collect();
    assert_eq!(public_paths, expected_public);

    let class_name = |c: RouteClass| match c {
        RouteClass::Public => "public",
        RouteClass::ServiceAuth => "service_auth",
        RouteClass::ModCommand => "mod_command",
    };
    let actual_manifest: BTreeSet<(&str, &str)> = router
        .manifest()
        .iter()
        .map(|r| (r.path.as_str(), class_name(r.class)))
        .collect();
    let expected_manifest: BTreeSet<(&str, &str)> = GOLDEN_MANIFEST
        .iter()
        .map(|(path, class)| (*path, class_name(*class)))
        .collect();
    assert_eq!(GOLDEN_MANIFEST.len(), 39);
    assert_eq!(actual_manifest, expected_manifest);
}

#[tokio::test]
async fn unauthenticated_requests_rejected_on_protected_routes_and_allowed_on_health() {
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

    let protected: &[(&str, &str)] = &[
        ("POST", "/xrpc/com.atproto.moderation.createReport"),
        ("POST", "/xrpc/tools.ozone.moderation.emitEvent"),
        ("GET", "/xrpc/tools.ozone.moderation.queryStatuses"),
        ("GET", "/xrpc/tools.ozone.moderation.queryEvents"),
        ("GET", "/xrpc/tools.ozone.moderation.getEvent?id=1"),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRepo?did=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRepos?dids=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRecord?uri=at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRecords?uris=at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
        ),
        ("GET", "/xrpc/tools.ozone.moderation.searchRepos"),
        ("GET", "/xrpc/tools.ozone.server.getConfig"),
        ("GET", "/xrpc/tools.ozone.team.listMembers"),
        ("POST", "/xrpc/tools.ozone.team.addMember"),
        ("POST", "/xrpc/tools.ozone.team.updateMember"),
        ("POST", "/xrpc/tools.ozone.team.deleteMember"),
        (
            "GET",
            "/xrpc/app.bsky.actor.getProfiles?actors=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        ),
        (
            "GET",
            "/xrpc/app.bsky.feed.getAuthorFeed?actor=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        ),
        ("GET", SPACE_BLOB_URI),
        ("POST", "/xrpc/tools.ozone.safelink.queryEvents"),
        ("POST", "/xrpc/tools.ozone.safelink.queryRules"),
        ("POST", "/xrpc/tools.ozone.safelink.addRule"),
        ("POST", "/xrpc/tools.ozone.safelink.updateRule"),
        ("POST", "/xrpc/tools.ozone.safelink.removeRule"),
        ("GET", "/xrpc/tools.ozone.inbox.getUnreadCount"),
        ("GET", "/xrpc/tools.ozone.inbox.listNotifications"),
        ("POST", "/xrpc/tools.ozone.inbox.updateSeen"),
        ("GET", "/xrpc/tools.ozone.communication.listTemplates"),
        ("POST", "/xrpc/tools.ozone.communication.createTemplate"),
        ("POST", "/xrpc/tools.ozone.communication.updateTemplate"),
        ("POST", "/xrpc/tools.ozone.communication.deleteTemplate"),
        ("GET", "/xrpc/tools.ozone.verification.listVerifications"),
        ("POST", "/xrpc/tools.ozone.verification.grantVerifications"),
        ("POST", "/xrpc/tools.ozone.verification.revokeVerifications"),
        ("GET", "/xrpc/tools.ozone.setting.listOptions"),
        ("GET", "/xrpc/tools.ozone.set.querySets"),
    ];
    assert_eq!(protected.len(), 35);

    for (method, path) in protected {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(*method)
                    .uri(*path)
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

#[tokio::test]
async fn legacy_basic_admin_is_rejected_on_space_media_routes() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let tenant = TenantConfig {
        labeler_did: Did::parse("did:plc:synthlabeler000000000001").expect("did"),
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens {
            moderator_app_token: None,
            peer_moderator_token: None,
            legacy_basic_admin_password: Some("admin-secret".to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::new(DenyAllAuthorizer::new()),
        Arc::new(SystemClock),
        ModerationStorage::InMemoryStub,
    ));
    let basic = format!("Basic {}", STANDARD.encode("admin:admin-secret"));
    for uri in [
        SPACE_BLOB_URI.to_owned(),
        SPACE_BLOB_URI.replace("getSpaceBlob", "getSpaceVideo"),
    ] {
        let app = build_router(AppState {
            host: Arc::clone(&host),
            key_resolver: Arc::new(DummyResolver),
            sequencer: None,
        })
        .expect("router");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(&uri)
                    .header("authorization", &basic)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

const CORS_ORIGIN: &str = "https://ozone.example.test";
const SPACE_BLOB_URI: &str = "/xrpc/community.blacksky.moderation.getSpaceBlob?subjectUri=at:space/did:plc:auth00000000000000000001/community/did:plc:author000000000000000001/app.bsky.feed.post/1&cid=bafkreitest";

#[expect(clippy::expect_used, reason = "test HTTP preflight helper")]
async fn send_preflight(uri: &str, method: &str, headers: &str) -> axum::response::Response {
    build_router(test_state())
        .expect("router")
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri(uri)
                .header("origin", CORS_ORIGIN)
                .header("access-control-request-method", method)
                .header("access-control-request-headers", headers)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp")
}

#[expect(clippy::expect_used, reason = "test HTTP cross-origin helper")]
async fn send_cross_origin(method: &str, uri: &str) -> axum::response::Response {
    build_router(test_state())
        .expect("router")
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("origin", CORS_ORIGIN)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp")
}

fn header<'a>(resp: &'a axum::response::Response, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

#[tokio::test]
async fn cors_preflight_succeeds_on_every_xrpc_route_class_without_auth() {
    let requested = "authorization,content-type,atproto-proxy,atproto-accept-labelers,x-mod-service-token,x-moderator-did";
    for (uri, method, headers) in [
        (
            "/xrpc/tools.ozone.moderation.emitEvent",
            "POST",
            "authorization,content-type",
        ),
        (
            "/xrpc/com.atproto.label.queryLabels",
            "POST",
            "authorization,content-type",
        ),
        ("/xrpc/tools.ozone.moderation.emitEvent", "POST", requested),
        (
            "/xrpc/com.atproto.moderation.createReport",
            "POST",
            requested,
        ),
        ("/xrpc/tools.ozone.set.querySets", "GET", requested),
        (SPACE_BLOB_URI, "GET", requested),
    ] {
        let resp = send_preflight(uri, method, headers).await;
        assert!(
            matches!(resp.status(), StatusCode::OK | StatusCode::NO_CONTENT),
            "preflight {uri} returned {}",
            resp.status()
        );
        assert_eq!(header(&resp, "access-control-allow-origin"), Some("*"));
        assert_eq!(header(&resp, "access-control-max-age"), Some("86400"));
        assert_eq!(header(&resp, "access-control-allow-credentials"), None);
        assert!(
            header(&resp, "access-control-allow-methods")
                .is_some_and(|allowed| allowed.split(',').any(|m| m.trim() == method)),
            "preflight {uri} must allow {method}"
        );
        assert_eq!(header(&resp, "access-control-allow-headers"), Some(headers));
    }
}

#[tokio::test]
async fn cors_headers_present_on_xrpc_responses_including_auth_errors() {
    let health = send_cross_origin("GET", "/xrpc/_health").await;
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(header(&health, "access-control-allow-origin"), Some("*"));

    assert_eq!(header(&health, "access-control-allow-credentials"), None);

    let denied = send_cross_origin("GET", "/xrpc/tools.ozone.moderation.queryStatuses").await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header(&denied, "access-control-allow-origin"), Some("*"));
    assert_eq!(header(&denied, "access-control-allow-credentials"), None);

    let blob_denied = send_cross_origin("GET", SPACE_BLOB_URI).await;
    assert_eq!(blob_denied.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        header(&blob_denied, "access-control-allow-origin"),
        Some("*")
    );
    assert_eq!(
        header(&blob_denied, "access-control-allow-credentials"),
        None
    );
}

#[tokio::test]
async fn cors_is_excluded_from_internal_routes() {
    let internal_router = TypedRouter::new(test_state())
        .mod_command_with_lxm(
            "/internal/probe",
            "tools.ozone.moderation.getRecord",
            get(|| async { "ok" }),
        )
        .expect("internal probe")
        .into_axum_router();
    let responses = [
        internal_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/internal/probe")
                    .header("origin", CORS_ORIGIN)
                    .header("access-control-request-method", "GET")
                    .header("access-control-request-headers", "authorization")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp"),
        internal_router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/probe")
                    .header("origin", CORS_ORIGIN)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp"),
    ];
    for resp in responses {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        for name in [
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-allow-headers",
            "access-control-allow-methods",
            "access-control-max-age",
        ] {
            assert_eq!(header(&resp, name), None, "{name} leaked on /internal");
        }
    }

    let unknown = send_cross_origin("GET", "/internal/unregistered").await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    for name in [
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-headers",
        "access-control-allow-methods",
        "access-control-max-age",
    ] {
        assert_eq!(
            header(&unknown, name),
            None,
            "{name} leaked on /internal/unregistered"
        );
    }
}

#[tokio::test]
async fn unregistered_xrpc_returns_501_with_cors_and_preflight_succeeds() {
    use http_body_util::BodyExt as _;

    let path = "/xrpc/tools.ozone.queue.listQueues";
    let preflight = send_preflight(path, "GET", "authorization").await;
    assert!(
        matches!(preflight.status(), StatusCode::OK | StatusCode::NO_CONTENT),
        "preflight {path} returned {}",
        preflight.status()
    );
    assert_eq!(header(&preflight, "access-control-allow-origin"), Some("*"));
    assert_eq!(header(&preflight, "access-control-max-age"), Some("86400"));
    assert_eq!(header(&preflight, "access-control-allow-credentials"), None);

    let unauth = send_cross_origin("GET", path).await;
    assert_eq!(unauth.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(header(&unauth, "access-control-allow-origin"), Some("*"));
    assert_eq!(header(&unauth, "access-control-allow-credentials"), None);
    let body_bytes = unauth.into_body().collect().await.expect("body").to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(json["error"], "MethodNotImplemented");

    let sk = rsky_common::sign::secret_key_from_hex(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    )
    .expect("sk");
    let jwt = rsky_oauth::service_jwt::create_service_jwt(
        &rsky_oauth::service_jwt::ServiceJwtPayload {
            iss: "did:plc:synthmod0000000000000001".to_owned(),
            aud: "did:plc:synthlabeler000000000001".to_owned(),
            exp: 1_900_000_600,
            iat: Some(1_900_000_000),
            lxm: Some("tools.ozone.queue.listQueues".to_owned()),
            jti: Some("jti-unregistered".to_owned()),
        },
        rsky_crypto::constants::SECP256K1_JWT_ALG,
        |msg| {
            rsky_common::sign::sign_sha256_bytes(msg, &sk)
                .map(|sig| sig.to_vec())
                .map_err(|_| ServiceJwtError::BadJwtSignature)
        },
    )
    .expect("jwt");
    let authed = build_router(test_state())
        .expect("router")
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .header("origin", CORS_ORIGIN)
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(authed.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(header(&authed, "access-control-allow-origin"), Some("*"));
    let body_bytes = authed.into_body().collect().await.expect("body").to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(json["error"], "MethodNotImplemented");
}

#[tokio::test]
async fn verify_xrpc_routes_take_precedence_over_fallback() {
    let health = send_cross_origin("GET", "/xrpc/_health").await;
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(header(&health, "access-control-allow-origin"), Some("*"));

    let emit = send_cross_origin("POST", "/xrpc/tools.ozone.moderation.emitEvent").await;
    assert_eq!(emit.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header(&emit, "access-control-allow-origin"), Some("*"));
}

#[test]
fn mod_command_registration_requires_a_bound_lxm() {
    let handler = || get(|| async { "nope" });
    for path in ["/internal/foo", "/xrpc/", "/xrpc/ ", "/xrpc", ""] {
        let err = TypedRouter::new(test_state())
            .mod_command(path, handler())
            .err()
            .expect("mod_command must reject a path without an NSID");
        assert!(matches!(err, ModError::InvalidRequest(_)), "path {path:?}");
    }
    for lxm in ["", "  ", "not-an-nsid", "tools.ozone"] {
        let err = TypedRouter::new(test_state())
            .mod_command_with_lxm("/internal/foo", lxm, handler())
            .err()
            .expect("mod_command_with_lxm must reject an invalid lxm NSID");
        assert!(matches!(err, ModError::InvalidRequest(_)), "lxm {lxm:?}");

        let err = TypedRouter::new(test_state())
            .service_auth("/xrpc/tools.ozone.moderation.emitEvent", lxm, handler())
            .err()
            .expect("service_auth must reject an invalid lxm NSID");
        assert!(matches!(err, ModError::InvalidRequest(_)), "lxm {lxm:?}");
    }

    let err = TypedRouter::new(test_state())
        .mod_command_with_lxm(
            "/xrpc/tools.ozone.moderation.emitEvent",
            "tools.ozone.moderation.getRecord",
            handler(),
        )
        .err()
        .expect("mod_command_with_lxm must reject /xrpc/ paths");
    assert!(matches!(err, ModError::InvalidRequest(_)));

    let router = TypedRouter::new(test_state())
        .mod_command_with_lxm(
            "/internal/foo",
            "tools.ozone.moderation.getRecord",
            handler(),
        )
        .expect("explicit lxm is accepted");
    assert_eq!(router.manifest().len(), 1);
    assert_eq!(router.manifest()[0].class, RouteClass::ModCommand);
}

#[tokio::test]
async fn batch_lookup_rejects_over_cap_before_authorizer_invocation() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use http_body_util::BodyExt as _;

    let deny = Arc::new(DenyAllAuthorizer::new());
    let tenant = TenantConfig {
        labeler_did: Did::parse("did:plc:synthlabeler000000000001").expect("did"),
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens {
            moderator_app_token: None,
            peer_moderator_token: None,
            legacy_basic_admin_password: Some("admin-secret".to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::clone(&deny) as Arc<dyn rsky_moderation::authz::ModerationAuthorizer>,
        Arc::new(SystemClock),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(DummyResolver),
        sequencer: None,
    })
    .expect("router");
    let basic = format!("Basic {}", STANDARD.encode("admin:admin-secret"));

    let dids_query = (0..101)
        .map(|i| format!("dids=did:plc:batch{i:020}"))
        .collect::<Vec<_>>()
        .join("&");
    let resp_repos = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/tools.ozone.moderation.getRepos?{dids_query}"
                ))
                .header("authorization", &basic)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_repos.status(), StatusCode::BAD_REQUEST);
    let body = resp_repos
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"], "InvalidRequest");
    assert_eq!(
        deny.call_count(),
        0,
        "getRepos must reject >100 dids before invoking authorizer"
    );

    let uris_query = (0..101)
        .map(|i| format!("uris=at://did:plc:batch{i:020}/app.bsky.feed.post/1"))
        .collect::<Vec<_>>()
        .join("&");
    let resp_records = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/tools.ozone.moderation.getRecords?{uris_query}"
                ))
                .header("authorization", &basic)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_records.status(), StatusCode::BAD_REQUEST);
    let body = resp_records
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"], "InvalidRequest");
    assert_eq!(
        deny.call_count(),
        0,
        "getRecords must reject >100 uris before invoking authorizer"
    );
}
