#![cfg(feature = "http")]

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
use rsky_crypto::constants::SECP256K1_JWT_ALG;
use rsky_crypto::did::format_did_key;
use rsky_moderation::authz::deny_all::DenyAllAuthorizer;
use rsky_moderation::authz::ozone_member::{
    MemberRecord, OzoneMemberAuthorizer, ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE, ROLE_VERIFIER,
};
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::FakeClock;
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::auth_extract::{
    extract_mod_command_caller, HEADER_MODERATOR_DID, HEADER_MOD_SERVICE_TOKEN, HEADER_PEER_MOD_DID,
};
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::{
    ActionKind, AuthzDecision, Did, GrantSpec, ModError, ModSubject, ReadDecision, SpaceReadFilter,
    VerifiedCaller,
};
use rsky_oauth::service_jwt::{
    create_service_jwt, ServiceJwtError, ServiceJwtPayload, SigningKeyResolver,
};
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;

const LABELER_DID: &str = "did:plc:synthlabeler000000000001";
const REPORTER_DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const MOD_DID: &str = "did:plc:moduser11111111111111111";
const MOD_APP_TOKEN: &str = "moderator-app-test-secret-token";
const PEER_TOKEN: &str = "peer-moderator-test-secret-token";
const ADMIN_PASS: &str = "legacy-admin-secret-pass";
const TEST_SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

struct StaticKeyResolver {
    did_key: String,
    calls: std::sync::atomic::AtomicUsize,
}

impl StaticKeyResolver {
    fn new(did_key: String) -> Self {
        Self {
            did_key,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl SigningKeyResolver for StaticKeyResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.did_key.clone())
    }
}

struct AllowEverythingAuthorizer;

#[async_trait]
impl ModerationAuthorizer for AllowEverythingAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        Ok(AuthzDecision::Allow(GrantSpec::default()))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: true,
            space_access: SpaceReadFilter::Allow {
                allowed_authority_types: vec![(
                    Did::parse(LABELER_DID)?,
                    "app.bsky.feed.post".to_owned(),
                )],
                allowed_space_uris: vec![
                    "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1".to_owned(),
                ],
            },
        })
    }
}

#[expect(clippy::expect_used, reason = "test fixture tenant builder")]
fn test_tenant() -> TenantConfig {
    TenantConfig {
        labeler_did: Did::parse(LABELER_DID).expect("valid did"),
        public_url: "https://mod.example.test".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: Some(TEST_SK_HEX.to_owned()),
        service_tokens: ServiceTokens {
            moderator_app_token: Some(MOD_APP_TOKEN.to_owned()),
            peer_moderator_token: Some(PEER_TOKEN.to_owned()),
            legacy_basic_admin_password: Some(ADMIN_PASS.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    }
}

#[expect(clippy::expect_used, reason = "test fixture key helper")]
fn test_did_key() -> String {
    let sk = secret_key_from_hex(TEST_SK_HEX).expect("sk");
    let pk = public_key_from_secret(&sk);
    format_did_key(
        SECP256K1_JWT_ALG.to_owned(),
        pk.serialize_uncompressed().to_vec(),
    )
    .expect("did:key")
}

#[expect(clippy::expect_used, reason = "test fixture JWT signer")]
fn make_jwt_with(iss: &str, aud: &str, lxm: Option<&str>, exp: i64, sk_hex: &str) -> String {
    let sk = secret_key_from_hex(sk_hex).expect("sk");
    let payload = ServiceJwtPayload {
        iss: iss.to_owned(),
        aud: aud.to_owned(),
        exp,
        iat: Some(1_800_000_000),
        lxm: lxm.map(ToOwned::to_owned),
        jti: Some("test-jti".to_owned()),
    };
    create_service_jwt(&payload, SECP256K1_JWT_ALG, |msg| {
        rsky_common::sign::sign_sha256_bytes(msg, &sk)
            .map(|sig| sig.to_vec())
            .map_err(|_| ServiceJwtError::BadJwtSignature)
    })
    .expect("jwt")
}

fn make_jwt(iss: &str, aud: &str, lxm: &str) -> String {
    make_jwt_with(iss, aud, Some(lxm), 1_800_000_600, TEST_SK_HEX)
}

#[expect(clippy::expect_used, reason = "test fixture clock helper")]
fn test_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(
        Utc.timestamp_opt(1_800_000_050, 0).single().expect("ts"),
    ))
}

#[tokio::test]
async fn deny_all_ablation_blocks_all_protected_routes_with_403_and_invocation_count() {
    let deny = Arc::new(DenyAllAuthorizer::new());
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        deny.clone(),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");

    // 1. ServiceAuth createReport
    let jwt = make_jwt(
        REPORTER_DID,
        LABELER_DID,
        "com.atproto.moderation.createReport",
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.moderation.createReport")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {jwt}"))
        .body(Body::from(
            json!({
                "reasonType": "com.atproto.moderation.defs#reasonSpam",
                "subject": {
                    "$type": "com.atproto.admin.defs#repoRef",
                    "did": REPORTER_DID
                }
            })
            .to_string(),
        ))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(deny.call_count() >= 1);

    let emit_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventAcknowledge" },
        "subject": {
            "$type": "com.atproto.admin.defs#repoRef",
            "did": REPORTER_DID
        },
        "createdBy": MOD_DID
    })
    .to_string();

    // 2. All 34 ModCommand routes via DelegatedService ModeratorApp headers.
    let mod_routes: &[(&str, &str, Option<&str>)] = &[
        ("POST", "/xrpc/tools.ozone.moderation.emitEvent", Some(&emit_body)),
        ("GET", "/xrpc/tools.ozone.moderation.queryStatuses", None),
        ("GET", "/xrpc/tools.ozone.moderation.queryEvents", None),
        ("GET", "/xrpc/tools.ozone.moderation.getEvent?id=1", None),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRepo?did=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            None,
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRepos?dids=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            None,
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRecord?uri=at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
            None,
        ),
        (
            "GET",
            "/xrpc/tools.ozone.moderation.getRecords?uris=at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
            None,
        ),
        ("GET", "/xrpc/tools.ozone.moderation.searchRepos", None),
        ("GET", "/xrpc/tools.ozone.server.getConfig", None),
        ("GET", "/xrpc/tools.ozone.team.listMembers", None),
        ("POST", "/xrpc/tools.ozone.team.addMember", Some("{}")),
        ("POST", "/xrpc/tools.ozone.team.updateMember", Some("{}")),
        ("POST", "/xrpc/tools.ozone.team.deleteMember", Some("{}")),
        (
            "GET",
            "/xrpc/app.bsky.actor.getProfiles?actors=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            None,
        ),
        (
            "GET",
            "/xrpc/app.bsky.feed.getAuthorFeed?actor=did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            None,
        ),
        ("GET", SPACE_BLOB_URI, None),
        ("POST", "/xrpc/tools.ozone.safelink.queryEvents", Some("{}")),
        ("POST", "/xrpc/tools.ozone.safelink.queryRules", Some("{}")),
        ("POST", "/xrpc/tools.ozone.safelink.addRule", Some("{}")),
        ("POST", "/xrpc/tools.ozone.safelink.updateRule", Some("{}")),
        ("POST", "/xrpc/tools.ozone.safelink.removeRule", Some("{}")),
        ("GET", "/xrpc/tools.ozone.inbox.getUnreadCount", None),
        ("GET", "/xrpc/tools.ozone.inbox.listNotifications", None),
        ("POST", "/xrpc/tools.ozone.inbox.updateSeen", Some("{}")),
        ("GET", "/xrpc/tools.ozone.communication.listTemplates", None),
        ("POST", "/xrpc/tools.ozone.communication.createTemplate", Some("{}")),
        ("POST", "/xrpc/tools.ozone.communication.updateTemplate", Some("{}")),
        ("POST", "/xrpc/tools.ozone.communication.deleteTemplate", Some("{}")),
        ("GET", "/xrpc/tools.ozone.verification.listVerifications", None),
        ("POST", "/xrpc/tools.ozone.verification.grantVerifications", Some("{}")),
        ("POST", "/xrpc/tools.ozone.verification.revokeVerifications", Some("{}")),
        ("GET", "/xrpc/tools.ozone.setting.listOptions", None),
        ("GET", "/xrpc/tools.ozone.set.querySets", None),
    ];
    assert_eq!(mod_routes.len(), 34);

    for (method, uri, body_opt) in mod_routes {
        let before = deny.call_count();
        let mut builder = Request::builder()
            .method(*method)
            .uri(*uri)
            .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
            .header(HEADER_MODERATOR_DID, MOD_DID);
        let req = if let Some(b) = body_opt {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::from((*b).to_owned())).expect("req")
        } else {
            builder.body(Body::empty()).expect("req")
        };
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "route {method} {uri} must return 403 under DenyAllAuthorizer"
        );
        assert!(
            deny.call_count() > before,
            "route {method} {uri} must invoke authorizer"
        );
    }
}

#[tokio::test]
async fn legacy_basic_admin_is_hard_blocked_from_spaces_even_under_allow_all() {
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        Arc::new(AllowEverythingAuthorizer),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));

    // ReadScope forces SpaceReadFilter::None for LegacyBasicAdmin
    let scope = host
        .authorize_read(&VerifiedCaller::LegacyBasicAdmin, ActionKind::QueryStatuses)
        .await
        .expect("public read allowed");
    assert!(scope.can_read_public());
    assert_eq!(*scope.space_access(), SpaceReadFilter::None);

    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");

    let basic = STANDARD.encode(format!("admin:{ADMIN_PASS}"));

    // Space emitEvent via LegacyBasicAdmin -> 403
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/tools.ozone.moderation.emitEvent")
        .header("content-type", "application/json")
        .header("authorization", format!("Basic {basic}"))
        .body(Body::from(
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventAcknowledge" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
                },
                "createdBy": MOD_DID
            })
            .to_string(),
        ))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Space getEvent (negative id) via LegacyBasicAdmin -> 403
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.moderation.getEvent?id=-1")
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn edge_authn_rejects_bad_aud_bearer_service_token_and_missing_did_headers() {
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        Arc::new(AllowEverythingAuthorizer),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");

    // 1. Wrong jwt.aud -> 401
    let bad_aud_jwt = make_jwt(
        REPORTER_DID,
        "did:plc:wronglabeler1111111111111",
        "com.atproto.moderation.createReport",
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.moderation.createReport")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bad_aud_jwt}"))
        .body(Body::from("{}"))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. X-Mod-Service-Token sent inside Authorization: Bearer -> 401
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.moderation.queryStatuses")
        .header("authorization", format!("Bearer {MOD_APP_TOKEN}"))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Missing X-Moderator-Did with ModeratorApp token -> 401
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.moderation.queryStatuses")
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Malformed X-Peer-Mod-Did with AppViewPeerMod token -> 401
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.moderation.queryStatuses")
        .header(HEADER_MOD_SERVICE_TOKEN, PEER_TOKEN)
        .header(HEADER_PEER_MOD_DID, "not-a-did")
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn get_records_space_ban_empty_secrets_debug_redaction_and_aud_precheck() {
    let resolver = Arc::new(StaticKeyResolver::new(test_did_key()));
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        Arc::new(AllowEverythingAuthorizer),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: resolver.clone(),
        sequencer: None,
    })
    .expect("router");

    // P0-1: LegacyBasicAdmin calling getRecords with a space URI MUST get 403
    let basic = STANDARD.encode(format!("admin:{ADMIN_PASS}"));
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.moderation.getRecords?uris=at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c")
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // P1-1: AtUri::parse rejects at:space/... URIs
    assert!(rsky_moderation_core::AtUri::parse(
        "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c"
    )
    .is_err());

    // P1-3a: Basic auth with non-'admin' username rejected with 401
    let bad_user_basic = STANDARD.encode(format!("notadmin:{ADMIN_PASS}"));
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.server.getConfig")
        .header("authorization", format!("Basic {bad_user_basic}"))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // P1-6: Wrong jwt.aud rejects with 401 BEFORE calling SigningKeyResolver
    let bad_aud_jwt = make_jwt(
        REPORTER_DID,
        "did:plc:wronglabeler1111111111111",
        "com.atproto.moderation.createReport",
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.moderation.createReport")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bad_aud_jwt}"))
        .body(Body::from("{}"))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resolver.call_count(),
        0,
        "wrong jwt.aud must fail before DID/key resolution"
    );

    // P1-3b: Empty configured secrets MUST NOT authenticate empty headers
    let mut empty_tenant = test_tenant();
    empty_tenant.service_tokens = ServiceTokens {
        moderator_app_token: Some(String::new()),
        peer_moderator_token: Some(String::new()),
        legacy_basic_admin_password: Some(String::new()),
    };
    let empty_host = Arc::new(OzoneHost::new(
        empty_tenant,
        Arc::new(AllowEverythingAuthorizer),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let empty_app = build_router(AppState {
        host: empty_host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");

    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.server.getConfig")
        .header(HEADER_MOD_SERVICE_TOKEN, "")
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = empty_app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let empty_basic = STANDARD.encode("admin:");
    let req = Request::builder()
        .method("GET")
        .uri("/xrpc/tools.ozone.server.getConfig")
        .header("authorization", format!("Basic {empty_basic}"))
        .body(Body::empty())
        .expect("req");
    let resp = empty_app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // P1-4: Debug output redacts all secrets
    let dbg_tenant = format!("{:?}", test_tenant());
    assert!(!dbg_tenant.contains(MOD_APP_TOKEN));
    assert!(!dbg_tenant.contains(PEER_TOKEN));
    assert!(!dbg_tenant.contains(ADMIN_PASS));
    assert!(!dbg_tenant.contains(TEST_SK_HEX));
}

struct DenySecondSubjectAuthorizer {
    denied_uri: String,
    seen: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl ModerationAuthorizer for DenySecondSubjectAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(ModSubject::PublicRecord { uri, .. }) = subject {
            if uri.as_str() == self.denied_uri {
                return Ok(AuthzDecision::Deny(
                    rsky_moderation_core::DenyReason::PolicyDenied("denied second".to_owned()),
                ));
            }
        }
        Ok(AuthzDecision::Allow(GrantSpec::default()))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: true,
            space_access: SpaceReadFilter::None,
        })
    }
}

#[tokio::test]
async fn batch_get_records_authorizes_every_subject() {
    let allowed_uri = "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2a";
    let denied_uri = "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2b";
    let authz = Arc::new(DenySecondSubjectAuthorizer {
        denied_uri: denied_uri.to_owned(),
        seen: std::sync::atomic::AtomicUsize::new(0),
    });
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        authz.clone(),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.moderation.getRecords?uris={allowed_uri}&uris={denied_uri}"
        ))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        authz.seen.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "authorizer must be invoked for every subject in getRecords"
    );
}

struct DenyCrossActorInboxAuthorizer {
    saw_inbox_read_other: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl ModerationAuthorizer for DenyCrossActorInboxAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        action: ActionKind,
        _subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        if action == ActionKind::InboxReadOther {
            self.saw_inbox_read_other
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(AuthzDecision::Deny(
                rsky_moderation_core::DenyReason::PolicyDenied(
                    "cross-actor inbox denied".to_owned(),
                ),
            ));
        }
        let actor_did = match caller {
            VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did.clone()),
            VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
            _ => None,
        };
        Ok(AuthzDecision::Allow(GrantSpec {
            actor_did,
            allowed_label_vals: None,
        }))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: true,
            space_access: SpaceReadFilter::None,
        })
    }
}

#[tokio::test]
async fn cross_actor_inbox_read_gated_by_authorizer() {
    let authz = Arc::new(DenyCrossActorInboxAuthorizer {
        saw_inbox_read_other: std::sync::atomic::AtomicBool::new(false),
    });
    let host = Arc::new(OzoneHost::new(
        test_tenant(),
        authz.clone(),
        test_clock(),
        ModerationStorage::InMemoryStub,
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    })
    .expect("router");
    let other_did = "did:plc:otheruser1111111111111111";
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.inbox.getUnreadCount?did={other_did}"
        ))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        authz
            .saw_inbox_read_other
            .load(std::sync::atomic::Ordering::SeqCst),
        "cross-actor inbox read must invoke ModerationAuthorizer with ActionKind::InboxReadOther"
    );

    let authz2 = Arc::new(DenyCrossActorInboxAuthorizer {
        saw_inbox_read_other: std::sync::atomic::AtomicBool::new(false),
    });
    let app2 = build_router(state_with(authz2.clone())).expect("router");
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.inbox.listNotifications?did={other_did}"
        ))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app2.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(authz2
        .saw_inbox_read_other
        .load(std::sync::atomic::Ordering::SeqCst));

    // updateSeen ignores body.did and always scopes to caller actor_did.
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/tools.ozone.inbox.updateSeen")
        .header("content-type", "application/json")
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::from(
            json!({ "did": other_did, "sections": ["reports"] }).to_string(),
        ))
        .expect("req");
    let resp = app2.oneshot(req).await.expect("resp");
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn verifier_denied_cross_actor_inbox_read_while_triage_and_above_allowed() {
    let verifier_did = "did:plc:verifieruser1111111111111";
    let triage_did = "did:plc:triageuser111111111111111";
    let mod_did = "did:plc:moduser222222222222222222";
    let admin_did = "did:plc:adminuser1111111111111111";
    let other_did = "did:plc:otheruser1111111111111111";

    let authz = Arc::new(OzoneMemberAuthorizer::with_members([
        (
            Did::parse(verifier_did).expect("did"),
            MemberRecord {
                role: ROLE_VERIFIER.to_owned(),
                disabled: false,
            },
        ),
        (
            Did::parse(triage_did).expect("did"),
            MemberRecord {
                role: ROLE_TRIAGE.to_owned(),
                disabled: false,
            },
        ),
        (
            Did::parse(mod_did).expect("did"),
            MemberRecord {
                role: ROLE_MODERATOR.to_owned(),
                disabled: false,
            },
        ),
        (
            Did::parse(admin_did).expect("did"),
            MemberRecord {
                role: ROLE_ADMIN.to_owned(),
                disabled: false,
            },
        ),
    ]));
    let app = build_router(state_with(authz)).expect("router");

    let endpoints = [
        (
            "tools.ozone.inbox.getUnreadCount",
            format!("/xrpc/tools.ozone.inbox.getUnreadCount?did={other_did}"),
        ),
        (
            "tools.ozone.inbox.listNotifications",
            format!("/xrpc/tools.ozone.inbox.listNotifications?did={other_did}"),
        ),
    ];

    for (lxm, uri) in &endpoints {
        let jwt = make_jwt(verifier_did, LABELER_DID, lxm);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri.as_str())
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "roleVerifier must be denied cross-DID {lxm}"
        );

        for allowed_did in [triage_did, mod_did, admin_did] {
            let jwt = make_jwt(allowed_did, LABELER_DID, lxm);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri.as_str())
                        .header("authorization", format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("resp");
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{allowed_did} must pass authz for cross-DID {lxm} (reaches InMemoryStub)"
            );
        }
    }

    // roleVerifier can still read its own inbox.
    for (lxm, uri) in [
        (
            "tools.ozone.inbox.getUnreadCount",
            "/xrpc/tools.ozone.inbox.getUnreadCount",
        ),
        (
            "tools.ozone.inbox.listNotifications",
            "/xrpc/tools.ozone.inbox.listNotifications",
        ),
    ] {
        let jwt = make_jwt(verifier_did, LABELER_DID, lxm);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "roleVerifier must still be allowed to read own {lxm}"
        );
    }
}

const SPACE_BLOB_URI: &str = "/xrpc/community.blacksky.moderation.getSpaceBlob?subjectUri=at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c&cid=bafkreitest";

fn state_with(authorizer: Arc<dyn ModerationAuthorizer>) -> AppState {
    AppState {
        host: Arc::new(OzoneHost::new(
            test_tenant(),
            authorizer,
            test_clock(),
            ModerationStorage::InMemoryStub,
        )),
        key_resolver: Arc::new(StaticKeyResolver::new(test_did_key())),
        sequencer: None,
    }
}

#[expect(clippy::expect_used, reason = "test HTTP request helper")]
async fn space_media_status(method: &str, headers: &[(&str, &str)]) -> (StatusCode, usize) {
    let deny = Arc::new(DenyAllAuthorizer::new());
    let app = build_router(state_with(deny.clone())).expect("router");
    let uri = SPACE_BLOB_URI.replace("getSpaceBlob", method);
    let mut req = Request::builder().method("GET").uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = app
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    (resp.status(), deny.call_count())
}

#[tokio::test]
async fn space_media_bearer_is_bound_to_its_own_lxm() {
    for (method, sibling) in [
        ("getSpaceBlob", "getSpaceVideo"),
        ("getSpaceVideo", "getSpaceBlob"),
    ] {
        for wrong_lxm in [
            "com.atproto.moderation.createReport".to_owned(),
            "tools.ozone.moderation.getRecord".to_owned(),
            format!("tools.ozone.moderation.{method}"),
            format!("community.blacksky.moderation.{sibling}"),
        ] {
            let wrong = format!("Bearer {}", make_jwt(MOD_DID, LABELER_DID, &wrong_lxm));
            assert_eq!(
                space_media_status(method, &[("authorization", &wrong)]).await,
                (StatusCode::UNAUTHORIZED, 0),
                "a JWT minted for {wrong_lxm} must fail {method} before authorization"
            );
        }

        let right = format!(
            "Bearer {}",
            make_jwt(
                MOD_DID,
                LABELER_DID,
                &format!("community.blacksky.moderation.{method}"),
            )
        );
        let (status, authz_calls) = space_media_status(method, &[("authorization", &right)]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(authz_calls >= 1, "{method} JWT must reach the authorizer");

        let (status, authz_calls) = space_media_status(
            method,
            &[
                (HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN),
                (HEADER_MODERATOR_DID, MOD_DID),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            authz_calls >= 1,
            "delegated caller must reach the authorizer for {method}"
        );
    }
}

#[tokio::test]
async fn empty_expected_lxm_fails_closed_for_bearer_but_not_delegated_callers() {
    let state = state_with(Arc::new(AllowEverythingAuthorizer));
    let jwt = make_jwt(MOD_DID, LABELER_DID, "tools.ozone.moderation.getRecord");
    let mut bearer = axum::http::HeaderMap::new();
    bearer.insert(
        "authorization",
        format!("Bearer {jwt}").parse().expect("header"),
    );
    for lxm in ["", "  "] {
        let err = extract_mod_command_caller(&state, &bearer, lxm)
            .await
            .expect_err("empty lxm must fail closed");
        assert!(matches!(err, ModError::AuthRequired(ref m) if m == "missing expected lxm"));
    }
    assert!(
        extract_mod_command_caller(&state, &bearer, "tools.ozone.moderation.getRecord")
            .await
            .is_ok()
    );

    let mut delegated = axum::http::HeaderMap::new();
    delegated.insert(
        HEADER_MOD_SERVICE_TOKEN,
        MOD_APP_TOKEN.parse().expect("header"),
    );
    delegated.insert(HEADER_MODERATOR_DID, MOD_DID.parse().expect("header"));
    assert!(matches!(
        extract_mod_command_caller(&state, &delegated, "").await,
        Ok(VerifiedCaller::DelegatedService { .. })
    ));
}

struct PerSubjectGrantAuthorizer {
    grants: Vec<(String, GrantSpec)>,
}

#[async_trait]
impl ModerationAuthorizer for PerSubjectGrantAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        let Some(ModSubject::PublicRecord { uri, .. }) = subject else {
            return Err(ModError::Internal("expected a public record".to_owned()));
        };
        self.grants
            .iter()
            .find(|(u, _)| u == uri.as_str())
            .map(|(_, g)| AuthzDecision::Allow(g.clone()))
            .ok_or_else(|| ModError::Internal("unexpected subject".to_owned()))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: true,
            space_access: SpaceReadFilter::None,
        })
    }
}

#[expect(clippy::expect_used, reason = "test HTTP request helper")]
async fn get_records_with_grants(grants: Vec<GrantSpec>) -> (StatusCode, String) {
    use http_body_util::BodyExt as _;

    let grants: Vec<(String, GrantSpec)> = ["a", "b", "c"]
        .iter()
        .map(|s| {
            format!("at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2{s}")
        })
        .zip(grants)
        .collect();
    let query = grants
        .iter()
        .map(|(uri, _)| format!("uris={uri}"))
        .collect::<Vec<_>>()
        .join("&");
    let app =
        build_router(state_with(Arc::new(PerSubjectGrantAuthorizer { grants }))).expect("router");
    let req = Request::builder()
        .method("GET")
        .uri(format!("/xrpc/tools.ozone.moderation.getRecords?{query}"))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app.oneshot(req).await.expect("resp");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn multi_subject_grants_are_folded_and_conflicting_actors_fail_closed() {
    let grant = |did: Option<&str>, label: &str| GrantSpec {
        actor_did: did.map(|d| Did::parse(d).expect("did")),
        allowed_label_vals: Some(std::collections::BTreeSet::from([label.to_owned()])),
    };

    let (status, body) = get_records_with_grants(vec![
        grant(Some(MOD_DID), "spam"),
        grant(None, "spam"),
        grant(Some(REPORTER_DID), "spam"),
    ])
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body.contains("conflicting actor grants across subjects"),
        "{body}"
    );

    let (status, body) = get_records_with_grants(vec![
        grant(Some(MOD_DID), "spam"),
        grant(None, "rude"),
        grant(Some(MOD_DID), "spam"),
    ])
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn space_emit_event_rejects_mod_tool_and_external_id() {
    use http_body_util::BodyExt as _;

    let app = build_router(state_with(Arc::new(AllowEverythingAuthorizer))).expect("router");
    for (key, value) in [
        ("modTool", json!({ "name": "automod" })),
        ("externalId", json!("ext-1")),
    ] {
        let mut body = json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventAcknowledge" },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            },
            "createdBy": MOD_DID
        });
        body[key] = value;
        let req = Request::builder()
            .method("POST")
            .uri("/xrpc/tools.ozone.moderation.emitEvent")
            .header("content-type", "application/json")
            .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
            .header(HEADER_MODERATOR_DID, MOD_DID)
            .body(Body::from(body.to_string()))
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{key}");
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let err: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(err["error"], "InvalidRequest");
        assert_eq!(
            err["message"],
            "modTool and externalId are not supported on space subjects"
        );
    }
}

struct SpaceReadOnlyAuthorizer {
    allowed_space_uri: String,
    command_subjects: std::sync::Mutex<Vec<Option<String>>>,
}

#[async_trait]
impl ModerationAuthorizer for SpaceReadOnlyAuthorizer {
    async fn authorize_command(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        subject: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        if let Ok(mut g) = self.command_subjects.lock() {
            g.push(subject.map(ModSubject::canonical_key));
        }
        if subject.is_some_and(ModSubject::is_space) {
            return Ok(AuthzDecision::Deny(
                rsky_moderation_core::DenyReason::NotSpaceModerator,
            ));
        }
        Ok(AuthzDecision::Allow(GrantSpec::default()))
    }

    async fn read_scope(
        &self,
        _caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        Ok(ReadDecision {
            can_read_public: true,
            space_access: SpaceReadFilter::Allow {
                allowed_authority_types: Vec::new(),
                allowed_space_uris: vec![self.allowed_space_uri.clone()],
            },
        })
    }
}

#[tokio::test]
async fn space_get_record_anti_oracle_and_mixed_get_records_route_via_read_scope() {
    use http_body_util::BodyExt as _;

    let allowed_space = "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1";
    let forbidden_uri = "at:space/did:plc:otherauth000000000000001/app.bsky.feed.post/skey2/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c";
    let public_uri = "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2a";
    let authz = Arc::new(SpaceReadOnlyAuthorizer {
        allowed_space_uri: allowed_space.to_owned(),
        command_subjects: std::sync::Mutex::new(Vec::new()),
    });
    let app = build_router(state_with(authz.clone())).expect("router");

    // Out-of-scope space getRecord returns 400 RecordNotFound (never 403) without calling authorize_command.
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.moderation.getRecord?uri={forbidden_uri}"
        ))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let err: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(err["error"], "RecordNotFound");
    assert!(
        authz.command_subjects.lock().expect("lock").is_empty(),
        "authorize_command must not be called for space getRecord"
    );

    // Mixed getRecords calls authorize_command only for public_uri.
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.moderation.getRecords?uris={forbidden_uri}&uris={public_uri}"
        ))
        .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
        .header(HEADER_MODERATOR_DID, MOD_DID)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        *authz.command_subjects.lock().expect("lock"),
        vec![Some(public_uri.to_owned())]
    );

    // LegacyBasicAdmin still gets 403 on space getRecord.
    let basic = STANDARD.encode(format!("admin:{ADMIN_PASS}"));
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/tools.ozone.moderation.getRecord?uri={forbidden_uri}"
        ))
        .header("authorization", format!("Basic {basic}"))
        .body(Body::empty())
        .expect("req");
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn negative_jwt_auth_cases_and_key_resolution_redaction() {
    use http_body_util::BodyExt as _;

    struct FailingKeyResolver;
    #[async_trait]
    impl SigningKeyResolver for FailingKeyResolver {
        async fn resolve_signing_key(
            &self,
            _iss: &str,
            _force_refresh: bool,
        ) -> Result<String, ServiceJwtError> {
            Err(ServiceJwtError::KeyResolution(
                "internal-secret-dns-detail".to_owned(),
            ))
        }
    }

    let deny = Arc::new(DenyAllAuthorizer::new());
    let app = build_router(state_with(deny.clone())).expect("router");
    let wrong_sk = "2222222222222222222222222222222222222222222222222222222222222222";
    let report_body = json!({
        "reasonType": "com.atproto.moderation.defs#reasonSpam",
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": REPORTER_DID }
    })
    .to_string();
    let emit_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventAcknowledge" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": REPORTER_DID },
        "createdBy": MOD_DID
    })
    .to_string();

    // 1. Expired JWT (now == exp and now > exp) -> 401
    for exp in [1_800_000_050_i64, 1_800_000_049_i64] {
        let jwt = make_jwt_with(
            REPORTER_DID,
            LABELER_DID,
            Some("com.atproto.moderation.createReport"),
            exp,
            TEST_SK_HEX,
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/xrpc/com.atproto.moderation.createReport")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::from(report_body.clone()))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "exp={exp}");
    }

    // 2. Invalid signature -> 401
    let bad_sig_jwt = make_jwt_with(
        REPORTER_DID,
        LABELER_DID,
        Some("com.atproto.moderation.createReport"),
        1_800_000_600,
        wrong_sk,
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.moderation.createReport")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {bad_sig_jwt}"))
                .body(Body::from(report_body.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Missing and wrong lxm on createReport and emitEvent -> 401
    for (uri, body, lxm) in [
        (
            "/xrpc/com.atproto.moderation.createReport",
            report_body.as_str(),
            None,
        ),
        (
            "/xrpc/com.atproto.moderation.createReport",
            report_body.as_str(),
            Some("tools.ozone.moderation.emitEvent"),
        ),
        (
            "/xrpc/tools.ozone.moderation.emitEvent",
            emit_body.as_str(),
            None,
        ),
        (
            "/xrpc/tools.ozone.moderation.emitEvent",
            emit_body.as_str(),
            Some("com.atproto.moderation.createReport"),
        ),
    ] {
        let jwt = make_jwt_with(REPORTER_DID, LABELER_DID, lxm, 1_800_000_600, TEST_SK_HEX);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::from(body.to_owned()))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri} lxm={lxm:?}");
    }

    // 4. Fragment on JWT iss is stripped and reaches the authorizer (403 from DenyAll, not 401).
    let before = deny.call_count();
    let frag_jwt = make_jwt_with(
        &format!("{REPORTER_DID}#atproto"),
        LABELER_DID,
        Some("com.atproto.moderation.createReport"),
        1_800_000_600,
        TEST_SK_HEX,
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.moderation.createReport")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {frag_jwt}"))
                .body(Body::from(report_body.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(deny.call_count() > before);

    // 5. KeyResolution error details are never leaked to HTTP clients.
    let redact_app = build_router(AppState {
        host: Arc::new(OzoneHost::new(
            test_tenant(),
            Arc::new(AllowEverythingAuthorizer),
            test_clock(),
            ModerationStorage::InMemoryStub,
        )),
        key_resolver: Arc::new(FailingKeyResolver),
        sequencer: None,
    })
    .expect("router");
    let valid_jwt = make_jwt(
        REPORTER_DID,
        LABELER_DID,
        "com.atproto.moderation.createReport",
    );
    let resp = redact_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.moderation.createReport")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {valid_jwt}"))
                .body(Body::from(report_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body_text = String::from_utf8_lossy(&bytes);
    assert!(
        !body_text.contains("internal-secret-dns-detail"),
        "resolver detail leaked: {body_text}"
    );
}
