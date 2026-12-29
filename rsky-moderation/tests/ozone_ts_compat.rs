#![cfg(all(feature = "postgres", feature = "http"))]
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::panic,
    reason = "differential oracle integration test against pinned TS Ozone container"
)]

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use common::{FakeUpstreams, OracleContainerHarness};
use deadpool_postgres::{Config, Runtime};
use http_body_util::BodyExt;
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex, sign_sha256_bytes};
use rsky_crypto::constants::SECP256K1_JWT_ALG;
use rsky_crypto::did::format_did_key;
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::clock::FakeClock;
use rsky_moderation::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::store::ozone_pg::events::MemberRole;
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::Did;
use rsky_oauth::service_jwt::{
    create_service_jwt, ServiceJwtError, ServiceJwtPayload, SigningKeyResolver,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio_postgres::NoTls;
use tower::ServiceExt;

const LABELER_DID: &str = "did:plc:synthlabeler000000000001";
const SUBJECT_DID: &str = "did:plc:synthsubject000000000001";
const TRIAGE_DID: &str = "did:plc:synthtriage0000000000001";
const MOD_DID: &str = "did:plc:synthmod0000000000000001";
const ADMIN_DID: &str = "did:plc:synthadmin00000000000001";
const ADMIN_PASS: &str = "synthetic-admin-password";
const SIGNING_KEY_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

struct StaticResolver(String);

#[async_trait]
impl SigningKeyResolver for StaticResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        Ok(self.0.clone())
    }
}

fn test_did_key() -> String {
    let sk = secret_key_from_hex(SIGNING_KEY_HEX).expect("sk");
    let pk = public_key_from_secret(&sk);
    format_did_key(
        SECP256K1_JWT_ALG.to_owned(),
        pk.serialize_uncompressed().to_vec(),
    )
    .expect("did:key")
}

fn make_jwt_with_times(iss: &str, lxm: &str, iat: i64, exp: i64) -> String {
    let sk = secret_key_from_hex(SIGNING_KEY_HEX).expect("sk");
    let payload = ServiceJwtPayload {
        iss: iss.to_owned(),
        aud: LABELER_DID.to_owned(),
        exp,
        iat: Some(iat),
        lxm: Some(lxm.to_owned()),
        jti: Some(format!("ozone-compat-{iss}-{iat}")),
    };
    create_service_jwt(&payload, SECP256K1_JWT_ALG, |msg| {
        sign_sha256_bytes(msg, &sk)
            .map(|sig| sig.to_vec())
            .map_err(|_| ServiceJwtError::BadJwtSignature)
    })
    .expect("jwt")
}

fn make_jwt(iss: &str, lxm: &str) -> String {
    make_jwt_with_times(iss, lxm, 1_800_000_000, 1_800_000_600)
}

async fn wait_oracle_healthy(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(resp) = client.get(format!("{base}/xrpc/_health")).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("pinned ozone 0.10.9 did not become healthy");
}

async fn build_rsky_app(
    pg_url: &str,
) -> (axum::Router, Arc<OzonePgStore>, deadpool_postgres::Pool) {
    let clock: Arc<dyn rsky_moderation::clock::Clock> = Arc::new(FakeClock::new(
        Utc.timestamp_opt(1_800_000_050, 0).single().expect("ts"),
    ));
    build_rsky_app_with_clock(pg_url, clock).await
}

async fn build_rsky_app_with_clock(
    pg_url: &str,
    clock: Arc<dyn rsky_moderation::clock::Clock>,
) -> (axum::Router, Arc<OzonePgStore>, deadpool_postgres::Pool) {
    build_rsky_app_with_clock_and_appview_push(pg_url, clock, true).await
}

async fn build_rsky_app_with_clock_and_appview_push(
    pg_url: &str,
    clock: Arc<dyn rsky_moderation::clock::Clock>,
    appview_push_events: bool,
) -> (axum::Router, Arc<OzonePgStore>, deadpool_postgres::Pool) {
    let mut cfg = Config::new();
    cfg.url = Some(pg_url.to_owned());
    let pool = cfg
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("pg pool");
    let raw_store = OzonePgStore::new(pool.clone());
    let signing_key_id = raw_store
        .ensure_signing_key(&test_did_key())
        .await
        .expect("ensure signing key");
    let ozone = Arc::new(raw_store.with_label_signer(LabelSigner {
        src: LABELER_DID.to_owned(),
        signing_key_hex: SIGNING_KEY_HEX.to_owned(),
        signing_key_id,
    }));
    let tenant = TenantConfig {
        labeler_did: Did::parse(LABELER_DID).expect("did"),
        public_url: "http://localhost:3000".to_owned(),
        appview_url: Some("http://127.0.0.1:1".to_owned()),
        appview_did: Some("did:web:appview.test".to_owned()),
        appview_push_events,
        pds_url: Some("http://127.0.0.1:1".to_owned()),
        pds_did: Some("did:web:pds.test".to_owned()),
        signing_key_hex: Some(SIGNING_KEY_HEX.to_owned()),
        service_tokens: ServiceTokens {
            moderator_app_token: None,
            peer_moderator_token: None,
            legacy_basic_admin_password: Some(ADMIN_PASS.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let authorizer = Arc::new(OzoneMemberAuthorizer::with_store(ozone.clone()));
    let host = Arc::new(OzoneHost::new(
        tenant,
        authorizer,
        clock,
        ModerationStorage::Postgres {
            ozone: ozone.clone(),
        },
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticResolver(test_did_key())),
        sequencer: None,
    })
    .expect("router");
    (app, ozone, pool)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn basic_admin_header() -> String {
    format!("Basic {}", STANDARD.encode(format!("admin:{ADMIN_PASS}")))
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_account_takedown_lifecycle_parity() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (app, _ozone, pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    // 1. Report -> Escalate -> Takedown(24h) -> ReverseTakedown on rsky-moderation
    let reporter_jwt = format!(
        "Bearer {}",
        make_jwt(SUBJECT_DID, "com.atproto.moderation.createReport")
    );
    let (st, report) = send_json(
        &app,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        Some(&reporter_jwt),
        Some(json!({
            "reasonType": "com.atproto.moderation.defs#reasonSpam",
            "reason": "synthetic account report",
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "createReport failed: {report}");
    assert!(report["id"].as_i64().unwrap_or(0) > 0);

    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "esc" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "td",
                "durationInHours": 24
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Verify repo_push_event was enqueued in Postgres for both targets with BSKY-SUSPEND-<id> ref
    let pg = pool.get().await.expect("pg");
    let push_rows = pg
        .query(
            r#"SELECT "eventType", "takedownRef" FROM public.repo_push_event WHERE "subjectDid" = $1 ORDER BY "eventType" ASC"#,
            &[&SUBJECT_DID],
        )
        .await
        .expect("repo_push_event rows");
    let event_types: Vec<String> = push_rows.iter().map(|r| r.get::<_, String>(0)).collect();
    assert_eq!(event_types, vec!["appview_takedown", "pds_takedown"]);
    for row in &push_rows {
        let takedown_ref: Option<String> = row.get(1);
        assert!(
            takedown_ref
                .as_deref()
                .is_some_and(|r| r.starts_with("BSKY-SUSPEND-")),
            "expected BSKY-SUSPEND-<id>, got {takedown_ref:?}"
        );
    }

    // P0-1 regression: record takedown MUST NOT enqueue account-wide repo_push_event!
    let rec_did = "did:plc:synthrecsubject00000000001";
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "rec td" },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": format!("at://{rec_did}/app.bsky.feed.post/3k2yihcrp6f2c"),
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rec_push_count: i64 = pg
        .query_one(
            r#"SELECT count(*) FROM public.repo_push_event WHERE "subjectDid" = $1"#,
            &[&rec_did],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(
        rec_push_count, 0,
        "record takedown must NEVER enqueue account-wide repo_push_event"
    );

    // Reverse takedown
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventReverseTakedown", "comment": "rev" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Compare final status read via rsky-moderation vs live TS Ozone on the same DB!
    let (st, rsky_statuses) = send_json(
        &app,
        "GET",
        &format!("/xrpc/tools.ozone.moderation.queryStatuses?subject={SUBJECT_DID}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let ts_statuses: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryStatuses?subject={SUBJECT_DID}",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts queryStatuses")
        .json()
        .await
        .expect("ts json");

    assert_eq!(
        rsky_statuses["subjectStatuses"][0]["reviewState"],
        ts_statuses["subjectStatuses"][0]["reviewState"]
    );
    assert_eq!(
        rsky_statuses["subjectStatuses"][0]["takendown"],
        ts_statuses["subjectStatuses"][0]["takendown"]
    );
    assert_eq!(
        rsky_statuses["subjectStatuses"][0]["takendown"],
        json!(false)
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_label_apply_negate_and_query_labels_parity() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (app, _ozone, _pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["spam"],
                "negateLabelVals": [],
                "comment": "apply spam"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, rsky_q1) = send_json(
        &app,
        "GET",
        &format!("/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rsky_q1["labels"].as_array().map(Vec::len), Some(1));
    assert_eq!(rsky_q1["labels"][0]["val"], "spam");
    assert!(rsky_q1["labels"][0]["sig"]["$bytes"].is_string());

    // TS Ozone reads the exact same label row without re-signing!
    let ts_q1: Value = client
        .get(format!(
            "{}/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}",
            harness.ozone_url
        ))
        .send()
        .await
        .expect("ts queryLabels")
        .json()
        .await
        .expect("ts json");
    assert_eq!(rsky_q1["labels"][0]["sig"], ts_q1["labels"][0]["sig"]);

    // Negate label
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": [],
                "negateLabelVals": ["spam"],
                "comment": "negate spam"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, rsky_q2) = send_json(
        &app,
        "GET",
        &format!("/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rsky_q2["labels"][0]["neg"], json!(true));
    assert_ne!(
        rsky_q1["cursor"], rsky_q2["cursor"],
        "negation must bump label.id"
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_query_statuses_and_events_combinatorial_parity() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (app, _ozone, _pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    for idx in 1..=3 {
        let did = format!("did:plc:synthcombo0000000000000{idx}");
        let (st, _) = send_json(
            &app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(json!({
                "event": {
                    "$type": "tools.ozone.moderation.defs#modEventTag",
                    "add": [format!("tag-{idx}")],
                    "remove": []
                },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
                "createdBy": LABELER_DID
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Page through queryEvents with limit=1 and verify all 3 events visited with no duplicates
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let uri = match &cursor {
            Some(c) => format!("/xrpc/tools.ozone.moderation.queryEvents?limit=1&cursor={c}"),
            None => "/xrpc/tools.ozone.moderation.queryEvents?limit=1".to_owned(),
        };
        let (st, page) = send_json(&app, "GET", &uri, Some(&auth), None).await;
        assert_eq!(st, StatusCode::OK);
        let events = page["events"].as_array().expect("events array");
        if events.is_empty() {
            break;
        }
        for ev in events {
            let id = ev["id"].as_i64().expect("id");
            assert!(seen_ids.insert(id), "duplicate event id {id} across pages");
        }
        cursor = page["cursor"].as_str().map(ToOwned::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_ids.len(), 3);

    // Filter queryStatuses by tag and compare against TS Ozone
    let (st, rsky_filtered) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.moderation.queryStatuses?tags=tag-2",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rsky_filtered["subjectStatuses"].as_array().map(Vec::len),
        Some(1)
    );

    let ts_filtered: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryStatuses?tags=tag-2",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts queryStatuses")
        .json()
        .await
        .expect("ts json");
    assert_eq!(
        rsky_filtered["subjectStatuses"][0]["subject"]["did"],
        ts_filtered["subjectStatuses"][0]["subject"]["did"]
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_member_rbac_matrix_parity() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let clock: Arc<dyn rsky_moderation::clock::Clock> =
        Arc::new(rsky_moderation::clock::SystemClock);
    let (app, ozone, pool) = build_rsky_app_with_clock(&harness.pg_url, clock).await;
    let now = Utc::now();
    let iat = now.timestamp() - 5;
    let exp = now.timestamp() + 120;

    for (did, role) in [
        (TRIAGE_DID, MemberRole::Triage),
        (MOD_DID, MemberRole::Moderator),
        (ADMIN_DID, MemberRole::Admin),
    ] {
        ozone
            .add_member(did, role, LABELER_DID, now)
            .await
            .expect("add member");
    }

    let triage_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(TRIAGE_DID, "tools.ozone.moderation.emitEvent", iat, exp)
    );
    let mod_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(MOD_DID, "tools.ozone.moderation.emitEvent", iat, exp)
    );
    let admin_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(ADMIN_DID, "tools.ozone.moderation.emitEvent", iat, exp)
    );
    let cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let cases = [
        (
            "triage_escalate",
            &triage_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "triage" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactri11111111111111111" },
                "createdBy": TRIAGE_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "triage" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactri22222222222222222" },
                "createdBy": TRIAGE_DID
            }),
            (200u16, 200u16, None),
        ),
        (
            "triage_mute_allowed",
            &triage_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventMute", "durationInHours": 24, "comment": "triage mute" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactrimut11111111111111" },
                "createdBy": TRIAGE_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventMute", "durationInHours": 24, "comment": "triage mute" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactrimut22222222222222" },
                "createdBy": TRIAGE_DID
            }),
            (200u16, 200u16, None),
        ),
        (
            "triage_takedown_denied",
            &triage_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "nope" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactritd111111111111111" },
                "createdBy": TRIAGE_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "nope" },
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:rbactritd222222222222222" },
                "createdBy": TRIAGE_DID
            }),
            (403u16, 401u16, Some("full moderator")),
        ),
        (
            "mod_post_takedown",
            &mod_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "mod post" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:rbacmodpost11111111111/app.bsky.feed.post/3k2yihcrp6f2a",
                    "cid": cid
                },
                "createdBy": MOD_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "mod post" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:rbacmodpost22222222222/app.bsky.feed.post/3k2yihcrp6f2b",
                    "cid": cid
                },
                "createdBy": MOD_DID
            }),
            (200u16, 200u16, None),
        ),
        (
            "mod_feedgen_takedown_denied",
            &mod_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "mod fg" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": format!("at://{SUBJECT_DID}/app.bsky.feed.generator/whats-hot-rsky"),
                    "cid": cid
                },
                "createdBy": MOD_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "mod fg" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": format!("at://{SUBJECT_DID}/app.bsky.feed.generator/whats-hot-ts"),
                    "cid": cid
                },
                "createdBy": MOD_DID
            }),
            // Upstream @atproto/ozone@0.10.9 recordPath has no leading '/', so
            // `includes('/app.bsky.feed.generator/')` never matches (emitEvent.ts:116).
            (403u16, 200u16, None),
        ),
        (
            "admin_feedgen_takedown",
            &admin_jwt,
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "admin fg" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": format!("at://{SUBJECT_DID}/app.bsky.feed.generator/whats-hot-rsky-admin"),
                    "cid": cid
                },
                "createdBy": ADMIN_DID
            }),
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "admin fg" },
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": format!("at://{SUBJECT_DID}/app.bsky.feed.generator/whats-hot-ts-admin"),
                    "cid": cid
                },
                "createdBy": ADMIN_DID
            }),
            (200u16, 200u16, None),
        ),
    ];

    for (label, jwt, rsky_body, ts_body, (expected_rsky, expected_ts, expected_ts_msg)) in cases {
        let (rsky_st, rsky_resp) = send_json(
            &app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(jwt),
            Some(rsky_body),
        )
        .await;
        let ts_resp = client
            .post(format!(
                "{}/xrpc/tools.ozone.moderation.emitEvent",
                harness.ozone_url
            ))
            .header("authorization", jwt)
            .json(&ts_body)
            .send()
            .await
            .expect("ts rbac emit");
        let ts_st = ts_resp.status().as_u16();
        let ts_text = ts_resp.text().await.unwrap_or_default();
        assert_eq!(
            rsky_st.as_u16(),
            expected_rsky,
            "{label} rsky mismatch: {rsky_resp}"
        );
        assert_eq!(ts_st, expected_ts, "{label} TS mismatch: {ts_text}");
        if let Some(needle) = expected_ts_msg {
            let err: Value = serde_json::from_str(&ts_text).expect("ts error json");
            assert_eq!(
                err["error"].as_str(),
                Some("AuthenticationRequired"),
                "{label} TS error code mismatch: {ts_text}"
            );
            assert!(
                err["message"].as_str().is_some_and(|m| m.contains(needle)),
                "{label} TS error message missing {needle:?}: {ts_text}"
            );
        }
    }

    // A4: tools.ozone.set.querySets requires Moderator (triage denied, moderator allowed).
    let triage_set_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(TRIAGE_DID, "tools.ozone.set.querySets", iat, exp)
    );
    let mod_set_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(MOD_DID, "tools.ozone.set.querySets", iat, exp)
    );
    let (rs_st, _) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.set.querySets",
        Some(&triage_set_jwt),
        None,
    )
    .await;
    let (ts_st, _) = send_ts(
        &client,
        &harness.ozone_url,
        "GET",
        "/xrpc/tools.ozone.set.querySets",
        &triage_set_jwt,
        None,
    )
    .await;
    assert_eq!((rs_st.as_u16(), ts_st), (403, 401));
    let (rs_st, _) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.set.querySets",
        Some(&mod_set_jwt),
        None,
    )
    .await;
    let (ts_st, _) = send_ts(
        &client,
        &harness.ozone_url,
        "GET",
        "/xrpc/tools.ozone.set.querySets",
        &mod_set_jwt,
        None,
    )
    .await;
    assert_eq!((rs_st.as_u16(), ts_st), (200, 200));

    // A5: admin cannot delete self via tools.ozone.team.deleteMember (400 CannotDeleteSelf).
    // Note: upstream @atproto/ozone@0.10.9 deleteMember.ts:20 checks `'did' in auth.credentials`
    // while ModeratorOutput sets `iss`, so TS Ozone fails to block self-deletion.
    let admin_del_jwt = format!(
        "Bearer {}",
        make_jwt_with_times(ADMIN_DID, "tools.ozone.team.deleteMember", iat, exp)
    );
    let del_self = json!({ "did": ADMIN_DID });
    let (rs_st, rs_b) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.team.deleteMember",
        Some(&admin_del_jwt),
        Some(del_self),
    )
    .await;
    assert_eq!(
        rs_st.as_u16(),
        400,
        "rsky delete self must be 400 CannotDeleteSelf: rs={rs_b}"
    );
    assert_eq!(rs_b["error"], "CannotDeleteSelf");

    // A2: Protected tags enforce tag management (modEventTag) and actions on tagged subjects.
    let pg = pool.get().await.expect("pg");
    let now_ts = chrono::Utc::now();
    pg.execute(
        r#"INSERT INTO public.setting (key, did, value, description, "createdAt", "updatedAt", "managerRole", scope, "createdBy", "lastUpdatedBy")
           VALUES ('tools.ozone.setting.protectedTags', $1, $2, 'test protected tags', $3, $3, 'tools.ozone.team.defs#roleAdmin', 'instance', $4, $4)"#,
        &[
            &LABELER_DID,
            &json!({ "vip-protected": { "roles": ["tools.ozone.team.defs#roleAdmin"] } }),
            &now_ts,
            &ADMIN_DID,
        ],
    )
    .await
    .expect("insert protectedTags setting");
    let ptag_did_rs = "did:plc:ptagsubjrsky000000000001";
    let ptag_did_ts = "did:plc:ptagsubjts00000000000001";
    for (use_ts, did_s) in [(false, ptag_did_rs), (true, ptag_did_ts)] {
        let tag_body = json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": ["vip-protected"], "remove": [] },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did_s },
            "createdBy": ADMIN_DID,
        });
        let st = if use_ts {
            send_ts(
                &client,
                &harness.ozone_url,
                "POST",
                "/xrpc/tools.ozone.moderation.emitEvent",
                &admin_jwt,
                Some(&tag_body),
            )
            .await
            .0
        } else {
            send_json(
                &app,
                "POST",
                "/xrpc/tools.ozone.moderation.emitEvent",
                Some(&admin_jwt),
                Some(tag_body),
            )
            .await
            .0
            .as_u16()
        };
        assert_eq!(st, 200, "admin tagging protected tag must succeed");
    }
    let mod_rem_tag = |did_s: &str| {
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": [], "remove": ["vip-protected"] },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did_s },
            "createdBy": MOD_DID,
        })
    };
    let (rs_st, rs_b) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&mod_jwt),
        Some(mod_rem_tag(ptag_did_rs)),
    )
    .await;
    let (ts_st, ts_b) = send_ts(
        &client,
        &harness.ozone_url,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &mod_jwt,
        Some(&mod_rem_tag(ptag_did_ts)),
    )
    .await;
    assert_eq!(
        (rs_st.as_u16(), ts_st),
        (400, 400),
        "mod removing protected tag must be 400: rs={rs_b} ts={ts_b}"
    );
    let mod_td_ptag = |did_s: &str| {
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "blocked" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did_s },
            "createdBy": MOD_DID,
        })
    };
    let (rs_st, rs_b) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&mod_jwt),
        Some(mod_td_ptag(ptag_did_rs)),
    )
    .await;
    let (ts_st, ts_b) = send_ts(
        &client,
        &harness.ozone_url,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &mod_jwt,
        Some(&mod_td_ptag(ptag_did_ts)),
    )
    .await;
    assert_eq!(
        (rs_st.as_u16(), ts_st),
        (400, 400),
        "mod takedown on protected-tagged subject must be 400: rs={rs_b} ts={ts_b}"
    );
    let admin_td_ptag = |did_s: &str| {
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "allowed" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did_s },
            "createdBy": ADMIN_DID,
        })
    };
    let (rs_st, rs_b) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&admin_jwt),
        Some(admin_td_ptag(ptag_did_rs)),
    )
    .await;
    let (ts_st, ts_b) = send_ts(
        &client,
        &harness.ozone_url,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &admin_jwt,
        Some(&admin_td_ptag(ptag_did_ts)),
    )
    .await;
    assert_eq!(
        (rs_st.as_u16(), ts_st),
        (200, 200),
        "admin takedown on protected-tagged subject must succeed: rs={rs_b} ts={ts_b}"
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_safelink_inbox_communication_and_mailer_parity() {
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_moderation::daemons::{dispatch_mod_event_email, PdsEmailSender, XrpcServiceTarget};

    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (app, _ozone, _pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    // 1. Safelink empty query parity
    let (st, rsky_sl_empty) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.safelink.queryEvents",
        Some(&auth),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ts_sl_empty: Value = client
        .post(format!(
            "{}/xrpc/tools.ozone.safelink.queryEvents",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .expect("ts safelink queryEvents")
        .json()
        .await
        .expect("ts safelink json");
    assert_eq!(rsky_sl_empty["events"], json!([]));
    assert_eq!(ts_sl_empty["events"], json!([]));

    // 2. Safelink addRule -> queryRules & queryEvents parity across rsky & TS Ozone
    let (st, added) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.safelink.addRule",
        Some(&auth),
        Some(json!({
            "url": "https://phish.example.test",
            "pattern": "domain",
            "action": "block",
            "reason": "spam",
            "comment": "twin db parity",
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "addRule body: {added}");

    let (st, rsky_rules) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.safelink.queryRules",
        Some(&auth),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ts_rules: Value = client
        .post(format!(
            "{}/xrpc/tools.ozone.safelink.queryRules",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&json!({}))
        .send()
        .await
        .expect("ts safelink queryRules")
        .json()
        .await
        .expect("ts rules json");
    assert_eq!(rsky_rules["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(ts_rules["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(rsky_rules["rules"][0]["url"], ts_rules["rules"][0]["url"]);
    assert_eq!(
        rsky_rules["rules"][0]["action"],
        ts_rules["rules"][0]["action"]
    );

    // 3. Communication templates + DuplicateTemplateName parity
    let (st, tmpl) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.communication.createTemplate",
        Some(&auth),
        Some(json!({
            "name": "Welcome Warning",
            "subject": "Notice",
            "contentMarkdown": "Please review community guidelines.",
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "createTemplate: {tmpl}");
    assert!(tmpl["id"].is_string());

    let (st_dup, dup_body) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.communication.createTemplate",
        Some(&auth),
        Some(json!({
            "name": "Welcome Warning",
            "subject": "Notice 2",
            "contentMarkdown": "Duplicate.",
            "createdBy": LABELER_DID
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::BAD_REQUEST);
    assert_eq!(dup_body["error"], "DuplicateTemplateName");

    let ts_templates: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.communication.listTemplates",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts listTemplates")
        .json()
        .await
        .expect("ts listTemplates json");
    let (st, rsky_templates) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.communication.listTemplates",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rsky_templates["communicationTemplates"]
            .as_array()
            .map(Vec::len),
        ts_templates["communicationTemplates"]
            .as_array()
            .map(Vec::len)
    );
    assert_eq!(
        rsky_templates["communicationTemplates"][0]["name"],
        ts_templates["communicationTemplates"][0]["name"]
    );

    // 4. Inbox unread count + settings + sets empty parity
    let (st, rsky_inbox) = send_json(
        &app,
        "GET",
        &format!("/xrpc/tools.ozone.inbox.getUnreadCount?did={LABELER_DID}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "inbox.getUnreadCount: {rsky_inbox}");
    assert!(rsky_inbox["unreadCounts"]["total"].is_i64());

    let (st, rsky_settings) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.setting.listOptions",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rsky_settings["options"], json!([]));

    let (st, rsky_sets) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.set.querySets",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rsky_sets["sets"], json!([]));

    // 5. Mailer single-dispatch parity against FakeUpstreams PDS sendEmail
    let policy = NetworkPolicy {
        allow_loopback: true,
        allow_private: true,
        allow_http: true,
    };
    let safe_client = SafeClient::new(policy, std::time::Duration::from_secs(5)).expect("client");
    let clock = Arc::new(FakeClock::new(
        Utc.timestamp_opt(1_800_000_000, 0).single().expect("ts"),
    ));
    let mailer = PdsEmailSender::new(
        safe_client,
        XrpcServiceTarget {
            url: upstreams.base_url(),
            did: LABELER_DID.to_owned(),
        },
        LABELER_DID.to_owned(),
        SIGNING_KEY_HEX.to_owned(),
        clock,
    );
    let mut email_event = json!({
        "$type": "tools.ozone.moderation.defs#modEventEmail",
        "subjectLine": "Hello",
        "content": "Body text",
        "isDelivered": false
    });
    dispatch_mod_event_email(&mailer, Some(SUBJECT_DID), &mut email_event)
        .await
        .expect("dispatch email");
    assert_eq!(email_event["isDelivered"], json!(true));
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_twin_db_mutation_diff() {
    use std::process::Command;

    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    // Create a second identically initialized DB `ozone_rsky` inside the same Postgres container.
    let status = Command::new("docker")
        .args([
            "exec",
            &harness.pg_container,
            "createdb",
            "-U",
            "postgres",
            "ozone_rsky",
        ])
        .status()
        .expect("createdb ozone_rsky");
    assert!(status.success(), "createdb ozone_rsky failed");

    let schema_sql = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/ozone-0.10.9.sql"),
    )
    .expect("read ozone-0.10.9.sql");
    let mut load_cmd = Command::new("docker")
        .args([
            "exec",
            "-i",
            &harness.pg_container,
            "psql",
            "-U",
            "postgres",
            "-d",
            "ozone_rsky",
            "-v",
            "ON_ERROR_STOP=1",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn psql load");
    {
        use std::io::Write;
        let stdin = load_cmd.stdin.as_mut().expect("stdin");
        stdin
            .write_all(b"DROP SCHEMA IF EXISTS public CASCADE;\n")
            .expect("write drop");
        stdin
            .write_all(schema_sql.as_bytes())
            .expect("write schema");
    }
    assert!(
        load_cmd.wait().expect("wait psql").success(),
        "load ozone-0.10.9.sql into ozone_rsky failed"
    );

    let rsky_pg_url = harness.pg_url.replace("/ozone", "/ozone_rsky");
    let (app, _ozone, rsky_pool) = build_rsky_app(&rsky_pg_url).await;

    let mut ts_cfg = Config::new();
    ts_cfg.url = Some(harness.pg_url.clone());
    let ts_pool = ts_cfg
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("ts pg pool");

    let auth = basic_admin_header();
    let record_uri = format!("at://{SUBJECT_DID}/app.bsky.feed.post/twindiff01");
    let record_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let reporter_did = "did:plc:synthreporter00000000001";

    // Replay the exact same mutation sequence against BOTH TS Ozone 0.10.9 and rsky-moderation.
    let mutations: Vec<Value> = vec![
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "twin escalate" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventComment", "comment": "twin comment", "sticky": true },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": ["alpha", "beta"], "remove": [] },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["spam"],
                "negateLabelVals": [],
                "comment": "twin label"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": [],
                "negateLabelVals": ["spam"],
                "comment": "twin negate"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "twin account takedown",
                "durationInHours": 24
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                "comment": "twin account reverse"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "twin record takedown"
            },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": record_uri,
                "cid": record_cid
            },
            "subjectBlobCids": ["bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"],
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
                "comment": "twin record reverse"
            },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": record_uri,
                "cid": record_cid
            },
            "subjectBlobCids": ["bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"],
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "twin record blob takedown active"
            },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": format!("at://{SUBJECT_DID}/app.bsky.feed.post/3ktwinblob2"),
                "cid": record_cid
            },
            "subjectBlobCids": ["bafkreigaknpexyvxt76zgkitavbwx6ejgfheup5oybpm77f3pxzrvwpfdi"],
            "createdBy": LABELER_DID
        }),
        json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventMuteReporter",
                "durationInHours": 24,
                "comment": "twin mute reporter"
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": reporter_did },
            "createdBy": LABELER_DID
        }),
    ];

    for (idx, body) in mutations.iter().enumerate() {
        let ts_resp = client
            .post(format!(
                "{}/xrpc/tools.ozone.moderation.emitEvent",
                harness.ozone_url
            ))
            .header("authorization", &auth)
            .json(body)
            .send()
            .await
            .expect("ts emit");
        let ts_status = ts_resp.status().as_u16();
        let ts_text = ts_resp.text().await.unwrap_or_default();
        assert_eq!(ts_status, 200, "TS emit #{idx} failed: {ts_text}");

        let (rsky_status, rsky_body) = send_json(
            &app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(body.clone()),
        )
        .await;
        assert_eq!(
            rsky_status,
            StatusCode::OK,
            "rsky emit #{idx} failed: {rsky_body}"
        );
    }

    // Verify HTTP read parity on queryStatuses, queryEvents, safelink.queryEvents, inbox.getUnreadCount.
    let ts_statuses: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryStatuses",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts queryStatuses")
        .json()
        .await
        .expect("ts statuses json");
    let (st, rsky_statuses) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.moderation.queryStatuses",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ts_statuses["subjectStatuses"].as_array().map(Vec::len),
        rsky_statuses["subjectStatuses"].as_array().map(Vec::len),
        "queryStatuses count mismatch"
    );

    let ts_events: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryEvents",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts queryEvents")
        .json()
        .await
        .expect("ts events json");
    let (st, rsky_events) = send_json(
        &app,
        "GET",
        "/xrpc/tools.ozone.moderation.queryEvents",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let is_bg_lang_tag_event = |ev: &Value| -> bool {
        if ev["event"]["$type"].as_str() != Some("tools.ozone.moderation.defs#modEventTag") {
            return false;
        }
        let add = ev["event"]["add"].as_array();
        let rem = ev["event"]["remove"].as_array();
        rem.is_none_or(Vec::is_empty)
            && add.is_some_and(|a| {
                !a.is_empty()
                    && a.iter()
                        .all(|t| t.as_str().is_some_and(|s| s.starts_with("lang:")))
            })
    };
    let ts_non_bg_events: Vec<&Value> = ts_events["events"]
        .as_array()
        .expect("ts events")
        .iter()
        .filter(|e| !is_bg_lang_tag_event(e))
        .collect();
    let rsky_non_bg_events: Vec<&Value> = rsky_events["events"]
        .as_array()
        .expect("rsky events")
        .iter()
        .collect();
    assert_eq!(
        rsky_non_bg_events.len(),
        ts_non_bg_events.len(),
        "queryEvents count mismatch (excluding TS async lang:* auto-tagger)"
    );

    // Row-for-row table diff across all 7 tables (normalizing only volatile timestamps/nonces
    // and excluding TS Ozone's async background lang:* auto-tagger).
    let ts_c = ts_pool.get().await.expect("ts conn");
    let rsky_c = rsky_pool.get().await.expect("rsky conn");

    // 1. moderation_event
    let q_events = r#"
        SELECT action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
               comment, "createdBy", "createLabelVals", "negateLabelVals",
               "durationInHours", "addedTags", "removedTags"
        FROM public.moderation_event
        ORDER BY id ASC
    "#;
    let is_bg_lang_row = |v: &Value| -> bool {
        v["action"].as_str() == Some("tools.ozone.moderation.defs#modEventTag")
            && v["removedTags"].as_array().is_none_or(Vec::is_empty)
            && v["addedTags"].as_array().is_some_and(|a| {
                !a.is_empty()
                    && a.iter()
                        .all(|t| t.as_str().is_some_and(|s| s.starts_with("lang:")))
            })
    };
    let map_event = |r: &tokio_postgres::Row| {
        json!({
            "action": r.get::<_, String>(0),
            "subjectType": r.get::<_, String>(1),
            "subjectDid": r.get::<_, String>(2),
            "subjectUri": r.get::<_, Option<String>>(3),
            "subjectCid": r.get::<_, Option<String>>(4),
            "comment": r.get::<_, Option<String>>(5),
            "createdBy": r.get::<_, String>(6),
            "createLabelVals": r.get::<_, Option<String>>(7),
            "negateLabelVals": r.get::<_, Option<String>>(8),
            "durationInHours": r.get::<_, Option<i32>>(9),
            "addedTags": r.get::<_, Option<Value>>(10),
            "removedTags": r.get::<_, Option<Value>>(11),
        })
    };
    let ts_ev_rows: Vec<Value> = ts_c
        .query(q_events, &[])
        .await
        .expect("ts ev")
        .iter()
        .map(map_event)
        .filter(|v| !is_bg_lang_row(v))
        .collect();
    let rsky_ev_rows: Vec<Value> = rsky_c
        .query(q_events, &[])
        .await
        .expect("rsky ev")
        .iter()
        .map(map_event)
        .collect();
    assert_eq!(
        rsky_ev_rows, ts_ev_rows,
        "moderation_event row-for-row diff mismatch"
    );

    // 2. moderation_subject_status
    let q_status = r#"
        SELECT did, "recordPath", "reviewState", takendown, appealed, tags, "lastReviewedBy",
               ("muteReportingUntil" IS NOT NULL) AS has_mute_reporting
        FROM public.moderation_subject_status
        ORDER BY did ASC, "recordPath" ASC
    "#;
    let strip_lang_tags = |tags: Option<Value>| -> Vec<String> {
        tags.and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|t| t.as_str().map(ToOwned::to_owned))
            .filter(|t| !t.starts_with("lang:"))
            .collect()
    };
    let map_status = |r: &tokio_postgres::Row| {
        json!({
            "did": r.get::<_, String>(0),
            "recordPath": r.get::<_, String>(1),
            "reviewState": r.get::<_, String>(2),
            "takendown": r.get::<_, bool>(3),
            "appealed": r.get::<_, Option<bool>>(4),
            "tags": strip_lang_tags(r.get::<_, Option<Value>>(5)),
            "lastReviewedBy": r.get::<_, Option<String>>(6),
            "has_mute_reporting": r.get::<_, bool>(7),
        })
    };
    let ts_st_rows: Vec<Value> = ts_c
        .query(q_status, &[])
        .await
        .expect("ts st")
        .iter()
        .map(map_status)
        .collect();
    let rsky_st_rows: Vec<Value> = rsky_c
        .query(q_status, &[])
        .await
        .expect("rsky st")
        .iter()
        .map(map_status)
        .collect();
    assert_eq!(
        rsky_st_rows, ts_st_rows,
        "moderation_subject_status row-for-row diff mismatch"
    );

    // 3. label
    let q_label = r#"
        SELECT src, uri, cid, val, neg
        FROM public.label
        ORDER BY src ASC, uri ASC, cid ASC, val ASC
    "#;
    let map_label = |r: &tokio_postgres::Row| {
        json!({
            "src": r.get::<_, String>(0),
            "uri": r.get::<_, String>(1),
            "cid": r.get::<_, String>(2),
            "val": r.get::<_, String>(3),
            "neg": r.get::<_, bool>(4),
        })
    };
    let ts_lbl_rows: Vec<Value> = ts_c
        .query(q_label, &[])
        .await
        .expect("ts lbl")
        .iter()
        .map(map_label)
        .collect();
    let rsky_lbl_rows: Vec<Value> = rsky_c
        .query(q_label, &[])
        .await
        .expect("rsky lbl")
        .iter()
        .map(map_label)
        .collect();
    assert_eq!(
        rsky_lbl_rows, ts_lbl_rows,
        "label row-for-row diff mismatch"
    );

    // 4. repo_push_event
    let q_repo_push = r#"
        SELECT "eventType", "subjectDid", "takedownRef"
        FROM public.repo_push_event
        ORDER BY "eventType" ASC, "subjectDid" ASC
    "#;
    let map_repo_push = |r: &tokio_postgres::Row| {
        json!({
            "eventType": r.get::<_, String>(0),
            "subjectDid": r.get::<_, String>(1),
            "takedownRef": r.get::<_, Option<String>>(2),
        })
    };
    let ts_rp_rows: Vec<Value> = ts_c
        .query(q_repo_push, &[])
        .await
        .expect("ts repo_push")
        .iter()
        .map(map_repo_push)
        .collect();
    let rsky_rp_rows: Vec<Value> = rsky_c
        .query(q_repo_push, &[])
        .await
        .expect("rsky repo_push")
        .iter()
        .map(map_repo_push)
        .collect();
    assert_eq!(
        rsky_rp_rows, ts_rp_rows,
        "repo_push_event row-for-row diff mismatch"
    );

    // 5. blob_push_event row-for-row diff (both reversed NULL takedownRef and active BSKY-TAKEDOWN-*)
    let q_blob_push = r#"
        SELECT "eventType", "subjectDid", "subjectBlobCid", "subjectUri", "takedownRef"
        FROM public.blob_push_event
        ORDER BY "eventType" ASC, "subjectDid" ASC, "subjectBlobCid" ASC
    "#;
    let map_blob_push = |r: &tokio_postgres::Row| {
        let tref: Option<String> = r.get(4);
        let tref_shape = tref.as_deref().map(|s| {
            if s.starts_with("BSKY-TAKEDOWN-") {
                "BSKY-TAKEDOWN-<id>"
            } else {
                s
            }
        });
        json!({
            "eventType": r.get::<_, String>(0),
            "subjectDid": r.get::<_, String>(1),
            "subjectBlobCid": r.get::<_, String>(2),
            "subjectUri": r.get::<_, Option<String>>(3),
            "takedownRefShape": tref_shape,
        })
    };
    let ts_bp_rows: Vec<Value> = ts_c
        .query(q_blob_push, &[])
        .await
        .expect("ts blob_push")
        .iter()
        .map(map_blob_push)
        .collect();
    let rsky_bp_rows: Vec<Value> = rsky_c
        .query(q_blob_push, &[])
        .await
        .expect("rsky blob_push")
        .iter()
        .map(map_blob_push)
        .collect();
    assert_eq!(
        rsky_bp_rows.len(),
        4,
        "expected 4 blob_push_event rows (appview + pds for 1 reversed and 1 active blob)"
    );
    assert_eq!(
        rsky_bp_rows, ts_bp_rows,
        "blob_push_event row-for-row diff mismatch"
    );

    // 6-7. record_push_event, report counts
    for table in ["record_push_event", "report"] {
        let q = format!("SELECT count(*)::bigint FROM public.{table}");
        let ts_cnt: i64 = ts_c.query_one(&q, &[]).await.expect("ts cnt").get(0);
        let rsky_cnt: i64 = rsky_c.query_one(&q, &[]).await.expect("rsky cnt").get(0);
        assert_eq!(rsky_cnt, ts_cnt, "{table} row count mismatch");
    }

    // 8. Server-side isReporterMuted parity on emitEvent(modEventReport):
    //    (a) Client-supplied isReporterMuted=true for an UNMUTED reporter is ignored by both TS & rsky
    //        and opens reviewOpen status.
    //    (b) DB-muted reporter_did sets isReporterMuted=true on both TS & rsky and does NOT open reviewOpen.
    let spoofed_subj = "did:plc:twinunmutedsubj0000000001";
    let spoofed_body = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#modEventReport",
            "reportType": "com.atproto.moderation.defs#reasonSpam",
            "isReporterMuted": true,
            "comment": "spoofed muted flag from unmuted reporter"
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": spoofed_subj },
        "createdBy": LABELER_DID
    });
    let ts_spoof: Value = client
        .post(format!(
            "{}/xrpc/tools.ozone.moderation.emitEvent",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&spoofed_body)
        .send()
        .await
        .expect("ts spoof emit")
        .json()
        .await
        .expect("ts spoof json");
    let (st, rsky_spoof) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(spoofed_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ts_spoof["event"]["isReporterMuted"], json!(false));
    assert_eq!(rsky_spoof["event"]["isReporterMuted"], json!(false));
    let ts_spoof_state: String = ts_c
        .query_one(
            r#"SELECT "reviewState" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
            &[&spoofed_subj],
        )
        .await
        .expect("ts spoof status")
        .get(0);
    let rsky_spoof_state: String = rsky_c
        .query_one(
            r#"SELECT "reviewState" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
            &[&spoofed_subj],
        )
        .await
        .expect("rsky spoof status")
        .get(0);
    assert_eq!(ts_spoof_state, "tools.ozone.moderation.defs#reviewOpen");
    assert_eq!(rsky_spoof_state, "tools.ozone.moderation.defs#reviewOpen");

    let muted_subj = "did:plc:twinmutedsubj000000000001";
    let muted_body = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#modEventReport",
            "reportType": "com.atproto.moderation.defs#reasonSpam",
            "comment": "report from DB-muted reporter"
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": muted_subj },
        "createdBy": reporter_did
    });
    let ts_muted: Value = client
        .post(format!(
            "{}/xrpc/tools.ozone.moderation.emitEvent",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&muted_body)
        .send()
        .await
        .expect("ts muted emit")
        .json()
        .await
        .expect("ts muted json");
    let (st, rsky_muted) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(muted_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ts_muted["event"]["isReporterMuted"], json!(true));
    assert_eq!(rsky_muted["event"]["isReporterMuted"], json!(true));
    let ts_muted_state: Option<String> = ts_c
        .query_opt(
            r#"SELECT "reviewState" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
            &[&muted_subj],
        )
        .await
        .expect("ts muted status")
        .map(|r| r.get(0));
    let rsky_muted_state: Option<String> = rsky_c
        .query_opt(
            r#"SELECT "reviewState" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = ''"#,
            &[&muted_subj],
        )
        .await
        .expect("rsky muted status")
        .map(|r| r.get(0));
    assert_ne!(
        ts_muted_state.as_deref(),
        Some("tools.ozone.moderation.defs#reviewOpen")
    );
    assert_eq!(rsky_muted_state, None);
}

async fn send_ts(
    client: &reqwest::Client,
    base: &str,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let url = format!("{base}{uri}");
    let mut req = if method == "POST" {
        client.post(url)
    } else {
        client.get(url)
    }
    .header("authorization", auth);
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req.send().await.expect("ts response");
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_mod_tool_and_external_id_parity() {
    const EMIT: &str = "/xrpc/tools.ozone.moderation.emitEvent";
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;
    let ts = harness.ozone_url.as_str();
    let (app, _ozone, pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    let body = |did: &str, ev: &str, extra: Value| {
        let mut b = json!({
            "event": { "$type": format!("tools.ozone.moderation.defs#{ev}"), "comment": "tool" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "createdBy": LABELER_DID
        });
        for (k, v) in extra.as_object().expect("extra object") {
            b[k] = v.clone();
        }
        b
    };

    // Round-trip: the same modTool written by either server reads back identically from both.
    let tool =
        json!({ "name": "automod-x", "meta": { "batchId": "batch-7", "nested": { "n": 3 } } });
    let rsky_did = "did:plc:synthtoolrsky00000000001";
    let ts_did = "did:plc:synthtoolts0000000000001";
    let (st, rsky_ev) = send_json(
        &app,
        "POST",
        EMIT,
        Some(&auth),
        Some(body(
            rsky_did,
            "modEventComment",
            json!({ "modTool": tool, "externalId": "ext-1" }),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rsky_ev}");
    let (st, ts_ev) = send_ts(
        &client,
        ts,
        "POST",
        EMIT,
        &auth,
        Some(&body(
            ts_did,
            "modEventComment",
            json!({ "modTool": tool, "externalId": "ext-1" }),
        )),
    )
    .await;
    assert_eq!(st, 200, "{ts_ev}");
    for ev in [&rsky_ev, &ts_ev] {
        assert_eq!(ev["modTool"], tool);
        assert!(ev.get("externalId").is_none());
        let uri = format!("/xrpc/tools.ozone.moderation.getEvent?id={}", ev["id"]);
        let (st, via_rsky) = send_json(&app, "GET", &uri, Some(&auth), None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, via_ts) = send_ts(&client, ts, "GET", &uri, &auth, None).await;
        assert_eq!(st, 200);
        assert_eq!(via_rsky["modTool"], tool);
        assert_eq!(via_ts["modTool"], tool);
    }

    // An empty name is valid, and both servers echo it with its meta.
    let unnamed = json!({ "name": "", "meta": { "n": 9_007_199_254_740_991_i64 } });
    let unnamed_rsky = body(
        "did:plc:synthtoolemptyrsky000001",
        "modEventComment",
        json!({ "modTool": unnamed }),
    );
    let unnamed_ts = body(
        "did:plc:synthtoolemptyts00000001",
        "modEventComment",
        json!({ "modTool": unnamed }),
    );
    let (st, via_rsky) = send_json(&app, "POST", EMIT, Some(&auth), Some(unnamed_rsky)).await;
    assert_eq!(st, StatusCode::OK, "{via_rsky}");
    let (st, via_ts) = send_ts(&client, ts, "POST", EMIT, &auth, Some(&unnamed_ts)).await;
    assert_eq!(st, 200, "{via_ts}");
    assert_eq!(via_rsky["modTool"], unnamed);
    assert_eq!(via_ts["modTool"], unnamed);

    // Rows stored before input validation read back identically from both servers.
    let pg = pool.get().await.expect("pg");
    let uri = format!(
        "/xrpc/tools.ozone.moderation.getEvent?id={}",
        via_rsky["id"]
    );
    for (stored, expected) in [
        (
            json!({ "name": "", "meta": {
                "big": 9_007_199_254_740_992_i64,
                "nested": [{ "neg": -9_007_199_254_740_992_i64, "ok": 7, "float": 1.5 }]
            } }),
            json!({ "name": "", "meta": {
                "big": "9007199254740992",
                "nested": [{ "neg": "-9007199254740992", "ok": 7, "float": "1.5" }]
            } }),
        ),
        (
            json!({ "name": "legacy", "meta": "free text" }),
            json!({ "name": "legacy", "meta": "free text" }),
        ),
    ] {
        let id = i32::try_from(via_rsky["id"].as_i64().expect("id")).expect("i32 id");
        pg.execute(
            r#"UPDATE public.moderation_event SET "modTool" = $1 WHERE id = $2"#,
            &[&stored, &id],
        )
        .await
        .expect("seed modTool");
        let (st, via_rsky) = send_json(&app, "GET", &uri, Some(&auth), None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, via_ts) = send_ts(&client, ts, "GET", &uri, &auth, None).await;
        assert_eq!(st, 200, "{via_ts}");
        assert_eq!(via_ts["modTool"], expected);
        assert_eq!(via_rsky["modTool"], expected);
    }

    // An event without modTool omits the key and is excluded by both filters.
    let (st, plain) = send_json(
        &app,
        "POST",
        EMIT,
        Some(&auth),
        Some(body(rsky_did, "modEventComment", json!({}))),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(plain.get("modTool").is_none());
    let ids = |page: &Value| -> Vec<i64> {
        page["events"]
            .as_array()
            .expect("events")
            .iter()
            .filter_map(|e| e["id"].as_i64())
            .collect()
    };
    for (filter, expected) in [
        ("modTool=automod-x", 2),
        ("batchId=batch-7", 2),
        ("modTool=other", 0),
        ("batchId=other", 0),
    ] {
        let uri = format!("/xrpc/tools.ozone.moderation.queryEvents?{filter}");
        let (st, via_rsky) = send_json(&app, "GET", &uri, Some(&auth), None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, via_ts) = send_ts(&client, ts, "GET", &uri, &auth, None).await;
        assert_eq!(st, 200);
        assert_eq!(ids(&via_rsky).len(), expected, "{filter}");
        assert_eq!(ids(&via_rsky), ids(&via_ts), "{filter}");
    }

    // Each server rejects a duplicate that the other one wrote, with the same error.
    let dup_for_ts = body(
        rsky_did,
        "modEventComment",
        json!({ "externalId": "ext-1" }),
    );
    let dup_for_rsky = body(ts_did, "modEventComment", json!({ "externalId": "ext-1" }));
    let (ts_st, ts_dup) = send_ts(&client, ts, "POST", EMIT, &auth, Some(&dup_for_ts)).await;
    let (rsky_st, rsky_dup) = send_json(&app, "POST", EMIT, Some(&auth), Some(dup_for_rsky)).await;
    assert_eq!(ts_st, 400);
    assert_eq!(rsky_st, StatusCode::BAD_REQUEST);
    assert_eq!(rsky_dup["error"], "DuplicateExternalId");
    assert_eq!(rsky_dup["error"], ts_dup["error"]);
    assert_eq!(rsky_dup["message"], ts_dup["message"]);

    // Same externalId is allowed for another event type or subject; empty string never dedupes.
    for (did, ev, ext) in [
        (rsky_did, "modEventAcknowledge", "ext-1"),
        (
            "did:plc:synthtoolother0000000001",
            "modEventComment",
            "ext-1",
        ),
        (rsky_did, "modEventComment", ""),
        (rsky_did, "modEventComment", ""),
    ] {
        let (st, out) = send_json(
            &app,
            "POST",
            EMIT,
            Some(&auth),
            Some(body(did, ev, json!({ "externalId": ext }))),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{did} {ev} {ext:?}: {out}");
    }

    // A repeated takedown reports the subject-state conflict ahead of the duplicate.
    let td_did = "did:plc:synthtooltd0000000000001";
    let td = body(
        td_did,
        "modEventTakedown",
        json!({ "externalId": "ext-td" }),
    );
    let (st, _) = send_json(&app, "POST", EMIT, Some(&auth), Some(td.clone())).await;
    assert_eq!(st, StatusCode::OK);
    let (ts_st, ts_td) = send_ts(&client, ts, "POST", EMIT, &auth, Some(&td)).await;
    let (rsky_st, rsky_td) = send_json(&app, "POST", EMIT, Some(&auth), Some(td)).await;
    assert_eq!((ts_st, rsky_st.as_u16()), (400, 400));
    assert_eq!(rsky_td["message"], ts_td["message"]);

    // Malformed input is rejected by both.
    for extra in [
        json!({ "modTool": "automod" }),
        json!({ "modTool": {} }),
        json!({ "modTool": { "name": 7 } }),
        json!({ "modTool": { "name": "x", "meta": "str" } }),
        json!({ "modTool": { "name": "x", "meta": { "n": 1.5 } } }),
        json!({ "externalId": 7 }),
    ] {
        let bad = body(rsky_did, "modEventComment", extra.clone());
        let (ts_st, _) = send_ts(&client, ts, "POST", EMIT, &auth, Some(&bad)).await;
        let (rsky_st, rsky_err) = send_json(&app, "POST", EMIT, Some(&auth), Some(bad)).await;
        assert_eq!((ts_st, rsky_st.as_u16()), (400, 400), "{extra}");
        assert_eq!(rsky_err["error"], "InvalidRequest", "{extra}");
    }

    // Deliberately stricter than 0.10.9, which accepts integers JavaScript cannot represent.
    let unsafe_int = body(
        rsky_did,
        "modEventComment",
        json!({ "modTool": { "name": "x", "meta": { "a": [9_007_199_254_740_992_i64] } } }),
    );
    let (ts_st, _) = send_ts(&client, ts, "POST", EMIT, &auth, Some(&unsafe_int)).await;
    let (rsky_st, _) = send_json(&app, "POST", EMIT, Some(&auth), Some(unsafe_int)).await;
    assert_eq!((ts_st, rsky_st.as_u16()), (200, 400));
}

/// The detail views need `getAccountInfos` from the appview; everything else is forwarded.
async fn start_upstreams_with_account_infos(inner: &FakeUpstreams) -> u16 {
    use axum::extract::RawQuery;
    use axum::routing::get;
    use axum::{Json, Router};

    async fn account_infos(RawQuery(q): RawQuery) -> Json<Value> {
        let infos: Vec<Value> = url::form_urlencoded::parse(q.unwrap_or_default().as_bytes())
            .filter(|(k, _)| k == "dids")
            .map(|(_, did)| {
                json!({
                    "did": did,
                    "handle": "synthetic.test",
                    "indexedAt": "2026-12-17T00:00:00.000Z"
                })
            })
            .collect();
        Json(json!({ "infos": infos }))
    }

    let base = inner.base_url();
    let client = reqwest::Client::new();
    let app = Router::new()
        .route(
            "/xrpc/com.atproto.admin.getAccountInfos",
            get(account_infos),
        )
        .fallback(move |uri: axum::http::Uri| {
            let (client, url) = (client.clone(), format!("{base}{uri}"));
            async move {
                let resp = client.get(url).send().await.expect("forward");
                let status = resp.status();
                (status, Json(resp.json().await.unwrap_or(Value::Null)))
            }
        });
    let listener = tokio::net::TcpListener::bind(common::upstream_bind_addr())
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

fn sorted_labels(view: &Value) -> Vec<Value> {
    let mut labels = view["labels"]
        .as_array()
        .unwrap_or_else(|| panic!("labels must be an array: {view}"))
        .clone();
    labels.sort_by_key(|l| l["val"].as_str().unwrap_or_default().to_owned());
    labels
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_detail_view_labels_parity() {
    let inner = FakeUpstreams::start().await;
    let port = start_upstreams_with_account_infos(&inner).await;
    let harness = OracleContainerHarness::start(port);
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;
    let ts = harness.ozone_url.as_str();
    let (app, _ozone, pool) = build_rsky_app(&harness.pg_url).await;
    let auth = basic_admin_header();

    let plain_did = "did:plc:synthnolabels00000000001";
    let record_uri = format!("at://{SUBJECT_DID}/app.bsky.feed.post/3k2yihcrp6f2c");
    let plain_uri = format!("at://{SUBJECT_DID}/app.bsky.feed.post/3k2yihcrp6f2d");
    let cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let repo_subject = json!({ "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID });
    let record_subject =
        json!({ "$type": "com.atproto.repo.strongRef", "uri": record_uri, "cid": cid });
    let mut event_ids = Vec::new();
    for subject in [&repo_subject, &record_subject] {
        for (create, negate) in [
            (json!(["spam", "rude"]), json!([])),
            (json!([]), json!(["rude"])),
        ] {
            let (st, out) = send_json(
                &app,
                "POST",
                "/xrpc/tools.ozone.moderation.emitEvent",
                Some(&auth),
                Some(json!({
                    "event": {
                        "$type": "tools.ozone.moderation.defs#modEventLabel",
                        "createLabelVals": create,
                        "negateLabelVals": negate
                    },
                    "subject": subject,
                    "createdBy": LABELER_DID
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{out}");
            event_ids.push(out["id"].as_i64().expect("event id"));
        }
    }
    let pg = pool.get().await.expect("pg");
    for uri in [SUBJECT_DID, record_uri.as_str()] {
        for (val, exp) in [
            ("expired", "2020-01-01T00:00:00.000Z"),
            ("unsigned", "2099-01-01T00:00:00.000Z"),
        ] {
            pg.execute(
                "INSERT INTO public.label (src, uri, cid, val, neg, cts, exp) \
                 VALUES ($1, $2, '', $3, false, '2019-01-01T00:00:00.000Z', $4)",
                &[&LABELER_DID, &uri, &val, &exp],
            )
            .await
            .expect("insert label");
        }
    }

    let enc = |uri: &str| uri.replace(':', "%3A").replace('/', "%2F");
    let get_both = |path: String| {
        let (app, client, auth) = (&app, &client, &auth);
        async move {
            let uri = format!("/xrpc/tools.ozone.moderation.{path}");
            let (st, rsky) = send_json(app, "GET", &uri, Some(auth), None).await;
            assert_eq!(st, StatusCode::OK, "{uri}: {rsky}");
            let (st, ts_out) = send_ts(client, ts, "GET", &uri, auth, None).await;
            assert_eq!(st, 200, "{uri}: {ts_out}");
            (rsky, ts_out)
        }
    };
    let check = |rsky: &Value, ts_view: &Value, vals: &[&str]| {
        let labels = sorted_labels(rsky);
        assert_eq!(labels, sorted_labels(ts_view));
        let got: Vec<&str> = labels.iter().filter_map(|l| l["val"].as_str()).collect();
        assert_eq!(got, vals);
        assert!(labels.iter().all(|l| l["sig"]["$bytes"].is_string()));
        assert_eq!(rsky.get("$type"), ts_view.get("$type"));
        assert_eq!(
            rsky["moderation"]["subjectStatus"]["id"],
            ts_view["moderation"]["subjectStatus"]["id"]
        );
    };
    let active = ["spam", "unsigned"];
    let check_keys = |rsky: &Value, ts_view: &Value, required: &[&str]| {
        for key in required {
            assert!(ts_view.get(key).is_some(), "ts lacks {key}: {ts_view}");
            assert!(rsky.get(key).is_some(), "rsky lacks {key}: {rsky}");
        }
    };
    let repo_keys = ["did", "handle", "relatedRecords", "indexedAt", "moderation"];
    let record_keys = [
        "uri",
        "cid",
        "value",
        "blobs",
        "indexedAt",
        "moderation",
        "repo",
    ];
    let event_keys = [
        "id",
        "event",
        "subject",
        "subjectBlobs",
        "createdBy",
        "createdAt",
    ];

    let (r, t) = get_both(format!("getRepo?did={SUBJECT_DID}")).await;
    check(&r, &t, &active);
    check_keys(&r, &t, &repo_keys);
    assert!(r.get("$type").is_none());
    let (r, t) = get_both(format!("getRepos?dids={SUBJECT_DID}&dids={plain_did}")).await;
    check(&r["repos"][0], &t["repos"][0], &active);
    check(&r["repos"][1], &t["repos"][1], &[]);
    for i in 0..2 {
        check_keys(&r["repos"][i], &t["repos"][i], &repo_keys);
    }
    assert_eq!(
        r["repos"][0]["$type"],
        "tools.ozone.moderation.defs#repoViewDetail"
    );
    assert_eq!(r["repos"][1]["moderation"], json!({}));

    let (r, t) = get_both(format!("getRecord?uri={}", enc(&record_uri))).await;
    check(&r, &t, &active);
    check_keys(&r, &t, &record_keys);
    assert!(r.get("$type").is_none());
    let (r, t) = get_both(format!(
        "getRecords?uris={}&uris={}",
        enc(&record_uri),
        enc(&plain_uri)
    ))
    .await;
    check(&r["records"][0], &t["records"][0], &active);
    check(&r["records"][1], &t["records"][1], &[]);
    for i in 0..2 {
        check_keys(&r["records"][i], &t["records"][i], &record_keys);
        assert_eq!(r["records"][i]["blobs"], t["records"][i]["blobs"]);
    }
    assert_eq!(
        r["records"][0]["$type"],
        "tools.ozone.moderation.defs#recordViewDetail"
    );

    for id in event_ids {
        let (r, t) = get_both(format!("getEvent?id={id}")).await;
        check_keys(&r, &t, &event_keys);
        assert_eq!(r["subjectBlobs"], t["subjectBlobs"]);
    }

    let uri = "/xrpc/tools.ozone.moderation.getEvent?id=999999999";
    let (st, rsky_err) = send_json(&app, "GET", uri, Some(&auth), None).await;
    let (ts_st, ts_err) = send_ts(&client, ts, "GET", uri, &auth, None).await;
    assert_eq!(
        (st.as_u16(), ts_st),
        (400, 400),
        "rsky={rsky_err} ts={ts_err}"
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_pr393_remediation_parity() {
    use std::io::Write;
    use std::process::Command;

    let upstreams = FakeUpstreams::start().await;
    let oracle = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &oracle.ozone_url).await;

    let status = Command::new("docker")
        .args([
            "exec",
            &oracle.pg_container,
            "createdb",
            "-U",
            "postgres",
            "ozone_rsky",
        ])
        .status()
        .expect("createdb ozone_rsky");
    assert!(status.success(), "createdb ozone_rsky failed");
    let schema_sql = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/ozone-0.10.9.sql"),
    )
    .expect("read ozone-0.10.9.sql");
    let mut load_cmd = Command::new("docker")
        .args([
            "exec",
            "-i",
            &oracle.pg_container,
            "psql",
            "-U",
            "postgres",
            "-d",
            "ozone_rsky",
            "-v",
            "ON_ERROR_STOP=1",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn psql load");
    {
        let mut stdin = load_cmd.stdin.take().expect("psql stdin");
        stdin
            .write_all(b"DROP SCHEMA IF EXISTS public CASCADE;\n")
            .expect("write drop schema");
        stdin
            .write_all(schema_sql.as_bytes())
            .expect("write schema sql");
    }
    assert!(load_cmd.wait().expect("wait psql").success());
    let rsky_pg_url = oracle
        .pg_url
        .rsplit_once('/')
        .map(|(base, _)| format!("{base}/ozone_rsky"))
        .expect("pg url");

    let (rsky_app, _store, rsky_pool) =
        build_rsky_app_with_clock(&rsky_pg_url, Arc::new(rsky_moderation::clock::SystemClock))
            .await;
    let (rsky_app_no_av, _, _) = build_rsky_app_with_clock_and_appview_push(
        &rsky_pg_url,
        Arc::new(rsky_moderation::clock::SystemClock),
        false,
    )
    .await;

    let mut ts_cfg = Config::new();
    ts_cfg.url = Some(oracle.pg_url.clone());
    let ts_pool = ts_cfg
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("ts pg pool");

    let auth = basic_admin_header();
    let ts = &oracle.ozone_url;
    let valid_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    // [1] + [20]: Record takedown(cid) -> reverse without cid returns 400 on BOTH & leaves !takedown active;
    // then reverse WITH valid cid returns 200 and neutralizes !takedown on BOTH.
    let rec_did = "did:plc:pr393rec0000000000000001";
    let rec_uri = format!("at://{rec_did}/app.bsky.feed.post/3k2yihcrp6f2c");
    let td_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "td" },
        "subject": { "$type": "com.atproto.repo.strongRef", "uri": rec_uri, "cid": valid_cid },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&td_body),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_body),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let bad_rev_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventReverseTakedown", "comment": "no cid" },
        "subject": { "$type": "com.atproto.repo.strongRef", "uri": rec_uri },
        "createdBy": LABELER_DID,
    });
    let (ts_st, ts_err) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&bad_rev_body),
    )
    .await;
    let (rs_st, rs_err) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(bad_rev_body),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (400, 400),
        "ts={ts_err} rs={rs_err}"
    );

    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let neg: bool = conn
            .query_one(
                r#"SELECT neg FROM public.label WHERE uri = $1 AND val = '!takedown' ORDER BY id DESC LIMIT 1"#,
                &[&rec_uri],
            )
            .await
            .expect("active label")
            .get(0);
        assert!(
            !neg,
            "{label}: !takedown must still be active after rejected cid-less reversal"
        );
    }

    let good_rev_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventReverseTakedown", "comment": "with cid" },
        "subject": { "$type": "com.atproto.repo.strongRef", "uri": rec_uri, "cid": valid_cid },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&good_rev_body),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(good_rev_body),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let rows = conn
            .query(
                r#"SELECT cid, neg FROM public.label WHERE uri = $1 AND val = '!takedown' ORDER BY id DESC"#,
                &[&rec_uri],
            )
            .await
            .expect("labels");
        assert_eq!(
            rows.len(),
            1,
            "{label}: expected single upserted negated label row"
        );
        assert_eq!(rows[0].get::<_, String>(0), valid_cid);
        assert!(
            rows[0].get::<_, bool>(1),
            "{label}: !takedown must be negated"
        );
    }

    // [2]: Default takedown (no targetServices) writes ["appview_takedown", "pds_takedown"] on BOTH;
    // explicit targetServices: ["pds"] writes ["pds_takedown"] on BOTH;
    // and rsky with appview_push_events=false writes only ["pds_takedown"].
    let acct_default = "did:plc:pr393pushdef0000000001";
    let acct_pds_only = "did:plc:pr393pushpds0000000002";
    let acct_no_av = "did:plc:pr393pushnoav000000003";

    let td_default = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "def" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": acct_default },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&td_default),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_default),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let td_pds_only = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#modEventTakedown",
            "comment": "pds only",
            "targetServices": ["pds"]
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": acct_pds_only },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&td_pds_only),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_pds_only),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let def_types: Vec<String> = conn
            .query(
                r#"SELECT "eventType" FROM public.repo_push_event WHERE "subjectDid" = $1 ORDER BY "eventType" ASC"#,
                &[&acct_default],
            )
            .await
            .expect("def push")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            def_types,
            vec!["appview_takedown", "pds_takedown"],
            "{label} default targets"
        );

        let pds_types: Vec<String> = conn
            .query(
                r#"SELECT "eventType" FROM public.repo_push_event WHERE "subjectDid" = $1 ORDER BY "eventType" ASC"#,
                &[&acct_pds_only],
            )
            .await
            .expect("pds push")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            pds_types,
            vec!["pds_takedown"],
            "{label} explicit pds target"
        );
    }

    let td_no_av = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "no av" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": acct_no_av },
        "createdBy": LABELER_DID,
    });
    let (rs_st, _) = send_json(
        &rsky_app_no_av,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_no_av),
    )
    .await;
    assert_eq!(rs_st, StatusCode::OK);
    let no_av_types: Vec<String> = rsky_pool
        .get()
        .await
        .expect("pg")
        .query(
            r#"SELECT "eventType" FROM public.repo_push_event WHERE "subjectDid" = $1 ORDER BY "eventType" ASC"#,
            &[&acct_no_av],
        )
        .await
        .expect("no av push")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(no_av_types, vec!["pds_takedown"]);

    // [3]: team.updateMember with {"disabled": "true"} returns 400 on BOTH and leaves disabled=false.
    let member_did = "did:plc:pr393mem0000000000000001";
    let add_body = json!({ "did": member_did, "role": "tools.ozone.team.defs#roleTriage" });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.team.addMember",
        &auth,
        Some(&add_body),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.team.addMember",
        Some(&auth),
        Some(add_body),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let bad_upd = json!({ "did": member_did, "disabled": "true" });
    let (ts_st, ts_err) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.team.updateMember",
        &auth,
        Some(&bad_upd),
    )
    .await;
    let (rs_st, rs_err) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.team.updateMember",
        Some(&auth),
        Some(bad_upd),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (400, 400),
        "ts={ts_err} rs={rs_err}"
    );

    // [40]: Record takedown with acknowledgeAccountSubjects: true resolves sibling open record subjects on BOTH.
    let ack_did = "did:plc:pr393ack0000000000000001";
    let post1 = format!("at://{ack_did}/app.bsky.feed.post/post1");
    let post2 = format!("at://{ack_did}/app.bsky.feed.post/post2");
    for uri in [&post1, &post2] {
        let rep = json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventReport",
                "reportType": "com.atproto.moderation.defs#reasonSpam"
            },
            "subject": { "$type": "com.atproto.repo.strongRef", "uri": uri, "cid": valid_cid },
            "createdBy": LABELER_DID,
        });
        let (ts_st, _) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&rep),
        )
        .await;
        let (rs_st, _) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(rep),
        )
        .await;
        assert_eq!((ts_st, rs_st.as_u16()), (200, 200));
    }
    let td_ack = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#modEventTakedown",
            "comment": "td + ack siblings",
            "acknowledgeAccountSubjects": true
        },
        "subject": { "$type": "com.atproto.repo.strongRef", "uri": post1, "cid": valid_cid },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&td_ack),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_ack),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let state: String = conn
            .query_one(
                r#"SELECT "reviewState" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = 'app.bsky.feed.post/post2'"#,
                &[&ack_did],
            )
            .await
            .expect("sibling status")
            .get(0);
        assert_eq!(
            state, "tools.ozone.moderation.defs#reviewClosed",
            "{label}: sibling open record subject must be closed when acknowledgeAccountSubjects=true on record takedown"
        );
    }

    // Appeal ownership (Fix #2): non-owner reasonAppeal on account and record returns 403 on BOTH
    // with zero DB writes; owner reasonAppeal returns 200 on BOTH.
    let appeal_target = "did:plc:pr393appeal0000000000001";
    let appeal_other = "did:plc:pr393appealother00000002";
    let appeal_post = format!("at://{appeal_target}/app.bsky.feed.post/appeal1");
    let now_unix = chrono::Utc::now().timestamp();
    let other_jwt = make_jwt_with_times(
        appeal_other,
        "com.atproto.moderation.createReport",
        now_unix - 5,
        now_unix + 60,
    );
    let owner_jwt = make_jwt_with_times(
        appeal_target,
        "com.atproto.moderation.createReport",
        now_unix - 5,
        now_unix + 60,
    );
    let other_auth = format!("Bearer {other_jwt}");
    let owner_auth = format!("Bearer {owner_jwt}");
    for subject in [
        json!({ "$type": "com.atproto.admin.defs#repoRef", "did": appeal_target }),
        json!({ "$type": "com.atproto.repo.strongRef", "uri": appeal_post, "cid": valid_cid }),
    ] {
        let req_body = json!({
            "reasonType": "com.atproto.moderation.defs#reasonAppeal",
            "reason": "unauthorized appeal",
            "subject": subject,
        });
        let (ts_st, ts_body) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/com.atproto.moderation.createReport",
            &other_auth,
            Some(&req_body),
        )
        .await;
        let (rs_st, rs_body) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/com.atproto.moderation.createReport",
            Some(&other_auth),
            Some(req_body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (403, 403),
            "non-owner reasonAppeal must return 403 on both: ts={ts_body} rs={rs_body}"
        );
    }
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let count: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1"#,
                &[&appeal_target],
            )
            .await
            .expect("appeal count")
            .get(0);
        assert_eq!(
            count, 0,
            "{label}: rejected non-owner appeals must write zero events"
        );
    }
    let owner_appeal_body = json!({
        "reasonType": "com.atproto.moderation.defs#reasonAppeal",
        "reason": "owner appeal",
        "subject": { "$type": "com.atproto.repo.strongRef", "uri": appeal_post, "cid": valid_cid },
    });
    let (ts_st, ts_body) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        &owner_auth,
        Some(&owner_appeal_body),
    )
    .await;
    let (rs_st, rs_body) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        Some(&owner_auth),
        Some(owner_appeal_body),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (200, 200),
        "owner reasonAppeal must succeed on both: ts={ts_body} rs={rs_body}"
    );

    // Record reverseTakedown blob replacement (Fix #3): omitting subjectBlobCids (and passing
    // partial/different subjectBlobCids) replaces with all status.blobCids on BOTH TS and rsky,
    // matching upstream Ozone emitEvent.ts + status.ts and resetting all blob_push_event rows.
    let blob_did = "did:plc:pr393blobrev00000000001";
    let blob_post = format!("at://{blob_did}/app.bsky.feed.post/blobrev1");
    let blob_a = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let blob_b = "bafkreigaknpexyvxt76zgkitavbwx6ejgfheup5oybpm77f3pxzrvwpfdi";
    let blob_other = "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for (case_label, rev_blobs) in [
        ("omitted_subject_blob_cids", None),
        ("partial_subject_blob_cids", Some(json!([blob_other]))),
    ] {
        let td_body = json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": case_label },
            "subject": { "$type": "com.atproto.repo.strongRef", "uri": blob_post, "cid": valid_cid },
            "subjectBlobCids": [blob_a, blob_b],
            "createdBy": LABELER_DID,
        });
        let (ts_st, ts_td) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&td_body),
        )
        .await;
        let (rs_st, rs_td) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(td_body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (200, 200),
            "{case_label} takedown: ts={ts_td} rs={rs_td}"
        );

        let mut rev_body = json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventReverseTakedown", "comment": case_label },
            "subject": { "$type": "com.atproto.repo.strongRef", "uri": blob_post, "cid": valid_cid },
            "createdBy": LABELER_DID,
        });
        if let Some(blobs) = rev_blobs {
            rev_body["subjectBlobCids"] = blobs;
        }
        let (ts_st, ts_rev) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&rev_body),
        )
        .await;
        let (rs_st, rs_rev) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(rev_body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (200, 200),
            "{case_label} reverse: ts={ts_rev} rs={rs_rev}"
        );
        assert_eq!(
            ts_rev["subjectBlobCids"],
            json!([blob_a, blob_b]),
            "{case_label}: TS reverse event must carry stored subjectBlobCids"
        );
        assert_eq!(
            rs_rev["subjectBlobCids"], ts_rev["subjectBlobCids"],
            "{case_label}: rsky reverse event subjectBlobCids must match TS"
        );
        for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
            let conn = pool.get().await.expect("pg");
            let status_blobs: Value = conn
                .query_one(
                    r#"SELECT "blobCids" FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = 'app.bsky.feed.post/blobrev1'"#,
                    &[&blob_did],
                )
                .await
                .expect("blob status")
                .get(0);
            assert_eq!(
                status_blobs,
                json!([blob_a, blob_b]),
                "{label} {case_label}: status.blobCids must match upstream Ozone status.ts"
            );
            let active_push_rows: i64 = conn
                .query_one(
                    r#"SELECT count(*) FROM public.blob_push_event WHERE "subjectDid" = $1 AND "takedownRef" IS NOT NULL"#,
                    &[&blob_did],
                )
                .await
                .expect("blob push rows")
                .get(0);
            assert_eq!(
                active_push_rows, 0,
                "{label} {case_label}: all blob_push_event rows must have takedownRef reset to NULL"
            );
            let reset_rows: i64 = conn
                .query_one(
                    r#"SELECT count(*) FROM public.blob_push_event WHERE "subjectDid" = $1 AND "takedownRef" IS NULL AND "lastAttempted" IS NULL AND attempts = 0"#,
                    &[&blob_did],
                )
                .await
                .expect("reset blob push rows")
                .get(0);
            assert!(
                reset_rows >= 2,
                "{label} {case_label}: expected >=2 reset blob_push_event rows, got {reset_rows}"
            );
        }
    }

    // Batch 1 #1 + #2: Fail-closed unwired side-effect events, subject-type preconditions,
    // and label value validation.
    let audit_did = "did:plc:auditb100000000000000001";
    let audit_post = format!("at://{audit_did}/app.bsky.feed.post/post1");
    let record_subject = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": audit_post,
        "cid": valid_cid,
    });
    let repo_subject = json!({
        "$type": "com.atproto.admin.defs#repoRef",
        "did": audit_did,
    });

    for (label, body) in [
        (
            "divert_unconfigured",
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventDivert", "comment": "div" },
                "subject": record_subject,
                "createdBy": LABELER_DID,
            }),
        ),
        (
            "email_on_record",
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventEmail", "subjectLine": "hi", "content": "body" },
                "subject": record_subject,
                "createdBy": LABELER_DID,
            }),
        ),
        (
            "revoke_on_record",
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#revokeAccountCredentialsEvent", "comment": "rev" },
                "subject": record_subject,
                "createdBy": LABELER_DID,
            }),
        ),
        (
            "bad_label_whitespace",
            json!({
                "event": { "$type": "tools.ozone.moderation.defs#modEventLabel", "createLabelVals": ["foo bar"], "negateLabelVals": [] },
                "subject": record_subject,
                "createdBy": LABELER_DID,
            }),
        ),
    ] {
        let (ts_st, ts_b) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&body),
        )
        .await;
        let (rs_st, rs_b) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (400, 400),
            "{label}: must return 400 on both: ts={ts_b} rs={rs_b}"
        );
    }

    let revoke_repo_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#revokeAccountCredentialsEvent", "comment": "rev" },
        "subject": repo_subject,
        "createdBy": LABELER_DID,
    });
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(revoke_repo_body),
    )
    .await;
    assert_eq!(rs_st, StatusCode::BAD_REQUEST, "revoke repo: {rs_b}");
    assert_eq!(rs_b["message"], "PDS not configured");

    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let ev_cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1"#,
                &[&audit_did],
            )
            .await
            .expect("ev count")
            .get(0);
        let lbl_cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.label WHERE uri = $1"#,
                &[&audit_post],
            )
            .await
            .expect("lbl count")
            .get(0);
        assert_eq!(
            (ev_cnt, lbl_cnt),
            (0, 0),
            "{label}: zero events/labels must be written"
        );
    }

    // Batch 1 #4: Reporter standing guard (AccountTakedown + AlreadyAppealed).
    let td_reporter = "did:plc:auditreportertd000000001";
    let victim_did = "did:plc:auditvictim0000000000001";
    let td_rep_ev = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "td reporter" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": td_reporter },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&td_rep_ev),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(td_rep_ev),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let td_rep_auth = format!(
        "Bearer {}",
        make_jwt_with_times(
            td_reporter,
            "com.atproto.moderation.createReport",
            now_unix - 5,
            now_unix + 60,
        )
    );
    let spam_report = json!({
        "reasonType": "com.atproto.moderation.defs#reasonSpam",
        "reason": "blocked report from takendown account",
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": victim_did },
    });
    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        &td_rep_auth,
        Some(&spam_report),
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        Some(&td_rep_auth),
        Some(spam_report),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (403, 403),
        "takendown account non-appeal report must be 403: ts={ts_b} rs={rs_b}"
    );
    assert_eq!(ts_b["error"], "AccountTakedown");
    assert_eq!(rs_b["error"], "AccountTakedown");

    let self_appeal = json!({
        "reasonType": "com.atproto.moderation.defs#reasonAppeal",
        "reason": "first appeal",
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": td_reporter },
    });
    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        &td_rep_auth,
        Some(&self_appeal),
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        Some(&td_rep_auth),
        Some(self_appeal.clone()),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (200, 200),
        "first self-appeal from takendown account must succeed: ts={ts_b} rs={rs_b}"
    );

    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        &td_rep_auth,
        Some(&self_appeal),
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/com.atproto.moderation.createReport",
        Some(&td_rep_auth),
        Some(self_appeal),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (403, 403),
        "duplicate appeal must be 403 AlreadyAppealed: ts={ts_b} rs={rs_b}"
    );
    assert_eq!(ts_b["error"], "AlreadyAppealed");
    assert_eq!(rs_b["error"], "AlreadyAppealed");

    // Batch 1 #5: B5 (reverseTakedown strikeExpiresAt), B6 (ageAssurancePurge deletes PII events),
    // B7 (modEventTag durationInHours -> expiring_tag), C5 (modEventReport optional appeal* fields).
    let b5_did = "did:plc:auditb5b6b700000000001";
    let b5_exp = "2027-06-01T00:00:00.000Z";
    let b5_td = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "b5 td", "strikeCount": 1 },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&b5_td),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(b5_td),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let b5_rev = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#modEventReverseTakedown",
            "comment": "b5 rev",
            "strikeCount": -1,
            "strikeExpiresAt": b5_exp,
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, ts_b5) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&b5_rev),
    )
    .await;
    let (rs_st, rs_b5) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(b5_rev),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (200, 200),
        "b5 rev: ts={ts_b5} rs={rs_b5}"
    );
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let stored_exp: Option<String> = conn
            .query_one(
                r#"SELECT "strikeExpiresAt" FROM public.moderation_event WHERE "subjectDid" = $1 AND action = 'tools.ozone.moderation.defs#modEventReverseTakedown' ORDER BY id DESC LIMIT 1"#,
                &[&b5_did],
            )
            .await
            .expect("b5 row")
            .get(0);
        assert_eq!(
            stored_exp.as_deref(),
            Some(b5_exp),
            "{label}: B5 strikeExpiresAt mismatch"
        );
    }

    // B6: ageAssuranceEvent -> ageAssurancePurgeEvent deletes prior ageAssuranceEvent rows.
    let aa_ev = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#ageAssuranceEvent",
            "createdAt": "2026-12-20T00:00:00.000Z",
            "status": "pending",
            "attemptId": "attempt-b6-1",
            "initIp": "198.51.100.1",
            "initUa": "TestAgent/1.0",
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&aa_ev),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(aa_ev),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));

    let aa_purge = json!({
        "event": { "$type": "tools.ozone.moderation.defs#ageAssurancePurgeEvent", "comment": "purge pii" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&aa_purge),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(aa_purge),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let aa_cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1 AND action = 'tools.ozone.moderation.defs#ageAssuranceEvent'"#,
                &[&b5_did],
            )
            .await
            .expect("aa count")
            .get(0);
        assert_eq!(
            aa_cnt, 0,
            "{label}: B6 ageAssurancePurge must delete prior ageAssuranceEvent rows"
        );
    }

    // B7: modEventTag with durationInHours inserts into public.expiring_tag; removing deletes it.
    let tag_add = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": ["b7-temp"], "remove": [], "durationInHours": 2 },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&tag_add),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(tag_add),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.expiring_tag WHERE did = $1 AND tag = 'b7-temp'"#,
                &[&b5_did],
            )
            .await
            .expect("b7 add count")
            .get(0);
        assert_eq!(
            cnt, 1,
            "{label}: B7 timed tag must insert into public.expiring_tag"
        );
    }
    let tag_rem = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": [], "remove": ["b7-temp"] },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": b5_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, _) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&tag_rem),
    )
    .await;
    let (rs_st, _) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(tag_rem),
    )
    .await;
    assert_eq!((ts_st, rs_st.as_u16()), (200, 200));
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.expiring_tag WHERE did = $1 AND tag = 'b7-temp'"#,
                &[&b5_did],
            )
            .await
            .expect("b7 rem count")
            .get(0);
        assert_eq!(
            cnt, 0,
            "{label}: B7 removing tag must delete expiring_tag row"
        );
    }

    // C5: modEventReport optional appeal* fields (populated in meta by appeal flows) serialize
    // identically via getEvent on both TS Ozone and rsky.
    let c5_meta = json!({
        "reportType": "com.atproto.moderation.defs#reasonAppeal",
        "appealSubmittedBy": b5_did,
        "appealActionType": "tools.ozone.moderation.defs#modEventLabel",
        "appealActionId": 77,
        "appealLabel": "spam",
    });
    let mut c5_ids = Vec::new();
    for pool in [&ts_pool, &rsky_pool] {
        let conn = pool.get().await.expect("pg");
        let id: i32 = conn
            .query_one(
                r#"INSERT INTO public.moderation_event
                    (action, "subjectType", "subjectDid", comment, "createdAt", "createdBy", meta)
                   VALUES ('tools.ozone.moderation.defs#modEventReport', 'com.atproto.admin.defs#repoRef',
                           $1, 'c5 appeal', '2026-12-20T00:00:00.000Z', $1, $2)
                   RETURNING id"#,
                &[&b5_did, &c5_meta],
            )
            .await
            .expect("insert c5 report event")
            .get(0);
        c5_ids.push(id);
    }
    let (ts_st, ts_c5) = send_ts(
        &client,
        ts,
        "GET",
        &format!("/xrpc/tools.ozone.moderation.getEvent?id={}", c5_ids[0]),
        &auth,
        None,
    )
    .await;
    let (rs_st, rs_c5) = send_json(
        &rsky_app,
        "GET",
        &format!("/xrpc/tools.ozone.moderation.getEvent?id={}", c5_ids[1]),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (200, 200),
        "c5 getEvent: ts={ts_c5} rs={rs_c5}"
    );
    for (key, expected) in [
        ("appealSubmittedBy", json!(b5_did)),
        (
            "appealActionType",
            json!("tools.ozone.moderation.defs#modEventLabel"),
        ),
        ("appealActionId", json!(77)),
        ("appealLabel", json!("spam")),
    ] {
        assert_eq!(
            rs_c5["event"][key], expected,
            "C5 rsky modEventReport.{key} mismatch: {}",
            rs_c5["event"]
        );
        assert_eq!(
            rs_c5["event"][key], ts_c5["event"][key],
            "C5 modEventReport.{key} mismatch vs TS: rs={} ts={}",
            rs_c5["event"], ts_c5["event"]
        );
    }

    // B1: $type-first subject parsing rejects missing/unknown $type on BOTH and fails closed on convoRef.
    let b1_did = "did:plc:auditb1subj0000000000001";
    for (label, subj) in [
        ("missing_type", json!({ "did": b1_did })),
        (
            "unknown_type",
            json!({ "$type": "com.example.unknown#ref", "did": b1_did }),
        ),
    ] {
        let body = json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": label },
            "subject": subj,
            "createdBy": LABELER_DID,
        });
        let (ts_st, ts_b) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&body),
        )
        .await;
        let (rs_st, rs_b) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (400, 400),
            "B1 {label} must return 400 on both: ts={ts_b} rs={rs_b}"
        );
    }
    let convo_td = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "convo fail closed" },
        "subject": { "$type": "chat.bsky.convo.defs#convoRef", "did": b1_did, "convoId": "convo-1" },
        "createdBy": LABELER_DID,
    });
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(convo_td),
    )
    .await;
    assert_eq!(
        rs_st,
        StatusCode::BAD_REQUEST,
        "B1 convoRef must be 400: {rs_b}"
    );
    assert_eq!(rs_b["message"], "Invalid subject");
    let rs_conn = rsky_pool.get().await.expect("rsky pg");
    let b1_cnt: i64 = rs_conn
        .query_one(
            r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1"#,
            &[&b1_did],
        )
        .await
        .expect("b1 count")
        .get(0);
    assert_eq!(
        b1_cnt, 0,
        "B1 rejected subjects must write zero moderation events"
    );

    // C4: queryEvents rejects unknown event types with 400 Invalid event type on both TS and rsky.
    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "GET",
        "/xrpc/tools.ozone.moderation.queryEvents?types=notARealType",
        &auth,
        None,
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "GET",
        "/xrpc/tools.ozone.moderation.queryEvents?types=notARealType",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (400, 400),
        "C4 invalid queryEvents types must be 400 on both: ts={ts_b} rs={rs_b}"
    );
    assert_eq!(rs_b["message"], "Invalid event type");

    // Review polish #3: ageAssurance* events reject non-repo (strongRef) subjects with 400 on both
    // TS and rsky, and ageAssurancePurgeEvent on a record deletes ZERO prior ageAssuranceEvent rows.
    let aa_rec_did = "did:plc:pr393aarec000000000001";
    let aa_rec_uri = format!("at://{aa_rec_did}/app.bsky.feed.post/aarec1");
    let seed_aa = json!({
        "event": {
            "$type": "tools.ozone.moderation.defs#ageAssuranceEvent",
            "status": "assured",
            "attemptId": "aa-rec-guard-1",
            "createdAt": "2026-12-18T12:00:00.000Z",
        },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": aa_rec_did },
        "createdBy": LABELER_DID,
    });
    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&seed_aa),
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(seed_aa),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (200, 200),
        "seed ageAssuranceEvent on repo: ts={ts_b} rs={rs_b}"
    );
    for (label, event_obj) in [
        (
            "ageAssuranceEvent",
            json!({
                "$type": "tools.ozone.moderation.defs#ageAssuranceEvent",
                "status": "assured",
                "attemptId": "aa-rec-guard-2",
                "createdAt": "2026-12-18T12:01:00.000Z",
            }),
        ),
        (
            "ageAssuranceOverrideEvent",
            json!({
                "$type": "tools.ozone.moderation.defs#ageAssuranceOverrideEvent",
                "status": "assured",
                "comment": "override on record",
            }),
        ),
        (
            "ageAssurancePurgeEvent",
            json!({
                "$type": "tools.ozone.moderation.defs#ageAssurancePurgeEvent",
                "comment": "purge on record",
            }),
        ),
    ] {
        let body = json!({
            "event": event_obj,
            "subject": { "$type": "com.atproto.repo.strongRef", "uri": aa_rec_uri, "cid": valid_cid },
            "createdBy": LABELER_DID,
        });
        let (ts_st, ts_b) = send_ts(
            &client,
            ts,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            &auth,
            Some(&body),
        )
        .await;
        let (rs_st, rs_b) = send_json(
            &rsky_app,
            "POST",
            "/xrpc/tools.ozone.moderation.emitEvent",
            Some(&auth),
            Some(body),
        )
        .await;
        assert_eq!(
            (ts_st, rs_st.as_u16()),
            (400, 400),
            "{label} on strongRef must return 400 on both: ts={ts_b} rs={rs_b}"
        );
    }
    for (label, pool) in [("ts", &ts_pool), ("rsky", &rsky_pool)] {
        let conn = pool.get().await.expect("pg");
        let aa_cnt: i64 = conn
            .query_one(
                r#"SELECT count(*) FROM public.moderation_event WHERE "subjectDid" = $1 AND action = 'tools.ozone.moderation.defs#ageAssuranceEvent'"#,
                &[&aa_rec_did],
            )
            .await
            .expect("aa count")
            .get(0);
        assert_eq!(
            aa_cnt, 1,
            "{label}: rejected record ageAssurancePurgeEvent must not delete repo ageAssuranceEvent rows"
        );
    }

    // Review polish #4: non-empty subjectBlobCids on repoRef returns 400 on both TS and rsky.
    let repo_blob_body = json!({
        "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "repo blobs invalid" },
        "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": aa_rec_did },
        "subjectBlobCids": [valid_cid],
        "createdBy": LABELER_DID,
    });
    let (ts_st, ts_b) = send_ts(
        &client,
        ts,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        &auth,
        Some(&repo_blob_body),
    )
    .await;
    let (rs_st, rs_b) = send_json(
        &rsky_app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&auth),
        Some(repo_blob_body),
    )
    .await;
    assert_eq!(
        (ts_st, rs_st.as_u16()),
        (400, 400),
        "repoRef with subjectBlobCids must return 400 on both: ts={ts_b} rs={rs_b}"
    );
    assert_eq!(rs_b["message"], "Blobs do not apply to repo subjects");
}
