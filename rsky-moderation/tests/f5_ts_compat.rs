#![cfg(all(feature = "postgres", feature = "http"))]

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
use rsky_moderation::store::space_pg::PgSpaceModStore;
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::Did;
use rsky_oauth::service_jwt::{
    create_service_jwt, ServiceJwtError, ServiceJwtPayload, SigningKeyResolver,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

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

fn make_jwt(iss: &str, lxm: &str) -> String {
    let sk = secret_key_from_hex(SIGNING_KEY_HEX).expect("sk");
    let payload = ServiceJwtPayload {
        iss: iss.to_owned(),
        aud: LABELER_DID.to_owned(),
        exp: 1_800_000_600,
        iat: Some(1_800_000_000),
        lxm: Some(lxm.to_owned()),
        jti: Some("f5-jti".to_owned()),
    };
    create_service_jwt(&payload, SECP256K1_JWT_ALG, |msg| {
        sign_sha256_bytes(msg, &sk)
            .map(|sig| sig.to_vec())
            .map_err(|_| ServiceJwtError::BadJwtSignature)
    })
    .expect("jwt")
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
    let spaces = Arc::new(PgSpaceModStore::new(pool.clone()));
    let tenant = TenantConfig {
        labeler_did: Did::parse(LABELER_DID).expect("did"),
        public_url: "http://localhost:3000".to_owned(),
        appview_url: None,
        appview_did: None,
        pds_url: None,
        pds_did: None,
        signing_key_hex: Some(SIGNING_KEY_HEX.to_owned()),
        service_tokens: ServiceTokens {
            moderator_app_token: None,
            peer_moderator_token: None,
            legacy_basic_admin_password: Some(ADMIN_PASS.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let clock = Arc::new(FakeClock::new(
        Utc.timestamp_opt(1_800_000_050, 0).single().expect("ts"),
    ));
    let authorizer = Arc::new(OzoneMemberAuthorizer::with_store(ozone.clone()));
    let host = Arc::new(OzoneHost::new(
        tenant,
        authorizer,
        clock,
        ModerationStorage::Postgres {
            ozone: ozone.clone(),
            spaces,
        },
    ));
    let app = build_router(AppState {
        host,
        key_resolver: Arc::new(StaticResolver(test_did_key())),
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

#[test]
#[ignore = "requires-oracle"]
fn oracle_f5_fixture_sha256_manifest_integrity() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ts-ozone-0.10.9");
    let manifest =
        std::fs::read_to_string(dir.join("SHA256SUMS")).expect("SHA256SUMS manifest must exist");
    let mut verified = 0usize;
    for line in manifest.lines().filter(|l| !l.trim().is_empty()) {
        let (expected_hex, filename) = line
            .split_once("  ")
            .expect("SHA256SUMS line format '<hex>  <filename>'");
        let bytes = std::fs::read(dir.join(filename))
            .unwrap_or_else(|e| panic!("missing fixture file {filename}: {e}"));
        let actual_hex = to_hex(&Sha256::digest(&bytes));
        assert_eq!(
            actual_hex, expected_hex,
            "fixture hash mismatch for {filename}"
        );
        verified += 1;
    }
    assert!(
        verified >= 2,
        "expected at least 2 hash-pinned fixture files"
    );
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_f5_account_takedown_lifecycle_parity() {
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

    // Verify repo_push_event was enqueued in Postgres with BSKY-SUSPEND-<id> ref
    let pg = pool.get().await.expect("pg");
    let push_row = pg
        .query_one(
            r#"SELECT "eventType", "takedownRef" FROM public.repo_push_event WHERE "subjectDid" = $1"#,
            &[&SUBJECT_DID],
        )
        .await
        .expect("repo_push_event row");
    let event_type: String = push_row.get(0);
    let takedown_ref: Option<String> = push_row.get(1);
    assert_eq!(event_type, "pds_takedown");
    assert!(
        takedown_ref
            .as_deref()
            .is_some_and(|r| r.starts_with("BSKY-SUSPEND-")),
        "expected BSKY-SUSPEND-<id>, got {takedown_ref:?}"
    );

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
async fn oracle_f5_label_apply_negate_and_query_labels_parity() {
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
async fn oracle_f5_query_statuses_and_events_combinatorial_parity() {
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
async fn oracle_f5_member_rbac_matrix_parity() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (app, ozone, _pool) = build_rsky_app(&harness.pg_url).await;
    let now = Utc.timestamp_opt(1_800_000_000, 0).single().expect("ts");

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

    // 1. Triage CAN escalate, CANNOT takedown (403)
    let triage_jwt = format!(
        "Bearer {}",
        make_jwt(TRIAGE_DID, "tools.ozone.moderation.emitEvent")
    );
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&triage_jwt),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "triage" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": TRIAGE_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&triage_jwt),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "nope" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": TRIAGE_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Moderator CANNOT take down app.bsky.feed.generator (403); Admin CAN (200)
    let feedgen_uri = format!("at://{SUBJECT_DID}/app.bsky.feed.generator/whats-hot");
    let mod_jwt = format!(
        "Bearer {}",
        make_jwt(MOD_DID, "tools.ozone.moderation.emitEvent")
    );
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&mod_jwt),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "mod td" },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": feedgen_uri,
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            },
            "createdBy": MOD_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let admin_jwt = format!(
        "Bearer {}",
        make_jwt(ADMIN_DID, "tools.ozone.moderation.emitEvent")
    );
    let (st, _) = send_json(
        &app,
        "POST",
        "/xrpc/tools.ozone.moderation.emitEvent",
        Some(&admin_jwt),
        Some(json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "admin td" },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": feedgen_uri,
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            },
            "createdBy": ADMIN_DID
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
#[ignore = "red:track-2c:f5_safelink_inbox_communication_and_mailer_parity"]
async fn red_track2c_f5_safelink_inbox_communication_and_mailer_parity() {
    unimplemented!("Implemented in Track 2C");
}
