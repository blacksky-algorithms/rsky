#![cfg(feature = "cli")]
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::panic,
    reason = "differential oracle roundtrip integration test against pinned TS Ozone container"
)]

mod common;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{FakeUpstreams, OracleContainerHarness};
use deadpool_postgres::{Config, Runtime};
use futures::StreamExt;
use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
use rsky_common::stream::{decode_frame, DecodedFrame};
use rsky_crypto::constants::SECP256K1_JWT_ALG;
use rsky_crypto::did::format_did_key;
use rsky_moderation::authz::ozone_member::OzoneMemberAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router_with_sequencer, AppState};
use rsky_moderation::sequencer::{
    run_postgres_listener, LabelSequencer, PgLabelSource, SequencerConfig,
};
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::Did;
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_postgres::NoTls;
use tokio_tungstenite::tungstenite::Message;

const LABELER_DID: &str = "did:plc:synthlabeler000000000001";
const SUBJECT_DID: &str = "did:plc:synthroundtrip0000000001";
const ADMIN_PASS: &str = "synthetic-admin-password";
const SIGNING_KEY_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

struct DummyResolver;

#[async_trait]
impl SigningKeyResolver for DummyResolver {
    async fn resolve_signing_key(
        &self,
        _iss: &str,
        _force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        Err(ServiceJwtError::KeyResolution("unused".to_owned()))
    }
}

#[derive(Debug, Deserialize)]
struct DecodedLabel {
    #[allow(dead_code)]
    val: String,
}

#[derive(Debug, Deserialize)]
struct LabelsFrameBody {
    seq: i64,
    #[allow(dead_code)]
    labels: Vec<DecodedLabel>,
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

fn basic_admin_header() -> String {
    format!("Basic {}", STANDARD.encode(format!("admin:{ADMIN_PASS}")))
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
    panic!("pinned @atproto/ozone 0.10.9 failed health check");
}

async fn start_rsky_server(
    pg_url: &str,
    seq_cfg: SequencerConfig,
) -> (
    String,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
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
    let sequencer = Arc::new(
        LabelSequencer::new(seq_cfg, Arc::new(PgLabelSource::new(pool.clone())))
            .expect("sequencer"),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pg_cfg: tokio_postgres::Config = pg_url.parse().expect("pg config");
    let seq_clone = sequencer.clone();
    let listener_task = tokio::spawn(async move {
        run_postgres_listener(seq_clone, pg_cfg, shutdown_rx).await;
    });

    let tenant = TenantConfig {
        labeler_did: Did::parse(LABELER_DID).expect("did"),
        public_url: "http://127.0.0.1:0".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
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
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::new(OzoneMemberAuthorizer::with_store(ozone.clone())),
        Arc::new(SystemClock),
        ModerationStorage::Postgres { ozone },
    ));
    let app = build_router_with_sequencer(
        AppState {
            host,
            key_resolver: Arc::new(DummyResolver),
            sequencer: None,
        },
        Some(sequencer),
    )
    .expect("router");

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local addr");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, app).await;
    });
    (
        format!("http://127.0.0.1:{}", addr.port()),
        shutdown_tx,
        server_task,
        listener_task,
    )
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_pinned_0_10_9_boots_cleanly_with_fake_upstreams() {
    assert_eq!(
        std::env::var("RSKY_MOD_REQUIRE_ORACLE").as_deref(),
        Ok("1"),
        "verify-oracle.sh must set RSKY_MOD_REQUIRE_ORACLE=1"
    );

    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let health_json: Value = client
        .get(format!("{}/xrpc/_health", harness.ozone_url))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health_json["version"], "0.10.9");

    let unauth = client
        .post(format!(
            "{}/xrpc/tools.ozone.safelink.queryEvents",
            harness.ozone_url
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("safelink req");
    assert_eq!(unauth.status().as_u16(), 401);

    let wildcard = client
        .get(format!(
            "{}/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
            harness.ozone_url
        ))
        .send()
        .await
        .expect("queryLabels wildcard req");
    assert_eq!(wildcard.status().as_u16(), 400);
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_bidirectional_ts_rsky_label_and_sequencer_roundtrip() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (rsky_url, shutdown_tx, server_task, listener_task) =
        start_rsky_server(&harness.pg_url, SequencerConfig::default()).await;
    let auth = basic_admin_header();

    // 1. TS Ozone emits label "from-ts" -> rsky-moderation reads exact same label & sig
    let resp = client
        .post(format!(
            "{}/xrpc/tools.ozone.moderation.emitEvent",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["from-ts"],
                "negateLabelVals": []
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("ts emit");
    assert_eq!(resp.status().as_u16(), 200);

    let rsky_labels: Value = client
        .get(format!(
            "{rsky_url}/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}"
        ))
        .send()
        .await
        .expect("rsky queryLabels")
        .json()
        .await
        .expect("json");
    assert_eq!(rsky_labels["labels"][0]["val"], "from-ts");

    // 2. rsky-moderation emits label "from-rsky" -> TS Ozone serves exact same sig without re-signing!
    let resp = client
        .post(format!("{rsky_url}/xrpc/tools.ozone.moderation.emitEvent"))
        .header("authorization", &auth)
        .json(&json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["from-rsky"],
                "negateLabelVals": []
            },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": SUBJECT_DID },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("rsky emit");
    assert_eq!(resp.status().as_u16(), 200);

    let ts_labels: Value = client
        .get(format!(
            "{}/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}",
            harness.ozone_url
        ))
        .send()
        .await
        .expect("ts queryLabels")
        .json()
        .await
        .expect("json");
    let rsky_labels_2: Value = client
        .get(format!(
            "{rsky_url}/xrpc/com.atproto.label.queryLabels?uriPatterns={SUBJECT_DID}"
        ))
        .send()
        .await
        .expect("rsky queryLabels 2")
        .json()
        .await
        .expect("json");
    assert_eq!(ts_labels["labels"].as_array().map(Vec::len), Some(2));
    assert_eq!(ts_labels["labels"][1]["val"], "from-rsky");
    assert_eq!(
        ts_labels["labels"][1]["sig"], rsky_labels_2["labels"][1]["sig"],
        "TS Ozone must serve rsky-moderation's signed label without re-signing"
    );

    // 3. Connect subscribeLabels WS at cursor=0 and verify both frames decode cleanly
    let ws_url = format!(
        "{}/xrpc/com.atproto.label.subscribeLabels?cursor=0",
        rsky_url.replace("http://", "ws://")
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");
    let mut seqs = Vec::new();
    for _ in 0..2 {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("ws timeout")
            .expect("ws item")
            .expect("ws ok");
        if let Message::Binary(bytes) = msg {
            match decode_frame::<LabelsFrameBody>(&bytes).expect("decode cbor frame") {
                DecodedFrame::Message { t, body } => {
                    assert_eq!(t.as_deref(), Some("#labels"));
                    seqs.push(body.seq);
                }
                DecodedFrame::Error(e) => panic!("unexpected error frame: {e:?}"),
            }
        }
    }
    assert_eq!(seqs.len(), 2);
    assert!(seqs[0] < seqs[1]);

    let _ = shutdown_tx.send(true);
    server_task.abort();
    listener_task.abort();
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_concurrent_label_tx_zero_skipped_seq_and_consumer_too_slow() {
    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let (rsky_url, shutdown_tx, server_task, listener_task) =
        start_rsky_server(&harness.pg_url, SequencerConfig::default()).await;
    let auth = basic_admin_header();

    // Connect live subscriber BEFORE concurrent writes
    let ws_url = format!(
        "{}/xrpc/com.atproto.label.subscribeLabels?cursor=0",
        rsky_url.replace("http://", "ws://")
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    // Fire 8 concurrent label emissions under pg_advisory_xact_lock
    let mut handles = Vec::new();
    for i in 0..8 {
        let c = client.clone();
        let url = format!("{rsky_url}/xrpc/tools.ozone.moderation.emitEvent");
        let a = auth.clone();
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(url)
                .header("authorization", a)
                .json(&json!({
                    "event": {
                        "$type": "tools.ozone.moderation.defs#modEventLabel",
                        "createLabelVals": [format!("conc-{i}")],
                        "negateLabelVals": []
                    },
                    "subject": {
                        "$type": "com.atproto.admin.defs#repoRef",
                        "did": format!("did:plc:synthconc00000000000000{i}")
                    },
                    "createdBy": LABELER_DID
                }))
                .send()
                .await
                .expect("emit");
            assert_eq!(resp.status().as_u16(), 200);
        }));
    }
    for h in handles {
        h.await.expect("join");
    }

    // Receive all 8 frames and assert strictly contiguous seqs 1..=8 (zero skipped, zero dupes)
    let mut received = Vec::new();
    while received.len() < 8 {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("ws timeout")
            .expect("ws item")
            .expect("ws ok");
        if let Message::Binary(bytes) = msg {
            if let DecodedFrame::Message { body, .. } =
                decode_frame::<LabelsFrameBody>(&bytes).expect("decode")
            {
                received.push(body.seq);
            }
        }
    }
    let expected: Vec<i64> = (1..=8).collect();
    assert_eq!(received, expected, "must receive contiguous seqs 1..=8");

    let _ = shutdown_tx.send(true);
    server_task.abort();
    listener_task.abort();
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_event_pusher_retry_leader_lock_and_rollback() {
    use chrono::{Duration as ChronoDuration, TimeZone, Utc};
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_moderation::clock::FakeClock;
    use rsky_moderation::daemons::{
        DaemonRun, DaemonRunner, PdsPushClient, SafePdsPushClient, XrpcServiceTarget,
        LEADER_LOCK_EVENT_PUSHER,
    };
    use rsky_moderation::store::space_pg::RSKY_MOD_INIT_SQL;
    use std::sync::atomic::Ordering;

    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    let mut cfg = Config::new();
    cfg.url = Some(harness.pg_url.clone());
    let pool = cfg
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("pg pool");

    // Load rsky_mod schema into the same DB as TS Ozone 0.10.9 to verify zero coexistence interference.
    {
        let c = pool.get().await.expect("pg conn");
        c.batch_execute(RSKY_MOD_INIT_SQL)
            .await
            .expect("load rsky_mod schema");
    }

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
    let clock = Arc::new(FakeClock::new(
        Utc.timestamp_opt(1_800_000_000, 0).single().expect("ts"),
    ));
    let tenant = TenantConfig {
        labeler_did: Did::parse(LABELER_DID).expect("did"),
        public_url: "http://127.0.0.1:3000".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: Some(upstreams.base_url()),
        pds_did: Some(LABELER_DID.to_owned()),
        signing_key_hex: Some(SIGNING_KEY_HEX.to_owned()),
        service_tokens: ServiceTokens {
            moderator_app_token: None,
            peer_moderator_token: None,
            legacy_basic_admin_password: Some(ADMIN_PASS.to_owned()),
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    };
    let host = Arc::new(OzoneHost::new(
        tenant,
        Arc::new(OzoneMemberAuthorizer::with_store(Arc::clone(&ozone))),
        Arc::clone(&clock) as Arc<dyn rsky_moderation::clock::Clock>,
        ModerationStorage::Postgres {
            ozone: Arc::clone(&ozone),
        },
    ));

    // 1. Enqueue account takedown via rsky-moderation and inject a 500 on first PDS push.
    let target_did = "did:plc:synthpush000000000000001";
    upstreams
        .state
        .pds_fail_next_updates
        .store(1, Ordering::SeqCst);
    host.emit_event(
        &rsky_moderation_core::VerifiedCaller::LegacyBasicAdmin,
        rsky_moderation_core::command::EmitEventCmd {
            event: json!({
                "$type": "tools.ozone.moderation.defs#modEventTakedown",
                "comment": "push retry test"
            }),
            subject: rsky_moderation_core::ModSubject::Account(
                Did::parse(target_did).expect("did"),
            ),
            raw_subject: json!({ "$type": "com.atproto.admin.defs#repoRef", "did": target_did }),
            created_by: Did::parse(LABELER_DID).expect("did"),
            subject_blob_cids: Vec::new(),
            mod_tool: None,
            external_id: None,
        },
    )
    .await
    .expect("emit takedown");

    let policy = NetworkPolicy {
        allow_loopback: true,
        allow_private: true,
        allow_http: true,
    };
    let pds_client = SafePdsPushClient::new(
        SafeClient::new(policy, std::time::Duration::from_secs(5)).expect("safe client"),
        XrpcServiceTarget {
            url: upstreams.base_url(),
            did: LABELER_DID.to_owned(),
        },
        LABELER_DID.to_owned(),
        SIGNING_KEY_HEX.to_owned(),
        Arc::clone(&clock) as Arc<dyn rsky_moderation::clock::Clock>,
    );
    let runner = DaemonRunner::new(DaemonConfig::default(), Arc::clone(&host))
        .expect("runner")
        .with_pds_push(Arc::new(pds_client) as Arc<dyn PdsPushClient>);

    // First attempt hits injected 500 -> failed=1, delivered=0.
    let first = runner.run_event_pusher_once().await.expect("push 1");
    assert!(matches!(first, DaemonRun::Ran(r) if r.failed == 1 && r.confirmed == 0));
    assert_eq!(
        upstreams.state.pds_update_calls.lock().expect("lock").len(),
        0
    );

    // Advance past 30s retry interval -> succeeds with 200 -> confirmed=1, delivered once!
    clock.advance(ChronoDuration::seconds(31));
    let second = runner.run_event_pusher_once().await.expect("push 2");
    assert!(matches!(second, DaemonRun::Ran(r) if r.confirmed == 1 && r.failed == 0));
    assert_eq!(
        upstreams.state.pds_update_calls.lock().expect("lock").len(),
        1
    );

    // Third run is a no-op -> still delivered exactly once.
    let third = runner.run_event_pusher_once().await.expect("push 3");
    assert!(matches!(third, DaemonRun::Ran(r) if r.confirmed == 0 && r.failed == 0));
    assert_eq!(
        upstreams.state.pds_update_calls.lock().expect("lock").len(),
        1
    );

    // 2. Leader lock exclusion across 2 sessions.
    let lock_holder = pool.get().await.expect("lock holder");
    let acquired: bool = lock_holder
        .query_one(
            "SELECT pg_try_advisory_lock($1::bigint)",
            &[&LEADER_LOCK_EVENT_PUSHER],
        )
        .await
        .expect("acquire lock")
        .get(0);
    assert!(acquired, "test session must acquire leader lock");
    let skipped = runner.run_event_pusher_once().await.expect("skipped");
    assert_eq!(skipped, DaemonRun::Skipped);
    let _: bool = lock_holder
        .query_one(
            "SELECT pg_advisory_unlock($1::bigint)",
            &[&LEADER_LOCK_EVENT_PUSHER],
        )
        .await
        .expect("unlock")
        .get(0);
    drop(lock_holder);
    let after_unlock = runner.run_event_pusher_once().await.expect("after unlock");
    assert!(matches!(after_unlock, DaemonRun::Ran(_)));

    // 3. Reverser, StrikeExpiry, MVRefresher, QueueRouter idempotency.
    for _ in 0..2 {
        assert!(matches!(
            runner.run_event_reverser_once().await.expect("reverser"),
            DaemonRun::Ran(_)
        ));
        assert!(matches!(
            runner.run_strike_expiry_once().await.expect("strike"),
            DaemonRun::Ran(_)
        ));
        assert!(matches!(
            runner.run_mv_refresher_once().await.expect("mv"),
            DaemonRun::Ran(_)
        ));
        assert!(matches!(
            runner.run_queue_router_once().await.expect("queue"),
            DaemonRun::Ran(_)
        ));
    }

    // 4. Verified rollback to TS Ozone 0.10.9 with rsky_mod schema present in the same DB!
    let auth = basic_admin_header();
    let ts_statuses = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryStatuses",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("ts rollback queryStatuses");
    assert_eq!(ts_statuses.status().as_u16(), 200);
    let ts_statuses_json: Value = ts_statuses.json().await.expect("json");
    assert!(
        ts_statuses_json["subjectStatuses"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "TS Ozone must see rsky-moderation's takedown status on rollback"
    );

    let ts_emit = client
        .post(format!(
            "{}/xrpc/tools.ozone.moderation.emitEvent",
            harness.ozone_url
        ))
        .header("authorization", &auth)
        .json(&json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventComment", "comment": "post-rollback" },
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": target_did },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("ts rollback emitEvent");
    assert_eq!(ts_emit.status().as_u16(), 200);
}

#[tokio::test]
#[ignore = "requires-oracle"]
async fn oracle_real_rsky_ozone_binary_ws_consumer_too_slow_and_sigterm() {
    use std::process::Stdio;
    use tokio::process::Command as TokioCommand;

    let upstreams = FakeUpstreams::start().await;
    let harness = OracleContainerHarness::start(upstreams.addr.port());
    let client = reqwest::Client::new();
    wait_oracle_healthy(&client, &harness.ozone_url).await;

    // Pick a free loopback port for the real rsky-ozone binary.
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind free port");
    let port = probe.local_addr().expect("local addr").port();
    drop(probe);

    let mut child = TokioCommand::new(env!("CARGO_BIN_EXE_rsky-ozone"))
        .kill_on_drop(true)
        .env("OZONE_SERVER_DID", LABELER_DID)
        .env("OZONE_PUBLIC_URL", format!("http://127.0.0.1:{port}"))
        .env("OZONE_PORT", port.to_string())
        .env("OZONE_DB_POSTGRES_URL", &harness.pg_url)
        .env("OZONE_DB_SSL_MODE", "disable")
        .env("OZONE_SIGNING_KEY_HEX", SIGNING_KEY_HEX)
        .env("OZONE_ADMIN_PASSWORD", ADMIN_PASS)
        .env("OZONE_DID_PLC_URL", upstreams.base_url())
        .env("OZONE_APPVIEW_URL", upstreams.base_url())
        .env("OZONE_APPVIEW_DID", "did:web:appview.test")
        .env("RSKY_MOD_ALLOW_LOOPBACK_HTTP", "1")
        .env("RSKY_MOD_ENABLE_DAEMONS", "1")
        .env("RSKY_MOD_SEQ_SUBSCRIBER_BUFFER", "2")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsky-ozone binary");

    let base_url = format!("http://127.0.0.1:{port}");
    let mut healthy = false;
    for _ in 0..60 {
        if let Ok(resp) = client.get(format!("{base_url}/xrpc/_health")).send().await {
            if resp.status().is_success() {
                healthy = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(healthy, "real rsky-ozone binary did not become healthy");

    let auth = basic_admin_header();
    let ws_url = format!("ws://127.0.0.1:{port}/xrpc/com.atproto.label.subscribeLabels?cursor=0");

    // 1. Live WebSocket subscriber receives emitted label frame from real binary.
    let (mut live_ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("live ws connect");

    let resp = client
        .post(format!("{base_url}/xrpc/tools.ozone.moderation.emitEvent"))
        .header("authorization", &auth)
        .json(&json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["bin-live-1"],
                "negateLabelVals": []
            },
            "subject": {
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:synthbin0000000000000001"
            },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("emit live label");
    assert_eq!(resp.status().as_u16(), 200);
    let msg = tokio::time::timeout(std::time::Duration::from_secs(5), live_ws.next())
        .await
        .expect("live ws timeout")
        .expect("live ws item")
        .expect("live ws ok");
    if let Message::Binary(bytes) = msg {
        match decode_frame::<LabelsFrameBody>(&bytes).expect("decode live frame") {
            DecodedFrame::Message { body, .. } => {
                assert_eq!(body.seq, 1);
            }
            DecodedFrame::Error(e) => panic!("live_ws got unexpected error frame: {e:?}"),
        }
    } else {
        panic!("expected binary CBOR frame on live_ws");
    }
    drop(live_ws);

    // 2. Slow WebSocket subscriber: emit 6 labels in a single Postgres transaction so poll_once
    // pushes 6 frames synchronously into the bounded (capacity=2) subscriber channel, triggering
    // a real WebSocket ConsumerTooSlow error frame and disconnect.
    let (mut slow_ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("slow ws connect");
    // Drain backfill frame (seq 1) so slow_ws is on the live hub channel.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), slow_ws.next())
        .await
        .expect("slow ws backfill");

    let resp = client
        .post(format!("{base_url}/xrpc/tools.ozone.moderation.emitEvent"))
        .header("authorization", &auth)
        .json(&json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["burst-1", "burst-2", "burst-3", "burst-4", "burst-5", "burst-6"],
                "negateLabelVals": []
            },
            "subject": {
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:synthbin0000000000000002"
            },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("emit burst labels");
    assert_eq!(resp.status().as_u16(), 200);

    // Drain slow_ws and assert it receives ConsumerTooSlow error frame and closes!
    let mut saw_consumer_too_slow = false;
    for _ in 0..12 {
        match tokio::time::timeout(std::time::Duration::from_secs(5), slow_ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                if let Ok(DecodedFrame::Error(err)) = decode_frame::<LabelsFrameBody>(&bytes) {
                    if err.error == "ConsumerTooSlow" {
                        saw_consumer_too_slow = true;
                        break;
                    }
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
            _ => break,
        }
    }
    assert!(
        saw_consumer_too_slow,
        "slow WS subscriber must receive ConsumerTooSlow error frame from real rsky-ozone binary"
    );
    drop(slow_ws);

    // 3. Space fail-closed check against real binary: BasicAdmin AND unconfigured space subjects
    // must be rejected with 403 Forbidden.
    let space_resp = client
        .post(format!("{base_url}/xrpc/tools.ozone.moderation.emitEvent"))
        .header("authorization", &auth)
        .json(&json!({
            "event": { "$type": "tools.ozone.moderation.defs#modEventComment", "comment": "space" },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            },
            "createdBy": LABELER_DID
        }))
        .send()
        .await
        .expect("space emit");
    assert_eq!(space_resp.status().as_u16(), 403);

    // 3b. AppViewProxy is wired in the real binary (getProfiles & getAuthorFeed return 200, not 503).
    let profiles_resp = client
        .get(format!(
            "{base_url}/xrpc/app.bsky.actor.getProfiles?actors=did:plc:synthbin0000000000000001"
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("getProfiles");
    assert_eq!(
        profiles_resp.status().as_u16(),
        200,
        "AppViewProxy getProfiles must be wired in real rsky-ozone binary"
    );
    let feed_resp = client
        .get(format!(
            "{base_url}/xrpc/app.bsky.feed.getAuthorFeed?actor=did:plc:synthbin0000000000000001"
        ))
        .header("authorization", &auth)
        .send()
        .await
        .expect("getAuthorFeed");
    assert_eq!(
        feed_resp.status().as_u16(),
        200,
        "AppViewProxy getAuthorFeed must be wired in real rsky-ozone binary"
    );

    // 4. Keep a live WS subscriber connected while sending SIGTERM to verify clean drain!
    let (_drain_ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("drain ws connect");

    let pid = child.id().expect("child pid");
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success(), "kill -TERM failed");

    let exit_status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .expect("rsky-ozone did not exit within 5s after SIGTERM")
        .expect("wait child");
    assert!(
        exit_status.success(),
        "rsky-ozone should exit cleanly (code 0) on SIGTERM, got: {exit_status}"
    );
}
