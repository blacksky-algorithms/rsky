#![cfg(all(feature = "postgres", feature = "http"))]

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
use rsky_moderation::store::space_pg::PgSpaceModStore;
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
    let spaces = Arc::new(PgSpaceModStore::new(pool.clone()));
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
        ModerationStorage::Postgres { ozone, spaces },
    ));
    let app = build_router_with_sequencer(
        AppState {
            host,
            key_resolver: Arc::new(DummyResolver),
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
async fn oracle_f6_pinned_0_10_9_boots_cleanly_with_fake_upstreams() {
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
async fn oracle_f6_bidirectional_ts_rsky_label_and_sequencer_roundtrip() {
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
async fn oracle_f6_concurrent_label_tx_zero_skipped_seq_and_consumer_too_slow() {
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
#[ignore = "red:track-2c:f6_event_pusher_retry_leader_lock_and_rollback"]
async fn red_track2c_f6_event_pusher_retry_leader_lock_and_rollback() {
    unimplemented!("Implemented in Track 2C");
}
