mod common;

use common::{FakeUpstreams, OracleContainerHarness};
use serde_json::Value;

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

    let mut healthy = false;
    let mut health_json = Value::Null;
    for _ in 0..60 {
        if let Ok(resp) = client
            .get(format!("{}/xrpc/_health", harness.ozone_url))
            .send()
            .await
        {
            if resp.status().is_success() {
                health_json = resp.json().await.expect("health json");
                healthy = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(healthy, "pinned @atproto/ozone 0.10.9 failed health check");
    assert_eq!(health_json["version"], "0.10.9");

    // Verify safelink.queryEvents requires auth in 0.10.9
    let unauth = client
        .post(format!(
            "{}/xrpc/tools.ozone.safelink.queryEvents",
            harness.ozone_url
        ))
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("safelink req");
    assert_eq!(unauth.status().as_u16(), 401);

    // Verify queryLabels uriPatterns=* returns 400 in 0.10.9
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
#[ignore = "red:phase-1:f6_bidirectional_ts_rsky_label_and_sequencer_roundtrip"]
async fn red_phase1_f6_bidirectional_ts_rsky_label_and_sequencer_roundtrip() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:phase-1:f6_concurrent_label_tx_zero_skipped_seq_and_consumer_too_slow"]
async fn red_phase1_f6_concurrent_label_tx_zero_skipped_seq_and_consumer_too_slow() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:track-2c:f6_event_pusher_retry_leader_lock_and_rollback"]
async fn red_track2c_f6_event_pusher_retry_leader_lock_and_rollback() {
    unimplemented!("Implemented in Track 2C");
}
