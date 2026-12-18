mod common;

use sha2::{Digest, Sha256};
use std::path::Path;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
#[ignore = "red:phase-1:f5_account_takedown_lifecycle_parity"]
async fn red_phase1_f5_account_takedown_lifecycle_parity() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:phase-1:f5_label_apply_negate_and_query_labels_parity"]
async fn red_phase1_f5_label_apply_negate_and_query_labels_parity() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:phase-1:f5_query_statuses_and_events_combinatorial_parity"]
async fn red_phase1_f5_query_statuses_and_events_combinatorial_parity() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:phase-1:f5_member_rbac_matrix_parity"]
async fn red_phase1_f5_member_rbac_matrix_parity() {
    unimplemented!("Implemented in Phase 1");
}

#[tokio::test]
#[ignore = "red:track-2c:f5_safelink_inbox_communication_and_mailer_parity"]
async fn red_track2c_f5_safelink_inbox_communication_and_mailer_parity() {
    unimplemented!("Implemented in Track 2C");
}
