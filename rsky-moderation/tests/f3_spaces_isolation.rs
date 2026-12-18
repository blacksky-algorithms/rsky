#![cfg(feature = "postgres")]

use deadpool_postgres::{Config, Runtime};
use rsky_moderation::store::ozone_pg::aux::{
    SQL_LIST_COMMUNICATION_TEMPLATES, SQL_LIST_MEMBERS, SQL_QUERY_SAFELINK_EVENTS,
};
use rsky_moderation::store::ozone_pg::daemons::SQL_FETCH_PENDING_REPO_PUSH_EVENTS;
use rsky_moderation::store::ozone_pg::events::{SQL_GET_EVENT_BY_ID, SQL_GET_SUBJECT_STATUS};
use rsky_moderation::store::ozone_pg::labels::{
    SQL_GET_ACTIVE_SIGNING_KEY, SQL_QUERY_LABELS_BY_CURSOR,
};
use rsky_moderation::store::ozone_pg::OzonePgStore;
use rsky_moderation::store::space_pg::PgSpaceModStore;
use tokio_postgres::NoTls;

fn test_pool() -> deadpool_postgres::Pool {
    let url = std::env::var("RSKY_MOD_TEST_DATABASE_URL")
        .expect("RSKY_MOD_TEST_DATABASE_URL must be set by verify-integration.sh");
    let mut cfg = Config::new();
    cfg.url = Some(url);
    cfg.create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("create pg pool")
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_schema_fingerprint_and_prepare_all_sql_constants() {
    let pool = test_pool();
    let ozone_store = OzonePgStore::new(pool.clone());
    ozone_store
        .verify_schema_fingerprint()
        .await
        .expect("public schema fingerprint must match ozone 0.10.9");

    let space_store = PgSpaceModStore::new(pool.clone());
    space_store
        .run_migrations()
        .await
        .expect("rsky_mod migrations must be idempotent");

    let client = pool.get().await.expect("pg client");
    for (name, sql) in [
        ("SQL_GET_EVENT_BY_ID", SQL_GET_EVENT_BY_ID),
        ("SQL_GET_SUBJECT_STATUS", SQL_GET_SUBJECT_STATUS),
        ("SQL_GET_ACTIVE_SIGNING_KEY", SQL_GET_ACTIVE_SIGNING_KEY),
        ("SQL_QUERY_LABELS_BY_CURSOR", SQL_QUERY_LABELS_BY_CURSOR),
        (
            "SQL_FETCH_PENDING_REPO_PUSH_EVENTS",
            SQL_FETCH_PENDING_REPO_PUSH_EVENTS,
        ),
        ("SQL_LIST_MEMBERS", SQL_LIST_MEMBERS),
        (
            "SQL_LIST_COMMUNICATION_TEMPLATES",
            SQL_LIST_COMMUNICATION_TEMPLATES,
        ),
        ("SQL_QUERY_SAFELINK_EVENTS", SQL_QUERY_SAFELINK_EVENTS),
    ] {
        client
            .prepare(sql)
            .await
            .unwrap_or_else(|e| panic!("PREPARE failed for {name}: {e}\nSQL:\n{sql}"));
    }

    // Verify rsky_mod negative sequences are strictly negative and disjoint from public.* (> 0)
    let neg_event_id: i64 = client
        .query_one(
            "SELECT nextval('rsky_mod.space_moderation_event_id_seq')",
            &[],
        )
        .await
        .expect("nextval event")
        .get(0);
    let neg_status_id: i64 = client
        .query_one(
            "SELECT nextval('rsky_mod.space_subject_status_id_seq')",
            &[],
        )
        .await
        .expect("nextval status")
        .get(0);
    assert!(neg_event_id < 0, "space event ID must be negative");
    assert!(neg_status_id < 0, "space status ID must be negative");
}

#[tokio::test]
#[ignore = "red:track-2a:f3_zero_public_leak_and_anti_oracle"]
async fn red_track2a_f3_zero_public_leak_and_anti_oracle() {
    unimplemented!("Implemented in Track 2A");
}

#[tokio::test]
#[ignore = "red:track-2a:f3_two_way_merge_property_test"]
async fn red_track2a_f3_two_way_merge_property_test() {
    unimplemented!("Implemented in Track 2A");
}

#[tokio::test]
#[ignore = "red:track-2a:f3_outbox_fifo_and_idempotency"]
async fn red_track2a_f3_outbox_fifo_and_idempotency() {
    unimplemented!("Implemented in Track 2A");
}
