//! Direct indexing and the audience refresh against a live Postgres
//! (`DATABASE_URL`), with the PLC directory and the host mocked.

use super::direct::{Known, Options, Report, Rollback, index_export, index_repo, recount_profile};
use super::prune::Pruned;
use super::refresh::{Due, due, refresh_due, run};
use super::tests::TestRepo;
use crate::SHUTDOWN;
use deadpool_postgres::Pool;
use mockito::{Matcher, ServerGuard};
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_repo::types::{RecordCreateOrUpdateOp, RecordDeleteOp, RecordWriteOp, WriteOpAction};
use serde_json::json;
use serial_test::serial;
use std::sync::atomic::Ordering;
use std::time::Duration;

const FOLLOW: &str = "app.bsky.graph.follow";
const LONG_AGO: &str = "2020-01-01T00:00:00.000Z";

/// A pool that finds tables of `schema` ahead of the shared ones.
async fn pool(schema: &str) -> Pool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}options=-csearch_path%3D{schema},public");
    let pool = crate::config::create_pg_pool(&url, crate::config::pg_pool_config(2)).unwrap();
    pool.get()
        .await
        .unwrap()
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};"
        ))
        .await
        .unwrap();
    pool
}

fn known(cutoff: &str) -> Known {
    Known {
        cutoff: cutoff.to_owned(),
        ..Known::default()
    }
}

async fn execute(pool: &Pool, sql: &str) {
    pool.get().await.unwrap().batch_execute(sql).await.unwrap();
}

async fn register_spaces(pool: &Pool, spaces: &[(&str, bool)]) {
    execute(
        pool,
        "CREATE TABLE IF NOT EXISTS audience_space (did varchar, active boolean)",
    )
    .await;
    for (did, active) in spaces {
        pool.get()
            .await
            .unwrap()
            .execute("INSERT INTO audience_space VALUES ($1, $2)", &[did, active])
            .await
            .unwrap();
    }
}

async fn forget(pool: &Pool, did: &str) {
    for (table, column) in [
        ("follow", "creator"),
        ("list_block", "creator"),
        ("list_item", "creator"),
        ("post", "creator"),
        ("record", "did"),
        ("profile_agg", "did"),
        ("wintermute.graph_revision", "uri"),
        ("wintermute.graph_export", "did"),
        ("wintermute.graph_duplicate", "uri"),
        ("wintermute.reconcile_request", "did"),
        ("wintermute.did_progress", "did"),
        ("wintermute.audience_refresh", "did"),
    ] {
        pool.get()
            .await
            .unwrap()
            .execute(
                &format!("DELETE FROM {table} WHERE strpos({column}, $1) > 0"),
                &[&did],
            )
            .await
            .unwrap();
    }
}

fn follow(rkey: &str, subject: &str) -> RecordCreateOrUpdateOp {
    RecordCreateOrUpdateOp {
        action: WriteOpAction::Create,
        collection: FOLLOW.to_owned(),
        rkey: rkey.to_owned(),
        record: serde_json::from_value(json!({
            "$type": FOLLOW,
            "subject": subject,
            "createdAt": LONG_AGO,
        }))
        .unwrap(),
    }
}

/// A follow indexed long before the repository was exported.
async fn index_old_follow(pool: &Pool, did: &str, rkey: &str, subject: &str) {
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO follow (uri, cid, creator, \"subjectDid\", \"createdAt\", \"indexedAt\") \
             VALUES ($1, 'old', $2, $3, $4, $4)",
            &[
                &format!("at://{did}/{FOLLOW}/{rkey}"),
                &did,
                &subject,
                &LONG_AGO,
            ],
        )
        .await
        .unwrap();
}

async fn followed(pool: &Pool, did: &str) -> Vec<String> {
    pool.get()
        .await
        .unwrap()
        .query(
            "SELECT \"subjectDid\" FROM follow WHERE creator = $1 ORDER BY 1",
            &[&did],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

async fn serve(server: &mut ServerGuard, did: &str, status: usize, car: Vec<u8>) {
    let id = did.replace(':', "(%3A|:)");
    server
        .mock("GET", Matcher::Regex(format!("^/{id}$")))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": server.url(),
                }],
            })
            .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("GET", "/xrpc/com.atproto.sync.getRepo")
        .match_query(Matcher::UrlEncoded("did".into(), did.into()))
        .with_status(status)
        .with_body(car)
        .create_async()
        .await;
}

fn http() -> SafeClient {
    SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(10)).unwrap()
}

/// Hours until each actor is next due.
async fn scheduled(pool: &Pool, did: &str) -> Option<(bool, f64)> {
    pool.get()
        .await
        .unwrap()
        .query_opt(
            "SELECT author, (extract(epoch FROM next_at - now()) / 3600)::float8 \
             FROM wintermute.audience_refresh WHERE did = $1",
            &[&did],
        )
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1)))
}

#[tokio::test]
async fn an_export_repairs_changed_missing_and_stale_rows() {
    let pool = pool("direct_test").await;
    let did = "did:plc:wintermute-direct";
    forget(&pool, did).await;
    let mut repo = TestRepo::create(did, &[("aaa", "not indexed")]).await;
    repo.write(vec![
        RecordWriteOp::Create(follow("kept", "did:plc:kept")),
        RecordWriteOp::Create(follow("edited", "did:plc:new")),
    ])
    .await;
    let car = repo.car().await;
    let both = Options {
        prune: true,
        missing_only: true,
        current_only: false,
    };
    let known = known("2026-01-01T00:00:00.000Z");
    let index = async |options| {
        index_export(&pool, did, &car, &known, options)
            .await
            .unwrap()
    };

    let first = index(Options::default()).await;
    let expected = Report {
        records: 3,
        indexed: 2,
        skipped: 1,
        ..Report::default()
    };
    assert_eq!(first, expected);

    execute(
        &pool,
        &format!(
            "UPDATE follow SET cid = 'old', \"subjectDid\" = 'did:plc:old' \
             WHERE uri = 'at://{did}/{FOLLOW}/edited'"
        ),
    )
    .await;
    index_old_follow(&pool, did, "gone", "did:plc:gone").await;
    let repaired = index(both).await;
    let expected = Report {
        records: 3,
        indexed: 1,
        unchanged: 1,
        skipped: 1,
        pruned: Some(Pruned {
            absent: 1,
            ..Pruned::default()
        }),
        ..Report::default()
    };
    assert_eq!(repaired, expected);
    assert_eq!(followed(&pool, did).await, ["did:plc:kept", "did:plc:new"]);

    execute(
        &pool,
        &format!("UPDATE wintermute.did_progress SET max_rev = 'zzz' WHERE did = '{did}'"),
    )
    .await;
    index_old_follow(&pool, did, "newer", "did:plc:newer").await;
    let behind = index(both).await;
    assert!(behind.behind && behind.pruned.is_none() && !behind.complete());
    assert_eq!(behind.rollback, None);
    let current_only = Options {
        current_only: true,
        ..Options::default()
    };
    let left_alone = index(current_only).await;
    assert!(left_alone.behind && left_alone.indexed == 0);
    assert_eq!(followed(&pool, did).await.len(), 3);

    recount_profile(&pool, did).await.unwrap();
    let counts = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT \"postsCount\", \"followsCount\", \"followersCount\" \
             FROM profile_agg WHERE did = $1",
            &[&did],
        )
        .await
        .unwrap();
    let counts: [i64; 3] = [counts.get(0), counts.get(1), counts.get(2)];
    assert_eq!(counts, [0, 3, 0]);

    let wrong = index_export(&pool, "did:plc:other", &car, &known, both).await;
    assert!(wrong.unwrap_err().to_string().contains("did mismatch"));
}

#[tokio::test]
async fn a_fenced_actor_is_reported_as_failed() {
    let pool = pool("direct_fenced_test").await;
    let did = "did:plc:wintermute-direct-fenced";
    forget(&pool, did).await;
    let mut repo = TestRepo::create(did, &[]).await;
    repo.write(vec![RecordWriteOp::Create(follow("a", "did:plc:a"))])
        .await;
    let fence = format!(
        "INSERT INTO wintermute.reconcile_fence (did, workflow_id) VALUES ('{did}', 'w') \
         ON CONFLICT DO NOTHING"
    );
    execute(&pool, &fence).await;
    let car = repo.car().await;
    let report = index_export(&pool, did, &car, &known(LONG_AGO), Options::default()).await;
    execute(
        &pool,
        &format!("DELETE FROM wintermute.reconcile_fence WHERE did = '{did}'"),
    )
    .await;
    assert_eq!(report.unwrap().failed, 1);
}

#[tokio::test]
async fn a_second_record_for_one_follow_is_missing_only_once() {
    let pool = pool("direct_duplicate_test").await;
    let did = "did:plc:wintermute-twice-followed";
    forget(&pool, did).await;
    let mut repo = TestRepo::create(did, &[]).await;
    repo.write(vec![
        RecordWriteOp::Create(follow("a", "did:plc:a")),
        RecordWriteOp::Create(follow("b", "did:plc:a")),
    ])
    .await;
    let car = repo.car().await;
    let options = Options {
        prune: true,
        missing_only: true,
        current_only: true,
    };
    for (indexed, unchanged) in [(2, 0), (0, 2)] {
        let report = index_export(&pool, did, &car, &known(LONG_AGO), options)
            .await
            .unwrap();
        assert_eq!((report.indexed, report.unchanged), (indexed, unchanged));
        assert!(report.complete());
    }
    assert_eq!(followed(&pool, did).await, ["did:plc:a"]);

    // Once the first is gone from the repository, the second takes over.
    execute(
        &pool,
        &format!("UPDATE follow SET \"indexedAt\" = '{LONG_AGO}' WHERE creator = '{did}'"),
    )
    .await;
    repo.write(vec![RecordWriteOp::Delete(RecordDeleteOp {
        action: WriteOpAction::Delete,
        collection: FOLLOW.to_owned(),
        rkey: "a".to_owned(),
    })])
    .await;
    let car = repo.car().await;
    let report = index_export(&pool, did, &car, &known("2026-01-01"), options)
        .await
        .unwrap();
    assert_eq!((report.indexed, report.unchanged), (0, 1));
    assert!(report.complete());
    assert_eq!(followed(&pool, did).await, ["did:plc:a"]);
}

#[tokio::test]
async fn a_record_that_cannot_be_read_leaves_the_export_unfinished() {
    let pool = pool("direct_skip_test").await;
    let did = "did:plc:wintermute-unindexable";
    forget(&pool, did).await;
    let mut repo = TestRepo::create(did, &[]).await;
    repo.write(vec![
        RecordWriteOp::Create(follow("a", "did:plc:a")),
        RecordWriteOp::Create(follow("c", "did:plc:unreadable")),
    ])
    .await;
    let car = repo.car_without("did:plc:unreadable").await;
    let report = index_export(&pool, did, &car, &known(LONG_AGO), Options::default())
        .await
        .unwrap();
    assert_eq!((report.records, report.indexed), (2, 1));
    assert_eq!((report.skipped, report.failed), (0, 1));
    assert!(!report.complete());
    assert_eq!(followed(&pool, did).await, ["did:plc:a"]);
}

#[tokio::test]
async fn an_item_of_another_authors_list_is_skipped() {
    let pool = pool("direct_item_test").await;
    let did = "did:plc:wintermute-direct-item";
    forget(&pool, did).await;
    let item = |rkey: &str, owner: &str| RecordCreateOrUpdateOp {
        collection: "app.bsky.graph.listitem".to_owned(),
        record: serde_json::from_value(json!({
            "$type": "app.bsky.graph.listitem",
            "list": format!("at://{owner}/app.bsky.graph.list/l"),
            "subject": "did:plc:a",
            "createdAt": LONG_AGO,
        }))
        .unwrap(),
        ..follow(rkey, "")
    };
    let mut repo = TestRepo::create(did, &[]).await;
    repo.write(vec![
        RecordWriteOp::Create(item("own", did)),
        RecordWriteOp::Create(item("other", "did:plc:owner")),
    ])
    .await;
    let options = Options {
        prune: true,
        missing_only: true,
        current_only: true,
    };
    let car = repo.car().await;
    for (indexed, unchanged) in [(1, 0), (0, 1)] {
        let report = index_export(&pool, did, &car, &known(LONG_AGO), options)
            .await
            .unwrap();
        assert_eq!((report.indexed, report.unchanged), (indexed, unchanged));
        assert_eq!(report.skipped, 1);
        assert!(report.complete());
    }
}

/// A follow counted while a recount is under way keeps its effect.
#[tokio::test]
async fn a_recount_keeps_what_is_counted_meanwhile() {
    let shared = pool("recount_test").await;
    let recounting = pool("recount_test").await;
    let did = "did:plc:wintermute-recount";
    forget(&shared, did).await;
    for rkey in ["a", "b"] {
        index_old_follow(&shared, did, rkey, &format!("did:plc:{rkey}")).await;
    }
    execute(
        &shared,
        &format!("INSERT INTO profile_agg (did, \"followsCount\") VALUES ('{did}', 7)"),
    )
    .await;

    let mut live = shared.get().await.unwrap();
    let live_pid: i32 = live
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let txn = live.transaction().await.unwrap();
    txn.batch_execute(&format!(
        "INSERT INTO follow (uri, cid, creator, \"subjectDid\", \"createdAt\", \"indexedAt\") \
         VALUES ('at://{did}/{FOLLOW}/c', 'c', '{did}', 'did:plc:c', '{LONG_AGO}', '{LONG_AGO}'); \
         UPDATE profile_agg SET \"followsCount\" = \"followsCount\" + 1 WHERE did = '{did}'"
    ))
    .await
    .unwrap();
    let recount = tokio::spawn(async move { recount_profile(&recounting, did).await });
    let watcher = shared.get().await.unwrap();
    while waiting_on(&watcher, live_pid).await == 0 {
        tokio::task::yield_now().await;
    }
    txn.commit().await.unwrap();
    recount.await.unwrap().unwrap();
    assert_eq!(counts(&watcher, did).await, (0, 3));
}

/// How many sessions wait for the one with `pid`, or for one that does.
async fn waiting_on(watcher: &deadpool_postgres::Client, pid: i32) -> i64 {
    watcher
        .query_one(
            "WITH RECURSIVE waiting AS ( \
                 SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) \
                 UNION SELECT a.pid FROM pg_stat_activity a, waiting w \
                 WHERE w.pid = ANY(pg_blocking_pids(a.pid)) \
             ) SELECT count(*) FROM waiting",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0)
}

/// `(postsCount, followsCount)`.
async fn counts(client: &deadpool_postgres::Client, did: &str) -> (i64, i64) {
    let row = client
        .query_one(
            "SELECT \"postsCount\", \"followsCount\" FROM profile_agg WHERE did = $1",
            &[&did],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// Two recounts that overlap correct the counts once, and the posts are
/// counted anew, because a post and its count are not written together.
#[tokio::test]
async fn recounts_of_one_actor_take_turns() {
    let shared = pool("recounts_test").await;
    let did = "did:plc:wintermute-twice-recounted";
    forget(&shared, did).await;
    for rkey in ["a", "b"] {
        index_old_follow(&shared, did, rkey, &format!("did:plc:{rkey}")).await;
    }
    execute(
        &shared,
        &format!(
            "INSERT INTO profile_agg (did, \"followsCount\") VALUES ('{did}', 0); \
             INSERT INTO post (uri, cid, creator, text, \"createdAt\", \"indexedAt\") \
             VALUES ('at://{did}/app.bsky.feed.post/p', 'c', '{did}', 't', '{LONG_AGO}', '{LONG_AGO}')"
        ),
    )
    .await;

    let mut live = shared.get().await.unwrap();
    let live_pid: i32 = live
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let txn = live.transaction().await.unwrap();
    txn.batch_execute(&format!(
        "UPDATE profile_agg SET \"postsCount\" = 50 WHERE did = '{did}'"
    ))
    .await
    .unwrap();
    let recounting = pool("recounting_test").await;
    let recounts = [recounting.clone(), recounting]
        .map(|pool| tokio::spawn(async move { recount_profile(&pool, did).await }));
    let watcher = shared.get().await.unwrap();
    while waiting_on(&watcher, live_pid).await < 2 {
        tokio::task::yield_now().await;
    }
    txn.commit().await.unwrap();
    for recount in recounts {
        recount.await.unwrap().unwrap();
    }
    assert_eq!(counts(&watcher, did).await, (1, 2));
}

#[tokio::test]
#[serial]
async fn a_refresh_that_falls_short_is_tried_again_within_the_hour() {
    let pool = pool("refresh_short_test").await;
    let did = "did:plc:wintermute-refresh-short";
    forget(&pool, did).await;
    execute(
        &pool,
        "CREATE TABLE refresh_short_test.follow (LIKE public.follow INCLUDING ALL); \
         CREATE TABLE refresh_short_test.pin (uri varchar REFERENCES refresh_short_test.follow (uri))",
    )
    .await;
    register_spaces(&pool, &[(did, true)]).await;
    let mut repo = TestRepo::create(did, &[]).await;
    repo.write(vec![RecordWriteOp::Create(follow("a", "did:plc:a"))])
        .await;
    let mut server = mockito::Server::new_async().await;
    serve(&mut server, did, 200, repo.car().await).await;
    let refreshed = async || {
        execute(
            &pool,
            &format!("DELETE FROM wintermute.audience_refresh WHERE did = '{did}'"),
        )
        .await;
        // SAFETY: serial test; nothing else reads the environment meanwhile.
        unsafe { std::env::set_var("PLC_URL", server.url()) };
        let refreshed = refresh_due(&pool, &http()).await;
        unsafe { std::env::remove_var("PLC_URL") };
        assert_eq!(refreshed.unwrap(), 1);
        scheduled(&pool, did).await.unwrap().1
    };
    let soon = |hours: f64| (0.5..=1.0).contains(&hours);
    let requested = async || {
        super::requests(&pool.get().await.unwrap())
            .await
            .unwrap()
            .into_iter()
            .find(|(requested, _)| requested == did)
            .map(|(_, rollback)| rollback)
    };

    // A write that fails.
    execute(
        &pool,
        &format!("INSERT INTO wintermute.reconcile_fence (did, workflow_id) VALUES ('{did}', 'w')"),
    )
    .await;
    assert!(soon(refreshed().await));
    execute(
        &pool,
        &format!("DELETE FROM wintermute.reconcile_fence WHERE did = '{did}'"),
    )
    .await;

    // A record that should be gone and is not.
    index_old_follow(&pool, did, "gone", "did:plc:gone").await;
    let pin = format!("INSERT INTO pin VALUES ('at://{did}/{FOLLOW}/gone')");
    execute(&pool, &pin).await;
    assert!(soon(refreshed().await));
    assert_eq!(followed(&pool, did).await.len(), 2);
    execute(&pool, "DELETE FROM pin").await;

    // A repository older than what is indexed is left as it is.
    let progress = |rev: &str| {
        format!("UPDATE wintermute.did_progress SET max_rev = '{rev}' WHERE did = '{did}'")
    };
    execute(&pool, &progress("zzz")).await;
    for _ in 0..2 {
        assert!(soon(refreshed().await));
        let expected = Rollback {
            export_rev: repo.rev(),
            known_rev: "zzz".to_owned(),
        };
        assert_eq!(requested().await, Some(expected));
    }
    assert_eq!(followed(&pool, did).await.len(), 2);

    execute(&pool, &progress("3a")).await;
    assert!((23.0..=24.0).contains(&refreshed().await));
    assert_eq!(requested().await, None);
    assert_eq!(followed(&pool, did).await, ["did:plc:a"]);
}

#[tokio::test]
#[serial]
async fn of_two_instances_one_refreshes_at_a_time() {
    let pool = pool("refresh_turn_test").await;
    let did = "did:plc:wintermute-refresh-turn";
    forget(&pool, did).await;
    register_spaces(&pool, &[(did, true)]).await;
    let mut server = mockito::Server::new_async().await;
    serve(&mut server, did, 500, Vec::new()).await;
    let other = deadpool_postgres::Object::take(pool.get().await.unwrap());
    let turn = |call: &str| format!("SELECT {call}(6, hashtext(current_schema()::text))");
    let taken = other.batch_execute(&turn("pg_advisory_lock")).await;
    taken.unwrap();
    // SAFETY: serial test; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("PLC_URL", server.url()) };
    let waiting = refresh_due(&pool, &http()).await;
    let given = other.batch_execute(&turn("pg_advisory_unlock")).await;
    let was_scheduled = scheduled(&pool, did).await.is_some();
    let refreshed = refresh_due(&pool, &http()).await;
    unsafe { std::env::remove_var("PLC_URL") };
    given.unwrap();
    assert_eq!(waiting.unwrap(), 0);
    assert!(!was_scheduled);
    assert_eq!(refreshed.unwrap(), 1);
    assert!(scheduled(&pool, did).await.is_some());

    // The turn ended with the refresh.
    let free = other.query_one(&turn("pg_try_advisory_lock"), &[]).await;
    assert!(free.unwrap().get::<_, bool>(0));
    forget(&pool, did).await;
}

#[tokio::test]
async fn without_the_table_there_is_nothing_to_refresh() {
    let pool = pool("refresh_absent_test").await;
    assert_eq!(due(&pool).await.unwrap(), []);
    assert_eq!(refresh_due(&pool, &http()).await.unwrap(), 0);
}

#[tokio::test]
#[serial]
async fn authors_and_owners_of_blocked_lists_are_refreshed_once_a_day() {
    let pool = pool("refresh_test").await;
    let author = "did:plc:wintermute-refresh-author";
    let owner = "did:plc:wintermute-refresh-owner";
    let former = "did:plc:wintermute-refresh-former";
    for did in [author, owner, former] {
        forget(&pool, did).await;
    }
    register_spaces(&pool, &[(author, true), (former, false)]).await;
    for (rkey, list) in [
        ("a", format!("at://{owner}/app.bsky.graph.list/l")),
        ("b", "junk".into()),
    ] {
        pool.get()
            .await
            .unwrap()
            .execute(
                "INSERT INTO list_block (uri, cid, creator, \"subjectUri\", \"createdAt\", \"indexedAt\") \
                 VALUES ($1, 'c', $2, $3, $4, '9999')",
                &[&format!("at://{author}/app.bsky.graph.listblock/{rkey}"), &author, &list, &LONG_AGO],
            )
            .await
            .unwrap();
    }
    index_old_follow(&pool, author, "gone", "did:plc:gone").await;
    let mut repo = TestRepo::create(author, &[]).await;
    repo.write(vec![RecordWriteOp::Create(follow("a", "did:plc:a"))])
        .await;

    let entry = |did: &str, author| Due {
        did: did.to_owned(),
        author,
    };
    let everyone = [entry(author, true), entry(owner, false)];
    assert_eq!(due(&pool).await.unwrap(), everyone);

    let mut server = mockito::Server::new_async().await;
    serve(&mut server, author, 200, repo.car().await).await;
    serve(&mut server, owner, 500, Vec::new()).await;
    // SAFETY: serial test; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("PLC_URL", server.url()) };
    let refreshed = refresh_due(&pool, &http()).await;
    let refused = SafeClient::new(NetworkPolicy::PUBLIC, Duration::from_secs(1)).unwrap();
    let refused = index_repo(&pool, &refused, author, Options::default()).await;
    unsafe { std::env::remove_var("PLC_URL") };

    assert_eq!(refreshed.unwrap(), 2);
    assert!(refused.unwrap_err().to_string().contains("export of"));
    assert_eq!(followed(&pool, author).await, ["did:plc:a"]);
    let (is_author, hours) = scheduled(&pool, author).await.unwrap();
    assert!(is_author && (23.0..=24.0).contains(&hours), "{hours}");
    let (is_author, hours) = scheduled(&pool, owner).await.unwrap();
    assert!(!is_author && (0.5..=1.0).contains(&hours), "{hours}");
    assert_eq!(due(&pool).await.unwrap(), []);

    // Registering a space does not wait for the day to pass.
    register_spaces(&pool, &[(owner, true)]).await;
    assert_eq!(due(&pool).await.unwrap(), [entry(owner, true)]);
    execute(
        &pool,
        &format!(
            "UPDATE wintermute.audience_refresh SET next_at = now() - interval '1 second' \
             WHERE did = '{author}'"
        ),
    )
    .await;
    let everyone = [entry(owner, true), entry(author, true)];
    assert_eq!(due(&pool).await.unwrap(), everyone);
}

#[tokio::test]
#[serial(shutdown_flag)]
async fn the_refresh_runs_until_shutdown() {
    let pool = pool("refresh_run_test").await;
    let did = "did:unresolvable:wintermute";
    forget(&pool, did).await;
    register_spaces(&pool, &[(did, true)]).await;
    let running = tokio::spawn(run(pool.clone()));
    let unreachable = "postgresql://postgres@127.0.0.1:1/none";
    let failing =
        crate::config::create_pg_pool(unreachable, crate::config::pg_pool_config(1)).unwrap();
    let failing = tokio::spawn(run(failing));
    while scheduled(&pool, did).await.is_none() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!running.is_finished() && !failing.is_finished());
    SHUTDOWN.store(true, Ordering::Relaxed);
    let stopped = tokio::join!(running, failing);
    SHUTDOWN.store(false, Ordering::Relaxed);
    stopped.0.unwrap();
    stopped.1.unwrap();
    forget(&pool, did).await;
}
