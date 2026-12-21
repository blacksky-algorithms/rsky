//! Keeps the follows and blocks that decide who may read a limited audience
//! true to the repositories they come from.
//!
//! Every author with an audience space, and every owner of a list such an
//! author blocks, is compared with their repository when first seen and once
//! a day after that, one at a time. A deployment without the
//! `audience_space` table has nothing to refresh.
//!
//! A repository older than what is indexed is left to a reconciliation,
//! which alone can tell a reset from a host that is behind.

use super::direct::{Options, Rollback, index_repo};
use crate::SHUTDOWN;
use crate::types::WintermuteError;
use deadpool_postgres::{Object, Pool};
use rsky_identity::safe_fetch::SafeClient;
use std::sync::atomic::Ordering;
use std::time::Duration;

const POLL_INTERVAL: Duration = Duration::from_secs(30);
const REFRESH_HOURS: i32 = 24;
const RETRY_HOURS: i32 = 1;
/// Actors taken per look at who is due, so that a new author waits for few.
const BATCH: i64 = 20;
const REFRESH_LOCK_CLASS: i32 = 6;
const TURN: &str = "(($1)::int4, hashtext(current_schema()::text))";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Due {
    pub did: String,
    /// Has an audience space, rather than only owning a blocked list.
    pub author: bool,
}

/// Who is due, authors never refreshed as such first.
pub(crate) async fn due(pool: &Pool) -> Result<Vec<Due>, WintermuteError> {
    let client = pool.get().await?;
    let registered: bool = client
        .query_one("SELECT to_regclass('audience_space') IS NOT NULL", &[])
        .await?
        .get(0);
    if !registered {
        return Ok(Vec::new());
    }
    let rows = client
        .query(
            "WITH author AS (SELECT DISTINCT did FROM audience_space WHERE active), \
             wanted AS ( \
                 SELECT did, bool_or(author) AS author FROM ( \
                     SELECT did::text, true AS author FROM author \
                     UNION ALL \
                     SELECT split_part(b.\"subjectUri\", '/', 3), false \
                     FROM author a JOIN list_block b ON b.creator = a.did \
                 ) AS w WHERE did LIKE 'did:%' GROUP BY did \
             ) \
             SELECT w.did, w.author FROM wanted w \
             LEFT JOIN wintermute.audience_refresh r ON r.did = w.did \
             WHERE r.did IS NULL OR r.next_at <= now() OR (w.author AND NOT r.author) \
             ORDER BY (w.author AND r.author IS NOT TRUE) DESC, r.next_at NULLS FIRST, w.did \
             LIMIT $1",
            &[&BATCH],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| Due {
            did: row.get(0),
            author: row.get(1),
        })
        .collect())
}

async fn schedule(pool: &Pool, due: &Due, hours: i32) -> Result<(), WintermuteError> {
    pool.get()
        .await?
        .execute(
            "INSERT INTO wintermute.audience_refresh (did, author, next_at) \
             VALUES ($1, $2, now() + make_interval(hours => $3)) \
             ON CONFLICT (did) DO UPDATE SET \
               author = EXCLUDED.author, next_at = EXCLUDED.next_at",
            &[&due.did, &due.author, &hours],
        )
        .await?;
    Ok(())
}

/// Hands an actor whose repository went back to a reconciliation, or takes
/// the request back when it did not.
async fn record_rollback(
    pool: &Pool,
    did: &str,
    rollback: Option<&Rollback>,
) -> Result<(), WintermuteError> {
    let client = pool.get().await?;
    let Some(rollback) = rollback else {
        return super::withdraw_request(&client, did).await;
    };
    tracing::error!("{did} needs a reconciliation: {rollback:?}");
    super::request(&client, did, rollback).await
}

/// Refreshes everyone in one look at who is due, and returns how many. Of
/// several instances on one database, one refreshes at a time.
pub(crate) async fn refresh_due(pool: &Pool, http: &SafeClient) -> Result<usize, WintermuteError> {
    // Not of the pool, so that the turn ends with the connection at the latest.
    let turn = Object::take(pool.get().await?);
    let claim = format!("SELECT pg_try_advisory_lock{TURN}");
    let claimed: bool = turn.query_one(&claim, &[&REFRESH_LOCK_CLASS]).await?.get(0);
    if !claimed {
        return Ok(0);
    }
    let refreshed = refresh_in_turn(pool, http).await;
    let release = format!("SELECT pg_advisory_unlock{TURN}");
    turn.execute(&release, &[&REFRESH_LOCK_CLASS]).await?;
    refreshed
}

async fn refresh_in_turn(pool: &Pool, http: &SafeClient) -> Result<usize, WintermuteError> {
    let options = Options {
        prune: true,
        missing_only: true,
        current_only: true,
    };
    let due = due(pool).await?;
    for actor in &due {
        let (outcome, hours) = match index_repo(pool, http, &actor.did, options).await {
            Ok(report) => {
                tracing::info!("audience refresh of {}: {report:?}", actor.did);
                record_rollback(pool, &actor.did, report.rollback.as_ref()).await?;
                if report.rollback.is_some() {
                    ("rolled_back", RETRY_HOURS)
                } else if report.complete() {
                    ("ok", REFRESH_HOURS)
                } else {
                    ("incomplete", RETRY_HOURS)
                }
            }
            Err(e) => {
                tracing::warn!("audience refresh of {} failed: {e}", actor.did);
                ("failed", RETRY_HOURS)
            }
        };
        crate::metrics::AUDIENCE_REFRESH_TOTAL
            .with_label_values(&[outcome])
            .inc();
        schedule(pool, actor, hours).await?;
    }
    Ok(due.len())
}

async fn shutdown_requested() {
    while !SHUTDOWN.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Refreshes whoever is due until shutdown, which interrupts a refresh: the
/// actor stays due.
pub async fn run(pool: Pool) {
    let refresh = async {
        loop {
            let refreshed = async { refresh_due(&pool, &crate::outbound::client()?).await };
            match refreshed.await {
                Ok(0) => {}
                Ok(_) => continue,
                Err(e) => tracing::error!("audience refresh failed: {e}"),
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    };
    tokio::select! {
        () = shutdown_requested() => tracing::info!("shutdown requested for audience refresh"),
        () = refresh => {}
    }
}
