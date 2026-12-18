//! Writes to the `label` table.

use crate::metrics;
use crate::types::{Label, LabelEvent, WintermuteError};
use deadpool_postgres::{ClientWrapper, Object, Pool, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::time::Instant;

/// An index entry can be no longer than this, which no real label comes near.
const MAX_KEY_BYTES: usize = 2600;

const STREAM_LOCK_CLASS: i32 = 3;

/// How long a subscriber may hold a label stream without making progress.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// To reach the service, up to the end of the websocket handshake.
    pub connect: Duration,
    /// Without a message from the service, or an answer to a ping.
    pub silence: Duration,
    /// Without a query, after which the database ends the session and with
    /// it the claim.
    pub idle: Duration,
    /// For one statement.
    pub statement: Duration,
    /// Between attempts to claim a stream another subscriber has.
    pub claim_again: Duration,
    /// Between the end of one connection and the next.
    pub reconnect: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(15),
            silence: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            statement: Duration::from_secs(30),
            claim_again: Duration::from_secs(2),
            reconnect: Duration::from_secs(5),
        }
    }
}

/// Changes settings of one session only, and returns those that the server
/// is too old to have.
pub(super) async fn configure(
    client: &ClientWrapper,
    settings: &[(&'static str, String)],
) -> Result<Vec<&'static str>, WintermuteError> {
    let (names, values): (Vec<&str>, Vec<&str>) = settings
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .unzip();
    let known: Vec<String> = client
        .query(
            "SELECT s.name, set_config(s.name, v.value, false) \
             FROM unnest($1::text[], $2::text[]) AS v(name, value) \
             JOIN pg_settings s ON s.name = v.name",
            &[&names, &values],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    Ok(settings
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !known.iter().any(|known| known == name))
        .collect())
}

/// `(src, uri, cid, val)`.
type Key = (String, String, String, String);

#[derive(Debug)]
struct State {
    neg: bool,
    cts: String,
    exp: Option<String>,
}

/// What a run of label events leaves behind.
#[derive(Debug, Default)]
struct Outcome {
    /// `(src, uri, val)` negated at some point, for every CID.
    negated: BTreeSet<(String, String, String)>,
    /// Last state of each label.
    labels: BTreeMap<Key, State>,
}

impl Outcome {
    fn of(events: &[&LabelEvent]) -> Self {
        let mut outcome = Self::default();
        for label in events.iter().flat_map(|event| &event.labels) {
            outcome.apply(label);
        }
        outcome
    }

    /// A negation reaches every CID because the appview does not let one row
    /// cancel another.
    fn apply(&mut self, label: &Label) {
        let text = |value: &str| value.replace('\0', "");
        let (src, uri, val) = (text(&label.src), text(&label.uri), text(&label.val));
        let cid = text(label.cid.as_deref().unwrap_or(""));
        if src.len() + uri.len() + cid.len() + val.len() > MAX_KEY_BYTES {
            metrics::INDEXER_RECORDS_FAILED_TOTAL.inc();
            tracing::error!("skipping a label too long to store: src={src} val={val}");
            return;
        }
        if label.neg {
            tracing::info!("negated label: src={src} uri={uri} val={val}");
            for (key, state) in &mut self.labels {
                if key.0 == src && key.1 == uri && key.3 == val {
                    state.neg = true;
                }
            }
            self.negated.insert((src.clone(), uri.clone(), val.clone()));
        }
        let state = State {
            neg: label.neg,
            cts: text(&label.cts),
            exp: label.exp.as_deref().map(text),
        };
        self.labels.insert((src, uri, cid, val), state);
    }
}

/// The events nobody has stored yet, given what was `received` before them
/// and the stream's cursor.
///
/// A sequence lower than the one before it means that the service started its
/// numbering over, which another subscriber has already stored if the cursor
/// is below what was received here.
fn unstored(events: &[LabelEvent], mut received: i64, mut cursor: i64) -> Vec<&LabelEvent> {
    let mut unstored = Vec::with_capacity(events.len());
    for event in events {
        let restarted = event.seq < received && received <= cursor;
        if restarted || event.seq > cursor {
            cursor = event.seq;
            unstored.push(event);
        }
        received = event.seq;
    }
    unstored
}

/// The right to store one label stream, which one subscriber has at a time.
///
/// Sequences alone cannot order the events of two subscribers, because a
/// service may start its numbering over. The right is a lock held by the
/// connection that stores the labels, so losing one loses the other.
pub struct Stream {
    pub(super) client: ClientWrapper,
    service: String,
    received: i64,
    /// When the session was last known not to be idle.
    used: Instant,
}

impl Stream {
    /// Claims the stream `service`, unless another subscriber has it.
    ///
    /// The connection leaves the pool, because only closing it is sure to end
    /// the claim, and it is closed here if the stream is taken. The database
    /// closes it too, if the subscriber leaves it idle beyond `limits`: one
    /// that stopped and then goes on finds that it can store nothing.
    pub async fn claim(
        pool: &Pool,
        service: &str,
        limits: &Limits,
    ) -> Result<Option<Self>, WintermuteError> {
        let client = Object::take(pool.get().await?);
        let idle = limits.idle.as_millis().to_string();
        let unknown = configure(
            &client,
            &[
                ("tcp_keepalives_idle", "30".to_owned()),
                ("tcp_keepalives_interval", "10".to_owned()),
                ("tcp_keepalives_count", "3".to_owned()),
                (
                    "statement_timeout",
                    limits.statement.as_millis().to_string(),
                ),
                ("idle_in_transaction_session_timeout", idle.clone()),
                ("idle_session_timeout", idle),
            ],
        )
        .await?;
        let claimed: bool = client
            .query_one(
                "SELECT pg_try_advisory_lock($1, hashtext($2))",
                &[&STREAM_LOCK_CLASS, &service],
            )
            .await?
            .get(0);
        if !claimed {
            return Ok(None);
        }
        if !unknown.is_empty() {
            tracing::warn!(
                "the database does not support {unknown:?}: should this subscriber to \
                 {service} stop responding, no other can take over until it is ended"
            );
        }
        let cursor = client
            .query_opt(
                "SELECT cursor FROM sub_state WHERE service = $1",
                &[&service],
            )
            .await?;
        Ok(Some(Self {
            client,
            service: service.to_owned(),
            received: cursor.map_or(0, |row| row.get(0)),
            used: Instant::now(),
        }))
    }

    /// Takes over the cursor saved under another name for the same service.
    ///
    /// Of two cursors the lower is kept. Either could be the outdated one,
    /// and resuming too early only repeats labels, in order, where resuming
    /// too late would miss some.
    pub async fn adopt_cursor(&mut self, former: &str) -> Result<(), WintermuteError> {
        if former == self.service {
            return Ok(());
        }
        let adopted = self
            .client
            .query_opt(
                "WITH former AS (DELETE FROM sub_state WHERE service = $2 RETURNING cursor) \
                 INSERT INTO sub_state (service, cursor) SELECT $1::text, cursor FROM former \
                 ON CONFLICT (service) DO UPDATE \
                   SET cursor = LEAST(sub_state.cursor, EXCLUDED.cursor) \
                 RETURNING cursor",
                &[&self.service, &former],
            )
            .await?;
        self.used = Instant::now();
        if let Some(row) = adopted {
            self.received = row.get(0);
            tracing::info!(
                "cursor {} of {former} is now kept as {}",
                self.received,
                self.service
            );
        }
        Ok(())
    }

    /// Uses the session if it has not been for `quiet`, so that it is not
    /// ended as idle.
    pub async fn keep(&mut self, quiet: Duration) -> Result<(), WintermuteError> {
        if self.used.elapsed() >= quiet {
            self.client.batch_execute("SELECT 1").await?;
            self.used = Instant::now();
        }
        Ok(())
    }

    /// The last sequence received, from which the stream is to be resumed.
    #[must_use]
    pub const fn received(&self) -> i64 {
        self.received
    }

    /// Applies label events in order, all or none.
    ///
    /// The cursor is saved with them, so that a stream resumed from it
    /// repeats whatever was not stored, and is locked first, so that nothing
    /// already stored is stored again.
    pub async fn store(&mut self, events: &[LabelEvent]) -> Result<(), WintermuteError> {
        let Some(last) = events.last() else {
            return Ok(());
        };
        let txn = self.client.transaction().await?;
        let cursor = txn
            .query_one(
                "INSERT INTO sub_state (service, cursor) VALUES ($1, -1) \
                 ON CONFLICT (service) DO UPDATE SET cursor = sub_state.cursor \
                 RETURNING cursor",
                &[&self.service],
            )
            .await?
            .get(0);
        let unstored = unstored(events, self.received, cursor);
        apply(&txn, &unstored).await?;
        if let Some(last) = unstored.last() {
            txn.execute(
                "UPDATE sub_state SET cursor = $2 WHERE service = $1",
                &[&self.service, &last.seq],
            )
            .await?;
        }
        txn.commit().await?;
        self.used = Instant::now();
        self.received = last.seq;
        metrics::INDEXER_RECORDS_PROCESSED_TOTAL.inc_by(unstored.len() as u64);
        tracing::debug!("stored {} of {} label events", unstored.len(), events.len());
        Ok(())
    }
}

/// Applies label events that belong to no stream in order, all or none.
pub async fn store(pool: &Pool, events: &[LabelEvent]) -> Result<(), WintermuteError> {
    let mut client = pool.get().await?;
    let txn = client.transaction().await?;
    apply(&txn, &events.iter().collect::<Vec<_>>()).await?;
    txn.commit().await?;
    metrics::INDEXER_RECORDS_PROCESSED_TOTAL.inc_by(events.len() as u64);
    Ok(())
}

async fn apply(txn: &Transaction<'_>, events: &[&LabelEvent]) -> Result<(), WintermuteError> {
    let Outcome { negated, labels } = Outcome::of(events);
    if !negated.is_empty() {
        let statement = txn
            .prepare_cached(
                "UPDATE label l SET neg = true \
                 FROM unnest($1::text[], $2::text[], $3::text[]) AS n(src, uri, val) \
                 WHERE l.src = n.src AND l.uri = n.uri AND l.val = n.val AND l.neg = false",
            )
            .await?;
        let srcs: Vec<&str> = negated.iter().map(|(src, _, _)| src.as_str()).collect();
        let uris: Vec<&str> = negated.iter().map(|(_, uri, _)| uri.as_str()).collect();
        let vals: Vec<&str> = negated.iter().map(|(_, _, val)| val.as_str()).collect();
        txn.execute(&statement, &[&srcs, &uris, &vals]).await?;
    }
    if !labels.is_empty() {
        let statement = txn
            .prepare_cached(
                "INSERT INTO label (src, uri, cid, val, neg, cts, exp) \
                 SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], \
                                      $5::bool[], $6::text[], $7::text[]) \
                 ON CONFLICT (src, uri, cid, val) DO UPDATE SET \
                   neg = EXCLUDED.neg, \
                   cts = EXCLUDED.cts, \
                   exp = EXCLUDED.exp",
            )
            .await?;
        let srcs: Vec<&str> = labels.keys().map(|key| key.0.as_str()).collect();
        let uris: Vec<&str> = labels.keys().map(|key| key.1.as_str()).collect();
        let cids: Vec<&str> = labels.keys().map(|key| key.2.as_str()).collect();
        let vals: Vec<&str> = labels.keys().map(|key| key.3.as_str()).collect();
        let negs: Vec<bool> = labels.values().map(|state| state.neg).collect();
        let created: Vec<&str> = labels.values().map(|state| state.cts.as_str()).collect();
        let expires: Vec<Option<&str>> =
            labels.values().map(|state| state.exp.as_deref()).collect();
        txn.execute(
            &statement,
            &[&srcs, &uris, &cids, &vals, &negs, &created, &expires],
        )
        .await?;
    }
    Ok(())
}
