//! Writes to the `label` table.

use crate::metrics;
use crate::types::{Label, LabelEvent, WintermuteError};
use deadpool_postgres::Pool;
use std::collections::{BTreeMap, BTreeSet};

/// An index entry can be no longer than this, which no real label comes near.
const MAX_KEY_BYTES: usize = 2600;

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
    fn of(events: &[LabelEvent]) -> Self {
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

/// Applies label events in order, all or none. The cursor is saved with them,
/// so that a stream resumed from it repeats whatever was not stored.
pub async fn store(
    pool: &Pool,
    events: &[LabelEvent],
    cursor_key: Option<&str>,
) -> Result<(), WintermuteError> {
    let Some(last) = events.last() else {
        return Ok(());
    };
    let Outcome { negated, labels } = Outcome::of(events);
    let mut client = pool.get().await?;
    let txn = client.transaction().await?;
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
    if let Some(service) = cursor_key {
        txn.execute(
            "INSERT INTO sub_state (service, cursor) VALUES ($1, $2) \
             ON CONFLICT (service) DO UPDATE SET cursor = EXCLUDED.cursor",
            &[&service, &last.seq],
        )
        .await?;
    }
    txn.commit().await?;
    metrics::INDEXER_RECORDS_PROCESSED_TOTAL.inc_by(events.len() as u64);
    tracing::debug!("stored {} label events to seq {}", events.len(), last.seq);
    Ok(())
}
