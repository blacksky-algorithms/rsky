//! What each destination has yet to be told, one row for each record.
//!
//! An operation is built from the stored records when it is sent, so of
//! several changes to a record a destination hears only the last, and a retry
//! never sends what is out of date.

use crate::error::DaemonError;
use crate::host::db::next_number;
use crate::store::sqlite::db_err;
use rsky_common::tid::{Ticker, TID};
use rsky_space::space_id::RecordId;
use rsky_space::star::canonical_cbor_to_json;
use rsky_space::SpaceId;
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

pub const POST: &str = "app.bsky.feed.post";
pub const LIKE: &str = "app.bsky.feed.like";
pub const REPOST: &str = "app.bsky.feed.repost";
pub const THREADGATE: &str = "app.bsky.feed.threadgate";
pub const POSTGATE: &str = "app.bsky.feed.postgate";
pub const LABEL: &str = "com.atproto.label.record";
pub const ACTION: &str = "community.blacksky.moderation.action";

const FIRST_WAIT_SECS: i64 = 30;
/// The longest a row waits for what may yet come right by itself.
pub const HOUR_SECS: i64 = 3600;
/// The longest a row waits that the destination has refused for what it is.
pub const DAY_SECS: i64 = 24 * HOUR_SECS;
const WAITING: &str = "waiting";

/// A service that keeps its own view of the records of a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Projector {
    Feeds,
    AppView,
}

impl Projector {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Projector::Feeds => "feeds",
            Projector::AppView => "appview",
        }
    }

    /// Whether it is told of records of `collection`. Only the space's
    /// authority moderates it.
    #[must_use]
    pub fn takes(self, collection: &str, by_authority: bool) -> bool {
        match collection {
            POST => true,
            LIKE | REPOST | THREADGATE | POSTGATE | LABEL => self == Projector::AppView,
            ACTION => by_authority,
            _ => false,
        }
    }

    /// The most operations, and bytes of them, it takes in one request.
    #[must_use]
    pub fn limits(self) -> (usize, usize) {
        match self {
            Projector::Feeds => (100, 512 * 1024),
            Projector::AppView => (1000, 96 * 1024),
        }
    }
}

type Path<'a> = (&'a str, &'a str, &'a str);

fn name((repo, collection, rkey): Path<'_>) -> String {
    format!("{repo}/{collection}/{rkey}")
}

/// Have `projector` told of the record at `path`, which changed at `rev`.
pub fn enqueue(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    (repo, collection, rkey): Path<'_>,
    rev: &str,
) -> Result<(), DaemonError> {
    let seq = next_number(tx, "outbox_seq")?;
    tx.execute(
        "INSERT INTO outbox (projector, space_id, repo, collection, rkey, seq, rev)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (projector, space_id, repo, collection, rkey) DO UPDATE SET
         seq = excluded.seq, rev = excluded.rev, attempts = 0, reason = NULL,
         awaits = NULL, next_at = 0",
        params![projector.name(), space_id, repo, collection, rkey, seq, rev],
    )
    .map_err(db_err)?;
    Ok(())
}

/// An operation and the row it was built from.
#[derive(Debug, Clone)]
pub struct Op {
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    pub seq: i64,
    pub attempts: i64,
    pub body: Value,
}

/// Operations of one space, sent together.
#[derive(Debug, Clone)]
pub struct Batch {
    pub space_id: i64,
    pub ops: Vec<Op>,
}

enum Built {
    Send(Value),
    /// What it acts on, the record named, has not been delivered.
    Wait(String),
    /// There is nothing to tell.
    Drop,
}

/// The oldest due operations of one space, at most `limit` of them.
pub fn claim(
    tx: &Transaction<'_>,
    projector: Projector,
    now: i64,
    limit: usize,
) -> Result<Option<Batch>, DaemonError> {
    let mut due = tx
        .prepare_cached(
            "SELECT o.space_id, s.space, o.repo, o.collection, o.rkey, o.seq, o.rev, o.attempts
             FROM outbox o INDEXED BY outbox_order JOIN spaces s ON s.id = o.space_id
             WHERE o.projector = ?1 AND o.next_at <= ?2 AND s.status = 'wanted'
             AND s.absent_since IS NULL AND (s.acorn_state = 'active' OR s.sources & 1)
             ORDER BY o.seq",
        )
        .map_err(db_err)?;
    let mut due = due.query(params![projector.name(), now]).map_err(db_err)?;
    let (_, max_bytes) = projector.limits();
    let mut batch: Option<(Batch, SpaceId)> = None;
    let mut bytes = 0;
    for _ in 0..limit.max(1) * 4 {
        let Some(row) = due.next().map_err(db_err)? else {
            break;
        };
        let space_id: i64 = row.get(0).map_err(db_err)?;
        let (batch, space) = match &mut batch {
            Some(batch) => batch,
            None => {
                let space: String = row.get(1).map_err(db_err)?;
                let ops = Vec::new();
                batch.insert((Batch { space_id, ops }, SpaceId::parse(&space)?))
            }
        };
        if batch.space_id != space_id {
            continue;
        }
        let mut op = Op {
            repo: row.get(2).map_err(db_err)?,
            collection: row.get(3).map_err(db_err)?,
            rkey: row.get(4).map_err(db_err)?,
            seq: row.get(5).map_err(db_err)?,
            attempts: row.get(7).map_err(db_err)?,
            body: Value::Null,
        };
        let rev: String = row.get(6).map_err(db_err)?;
        match build(tx, projector, space_id, space, &op, &rev)? {
            Built::Send(body) => {
                bytes += body.to_string().len() + 1;
                if bytes > max_bytes && !batch.ops.is_empty() {
                    break;
                }
                op.body = body;
                batch.ops.push(op);
                if batch.ops.len() == limit {
                    break;
                }
            }
            Built::Wait(path) => {
                hold(tx, projector, &op, WAITING, now, HOUR_SECS)?;
                tx.execute(
                    "UPDATE outbox SET awaits = ?3 WHERE projector = ?1 AND seq = ?2",
                    params![projector.name(), op.seq, path],
                )
                .map_err(db_err)?;
            }
            Built::Drop => done(tx, projector, space_id, &op)?,
        }
    }
    Ok(batch.map(|(batch, _)| batch))
}

pub(crate) fn record_ref(space: &SpaceId, author: &str, collection: &str, rkey: &str) -> String {
    format!("{}/{author}/{collection}/{rkey}", space.space_ref())
}

fn normalize_space_uri(raw: &str) -> Option<String> {
    if !raw.starts_with("at://") {
        return None;
    }
    if let Ok(record) = RecordId::parse(raw) {
        return Some(record_ref(
            &record.space,
            &record.author,
            &record.collection,
            &record.rkey,
        ));
    }
    SpaceId::parse(raw).ok().map(|space| space.space_ref())
}

fn normalize_field(mut value: &mut Value, path: &[&str]) {
    for &segment in path {
        let Some(next) = value.get_mut(segment) else {
            return;
        };
        value = next;
    }
    if let Some(rewritten) = value.as_str().and_then(normalize_space_uri) {
        *value = Value::String(rewritten);
    }
}

fn normalize_record_uris(record: &mut Value) {
    const FIELDS: &[&[&str]] = &[
        &["reply", "root", "uri"],
        &["reply", "parent", "uri"],
        &["embed", "record", "uri"],
        &["embed", "record", "record", "uri"],
        &["subject", "uri"],
        &["via", "uri"],
        &["action", "uri"],
        &["post"],
        &["uri"],
    ];
    for path in FIELDS {
        normalize_field(record, path);
    }
    for key in ["hiddenReplies", "detachedEmbeddingUris"] {
        let Some(items) = record.get_mut(key).and_then(Value::as_array_mut) else {
            continue;
        };
        for item in items {
            if let Some(rewritten) = item.as_str().and_then(normalize_space_uri) {
                *item = Value::String(rewritten);
            }
        }
    }
}

fn build(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    space: &SpaceId,
    op: &Op,
    rev: &str,
) -> Result<Built, DaemonError> {
    let path = (op.repo.as_str(), op.collection.as_str(), op.rkey.as_str());
    let space_uri = space.space_ref();
    let uri = record_ref(space, &op.repo, &op.collection, &op.rkey);
    let stored = stored(tx, space_id, path)?;
    if op.collection != ACTION {
        let mut body = json!({
            "space": space_uri,
            "author": op.repo,
            "revision": revision(tx, projector, space_id, &uri, rev)?,
            "uri": uri,
            "collection": op.collection,
            "operation": "delete",
        });
        if let Some((cid, mut record)) = stored {
            if matches!(op.collection.as_str(), THREADGATE | POSTGATE) {
                let on = (op.repo.as_str(), POST, op.rkey.as_str());
                if self::stored(tx, space_id, on)?.is_none()
                    || is_pending(tx, projector, space_id, on)?
                {
                    return Ok(Built::Wait(name(on)));
                }
            }
            normalize_record_uris(&mut record);
            body["operation"] = "create".into();
            body["cid"] = cid.into();
            body["record"] = record;
        }
        return Ok(Built::Send(body));
    }

    let Some((cid, mut record)) = stored else {
        return Ok(Built::Drop);
    };
    normalize_record_uris(&mut record);
    let here = |uri: &Value| {
        let record = RecordId::parse(uri.as_str()?).ok()?;
        (record.space == *space).then_some(record)
    };
    let lifts = record["neg"] == true;
    let (Some(subject), Some(action)) = (
        here(&record["subject"]["uri"]),
        if lifts {
            here(&record["action"]["uri"])
        } else {
            here(&uri.clone().into())
        },
    ) else {
        return Ok(Built::Drop);
    };
    if record["val"] != "remove" || subject.collection != POST {
        return Ok(Built::Drop);
    }
    let on = (subject.author.as_str(), POST, subject.rkey.as_str());
    let of = (action.author.as_str(), ACTION, action.rkey.as_str());
    if self::stored(tx, space_id, on)?.is_none() || is_pending(tx, projector, space_id, on)? {
        return Ok(Built::Wait(name(on)));
    }
    if lifts && is_pending(tx, projector, space_id, of)? {
        return Ok(Built::Wait(name(of)));
    }
    let operation = if lifts { "unflag" } else { "flag" };
    let action_uri = record_ref(
        &action.space,
        &action.author,
        &action.collection,
        &action.rkey,
    );
    Ok(Built::Send(match projector {
        Projector::Feeds => {
            let post = record_ref(
                &subject.space,
                &subject.author,
                &subject.collection,
                &subject.rkey,
            );
            let mut body = json!({
                "space": space_uri,
                "author": subject.author,
                "revision": revision(tx, projector, space_id, &post, rev)?,
                "uri": post,
                "collection": POST,
                "operation": operation,
                "actionUri": action_uri,
                "neg": lifts,
            });
            if !lifts {
                body["cid"] = record["subject"]["cid"].clone();
            }
            body
        }
        Projector::AppView => json!({
            "space": space_uri,
            "author": op.repo,
            "revision": revision(tx, projector, space_id, &uri, rev)?,
            "uri": uri,
            "cid": cid,
            "collection": ACTION,
            "operation": operation,
            "record": record,
            "actionUri": action_uri,
        }),
    }))
}

/// The CID and value of the record at `path`. One known only by name, from
/// the index of an earlier version, is not stored yet.
fn stored(
    tx: &Transaction<'_>,
    space_id: i64,
    (repo, collection, rkey): Path<'_>,
) -> Result<Option<(String, Value)>, DaemonError> {
    let row: Option<(String, Vec<u8>)> = tx
        .query_row(
            "SELECT cid, cbor FROM records
             WHERE space_id = ?1 AND repo = ?2 AND collection = ?3 AND rkey = ?4 AND cid != ''",
            params![space_id, repo, collection, rkey],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(db_err)?;
    row.map(|(cid, cbor)| Ok((cid, canonical_cbor_to_json(&cbor)?)))
        .transpose()
}

fn is_pending(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    (repo, collection, rkey): Path<'_>,
) -> Result<bool, DaemonError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM outbox WHERE projector = ?1 AND space_id = ?2
         AND repo = ?3 AND collection = ?4 AND rkey = ?5)",
        params![projector.name(), space_id, repo, collection, rkey],
        |row| row.get(0),
    )
    .map_err(db_err)
}

/// The revision to give an operation on `uri`. Feeds ignores one that is not
/// above the last it had for that URI, and what is done to a post comes from
/// the repos of both its author and its moderators, whose revisions do not
/// follow on each other. Each operation is therefore put above the last sent.
fn revision(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    uri: &str,
    rev: &str,
) -> Result<String, DaemonError> {
    if projector != Projector::Feeds {
        return Ok(match rev {
            "" => Ticker::new().next(None).to_string(),
            rev => rev.to_string(),
        });
    }
    let last: Option<String> = tx
        .query_row(
            "SELECT rev FROM ledger WHERE space_id = ?1 AND uri = ?2",
            params![space_id, uri],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_err)?;
    let rev = match last {
        Some(last) => rev.to_string().max(successor(last)?),
        None if rev.is_empty() => Ticker::new().next(None).to_string(),
        None => rev.to_string(),
    };
    record_revision(tx, space_id, uri, &rev)?;
    Ok(rev)
}

/// Note that a destination may have had `rev` for `uri`.
pub fn record_revision(
    tx: &Transaction<'_>,
    space_id: i64,
    uri: &str,
    rev: &str,
) -> Result<(), DaemonError> {
    tx.execute(
        "INSERT INTO ledger (space_id, uri, rev) VALUES (?1, ?2, ?3)
         ON CONFLICT (space_id, uri) DO UPDATE SET rev = MAX(rev, excluded.rev)",
        params![space_id, uri, rev],
    )
    .map_err(db_err)?;
    Ok(())
}

fn successor(rev: String) -> Result<String, DaemonError> {
    const LAST_CLOCK_ID: usize = 1023;
    let tid = TID::new(rev).map_err(|error| DaemonError::Store(error.to_string()))?;
    let (timestamp, clock_id) = match tid.clock_id() {
        LAST_CLOCK_ID => (tid.timestamp() + 1, 0),
        clock_id => (tid.timestamp(), clock_id + 1),
    };
    Ok(TID::from_time(timestamp, clock_id).to_string())
}

/// Take `op` off the list, unless its record changed since, and look again at
/// what waited for it.
fn done(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    op: &Op,
) -> Result<(), DaemonError> {
    tx.execute(
        "DELETE FROM outbox WHERE projector = ?1 AND seq = ?2",
        params![projector.name(), op.seq],
    )
    .map_err(db_err)?;
    let name = name((&op.repo, &op.collection, &op.rkey));
    tx.execute(
        "UPDATE outbox SET next_at = 0 WHERE projector = ?1 AND space_id = ?2 AND awaits = ?3",
        params![projector.name(), space_id, name],
    )
    .map_err(db_err)?;
    Ok(())
}

/// The destination has `batch`.
pub fn delivered(
    tx: &Transaction<'_>,
    projector: Projector,
    batch: &Batch,
) -> Result<(), DaemonError> {
    batch
        .ops
        .iter()
        .try_for_each(|op| done(tx, projector, batch.space_id, op))
}

/// Try `op` again later, after twice as long each time up to `longest`.
pub fn hold(
    tx: &Transaction<'_>,
    projector: Projector,
    op: &Op,
    reason: &str,
    now: i64,
    longest: i64,
) -> Result<i64, DaemonError> {
    let next_at = now + (FIRST_WAIT_SECS << op.attempts.min(20)).min(longest);
    tx.execute(
        "UPDATE outbox SET attempts = attempts + 1, reason = ?3, next_at = ?4
         WHERE projector = ?1 AND seq = ?2",
        params![projector.name(), op.seq, reason, next_at],
    )
    .map_err(db_err)?;
    Ok(next_at)
}

/// Have every row of a space wait until `next_at`, or only those of `repo`.
pub fn hold_all(
    tx: &Transaction<'_>,
    projector: Projector,
    space_id: i64,
    repo: Option<&str>,
    reason: &str,
    next_at: i64,
) -> Result<(), DaemonError> {
    tx.execute(
        "UPDATE outbox SET reason = ?4, next_at = MAX(next_at, ?5)
         WHERE projector = ?1 AND space_id = ?2 AND repo = COALESCE(?3, repo)",
        params![projector.name(), space_id, repo, reason, next_at],
    )
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::db::Db;
    use rsky_space::star::json_to_canonical_cbor;

    const REV: &str = "3jzfcijpj2z2a";

    #[test]
    fn a_successor_is_the_next_revision_there_is() {
        const NOW: usize = 1_700_000_000_000_000;
        let last = TID::from_time(NOW, 1023).to_string();
        assert_eq!(
            successor(last).unwrap(),
            TID::from_time(NOW + 1, 0).to_string()
        );
        let tid = TID::from_time(NOW, 5).to_string();
        assert_eq!(successor(tid).unwrap(), TID::from_time(NOW, 6).to_string());
        assert!(successor("no revision".into()).is_err());
    }

    async fn posts(db: &Db, posts: &'static [(i64, &'static str, usize)]) {
        db.write(move |tx| {
            for (space_id, rkey, length) in posts {
                tx.execute(
                    "INSERT INTO spaces (id, space, sources) VALUES (?1, ?2, 1)
                     ON CONFLICT DO NOTHING",
                    params![
                        space_id,
                        format!("at:space/did:plc:a/com.example.s/s{space_id}")
                    ],
                )
                .unwrap();
                let record = json!({ "$type": POST, "text": "a".repeat(*length) });
                tx.execute(
                    "INSERT INTO records VALUES (?1, 'did:plc:b', ?2, ?3, 'cid', ?4)",
                    params![
                        space_id,
                        POST,
                        rkey,
                        json_to_canonical_cbor(&record).unwrap()
                    ],
                )
                .unwrap();
                enqueue(
                    tx,
                    Projector::AppView,
                    *space_id,
                    ("did:plc:b", POST, rkey),
                    REV,
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    }

    async fn next(db: &Db) -> Option<(i64, Vec<String>)> {
        db.write(|tx| {
            let batch = claim(tx, Projector::AppView, 0, 10)?;
            Ok(batch.map(|batch| {
                delivered(tx, Projector::AppView, &batch).unwrap();
                let rkeys = batch.ops.into_iter().map(|op| op.rkey).collect();
                (batch.space_id, rkeys)
            }))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_request_is_of_one_space_and_no_larger_than_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        const LARGE: usize = 60 * 1024;
        let queued = &[
            (1, "a", 10),
            (2, "b", LARGE),
            (1, "c", 10),
            (2, "d", LARGE),
            (2, "e", 2 * LARGE),
        ];
        posts(&db, queued).await;
        let mut sent = Vec::new();
        while let Some((space_id, rkeys)) = next(&db).await {
            sent.push((space_id, rkeys.join(" ")));
        }
        let expected = [(1, "a c"), (2, "b"), (2, "d"), (2, "e")];
        assert_eq!(sent, expected.map(|(id, rkeys)| (id, rkeys.to_string())));
    }

    #[test]
    fn structured_alpha_uris_normalize_without_touching_text_or_public_uris() {
        let mut record = json!({
            "$type": POST,
            "text": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1",
            "reply": {
                "root": { "uri": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1" },
                "parent": { "uri": "at://did:plc:public/app.bsky.feed.post/2" }
            },
            "embed": {
                "record": {
                    "record": { "uri": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:b/app.bsky.feed.post/3" }
                }
            },
            "subject": { "uri": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1" },
            "via": { "uri": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.repost/4" },
            "post": "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1",
            "uri": "at://did:plc:auth/space/community.blacksky.feed/main",
            "hiddenReplies": [
                "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:c/app.bsky.feed.post/5",
                "at://did:plc:public/app.bsky.feed.post/6"
            ],
            "detachedEmbeddingUris": [
                "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:d/app.bsky.feed.post/7"
            ]
        });
        normalize_record_uris(&mut record);
        assert_eq!(
            record["text"],
            "at://did:plc:auth/space/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1"
        );
        assert_eq!(
            record["reply"]["root"]["uri"],
            "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1"
        );
        assert_eq!(
            record["reply"]["parent"]["uri"],
            "at://did:plc:public/app.bsky.feed.post/2"
        );
        assert_eq!(
            record["embed"]["record"]["record"]["uri"],
            "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:b/app.bsky.feed.post/3"
        );
        assert_eq!(
            record["subject"]["uri"],
            "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1"
        );
        assert_eq!(
            record["via"]["uri"],
            "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:a/app.bsky.feed.repost/4"
        );
        assert_eq!(
            record["post"],
            "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:a/app.bsky.feed.post/1"
        );
        assert_eq!(
            record["uri"],
            "at:space/did:plc:auth/community.blacksky.feed/main"
        );
        assert_eq!(
            record["hiddenReplies"],
            json!([
                "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:c/app.bsky.feed.post/5",
                "at://did:plc:public/app.bsky.feed.post/6"
            ])
        );
        assert_eq!(
            record["detachedEmbeddingUris"],
            json!([
                "at:space/did:plc:auth/community.blacksky.feed/main/did:plc:d/app.bsky.feed.post/7"
            ])
        );
    }
}
