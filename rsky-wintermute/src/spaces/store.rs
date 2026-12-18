//! Writes to the tables of space records.

use super::message::{Address, Change, Event, MAX_URI_BYTES, Record};
use super::notify;
use crate::indexer::labels::{Limits, session};
use crate::ingester::labels::within;
use crate::types::WintermuteError;
use crate::{SHUTDOWN, metrics};
use deadpool_postgres::{ClientWrapper, Pool, Transaction};
use rsky_syntax::aturi::{AtUri, SpaceRef};
use rsky_syntax::datetime::{normalize_datetime, normalize_datetime_always};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::Instant;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;

const LOCK_CLASS: i32 = 4;
const TURN_LOCK_CLASS: i32 = 5;
/// The most records one statement removes, so that no statement runs long.
const PURGE_ROWS: i64 = 5000;

/// The space type for posts an owner shares with a chosen audience.
const AUDIENCE: &str = "community.blacksky.audience";
const POST: &str = "app.bsky.feed.post";
const LIKE: &str = "app.bsky.feed.like";
const REPOST: &str = "app.bsky.feed.repost";
const THREADGATE: &str = "app.bsky.feed.threadgate";
const POSTGATE: &str = "app.bsky.feed.postgate";
const LABEL: &str = "com.atproto.label.record";
const MAX_LABEL_VALUE_BYTES: usize = 128;
const DISABLE_RULE: &str = "app.bsky.feed.postgate#disableRule";

/// Deletes the derived rows of the records in `gone` and clears the gate flags of posts whose gate record is in `gone`.
const PURGE_REST: &str = "\
, post AS (DELETE FROM space_post WHERE uri IN (SELECT uri FROM gone)) \
, liked AS (DELETE FROM space_like WHERE uri IN (SELECT uri FROM gone)) \
, reposted AS (DELETE FROM space_repost WHERE uri IN (SELECT uri FROM gone)) \
, labelled AS (DELETE FROM space_label WHERE uri IN (SELECT uri FROM gone)) \
, ungated AS (UPDATE space_post p SET \
    \"hasThreadGate\" = p.\"hasThreadGate\" AND NOT g.thread, \
    \"hasPostGate\" = p.\"hasPostGate\" AND NOT g.post \
  FROM (SELECT \"spaceUri\" || '/' || did || '/app.bsky.feed.post/' || rkey AS uri, \
          bool_or(collection = 'app.bsky.feed.threadgate') AS thread, \
          bool_or(collection = 'app.bsky.feed.postgate') AS post \
        FROM gone WHERE collection IN ('app.bsky.feed.threadgate', 'app.bsky.feed.postgate') \
        GROUP BY 1) g \
  WHERE p.uri = g.uri AND p.uri NOT IN (SELECT uri FROM gone)) ";

/// Deletes the notifications of the records in `gone`.
const PURGE_TOLD: &str =
    ", told AS (DELETE FROM notification WHERE \"recordUri\" IN (SELECT uri FROM gone)) ";

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn clean(text: &str) -> String {
    text.replace('\0', "")
}

/// Whether `uri` is the canonical URI of a record in `space`.
fn is_within(space: &SpaceRef, uri: &str) -> bool {
    let Ok(at) = AtUri::new(uri.to_owned(), None) else {
        return false;
    };
    let record = at.get_author_did().and_then(|author| {
        space
            .record_uri(&author, &at.get_collection(), &at.get_rkey())
            .ok()
    });
    uri.len() <= MAX_URI_BYTES && record.is_some_and(|record| record.to_string() == uri)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Post {
    /// The root and the parent, each with its CID.
    reply: Option<[(String, Option<String>); 2]>,
    quote: Option<(String, Option<String>)>,
    /// Whether the quote breaks embedding rules; `None` until the quoted post's postgate is checked.
    violates: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
struct Subject {
    table: &'static str,
    /// The notification reasons for the subject's author and for the author of the `via` repost.
    told: [&'static str; 2],
    uri: String,
    cid: String,
    /// The URI of the repost this like or repost came through.
    via: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct Label {
    subject: String,
    cid: Option<String>,
    val: String,
    cts: String,
    exp: Option<String>,
}

/// How a record is indexed, decided by its collection.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Post(Post),
    Subject(Subject),
    Label(Label),
    /// The `space_post` column that flags this gate, and the URI of the gated post.
    Gate(&'static str, String),
    Other,
}

/// The URI and CID of the post a record quotes.
fn quoted(value: &Value) -> Option<(&str, Option<&str>)> {
    let record = match text(value, "/embed/$type")? {
        "app.bsky.embed.record" => value.pointer("/embed/record"),
        "app.bsky.embed.recordWithMedia" => value.pointer("/embed/record/record"),
        _ => None,
    }?;
    Some((text(record, "/uri")?, text(record, "/cid")))
}

fn post(at: &Address, value: &Value) -> Result<Post, &'static str> {
    let reference = |name: &str| {
        let uri = text(value, &format!("/reply/{name}/uri"))?;
        let cid = text(value, &format!("/reply/{name}/cid")).map(clean);
        is_within(&at.space, uri).then(|| (uri.to_owned(), cid))
    };
    let reply = match value.get("reply") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let both = reference("root").zip(reference("parent"));
            Some(<[_; 2]>::from(
                both.ok_or("a reply to what is not in the space")?,
            ))
        }
    };
    if reply.is_none() && at.space.space_type == AUDIENCE && at.did != at.space.space_did {
        return Err("a post of its own in the space of another");
    }
    let mut post = Post {
        reply,
        ..Post::default()
    };
    let Some((uri, cid)) = quoted(value) else {
        return Ok(post);
    };
    let is_storable = uri.len() <= MAX_URI_BYTES && !uri.contains('\0');
    let is_space = uri.starts_with("at:space/");
    let is_post = AtUri::new(uri.to_owned(), None).is_ok_and(|at| {
        let (author, rkey) = (at.get_author_did(), at.get_rkey());
        let written = author.map(|did| format!("at://{did}/{POST}/{rkey}"));
        !rkey.is_empty() && written.is_some_and(|written| written == uri)
    });
    post.violates = is_space.then_some(true);
    post.quote = (is_storable && (is_space || is_post)).then(|| (uri.to_owned(), cid.map(clean)));
    Ok(post)
}

fn kind(record: &Record) -> Result<Kind, &'static str> {
    let (at, value) = (&record.at, &record.value);
    let subject = |table, told| {
        let uri = text(value, "/subject/uri").filter(|uri| is_within(&at.space, uri));
        let (uri, cid) = uri
            .zip(text(value, "/subject/cid"))
            .ok_or("of what is not in the space")?;
        let is_repost = |via: &&str| via.rsplit('/').nth(1) == Some(REPOST);
        let via = text(value, "/via/uri").filter(|via| is_within(&at.space, via));
        Ok(Kind::Subject(Subject {
            table,
            told,
            uri: uri.to_owned(),
            cid: clean(cid),
            via: via.filter(is_repost).map(str::to_owned),
        }))
    };
    let gate = |column| {
        let gated = at.space.record_uri(&at.did, POST, &at.rkey).ok();
        let gated = gated.map(|uri| uri.to_string());
        match (gated, text(value, "/post")) {
            (Some(gated), Some(named)) if gated == named => Ok(Kind::Gate(column, gated)),
            _ => Err("a gate that is not of its author's post"),
        }
    };
    match at.collection.as_str() {
        POST => post(at, value).map(Kind::Post),
        LIKE => subject("space_like", ["like", "like-via-repost"]),
        REPOST => subject("space_repost", ["repost", "repost-via-repost"]),
        THREADGATE => gate("hasThreadGate"),
        POSTGATE => gate("hasPostGate"),
        LABEL => {
            let labelled = text(value, "/uri").filter(|uri| is_within(&at.space, uri));
            let val = text(value, "/val")
                .map(clean)
                .filter(|val| (1..=MAX_LABEL_VALUE_BYTES).contains(&val.len()));
            let (subject, val) = labelled
                .zip(val)
                .ok_or("a label of what is not in the space")?;
            let time = |text: &str| normalize_datetime(text).ok();
            let exp = value
                .pointer("/exp")
                .map(|exp| exp.as_str().and_then(time))
                .map(|exp| exp.ok_or("a label that runs out at no time"))
                .transpose()?;
            Ok(Kind::Label(Label {
                subject: subject.to_owned(),
                cid: text(value, "/cid").map(clean),
                val,
                cts: text(value, "/cts")
                    .and_then(time)
                    .unwrap_or_else(|| record.time.clone()),
                exp,
            }))
        }
        _ => Ok(Kind::Other),
    }
}

/// Whether the database rejected the data itself, so that a retry would fail the same way.
fn is_refused(error: &WintermuteError) -> bool {
    let refused = |code: &SqlState| ["22", "23", "54"].contains(&&code.code()[..2]);
    matches!(error, WintermuteError::Postgres(error) if error.code().is_some_and(refused))
}

/// The claim on one syncer's stream, held by the database connection that stores its messages.
pub struct Stream {
    client: ClientWrapper,
    source: String,
    cursor: i64,
    /// Whether notifications are written for the records of this stream.
    tells: bool,
    /// When the connection last ran a statement.
    used: Instant,
}

impl Stream {
    /// Claims the stream of `source`, unless another subscriber has it.
    pub async fn claim(
        pool: &Pool,
        source: &str,
        limits: &Limits,
    ) -> Result<Option<Self>, WintermuteError> {
        let name = format!("spaces:{source}");
        let claimed = session(pool, LOCK_CLASS, &name, limits).await?;
        Ok(claimed.map(|client| Self {
            client,
            source: source.to_owned(),
            cursor: 0,
            tells: false,
            used: Instant::now(),
        }))
    }

    #[must_use]
    pub fn telling(self, tells: bool) -> Self {
        Self { tells, ..self }
    }

    /// Runs a statement if none ran for `quiet`, so that the database does not close the connection as idle.
    pub async fn keep(&mut self, quiet: Duration) -> Result<(), WintermuteError> {
        if self.used.elapsed() >= quiet {
            self.client.batch_execute("SELECT 1").await?;
            self.used = Instant::now();
        }
        Ok(())
    }

    /// The `seq` of the last message stored, or 0 if none is.
    #[must_use]
    pub const fn cursor(&self) -> i64 {
        self.cursor
    }

    /// Loads the cursor for `archive`; if the syncer now serves another archive, removes everything stored from it and restarts at 0.
    pub async fn adopt(&mut self, archive: &str, limits: &Limits) -> Result<(), WintermuteError> {
        let limit = limits.statement * 2;
        let known = within(
            limit,
            "reading a space cursor",
            self.client.query_one(
                "INSERT INTO wintermute.space_source (source, archive) VALUES ($1, $2) \
                 ON CONFLICT (source) DO UPDATE SET source = EXCLUDED.source \
                 RETURNING archive, cursor",
                &[&self.source, &archive],
            ),
        )
        .await?;
        self.used = Instant::now();
        if known.get::<_, Option<&str>>(0) == Some(archive) {
            self.cursor = known.get(1);
            return Ok(());
        }
        tracing::warn!(
            "the stream of {} is served from another archive; removing what was stored of it",
            self.source
        );
        self.set_archive(None, limit).await?;
        let mut removed = 0;
        loop {
            unless_stopping()?;
            let gone = within(limit, "removing space records", self.purge_some()).await?;
            removed += gone;
            if gone < PURGE_ROWS {
                break;
            }
        }
        self.set_archive(Some(archive), limit).await?;
        self.cursor = 0;
        tracing::warn!("removed {removed} records of {}", self.source);
        Ok(())
    }

    /// Records which archive the stored rows came from, or `None` while they are being removed.
    async fn set_archive(
        &mut self,
        archive: Option<&str>,
        limit: Duration,
    ) -> Result<(), WintermuteError> {
        within(
            limit,
            "noting a space archive",
            self.client.execute(
                "UPDATE wintermute.space_source SET archive = $2, cursor = 0 WHERE source = $1",
                &[&self.source, &archive],
            ),
        )
        .await?;
        self.used = Instant::now();
        Ok(())
    }

    async fn purge_some(&mut self) -> Result<i64, WintermuteError> {
        let txn = self.client.transaction().await?;
        take_turn(&txn).await?;
        // The new archive resends these records, so their notifications stay and nobody is notified twice.
        let gone = purge(&txn, "source = $1", &[&self.source], false).await?;
        txn.commit().await?;
        Ok(gone)
    }

    /// Applies messages in order and commits each with its `seq`, so that a stream resumed from the cursor repeats only what was not stored.
    pub async fn store(
        &mut self,
        events: &[Event],
        limits: &Limits,
    ) -> Result<(), WintermuteError> {
        let limit = limits.statement * 2;
        let mut rest = events;
        while let Some(first) = rest.first() {
            let run = rest
                .iter()
                .take_while(|event| event.change.removes().is_none());
            let run = run.count().max(1);
            match (first.seq, first.change.removes()) {
                (Some(seq), Some((filter, named, forgets))) => {
                    self.remove(seq, filter, &named, forgets, limit).await?;
                }
                // A removal without a `seq` cannot be checked against the cursor, so it is skipped.
                (None, Some(_)) => {}
                (_, None) => {
                    within(limit, "storing space records", self.store_run(&rest[..run])).await?;
                }
            }
            rest = &rest[run..];
            self.used = Instant::now();
        }
        metrics::SPACE_STREAM_CURSOR
            .with_label_values(&[&self.source])
            .set(self.cursor);
        metrics::SPACE_STREAM_LAST_STORED_SECONDS
            .with_label_values(&[&self.source])
            .set(chrono::Utc::now().timestamp());
        Ok(())
    }

    async fn store_run(&mut self, events: &[Event]) -> Result<(), WintermuteError> {
        let mut txn = self.client.transaction().await?;
        take_turn(&txn).await?;
        let mut cursor = stored(&txn, &self.source).await?;
        for event in events {
            let Some(seq) = event.seq.filter(|seq| *seq > cursor) else {
                continue;
            };
            apply(&mut txn, &self.source, &event.change, self.tells).await?;
            cursor = seq;
        }
        save(&txn, &self.source, cursor).await?;
        txn.commit().await?;
        self.cursor = cursor;
        Ok(())
    }

    /// Removes this syncer's records that `filter` matches in batches and saves `seq` with the last batch; an interrupted removal is safe to repeat.
    async fn remove(
        &mut self,
        seq: i64,
        filter: &str,
        named: &[&String],
        forgets: bool,
        limit: Duration,
    ) -> Result<(), WintermuteError> {
        let source = self.source.clone();
        let mut params: Vec<&(dyn ToSql + Sync)> = Vec::new();
        params.extend(named.iter().map(|name| *name as &(dyn ToSql + Sync)));
        params.push(&source);
        loop {
            unless_stopping()?;
            let some = async {
                let txn = self.client.transaction().await?;
                take_turn(&txn).await?;
                if seq <= stored(&txn, &source).await? {
                    return Ok::<_, WintermuteError>(0);
                }
                let gone = purge(&txn, filter, &params, forgets).await?;
                if gone < PURGE_ROWS {
                    save(&txn, &source, seq).await?;
                }
                txn.commit().await?;
                Ok(gone)
            };
            if within(limit, "removing space records", some).await? < PURGE_ROWS {
                self.cursor = self.cursor.max(seq);
                metrics::SPACE_STREAM_MESSAGES_TOTAL
                    .with_label_values(&["removal"])
                    .inc();
                return Ok(());
            }
        }
    }
}

impl Change {
    /// For a message that removes many records: the SQL filter, its parameters before the syncer's DID, and whether their notifications go too.
    fn removes(&self) -> Option<(&'static str, Vec<&String>, bool)> {
        const OF_AUTHOR: &str = "\"spaceUri\" = $1 AND did = $2 AND source = $3";
        match self {
            Self::RepoRemoved { space, did } => Some((OF_AUTHOR, vec![space, did], true)),
            Self::Resent { space, did } => Some((OF_AUTHOR, vec![space, did], false)),
            Self::SpaceDeleted { space } => {
                Some(("\"spaceUri\" = $1 AND source = $2", vec![space], true))
            }
            Self::AccountDeleted { did } => Some(("did = $1 AND source = $2", vec![did], true)),
            _ => None,
        }
    }
}

/// Makes the transactions of all syncers run one at a time, because one syncer's record can reply to or remove another's.
async fn take_turn(txn: &Transaction<'_>) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached("SELECT pg_advisory_xact_lock($1, 0)")
        .await?;
    txn.execute(&statement, &[&TURN_LOCK_CLASS]).await?;
    Ok(())
}

/// Reads the cursor of `source` and locks its row until the transaction ends.
async fn stored(txn: &Transaction<'_>, source: &str) -> Result<i64, WintermuteError> {
    let statement = txn
        .prepare_cached("SELECT cursor FROM wintermute.space_source WHERE source = $1 FOR UPDATE")
        .await?;
    Ok(txn.query_one(&statement, &[&source]).await?.get(0))
}

/// Returns an error once shutdown is requested, so that a long removal does not delay it.
fn unless_stopping() -> Result<(), WintermuteError> {
    if SHUTDOWN.load(Ordering::Relaxed) {
        return Err(WintermuteError::Other("shutting down".into()));
    }
    Ok(())
}

/// Saves `cursor` as the `seq` of the last message stored from `source`.
async fn save(txn: &Transaction<'_>, source: &str, cursor: i64) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached("UPDATE wintermute.space_source SET cursor = $2 WHERE source = $1")
        .await?;
    txn.execute(&statement, &[&source, &cursor]).await?;
    Ok(())
}

/// Removes up to `PURGE_ROWS` of the records `filter` matches, with their derived rows and, if `forgets`, their notifications; returns how many.
async fn purge(
    txn: &Transaction<'_>,
    filter: &str,
    params: &[&(dyn ToSql + Sync)],
    forgets: bool,
) -> Result<i64, WintermuteError> {
    let told = if forgets { PURGE_TOLD } else { "" };
    let statement = format!(
        "WITH gone AS (DELETE FROM space_record WHERE uri IN \
         (SELECT uri FROM space_record WHERE {filter} LIMIT {PURGE_ROWS}) AND {filter} \
         RETURNING uri, \"spaceUri\", did, collection, rkey){PURGE_REST}{told}\
         SELECT count(*) FROM gone"
    );
    let statement = txn.prepare_cached(&statement).await?;
    Ok(txn.query_one(&statement, params).await?.get(0))
}

async fn apply(
    txn: &mut Transaction<'_>,
    source: &str,
    change: &Change,
    tells: bool,
) -> Result<(), WintermuteError> {
    let (name, done) = match change {
        Change::Put(record) => match kind(record) {
            Ok(kind) => {
                let put = put_or_remove(txn, source, record, kind, tells).await;
                ("put", put)
            }
            Err(why) => {
                tracing::warn!("not storing {}: {why}", record.at.uri);
                metrics::SPACE_STREAM_ERRORS_TOTAL
                    .with_label_values(&["invalid"])
                    .inc();
                ("invalid", delete(txn, source, &record.at).await)
            }
        },
        Change::Delete(at) => ("delete", delete(txn, source, at).await),
        _ => ("other", Ok(())),
    };
    metrics::SPACE_STREAM_MESSAGES_TOTAL
        .with_label_values(&[name])
        .inc();
    done
}

/// Stores a record, or removes the stored copy if the database rejects the new version, because the old version is no longer current.
async fn put_or_remove(
    txn: &mut Transaction<'_>,
    source: &str,
    record: &Record,
    kind: Kind,
    tells: bool,
) -> Result<(), WintermuteError> {
    let attempt = txn.transaction().await?;
    let refused = match put(&attempt, source, record, kind, tells).await {
        Ok(()) => return Ok(attempt.commit().await?),
        Err(error) if is_refused(&error) => error,
        Err(error) => return Err(error),
    };
    attempt.rollback().await?;
    tracing::error!("{} cannot be stored: {refused}", record.at.uri);
    metrics::SPACE_STREAM_ERRORS_TOTAL
        .with_label_values(&["refused"])
        .inc();
    delete(txn, source, &record.at).await
}

async fn delete(txn: &Transaction<'_>, source: &str, at: &Address) -> Result<(), WintermuteError> {
    purge(txn, "uri = $1 AND source = $2", &[&at.uri, &source], false).await?;
    // A resend keeps a record's notifications while the record is absent, so a delete removes them here.
    notify::forget_gone(txn, &at.uri).await
}

/// Whether the public post `quoted` has a postgate that stops anyone but its author from quoting it.
async fn forbids_quotes(
    txn: &Transaction<'_>,
    quoted: &str,
    author: &str,
) -> Result<bool, WintermuteError> {
    if quoted.starts_with(&format!("at://{author}/")) {
        return Ok(false);
    }
    let gate = quoted.replacen(&format!("/{POST}/"), &format!("/{POSTGATE}/"), 1);
    let statement = txn
        .prepare_cached("SELECT json FROM record WHERE uri = $1")
        .await?;
    let gate = txn.query_opt(&statement, &[&gate]).await?;
    let gate = gate.and_then(|row| serde_json::from_str::<Value>(row.get(0)).ok());
    let rules = gate
        .as_ref()
        .and_then(|gate| gate["embeddingRules"].as_array());
    Ok(rules.is_some_and(|rules| rules.iter().any(|rule| rule["$type"] == DISABLE_RULE)))
}

async fn put(
    txn: &Transaction<'_>,
    source: &str,
    record: &Record,
    kind: Kind,
    tells: bool,
) -> Result<(), WintermuteError> {
    let (at, space) = (&record.at, record.at.space.to_string());
    let (uri, cid, time) = (&at.uri, &record.cid, &record.time);
    let created = text(&record.value, "/createdAt");
    let created = created.map_or_else(|| time.clone(), normalize_datetime_always);
    let sort_at = created.as_str().min(time.as_str());
    let statement = txn
        .prepare_cached(
            "INSERT INTO space_record \
             (uri, cid, \"spaceUri\", did, collection, rkey, rev, json, source, \"indexedAt\") \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (uri) DO UPDATE SET cid = EXCLUDED.cid, rev = EXCLUDED.rev, \
               json = EXCLUDED.json, source = EXCLUDED.source, \
               \"indexedAt\" = EXCLUDED.\"indexedAt\"",
        )
        .await?;
    let json = record.value.to_string();
    txn.execute(
        &statement,
        &[
            uri,
            cid,
            &space,
            &at.did,
            &at.collection,
            &at.rkey,
            &record.rev,
            &json,
            &source,
            time,
        ],
    )
    .await?;
    match kind {
        Kind::Post(mut post) => {
            if let (None, Some((quoted, _))) = (post.violates, &post.quote) {
                post.violates = Some(forbids_quotes(txn, quoted, &at.did).await?);
            }
            let [root, parent] = post
                .reply
                .map_or([None, None], |[root, parent]| [Some(root), Some(parent)]);
            let part = |of: &Option<(String, Option<String>)>| {
                let of = of.as_ref();
                (of.map(|of| of.0.clone()), of.and_then(|of| of.1.clone()))
            };
            let (root, parent, quote) = (part(&root), part(&parent), part(&post.quote));
            let gate = |collection| format!("{space}/{}/{collection}/{}", at.did, at.rkey);
            let statement = txn
                .prepare_cached(
                    "INSERT INTO space_post (uri, cid, \"spaceUri\", creator, \"replyRoot\", \
                       \"replyRootCid\", \"replyParent\", \"replyParentCid\", \"quoteUri\", \
                       \"quoteCid\", \"violatesEmbeddingRules\", \"hasThreadGate\", \
                       \"hasPostGate\", \"createdAt\", \"indexedAt\") \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                       EXISTS (SELECT 1 FROM space_record WHERE uri = $12), \
                       EXISTS (SELECT 1 FROM space_record WHERE uri = $13), $14, $15) \
                     ON CONFLICT (uri) DO UPDATE SET cid = EXCLUDED.cid, \
                       \"replyRoot\" = EXCLUDED.\"replyRoot\", \
                       \"replyRootCid\" = EXCLUDED.\"replyRootCid\", \
                       \"replyParent\" = EXCLUDED.\"replyParent\", \
                       \"replyParentCid\" = EXCLUDED.\"replyParentCid\", \
                       \"quoteUri\" = EXCLUDED.\"quoteUri\", \"quoteCid\" = EXCLUDED.\"quoteCid\", \
                       \"violatesEmbeddingRules\" = EXCLUDED.\"violatesEmbeddingRules\", \
                       \"hasThreadGate\" = EXCLUDED.\"hasThreadGate\", \
                       \"hasPostGate\" = EXCLUDED.\"hasPostGate\", \
                       \"createdAt\" = EXCLUDED.\"createdAt\", \
                       \"indexedAt\" = EXCLUDED.\"indexedAt\"",
                )
                .await?;
            txn.execute(
                &statement,
                &[
                    uri,
                    cid,
                    &space,
                    &at.did,
                    &root.0,
                    &root.1,
                    &parent.0,
                    &parent.1,
                    &quote.0,
                    &quote.1,
                    &post.violates,
                    &gate(THREADGATE),
                    &gate(POSTGATE),
                    &created,
                    time,
                ],
            )
            .await?;
            notify::forget(txn, record).await?;
            if tells {
                let allowed = quote.0.as_deref().filter(|_| post.violates != Some(true));
                notify::post(txn, record, root.0.as_deref(), allowed, sort_at).await?;
            }
        }
        Kind::Subject(subject) => {
            let statement = format!(
                "INSERT INTO {} (uri, cid, \"spaceUri\", creator, subject, \"subjectCid\", \
                   \"createdAt\", \"indexedAt\") VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (uri) DO UPDATE SET cid = EXCLUDED.cid, subject = EXCLUDED.subject, \
                   \"subjectCid\" = EXCLUDED.\"subjectCid\", \"createdAt\" = EXCLUDED.\"createdAt\", \
                   \"indexedAt\" = EXCLUDED.\"indexedAt\"",
                subject.table
            );
            let statement = txn.prepare_cached(&statement).await?;
            txn.execute(
                &statement,
                &[
                    uri,
                    cid,
                    &space,
                    &at.did,
                    &subject.uri,
                    &subject.cid,
                    &created,
                    time,
                ],
            )
            .await?;
            notify::forget(txn, record).await?;
            if tells {
                let (of, via) = (&subject.uri, subject.via.as_deref());
                notify::subject(txn, record, subject.told, of, via, sort_at).await?;
            }
        }
        Kind::Label(label) => {
            let statement = txn
                .prepare_cached(
                    "INSERT INTO space_label (uri, \"spaceUri\", src, subject, \"subjectCid\", \
                       val, cts, exp, \"indexedAt\") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                     ON CONFLICT (uri) DO UPDATE SET subject = EXCLUDED.subject, \
                       \"subjectCid\" = EXCLUDED.\"subjectCid\", val = EXCLUDED.val, \
                       cts = EXCLUDED.cts, exp = EXCLUDED.exp, \
                       \"indexedAt\" = EXCLUDED.\"indexedAt\"",
                )
                .await?;
            txn.execute(
                &statement,
                &[
                    uri,
                    &space,
                    &at.did,
                    &label.subject,
                    &label.cid,
                    &label.val,
                    &label.cts,
                    &label.exp,
                    time,
                ],
            )
            .await?;
        }
        Kind::Gate(column, gated) => {
            let statement = format!("UPDATE space_post SET \"{column}\" = true WHERE uri = $1");
            let statement = txn.prepare_cached(&statement).await?;
            txn.execute(&statement, &[&gated]).await?;
        }
        Kind::Other => {}
    }
    Ok(())
}
