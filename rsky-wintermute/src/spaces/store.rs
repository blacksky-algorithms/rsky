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
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::tid::is_valid_tid;
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::Instant;
use tokio_postgres::Row;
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
const CLOSE_FRIEND: &str = "community.blacksky.audience.closeFriend";
const FOLLOW: &str = "app.bsky.graph.follow";
/// The most close friends kept of one list: the records with the smallest URIs, so that any order of arrival keeps the same ones. A record past them is stored and waits for room.
const MAX_CLOSE_FRIENDS: i64 = 1000;

/// The records after `$5` of the list `$1` of `$4` that wait for room, smallest URI first, as many as the list has room for.
const WAITING: &str = "\
SELECT r.uri, r.cid, r.\"spaceUri\", r.did, r.collection, r.rkey, r.rev, r.json, r.\"indexedAt\" \
FROM space_record r WHERE r.\"spaceUri\" = $1 AND r.did = $4 AND r.collection = $2 \
  AND r.uri COLLATE \"C\" > $5 \
  AND NOT EXISTS (SELECT 1 FROM space_close_friend c WHERE c.uri = r.uri) \
ORDER BY r.uri COLLATE \"C\" \
LIMIT greatest(0, $3 - (SELECT count(*) FROM space_close_friend \
  WHERE creator = $4 AND \"spaceUri\" = $1))";
/// The version of the rules that say what a stored record is indexed as. The records a syncer's stream stored under an earlier version are indexed by these once, when the stream is next adopted.
const RULES: i32 = 1;
/// The most stored records indexed by the current rules in one transaction.
const CONFORM_ROWS: i64 = 200;
/// The records of `$1` after `$2` in the spaces whose address is like one of `$3`, smallest URI first.
const STORED_IN: &str = "\
SELECT r.uri, r.cid, r.\"spaceUri\", r.did, r.collection, r.rkey, r.rev, r.json, r.\"indexedAt\" \
FROM space_record r WHERE r.source = $1 AND r.uri COLLATE \"C\" > $2 \
  AND r.\"spaceUri\" LIKE ANY ($3) \
ORDER BY r.uri COLLATE \"C\" LIMIT $4";
const MAX_LABEL_VALUE_BYTES: usize = 128;
const DISABLE_RULE: &str = "app.bsky.feed.postgate#disableRule";
const LIST_RULE: &str = "app.bsky.feed.threadgate#listRule";
/// The most rules read from one threadgate, which is as many as its lexicon allows.
const MAX_ALLOW_RULES: usize = 5;
/// How long a notification is kept for a record that a resend has not brought back.
const RESEND_WAIT: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How often a stream deletes the notifications whose wait is over.
const SETTLE_EVERY: Duration = Duration::from_secs(60 * 60);

/// Takes the duplicate of `$1` with the smallest URI out of the duplicates, points the others at it, and returns its record.
const PROMOTE: &str = "\
WITH next AS (SELECT d.uri FROM wintermute.space_duplicate d \
    JOIN space_record r ON r.uri = d.uri \
    WHERE d.duplicate_of = $1 ORDER BY d.uri COLLATE \"C\" LIMIT 1) \
, moved AS (DELETE FROM wintermute.space_duplicate d USING next WHERE d.uri = next.uri) \
, rest AS (UPDATE wintermute.space_duplicate d SET duplicate_of = next.uri FROM next \
    WHERE d.duplicate_of = $1 AND d.uri <> next.uri) \
SELECT r.uri, r.cid, r.\"spaceUri\", r.did, r.collection, r.rkey, r.rev, r.json, r.\"indexedAt\" \
FROM space_record r JOIN next ON next.uri = r.uri";

/// Deletes the derived rows of the records in `gone` and clears the gate flags of posts whose gate record is in `gone`.
const PURGE_REST: &str = "\
, post AS (DELETE FROM space_post WHERE uri IN (SELECT uri FROM gone)) \
, liked AS (DELETE FROM space_like WHERE uri IN (SELECT uri FROM gone)) \
, reposted AS (DELETE FROM space_repost WHERE uri IN (SELECT uri FROM gone)) \
, labelled AS (DELETE FROM space_label WHERE uri IN (SELECT uri FROM gone)) \
, chosen AS (DELETE FROM space_close_friend WHERE uri IN (SELECT uri FROM gone)) \
, duplicated AS (DELETE FROM wintermute.space_duplicate WHERE uri IN (SELECT uri FROM gone)) \
, ungated AS (UPDATE space_post p SET \
    \"hasThreadGate\" = p.\"hasThreadGate\" AND NOT g.thread, \
    \"hasPostGate\" = p.\"hasPostGate\" AND NOT g.post \
  FROM (SELECT \"spaceUri\" || '/' || did || '/app.bsky.feed.post/' || rkey AS uri, \
          bool_or(collection = 'app.bsky.feed.threadgate') AS thread, \
          bool_or(collection = 'app.bsky.feed.postgate') AS post \
        FROM gone WHERE collection IN ('app.bsky.feed.threadgate', 'app.bsky.feed.postgate') \
        GROUP BY 1) g \
  WHERE p.uri = g.uri AND p.uri NOT IN (SELECT uri FROM gone)) ";

/// Deletes the notifications of the records in `gone`, except of those in `repeated`, whose duplicate takes them over.
const PURGE_TOLD: &str = "\
, told AS (DELETE FROM notification WHERE \"recordUri\" IN (SELECT uri FROM gone) \
  AND \"recordUri\" NOT IN (SELECT uri FROM repeated)) ";

/// Keeps the notifications of the records in `gone` and notes those records as awaited, so that a record that never returns loses them later; a record in `repeated` is not awaited, because its duplicate takes its notifications over.
const PURGE_AWAITED: &str = "\
, awaited AS (INSERT INTO wintermute.space_awaited (uri, \"spaceUri\", did, source) \
  SELECT g.uri, g.\"spaceUri\", g.did, g.source FROM gone g \
  WHERE EXISTS (SELECT 1 FROM notification n WHERE n.\"recordUri\" = g.uri) \
  AND g.uri NOT IN (SELECT uri FROM repeated) \
  ON CONFLICT (uri) DO NOTHING) ";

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

/// The owner's choice of one account as a close friend.
#[derive(Debug, PartialEq, Eq)]
struct CloseFriend {
    subject: String,
    /// The owner's follow of the subject, then the subject's follow of the owner.
    follows: [String; 2],
}

/// How a record is indexed, decided by its collection and by what its space is for.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Post(Post),
    Subject(Subject),
    Label(Label),
    /// The `space_post` column that flags this gate, and the URI of the gated post.
    Gate(&'static str, String),
    CloseFriend(CloseFriend),
    Other,
}

/// Whom an audience space is shared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Audience {
    Mutuals,
    CloseFriends,
    /// No one: the owner's lists.
    Lists,
}

const AUDIENCES: [(&str, Audience); 3] = [
    ("mutuals", Audience::Mutuals),
    ("close-friends", Audience::CloseFriends),
    ("lists", Audience::Lists),
];

/// What an audience space is for, by its key: the name of an audience, or that name, a hyphen and a TID.
pub(super) fn audience(space: &SpaceRef) -> Option<Audience> {
    if space.space_type != AUDIENCE {
        return None;
    }
    AUDIENCES.into_iter().find_map(|(name, audience)| {
        let later = space.skey.strip_prefix(name)?;
        let is_later = later.strip_prefix('-').is_some_and(is_valid_tid);
        (later.is_empty() || is_later).then_some(audience)
    })
}

fn close_friend(at: &Address, value: &Value) -> Result<CloseFriend, &'static str> {
    let owner = &at.space.space_did;
    let subject = text(value, "/subject").filter(|subject| *subject == at.rkey);
    let subject = subject.filter(|subject| ensure_valid_did(*subject).is_ok());
    let subject = subject.ok_or("a close friend who is not the one its key names")?;
    if at.did != *owner || subject == owner {
        return Err("a close friend who is not chosen by the owner of the lists");
    }
    let follow = |name: &str, from: &str| {
        let uri = text(value, name)?;
        let rkey = uri.strip_prefix(&format!("at://{from}/{FOLLOW}/"))?;
        let is_key = !rkey.is_empty() && !rkey.contains(['/', '\0']);
        (is_key && uri.len() <= MAX_URI_BYTES).then(|| uri.to_owned())
    };
    let follows = follow("/follow", owner).zip(follow("/followedBy", subject));
    Ok(CloseFriend {
        subject: subject.to_owned(),
        follows: follows
            .ok_or("a close friend without the two follows")?
            .into(),
    })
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
    let audience = audience(&at.space);
    // Lists hold their owner's choices and nothing that is shown to anyone.
    if audience == Some(Audience::Lists) {
        return match at.collection.as_str() {
            CLOSE_FRIEND => close_friend(at, value).map(Kind::CloseFriend),
            _ => Ok(Kind::Other),
        };
    }
    match at.collection.as_str() {
        POST => post(at, value).map(Kind::Post),
        LIKE => subject("space_like", ["like", "like-via-repost"]),
        REPOST if audience == Some(Audience::CloseFriends) => {
            Err("a repost of what is shared with close friends")
        }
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
    /// When notifications whose wait was over were last deleted.
    settled: Option<Instant>,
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
            settled: None,
        }))
    }

    #[must_use]
    pub fn telling(self, tells: bool) -> Self {
        Self { tells, ..self }
    }

    /// Runs a statement if none ran for `quiet`, so that the database does not close the connection as idle.
    pub async fn keep(&mut self, quiet: Duration) -> Result<(), WintermuteError> {
        if self.settled.is_none_or(|at| at.elapsed() >= SETTLE_EVERY) {
            self.settle(RESEND_WAIT).await?;
            self.settled = Some(Instant::now());
        }
        if self.used.elapsed() >= quiet {
            self.client.batch_execute("SELECT 1").await?;
            self.used = Instant::now();
        }
        Ok(())
    }

    /// Deletes the notifications kept for records that no resend has brought back for `wait`.
    pub async fn settle(&mut self, wait: Duration) -> Result<(), WintermuteError> {
        let (source, wait) = (self.source.clone(), wait.as_secs_f64());
        let late = "source = $1 AND since <= now() - make_interval(secs => $2)";
        loop {
            unless_stopping()?;
            let txn = self.client.transaction().await?;
            take_turn(&txn).await?;
            let gone = forget_awaited(&txn, late, &[&source, &wait]).await?;
            txn.commit().await?;
            self.used = Instant::now();
            if gone < PURGE_ROWS {
                return Ok(());
            }
        }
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
                "INSERT INTO wintermute.space_source (source, archive, rules) VALUES ($1, $2, $3) \
                 ON CONFLICT (source) DO UPDATE SET source = EXCLUDED.source \
                 RETURNING archive, cursor, rules",
                &[&self.source, &archive, &RULES],
            ),
        )
        .await?;
        self.used = Instant::now();
        if known.get::<_, Option<&str>>(0) == Some(archive) {
            self.cursor = known.get(1);
        } else {
            self.start_over(archive, limit).await?;
        }
        if known.get::<_, i32>(2) < RULES {
            self.conform(limit).await?;
        }
        Ok(())
    }

    /// Removes everything stored from the syncer, which now serves `archive`, and restarts at 0.
    async fn start_over(&mut self, archive: &str, limit: Duration) -> Result<(), WintermuteError> {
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

    /// Indexes by the current rules the records stored in lists and in spaces shared with close friends under earlier ones, and notifies no one of them; an interrupted run is safe to repeat.
    async fn conform(&mut self, limit: Duration) -> Result<(), WintermuteError> {
        let source = self.source.clone();
        let later = AUDIENCES
            .iter()
            .filter(|named| named.1 != Audience::Mutuals);
        let later: Vec<String> = later
            .map(|(name, _)| format!("%/{AUDIENCE}/{name}%"))
            .collect();
        tracing::info!("indexing the records of {source} by the current rules");
        let mut after = String::new();
        loop {
            unless_stopping()?;
            let some = async {
                let txn = self.client.transaction().await?;
                take_turn(&txn).await?;
                let statement = txn.prepare_cached(STORED_IN).await?;
                let params: [&(dyn ToSql + Sync); 4] = [&source, &after, &later, &CONFORM_ROWS];
                let stored = txn.query(&statement, &params).await?;
                for record in stored.iter().filter_map(record_of) {
                    conform(&txn, &source, &record).await?;
                }
                let seen = stored.last().map(|seen| seen.get::<_, String>("uri"));
                if seen.is_none() {
                    let statement = txn
                        .prepare_cached(
                            "UPDATE wintermute.space_source SET rules = $2 WHERE source = $1",
                        )
                        .await?;
                    txn.execute(&statement, &[&source, &RULES]).await?;
                }
                txn.commit().await?;
                Ok::<_, WintermuteError>(seen)
            };
            let seen = within(limit, "indexing stored space records", some).await?;
            self.used = Instant::now();
            let Some(seen) = seen else {
                return Ok(());
            };
            after = seen;
        }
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
        let (gone, orphans) = purge(&txn, "source = $1", &[&self.source], false).await?;
        promote_all(&txn, &orphans, self.tells).await?;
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
        let (source, tells) = (self.source.clone(), self.tells);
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
                let (gone, orphans) = purge(&txn, filter, &params, forgets).await?;
                promote_all(&txn, &orphans, tells).await?;
                let late = if forgets {
                    forget_awaited(&txn, filter, &params).await?
                } else {
                    0
                };
                let gone = gone.max(late);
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

/// Makes the transactions of all syncers run one at a time: storing a like, repost or reply reads rows that another syncer may be writing.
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

/// Removes up to `PURGE_ROWS` of the records `filter` matches, with their derived rows; their notifications go if `forgets` and otherwise wait for a resend. Returns how many, and the removed likes and reposts that leave a duplicate behind.
async fn purge(
    txn: &Transaction<'_>,
    filter: &str,
    params: &[&(dyn ToSql + Sync)],
    forgets: bool,
) -> Result<(i64, Vec<String>), WintermuteError> {
    let told = if forgets { PURGE_TOLD } else { PURGE_AWAITED };
    let statement = format!(
        "WITH gone AS (DELETE FROM space_record WHERE uri IN \
         (SELECT uri FROM space_record WHERE {filter} LIMIT {PURGE_ROWS}) AND {filter} \
         RETURNING uri, \"spaceUri\", did, collection, rkey, source) \
         , repeated AS (SELECT DISTINCT d.duplicate_of AS uri \
           FROM wintermute.space_duplicate d WHERE d.duplicate_of IN (SELECT uri FROM gone) \
           AND NOT EXISTS (SELECT 1 FROM space_record WHERE uri = d.uri AND {filter})) \
         {PURGE_REST}{told}\
         SELECT (SELECT count(*) FROM gone), ARRAY(SELECT uri FROM repeated)"
    );
    let statement = txn.prepare_cached(&statement).await?;
    let row = txn.query_one(&statement, params).await?;
    Ok((row.get(0), row.get(1)))
}

/// Deletes up to `PURGE_ROWS` awaited records that `filter` matches, with the notifications kept for them; returns how many.
async fn forget_awaited(
    txn: &Transaction<'_>,
    filter: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<i64, WintermuteError> {
    let statement = format!(
        "WITH late AS (DELETE FROM wintermute.space_awaited WHERE uri IN \
         (SELECT uri FROM wintermute.space_awaited WHERE {filter} LIMIT {PURGE_ROWS}) \
         RETURNING uri) \
         , told AS (DELETE FROM notification n USING late WHERE n.\"recordUri\" = late.uri \
           AND NOT EXISTS (SELECT 1 FROM space_record r WHERE r.uri = late.uri)) \
         SELECT count(*) FROM late"
    );
    let statement = txn.prepare_cached(&statement).await?;
    Ok(txn.query_one(&statement, params).await?.get(0))
}

/// The record stored in a `space_record` row.
fn record_of(row: &Row) -> Option<Record> {
    Some(Record {
        at: Address {
            space: SpaceRef::parse(row.get("spaceUri")).ok()?,
            did: row.get("did"),
            collection: row.get("collection"),
            rkey: row.get("rkey"),
            uri: row.get("uri"),
        },
        cid: row.get("cid"),
        rev: row.get("rev"),
        time: row.get("indexedAt"),
        value: serde_json::from_str(row.get("json")).ok()?,
    })
}

/// Stores the duplicate with the smallest URI in place of the removed like or repost `gone`, and gives it the notifications of `gone`.
async fn promote(txn: &Transaction<'_>, gone: &str, tells: bool) -> Result<(), WintermuteError> {
    let statement = txn.prepare_cached(PROMOTE).await?;
    let next = txn.query_opt(&statement, &[&gone]).await?;
    let next = next.as_ref().and_then(record_of);
    let next = next.map(|record| (kind(&record), record));
    let Some((Ok(Kind::Subject(subject)), record)) = next else {
        return Ok(());
    };
    hold(txn, &record, &subject, tells, Some(gone)).await
}

async fn promote_all(
    txn: &Transaction<'_>,
    gone: &[String],
    tells: bool,
) -> Result<(), WintermuteError> {
    for gone in gone {
        promote(txn, gone, tells).await?;
    }
    Ok(())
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
                ("invalid", delete(txn, source, &record.at, tells).await)
            }
        },
        Change::Delete(at) => ("delete", delete(txn, source, at, tells).await),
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
    // Boxed so that the future of a stream that stores records stays small.
    let refused = match Box::pin(put(&attempt, source, record, kind, tells)).await {
        Ok(()) => return Ok(attempt.commit().await?),
        Err(error) if is_refused(&error) => error,
        Err(error) => return Err(error),
    };
    attempt.rollback().await?;
    tracing::error!("{} cannot be stored: {refused}", record.at.uri);
    metrics::SPACE_STREAM_ERRORS_TOTAL
        .with_label_values(&["refused"])
        .inc();
    delete(txn, source, &record.at, tells).await
}

async fn delete(
    txn: &Transaction<'_>,
    source: &str,
    at: &Address,
    tells: bool,
) -> Result<(), WintermuteError> {
    let own = "uri = $1 AND source = $2";
    let (_, orphans) = purge(txn, own, &[&at.uri, &source], true).await?;
    promote_all(txn, &orphans, tells).await?;
    // A resend keeps a record's notifications while the record is absent, so a delete removes them here.
    notify::forget_gone(txn, &at.uri).await?;
    if at.collection == CLOSE_FRIEND && audience(&at.space) == Some(Audience::Lists) {
        refill(txn, &at.space, tells).await?;
    }
    Ok(())
}

/// Indexes a stored record as the current rules say and notifies no one of it: what its space does not allow is removed, and in a list only a choice of a close friend stays indexed.
async fn conform(
    txn: &Transaction<'_>,
    source: &str,
    record: &Record,
) -> Result<(), WintermuteError> {
    let is_listed = audience(&record.at.space) == Some(Audience::Lists);
    match kind(record) {
        Err(_) => delete(txn, source, &record.at, false).await,
        Ok(Kind::CloseFriend(friend)) => choose(txn, record, &friend, false).await,
        Ok(kind) if is_listed => {
            delete(txn, source, &record.at, false).await?;
            Box::pin(put(txn, source, record, kind, false)).await
        }
        Ok(_) => Ok(()),
    }
}

/// Chooses the waiting records with the smallest URIs while the list `space` has room.
async fn refill(
    txn: &Transaction<'_>,
    space: &SpaceRef,
    tells: bool,
) -> Result<(), WintermuteError> {
    let statement = txn.prepare_cached(WAITING).await?;
    let (list, mut after) = (space.to_string(), String::new());
    loop {
        let params: [&(dyn ToSql + Sync); 5] = [
            &list,
            &CLOSE_FRIEND,
            &MAX_CLOSE_FRIENDS,
            &space.space_did,
            &after,
        ];
        let waiting = txn.query(&statement, &params).await?;
        let Some(seen) = waiting.last() else {
            return Ok(());
        };
        // A stored record that chooses no one is passed over, so the search goes on after it.
        after = seen.get("uri");
        for record in waiting.iter().filter_map(record_of) {
            if let Ok(Kind::CloseFriend(friend)) = kind(&record) {
                choose(txn, &record, &friend, tells).await?;
            }
        }
    }
}

/// Whether the threadgate of the thread that starts at `root` stops `replier` from replying, by the rules the reference appview applies when it indexes a reply.
async fn violates_gate(
    txn: &Transaction<'_>,
    replier: &str,
    root: &str,
) -> Result<bool, WintermuteError> {
    let Some(owner) = notify::author(root).filter(|owner| owner != replier) else {
        return Ok(false);
    };
    let statement = txn
        .prepare_cached(
            "SELECT (SELECT json FROM space_record WHERE uri = $1), \
               (SELECT json FROM space_record WHERE uri = $2)",
        )
        .await?;
    let gate = notify::thread_gate(root);
    let row = txn.query_one(&statement, &[&root, &gate]).await?;
    let read = |at: usize| {
        let json = row.get::<_, Option<&str>>(at);
        json.and_then(|json| serde_json::from_str::<Value>(json).ok())
    };
    let (post, gate) = (read(0), read(1));
    let Some(allow) = gate.as_ref().and_then(|gate| gate["allow"].as_array()) else {
        return Ok(false);
    };
    let allow = &allow[..allow.len().min(MAX_ALLOW_RULES)];
    let has = |rule: &str| {
        let rule = format!("{THREADGATE}#{rule}");
        allow
            .iter()
            .any(|allowed| allowed["$type"] == rule.as_str())
    };
    let mut mentioned = post.iter().flat_map(notify::mentions);
    if has("mentionRule") && mentioned.any(|did| did == replier) {
        return Ok(false);
    }
    let lists = allow.iter().filter(|allowed| allowed["$type"] == LIST_RULE);
    let lists = lists.filter_map(|allowed| allowed["list"].as_str());
    let lists: Vec<&str> = lists.filter(|list| !list.contains('\0')).collect();
    let (follower, following) = (has("followerRule"), has("followingRule"));
    if !follower && !following && lists.is_empty() {
        return Ok(true);
    }
    let statement = txn
        .prepare_cached(
            "SELECT ($3 AND EXISTS (SELECT 1 FROM follow \
                 WHERE creator = $1 AND \"subjectDid\" = $2)) \
               OR ($4 AND EXISTS (SELECT 1 FROM follow \
                 WHERE creator = $2 AND \"subjectDid\" = $1)) \
               OR EXISTS (SELECT 1 FROM list_item \
                 WHERE \"subjectDid\" = $1 AND \"listUri\" = ANY($5))",
        )
        .await?;
    let params: [&(dyn ToSql + Sync); 5] = [&replier, &owner, &follower, &following, &lists];
    let allowed: bool = txn.query_one(&statement, &params).await?.get(0);
    Ok(!allowed)
}

/// When the record says it was created, or when it was synced if it does not say.
fn created(record: &Record) -> String {
    let created = text(&record.value, "/createdAt");
    created.map_or_else(|| record.time.clone(), normalize_datetime_always)
}

/// Stores `record` as its creator's like or repost of the subject and, if `tells`, notifies of it; the notifications of `from`, the like or repost it replaces, become its own, so that no one is notified again.
async fn hold(
    txn: &Transaction<'_>,
    record: &Record,
    subject: &Subject,
    tells: bool,
    from: Option<&str>,
) -> Result<(), WintermuteError> {
    let (at, time, created) = (&record.at, &record.time, created(record));
    let statement = format!(
        "INSERT INTO {} (uri, cid, \"spaceUri\", creator, subject, \"subjectCid\", \
           \"createdAt\", \"indexedAt\") VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (uri) DO UPDATE SET cid = EXCLUDED.cid, subject = EXCLUDED.subject, \
           \"subjectCid\" = EXCLUDED.\"subjectCid\", \"createdAt\" = EXCLUDED.\"createdAt\", \
           \"indexedAt\" = EXCLUDED.\"indexedAt\"",
        subject.table
    );
    let statement = txn.prepare_cached(&statement).await?;
    let space = at.space.to_string();
    txn.execute(
        &statement,
        &[
            &at.uri,
            &record.cid,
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
        let sort_at = created.as_str().min(time.as_str());
        notify::subject(txn, record, subject.told, of, via, sort_at, from).await?;
    } else if let Some(from) = from {
        notify::forget_all(txn, from).await?;
    }
    Ok(())
}

/// Stores a like or repost. One creator's records of one subject count once: the record with the smallest URI is stored, whatever the order of arrival, and the others are noted as its duplicates and notify no one.
async fn put_subject(
    txn: &Transaction<'_>,
    record: &Record,
    subject: &Subject,
    tells: bool,
) -> Result<(), WintermuteError> {
    let (uri, table) = (&record.at.uri, subject.table);
    let statement = format!(
        "WITH was AS (DELETE FROM wintermute.space_duplicate WHERE uri = $1) \
         SELECT (SELECT subject FROM {table} WHERE uri = $1), \
           (SELECT uri FROM {table} WHERE subject = $2 AND creator = $3 AND uri <> $1 \
            ORDER BY uri COLLATE \"C\" LIMIT 1)"
    );
    let statement = txn.prepare_cached(&statement).await?;
    let row = txn
        .query_one(&statement, &[uri, &subject.uri, &record.at.did])
        .await?;
    let (held, holder): (Option<String>, Option<String>) = (row.get(0), row.get(1));
    let stays = held.as_deref() == Some(subject.uri.as_str());
    if held.is_some() && !stays {
        let statement = format!("DELETE FROM {table} WHERE uri = $1");
        let statement = txn.prepare_cached(&statement).await?;
        txn.execute(&statement, &[uri]).await?;
        promote(txn, uri, tells).await?;
    }
    match holder.filter(|_| !stays) {
        Some(holder) if holder < *uri => {
            let statement = txn
                .prepare_cached(
                    "INSERT INTO wintermute.space_duplicate (uri, duplicate_of) VALUES ($1, $2)",
                )
                .await?;
            txn.execute(&statement, &[uri, &holder]).await?;
            notify::forget_all(txn, uri).await
        }
        larger => {
            if let Some(larger) = &larger {
                // The larger record and its duplicates become duplicates of this one.
                let statement = format!(
                    "WITH held AS (DELETE FROM {table} WHERE uri = $1) \
                     , rest AS (UPDATE wintermute.space_duplicate SET duplicate_of = $2 \
                       WHERE duplicate_of = $1) \
                     INSERT INTO wintermute.space_duplicate (uri, duplicate_of) VALUES ($1, $2)"
                );
                let statement = txn.prepare_cached(&statement).await?;
                txn.execute(&statement, &[larger, uri]).await?;
            }
            hold(txn, record, subject, tells, larger.as_deref()).await
        }
    }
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
    let statement = txn
        .prepare_cached(
            "WITH back AS (DELETE FROM wintermute.space_awaited WHERE uri = $1) \
             INSERT INTO space_record \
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
            let gated = match &root.0 {
                Some(root) => violates_gate(txn, &at.did, root).await?.then_some(true),
                None => None,
            };
            let created = created(record);
            let gate = |collection| format!("{space}/{}/{collection}/{}", at.did, at.rkey);
            let statement = txn
                .prepare_cached(
                    "INSERT INTO space_post (uri, cid, \"spaceUri\", creator, \"replyRoot\", \
                       \"replyRootCid\", \"replyParent\", \"replyParentCid\", \"quoteUri\", \
                       \"quoteCid\", \"violatesEmbeddingRules\", \"hasThreadGate\", \
                       \"hasPostGate\", \"createdAt\", \"indexedAt\", \"violatesThreadGate\") \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                       EXISTS (SELECT 1 FROM space_record WHERE uri = $12), \
                       EXISTS (SELECT 1 FROM space_record WHERE uri = $13), $14, $15, $16) \
                     ON CONFLICT (uri) DO UPDATE SET cid = EXCLUDED.cid, \
                       \"violatesThreadGate\" = EXCLUDED.\"violatesThreadGate\", \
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
                    &gated,
                ],
            )
            .await?;
            notify::forget(txn, record).await?;
            if tells {
                // Telling the one quoted would tell them who is a close friend.
                let is_told = audience(&at.space) != Some(Audience::CloseFriends);
                let allowed = quote.0.as_deref().filter(|_| post.violates != Some(true));
                let allowed = allowed.filter(|_| is_told);
                let sort_at = created.as_str().min(time.as_str());
                notify::post(txn, record, root.0.as_deref(), allowed, sort_at).await?;
            }
        }
        Kind::Subject(subject) => put_subject(txn, record, &subject, tells).await?,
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
        Kind::CloseFriend(friend) => choose(txn, record, &friend, tells).await?,
        Kind::Other => {}
    }
    Ok(())
}

/// Stores the owner's choice of a close friend, and if `tells` notifies the one chosen: once, and again only when a kept choice comes to name other follows. In a full list it takes the place of the choice with the largest URI, or waits if its own is larger.
async fn choose(
    txn: &Transaction<'_>,
    record: &Record,
    friend: &CloseFriend,
    tells: bool,
) -> Result<(), WintermuteError> {
    let (at, space) = (&record.at, record.at.space.to_string());
    let [follow, followed_by] = &friend.follows;
    let statement = txn
        .prepare_cached(
            "SELECT (SELECT ARRAY[\"followUri\", \"followedByUri\"] \
                     FROM space_close_friend WHERE uri = $1), \
               (SELECT count(*) FROM (SELECT 1 FROM space_close_friend \
                  WHERE creator = $2 AND \"spaceUri\" = $3 AND uri <> $1 LIMIT $4) others), \
               (SELECT max(uri COLLATE \"C\") FROM space_close_friend \
                  WHERE creator = $2 AND \"spaceUri\" = $3 AND uri <> $1)",
        )
        .await?;
    let params: [&(dyn ToSql + Sync); 4] = [&at.uri, &at.did, &space, &MAX_CLOSE_FRIENDS];
    let row = txn.query_one(&statement, &params).await?;
    let (was, others): (Option<Vec<String>>, i64) = (row.get(0), row.get(1));
    let last: Option<String> = row.get(2);
    if was.is_none() && others >= MAX_CLOSE_FRIENDS {
        let Some(last) = last.filter(|last| at.uri < *last) else {
            tracing::warn!("{} waits: the list is full", at.uri);
            metrics::SPACE_STREAM_ERRORS_TOTAL
                .with_label_values(&["full"])
                .inc();
            return Ok(());
        };
        tracing::warn!(
            "{last} waits: the list is full and {} comes before it",
            at.uri
        );
        // The notification of the choice that now waits stays, so that taking a place again notifies no one twice; the appview shows it only to one who is chosen.
        let statement = txn
            .prepare_cached("DELETE FROM space_close_friend WHERE uri = $1")
            .await?;
        txn.execute(&statement, &[&last]).await?;
    }
    let created = created(record);
    let statement = txn
        .prepare_cached(
            "INSERT INTO space_close_friend (uri, \"spaceUri\", creator, \"subjectDid\", \
               \"followUri\", \"followedByUri\", \"createdAt\", \"indexedAt\") \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (uri) DO UPDATE SET \"followUri\" = EXCLUDED.\"followUri\", \
               \"followedByUri\" = EXCLUDED.\"followedByUri\", \
               \"createdAt\" = EXCLUDED.\"createdAt\", \"indexedAt\" = EXCLUDED.\"indexedAt\"",
        )
        .await?;
    txn.execute(
        &statement,
        &[
            &at.uri,
            &space,
            &at.did,
            &friend.subject,
            follow,
            followed_by,
            &created,
            &record.time,
        ],
    )
    .await?;
    let is_anew = was.is_some_and(|was| was != friend.follows);
    if is_anew {
        notify::forget_all(txn, &at.uri).await?;
    }
    if tells {
        let sort_at = created.as_str().min(record.time.as_str());
        notify::chosen(txn, record, &friend.subject, &friend.follows, sort_at).await?;
    }
    Ok(())
}
