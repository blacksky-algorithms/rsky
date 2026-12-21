use crate::error::DaemonError;
use crate::store::sqlite::db_err;
use chrono::{DateTime, Utc};
use rsky_lexicon::com::atproto::sync::SubscribeReposAccount;
use rsky_space::star::canonical_cbor_to_json;
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

/// The schema version of a database that keeps the stream. An older daemon
/// would change records without writing stream messages, so it must refuse to
/// open such a database.
pub const STREAM_VERSION: i64 = 2;

const SCHEMA: &str = "
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    repo TEXT,
    space_id INTEGER,
    collection TEXT,
    rkey TEXT,
    rev TEXT,
    detail TEXT
);
CREATE INDEX messages_subject ON messages (repo, space_id, collection, rkey);
CREATE INDEX messages_space ON messages (space_id, seq);
CREATE INDEX messages_at ON messages (at, seq);
CREATE TABLE accounts (
    did TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'active',
    -- How often the account has ceased to be active.
    epoch INTEGER NOT NULL DEFAULT 0,
    -- What a relay said of it since its host was last asked.
    heard TEXT,
    -- When its host is to be asked about it, if there is reason to.
    ask_at INTEGER
) WITHOUT ROWID;
CREATE INDEX accounts_asked ON accounts (ask_at) WHERE ask_at IS NOT NULL;
CREATE INDEX repo_heads_repo ON repo_heads (repo);
-- How often the space has ended. It may be opened anew, at the same address.
ALTER TABLE spaces ADD COLUMN life INTEGER NOT NULL DEFAULT 0;
";

/// A cursor at or above this value is a time in microseconds. A lower one is
/// a sequence number.
pub const FIRST_TIME_CURSOR: i64 = 1_000_000_000_000_000;
/// The revision sent when a repo's revision is unknown. No record has an
/// earlier one.
const EARLIEST_REV: &str = "2222222222222";
const PAGE_BYTES: usize = 4 * 1024 * 1024;

pub const ACTIVE: &str = "active";
pub const DELETED: &str = "deleted";
/// Not active, for a reason its PDS does not give.
pub const INACTIVE: &str = "inactive";

/// Why a space's records were removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The authority has deleted the space.
    Authority,
    /// The authority no longer lists the author.
    Inventory,
    /// The daemon's source no longer lists the space for syncing.
    Catalogue,
}

impl Cause {
    fn name(self) -> &'static str {
        match self {
            Cause::Authority => "authenticatedAuthority",
            Cause::Inventory => "authorityInventoryWithdrawn",
            Cause::Catalogue => "catalogueWithdrawn",
        }
    }
}

/// Writes stream messages in the same transaction as the changes they
/// describe.
#[derive(Clone, Copy)]
pub struct Log<'a> {
    tx: &'a Transaction<'a>,
    now: DateTime<Utc>,
}

/// The subject of a message: an author, a space, or both, and optionally one
/// record.
#[derive(Default)]
struct Subject<'a> {
    repo: Option<&'a str>,
    space_id: Option<i64>,
    record: Option<(&'a str, &'a str)>,
}

impl<'a> Log<'a> {
    /// The stream log of a database, or `None` if it does not keep a stream.
    pub fn of(tx: &'a Transaction<'a>, now: DateTime<Utc>) -> Result<Option<Self>, DaemonError> {
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db_err)?;
        Ok((version >= STREAM_VERSION).then_some(Self { tx, now }))
    }

    /// Make the database keep the stream from now on, and write a message for
    /// every record already stored. Returns how many messages were written.
    pub fn create(tx: &'a Transaction<'a>, now: DateTime<Utc>) -> Result<usize, DaemonError> {
        if Self::of(tx, now)?.is_some() {
            return Ok(0);
        }
        tx.execute_batch(SCHEMA).map_err(db_err)?;
        // Messages start at 2, so a client that treats cursor 0 as the live
        // end can read everything by asking from 1.
        tx.execute_batch(
            "INSERT INTO sqlite_sequence (name, seq) VALUES ('messages', 1);
             INSERT INTO meta (key, value) VALUES ('archive', random()), ('stream_at', 0);",
        )
        .map_err(db_err)?;
        let at = Self { tx, now }.time()?;
        // A record stored with an empty CID has no value to send yet.
        let filled = tx
            .execute(
                "INSERT INTO messages (at, kind, repo, space_id, collection, rkey, rev)
                 SELECT ?1, 'create', r.repo, r.space_id, r.collection, r.rkey,
                 COALESCE(h.rev, ?2) FROM records r
                 LEFT JOIN repo_heads h ON h.space_id = r.space_id AND h.repo = r.repo
                 WHERE r.cid != '' ORDER BY r.rkey, r.collection, r.space_id, r.repo",
                params![at, EARLIEST_REV],
            )
            .map_err(db_err)?;
        tx.execute(
            "INSERT INTO accounts (did, ask_at) SELECT DISTINCT repo, 0 FROM repo_heads",
            [],
        )
        .map_err(db_err)?;
        tx.pragma_update(None, "user_version", STREAM_VERSION)
            .map_err(db_err)?;
        Ok(filled)
    }

    /// The timestamp for the next message. It never decreases, even if the
    /// clock goes back or messages are deleted, because a reader may use it as
    /// a cursor.
    fn time(&self) -> Result<i64, DaemonError> {
        self.tx
            .query_row(
                "UPDATE meta SET value = MAX(value, ?1) WHERE key = 'stream_at' RETURNING value",
                [self.now.timestamp_micros()],
                |row| row.get(0),
            )
            .map_err(db_err)
    }

    fn append(
        &self,
        kind: &str,
        of: &Subject<'_>,
        rev: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), DaemonError> {
        let at = self.time()?;
        self.tx
            .execute(
                "INSERT INTO messages (at, kind, repo, space_id, collection, rkey, rev, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    at,
                    kind,
                    of.repo,
                    of.space_id,
                    of.record.map(|(collection, _)| collection),
                    of.record.map(|(_, rkey)| rkey),
                    rev,
                    detail
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn commit(
        &self,
        operation: &str,
        space_id: i64,
        (repo, collection, rkey): (&str, &str, &str),
        rev: &str,
    ) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "DELETE FROM messages
                 WHERE repo = ?1 AND space_id = ?2 AND collection = ?3 AND rkey = ?4",
                params![repo, space_id, collection, rkey],
            )
            .map_err(db_err)?;
        let of = Subject {
            repo: Some(repo),
            space_id: Some(space_id),
            record: Some((collection, rkey)),
        };
        let rev = if rev.is_empty() { EARLIEST_REV } else { rev };
        self.append(operation, &of, Some(rev), None)
    }

    /// Write the message that no records of `repo` remain in a space. Writes
    /// nothing if the stream holds no record message for that repo and space.
    pub fn repo_removed(
        &self,
        space_id: i64,
        repo: &str,
        last_rev: Option<&str>,
        cause: Cause,
    ) -> Result<(), DaemonError> {
        let told: bool = self
            .tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM messages
                 WHERE repo = ?1 AND space_id = ?2 AND collection IS NOT NULL)",
                params![repo, space_id],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        if !told {
            return Ok(());
        }
        self.tx
            .execute(
                "DELETE FROM messages WHERE repo = ?1 AND space_id = ?2",
                params![repo, space_id],
            )
            .map_err(db_err)?;
        let of = Subject {
            repo: Some(repo),
            space_id: Some(space_id),
            record: None,
        };
        self.append("repoRemoved", &of, last_rev, Some(cause.name()))
    }

    /// The number of times a space has ended. Records fetched before the
    /// space last ended must not be stored.
    pub fn life(&self, space_id: i64) -> Result<i64, DaemonError> {
        self.tx
            .query_row("SELECT life FROM spaces WHERE id = ?1", [space_id], |row| {
                row.get(0)
            })
            .map_err(db_err)
    }

    /// Write the message that nothing of a space is stored any more, and
    /// count the space as ended once more.
    pub fn space_gone(&self, space_id: i64, cause: Cause) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "UPDATE spaces SET life = life + 1 WHERE id = ?1",
                [space_id],
            )
            .map_err(db_err)?;
        if cause == Cause::Catalogue {
            let mut repos = self
                .tx
                .prepare(
                    "SELECT DISTINCT repo FROM messages
                     WHERE space_id = ?1 AND collection IS NOT NULL",
                )
                .map_err(db_err)?;
            let repos: Vec<String> = repos
                .query_map([space_id], |row| row.get(0))
                .and_then(Iterator::collect)
                .map_err(db_err)?;
            for repo in repos {
                self.repo_removed(space_id, &repo, None, cause)?;
            }
            return Ok(());
        }
        let newest: Option<String> = self
            .tx
            .query_row(
                "SELECT kind FROM messages WHERE space_id = ?1 ORDER BY seq DESC LIMIT 1",
                [space_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if newest.as_deref() == Some("spaceDeleted") {
            return Ok(());
        }
        self.tx
            .execute("DELETE FROM messages WHERE space_id = ?1", [space_id])
            .map_err(db_err)?;
        let of = Subject {
            space_id: Some(space_id),
            ..Subject::default()
        };
        self.append("spaceDeleted", &of, None, Some(cause.name()))
    }

    /// Add an author to the accounts table, so relay events about the account
    /// are acted on.
    pub fn author(&self, did: &str) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "INSERT INTO accounts (did) VALUES (?1) ON CONFLICT DO NOTHING",
                [did],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// Mark an author's account for a check with its PDS.
    pub fn doubt(&self, did: &str) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "INSERT INTO accounts (did, ask_at) VALUES (?1, 0)
                 ON CONFLICT (did) DO UPDATE SET ask_at = 0",
                [did],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// An account's status and its epoch, the number of times it has stopped
    /// being active. An unknown account is active at epoch 0.
    pub fn standing(&self, did: &str) -> Result<(String, i64), DaemonError> {
        let known = self
            .tx
            .query_row(
                "SELECT status, epoch FROM accounts WHERE did = ?1",
                [did],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        Ok(known.unwrap_or_else(|| (ACTIVE.into(), 0)))
    }

    /// Store an account's status and write a message if it changed. Returns
    /// whether it changed.
    ///
    /// When the account is deleted, one message replaces every message about
    /// the author. That message stays if the account comes back, because a
    /// reader may still hold the records it covers.
    pub fn account(&self, did: &str, status: &str) -> Result<bool, DaemonError> {
        self.author(did)?;
        let changed = self
            .tx
            .execute(
                "UPDATE accounts SET status = ?2, epoch = epoch + (?2 != ?3)
                 WHERE did = ?1 AND status != ?2",
                params![did, status, ACTIVE],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Ok(false);
        }
        let (kind, replaced) = if status == DELETED {
            ("accountDeleted", "")
        } else {
            ("account", " AND space_id IS NULL AND kind = 'account'")
        };
        self.tx
            .execute(
                &format!("DELETE FROM messages WHERE repo = ?1{replaced}"),
                [did],
            )
            .map_err(db_err)?;
        let of = Subject {
            repo: Some(did),
            ..Subject::default()
        };
        self.append(kind, &of, None, Some(status))?;
        Ok(true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Commit,
    Scope,
    Account,
}

/// A message as it is sent.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub seq: i64,
    pub kind: Kind,
    pub did: Option<String>,
    pub space: Option<String>,
    pub collection: Option<String>,
    payload: Value,
}

impl Message {
    /// The message as one `xrpc.v1.json` frame.
    pub fn frame(&self) -> String {
        frame(&self.payload)
    }
}

fn frame(payload: &Value) -> String {
    json!({ "$type": "message", "payload": payload }).to_string()
}

pub fn info_frame(name: &str, message: &str) -> String {
    frame(&json!({
        "$type": "network.bsky.jetstream.subscribeEvents#info",
        "name": name,
        "message": message,
    }))
}

/// One page of messages starting at a sequence number, read in one
/// transaction.
#[derive(Debug, Default)]
pub struct Page {
    pub messages: Vec<Message>,
    /// The sequence number to read from next.
    pub next: i64,
    pub is_last: bool,
}

pub fn read(tx: &Transaction<'_>, from: i64, limit: usize) -> Result<Page, DaemonError> {
    let mut statement = tx
        .prepare_cached(
            "SELECT m.seq, m.at, m.kind, m.repo, s.space, m.collection, m.rkey, m.rev, m.detail,
             r.cid, r.cbor FROM messages m
             LEFT JOIN spaces s ON s.id = m.space_id
             LEFT JOIN records r ON r.space_id = m.space_id AND r.repo = m.repo
             AND r.collection = m.collection AND r.rkey = m.rkey
             WHERE m.seq >= ?1 ORDER BY m.seq LIMIT ?2",
        )
        .map_err(db_err)?;
    let mut found = statement
        .query(params![from, limit as i64])
        .map_err(db_err)?;
    let mut page = Page {
        next: from,
        ..Page::default()
    };
    let (mut bytes, mut count) = (0, 0);
    while let Some(row) = found.next().map_err(db_err)? {
        let (seq, size, message) = message(row).map_err(db_err)?;
        (page.next, bytes, count) = (seq + 1, bytes + size, count + 1);
        page.messages.extend(message);
        if bytes >= PAGE_BYTES {
            return Ok(page);
        }
    }
    page.is_last = count < limit;
    Ok(page)
}

fn message(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, usize, Option<Message>)> {
    let seq: i64 = row.get(0)?;
    let at = DateTime::from_timestamp_micros(row.get(1)?).unwrap_or_default();
    let time = at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
    let name: String = row.get(2)?;
    let (did, space): (Option<String>, Option<String>) = (row.get(3)?, row.get(4)?);
    let (collection, rkey): (Option<String>, Option<String>) = (row.get(5)?, row.get(6)?);
    let (rev, detail): (Option<String>, Option<String>) = (row.get(7)?, row.get(8)?);
    let cbor: Option<Vec<u8>> = row.get(10)?;
    let size = cbor.as_ref().map_or(0, Vec::len);

    let mut payload = json!({ "seq": seq, "time": time });
    let mut set = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            payload[key] = value;
        }
    };
    let text = |value: &Option<String>| value.clone().map(Value::String);
    set("did", text(&did));
    set("space", text(&space));
    let (kind, part) = match name.as_str() {
        "repoRemoved" | "spaceDeleted" => {
            set("operation", Some(name.into()));
            set("cause", text(&detail));
            set("lastKnownRev", text(&rev));
            (Kind::Scope, "scope")
        }
        "account" | "accountDeleted" => {
            let account = SubscribeReposAccount {
                seq,
                did: did.clone().unwrap_or_default(),
                time: at,
                active: detail.as_deref() == Some(ACTIVE),
                status: detail.and_then(|status| serde_json::from_value(status.into()).ok()),
            };
            set("account", serde_json::to_value(account).ok());
            (Kind::Account, "account")
        }
        _ => {
            if name != "delete" {
                let record = cbor.as_deref().map(canonical_cbor_to_json);
                let Some(Ok(record)) = record else {
                    tracing::error!(seq, space, did, collection, rkey, "a record cannot be sent");
                    return Ok((seq, size, None));
                };
                set("record", Some(record));
                set("cid", row.get::<_, Option<String>>(9)?.map(Value::String));
            }
            set("operation", Some(name.into()));
            set("collection", text(&collection));
            set("rkey", text(&rkey));
            set("rev", text(&rev));
            (Kind::Commit, "commit")
        }
    };
    let union = format!("network.bsky.jetstream.subscribeEvents#{part}");
    set("$type", Some(union.into()));
    let message = Message {
        seq,
        kind,
        did,
        space,
        collection,
        payload,
    };
    Ok((seq, size, Some(message)))
}

/// The sequence number the next message will get.
pub fn next_seq(tx: &Transaction<'_>) -> Result<i64, DaemonError> {
    tx.query_row(
        "SELECT seq + 1 FROM sqlite_sequence WHERE name = 'messages'",
        [],
        |row| row.get(0),
    )
    .map_err(db_err)
}

/// The random id of this database. A reader compares it to detect that its
/// cursor belongs to a different database.
pub fn archive_id(tx: &Transaction<'_>) -> Result<String, DaemonError> {
    let number: i64 = tx
        .query_row("SELECT value FROM meta WHERE key = 'archive'", [], |row| {
            row.get(0)
        })
        .map_err(db_err)?;
    Ok(format!("{number:016x}"))
}

/// The sequence number to start reading from for `cursor`, and an info frame
/// to send first when that is not where the reader asked to start. A reader
/// whose cursor is ahead of the stream starts at the live end and gets no
/// info frame, so it has to compare the archive id itself.
pub fn start(
    tx: &Transaction<'_>,
    cursor: Option<i64>,
) -> Result<(i64, Option<String>), DaemonError> {
    let next = next_seq(tx)?;
    let Some(cursor) = cursor else {
        return Ok((next, None));
    };
    if cursor < FIRST_TIME_CURSOR {
        return Ok((cursor.clamp(1, next), None));
    }
    let one = |query: &str, from: i64| -> Result<Option<(i64, i64)>, DaemonError> {
        tx.query_row(query, [from], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()
            .map_err(db_err)
    };
    let first = one(
        "SELECT seq, at FROM messages WHERE seq >= ?1 ORDER BY seq LIMIT 1",
        0,
    )?;
    if let Some((seq, _)) = first.filter(|(_, at)| cursor < *at) {
        let message = format!("the time is before the first message; starting at seq {seq}");
        return Ok((seq, Some(info_frame("OutdatedCursor", &message))));
    }
    let found = one(
        "SELECT seq, at FROM messages WHERE at >= ?1 ORDER BY at, seq LIMIT 1",
        cursor,
    )?;
    Ok((found.map_or(next, |(seq, _)| seq), None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::db::{self, Db};

    #[tokio::test]
    async fn a_withdrawn_space_takes_each_author_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let kinds = |tx: &Transaction<'_>| -> Vec<String> {
            let page = read(tx, 0, 10).unwrap();
            let kind = |message: Message| {
                let part = |name: &str| message.payload[name].as_str().unwrap_or("-").to_string();
                [part("operation"), part("did"), part("cause")].join(" ")
            };
            page.messages.into_iter().map(kind).collect()
        };
        db.write(move |tx| {
            tx.execute_batch(
                "INSERT INTO spaces (id, space, generation, due_at)
                 VALUES (7, 'at:space/did:plc:a/com.example.group/one', 1, 0);
                 INSERT INTO records (space_id, repo, collection, rkey, cid, cbor) VALUES (7, 'did:plc:a', 'a.b.c', '1', 'cid', x'a0'),
                 (7, 'did:plc:a', 'a.b.c', '2', 'cid', x'a0'),
                 (7, 'did:plc:b', 'a.b.c', '3', 'cid', x'ff');",
            )
            .map_err(db_err)?;
            assert!(Log::of(tx, now)?.is_none());
            assert_eq!(Log::create(tx, now)?, 3);
            assert_eq!(Log::create(tx, now)?, 0);
            // A record that cannot be read is skipped, and does not block the
            // messages after it.
            assert_eq!(kinds(tx), ["create did:plc:a -", "create did:plc:a -"]);
            assert_eq!(read(tx, 0, 10)?.next, 5);

            let log = Log::of(tx, now)?.unwrap();
            for _ in 0..2 {
                db::purge(tx, Some(log), 7, Cause::Catalogue)?;
            }
            let gone = |did: &str| format!("repoRemoved {did} catalogueWithdrawn");
            assert_eq!(kinds(tx), [gone("did:plc:a"), gone("did:plc:b")]);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_cursor_ahead_of_the_stream_starts_at_its_live_end() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        db.write(|tx| {
            Log::create(tx, Utc::now())?;
            assert_eq!(start(tx, Some(1))?, (1, None));
            for ahead in [2, 3, 900] {
                assert_eq!(start(tx, Some(ahead))?, (2, None));
            }
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn the_time_goes_on_when_the_clock_goes_back() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        db.write(|tx| {
            let at = |seconds| DateTime::from_timestamp(seconds, 0).unwrap();
            let path = ("did:plc:a", "a.b.c", "1");
            tx.execute_batch(
                "INSERT INTO spaces (id, space) VALUES (7, 'at:space/did:plc:a/a.b.c/one');
                 INSERT INTO records (space_id, repo, collection, rkey, cid, cbor) VALUES (7, 'did:plc:a', 'a.b.c', '1', 'cid', x'a0');",
            )
            .map_err(db_err)?;
            Log::create(tx, at(1_800_000_000))?;
            let cursor = Some(1_800_000_000_000_000);
            assert_eq!(start(tx, cursor)?, (2, None));
            let log = Log::of(tx, at(1_799_996_400))?.unwrap();
            log.commit("update", 7, path, "2222222222223")?;
            assert_eq!(start(tx, cursor)?, (3, None));
            assert_eq!(read(tx, 3, 10)?.messages.len(), 1);
            Log::of(tx, at(1_800_000_060))?
                .unwrap()
                .commit("update", 7, path, "2222222222224")?;
            assert_eq!(start(tx, Some(1_800_000_060_000_000))?, (4, None));
            assert_eq!(start(tx, Some(1_800_000_060_000_001))?, (5, None));
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_page_ends_once_it_is_large() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        db.write(move |tx| {
            tx.execute_batch(
                "INSERT INTO spaces (id, space) VALUES (7, 'at:space/did:plc:a/a.b.c/one');
                 INSERT INTO records (space_id, repo, collection, rkey, cid, cbor) SELECT 7, 'did:plc:a', 'a.b.c', value, 'cid',
                 zeroblob(3000000) FROM json_each('[1, 2, 3]');",
            )
            .map_err(db_err)?;
            Log::create(tx, now)?;
            let page = read(tx, 0, 10)?;
            assert_eq!((page.next, page.is_last), (4, false));
            let rest = read(tx, page.next, 10)?;
            assert_eq!((rest.next, rest.is_last), (5, true));
            Ok(())
        })
        .await
        .unwrap();
    }
}
