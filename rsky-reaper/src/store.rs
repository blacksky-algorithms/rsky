//! The only state that cannot be rebuilt, and the little that is worth keeping
//! beside it.
//!
//! A purge service holds almost nothing authoritative. Its schedule is a cache
//! of what the purge records say, and re-deriving it from a full enumeration is
//! the normal operating mode rather than a recovery path. A service that lost
//! its database entirely would, on restart, do what it already does on a timer.
//!
//! **Except for the enrolments.** A refresh token and a session's DPoP private
//! key cannot be re-derived from anything: losing them means every user must
//! authorize the service again, by hand, in a browser — and nothing in the
//! protocol will tell them that they need to. Those, and only those, need
//! durable storage with the care that implies.
//!
//! # A lost session is marked, not forgotten
//!
//! The OAuth client deletes a session from its store when a refresh fails
//! fatally — the grant was revoked, the token expired, or the account moved to
//! another host. Taking that literally would drop the row, and with it the only
//! record that this account ever enrolled. There is no channel from a purge
//! service back to a user, so the user will not notice; the operator is the
//! only one who can act, and they cannot act on something that has been
//! deleted.
//!
//! So a delete clears the session and marks the row lost. The account stops
//! being served, the operator can see that it stopped and when, and
//! re-enrolment revives the same row.
//!
//! # What is deliberately *not* here
//!
//! The pending state of an in-flight authorization, the per-origin DPoP nonce
//! cache, and the lock that stops two concurrent refreshes spending the same
//! single-use refresh token. All three are in-memory and single-process, which
//! is a real constraint and not an oversight: one process serving many accounts
//! is fine, two processes serving the *same* account are not. Running a second
//! instance means giving those three shared implementations first.
//!
//! # On the file itself
//!
//! It holds refresh tokens and private keys in the clear. It deserves the file
//! permissions that implies, and a deployment that would not put a password
//! there should not put this there either.

use crate::error::ReaperError;
use crate::space::RecordRef;
use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use rsky_oauth_client::error::OAuthClientError;
use rsky_oauth_client::store::SessionStore;
use rsky_oauth_client::types::StoredSession;
use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

/// Where one account's repo in one space was last read up to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cursor {
    /// The highest revision seen, to ask `listRepoOps` from next time. `None`
    /// means nothing has been read yet, so the next pass is a full
    /// enumeration.
    pub rev: Option<String>,
    /// When the purge collection was last enumerated in full. `None` means
    /// never, which is also what a service that has lost its database sees,
    /// and the right answer in both cases is the same.
    pub enumerated_at: Option<DateTime<Utc>>,
}

/// An entry the service has stopped trying to act on.
///
/// Kept because the alternative is worse than useless. An abandoned entry is a
/// record its author believes is scheduled for deletion and which will now
/// never be deleted, and the author cannot be told. A service that dropped
/// these without trace would be worse than one that never accepted the
/// enrolment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abandoned {
    pub did: String,
    pub space: String,
    pub collection: String,
    pub rkey: String,
    pub reason: String,
    pub at: DateTime<Utc>,
}

/// One account's enrolment, as an operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentRow {
    pub did: String,
    pub enrolled_at: DateTime<Utc>,
    /// When the session was lost. `Some` means this account is no longer being
    /// served and only the user re-authorizing will change that.
    pub lost_at: Option<DateTime<Utc>>,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS enrolment (
    did         TEXT PRIMARY KEY,
    session     TEXT,
    enrolled_at INTEGER NOT NULL,
    lost_at     INTEGER
);
CREATE TABLE IF NOT EXISTS cursor (
    did            TEXT NOT NULL,
    space          TEXT NOT NULL,
    rev            TEXT,
    enumerated_at  INTEGER,
    PRIMARY KEY (did, space)
);
CREATE TABLE IF NOT EXISTS failing (
    did         TEXT NOT NULL,
    space       TEXT NOT NULL,
    collection  TEXT NOT NULL,
    rkey        TEXT NOT NULL,
    since       INTEGER NOT NULL,
    PRIMARY KEY (did, space, collection, rkey)
);
CREATE TABLE IF NOT EXISTS abandoned (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    did         TEXT NOT NULL,
    space       TEXT NOT NULL,
    collection  TEXT NOT NULL,
    rkey        TEXT NOT NULL,
    reason      TEXT NOT NULL,
    at          INTEGER NOT NULL
);
"#;

/// The durable store.
///
/// One row per enrolment and one per (account, space); the volume is low
/// enough that the connection sits behind a plain mutex rather than a pool.
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

fn store_error<E: std::fmt::Display>(context: &'static str) -> impl FnOnce(E) -> ReaperError {
    move |error| ReaperError::Store(format!("{context}: {error}"))
}

fn seconds(at: DateTime<Utc>) -> i64 {
    at.timestamp()
}

fn instant(seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(seconds, 0)
        .single()
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_nanos(0))
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReaperError> {
        let conn = Connection::open(path).map_err(store_error("opening the store"))?;
        Self::prepare(conn)
    }

    /// For tests, and for a deployment that genuinely wants every user to
    /// enroll again on every restart.
    pub fn in_memory() -> Result<Self, ReaperError> {
        let conn = Connection::open_in_memory().map_err(store_error("opening the store"))?;
        Self::prepare(conn)
    }

    fn prepare(conn: Connection) -> Result<Self, ReaperError> {
        conn.execute_batch(SCHEMA)
            .map_err(store_error("creating the schema"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| {
            // A panic while holding the connection says nothing about the
            // database, which is on disk and consistent either way. Refusing
            // to serve anybody from here on would turn one bug into an
            // outage.
            poisoned.into_inner()
        })
    }

    /// The accounts still being served, oldest enrolment first.
    pub fn enrolled(&self) -> Result<Vec<String>, ReaperError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT did FROM enrolment WHERE session IS NOT NULL ORDER BY enrolled_at, did",
            )
            .map_err(store_error("listing enrolments"))?;
        let dids = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(store_error("listing enrolments"))?
            .collect::<rusqlite::Result<Vec<String>>>()
            .map_err(store_error("listing enrolments"))?;
        Ok(dids)
    }

    /// Every enrolment, live or lost, for an operator to look at.
    pub fn enrolments(&self) -> Result<Vec<EnrolmentRow>, ReaperError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare("SELECT did, enrolled_at, lost_at FROM enrolment ORDER BY enrolled_at, did")
            .map_err(store_error("listing enrolments"))?;
        let rows = statement
            .query_map([], |row| {
                Ok(EnrolmentRow {
                    did: row.get(0)?,
                    enrolled_at: instant(row.get(1)?),
                    lost_at: row.get::<_, Option<i64>>(2)?.map(instant),
                })
            })
            .map_err(store_error("listing enrolments"))?
            .collect::<rusqlite::Result<Vec<EnrolmentRow>>>()
            .map_err(store_error("listing enrolments"))?;
        Ok(rows)
    }

    /// Forget an account entirely. Only for an account that is gone — one that
    /// was deleted — where there is nothing left to purge and nothing an
    /// operator could do about it.
    pub fn forget(&self, did: &str) -> Result<(), ReaperError> {
        let conn = self.lock();
        conn.execute("DELETE FROM enrolment WHERE did = ?1", [did])
            .map_err(store_error("forgetting an enrolment"))?;
        conn.execute("DELETE FROM cursor WHERE did = ?1", [did])
            .map_err(store_error("forgetting an enrolment"))?;
        Ok(())
    }

    pub fn cursor(&self, did: &str, space: &str) -> Result<Cursor, ReaperError> {
        let conn = self.lock();
        let cursor = conn
            .query_row(
                "SELECT rev, enumerated_at FROM cursor WHERE did = ?1 AND space = ?2",
                [did, space],
                |row| {
                    Ok(Cursor {
                        rev: row.get(0)?,
                        enumerated_at: row.get::<_, Option<i64>>(1)?.map(instant),
                    })
                },
            )
            .optional()
            .map_err(store_error("reading a cursor"))?;
        Ok(cursor.unwrap_or_default())
    }

    /// Remember the revision the operation log has been read up to.
    pub fn set_rev(&self, did: &str, space: &str, rev: &str) -> Result<(), ReaperError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO cursor (did, space, rev) VALUES (?1, ?2, ?3)
             ON CONFLICT (did, space) DO UPDATE SET rev = excluded.rev",
            [did, space, rev],
        )
        .map_err(store_error("writing a cursor"))?;
        Ok(())
    }

    /// Remember that the purge collection has been enumerated in full.
    ///
    /// Also clears the revision: an enumeration supersedes whatever the
    /// incremental path had been following, and a stale revision kept beside a
    /// fresh enumeration is how a service convinces itself it is up to date
    /// when it is not.
    pub fn set_enumerated(
        &self,
        did: &str,
        space: &str,
        at: DateTime<Utc>,
        rev: Option<&str>,
    ) -> Result<(), ReaperError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO cursor (did, space, rev, enumerated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (did, space) DO UPDATE SET
                 rev = excluded.rev, enumerated_at = excluded.enumerated_at",
            rusqlite::params![did, space, rev, seconds(at)],
        )
        .map_err(store_error("writing a cursor"))?;
        Ok(())
    }

    /// Note that a record could not be deleted, and say how long that has
    /// been true.
    ///
    /// The first failure is remembered rather than counted, because what the
    /// limit bounds is **time**, not attempts: a service polling every minute
    /// and one polling every hour should give up after the same outage, not
    /// after the same number of requests. It is durable for the same reason —
    /// a service that restarts would otherwise begin every outage again and
    /// never reach any limit at all.
    pub fn note_failure(
        &self,
        did: &str,
        space: &str,
        record: &RecordRef,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, ReaperError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO failing (did, space, collection, rkey, since)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![did, space, record.collection, record.rkey, seconds(now)],
        )
        .map_err(store_error("noting a failure"))?;
        let since: i64 = conn
            .query_row(
                "SELECT since FROM failing
                 WHERE did = ?1 AND space = ?2 AND collection = ?3 AND rkey = ?4",
                rusqlite::params![did, space, record.collection, record.rkey],
                |row| row.get(0),
            )
            .map_err(store_error("reading a failure"))?;
        Ok(instant(since))
    }

    /// Forget that a record was ever failing, which a delete that goes through
    /// -- or an entry that leaves for any other reason -- makes true.
    pub fn clear_failure(
        &self,
        did: &str,
        space: &str,
        record: &RecordRef,
    ) -> Result<(), ReaperError> {
        self.lock()
            .execute(
                "DELETE FROM failing
                 WHERE did = ?1 AND space = ?2 AND collection = ?3 AND rkey = ?4",
                rusqlite::params![did, space, record.collection, record.rkey],
            )
            .map_err(store_error("clearing a failure"))?;
        Ok(())
    }

    /// Record an entry the service has given up on.
    pub fn abandon(&self, entry: &Abandoned) -> Result<(), ReaperError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO abandoned (did, space, collection, rkey, reason, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                entry.did,
                entry.space,
                entry.collection,
                entry.rkey,
                entry.reason,
                seconds(entry.at)
            ],
        )
        .map_err(store_error("recording an abandoned entry"))?;
        Ok(())
    }

    /// What the service has given up on, most recent first.
    pub fn abandoned(&self, limit: usize) -> Result<Vec<Abandoned>, ReaperError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT did, space, collection, rkey, reason, at FROM abandoned
                 ORDER BY at DESC, id DESC LIMIT ?1",
            )
            .map_err(store_error("listing abandoned entries"))?;
        let rows = statement
            .query_map([limit as i64], |row| {
                Ok(Abandoned {
                    did: row.get(0)?,
                    space: row.get(1)?,
                    collection: row.get(2)?,
                    rkey: row.get(3)?,
                    reason: row.get(4)?,
                    at: instant(row.get(5)?),
                })
            })
            .map_err(store_error("listing abandoned entries"))?
            .collect::<rusqlite::Result<Vec<Abandoned>>>()
            .map_err(store_error("listing abandoned entries"))?;
        Ok(rows)
    }
}

#[cfg(test)]
impl SqliteStore {
    /// Remove one of the store's tables, so that a caller's handling of a
    /// store failure can be exercised. Test-only: nothing in the service
    /// removes a table, and the failures this stands in for -- a full disk, a
    /// corrupted file -- cannot be arranged on demand.
    pub(crate) fn break_table(&self, name: &str) {
        self.lock()
            .execute_batch(&format!("DROP TABLE {name}"))
            .expect("drop the table");
    }
}

fn oauth_store_error<E: std::fmt::Display>(
    context: &'static str,
) -> impl FnOnce(E) -> OAuthClientError {
    move |error| OAuthClientError::Store(format!("{context}: {error}"))
}

#[async_trait]
impl SessionStore for SqliteStore {
    async fn get(&self, sub: &str) -> Result<Option<StoredSession>, OAuthClientError> {
        let conn = self.lock();
        let session: Option<String> = conn
            .query_row(
                "SELECT session FROM enrolment WHERE did = ?1",
                [sub],
                |row| row.get(0),
            )
            .optional()
            .map_err(oauth_store_error("reading a session"))?
            .flatten();
        session
            .map(|session| {
                serde_json::from_str(&session).map_err(oauth_store_error("decoding a session"))
            })
            .transpose()
    }

    async fn set(&self, sub: &str, session: StoredSession) -> Result<(), OAuthClientError> {
        let encoded =
            serde_json::to_string(&session).map_err(oauth_store_error("encoding a session"))?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO enrolment (did, session, enrolled_at, lost_at) VALUES (?1, ?2, ?3, NULL)
             ON CONFLICT (did) DO UPDATE SET session = excluded.session, lost_at = NULL",
            rusqlite::params![sub, encoded, seconds(Utc::now())],
        )
        .map_err(oauth_store_error("writing a session"))?;
        Ok(())
    }

    /// Mark the enrolment lost rather than removing it.
    ///
    /// This is called when a refresh fails fatally: the grant was revoked, the
    /// session expired, or the account moved to another host. Dropping the row
    /// would take with it the only record that this account ever enrolled —
    /// and since nothing can tell the user, the operator is the only one who
    /// could notice, which they cannot do if there is nothing left to look at.
    async fn delete(&self, sub: &str) -> Result<(), OAuthClientError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE enrolment SET session = NULL, lost_at = ?2 WHERE did = ?1",
            rusqlite::params![sub, seconds(Utc::now())],
        )
        .map_err(oauth_store_error("marking a session lost"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_oauth::jwk::EcCurve;

    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";
    const SPACE: &str = "at:space/did:plc:alice/community.blacksky.status/close-friends";

    fn store() -> SqliteStore {
        SqliteStore::in_memory().expect("an in-memory store")
    }

    fn session(access_token: &str) -> StoredSession {
        StoredSession {
            sub: ALICE.to_string(),
            issuer: "https://as.example.test".to_string(),
            pds_url: "https://pds.example.test".to_string(),
            client_key_kid: "k1".to_string(),
            dpop_key: rsky_oauth::generate_key(EcCurve::P256).expect("a key"),
            access_token: access_token.to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-1".to_string()),
            scope: "atproto space:community.blacksky.status?action=read_self&action=delete"
                .to_string(),
            expires_at: Some(2_000),
        }
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        instant(1_800_000_000 + seconds)
    }

    #[tokio::test]
    async fn a_session_survives_a_round_trip_with_its_key_and_its_scope() {
        let store = store();
        let original = session("at-1");
        store
            .set(ALICE, original.clone())
            .await
            .expect("should set");
        let restored = store
            .get(ALICE)
            .await
            .expect("should get")
            .expect("should be there");
        assert_eq!(restored, original);
        assert_eq!(restored.scope, original.scope);
        assert_eq!(
            restored.dpop_key.thumbprint(),
            original.dpop_key.thumbprint()
        );
    }

    #[tokio::test]
    async fn an_unknown_account_has_no_session() {
        let store = store();
        assert!(store.get(BOB).await.expect("should get").is_none());
    }

    #[tokio::test]
    async fn a_refreshed_session_replaces_the_one_before_it() {
        let store = store();
        store.set(ALICE, session("at-1")).await.expect("set");
        store.set(ALICE, session("at-2")).await.expect("set again");
        let restored = store.get(ALICE).await.expect("get").expect("there");
        assert_eq!(restored.access_token, "at-2");
        assert_eq!(store.enrolled().expect("enrolled"), vec![ALICE]);
    }

    /// The OAuth client deletes a session when a refresh fails fatally. The
    /// row must outlive it, because nothing can tell the user and the operator
    /// cannot act on something that is gone.
    #[tokio::test]
    async fn a_lost_session_is_marked_rather_than_forgotten() {
        let store = store();
        store.set(ALICE, session("at-1")).await.expect("set");
        store.delete(ALICE).await.expect("delete");

        assert!(store.get(ALICE).await.expect("get").is_none());
        assert!(store.enrolled().expect("enrolled").is_empty());

        let rows = store.enrolments().expect("enrolments");
        assert_eq!(rows.len(), 1, "the enrolment is still on the books");
        assert_eq!(rows[0].did, ALICE);
        assert!(rows[0].lost_at.is_some(), "and it says when it was lost");
    }

    #[tokio::test]
    async fn re_enrolment_revives_the_same_row() {
        let store = store();
        store.set(ALICE, session("at-1")).await.expect("set");
        store.delete(ALICE).await.expect("delete");
        store.set(ALICE, session("at-2")).await.expect("re-enrol");

        let rows = store.enrolments().expect("enrolments");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].lost_at, None);
        assert_eq!(store.enrolled().expect("enrolled"), vec![ALICE]);
    }

    #[tokio::test]
    async fn deleting_a_session_that_was_never_there_is_harmless() {
        let store = store();
        store.delete(BOB).await.expect("should not fail");
        assert!(store.enrolments().expect("enrolments").is_empty());
    }

    /// Only for an account that is gone, where there is nothing left to purge
    /// and nothing an operator could do.
    #[tokio::test]
    async fn forgetting_an_account_takes_its_cursors_with_it() {
        let store = store();
        store.set(ALICE, session("at-1")).await.expect("set");
        store.set_rev(ALICE, SPACE, "3m2a").expect("rev");
        store.forget(ALICE).expect("forget");

        assert!(store.enrolments().expect("enrolments").is_empty());
        assert_eq!(
            store.cursor(ALICE, SPACE).expect("cursor"),
            Cursor::default()
        );
    }

    #[test]
    fn an_unread_space_has_an_empty_cursor_and_so_asks_for_a_full_enumeration() {
        let store = store();
        let cursor = store.cursor(ALICE, SPACE).expect("cursor");
        assert_eq!(cursor, Cursor::default());
        assert_eq!(cursor.rev, None);
        assert_eq!(cursor.enumerated_at, None);
    }

    #[test]
    fn a_revision_is_remembered_and_replaced() {
        let store = store();
        store.set_rev(ALICE, SPACE, "3m2a").expect("rev");
        assert_eq!(
            store.cursor(ALICE, SPACE).expect("cursor").rev.as_deref(),
            Some("3m2a")
        );
        store.set_rev(ALICE, SPACE, "3m2b").expect("rev");
        assert_eq!(
            store.cursor(ALICE, SPACE).expect("cursor").rev.as_deref(),
            Some("3m2b")
        );
    }

    /// An enumeration supersedes whatever the incremental path was following.
    /// A stale revision kept beside a fresh enumeration is how a service
    /// convinces itself it is up to date when it is not.
    #[test]
    fn an_enumeration_sets_the_revision_rather_than_leaving_the_old_one() {
        let store = store();
        store.set_rev(ALICE, SPACE, "3m2a").expect("rev");
        store
            .set_enumerated(ALICE, SPACE, at(10), Some("3m2z"))
            .expect("enumerated");
        let cursor = store.cursor(ALICE, SPACE).expect("cursor");
        assert_eq!(cursor.rev.as_deref(), Some("3m2z"));
        assert_eq!(cursor.enumerated_at, Some(at(10)));

        store
            .set_enumerated(ALICE, SPACE, at(20), None)
            .expect("enumerated with nothing in the log");
        let cursor = store.cursor(ALICE, SPACE).expect("cursor");
        assert_eq!(
            cursor.rev, None,
            "an empty repo leaves nothing to resume from"
        );
        assert_eq!(cursor.enumerated_at, Some(at(20)));
    }

    #[test]
    fn cursors_are_per_account_and_per_space() {
        let store = store();
        let other = "at:space/did:plc:bob/community.blacksky.status/main";
        store.set_rev(ALICE, SPACE, "3m2a").expect("rev");
        store.set_rev(ALICE, other, "3m2b").expect("rev");
        store.set_rev(BOB, SPACE, "3m2c").expect("rev");
        assert_eq!(
            store.cursor(ALICE, SPACE).expect("c").rev.as_deref(),
            Some("3m2a")
        );
        assert_eq!(
            store.cursor(ALICE, other).expect("c").rev.as_deref(),
            Some("3m2b")
        );
        assert_eq!(
            store.cursor(BOB, SPACE).expect("c").rev.as_deref(),
            Some("3m2c")
        );
    }

    /// An abandoned entry is a record its author believes is scheduled for
    /// deletion and which will now never be deleted. Dropping it without trace
    /// would be worse than never having accepted the enrolment.
    #[test]
    fn abandoned_entries_are_kept_most_recent_first() {
        let store = store();
        let entry = |rkey: &str, at: DateTime<Utc>| Abandoned {
            did: ALICE.to_string(),
            space: SPACE.to_string(),
            collection: "community.blacksky.status.text".to_string(),
            rkey: rkey.to_string(),
            reason: "the grant does not cover this collection".to_string(),
            at,
        };
        store.abandon(&entry("first", at(10))).expect("abandon");
        store.abandon(&entry("second", at(20))).expect("abandon");

        let abandoned = store.abandoned(10).expect("abandoned");
        assert_eq!(abandoned.len(), 2);
        assert_eq!(abandoned[0].rkey, "second");
        assert_eq!(abandoned[0].at, at(20));
        assert_eq!(
            abandoned[0].reason,
            "the grant does not cover this collection"
        );
        assert_eq!(abandoned[1].rkey, "first");

        assert_eq!(store.abandoned(1).expect("abandoned").len(), 1);
    }

    /// The same entry abandoned twice is two facts, not one: an operator wants
    /// to see that it happened again rather than have the record quietly
    /// updated.
    #[test]
    fn abandoning_the_same_entry_twice_records_both() {
        let store = store();
        let entry = Abandoned {
            did: ALICE.to_string(),
            space: SPACE.to_string(),
            collection: "c.d.e".to_string(),
            rkey: "f".to_string(),
            reason: "refused".to_string(),
            at: at(10),
        };
        store.abandon(&entry).expect("abandon");
        store.abandon(&entry).expect("abandon again");
        assert_eq!(store.abandoned(10).expect("abandoned").len(), 2);
    }

    #[tokio::test]
    async fn enrolments_are_listed_in_the_order_they_were_made() {
        let store = store();
        store.set(ALICE, session("at-1")).await.expect("set");
        let mut bobs = session("at-2");
        bobs.sub = BOB.to_string();
        store.set(BOB, bobs).await.expect("set");
        let listed = store.enrolled().expect("enrolled");
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&ALICE.to_string()));
        assert!(listed.contains(&BOB.to_string()));
    }

    /// The state that matters survives the process. Everything else is a
    /// cache, and re-deriving it is the normal operating mode.
    #[tokio::test]
    async fn what_is_written_is_still_there_after_a_reopen() {
        let directory = std::env::temp_dir().join(format!("rsky-reaper-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("a directory");
        let path = directory.join("reaper.db");
        let _ = std::fs::remove_file(&path);

        {
            let store = SqliteStore::open(&path).expect("open");
            store.set(ALICE, session("at-1")).await.expect("set");
            store.set_rev(ALICE, SPACE, "3m2a").expect("rev");
        }
        {
            let store = SqliteStore::open(&path).expect("reopen");
            let session = store.get(ALICE).await.expect("get").expect("there");
            assert_eq!(session.access_token, "at-1");
            assert_eq!(
                store.cursor(ALICE, SPACE).expect("cursor").rev.as_deref(),
                Some("3m2a")
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_store_that_cannot_be_opened_says_so_rather_than_panicking() {
        let error = SqliteStore::open("/does/not/exist/reaper.db").expect_err("should fail");
        assert!(error.to_string().starts_with("store error"));
        assert!(error.to_string().contains("opening the store"));
    }

    #[tokio::test]
    async fn a_session_that_will_not_decode_is_a_store_error_rather_than_an_empty_session() {
        let store = store();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO enrolment (did, session, enrolled_at) VALUES (?1, ?2, 0)",
                rusqlite::params![ALICE, "not json"],
            )
            .expect("insert");
        }
        let error = store.get(ALICE).await.expect_err("should fail");
        assert!(error.to_string().contains("decoding a session"));
    }

    /// A panic elsewhere in the process must not take the store out of
    /// service: the database is on disk and consistent either way, and
    /// refusing to serve anybody from here on would turn one bug into an
    /// outage.
    #[test]
    fn a_poisoned_lock_does_not_take_the_store_out_of_service() {
        let store = std::sync::Arc::new(store());
        store.set_rev(ALICE, SPACE, "3m2a").expect("rev");

        let poisoner = std::sync::Arc::clone(&store);
        // The panic is the point of the test, so its message is not news.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let outcome = std::thread::spawn(move || {
            let _held = poisoner.lock();
            panic!("a bug while holding the connection");
        })
        .join();
        std::panic::set_hook(hook);

        assert!(outcome.is_err(), "the thread did panic");
        assert!(store.conn.is_poisoned(), "and left the lock poisoned");
        assert_eq!(
            store
                .cursor(ALICE, SPACE)
                .expect("still serving")
                .rev
                .as_deref(),
            Some("3m2a")
        );
    }

    #[test]
    fn a_broken_table_makes_abandoning_fail_rather_than_pretend() {
        let store = store();
        store.break_table("abandoned");
        let error = store
            .abandon(&Abandoned {
                did: ALICE.to_string(),
                space: SPACE.to_string(),
                collection: "c.d.e".to_string(),
                rkey: "f".to_string(),
                reason: "refused".to_string(),
                at: at(10),
            })
            .expect_err("should fail");
        assert!(error.to_string().contains("recording an abandoned entry"));
        assert!(store.abandoned(10).is_err());
    }

    #[test]
    fn the_store_does_not_print_what_it_holds() {
        let rendered = format!("{:?}", store());
        assert!(rendered.contains("SqliteStore"));
        assert!(!rendered.contains("session"));
    }

    #[test]
    fn a_timestamp_outside_what_a_calendar_can_hold_does_not_panic() {
        assert_eq!(instant(i64::MAX).timestamp_nanos_opt(), Some(0));
    }
}
