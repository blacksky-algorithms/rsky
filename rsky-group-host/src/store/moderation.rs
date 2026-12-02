//! Bans, reports, moderation subjects, labels, labeler policies, and the
//! moderation event log.

use super::membership::paginate;
use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use rsky_lexicon::org::atgrp::moderation::{LabelValueDefinition, STATUS_OPEN};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[Migration {
    name: "moderation/0001_bans_subjects_reports_events_labels",
    sql: "
        CREATE TABLE group_bans (
            group_did TEXT NOT NULL,
            subject_did TEXT NOT NULL,
            reason TEXT,
            banned_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            PRIMARY KEY (group_did, subject_did)
        );

        CREATE TABLE mod_subjects (
            group_did TEXT NOT NULL,
            subject_key TEXT NOT NULL,
            subject_type TEXT NOT NULL,
            status TEXT NOT NULL,
            takedown INTEGER NOT NULL DEFAULT 0,
            appealed INTEGER NOT NULL DEFAULT 0,
            report_count INTEGER NOT NULL DEFAULT 0,
            last_event_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, subject_key)
        );
        CREATE INDEX mod_subjects_queue_idx
            ON mod_subjects (group_did, status, last_event_at, subject_key);

        CREATE TABLE mod_reports (
            id TEXT PRIMARY KEY,
            group_did TEXT NOT NULL,
            subject_key TEXT NOT NULL,
            reporter_did TEXT NOT NULL,
            reason_type TEXT NOT NULL,
            reason TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX mod_reports_subject_idx ON mod_reports (group_did, subject_key);

        CREATE TABLE mod_events (
            id TEXT PRIMARY KEY,
            group_did TEXT NOT NULL,
            subject_key TEXT NOT NULL,
            actor_did TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            cid TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX mod_events_subject_idx ON mod_events (group_did, subject_key);

        CREATE TABLE mod_labels (
            id TEXT PRIMARY KEY,
            group_did TEXT NOT NULL,
            subject_key TEXT NOT NULL,
            val TEXT NOT NULL,
            neg INTEGER NOT NULL DEFAULT 0,
            applied_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX mod_labels_subject_idx ON mod_labels (group_did, subject_key);

        CREATE TABLE label_definitions (
            group_did TEXT NOT NULL,
            identifier TEXT NOT NULL,
            definition_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, identifier)
        );

        CREATE TABLE labeler_policies (
            group_did TEXT NOT NULL,
            labeler_did TEXT NOT NULL,
            allowed_vals_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, labeler_did)
        );
    ",
}];

pub const SUBJECT_ACCOUNT: &str = "account";
pub const SUBJECT_RECORD: &str = "record";

/// Whether `subject` names an account or a record; `None` for neither.
pub fn subject_type(subject: &str) -> Option<&'static str> {
    if subject.starts_with("did:") {
        Some(SUBJECT_ACCOUNT)
    } else if subject.starts_with("at://") {
        Some(SUBJECT_RECORD)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub group_did: String,
    pub actor_did: String,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub id: String,
    pub group_did: String,
    pub reporter_did: String,
    /// A DID or an `at://` URI.
    pub subject: String,
    pub reason_type: String,
    pub reason: Option<String>,
    pub created_at: String,
}

/// One entry in the audit log. `event_type` is the host's own kind;
/// `detail` is the event as the `org.atgrp.defs#moderationEvent` union
/// carries it, or null for one the union has no member for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModerationEvent {
    pub id: String,
    pub group_did: String,
    pub subject: String,
    pub actor_did: String,
    pub event_type: String,
    pub detail: serde_json::Value,
    pub cid: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSubject {
    pub group_did: String,
    pub subject: String,
    pub subject_type: String,
    pub status: String,
    pub takedown: bool,
    pub appealed: bool,
    pub report_count: u64,
    pub last_event_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub id: String,
    pub group_did: String,
    pub subject: String,
    pub val: String,
    pub neg: bool,
    pub applied_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelDefinition {
    pub group_did: String,
    pub definition: LabelValueDefinition,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelerPolicy {
    pub group_did: String,
    pub labeler_did: String,
    pub allowed_vals: Vec<String>,
    pub created_at: String,
}

/// Where a page of the queue starts: after the subject last changed at
/// `.0` and keyed `.1`.
pub type QueueCursor = (String, String);

#[async_trait]
pub trait ModerationStore: Send + Sync {
    async fn get_ban(&self, group_did: &str, actor_did: &str) -> Result<Option<Ban>>;
    async fn put_ban(&self, ban: Ban) -> Result<()>;
    async fn remove_ban(&self, group_did: &str, actor_did: &str) -> Result<bool>;
    async fn list_bans(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Ban>>;

    /// Records the report and opens (or reopens) its subject.
    async fn create_report(&self, report: Report) -> Result<()>;
    async fn list_reports(
        &self,
        group_did: &str,
        subject: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Report>>;

    async fn append_event(&self, event: ModerationEvent) -> Result<()>;
    /// Stores `ban`, if any, and `event` together, or neither.
    async fn record_revocation(&self, ban: Option<Ban>, event: ModerationEvent) -> Result<()>;
    /// Events about `subject`, oldest first, only those of version `cid`
    /// when given; the cursor is the last event's id.
    async fn subject_history(
        &self,
        group_did: &str,
        subject: &str,
        cid: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<ModerationEvent>>;

    async fn get_subject(&self, group_did: &str, subject: &str) -> Result<Option<ModSubject>>;
    /// The subject, created open with no reports if it was not yet known.
    async fn ensure_subject(&self, group_did: &str, subject: &str) -> Result<ModSubject>;
    /// Stores `subject`'s status, takedown, appeal, and last event time.
    async fn update_subject(&self, subject: ModSubject) -> Result<()>;
    /// Subjects of `status`, the latest changed first.
    async fn list_subjects(
        &self,
        group_did: &str,
        status: &str,
        before: Option<QueueCursor>,
        limit: usize,
    ) -> Result<Vec<ModSubject>>;

    async fn apply_label(&self, label: Label) -> Result<()>;
    async fn list_labels(&self, group_did: &str, subject: &str) -> Result<Vec<Label>>;

    async fn put_label_definition(&self, definition: LabelDefinition) -> Result<()>;
    async fn get_label_definition(
        &self,
        group_did: &str,
        identifier: &str,
    ) -> Result<Option<LabelDefinition>>;
    async fn delete_label_definition(&self, group_did: &str, identifier: &str) -> Result<bool>;
    async fn list_label_definitions(&self, group_did: &str) -> Result<Vec<LabelDefinition>>;

    async fn put_labeler_policy(&self, policy: LabelerPolicy) -> Result<()>;
    async fn get_labeler_policy(
        &self,
        group_did: &str,
        labeler_did: &str,
    ) -> Result<Option<LabelerPolicy>>;
    async fn delete_labeler_policy(&self, group_did: &str, labeler_did: &str) -> Result<bool>;
}

pub struct SqliteModerationStore {
    db: SqliteDb,
}

impl SqliteModerationStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| GroupHostError::Storage(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(s: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn owned(s: &str) -> String {
    s.to_string()
}

fn known_type(subject: &str) -> Result<&'static str> {
    subject_type(subject)
        .ok_or_else(|| GroupHostError::BadRequest(format!("not a DID or at:// URI: {subject}")))
}

const BAN_COLS: &str = "group_did, subject_did, reason, banned_by, created_at, expires_at";

fn ban_row(r: &Row) -> rusqlite::Result<Ban> {
    Ok(Ban {
        group_did: r.get(0)?,
        actor_did: r.get(1)?,
        reason: r.get(2)?,
        created_by: r.get(3)?,
        created_at: r.get(4)?,
        expires_at: r.get(5)?,
    })
}

fn report_row(r: &Row) -> rusqlite::Result<Report> {
    Ok(Report {
        id: r.get(0)?,
        group_did: r.get(1)?,
        subject: r.get(2)?,
        reporter_did: r.get(3)?,
        reason_type: r.get(4)?,
        reason: r.get(5)?,
        created_at: r.get(6)?,
    })
}

fn event_row(r: &Row) -> rusqlite::Result<ModerationEvent> {
    Ok(ModerationEvent {
        id: r.get(0)?,
        group_did: r.get(1)?,
        subject: r.get(2)?,
        actor_did: r.get(3)?,
        event_type: r.get(4)?,
        detail: from_json(&r.get::<_, String>(5)?)?,
        cid: r.get(6)?,
        created_at: r.get(7)?,
    })
}

const SUBJECT_COLS: &str = "group_did, subject_key, subject_type, status, takedown, appealed, \
                            report_count, last_event_at, created_at";

fn subject_row(r: &Row) -> rusqlite::Result<ModSubject> {
    Ok(ModSubject {
        group_did: r.get(0)?,
        subject: r.get(1)?,
        subject_type: r.get(2)?,
        status: r.get(3)?,
        takedown: r.get(4)?,
        appealed: r.get(5)?,
        report_count: r.get::<_, i64>(6)? as u64,
        last_event_at: r.get(7)?,
        created_at: r.get(8)?,
    })
}

fn label_row(r: &Row) -> rusqlite::Result<Label> {
    Ok(Label {
        id: r.get(0)?,
        group_did: r.get(1)?,
        subject: r.get(2)?,
        val: r.get(3)?,
        neg: r.get(4)?,
        applied_by: r.get(5)?,
        created_at: r.get(6)?,
    })
}

fn definition_row(r: &Row) -> rusqlite::Result<LabelDefinition> {
    Ok(LabelDefinition {
        group_did: r.get(0)?,
        definition: from_json(&r.get::<_, String>(1)?)?,
        created_at: r.get(2)?,
    })
}

fn policy_row(r: &Row) -> rusqlite::Result<LabelerPolicy> {
    Ok(LabelerPolicy {
        group_did: r.get(0)?,
        labeler_did: r.get(1)?,
        allowed_vals: from_json(&r.get::<_, String>(2)?)?,
        created_at: r.get(3)?,
    })
}

fn insert_subject(c: &Connection, group: &str, subject: &str, kind: &str) -> Result<()> {
    c.execute(
        "INSERT INTO mod_subjects (group_did, subject_key, subject_type, status, last_event_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT (group_did, subject_key) DO NOTHING",
        params![group, subject, kind, STATUS_OPEN, rsky_common::now()],
    )?;
    Ok(())
}

fn insert_ban(c: &Connection, ban: &Ban) -> Result<()> {
    c.execute(
        "INSERT INTO group_bans (group_did, subject_did, reason, banned_by, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (group_did, subject_did) DO UPDATE SET
             reason = excluded.reason, banned_by = excluded.banned_by,
             created_at = excluded.created_at, expires_at = excluded.expires_at",
        params![
            ban.group_did,
            ban.actor_did,
            ban.reason,
            ban.created_by,
            ban.created_at,
            ban.expires_at
        ],
    )?;
    Ok(())
}

fn insert_event(c: &Connection, event: &ModerationEvent) -> Result<()> {
    c.execute(
        "INSERT INTO mod_events (id, group_did, subject_key, actor_did, event_type, detail_json, cid, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.id,
            event.group_did,
            event.subject,
            event.actor_did,
            event.event_type,
            to_json(&event.detail)?,
            event.cid,
            event.created_at
        ],
    )?;
    Ok(())
}

#[async_trait]
impl ModerationStore for SqliteModerationStore {
    async fn get_ban(&self, group_did: &str, actor_did: &str) -> Result<Option<Ban>> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {BAN_COLS} FROM group_bans WHERE group_did = ?1 AND subject_did = ?2"
                );
                Ok(c.query_row(&sql, params![g, a], ban_row).optional()?)
            })
            .await
    }

    async fn put_ban(&self, ban: Ban) -> Result<()> {
        self.db.with_conn(move |c| insert_ban(c, &ban)).await
    }

    async fn remove_ban(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_bans WHERE group_did = ?1 AND subject_did = ?2",
                    params![g, a],
                )? > 0)
            })
            .await
    }

    async fn list_bans(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Ban>> {
        let (g, cur) = (owned(group_did), cursor.unwrap_or_default().to_string());
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {BAN_COLS} FROM group_bans WHERE group_did = ?1 AND subject_did > ?2
                     ORDER BY subject_did LIMIT ?3"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(params![g, cur, (limit + 1) as i64], ban_row)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |b| b.actor_did.clone()))
            })
            .await
    }

    async fn create_report(&self, report: Report) -> Result<()> {
        let kind = known_type(&report.subject)?;
        self.db
            .with_conn(move |c| {
                let tx = c.transaction()?;
                insert_subject(&tx, &report.group_did, &report.subject, kind)?;
                tx.execute(
                    "INSERT INTO mod_reports (id, group_did, subject_key, reporter_did, reason_type, reason, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![report.id, report.group_did, report.subject, report.reporter_did,
                            report.reason_type, report.reason, report.created_at],
                )?;
                tx.execute(
                    "UPDATE mod_subjects SET report_count = report_count + 1, status = ?3, last_event_at = ?4
                     WHERE group_did = ?1 AND subject_key = ?2",
                    params![report.group_did, report.subject, STATUS_OPEN, report.created_at],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn list_reports(
        &self,
        group_did: &str,
        subject: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Report>> {
        let (g, s, cur) = (owned(group_did), subject.map(owned), cursor.map(owned));
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, group_did, subject_key, reporter_did, reason_type, reason, created_at
                     FROM mod_reports WHERE group_did = ?1 AND (?2 IS NULL OR subject_key = ?2)
                       AND (?3 IS NULL OR rowid > (SELECT rowid FROM mod_reports WHERE id = ?3))
                     ORDER BY rowid LIMIT ?4",
                )?;
                let rows = stmt.query_map(params![g, s, cur, (limit + 1) as i64], report_row)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |r| r.id.clone()))
            })
            .await
    }

    async fn append_event(&self, event: ModerationEvent) -> Result<()> {
        self.db.with_conn(move |c| insert_event(c, &event)).await
    }

    async fn record_revocation(&self, ban: Option<Ban>, event: ModerationEvent) -> Result<()> {
        self.db
            .with_conn(move |c| {
                let tx = c.transaction()?;
                if let Some(ban) = &ban {
                    insert_ban(&tx, ban)?;
                }
                insert_event(&tx, &event)?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn subject_history(
        &self,
        group_did: &str,
        subject: &str,
        cid: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<ModerationEvent>> {
        let (g, s, cid, cur) = (
            owned(group_did),
            owned(subject),
            cid.map(owned),
            cursor.map(owned),
        );
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, group_did, subject_key, actor_did, event_type, detail_json, cid, created_at
                     FROM mod_events WHERE group_did = ?1 AND subject_key = ?2
                       AND (?3 IS NULL OR cid = ?3)
                       AND (?4 IS NULL OR rowid > (SELECT rowid FROM mod_events WHERE id = ?4))
                     ORDER BY rowid LIMIT ?5",
                )?;
                let rows =
                    stmt.query_map(params![g, s, cid, cur, (limit + 1) as i64], event_row)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |e| e.id.clone()))
            })
            .await
    }

    async fn get_subject(&self, group_did: &str, subject: &str) -> Result<Option<ModSubject>> {
        let (g, s) = (owned(group_did), owned(subject));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {SUBJECT_COLS} FROM mod_subjects WHERE group_did = ?1 AND subject_key = ?2"
                );
                Ok(c.query_row(&sql, params![g, s], subject_row).optional()?)
            })
            .await
    }

    async fn ensure_subject(&self, group_did: &str, subject: &str) -> Result<ModSubject> {
        let kind = known_type(subject)?;
        let (g, s) = (owned(group_did), owned(subject));
        self.db
            .with_conn(move |c| {
                insert_subject(c, &g, &s, kind)?;
                let sql = format!(
                    "SELECT {SUBJECT_COLS} FROM mod_subjects WHERE group_did = ?1 AND subject_key = ?2"
                );
                Ok(c.query_row(&sql, params![g, s], subject_row)?)
            })
            .await
    }

    async fn update_subject(&self, subject: ModSubject) -> Result<()> {
        self.db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE mod_subjects SET status = ?3, takedown = ?4, appealed = ?5, last_event_at = ?6
                     WHERE group_did = ?1 AND subject_key = ?2",
                    params![subject.group_did, subject.subject, subject.status,
                            subject.takedown, subject.appealed, subject.last_event_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn list_subjects(
        &self,
        group_did: &str,
        status: &str,
        before: Option<QueueCursor>,
        limit: usize,
    ) -> Result<Vec<ModSubject>> {
        let (g, st) = (owned(group_did), owned(status));
        let (at, key) = before.unzip();
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {SUBJECT_COLS} FROM mod_subjects
                     WHERE group_did = ?1 AND status = ?2
                       AND (?3 IS NULL OR last_event_at < ?3 OR (last_event_at = ?3 AND subject_key < ?4))
                     ORDER BY last_event_at DESC, subject_key DESC LIMIT ?5"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(params![g, st, at, key, limit as i64], subject_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn apply_label(&self, label: Label) -> Result<()> {
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO mod_labels (id, group_did, subject_key, val, neg, applied_by, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![label.id, label.group_did, label.subject, label.val, label.neg,
                            label.applied_by, label.created_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn list_labels(&self, group_did: &str, subject: &str) -> Result<Vec<Label>> {
        let (g, s) = (owned(group_did), owned(subject));
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, group_did, subject_key, val, neg, applied_by, created_at
                     FROM mod_labels WHERE group_did = ?1 AND subject_key = ?2 ORDER BY rowid",
                )?;
                let rows = stmt.query_map(params![g, s], label_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn put_label_definition(&self, definition: LabelDefinition) -> Result<()> {
        let json = to_json(&definition.definition)?;
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO label_definitions (group_did, identifier, definition_json, created_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (group_did, identifier) DO UPDATE SET definition_json = excluded.definition_json",
                    params![definition.group_did, definition.definition.identifier, json, definition.created_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn get_label_definition(
        &self,
        group_did: &str,
        identifier: &str,
    ) -> Result<Option<LabelDefinition>> {
        let (g, i) = (owned(group_did), owned(identifier));
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT group_did, definition_json, created_at FROM label_definitions
                     WHERE group_did = ?1 AND identifier = ?2",
                    params![g, i],
                    definition_row,
                )
                .optional()?)
            })
            .await
    }

    async fn delete_label_definition(&self, group_did: &str, identifier: &str) -> Result<bool> {
        let (g, i) = (owned(group_did), owned(identifier));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM label_definitions WHERE group_did = ?1 AND identifier = ?2",
                    params![g, i],
                )? > 0)
            })
            .await
    }

    async fn list_label_definitions(&self, group_did: &str) -> Result<Vec<LabelDefinition>> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, definition_json, created_at FROM label_definitions
                     WHERE group_did = ?1 ORDER BY identifier",
                )?;
                let rows = stmt.query_map([g], definition_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn put_labeler_policy(&self, policy: LabelerPolicy) -> Result<()> {
        let vals = to_json(&policy.allowed_vals)?;
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO labeler_policies (group_did, labeler_did, allowed_vals_json, created_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (group_did, labeler_did) DO UPDATE SET allowed_vals_json = excluded.allowed_vals_json",
                    params![policy.group_did, policy.labeler_did, vals, policy.created_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn get_labeler_policy(
        &self,
        group_did: &str,
        labeler_did: &str,
    ) -> Result<Option<LabelerPolicy>> {
        let (g, l) = (owned(group_did), owned(labeler_did));
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT group_did, labeler_did, allowed_vals_json, created_at FROM labeler_policies
                     WHERE group_did = ?1 AND labeler_did = ?2",
                    params![g, l],
                    policy_row,
                )
                .optional()?)
            })
            .await
    }

    async fn delete_labeler_policy(&self, group_did: &str, labeler_did: &str) -> Result<bool> {
        let (g, l) = (owned(group_did), owned(labeler_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM labeler_policies WHERE group_did = ?1 AND labeler_did = ?2",
                    params![g, l],
                )? > 0)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_lexicon::org::atgrp::moderation::{LabelLocale, STATUS_RESOLVED};
    use serde_json::json;

    const G: &str = "did:plc:group";

    fn store() -> SqliteModerationStore {
        SqliteModerationStore::new(SqliteDb::open_in_memory().unwrap())
    }

    fn report(id: &str, subject: &str) -> Report {
        Report {
            id: id.into(),
            group_did: G.into(),
            reporter_did: "did:plc:r".into(),
            subject: subject.into(),
            reason_type: "spam".into(),
            reason: None,
            created_at: rsky_common::now(),
        }
    }

    fn event(id: &str, cid: Option<&str>) -> ModerationEvent {
        ModerationEvent {
            id: id.into(),
            group_did: G.into(),
            subject: "did:plc:s".into(),
            actor_did: "did:plc:m".into(),
            event_type: "x".into(),
            detail: json!({"n": id}),
            cid: cid.map(String::from),
            created_at: rsky_common::now(),
        }
    }

    fn ban(did: &str) -> Ban {
        Ban {
            group_did: G.into(),
            actor_did: did.into(),
            reason: Some("spam".into()),
            created_by: "did:plc:m".into(),
            created_at: rsky_common::now(),
            expires_at: None,
        }
    }

    #[test]
    fn subject_types() {
        assert_eq!(subject_type("did:plc:a"), Some(SUBJECT_ACCOUNT));
        assert_eq!(subject_type("at://did:plc:a/c/r"), Some(SUBJECT_RECORD));
        assert_eq!(subject_type("https://x"), None);
    }

    #[tokio::test]
    async fn bans_round_trip_and_page() {
        let s = store();
        for did in ["did:plc:a", "did:plc:b", "did:plc:c"] {
            s.put_ban(ban(did)).await.unwrap();
        }
        assert_eq!(
            s.get_ban(G, "did:plc:a")
                .await
                .unwrap()
                .unwrap()
                .reason
                .as_deref(),
            Some("spam")
        );
        let page = s.list_bans(G, None, 2).await.unwrap();
        assert_eq!(page.cursor.as_deref(), Some("did:plc:b"));
        assert_eq!(
            s.list_bans(G, page.cursor.as_deref(), 2)
                .await
                .unwrap()
                .items
                .len(),
            1
        );
        assert!(s.remove_ban(G, "did:plc:a").await.unwrap());
        assert!(!s.remove_ban(G, "did:plc:a").await.unwrap());
    }

    #[tokio::test]
    async fn revocations_record_ban_and_event_together_or_not_at_all() {
        let s = store();
        s.record_revocation(Some(ban("did:plc:s")), event("e1", None))
            .await
            .unwrap();
        assert!(s.get_ban(G, "did:plc:s").await.unwrap().is_some());
        let dup = s
            .record_revocation(Some(ban("did:plc:t")), event("e1", None))
            .await;
        assert!(dup.is_err());
        assert!(s.get_ban(G, "did:plc:t").await.unwrap().is_none());
        s.record_revocation(None, event("e2", None)).await.unwrap();
        assert_eq!(
            s.subject_history(G, "did:plc:s", None, None, 10)
                .await
                .unwrap()
                .items
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn reports_open_subjects_and_count() {
        let s = store();
        s.create_report(report("r1", "did:plc:s")).await.unwrap();
        let mut subj = s.get_subject(G, "did:plc:s").await.unwrap().unwrap();
        subj.status = STATUS_RESOLVED.into();
        s.update_subject(subj).await.unwrap();
        s.create_report(report("r2", "did:plc:s")).await.unwrap();
        let subj = s.get_subject(G, "did:plc:s").await.unwrap().unwrap();
        assert_eq!((subj.report_count, subj.status.as_str()), (2, STATUS_OPEN));
        assert!(matches!(
            s.create_report(report("r4", "nope")).await,
            Err(GroupHostError::BadRequest(_))
        ));
        let all = s.list_reports(G, None, None, 1).await.unwrap();
        assert_eq!(all.cursor.as_deref(), Some("r1"));
        assert_eq!(
            s.list_reports(G, Some("did:plc:s"), all.cursor.as_deref(), 5)
                .await
                .unwrap()
                .items[0]
                .id,
            "r2"
        );
    }

    #[tokio::test]
    async fn queue_is_latest_changed_first() {
        let s = store();
        for (i, did) in ["did:plc:a", "did:plc:b", "did:plc:c"].iter().enumerate() {
            let mut subj = s.ensure_subject(G, did).await.unwrap();
            subj.last_event_at = format!("2026-01-0{}T00:00:00.000Z", i + 1);
            s.update_subject(subj).await.unwrap();
        }
        assert_eq!(
            s.ensure_subject(G, "did:plc:a").await.unwrap().report_count,
            0
        );
        let first = s.list_subjects(G, STATUS_OPEN, None, 2).await.unwrap();
        assert_eq!(
            first.iter().map(|x| x.subject.as_str()).collect::<Vec<_>>(),
            ["did:plc:c", "did:plc:b"]
        );
        let last = first.last().unwrap();
        let rest = s
            .list_subjects(
                G,
                STATUS_OPEN,
                Some((last.last_event_at.clone(), last.subject.clone())),
                2,
            )
            .await
            .unwrap();
        assert_eq!(rest[0].subject, "did:plc:a");
        assert!(s
            .list_subjects(G, STATUS_RESOLVED, None, 2)
            .await
            .unwrap()
            .is_empty());
        assert!(s.ensure_subject(G, "bad").await.is_err());
    }

    #[tokio::test]
    async fn history_is_oldest_first_and_filters_by_cid() {
        let s = store();
        s.append_event(event("e1", Some("bafyone"))).await.unwrap();
        s.append_event(event("e2", None)).await.unwrap();
        s.append_event(event("e3", Some("bafyone"))).await.unwrap();
        let page = s
            .subject_history(G, "did:plc:s", None, None, 2)
            .await
            .unwrap();
        assert_eq!(
            page.items.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            ["e1", "e2"]
        );
        let rest = s
            .subject_history(G, "did:plc:s", None, page.cursor.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(rest.items[0].id, "e3");
        let one = s
            .subject_history(G, "did:plc:s", Some("bafyone"), None, 5)
            .await
            .unwrap();
        assert_eq!(one.items.len(), 2);
    }

    #[tokio::test]
    async fn labels_definitions_and_policies() {
        let s = store();
        s.apply_label(Label {
            id: "l1".into(),
            group_did: G.into(),
            subject: "did:plc:s".into(),
            val: "spam".into(),
            neg: false,
            applied_by: G.into(),
            created_at: rsky_common::now(),
        })
        .await
        .unwrap();
        assert_eq!(s.list_labels(G, "did:plc:s").await.unwrap().len(), 1);
        let def = LabelDefinition {
            group_did: G.into(),
            definition: LabelValueDefinition {
                identifier: "spoiler".into(),
                severity: "inform".into(),
                blurs: "content".into(),
                default_setting: None,
                adult_only: None,
                locales: vec![LabelLocale {
                    lang: "en".into(),
                    name: "Spoiler".into(),
                    description: "d".into(),
                }],
            },
            created_at: rsky_common::now(),
        };
        s.put_label_definition(def.clone()).await.unwrap();
        s.put_label_definition(def.clone()).await.unwrap();
        assert_eq!(
            s.get_label_definition(G, "spoiler").await.unwrap(),
            Some(def.clone())
        );
        assert_eq!(s.list_label_definitions(G).await.unwrap(), vec![def]);
        assert!(s.delete_label_definition(G, "spoiler").await.unwrap());
        assert!(!s.delete_label_definition(G, "spoiler").await.unwrap());
        let policy = LabelerPolicy {
            group_did: G.into(),
            labeler_did: "did:plc:labeler".into(),
            allowed_vals: vec!["spam".into()],
            created_at: rsky_common::now(),
        };
        s.put_labeler_policy(policy.clone()).await.unwrap();
        assert_eq!(
            s.get_labeler_policy(G, "did:plc:labeler").await.unwrap(),
            Some(policy)
        );
        assert!(s.delete_labeler_policy(G, "did:plc:labeler").await.unwrap());
        assert!(!s.delete_labeler_policy(G, "did:plc:labeler").await.unwrap());
    }

    #[tokio::test]
    async fn corrupt_json_is_a_storage_error() {
        let s = store();
        s.append_event(event("e1", None)).await.unwrap();
        s.db()
            .lock()
            .unwrap()
            .execute("UPDATE mod_events SET detail_json = 'nope'", [])
            .unwrap();
        assert!(matches!(
            s.subject_history(G, "did:plc:s", None, None, 5).await,
            Err(GroupHostError::Storage(_))
        ));
    }
}
