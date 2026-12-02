//! Group accounts, their identities, domains, recovery keys, spaces, repos,
//! blobs, migration jobs, and audit log.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "lifecycle/0001_groups",
        sql: "CREATE TABLE groups (
            did TEXT PRIMARY KEY,
            handle TEXT NOT NULL UNIQUE,
            address TEXT UNIQUE,
            status TEXT NOT NULL,
            signing_key BLOB NOT NULL,
            kem_key BLOB,
            rotation_key BLOB,
            plc_op TEXT,
            rev TEXT,
            head_cid TEXT,
            created_by TEXT NOT NULL,
            moved_to TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deactivated_at TEXT,
            deleted_at TEXT
        );
        CREATE TABLE group_domains (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            domain TEXT NOT NULL UNIQUE,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE recovery_keys (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            did_key TEXT NOT NULL,
            label TEXT,
            added_by TEXT,
            created_at TEXT NOT NULL,
            UNIQUE (group_did, did_key)
        );
        CREATE TABLE group_spaces (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            space_type TEXT NOT NULL,
            skey TEXT NOT NULL,
            managing_app_did TEXT,
            policy_json TEXT NOT NULL DEFAULT '{}',
            rev TEXT,
            head_hash TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, space_type, skey)
        );",
    },
    Migration {
        name: "lifecycle/0002_repos",
        sql: "CREATE TABLE repo_records (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            space_key TEXT NOT NULL DEFAULT '',
            collection TEXT NOT NULL,
            rkey TEXT NOT NULL,
            cid TEXT NOT NULL,
            value_json TEXT NOT NULL,
            rev TEXT NOT NULL,
            indexed_at TEXT NOT NULL,
            PRIMARY KEY (group_did, space_key, collection, rkey)
        );
        CREATE TABLE repo_ops (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            space_key TEXT NOT NULL DEFAULT '',
            rev TEXT NOT NULL,
            collection TEXT NOT NULL,
            rkey TEXT NOT NULL,
            cid TEXT,
            prev TEXT
        );
        CREATE INDEX repo_ops_by_repo ON repo_ops (group_did, space_key, seq);
        CREATE TABLE repo_blocks (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            space_key TEXT NOT NULL DEFAULT '',
            cid TEXT NOT NULL,
            bytes BLOB NOT NULL,
            PRIMARY KEY (group_did, space_key, cid)
        );
        CREATE TABLE repo_blobs (
            group_did TEXT NOT NULL REFERENCES groups(did) ON DELETE CASCADE,
            space_key TEXT NOT NULL DEFAULT '',
            cid TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            bytes BLOB NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, space_key, cid)
        );",
    },
    Migration {
        name: "lifecycle/0003_jobs_and_audit",
        sql: "CREATE TABLE migration_jobs (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            group_did TEXT NOT NULL,
            actor_did TEXT,
            state TEXT NOT NULL,
            token TEXT,
            detail_json TEXT NOT NULL DEFAULT '{}',
            expires_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX migration_jobs_by_group ON migration_jobs (kind, group_did);
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_did TEXT NOT NULL,
            actor_did TEXT,
            action TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX audit_logs_by_group ON audit_logs (group_did, id);",
    },
];

/// The key under which a group's public repo is stored.
pub const PUBLIC_REPO: &str = "";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupStatus {
    Active,
    Deactivated,
    Takendown,
    Deleted,
}

impl GroupStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deactivated => "deactivated",
            Self::Takendown => "takendown",
            Self::Deleted => "deleted",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "deactivated" => Ok(Self::Deactivated),
            "takendown" => Ok(Self::Takendown),
            "deleted" => Ok(Self::Deleted),
            other => Err(GroupHostError::Storage(format!("unknown status {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    pub did: String,
    pub handle: String,
    pub status: GroupStatus,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGroup {
    pub did: String,
    pub handle: String,
    pub signing_key: Vec<u8>,
    pub created_by: String,
}

/// Everything the host keeps about a group beyond [`GroupRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDetail {
    pub record: GroupRecord,
    pub address: Option<String>,
    pub signing_key: Vec<u8>,
    pub kem_key: Option<Vec<u8>>,
    pub rotation_key: Option<Vec<u8>>,
    pub plc_op: Option<String>,
    pub rev: Option<String>,
    pub head_cid: Option<String>,
    pub created_by: String,
    pub moved_to: Option<String>,
    pub deactivated_at: Option<String>,
    pub deleted_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKey {
    pub group_did: String,
    pub key_did: String,
    pub added_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyDetail {
    pub key: RecoveryKey,
    pub label: Option<String>,
    pub added_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSpace {
    pub group_did: String,
    pub space_type: String,
    pub skey: String,
    pub created_at: String,
}

/// A space with its policy, managing app, and the head of the group's repo in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceDetail {
    pub space: GroupSpace,
    pub managing_app_did: Option<String>,
    pub policy_json: String,
    pub rev: Option<String>,
    pub head_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDomain {
    pub group_did: String,
    pub domain: String,
    pub verified: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub value_json: String,
    pub rev: String,
}

/// One record change in a commit: `value` absent deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordWrite {
    pub collection: String,
    pub rkey: String,
    pub value: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCommit {
    pub group_did: String,
    pub space_key: String,
    pub rev: String,
    /// The repo's revision this commit was built on; the commit is refused
    /// if the repo has moved since.
    pub prev_rev: Option<String>,
    /// The commit CID (public repo) or LtHash digest (space repo), hex or CID string.
    pub head: String,
    pub writes: Vec<RecordWrite>,
    /// Blocks making up the commit, replacing the repo's previous set.
    pub blocks: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoOpRow {
    pub seq: i64,
    pub rev: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
    pub prev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    pub cid: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationJob {
    pub id: String,
    pub kind: String,
    pub group_did: String,
    pub actor_did: Option<String>,
    pub state: String,
    pub token: Option<String>,
    pub detail_json: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub group_did: String,
    pub actor_did: Option<String>,
    pub action: String,
    pub detail_json: String,
    pub created_at: String,
}

/// A group created whole: account, spaces, and founding records in one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupBootstrap {
    pub group: NewGroup,
    pub address: Option<String>,
    pub status: GroupStatus,
    pub kem_key: Option<Vec<u8>>,
    pub rotation_key: Option<Vec<u8>>,
    pub plc_op: Option<String>,
    pub spaces: Vec<SpaceDetail>,
    pub commits: Vec<RepoCommit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostCounts {
    pub groups: i64,
    pub deactivated: i64,
    pub spaces: i64,
    pub blob_bytes: i64,
}

#[async_trait]
pub trait LifecycleStore: Send + Sync {
    async fn create_group(&self, group: NewGroup) -> Result<GroupRecord>;
    async fn get_group(&self, did: &str) -> Result<Option<GroupRecord>>;
    async fn get_group_by_handle(&self, handle: &str) -> Result<Option<GroupRecord>>;
    async fn list_groups(&self, cursor: Option<&str>, limit: usize) -> Result<Page<GroupRecord>>;
    async fn set_status(&self, did: &str, status: GroupStatus) -> Result<()>;
    async fn update_handle(&self, did: &str, handle: &str) -> Result<()>;
    async fn signing_key(&self, did: &str) -> Result<Option<Vec<u8>>>;

    async fn list_recovery_keys(&self, group_did: &str) -> Result<Vec<RecoveryKey>>;
    async fn add_recovery_key(&self, group_did: &str, key_did: &str) -> Result<RecoveryKey>;
    async fn remove_recovery_key(&self, group_did: &str, key_did: &str) -> Result<bool>;

    async fn put_space(&self, space: GroupSpace) -> Result<()>;
    async fn get_space(
        &self,
        group_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Option<GroupSpace>>;
    async fn list_spaces(&self, group_did: &str) -> Result<Vec<GroupSpace>>;
    async fn delete_space(&self, group_did: &str, space_type: &str, skey: &str) -> Result<bool>;

    async fn bootstrap_group(&self, bootstrap: GroupBootstrap) -> Result<GroupRecord>;
    async fn get_group_detail(&self, did: &str) -> Result<Option<GroupDetail>>;
    async fn get_group_by_address(&self, address: &str) -> Result<Option<GroupRecord>>;
    async fn set_plc_op(&self, did: &str, plc_op: &str) -> Result<()>;
    async fn set_moved_to(&self, did: &str, moved_to: &str) -> Result<()>;
    /// Removes the group and everything kept for it.
    async fn purge_group(&self, did: &str) -> Result<bool>;
    async fn host_counts(&self) -> Result<HostCounts>;

    async fn put_domain(&self, group_did: &str, domain: &str, verified: bool) -> Result<()>;
    async fn delete_domains(&self, group_did: &str) -> Result<u64>;
    async fn list_domains(&self, group_did: &str) -> Result<Vec<GroupDomain>>;
    async fn get_domain(&self, domain: &str) -> Result<Option<GroupDomain>>;

    async fn add_recovery_key_detail(
        &self,
        group_did: &str,
        key_did: &str,
        label: Option<&str>,
        added_by: Option<&str>,
    ) -> Result<RecoveryKey>;
    async fn list_recovery_key_details(&self, group_did: &str) -> Result<Vec<RecoveryKeyDetail>>;

    async fn put_space_detail(&self, space: SpaceDetail) -> Result<()>;
    async fn get_space_detail(
        &self,
        group_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Option<SpaceDetail>>;
    async fn list_space_details(&self, group_did: &str) -> Result<Vec<SpaceDetail>>;

    /// Applies record writes and replaces the repo's head and blocks atomically.
    async fn apply_commit(&self, commit: RepoCommit) -> Result<()>;
    /// Makes a space and its repo's first commit in one transaction.
    async fn create_space_with_commit(&self, space: SpaceDetail, commit: RepoCommit) -> Result<()>;
    async fn get_record(
        &self,
        group_did: &str,
        space_key: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>>;
    async fn list_records(
        &self,
        group_did: &str,
        space_key: &str,
        collection: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
        reverse: bool,
    ) -> Result<Page<StoredRecord>>;
    async fn all_records(&self, group_did: &str, space_key: &str) -> Result<Vec<StoredRecord>>;
    async fn list_collections(&self, group_did: &str, space_key: &str) -> Result<Vec<String>>;
    async fn list_repo_ops(
        &self,
        group_did: &str,
        space_key: &str,
        since_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<RepoOpRow>>;
    async fn list_blocks(&self, group_did: &str, space_key: &str)
        -> Result<Vec<(String, Vec<u8>)>>;

    async fn put_blob(&self, group_did: &str, space_key: &str, blob: StoredBlob) -> Result<()>;
    async fn get_blob(
        &self,
        group_did: &str,
        space_key: &str,
        cid: &str,
    ) -> Result<Option<StoredBlob>>;
    async fn list_blobs(
        &self,
        group_did: &str,
        space_key: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>>;

    async fn put_job(&self, job: MigrationJob) -> Result<()>;
    /// Inserts the job unless one with its id exists; returns whether it did.
    async fn insert_job(&self, job: MigrationJob) -> Result<bool>;
    async fn get_job(&self, id: &str) -> Result<Option<MigrationJob>>;
    async fn find_job(&self, kind: &str, group_did: &str) -> Result<Option<MigrationJob>>;
    async fn delete_job(&self, id: &str) -> Result<bool>;

    async fn append_audit(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
        action: &str,
        detail: &serde_json::Value,
    ) -> Result<()>;
    async fn list_audit(&self, group_did: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>>;
}

pub struct SqliteLifecycleStore {
    db: SqliteDb,
}

impl SqliteLifecycleStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

const GROUP_COLUMNS: &str = "did, handle, status, created_at, updated_at, address, signing_key, \
     kem_key, rotation_key, plc_op, rev, head_cid, created_by, moved_to, deactivated_at, deleted_at";

fn group_record(row: &Row) -> rusqlite::Result<(GroupRecord, String)> {
    let status: String = row.get(2)?;
    Ok((
        GroupRecord {
            did: row.get(0)?,
            handle: row.get(1)?,
            status: GroupStatus::Active,
            created_at: row.get(3)?,
            updated_at: row.get(4)?,
        },
        status,
    ))
}

fn with_status((mut record, status): (GroupRecord, String)) -> Result<GroupRecord> {
    record.status = GroupStatus::parse(&status)?;
    Ok(record)
}

fn group_detail(row: &Row) -> rusqlite::Result<(GroupDetail, String)> {
    let (record, status) = group_record(row)?;
    Ok((
        GroupDetail {
            record,
            address: row.get(5)?,
            signing_key: row.get(6)?,
            kem_key: row.get(7)?,
            rotation_key: row.get(8)?,
            plc_op: row.get(9)?,
            rev: row.get(10)?,
            head_cid: row.get(11)?,
            created_by: row.get(12)?,
            moved_to: row.get(13)?,
            deactivated_at: row.get(14)?,
            deleted_at: row.get(15)?,
        },
        status,
    ))
}

fn query_group(conn: &Connection, clause: &str, value: &str) -> Result<Option<GroupRecord>> {
    let sql = format!("SELECT {GROUP_COLUMNS} FROM groups WHERE {clause} = ?1");
    conn.query_row(&sql, [value], group_record)
        .optional()?
        .map(with_status)
        .transpose()
}

fn insert_group(tx: &Transaction, b: &GroupBootstrap, now: &str) -> Result<()> {
    let handle = b.group.handle.to_lowercase();
    let address = b.address.as_deref().map(str::to_lowercase);
    let taken: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM groups WHERE did = ?1 OR handle = ?2 OR address = ?2 \
         OR (?3 IS NOT NULL AND (handle = ?3 OR address = ?3)))",
        params![b.group.did, handle, address],
        |r| r.get(0),
    )?;
    if taken {
        return Err(GroupHostError::HandleUnavailable(handle));
    }
    tx.execute(
        "INSERT INTO groups (did, handle, address, status, signing_key, kem_key, rotation_key, \
         plc_op, created_by, created_at, updated_at, deactivated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11)",
        params![
            b.group.did,
            handle,
            address,
            b.status.as_str(),
            b.group.signing_key,
            b.kem_key,
            b.rotation_key,
            b.plc_op,
            b.group.created_by,
            now,
            (b.status == GroupStatus::Deactivated).then_some(now),
        ],
    )?;
    Ok(())
}

fn upsert_space(conn: &Connection, s: &SpaceDetail) -> Result<()> {
    conn.execute(
        "INSERT INTO group_spaces (group_did, space_type, skey, managing_app_did, policy_json, \
         rev, head_hash, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT (group_did, space_type, skey) DO UPDATE SET \
         managing_app_did = excluded.managing_app_did, policy_json = excluded.policy_json, \
         rev = COALESCE(excluded.rev, group_spaces.rev), \
         head_hash = COALESCE(excluded.head_hash, group_spaces.head_hash)",
        params![
            s.space.group_did,
            s.space.space_type,
            s.space.skey,
            s.managing_app_did,
            s.policy_json,
            s.rev,
            s.head_hash,
            s.space.created_at,
        ],
    )?;
    Ok(())
}

fn space_detail(row: &Row) -> rusqlite::Result<SpaceDetail> {
    Ok(SpaceDetail {
        space: GroupSpace {
            group_did: row.get(0)?,
            space_type: row.get(1)?,
            skey: row.get(2)?,
            created_at: row.get(7)?,
        },
        managing_app_did: row.get(3)?,
        policy_json: row.get(4)?,
        rev: row.get(5)?,
        head_hash: row.get(6)?,
    })
}

const SPACE_COLUMNS: &str =
    "group_did, space_type, skey, managing_app_did, policy_json, rev, head_hash, created_at";

/// `space_key` names a space as `{space_type}/{skey}`; empty is the public repo.
fn split_space_key(space_key: &str) -> Option<(&str, &str)> {
    space_key.split_once('/')
}

fn current_rev(tx: &Transaction, c: &RepoCommit) -> Result<Option<Option<String>>> {
    let found = match split_space_key(&c.space_key) {
        None => tx
            .query_row("SELECT rev FROM groups WHERE did = ?1", [&c.group_did], |r| r.get(0))
            .optional()?,
        Some((space_type, skey)) => tx
            .query_row(
                "SELECT rev FROM group_spaces WHERE group_did = ?1 AND space_type = ?2 AND skey = ?3",
                params![c.group_did, space_type, skey],
                |r| r.get(0),
            )
            .optional()?,
    };
    Ok(found)
}

fn write_commit(tx: &Transaction, c: &RepoCommit, now: &str) -> Result<()> {
    let current = current_rev(tx, c)?.ok_or_else(|| {
        GroupHostError::NotFound(format!("no repo {} for {}", c.space_key, c.group_did))
    })?;
    if current != c.prev_rev {
        return Err(GroupHostError::Conflict(format!(
            "the repo moved to {} since {}",
            current.as_deref().unwrap_or("nothing"),
            c.prev_rev.as_deref().unwrap_or("nothing"),
        )));
    }
    for w in &c.writes {
        let prev: Option<String> = tx
            .query_row(
                "SELECT cid FROM repo_records WHERE group_did = ?1 AND space_key = ?2 \
                 AND collection = ?3 AND rkey = ?4",
                params![c.group_did, c.space_key, w.collection, w.rkey],
                |r| r.get(0),
            )
            .optional()?;
        match &w.value {
            Some((cid, json)) => {
                tx.execute(
                    "INSERT INTO repo_records (group_did, space_key, collection, rkey, cid, \
                     value_json, rev, indexed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT (group_did, space_key, collection, rkey) DO UPDATE SET \
                     cid = excluded.cid, value_json = excluded.value_json, rev = excluded.rev, \
                     indexed_at = excluded.indexed_at",
                    params![
                        c.group_did,
                        c.space_key,
                        w.collection,
                        w.rkey,
                        cid,
                        json,
                        c.rev,
                        now
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "DELETE FROM repo_records WHERE group_did = ?1 AND space_key = ?2 \
                     AND collection = ?3 AND rkey = ?4",
                    params![c.group_did, c.space_key, w.collection, w.rkey],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO repo_ops (group_did, space_key, rev, collection, rkey, cid, prev) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                c.group_did,
                c.space_key,
                c.rev,
                w.collection,
                w.rkey,
                w.value.as_ref().map(|(cid, _)| cid),
                prev
            ],
        )?;
    }
    tx.execute(
        "DELETE FROM repo_blocks WHERE group_did = ?1 AND space_key = ?2",
        params![c.group_did, c.space_key],
    )?;
    for (cid, bytes) in &c.blocks {
        tx.execute(
            "INSERT OR REPLACE INTO repo_blocks (group_did, space_key, cid, bytes) \
             VALUES (?1, ?2, ?3, ?4)",
            params![c.group_did, c.space_key, cid, bytes],
        )?;
    }
    match split_space_key(&c.space_key) {
        None => tx.execute(
            "UPDATE groups SET rev = ?2, head_cid = ?3, updated_at = ?4 WHERE did = ?1",
            params![c.group_did, c.rev, c.head, now],
        )?,
        Some((space_type, skey)) => tx.execute(
            "UPDATE group_spaces SET rev = ?4, head_hash = ?5 \
             WHERE group_did = ?1 AND space_type = ?2 AND skey = ?3",
            params![c.group_did, space_type, skey, c.rev, c.head],
        )?,
    };
    Ok(())
}

fn stored_record(row: &Row) -> rusqlite::Result<StoredRecord> {
    Ok(StoredRecord {
        collection: row.get(0)?,
        rkey: row.get(1)?,
        cid: row.get(2)?,
        value_json: row.get(3)?,
        rev: row.get(4)?,
    })
}

fn job_row(row: &Row) -> rusqlite::Result<MigrationJob> {
    Ok(MigrationJob {
        id: row.get(0)?,
        kind: row.get(1)?,
        group_did: row.get(2)?,
        actor_did: row.get(3)?,
        state: row.get(4)?,
        token: row.get(5)?,
        detail_json: row.get(6)?,
        expires_at: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

const JOB_COLUMNS: &str =
    "id, kind, group_did, actor_did, state, token, detail_json, expires_at, created_at, updated_at";

fn clamp(limit: usize) -> i64 {
    limit.clamp(1, 1000) as i64
}

#[async_trait]
impl LifecycleStore for SqliteLifecycleStore {
    async fn create_group(&self, group: NewGroup) -> Result<GroupRecord> {
        self.bootstrap_group(GroupBootstrap {
            group,
            address: None,
            status: GroupStatus::Active,
            kem_key: None,
            rotation_key: None,
            plc_op: None,
            spaces: Vec::new(),
            commits: Vec::new(),
        })
        .await
    }

    async fn get_group(&self, did: &str) -> Result<Option<GroupRecord>> {
        let did = did.to_string();
        self.db
            .with_conn(move |c| query_group(c, "did", &did))
            .await
    }

    async fn get_group_by_handle(&self, handle: &str) -> Result<Option<GroupRecord>> {
        let handle = handle.to_lowercase();
        self.db
            .with_conn(move |c| query_group(c, "handle", &handle))
            .await
    }

    async fn list_groups(&self, cursor: Option<&str>, limit: usize) -> Result<Page<GroupRecord>> {
        let cursor = cursor.unwrap_or("").to_string();
        let limit = clamp(limit);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {GROUP_COLUMNS} FROM groups WHERE did > ?1 ORDER BY did LIMIT ?2"
                ))?;
                let items = stmt
                    .query_map(params![cursor, limit], group_record)?
                    .map(|r| with_status(r?))
                    .collect::<Result<Vec<_>>>()?;
                let cursor = (items.len() as i64 == limit)
                    .then(|| items.last().map(|g| g.did.clone()))
                    .flatten();
                Ok(Page { items, cursor })
            })
            .await
    }

    async fn set_status(&self, did: &str, status: GroupStatus) -> Result<()> {
        let did = did.to_string();
        self.db
            .with_conn(move |c| {
                let now = rsky_common::now();
                let n = c.execute(
                    "UPDATE groups SET status = ?2, updated_at = ?3, \
                     deactivated_at = CASE WHEN ?2 = 'deactivated' THEN ?3 ELSE NULL END, \
                     deleted_at = CASE WHEN ?2 = 'deleted' THEN ?3 ELSE deleted_at END \
                     WHERE did = ?1",
                    params![did, status.as_str(), now],
                )?;
                if n == 0 {
                    return Err(GroupHostError::GroupNotFound(did));
                }
                Ok(())
            })
            .await
    }

    async fn update_handle(&self, did: &str, handle: &str) -> Result<()> {
        let (did, handle) = (did.to_string(), handle.to_lowercase());
        self.db
            .with_conn(move |c| {
                let taken: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM groups WHERE did != ?1 \
                     AND (handle = ?2 OR address = ?2))",
                    params![did, handle],
                    |r| r.get(0),
                )?;
                if taken {
                    return Err(GroupHostError::HandleUnavailable(handle));
                }
                let n = c.execute(
                    "UPDATE groups SET handle = ?2, updated_at = ?3 WHERE did = ?1",
                    params![did, handle, rsky_common::now()],
                )?;
                if n == 0 {
                    return Err(GroupHostError::GroupNotFound(did));
                }
                Ok(())
            })
            .await
    }

    async fn signing_key(&self, did: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.get_group_detail(did).await?.map(|g| g.signing_key))
    }

    async fn list_recovery_keys(&self, group_did: &str) -> Result<Vec<RecoveryKey>> {
        Ok(self
            .list_recovery_key_details(group_did)
            .await?
            .into_iter()
            .map(|d| d.key)
            .collect())
    }

    async fn add_recovery_key(&self, group_did: &str, key_did: &str) -> Result<RecoveryKey> {
        self.add_recovery_key_detail(group_did, key_did, None, None)
            .await
    }

    async fn remove_recovery_key(&self, group_did: &str, key_did: &str) -> Result<bool> {
        let (g, k) = (group_did.to_string(), key_did.to_string());
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM recovery_keys WHERE group_did = ?1 AND did_key = ?2",
                    params![g, k],
                )? > 0)
            })
            .await
    }

    async fn put_space(&self, space: GroupSpace) -> Result<()> {
        self.put_space_detail(SpaceDetail {
            space,
            managing_app_did: None,
            policy_json: "{}".into(),
            rev: None,
            head_hash: None,
        })
        .await
    }

    async fn get_space(
        &self,
        group_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Option<GroupSpace>> {
        Ok(self
            .get_space_detail(group_did, space_type, skey)
            .await?
            .map(|d| d.space))
    }

    async fn list_spaces(&self, group_did: &str) -> Result<Vec<GroupSpace>> {
        Ok(self
            .list_space_details(group_did)
            .await?
            .into_iter()
            .map(|d| d.space)
            .collect())
    }

    async fn delete_space(&self, group_did: &str, space_type: &str, skey: &str) -> Result<bool> {
        let (g, t, s) = (
            group_did.to_string(),
            space_type.to_string(),
            skey.to_string(),
        );
        self.db
            .with_conn(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let key = format!("{t}/{s}");
                for table in ["repo_records", "repo_ops", "repo_blocks", "repo_blobs"] {
                    tx.execute(
                        &format!("DELETE FROM {table} WHERE group_did = ?1 AND space_key = ?2"),
                        params![g, key],
                    )?;
                }
                let n = tx.execute(
                    "DELETE FROM group_spaces WHERE group_did = ?1 AND space_type = ?2 AND skey = ?3",
                    params![g, t, s],
                )?;
                tx.commit()?;
                Ok(n > 0)
            })
            .await
    }

    async fn bootstrap_group(&self, b: GroupBootstrap) -> Result<GroupRecord> {
        let did = b.group.did.clone();
        self.db
            .with_conn(move |c| {
                let now = rsky_common::now();
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                insert_group(&tx, &b, &now)?;
                for space in &b.spaces {
                    upsert_space(&tx, space)?;
                }
                for commit in &b.commits {
                    write_commit(&tx, commit, &now)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        self.get_group(&did)
            .await?
            .ok_or_else(|| GroupHostError::Storage(format!("{did} vanished after insert")))
    }

    async fn get_group_detail(&self, did: &str) -> Result<Option<GroupDetail>> {
        let did = did.to_string();
        self.db
            .with_conn(move |c| {
                let sql = format!("SELECT {GROUP_COLUMNS} FROM groups WHERE did = ?1");
                c.query_row(&sql, [did], group_detail)
                    .optional()?
                    .map(|(mut d, status)| {
                        d.record.status = GroupStatus::parse(&status)?;
                        Ok(d)
                    })
                    .transpose()
            })
            .await
    }

    async fn get_group_by_address(&self, address: &str) -> Result<Option<GroupRecord>> {
        let address = address.to_lowercase();
        self.db
            .with_conn(move |c| query_group(c, "address", &address))
            .await
    }

    async fn set_plc_op(&self, did: &str, plc_op: &str) -> Result<()> {
        let (did, op) = (did.to_string(), plc_op.to_string());
        self.db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE groups SET plc_op = ?2, updated_at = ?3 WHERE did = ?1",
                    params![did, op, rsky_common::now()],
                )?;
                Ok(())
            })
            .await
    }

    async fn set_moved_to(&self, did: &str, moved_to: &str) -> Result<()> {
        let (did, to) = (did.to_string(), moved_to.to_string());
        self.db
            .with_conn(move |c| {
                c.execute(
                    "UPDATE groups SET moved_to = ?2, updated_at = ?3 WHERE did = ?1",
                    params![did, to, rsky_common::now()],
                )?;
                Ok(())
            })
            .await
    }

    async fn purge_group(&self, did: &str) -> Result<bool> {
        let did = did.to_string();
        self.db
            .with_conn(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute("DELETE FROM migration_jobs WHERE group_did = ?1", [&did])?;
                let n = tx.execute("DELETE FROM groups WHERE did = ?1", [&did])?;
                tx.commit()?;
                Ok(n > 0)
            })
            .await
    }

    async fn host_counts(&self) -> Result<HostCounts> {
        self.db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT (SELECT COUNT(*) FROM groups), \
                     (SELECT COUNT(*) FROM groups WHERE status = 'deactivated'), \
                     (SELECT COUNT(*) FROM group_spaces), \
                     (SELECT COALESCE(SUM(size), 0) FROM repo_blobs)",
                    [],
                    |r| {
                        Ok(HostCounts {
                            groups: r.get(0)?,
                            deactivated: r.get(1)?,
                            spaces: r.get(2)?,
                            blob_bytes: r.get(3)?,
                        })
                    },
                )?)
            })
            .await
    }

    async fn put_domain(&self, group_did: &str, domain: &str, verified: bool) -> Result<()> {
        let (g, d) = (group_did.to_string(), domain.to_lowercase());
        self.db
            .with_conn(move |c| {
                let owner: Option<String> = c
                    .query_row(
                        "SELECT group_did FROM group_domains WHERE domain = ?1",
                        [&d],
                        |r| r.get(0),
                    )
                    .optional()?;
                if owner.as_ref().is_some_and(|o| o != &g) {
                    return Err(GroupHostError::Conflict(format!(
                        "{d} serves another group"
                    )));
                }
                c.execute(
                    "INSERT INTO group_domains (group_did, domain, verified, created_at) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT (domain) DO UPDATE SET \
                     verified = excluded.verified",
                    params![g, d, verified, rsky_common::now()],
                )?;
                Ok(())
            })
            .await
    }

    async fn delete_domains(&self, group_did: &str) -> Result<u64> {
        let g = group_did.to_string();
        self.db
            .with_conn(move |c| {
                Ok(c.execute("DELETE FROM group_domains WHERE group_did = ?1", [g])? as u64)
            })
            .await
    }

    async fn list_domains(&self, group_did: &str) -> Result<Vec<GroupDomain>> {
        let g = group_did.to_string();
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, domain, verified, created_at FROM group_domains \
                     WHERE group_did = ?1 ORDER BY domain",
                )?;
                let rows = stmt.query_map([g], domain_row)?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn get_domain(&self, domain: &str) -> Result<Option<GroupDomain>> {
        let d = domain.to_lowercase();
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT group_did, domain, verified, created_at FROM group_domains \
                     WHERE domain = ?1",
                    [d],
                    domain_row,
                )
                .optional()?)
            })
            .await
    }

    async fn add_recovery_key_detail(
        &self,
        group_did: &str,
        key_did: &str,
        label: Option<&str>,
        added_by: Option<&str>,
    ) -> Result<RecoveryKey> {
        let (g, k) = (group_did.to_string(), key_did.to_string());
        let (label, by) = (label.map(str::to_string), added_by.map(str::to_string));
        self.db
            .with_conn(move |c| {
                let now = rsky_common::now();
                let n = c.execute(
                    "INSERT OR IGNORE INTO recovery_keys (group_did, did_key, label, added_by, \
                     created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![g, k, label, by, now],
                )?;
                if n == 0 {
                    return Err(GroupHostError::Conflict(format!(
                        "{k} is already a recovery key"
                    )));
                }
                Ok(RecoveryKey {
                    group_did: g,
                    key_did: k,
                    added_at: now,
                })
            })
            .await
    }

    async fn list_recovery_key_details(&self, group_did: &str) -> Result<Vec<RecoveryKeyDetail>> {
        let g = group_did.to_string();
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, did_key, created_at, label, added_by FROM recovery_keys \
                     WHERE group_did = ?1 ORDER BY rowid",
                )?;
                let rows = stmt.query_map([g], |r| {
                    Ok(RecoveryKeyDetail {
                        key: RecoveryKey {
                            group_did: r.get(0)?,
                            key_did: r.get(1)?,
                            added_at: r.get(2)?,
                        },
                        label: r.get(3)?,
                        added_by: r.get(4)?,
                    })
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn put_space_detail(&self, space: SpaceDetail) -> Result<()> {
        self.db.with_conn(move |c| upsert_space(c, &space)).await
    }

    async fn get_space_detail(
        &self,
        group_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Option<SpaceDetail>> {
        let (g, t, s) = (
            group_did.to_string(),
            space_type.to_string(),
            skey.to_string(),
        );
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    &format!(
                        "SELECT {SPACE_COLUMNS} FROM group_spaces \
                         WHERE group_did = ?1 AND space_type = ?2 AND skey = ?3"
                    ),
                    params![g, t, s],
                    space_detail,
                )
                .optional()?)
            })
            .await
    }

    async fn list_space_details(&self, group_did: &str) -> Result<Vec<SpaceDetail>> {
        let g = group_did.to_string();
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(&format!(
                    "SELECT {SPACE_COLUMNS} FROM group_spaces WHERE group_did = ?1 \
                     ORDER BY space_type, skey"
                ))?;
                let rows = stmt.query_map([g], space_detail)?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn create_space_with_commit(&self, space: SpaceDetail, commit: RepoCommit) -> Result<()> {
        self.db
            .with_conn(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM group_spaces WHERE group_did = ?1 \
                     AND space_type = ?2 AND skey = ?3)",
                    params![
                        space.space.group_did,
                        space.space.space_type,
                        space.space.skey
                    ],
                    |r| r.get(0),
                )?;
                if exists {
                    return Err(GroupHostError::BadRequest(
                        "SpaceAlreadyExists: the space exists already".into(),
                    ));
                }
                upsert_space(&tx, &space)?;
                write_commit(&tx, &commit, &rsky_common::now())?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn apply_commit(&self, commit: RepoCommit) -> Result<()> {
        self.db
            .with_conn(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                write_commit(&tx, &commit, &rsky_common::now())?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn get_record(
        &self,
        group_did: &str,
        space_key: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>> {
        let p = [group_did, space_key, collection, rkey].map(str::to_string);
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT collection, rkey, cid, value_json, rev FROM repo_records \
                     WHERE group_did = ?1 AND space_key = ?2 AND collection = ?3 AND rkey = ?4",
                    params![p[0], p[1], p[2], p[3]],
                    stored_record,
                )
                .optional()?)
            })
            .await
    }

    async fn list_records(
        &self,
        group_did: &str,
        space_key: &str,
        collection: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
        reverse: bool,
    ) -> Result<Page<StoredRecord>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        let collection = collection.map(str::to_string);
        let cursor = cursor.map(str::to_string);
        let limit = clamp(limit);
        self.db
            .with_conn(move |c| {
                let (cmp, order) = if reverse { (">", "ASC") } else { ("<", "DESC") };
                let sql = format!(
                    "SELECT collection, rkey, cid, value_json, rev FROM repo_records \
                     WHERE group_did = ?1 AND space_key = ?2 \
                     AND (?3 IS NULL OR collection = ?3) \
                     AND (?4 IS NULL OR collection || '/' || rkey {cmp} ?4) \
                     ORDER BY collection {order}, rkey {order} LIMIT ?5"
                );
                let mut stmt = c.prepare(&sql)?;
                let items = stmt
                    .query_map(params![g, k, collection, cursor, limit], stored_record)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let cursor = (items.len() as i64 == limit)
                    .then(|| items.last().map(|r| format!("{}/{}", r.collection, r.rkey)))
                    .flatten();
                Ok(Page { items, cursor })
            })
            .await
    }

    async fn all_records(&self, group_did: &str, space_key: &str) -> Result<Vec<StoredRecord>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT collection, rkey, cid, value_json, rev FROM repo_records \
                     WHERE group_did = ?1 AND space_key = ?2 ORDER BY collection, rkey",
                )?;
                let rows = stmt.query_map(params![g, k], stored_record)?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn list_collections(&self, group_did: &str, space_key: &str) -> Result<Vec<String>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT DISTINCT collection FROM repo_records \
                     WHERE group_did = ?1 AND space_key = ?2 ORDER BY collection",
                )?;
                let rows = stmt.query_map(params![g, k], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn list_repo_ops(
        &self,
        group_did: &str,
        space_key: &str,
        since_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<RepoOpRow>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        let limit = clamp(limit);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT seq, rev, collection, rkey, cid, prev FROM repo_ops \
                     WHERE group_did = ?1 AND space_key = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4",
                )?;
                let rows = stmt.query_map(params![g, k, since_seq.unwrap_or(0), limit], |r| {
                    Ok(RepoOpRow {
                        seq: r.get(0)?,
                        rev: r.get(1)?,
                        collection: r.get(2)?,
                        rkey: r.get(3)?,
                        cid: r.get(4)?,
                        prev: r.get(5)?,
                    })
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn list_blocks(
        &self,
        group_did: &str,
        space_key: &str,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT cid, bytes FROM repo_blocks WHERE group_did = ?1 AND space_key = ?2 \
                     ORDER BY cid",
                )?;
                let rows = stmt.query_map(params![g, k], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }

    async fn put_blob(&self, group_did: &str, space_key: &str, blob: StoredBlob) -> Result<()> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT OR REPLACE INTO repo_blobs (group_did, space_key, cid, mime_type, \
                     size, bytes, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        g,
                        k,
                        blob.cid,
                        blob.mime_type,
                        blob.bytes.len() as i64,
                        blob.bytes,
                        rsky_common::now()
                    ],
                )?;
                Ok(())
            })
            .await
    }

    async fn get_blob(
        &self,
        group_did: &str,
        space_key: &str,
        cid: &str,
    ) -> Result<Option<StoredBlob>> {
        let p = [group_did, space_key, cid].map(str::to_string);
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT cid, mime_type, bytes FROM repo_blobs \
                     WHERE group_did = ?1 AND space_key = ?2 AND cid = ?3",
                    params![p[0], p[1], p[2]],
                    |r| {
                        Ok(StoredBlob {
                            cid: r.get(0)?,
                            mime_type: r.get(1)?,
                            bytes: r.get(2)?,
                        })
                    },
                )
                .optional()?)
            })
            .await
    }

    async fn list_blobs(
        &self,
        group_did: &str,
        space_key: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        let (g, k) = (group_did.to_string(), space_key.to_string());
        let cursor = cursor.unwrap_or("").to_string();
        let limit = clamp(limit);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT cid FROM repo_blobs WHERE group_did = ?1 AND space_key = ?2 \
                     AND cid > ?3 ORDER BY cid LIMIT ?4",
                )?;
                let items = stmt
                    .query_map(params![g, k, cursor, limit], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let cursor = (items.len() as i64 == limit)
                    .then(|| items.last().cloned())
                    .flatten();
                Ok(Page { items, cursor })
            })
            .await
    }

    async fn put_job(&self, job: MigrationJob) -> Result<()> {
        write_job(&self.db, job, "INSERT OR REPLACE")
            .await
            .map(|_| ())
    }

    async fn insert_job(&self, job: MigrationJob) -> Result<bool> {
        write_job(&self.db, job, "INSERT OR IGNORE").await
    }

    async fn get_job(&self, id: &str) -> Result<Option<MigrationJob>> {
        let id = id.to_string();
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    &format!("SELECT {JOB_COLUMNS} FROM migration_jobs WHERE id = ?1"),
                    [id],
                    job_row,
                )
                .optional()?)
            })
            .await
    }

    async fn find_job(&self, kind: &str, group_did: &str) -> Result<Option<MigrationJob>> {
        let (k, g) = (kind.to_string(), group_did.to_string());
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    &format!(
                        "SELECT {JOB_COLUMNS} FROM migration_jobs WHERE kind = ?1 \
                         AND group_did = ?2 ORDER BY created_at DESC, rowid DESC LIMIT 1"
                    ),
                    params![k, g],
                    job_row,
                )
                .optional()?)
            })
            .await
    }

    async fn delete_job(&self, id: &str) -> Result<bool> {
        let id = id.to_string();
        self.db
            .with_conn(
                move |c| Ok(c.execute("DELETE FROM migration_jobs WHERE id = ?1", [id])? > 0),
            )
            .await
    }

    async fn append_audit(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
        action: &str,
        detail: &serde_json::Value,
    ) -> Result<()> {
        let (g, a, act) = (
            group_did.to_string(),
            actor_did.map(str::to_string),
            action.to_string(),
        );
        let detail = detail.to_string();
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO audit_logs (group_did, actor_did, action, detail_json, \
                     created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![g, a, act, detail, rsky_common::now()],
                )?;
                Ok(())
            })
            .await
    }

    async fn list_audit(&self, group_did: Option<&str>, limit: usize) -> Result<Vec<AuditEntry>> {
        let g = group_did.map(str::to_string);
        let limit = clamp(limit);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, group_did, actor_did, action, detail_json, created_at FROM ( \
                     SELECT * FROM audit_logs WHERE ?1 IS NULL OR group_did = ?1 \
                     ORDER BY id DESC LIMIT ?2) ORDER BY id",
                )?;
                let rows = stmt.query_map(params![g, limit], |r| {
                    Ok(AuditEntry {
                        id: r.get(0)?,
                        group_did: r.get(1)?,
                        actor_did: r.get(2)?,
                        action: r.get(3)?,
                        detail_json: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
    }
}

async fn write_job(db: &SqliteDb, job: MigrationJob, verb: &'static str) -> Result<bool> {
    db.with_conn(move |c| {
        let n = c.execute(
            &format!(
                "{verb} INTO migration_jobs ({JOB_COLUMNS}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
            ),
            params![
                job.id,
                job.kind,
                job.group_did,
                job.actor_did,
                job.state,
                job.token,
                job.detail_json,
                job.expires_at,
                job.created_at,
                job.updated_at
            ],
        )?;
        Ok(n > 0)
    })
    .await
}

fn domain_row(r: &Row) -> rusqlite::Result<GroupDomain> {
    Ok(GroupDomain {
        group_did: r.get(0)?,
        domain: r.get(1)?,
        verified: r.get(2)?,
        created_at: r.get(3)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> SqliteLifecycleStore {
        SqliteLifecycleStore::new(SqliteDb::open_in_memory().unwrap())
    }

    fn new_group(did: &str, handle: &str) -> NewGroup {
        NewGroup {
            did: did.into(),
            handle: handle.into(),
            signing_key: vec![1; 32],
            created_by: "did:plc:founder".into(),
        }
    }

    fn space(group: &str, skey: &str) -> SpaceDetail {
        SpaceDetail {
            space: GroupSpace {
                group_did: group.into(),
                space_type: "org.atgrp.space".into(),
                skey: skey.into(),
                created_at: rsky_common::now(),
            },
            managing_app_did: Some("did:web:app.test".into()),
            policy_json: r#"{"publicRead":true}"#.into(),
            rev: None,
            head_hash: None,
        }
    }

    fn write(collection: &str, rkey: &str, value: Option<&str>) -> RecordWrite {
        RecordWrite {
            collection: collection.into(),
            rkey: rkey.into(),
            value: value.map(|v| (format!("cid-{v}"), format!("{{\"v\":\"{v}\"}}"))),
        }
    }

    #[tokio::test]
    async fn group_crud_and_status() {
        let s = store();
        let g = s
            .create_group(new_group("did:plc:g", "G.test"))
            .await
            .unwrap();
        assert_eq!(g.status, GroupStatus::Active);
        assert!(s.get_group_by_handle("g.test").await.unwrap().is_some());
        assert!(matches!(
            s.create_group(new_group("did:plc:h", "g.test")).await,
            Err(GroupHostError::HandleUnavailable(_))
        ));
        s.set_status("did:plc:g", GroupStatus::Deactivated)
            .await
            .unwrap();
        let d = s.get_group_detail("did:plc:g").await.unwrap().unwrap();
        assert_eq!(d.record.status, GroupStatus::Deactivated);
        assert!(d.deactivated_at.is_some());
        assert!(matches!(
            s.set_status("did:plc:none", GroupStatus::Active).await,
            Err(GroupHostError::GroupNotFound(_))
        ));
        s.update_handle("did:plc:g", "new.test").await.unwrap();
        assert_eq!(
            s.get_group("did:plc:g").await.unwrap().unwrap().handle,
            "new.test"
        );
        s.create_group(new_group("did:plc:h", "h.test"))
            .await
            .unwrap();
        assert!(matches!(
            s.update_handle("did:plc:h", "new.test").await,
            Err(GroupHostError::HandleUnavailable(_))
        ));
        assert!(matches!(
            s.update_handle("did:plc:none", "x.test").await,
            Err(GroupHostError::GroupNotFound(_))
        ));
        assert_eq!(s.signing_key("did:plc:g").await.unwrap(), Some(vec![1; 32]));
        let page = s.list_groups(None, 1).await.unwrap();
        assert_eq!(page.items.len(), 1);
        let rest = s.list_groups(page.cursor.as_deref(), 10).await.unwrap();
        assert_eq!(rest.items.len(), 1);
        assert!(rest.cursor.is_none());
        s.set_plc_op("did:plc:g", "{}").await.unwrap();
        s.set_moved_to("did:plc:g", "did:web:other").await.unwrap();
        let d = s.get_group_detail("did:plc:g").await.unwrap().unwrap();
        assert_eq!(d.plc_op.as_deref(), Some("{}"));
        assert_eq!(d.moved_to.as_deref(), Some("did:web:other"));
        assert!(s.purge_group("did:plc:g").await.unwrap());
        assert!(!s.purge_group("did:plc:g").await.unwrap());
    }

    #[tokio::test]
    async fn bootstrap_is_atomic() {
        let s = store();
        let mut bad_commit = RepoCommit {
            group_did: "did:plc:g".into(),
            space_key: "org.atgrp.space/missing".into(),
            rev: "r1".into(),
            prev_rev: None,
            head: "h".into(),
            writes: vec![write("org.atgrp.group.meta", "self", Some("a"))],
            blocks: vec![],
        };
        let b = GroupBootstrap {
            group: new_group("did:plc:g", "g.test"),
            address: Some("g.test".into()),
            status: GroupStatus::Active,
            kem_key: Some(vec![2; 32]),
            rotation_key: None,
            plc_op: Some("{}".into()),
            spaces: vec![space("did:plc:g", "meta")],
            commits: vec![bad_commit.clone()],
        };
        assert!(matches!(
            s.bootstrap_group(b.clone()).await,
            Err(GroupHostError::NotFound(_))
        ));
        assert!(s.get_group("did:plc:g").await.unwrap().is_none());
        assert!(s.list_spaces("did:plc:g").await.unwrap().is_empty());
        bad_commit.space_key = "org.atgrp.space/meta".into();
        let mut ok = b;
        ok.commits = vec![bad_commit];
        s.bootstrap_group(ok).await.unwrap();
        assert!(s.get_group_by_address("G.test").await.unwrap().is_some());
        let sp = s
            .get_space_detail("did:plc:g", "org.atgrp.space", "meta")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sp.rev.as_deref(), Some("r1"));
    }

    #[tokio::test]
    async fn space_and_first_commit_are_one_step() {
        let s = store();
        s.create_group(new_group("did:plc:g", "g.test"))
            .await
            .unwrap();
        let commit = |prev: Option<&str>| RepoCommit {
            group_did: "did:plc:g".into(),
            space_key: "org.atgrp.space/forum".into(),
            rev: "r1".into(),
            prev_rev: prev.map(str::to_string),
            head: "h".into(),
            writes: vec![write("a.b.c", "1", Some("x"))],
            blocks: vec![],
        };
        let failed = s
            .create_space_with_commit(space("did:plc:g", "forum"), commit(Some("stale")))
            .await;
        assert!(matches!(failed, Err(GroupHostError::Conflict(_))));
        assert!(s.list_spaces("did:plc:g").await.unwrap().is_empty());
        s.create_space_with_commit(space("did:plc:g", "forum"), commit(None))
            .await
            .unwrap();
        assert_eq!(
            s.all_records("did:plc:g", "org.atgrp.space/forum")
                .await
                .unwrap()
                .len(),
            1
        );
        let again = s
            .create_space_with_commit(space("did:plc:g", "forum"), commit(None))
            .await
            .unwrap_err();
        assert!(again.to_string().starts_with("SpaceAlreadyExists"));
    }

    #[tokio::test]
    async fn records_commits_and_ops() {
        let s = store();
        s.create_group(new_group("did:plc:g", "g.test"))
            .await
            .unwrap();
        let commit = |prev: Option<&str>, rev: &str, writes| RepoCommit {
            group_did: "did:plc:g".into(),
            space_key: PUBLIC_REPO.into(),
            rev: rev.into(),
            prev_rev: prev.map(str::to_string),
            head: format!("head-{rev}"),
            writes,
            blocks: vec![("b1".into(), vec![1, 2])],
        };
        s.apply_commit(commit(
            None,
            "r1",
            vec![
                write("a.b.c", "1", Some("x")),
                write("a.b.c", "2", Some("y")),
                write("a.b.d", "1", Some("z")),
            ],
        ))
        .await
        .unwrap();
        let stale = s
            .apply_commit(commit(None, "r2", vec![write("a.b.c", "9", Some("z"))]))
            .await;
        assert!(matches!(stale, Err(GroupHostError::Conflict(_))));
        s.apply_commit(commit(
            Some("r1"),
            "r2",
            vec![write("a.b.c", "1", Some("x2")), write("a.b.d", "1", None)],
        ))
        .await
        .unwrap();
        let d = s.get_group_detail("did:plc:g").await.unwrap().unwrap();
        assert_eq!(
            (d.rev.as_deref(), d.head_cid.as_deref()),
            (Some("r2"), Some("head-r2"))
        );
        let r = s
            .get_record("did:plc:g", "", "a.b.c", "1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.cid, "cid-x2");
        assert!(s
            .get_record("did:plc:g", "", "a.b.d", "1")
            .await
            .unwrap()
            .is_none());
        let page = s
            .list_records("did:plc:g", "", Some("a.b.c"), None, 1, false)
            .await
            .unwrap();
        assert_eq!(page.items[0].rkey, "2");
        let next = s
            .list_records(
                "did:plc:g",
                "",
                Some("a.b.c"),
                page.cursor.as_deref(),
                1,
                false,
            )
            .await
            .unwrap();
        assert_eq!(next.items[0].rkey, "1");
        let fwd = s
            .list_records("did:plc:g", "", None, None, 10, true)
            .await
            .unwrap();
        assert_eq!(fwd.items.len(), 2);
        assert_eq!(s.all_records("did:plc:g", "").await.unwrap().len(), 2);
        assert_eq!(
            s.list_collections("did:plc:g", "").await.unwrap(),
            vec!["a.b.c"]
        );
        let ops = s.list_repo_ops("did:plc:g", "", None, 100).await.unwrap();
        assert_eq!(ops.len(), 5);
        assert_eq!(ops[3].prev.as_deref(), Some("cid-x"));
        assert_eq!(ops[4].cid, None);
        let later = s
            .list_repo_ops("did:plc:g", "", Some(ops[2].seq), 100)
            .await
            .unwrap();
        assert_eq!(later.len(), 2);
        assert_eq!(s.list_blocks("did:plc:g", "").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn spaces_blobs_domains_keys_jobs_audit() {
        let s = store();
        s.create_group(new_group("did:plc:g", "g.test"))
            .await
            .unwrap();
        s.put_space(GroupSpace {
            group_did: "did:plc:g".into(),
            space_type: "org.atgrp.space".into(),
            skey: "plain".into(),
            created_at: rsky_common::now(),
        })
        .await
        .unwrap();
        s.put_space_detail(space("did:plc:g", "meta"))
            .await
            .unwrap();
        assert_eq!(s.list_spaces("did:plc:g").await.unwrap().len(), 2);
        assert!(s
            .get_space("did:plc:g", "org.atgrp.space", "plain")
            .await
            .unwrap()
            .is_some());
        let blob = StoredBlob {
            cid: "c1".into(),
            mime_type: "image/png".into(),
            bytes: vec![9; 10],
        };
        s.put_blob("did:plc:g", "org.atgrp.space/meta", blob.clone())
            .await
            .unwrap();
        assert_eq!(
            s.get_blob("did:plc:g", "org.atgrp.space/meta", "c1")
                .await
                .unwrap(),
            Some(blob)
        );
        let page = s
            .list_blobs("did:plc:g", "org.atgrp.space/meta", None, 10)
            .await
            .unwrap();
        assert_eq!(page.items, vec!["c1"]);
        assert_eq!(s.host_counts().await.unwrap().blob_bytes, 10);
        assert!(s
            .delete_space("did:plc:g", "org.atgrp.space", "meta")
            .await
            .unwrap());
        assert!(s
            .get_blob("did:plc:g", "org.atgrp.space/meta", "c1")
            .await
            .unwrap()
            .is_none());

        s.put_domain("did:plc:g", "Riders.org", true).await.unwrap();
        s.create_group(new_group("did:plc:h", "h.test"))
            .await
            .unwrap();
        assert!(matches!(
            s.put_domain("did:plc:h", "riders.org", true).await,
            Err(GroupHostError::Conflict(_))
        ));
        assert!(s.get_domain("riders.org").await.unwrap().unwrap().verified);
        assert_eq!(s.list_domains("did:plc:g").await.unwrap().len(), 1);
        assert_eq!(s.delete_domains("did:plc:g").await.unwrap(), 1);

        s.add_recovery_key("did:plc:g", "did:key:a").await.unwrap();
        s.add_recovery_key_detail("did:plc:g", "did:key:b", Some("laptop"), Some("did:plc:a"))
            .await
            .unwrap();
        assert!(matches!(
            s.add_recovery_key("did:plc:g", "did:key:a").await,
            Err(GroupHostError::Conflict(_))
        ));
        let keys = s.list_recovery_key_details("did:plc:g").await.unwrap();
        assert_eq!(keys[1].label.as_deref(), Some("laptop"));
        assert!(s
            .remove_recovery_key("did:plc:g", "did:key:a")
            .await
            .unwrap());
        assert_eq!(s.list_recovery_keys("did:plc:g").await.unwrap().len(), 1);

        let job = MigrationJob {
            id: "j1".into(),
            kind: "migrate_out".into(),
            group_did: "did:plc:g".into(),
            actor_did: None,
            state: "prepared".into(),
            token: Some("t".into()),
            detail_json: "{}".into(),
            expires_at: None,
            created_at: rsky_common::now(),
            updated_at: rsky_common::now(),
        };
        s.put_job(job.clone()).await.unwrap();
        assert_eq!(s.get_job("j1").await.unwrap(), Some(job.clone()));
        assert_eq!(
            s.find_job("migrate_out", "did:plc:g").await.unwrap(),
            Some(job.clone())
        );
        assert!(!s.insert_job(job.clone()).await.unwrap());
        assert!(s.delete_job("j1").await.unwrap());
        assert!(s.insert_job(job).await.unwrap());
        assert!(s.delete_job("j1").await.unwrap());

        for i in 0..3 {
            s.append_audit(
                "did:plc:g",
                Some("did:plc:a"),
                "x",
                &serde_json::json!({ "i": i }),
            )
            .await
            .unwrap();
        }
        s.append_audit("did:plc:h", None, "y", &serde_json::json!({}))
            .await
            .unwrap();
        let logs = s.list_audit(Some("did:plc:g"), 2).await.unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs[0].id < logs[1].id);
        assert_eq!(s.list_audit(None, 10).await.unwrap().len(), 4);
        assert_eq!(s.host_counts().await.unwrap().groups, 2);
    }

    #[test]
    fn status_strings_roundtrip() {
        for st in [
            GroupStatus::Active,
            GroupStatus::Deactivated,
            GroupStatus::Takendown,
            GroupStatus::Deleted,
        ] {
            assert_eq!(GroupStatus::parse(st.as_str()).unwrap(), st);
        }
        assert!(GroupStatus::parse("nope").is_err());
    }
}
