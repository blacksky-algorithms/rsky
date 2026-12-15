//! Permissioned-repo storage over the per-actor sqlite store
//! (permissioned-data proposal: one repo per (user, space), summarized by an
//! LtHash set digest, with a compactable operation log).

use crate::actor_store::blob::{
    query_strings, record_promotions_in, release_blobs_in, PromotedBlob,
};
use crate::actor_store::db::ActorDb;
use anyhow::Result;
use lexicon_cid::Cid;
use rsky_common::env::env_int;
use rsky_common::ipld::cid_for_cbor;
use rsky_common::tid::TID;
use rsky_repo::types::{BlobConstraint, PreparedBlobRef};
use rsky_space::lthash::{element, LtHash};
use rsky_space::space_id::SpaceId;
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::Value as JsonValue;
use std::collections::BTreeSet;
use std::str::FromStr;
use thiserror::Error;

pub mod commit;

pub const DEFAULT_OPLOG_WINDOW: usize = 10_000;

/// Oplog retention window (rows per space), from `PDS_SPACE_OPLOG_WINDOW`.
pub fn oplog_window() -> usize {
    env_int("PDS_SPACE_OPLOG_WINDOW")
        .unwrap_or(DEFAULT_OPLOG_WINDOW)
        .max(1)
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum SpaceStoreError {
    /// The space itself is unknown here: no definition for it.
    #[error("SpaceNotFound: no space `{0}`")]
    SpaceNotFound(String),
    /// The space exists; this account has no repo in it yet. The lexicons
    /// declare both names and they mean different things, so a client can
    /// tell "nothing written yet" from "the space is gone".
    #[error("RepoNotFound: no repo for `{0}`")]
    RepoNotFound(String),
    #[error("SpaceDeleted: `{0}` belongs to a deleted space")]
    SpaceDeleted(String),
    #[error("MemberNotFound: `{0}` is not a member")]
    MemberNotFound(String),
    #[error("RecordExists: `{0}`")]
    RecordExists(String),
    #[error("RecordNotFound: `{0}`")]
    RecordNotFound(String),
    #[error("HistoryUnavailable: oplog compacted past the requested revision")]
    HistoryUnavailable,
    #[error("InvalidSwap: expected `{0:?}`")]
    InvalidSwap(Option<String>),
    #[error("InvalidCursor: `{0}`")]
    InvalidCursor(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum SpaceWrite {
    Create {
        collection: String,
        rkey: String,
        value: JsonValue,
    },
    Update {
        collection: String,
        rkey: String,
        value: JsonValue,
        swap_cid: Option<String>,
    },
    Delete {
        collection: String,
        rkey: String,
        swap_cid: Option<String>,
    },
}

impl SpaceWrite {
    fn collection(&self) -> &str {
        match self {
            SpaceWrite::Create { collection, .. }
            | SpaceWrite::Update { collection, .. }
            | SpaceWrite::Delete { collection, .. } => collection,
        }
    }

    fn rkey(&self) -> &str {
        match self {
            SpaceWrite::Create { rkey, .. }
            | SpaceWrite::Update { rkey, .. }
            | SpaceWrite::Delete { rkey, .. } => rkey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceWriteResult {
    pub collection: String,
    pub rkey: String,
    /// New record cid; `None` for a delete.
    pub cid: Option<String>,
    /// Previous record cid; `None` for a create.
    pub prev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCommitResult {
    pub rev: String,
    pub hash: [u8; 32],
    pub results: Vec<SpaceWriteResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRepoState {
    pub space_uri: String,
    pub authority: String,
    pub rev: String,
    pub lthash_state: Vec<u8>,
    pub oplog_floor_rev: Option<String>,
    pub deleted: bool,
}

impl SpaceRepoState {
    pub fn hash(&self) -> [u8; 32] {
        let mut state = [0u8; 2048];
        state.copy_from_slice(&self.lthash_state);
        LtHash::from_state_bytes(&state).hash()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceRecordRow {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub rev: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceOplogRow {
    pub id: i64,
    pub rev: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
    pub prev: Option<String>,
    /// Current record bytes, inlined only when this op's cid is still current.
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpaceDefRow {
    pub space_uri: String,
    pub space_type: String,
    pub skey: String,
    /// The space's `$type`-tagged policy object, stored as JSON.
    pub policy: SpacePolicy,
    pub deleted: bool,
}

/// The policy union: `com.atproto.{personalspace,memberspace,managedspace}.policy`.
pub type SpacePolicy = rsky_lexicon::com::atproto::space::Policy;

/// A member-list entry: `read`/`write` booleans plus the rsky bookkeeping
/// fields (`member_rev`/`added_at`, empty for rows that predate them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    pub did: String,
    pub read: bool,
    pub write: bool,
    pub member_rev: String,
    pub added_at: String,
}

/// A record decoded from a repo archive for [`SpaceStore::replace_repo`]:
/// the record's canonical bytes and CID are preserved from the archive so
/// the rebuilt digest matches the commit it carried.
#[derive(Debug, Clone)]
pub struct ImportedRecord {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub bytes: Vec<u8>,
    pub blob_cids: Vec<String>,
}

/// A registered write-notification subscriber.
///
/// `service` is the DID (with optional service fragment) a delivery is
/// addressed to; a bare URL cannot be an `aud`, so a registration that names
/// only an endpoint leaves its deliveries unverifiable by whoever receives
/// them and is kept only for subscribers registered before proposals#100.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    pub endpoint: String,
    pub service: Option<String>,
}

impl Subscriber {
    pub fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            endpoint: row.get(0)?,
            service: row.get(1)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceWriterRow {
    pub did: String,
    pub rev: String,
    pub hash: Option<String>,
    /// The space revision of this writer's latest accepted update: a TID,
    /// strictly increasing across the space's writer set.
    pub space_rev: String,
}

/// A syncer's 0016 beta registration for a space's notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRegistration {
    pub endpoint: String,
    pub token: String,
    /// When the credential from its latest authorization expires.
    pub expires_at: String,
    /// Whether its lapse has been told.
    pub expiry_notified: bool,
}

/// Where a space's 0016 beta notification registrations are kept.
const SYNC_REGISTRATION_TABLE: &str = "space_sync_registration";

/// A repo's latest update in the writer set: a write, or its removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterFeedRow {
    pub writer: SpaceWriterRow,
    pub removed: bool,
}

/// A writer read from a space meta archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedWriter {
    pub did: String,
    /// The writer's repo revision (`repoRev` in the 0016 beta, `rev` before).
    pub rev: String,
    pub hash: Option<String>,
    /// Its space revision, when the archive carries one (`spaceRev`).
    pub space_rev: Option<String>,
}

/// Where an accepted writer-set update sits in the space's sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterAdvance {
    /// The space revision it was assigned.
    pub space_rev: String,
    /// The space's latest revision before it; `None` on the first update.
    pub prev_space_rev: Option<String>,
}

/// Encode a record's JSON value to the DAG-CBOR bytes stored and served for it,
/// plus the CID computed over those bytes. Space records are stored exactly as
/// their JSON arrived; the same bytes back the CID, the LtHash element, and the
/// CAR serialization, so every verification path sees one canonical encoding.
/// A record's DAG-CBOR and CID in the atproto data model, as a public
/// record's: `{"$link": cid}` encodes as a CID (tag 42) and `{"$bytes": …}`
/// as a byte string, so the CID is the one every other implementation
/// computes for the same JSON.
pub fn encode_record(value: &JsonValue) -> Result<(String, Vec<u8>)> {
    let record: rsky_repo::types::RepoRecord = serde_json::from_value(value.clone())?;
    let ipld = rsky_repo::util::lex_to_ipld(rsky_repo::types::Lex::Map(record));
    let bytes = rsky_common::struct_to_cbor(&ipld)?;
    let cid = cid_for_cbor(&ipld)?;
    Ok((cid.to_string(), bytes))
}

/// A stored record as data-model JSON: links and bytes in their `$link` and
/// `$bytes` forms.
pub fn decode_record(bytes: &[u8]) -> Result<JsonValue> {
    let record = rsky_repo::util::cbor_to_lex_record(bytes.to_vec())?;
    Ok(serde_json::to_value(rsky_repo::types::Lex::Map(record))?)
}

/// Every object in a record, at any depth, the record itself included.
fn objects_in_record(record: &JsonValue) -> Vec<&serde_json::Map<String, JsonValue>> {
    let mut objects = Vec::new();
    let mut unvisited = vec![record];
    while let Some(value) = unvisited.pop() {
        match value {
            JsonValue::Object(object) => {
                unvisited.extend(object.values());
                objects.push(object);
            }
            JsonValue::Array(items) => unvisited.extend(items),
            _ => {}
        }
    }
    objects
}

/// The blobs a record references:
/// `{"$type":"blob","ref":{"$link":cid},"mimeType":...}`.
pub fn blob_refs_in_record(record: &JsonValue) -> Vec<PreparedBlobRef> {
    let refs: BTreeSet<(Cid, &str)> = objects_in_record(record)
        .into_iter()
        .filter(|object| object.get("$type").and_then(JsonValue::as_str) == Some("blob"))
        .filter_map(|blob| {
            let cid = blob.get("ref")?.get("$link")?.as_str()?;
            let mime_type = blob.get("mimeType").and_then(JsonValue::as_str);
            Some((
                Cid::from_str(cid).ok()?,
                mime_type.unwrap_or("application/octet-stream"),
            ))
        })
        .collect();
    refs.into_iter()
        .map(|(cid, mime_type)| PreparedBlobRef {
            cid,
            mime_type: mime_type.to_string(),
            constraints: BlobConstraint {
                max_size: None,
                accept: None,
            },
        })
        .collect()
}

/// The blob CIDs referenced by a record.
pub fn blob_cids_in_record(record: &JsonValue) -> Vec<String> {
    blob_refs_in_record(record)
        .into_iter()
        .map(|blob| blob.cid.to_string())
        .collect()
}

/// The CID of a blob referenced in the form used before references were
/// typed: an object of exactly `cid` and `mimeType`.
pub fn legacy_blob_in_record(record: &JsonValue) -> Option<&str> {
    objects_in_record(record).into_iter().find_map(|object| {
        let cid = object.get("cid")?.as_str()?;
        object.get("mimeType")?.as_str()?;
        (object.len() == 2 && Cid::from_str(cid).is_ok()).then_some(cid)
    })
}

/// Who was in a space when it was deleted: the DIDs on its member list and
/// in its writer set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedSpace {
    pub members: Vec<String>,
    pub writers: Vec<String>,
}

/// Reader/writer for one actor's permissioned repos and (when the actor is a
/// space authority) its space definitions.
#[derive(Clone)]
pub struct SpaceStore {
    pub did: String,
    db: ActorDb,
    /// Where notices that must be delivered reliably are kept, when the
    /// server has one; without it they are retried in-process.
    outbox: Option<crate::notice_outbox::NoticeOutbox>,
    /// As for [`crate::actor_store::blob::BlobReader`].
    coexistence: bool,
}

struct PreparedSpaceWrite {
    collection: String,
    rkey: String,
    /// `(cid, cbor bytes, blob cids)` for create/update, `None` for delete.
    new: Option<(String, Vec<u8>, Vec<String>)>,
    action: PreparedAction,
    swap_cid: Option<Option<String>>,
}

#[derive(Clone, Copy, PartialEq)]
enum PreparedAction {
    Create,
    Update,
    Delete,
}

impl SpaceStore {
    pub fn new(did: String, db: ActorDb) -> Self {
        SpaceStore {
            did,
            db,
            outbox: None,
            coexistence: false,
        }
    }

    pub fn with_coexistence(mut self, coexistence: bool) -> Self {
        self.coexistence = coexistence;
        self
    }

    pub fn with_outbox(mut self, outbox: Option<crate::notice_outbox::NoticeOutbox>) -> Self {
        self.outbox = outbox;
        self
    }

    pub fn outbox(&self) -> Option<&crate::notice_outbox::NoticeOutbox> {
        self.outbox.as_ref()
    }

    /// Apply a batch of writes to one space's repo in a single transaction:
    /// evolve the LtHash state, upsert/delete record rows, append oplog rows
    /// sharing one fresh rev, track blob refs, record the blobs `promoted` for
    /// the writes, and compact the oplog beyond `window` rows.
    pub async fn apply_writes(
        &self,
        space: &SpaceId,
        writes: Vec<SpaceWrite>,
        promoted: Vec<PromotedBlob>,
        window: usize,
    ) -> Result<SpaceCommitResult> {
        let prepared = prepare_writes(writes)?;
        let space = space.clone();
        let coexistence = self.coexistence;
        self.db
            .tx(move |tx| {
                record_promotions_in(tx, &promoted, coexistence, &rsky_common::now())?;
                apply_writes_tx(tx, &space, &prepared, window, coexistence)
            })
            .await
    }

    pub async fn repo_state(&self, space_uri: &str) -> Result<Option<SpaceRepoState>> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT space_uri, authority, rev, lthash_state, oplog_floor_rev, deleted \
                         FROM space_repo WHERE space_uri = ?1",
                        [&space_uri],
                        |row| {
                            Ok(SpaceRepoState {
                                space_uri: row.get(0)?,
                                authority: row.get(1)?,
                                rev: row.get(2)?,
                                lthash_state: row.get(3)?,
                                oplog_floor_rev: row.get(4)?,
                                deleted: row.get::<_, i64>(5)? != 0,
                            })
                        },
                    )
                    .optional()?)
            })
            .await
    }

    /// Repo state, erroring on missing/deleted repos.
    pub async fn live_repo_state(&self, space_uri: &str) -> Result<SpaceRepoState> {
        let state = self
            .repo_state(space_uri)
            .await?
            .ok_or_else(|| SpaceStoreError::RepoNotFound(space_uri.to_string()))?;
        if state.deleted {
            return Err(SpaceStoreError::SpaceDeleted(space_uri.to_string()).into());
        }
        Ok(state)
    }

    pub async fn get_record(
        &self,
        space_uri: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<SpaceRecordRow>> {
        let (space_uri, collection, rkey) = (
            space_uri.to_string(),
            collection.to_string(),
            rkey.to_string(),
        );
        self.db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT collection, rkey, cid, rev, value FROM space_record \
                         WHERE space_uri = ?1 AND collection = ?2 AND rkey = ?3",
                        params![space_uri, collection, rkey],
                        row_to_record,
                    )
                    .optional()?)
            })
            .await
    }

    /// List records ordered by `(collection, rkey)`. The cursor is the last
    /// returned `collection/rkey` path.
    /// The collections the repo in `space_uri` holds records in, in order.
    pub async fn list_collections(&self, space_uri: &str) -> Result<Vec<String>> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT collection FROM space_record \
                     WHERE space_uri = ?1 ORDER BY collection",
                )?;
                let collections = stmt
                    .query_map(params![space_uri], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(collections)
            })
            .await
    }

    pub async fn list_records(
        &self,
        space_uri: &str,
        collection: Option<String>,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<SpaceRecordRow>> {
        let space_uri = space_uri.to_string();
        // A cursor is `collection/rkey`, which is what this read answers with.
        // Dropping one that does not parse would serve the first page to a
        // caller that asked to continue, and nothing would say so.
        let cursor = match cursor.as_deref() {
            None => None,
            Some(raw) => match raw.split_once('/') {
                Some((c, r)) if !c.is_empty() && !r.is_empty() => {
                    Some((c.to_string(), r.to_string()))
                }
                _ => return Err(SpaceStoreError::InvalidCursor(raw.to_string()).into()),
            },
        };
        self.db
            .run(move |conn| {
                let mut sql = String::from(
                    "SELECT collection, rkey, cid, rev, value FROM space_record WHERE space_uri = ?1",
                );
                let mut args: Vec<Box<dyn rusqlite::ToSql>> =
                    vec![Box::new(space_uri.clone())];
                if let Some(ref collection) = collection {
                    sql.push_str(" AND collection = ?2");
                    args.push(Box::new(collection.clone()));
                }
                if let Some((ref c, ref r)) = cursor {
                    let base = args.len();
                    sql.push_str(&format!(
                        " AND (collection > ?{0} OR (collection = ?{0} AND rkey > ?{1}))",
                        base + 1,
                        base + 2
                    ));
                    args.push(Box::new(c.clone()));
                    args.push(Box::new(r.clone()));
                }
                sql.push_str(&format!(" ORDER BY collection, rkey LIMIT {limit}"));
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())),
                        row_to_record,
                    )?
                    .collect::<Result<Vec<SpaceRecordRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Every record in a repo, in `(collection, rkey)` order (CAR export).
    pub async fn all_records(&self, space_uri: &str) -> Result<Vec<SpaceRecordRow>> {
        self.list_records(space_uri, None, usize::MAX >> 1, None)
            .await
    }

    /// Oplog entries after `since` (all history when `None`), paginated by row
    /// id. Errors with [`SpaceStoreError::HistoryUnavailable`] when compaction
    /// dropped revisions at or after the requested start.
    pub async fn list_repo_ops(
        &self,
        space_uri: &str,
        since: Option<String>,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<SpaceOplogRow>, bool)> {
        let state = self.live_repo_state(space_uri).await?;
        if let Some(floor) = state.oplog_floor_rev {
            match since {
                Some(ref since) if since.as_str() >= floor.as_str() => {}
                _ => return Err(SpaceStoreError::HistoryUnavailable.into()),
            }
        }
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT o.id, o.rev, o.collection, o.rkey, o.cid, o.prev, \
                            (SELECT r.value FROM space_record r \
                             WHERE r.space_uri = o.space_uri AND r.collection = o.collection \
                               AND r.rkey = o.rkey AND r.cid = o.cid) \
                     FROM space_oplog o \
                     WHERE o.space_uri = ?1 AND (?2 IS NULL OR o.rev > ?2) \
                       AND (?3 IS NULL OR o.id > ?3) \
                     ORDER BY o.id LIMIT ?4",
                )?;
                let mut rows = stmt
                    .query_map(
                        params![space_uri, since, cursor, (limit + 1) as i64],
                        |row| {
                            Ok(SpaceOplogRow {
                                id: row.get(0)?,
                                rev: row.get(1)?,
                                collection: row.get(2)?,
                                rkey: row.get(3)?,
                                cid: row.get(4)?,
                                prev: row.get(5)?,
                                value: row.get(6)?,
                            })
                        },
                    )?
                    .collect::<Result<Vec<SpaceOplogRow>, rusqlite::Error>>()?;
                let has_more = rows.len() > limit;
                rows.truncate(limit);
                Ok((rows, has_more))
            })
            .await
    }

    /// Space URIs the actor holds a live repo in, ordered for pagination.
    /// One page of the spaces the caller holds a repo in, each with its
    /// authority and creation time so the handler can render the viewer's
    /// relationship to it. Optionally narrowed to a single space type.
    pub async fn list_spaces(
        &self,
        limit: usize,
        cursor: Option<String>,
        space_type: Option<String>,
        authority: Option<String>,
    ) -> Result<Vec<(String, String, String)>> {
        // The cursor is a space uri this read answered with. Compared with
        // SQL `>` against an opaque string, any value "works": one that is
        // not a space uri sorts past every row and the caller is handed an
        // empty page, which reads exactly like the end of the list.
        if let Some(ref raw) = cursor {
            if SpaceId::parse(raw).is_err() {
                return Err(SpaceStoreError::InvalidCursor(raw.clone()).into());
            }
        }
        self.db
            .run(move |conn| {
                // A space is listed when the caller holds a repo in it, when
                // the caller anchors it, or when the caller was enrolled --
                // membership must be discoverable before the first write.
                let mut stmt = conn.prepare(
                    "SELECT space_uri, authority, created_at FROM (\
                       SELECT space_uri, authority, space_type, created_at \
                         FROM space_repo WHERE deleted = 0 \
                       UNION \
                       SELECT d.space_uri, \
                              substr(d.space_uri, 6, instr(substr(d.space_uri, 6), '/') - 1), \
                              d.space_type, d.created_at \
                         FROM space_def d WHERE d.deleted = 0 \
                       UNION \
                       SELECT space_uri, authority, space_type, created_at \
                         FROM space_joined \
                     ) \
                     WHERE (?1 IS NULL OR space_uri > ?1) \
                     AND (?2 IS NULL OR space_type = ?2) \
                     AND (?3 IS NULL OR authority = ?3) \
                     GROUP BY space_uri \
                     ORDER BY space_uri LIMIT ?4",
                )?;
                let rows = stmt
                    .query_map(
                        params![cursor, space_type, authority, limit as i64],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )?
                    .collect::<Result<Vec<(String, String, String)>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// One page of the CIDs of blobs referenced by records in a space,
    /// ordered by CID so the cursor is the last one returned.
    pub async fn list_space_blobs(
        &self,
        space_uri: &str,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Vec<String>> {
        let (space_uri, cursor) = (space_uri.to_string(), cursor.unwrap_or_default());
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT blob_cid FROM space_blob_ref \
                     WHERE space_uri = ?1 AND blob_cid > ?2 \
                     ORDER BY blob_cid LIMIT ?3",
                )?;
                let rows = stmt
                    .query_map(params![space_uri, cursor, limit as i64], |row| row.get(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Whether a blob is referenced by a record in any of this actor's spaces.
    ///
    /// `uploadBlob` has no space in hand: after a migration the records are
    /// already imported and the blob is being copied over, so the question is
    /// whether anything in this store still wants it.
    pub async fn any_space_references_blob(&self, blob_cid: &str) -> Result<bool> {
        let blob_cid = blob_cid.to_string();
        self.db
            .run(move |conn| {
                let count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM space_blob_ref WHERE blob_cid = ?1",
                    params![blob_cid],
                    |row| row.get(0),
                )?;
                Ok(count > 0)
            })
            .await
    }

    /// Whether a blob is referenced by any record in the space.
    pub async fn space_references_blob(&self, space_uri: &str, blob_cid: &str) -> Result<bool> {
        let (space_uri, blob_cid) = (space_uri.to_string(), blob_cid.to_string());
        self.db
            .run(move |conn| {
                let count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM space_blob_ref WHERE space_uri = ?1 AND blob_cid = ?2",
                    params![space_uri, blob_cid],
                    |row| row.get(0),
                )?;
                Ok(count > 0)
            })
            .await
    }

    /// Delete a space this account is the authority for: tombstone its
    /// definition and delete the authority's own repo in it -- its records,
    /// blob references and operation log -- in one transaction (0016 beta,
    /// §Space deletion). The repo's row stays, empty and flagged deleted, as
    /// the record of the deletion the beta has the authority keep, so reads
    /// answer `SpaceDeleted`. Blobs that nothing else references are released.
    ///
    /// Together, because `deleteSpace` answers a retry from the tombstone
    /// alone. Were the two separate, a delete that stopped between them would
    /// be reported as done ever after, with the records still stored.
    ///
    /// The member list and the writer set go with it, and are answered as
    /// they stood: a member added a moment before is in the list, and none
    /// can be added after. A second delete finds neither.
    pub async fn delete_space(&self, space_uri: &str) -> Result<DeletedSpace> {
        let space_uri = space_uri.to_string();
        let empty = LtHash::new().state_bytes().to_vec();
        let coexistence = self.coexistence;
        self.db
            .tx(move |tx| {
                let dids = |table: &str| {
                    query_strings(
                        tx,
                        &format!("SELECT did FROM {table} WHERE space_uri = ?1"),
                        &[&space_uri],
                    )
                };
                let deleted = DeletedSpace {
                    members: dids("space_member")?,
                    writers: dids("space_writer")?,
                };
                tx.execute(
                    "UPDATE space_def SET deleted = 1 WHERE space_uri = ?1",
                    [&space_uri],
                )?;
                let dereferenced = dereference_space_blobs_in(tx, &space_uri)?;
                release_blobs_in(tx, &dereferenced, coexistence, &rsky_common::now())?;
                for table in [
                    "space_record",
                    "space_oplog",
                    "space_member",
                    "space_writer",
                ] {
                    tx.execute(
                        &format!("DELETE FROM {table} WHERE space_uri = ?1"),
                        [&space_uri],
                    )?;
                }
                tx.execute(
                    "UPDATE space_repo SET deleted = 1, lthash_state = ?2 WHERE space_uri = ?1",
                    params![space_uri, empty],
                )?;
                Ok(deleted)
            })
            .await
    }

    /// Flag a member's repo as belonging to a deleted space. Never erases
    /// records: the data is the member's own (spec §Space deletion).
    pub async fn flag_repo_deleted(&self, space_uri: &str) -> Result<bool> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let n = conn.execute(
                    "UPDATE space_repo SET deleted = 1 WHERE space_uri = ?1",
                    [&space_uri],
                )?;
                Ok(n > 0)
            })
            .await
    }

    // ---- repo-level write notifications ----

    pub async fn register_repo_notify(
        &self,
        space_uri: &str,
        subscriber: &Subscriber,
        expires_at: &str,
    ) -> Result<()> {
        let (space_uri, endpoint, service, expires_at) = (
            space_uri.to_string(),
            subscriber.endpoint.clone(),
            subscriber.service.clone(),
            expires_at.to_string(),
        );
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO space_repo_notify (space_uri, endpoint, expires_at, service) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (space_uri, endpoint) DO UPDATE SET \
                     expires_at = excluded.expires_at, service = excluded.service",
                    params![space_uri, endpoint, expires_at, service],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn unregister_repo_notify(&self, space_uri: &str, endpoint: &str) -> Result<()> {
        let (space_uri, endpoint) = (space_uri.to_string(), endpoint.to_string());
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM space_repo_notify WHERE space_uri = ?1 AND endpoint = ?2",
                    params![space_uri, endpoint],
                )?;
                Ok(())
            })
            .await
    }

    /// Drop every write-notification registration this store holds for a
    /// space: syncers registered with it as the space's host, and subscribers
    /// registered on its repo there. Returns how many were removed.
    ///
    /// For a deleted space, whose notifications have all been sent: nothing
    /// will be written there again, and `registerNotify` refuses a deleted
    /// space, so a registration left behind would only sit until it expired.
    /// The deletion notice reads its recipients before this runs.
    pub async fn clear_notify_registrations(&self, space_uri: &str) -> Result<usize> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let host = conn.execute(
                    "DELETE FROM space_host_reg WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                let repo = conn.execute(
                    "DELETE FROM space_repo_notify WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                Ok(host + repo)
            })
            .await
    }

    /// Unexpired repo-notify subscribers for a space.
    pub async fn repo_notify_endpoints(
        &self,
        space_uri: &str,
        now: &str,
    ) -> Result<Vec<Subscriber>> {
        let (space_uri, now) = (space_uri.to_string(), now.to_string());
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT endpoint, service FROM space_repo_notify \
                     WHERE space_uri = ?1 AND expires_at > ?2 ORDER BY endpoint",
                )?;
                let rows = stmt
                    .query_map(params![space_uri, now], Subscriber::from_row)?
                    .collect::<Result<Vec<Subscriber>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    // ---- space-host role: definitions, members, writers, syncers, jti ----

    pub async fn create_space_def(&self, def: SpaceDefRow) -> Result<()> {
        self.ensure_json_policies().await?;
        let created_at = rsky_common::now();
        self.db
            .run(move |conn| {
                let existing: Option<i64> = conn
                    .query_row(
                        "SELECT deleted FROM space_def WHERE space_uri = ?1",
                        [&def.space_uri],
                        |row| row.get(0),
                    )
                    .optional()?;
                match existing {
                    Some(0) => {
                        return Err(SpaceStoreError::RecordExists(def.space_uri.clone()).into())
                    }
                    Some(_) => {
                        return Err(SpaceStoreError::SpaceDeleted(def.space_uri.clone()).into())
                    }
                    None => {}
                }
                conn.execute(
                    "INSERT INTO space_def \
                     (space_uri, space_type, skey, policy, deleted, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                    params![
                        def.space_uri,
                        def.space_type,
                        def.skey,
                        serde_json::to_string(&def.policy).expect("policy object"),
                        created_at
                    ],
                )?;
                Ok(())
            })
            .await
    }

    /// The space's latest revision: the newest writer-set update's. `None`
    /// before its first update.
    pub async fn latest_space_rev(&self, space_uri: &str) -> Result<Option<String>> {
        let (space_rev, _) = self.writer_columns().await?;
        let sql = format!("SELECT MAX({space_rev}) FROM space_writer WHERE space_uri = ?1");
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let latest: Option<String> =
                    conn.query_row(&sql, params![space_uri], |row| row.get(0))?;
                Ok(latest.filter(|rev| !rev.is_empty()))
            })
            .await
    }

    pub async fn get_space_def(&self, space_uri: &str) -> Result<Option<SpaceDefRow>> {
        // The policy is read through the same expression migration 006
        // writes, so a store from before it answers what it would answer
        // migrated, without being written to.
        let sql = format!(
            "SELECT space_uri, space_type, skey, {}, deleted FROM space_def WHERE space_uri = ?1",
            crate::actor_store::db::json_policy_expr!()
        );
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let row = conn
                    .query_row(&sql, [&space_uri], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    })
                    .optional()?;
                let Some((space_uri, space_type, skey, policy, deleted)) = row else {
                    return Ok(None);
                };
                Ok(Some(SpaceDefRow {
                    space_uri,
                    space_type,
                    skey,
                    policy: serde_json::from_str(&policy)?,
                    deleted: deleted != 0,
                }))
            })
            .await
    }

    /// A space definition that exists and is not deleted.
    pub async fn live_space_def(&self, space_uri: &str) -> Result<SpaceDefRow> {
        let def = self
            .get_space_def(space_uri)
            .await?
            .ok_or_else(|| SpaceStoreError::SpaceNotFound(space_uri.to_string()))?;
        if def.deleted {
            return Err(SpaceStoreError::SpaceDeleted(space_uri.to_string()).into());
        }
        Ok(def)
    }

    pub async fn update_space_def(&self, def: SpaceDefRow) -> Result<()> {
        self.ensure_json_policies().await?;
        self.db
            .run(move |conn| {
                let n = conn.execute(
                    "UPDATE space_def SET policy = ?2 \
                     WHERE space_uri = ?1 AND deleted = 0",
                    params![
                        def.space_uri,
                        serde_json::to_string(&def.policy).expect("policy object"),
                    ],
                )?;
                if n == 0 {
                    return Err(SpaceStoreError::SpaceNotFound(def.space_uri.clone()).into());
                }
                Ok(())
            })
            .await
    }

    /// `putMember` semantics: add a member or replace their `read`/`write`
    /// access together, restamping the row's rev and timestamp.
    pub async fn put_member(
        &self,
        space_uri: &str,
        did: &str,
        read: bool,
        write: bool,
    ) -> Result<()> {
        // Writing the per-member flags needs them to exist; a read of this
        // table no longer brings the store forward.
        self.ensure_json_policies().await?;
        let (space_uri, did) = (space_uri.to_string(), did.to_string());
        self.db
            .tx(move |tx| {
                require_not_deleted(tx, &space_uri)?;
                put_member_row(tx, &space_uri, &did, read, write)
            })
            .await
    }

    pub async fn remove_member(&self, space_uri: &str, did: &str) -> Result<()> {
        let (space_uri, did) = (space_uri.to_string(), did.to_string());
        self.db
            .run(move |conn| {
                let n = conn.execute(
                    "DELETE FROM space_member WHERE space_uri = ?1 AND did = ?2",
                    params![space_uri, did],
                )?;
                if n == 0 {
                    return Err(SpaceStoreError::MemberNotFound(did.clone()).into());
                }
                Ok(())
            })
            .await
    }

    /// `putMembers`: [`SpaceStore::put_member`] for each entry, in one
    /// transaction, so a failure partway leaves the list as it was.
    pub async fn put_members(
        &self,
        space_uri: &str,
        members: Vec<(String, bool, bool)>,
    ) -> Result<()> {
        self.ensure_json_policies().await?;
        let space_uri = space_uri.to_string();
        self.db
            .tx(move |tx| {
                require_not_deleted(tx, &space_uri)?;
                for (did, read, write) in &members {
                    put_member_row(tx, &space_uri, did, *read, *write)?;
                }
                Ok(())
            })
            .await
    }

    /// `removeMembers`: drop each DID from the member list in one
    /// transaction, giving the ones that were members. A DID that is not a
    /// member is ignored.
    pub async fn remove_members(&self, space_uri: &str, dids: Vec<String>) -> Result<Vec<String>> {
        let space_uri = space_uri.to_string();
        self.db
            .tx(move |tx| {
                let mut removed = Vec::new();
                for did in &dids {
                    let n = tx.execute(
                        "DELETE FROM space_member WHERE space_uri = ?1 AND did = ?2",
                        params![space_uri, did],
                    )?;
                    if n > 0 {
                        removed.push(did.clone());
                    }
                }
                Ok(removed)
            })
            .await
    }

    /// A member's `read`/`write` booleans, `None` for a non-member.
    pub async fn member_access(&self, space_uri: &str, did: &str) -> Result<Option<(bool, bool)>> {
        let (read, write) = self.member_access_columns().await?;
        let sql =
            format!("SELECT {read}, {write} FROM space_member WHERE space_uri = ?1 AND did = ?2");
        let (space_uri, did) = (space_uri.to_string(), did.to_string());
        self.db
            .run(move |conn| {
                Ok(conn
                    .query_row(&sql, params![space_uri, did], |row| {
                        Ok((row.get::<_, i64>(0)? != 0, row.get::<_, i64>(1)? != 0))
                    })
                    .optional()?)
            })
            .await
    }

    /// Drop the whole member list: a policy migration discards the previous
    /// policy's state (spec §Space policy).
    pub async fn clear_members(&self, space_uri: &str) -> Result<()> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM space_member WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                Ok(())
            })
            .await
    }

    /// Remove `did` from the writer set (`com.atproto.space.removeWriter`, and
    /// the `removeMember`/`putMember` write-revocation SHOULD), sequenced like
    /// a write (0016 beta, proposal §The sync boundary): its row is marked
    /// removed and takes the space's next revision, which is answered. `None`
    /// when it was not in the writer set. An authorized write adds it back.
    pub async fn remove_writer(&self, space_uri: &str, did: &str) -> Result<Option<WriterAdvance>> {
        self.ensure_sequenced_writer_set().await?;
        let (space_uri, did) = (space_uri.to_string(), did.to_string());
        self.db
            .tx(move |tx| {
                collect_removed_writers(tx, &space_uri)?;
                let latest: Option<String> = tx.query_row(
                    "SELECT MAX(space_rev) FROM space_writer WHERE space_uri = ?1",
                    params![space_uri],
                    |row| row.get(0),
                )?;
                let latest = latest.filter(|latest| !latest.is_empty());
                let space_rev = latest
                    .clone()
                    .and_then(|latest| rsky_common::tid::TID::next_str(Some(latest)).ok())
                    .map_or_else(|| rsky_common::tid::TID::next_str(None), Ok)?;
                let changed = tx.execute(
                    "UPDATE space_writer SET removed = 1, space_rev = ?3 \
                     WHERE space_uri = ?1 AND did = ?2 AND removed = 0",
                    params![space_uri, did, space_rev],
                )?;
                Ok((changed > 0).then_some(WriterAdvance {
                    space_rev,
                    prev_space_rev: latest,
                }))
            })
            .await
    }

    /// Replace a space's definition, member list and writer set from an
    /// `importSpaceMeta` archive, in one transaction (reference `manager.ts`
    /// `importSpaceMeta`): a failure partway leaves the space as it was. A
    /// deleted space is not brought back.
    ///
    /// A writer that comes with its space revision (the 0016 beta archive's
    /// `spaceRev`) keeps it, so listWriters reads the same after a migration;
    /// the others take the next revisions after them, as an accepted update
    /// would.
    pub async fn import_meta(
        &self,
        def: SpaceDefRow,
        members: Vec<(String, bool, bool)>,
        writers: Vec<ImportedWriter>,
    ) -> Result<()> {
        self.ensure_json_policies().await?;
        self.ensure_sequenced_writer_set().await?;
        let created_at = rsky_common::now();
        let policy = serde_json::to_string(&def.policy).expect("policy object");
        self.db
            .tx(move |tx| {
                let deleted: Option<i64> = tx
                    .query_row(
                        "SELECT deleted FROM space_def WHERE space_uri = ?1",
                        [&def.space_uri],
                        |row| row.get(0),
                    )
                    .optional()?;
                match deleted {
                    None => {
                        tx.execute(
                            "INSERT INTO space_def \
                             (space_uri, space_type, skey, policy, deleted, created_at) \
                             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                            params![def.space_uri, def.space_type, def.skey, policy, created_at],
                        )?;
                    }
                    Some(0) => {
                        tx.execute(
                            "UPDATE space_def SET policy = ?2 WHERE space_uri = ?1",
                            params![def.space_uri, policy],
                        )?;
                    }
                    Some(_) => {
                        return Err(SpaceStoreError::SpaceNotFound(def.space_uri.clone()).into())
                    }
                }
                tx.execute(
                    "DELETE FROM space_member WHERE space_uri = ?1",
                    params![def.space_uri],
                )?;
                for (did, read, write) in &members {
                    put_member_row(tx, &def.space_uri, did, *read, *write)?;
                }
                tx.execute(
                    "DELETE FROM space_writer WHERE space_uri = ?1",
                    params![def.space_uri],
                )?;
                for writer in writers.iter().filter(|w| w.space_rev.is_some()) {
                    tx.execute(
                        "INSERT INTO space_writer (space_uri, did, rev, hash, space_rev) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            def.space_uri,
                            writer.did,
                            writer.rev,
                            writer.hash,
                            writer.space_rev
                        ],
                    )?;
                }
                for writer in writers.iter().filter(|w| w.space_rev.is_none()) {
                    upsert_writer_row(
                        tx,
                        &def.space_uri,
                        &writer.did,
                        &writer.rev,
                        writer.hash.clone(),
                    )?;
                }
                Ok(())
            })
            .await
    }

    /// `clearRecords`: drop every record except the `keep` collections (the
    /// published policy/member records in the authority's own repo), advance
    /// to a fresh rev whose digest covers only what remains, and empty the
    /// operation log (spec §Repo lifecycle).
    pub async fn clear_repo(&self, space: &SpaceId, keep: &[&str]) -> Result<SpaceCommitResult> {
        let rev = TID::next_str(None)?;
        let keep = serde_json::to_string(keep)?;
        let space_uri = space.uri();
        let (authority, space_type, skey) = (
            space.authority.clone(),
            space.space_type.clone(),
            space.skey.clone(),
        );
        let coexistence = self.coexistence;
        self.db
            .tx(move |tx| {
                let dereferenced = query_strings(
                    tx,
                    "DELETE FROM space_blob_ref WHERE space_uri = ?1 \
                     AND collection NOT IN (SELECT value FROM json_each(?2)) \
                     RETURNING blob_cid",
                    &[&space_uri, &keep],
                )?;
                release_blobs_in(tx, &dereferenced, coexistence, &rsky_common::now())?;
                tx.execute(
                    "DELETE FROM space_record WHERE space_uri = ?1 \
                     AND collection NOT IN (SELECT value FROM json_each(?2))",
                    params![space_uri, keep],
                )?;
                let mut lthash = LtHash::new();
                let mut kept = tx.prepare(
                    "SELECT collection, rkey, cid FROM space_record WHERE space_uri = ?1",
                )?;
                let mut kept = kept.query([&space_uri])?;
                while let Some(record) = kept.next()? {
                    let (collection, rkey, cid): (String, String, String) =
                        (record.get(0)?, record.get(1)?, record.get(2)?);
                    lthash.add(&element(&collection, &rkey, &cid));
                }
                tx.execute(
                    "DELETE FROM space_oplog WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                let state = lthash.state_bytes().to_vec();
                let n = tx.execute(
                    "UPDATE space_repo SET rev = ?2, lthash_state = ?3, oplog_floor_rev = NULL \
                     WHERE space_uri = ?1",
                    params![space_uri, rev, state],
                )?;
                if n == 0 {
                    tx.execute(
                        "INSERT INTO space_repo \
                         (space_uri, authority, space_type, skey, rev, lthash_state, oplog_floor_rev, deleted, created_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 0, ?7)",
                        params![space_uri, authority, space_type, skey, rev, state, rsky_common::now()],
                    )?;
                }
                Ok(SpaceCommitResult {
                    rev: rev.clone(),
                    hash: lthash.hash(),
                    results: Vec::new(),
                })
            })
            .await
    }

    /// Replace a repo wholesale from an imported archive (spec §Repo
    /// lifecycle): drop records, blob refs, and the oplog, rebuild under a
    /// fresh rev. The digest is recomputed from the imported records, so a
    /// well-formed archive lands on the commit data it carried. `published`
    /// (the authority's policy and member records, republished from its
    /// configuration) is then applied as a commit of its own, in the same
    /// transaction, so a failure leaves the repo as it was (reference
    /// `importRepo.ts`). `promoted` holds the blobs promoted for `records`.
    pub async fn replace_repo(
        &self,
        space: &SpaceId,
        records: Vec<ImportedRecord>,
        promoted: Vec<PromotedBlob>,
        published: Vec<SpaceWrite>,
        window: usize,
    ) -> Result<SpaceCommitResult> {
        let rev = TID::next_str(None)?;
        let published = prepare_writes(published)?;
        let space = space.clone();
        let coexistence = self.coexistence;
        self.db
            .tx(move |tx| {
                let space_uri = space.uri();
                let now = rsky_common::now();
                tx.execute(
                    "DELETE FROM space_record WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                let dereferenced = dereference_space_blobs_in(tx, &space_uri)?;
                tx.execute(
                    "DELETE FROM space_oplog WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                let mut lthash = LtHash::new();
                for record in &records {
                    tx.execute(
                        "INSERT INTO space_record (space_uri, collection, rkey, cid, rev, value) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            space_uri,
                            record.collection,
                            record.rkey,
                            record.cid,
                            rev,
                            record.bytes
                        ],
                    )?;
                    for blob_cid in &record.blob_cids {
                        tx.execute(
                            "INSERT OR IGNORE INTO space_blob_ref (space_uri, blob_cid, collection, rkey) \
                             VALUES (?1, ?2, ?3, ?4)",
                            params![space_uri, blob_cid, record.collection, record.rkey],
                        )?;
                    }
                    lthash.add(&element(&record.collection, &record.rkey, &record.cid));
                }
                record_promotions_in(tx, &promoted, coexistence, &now)?;
                release_blobs_in(tx, &dereferenced, coexistence, &now)?;
                let state = lthash.state_bytes().to_vec();
                let n = tx.execute(
                    "UPDATE space_repo SET rev = ?2, lthash_state = ?3, oplog_floor_rev = NULL \
                     WHERE space_uri = ?1",
                    params![space_uri, rev, state],
                )?;
                if n == 0 {
                    tx.execute(
                        "INSERT INTO space_repo \
                         (space_uri, authority, space_type, skey, rev, lthash_state, oplog_floor_rev, deleted, created_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 0, ?7)",
                        params![
                            space_uri,
                            space.authority,
                            space.space_type,
                            space.skey,
                            rev,
                            state,
                            now
                        ],
                    )?;
                }
                if !published.is_empty() {
                    return apply_writes_tx(tx, &space, &published, window, coexistence);
                }
                Ok(SpaceCommitResult {
                    rev: rev.clone(),
                    hash: lthash.hash(),
                    results: Vec::new(),
                })
            })
            .await
    }

    pub async fn list_members(
        &self,
        space_uri: &str,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<MemberRow>> {
        // The cursor is a member DID, compared with SQL `>`. Anything else
        // sorts past every row and answers an empty page, which a caller
        // cannot tell from the end of the list.
        if let Some(ref raw) = cursor {
            if !raw.starts_with("did:") {
                return Err(SpaceStoreError::InvalidCursor(raw.clone()).into());
            }
        }
        let (read, write) = self.member_access_columns().await?;
        let sql = format!(
            "SELECT did, {read}, {write}, member_rev, added_at FROM space_member \
             WHERE space_uri = ?1 AND (?2 IS NULL OR did > ?2) \
             ORDER BY did LIMIT ?3"
        );
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(params![space_uri, cursor, limit as i64], |row| {
                        Ok(MemberRow {
                            did: row.get(0)?,
                            read: row.get::<_, i64>(1)? != 0,
                            write: row.get::<_, i64>(2)? != 0,
                            member_rev: row.get(3)?,
                            added_at: row.get(4)?,
                        })
                    })?
                    .collect::<Result<Vec<MemberRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Record that this account was enrolled in a space, so `listSpaces` can
    /// surface it before the account's first write creates a repo row.
    pub async fn record_joined(&self, space: &SpaceId) -> Result<()> {
        let (space_uri, authority, space_type) = (
            space.uri(),
            space.authority.clone(),
            space.space_type.clone(),
        );
        let created_at = rsky_common::now();
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT OR IGNORE INTO space_joined \
                     (space_uri, authority, space_type, created_at) VALUES (?1, ?2, ?3, ?4)",
                    params![space_uri, authority, space_type, created_at],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn remove_joined(&self, space_uri: &str) -> Result<()> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM space_joined WHERE space_uri = ?1",
                    params![space_uri],
                )?;
                Ok(())
            })
            .await
    }

    /// Bring the writer set's schema up to the sequenced one (migration 008)
    /// if this store predates it.
    ///
    /// The writer set is maintained and read through the authority's store
    /// opened for reading, and a store migrates only when opened for writing.
    /// So an authority that has not written since an upgrade would otherwise
    /// serve a writer set its schema cannot express. `space_writer` is an
    /// rsky-only table, which no other implementation reads; the migration runs
    /// through the ordinary migrator, so it is recorded as on any write.
    async fn ensure_sequenced_writer_set(&self) -> Result<()> {
        // 009, sequenced removals, is the latest migration of the writer set:
        // a store that has it has 008 too.
        self.migrate_unless_column("space_writer", "removed").await
    }

    /// Bring the policy schema up to the JSON one (migration 006) if this
    /// store predates it, before a policy is written.
    ///
    /// Space definitions are written through the authority's store opened for
    /// reading too. A JSON policy written into an older store would otherwise
    /// sit under the legacy schema until something else migrated the store
    /// (e.g. the writer set above), and 006 would then convert it a second
    /// time.
    async fn ensure_json_policies(&self) -> Result<()> {
        self.migrate_unless_column("space_member", "read").await
    }

    /// Run the actor-store migrations if `table` lacks `column`, the mark of
    /// the migration a caller needs. Only a write may call this: it writes to
    /// the store, which a read-only process cannot do.
    async fn migrate_unless_column(&self, table: &'static str, column: &'static str) -> Result<()> {
        if !self.has_column(table, column).await? {
            crate::db::migrator::migrate_to_latest(
                &self.db,
                crate::actor_store::db::ACTOR_DB_MIGRATION_SET,
            )
            .await?;
        }
        Ok(())
    }

    async fn has_column(&self, table: &'static str, column: &'static str) -> Result<bool> {
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
                let has = stmt
                    .query_map([table], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?
                    .iter()
                    .any(|name| name == column);
                Ok(has)
            })
            .await
    }

    /// How to read a writer's space revision and removal mark, as
    /// `(space_rev, removed)` SQL expressions.
    ///
    /// Before migrations 008 and 009 neither column exists. A read may not
    /// add them — a read-only process serves a directory another process
    /// writes, and never migrates a store — so it derives them the way 008
    /// does: a revision that is a TID carries forward, anything else sorts
    /// first, and nothing is removed, because the old schema deleted a
    /// removed writer's row instead of marking it.
    async fn writer_columns(&self) -> Result<(&'static str, &'static str)> {
        Ok(if self.has_column("space_writer", "removed").await? {
            ("space_rev", "removed")
        } else {
            (
                concat!(
                    "(CASE WHEN rev GLOB '",
                    crate::actor_store::db::tid_glob!(),
                    "' THEN rev ELSE '' END)"
                ),
                "0",
            )
        })
    }

    /// How to read a member's `read`/`write`, as SQL expressions. Before
    /// migration 006 there are no flags, and a member could do both; 006's
    /// defaults give exactly that to every row it finds.
    async fn member_access_columns(&self) -> Result<(&'static str, &'static str)> {
        Ok(if self.has_column("space_member", "read").await? {
            ("read", "write")
        } else {
            ("1", "1")
        })
    }

    /// Record that `did`'s repo advanced to `rev` (with commit digest `hash`,
    /// hex) in the space's writer set.
    ///
    /// An update that does not move the writer forward is ignored, as the
    /// proposal asks of write notifications ("updates with a lower or equal
    /// revision should be ignored"). The one exception is the same revision
    /// arriving with a digest the row lacked, which fills it in. Returns the
    /// space revisions an accepted update was assigned, for a forward to
    /// syncers; `None` when it was ignored.
    pub async fn upsert_writer(
        &self,
        space_uri: &str,
        did: &str,
        rev: &str,
        hash: Option<String>,
    ) -> Result<Option<WriterAdvance>> {
        self.ensure_sequenced_writer_set().await?;
        let (space_uri, did, rev) = (space_uri.to_string(), did.to_string(), rev.to_string());
        self.db
            .tx(move |tx| {
                require_not_deleted(tx, &space_uri)?;
                upsert_writer_row(tx, &space_uri, &did, &rev, hash.clone())
            })
            .await
    }

    /// The writer set in ascending space revision, after `cursor` (a space
    /// revision, exclusive).
    pub async fn list_writers(
        &self,
        space_uri: &str,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<SpaceWriterRow>> {
        let (space_rev, removed) = self.writer_columns().await?;
        let sql = format!(
            "SELECT did, rev, hash, {space_rev} FROM space_writer WHERE space_uri = ?1 \
             AND {removed} = 0 \
             AND (?2 IS NULL OR {space_rev} > ?2) ORDER BY {space_rev}, did LIMIT ?3"
        );
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(params![space_uri, cursor, limit as i64], |row| {
                        Ok(SpaceWriterRow {
                            did: row.get(0)?,
                            rev: row.get(1)?,
                            hash: row.get(2)?,
                            space_rev: row.get(3)?,
                        })
                    })?
                    .collect::<Result<Vec<SpaceWriterRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// The writer set as the 0016 beta's listWriters gives it: each repo's
    /// latest update after space revision `cursor` (exclusive), a write or a
    /// removal, ordered by space revision.
    pub async fn list_writer_feed(
        &self,
        space_uri: &str,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<WriterFeedRow>> {
        let (space_rev, removed) = self.writer_columns().await?;
        let sql = format!(
            "SELECT did, rev, hash, {space_rev}, {removed} FROM space_writer \
             WHERE space_uri = ?1 AND (?2 IS NULL OR {space_rev} > ?2) \
             ORDER BY {space_rev}, did LIMIT ?3"
        );
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(params![space_uri, cursor, limit as i64], |row| {
                        Ok(WriterFeedRow {
                            writer: SpaceWriterRow {
                                did: row.get(0)?,
                                rev: row.get(1)?,
                                hash: row.get(2)?,
                                space_rev: row.get(3)?,
                            },
                            removed: row.get::<_, i64>(4)? != 0,
                        })
                    })?
                    .collect::<Result<Vec<WriterFeedRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Whether `endpoint` and `token` already hold a registration for the
    /// space (0016 beta, proposal §Registering for notifications), lapsed or
    /// not. A store that never registered one has no table for them.
    pub async fn sync_registration_exists(
        &self,
        space_uri: &str,
        endpoint: &str,
        token: &str,
    ) -> Result<bool> {
        let (space_uri, endpoint, token) = (
            space_uri.to_string(),
            endpoint.to_string(),
            token.to_string(),
        );
        self.db
            .run(move |conn| {
                let has_table = conn
                    .query_row(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        [SYNC_REGISTRATION_TABLE],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !has_table {
                    return Ok(false);
                }
                Ok(conn
                    .query_row(
                        "SELECT 1 FROM space_sync_registration \
                         WHERE space_uri = ?1 AND endpoint = ?2 AND token = ?3",
                        params![space_uri, endpoint, token],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some())
            })
            .await
    }

    /// Register, or renew, `endpoint` and `token` for the space until
    /// `expires_at`, the expiry of the credential its authorization issued.
    /// The table is made by the first registration.
    pub async fn put_sync_registration(
        &self,
        space_uri: &str,
        endpoint: &str,
        token: &str,
        expires_at: &str,
        jti: &str,
    ) -> Result<()> {
        let (space_uri, endpoint, token, expires_at, jti) = (
            space_uri.to_string(),
            endpoint.to_string(),
            token.to_string(),
            expires_at.to_string(),
            jti.to_string(),
        );
        let created_at = rsky_common::now();
        self.db
            .run(move |conn| {
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS space_sync_registration (\
                     space_uri TEXT NOT NULL, \
                     endpoint TEXT NOT NULL, \
                     token TEXT NOT NULL, \
                     expires_at TEXT NOT NULL, \
                     created_at TEXT NOT NULL, \
                     expiry_notified INTEGER NOT NULL DEFAULT 0, \
                     jti TEXT NOT NULL DEFAULT '', \
                     PRIMARY KEY (space_uri, endpoint, token))",
                    [],
                )?;
                // A renewal is a fresh registration: its next lapse is told
                // again.
                conn.execute(
                    "INSERT INTO space_sync_registration \
                     (space_uri, endpoint, token, expires_at, created_at, jti) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT (space_uri, endpoint, token) DO UPDATE SET \
                     expires_at = excluded.expires_at, expiry_notified = 0, jti = excluded.jti",
                    params![space_uri, endpoint, token, expires_at, created_at, jti],
                )?;
                Ok(())
            })
            .await
    }

    /// Drop the registration for `endpoint` and `token`: its syncer was
    /// denied when it reauthorized with it (0016 beta, §Registering for
    /// notifications).
    pub async fn drop_sync_registration(
        &self,
        space_uri: &str,
        endpoint: &str,
        token: &str,
    ) -> Result<()> {
        let (space_uri, endpoint, token) = (
            space_uri.to_string(),
            endpoint.to_string(),
            token.to_string(),
        );
        self.db
            .run(move |conn| {
                if has_sync_registration_table(conn)? {
                    conn.execute(
                        "DELETE FROM space_sync_registration \
                         WHERE space_uri = ?1 AND endpoint = ?2 AND token = ?3",
                        params![space_uri, endpoint, token],
                    )?;
                }
                Ok(())
            })
            .await
    }

    /// Drop the registrations whose latest authorization issued one of
    /// `jtis`, now revoked (0016 beta, §Registering for notifications).
    pub async fn drop_sync_registrations_for(
        &self,
        space_uri: &str,
        jtis: Vec<String>,
    ) -> Result<()> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                if has_sync_registration_table(conn)? {
                    for jti in &jtis {
                        conn.execute(
                            "DELETE FROM space_sync_registration \
                             WHERE space_uri = ?1 AND jti = ?2",
                            params![space_uri, jti],
                        )?;
                    }
                }
                Ok(())
            })
            .await
    }

    /// Every 0016 beta registration for the space, active or lapsed. None
    /// when the store never registered one.
    pub async fn sync_registrations(&self, space_uri: &str) -> Result<Vec<SyncRegistration>> {
        let space_uri = space_uri.to_string();
        self.db
            .run(move |conn| {
                let has_table = conn
                    .query_row(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        [SYNC_REGISTRATION_TABLE],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !has_table {
                    return Ok(Vec::new());
                }
                let mut stmt = conn.prepare(
                    "SELECT endpoint, token, expires_at, expiry_notified \
                     FROM space_sync_registration WHERE space_uri = ?1 \
                     ORDER BY endpoint, token",
                )?;
                let rows = stmt
                    .query_map([&space_uri], |row| {
                        Ok(SyncRegistration {
                            endpoint: row.get(0)?,
                            token: row.get(1)?,
                            expires_at: row.get(2)?,
                            expiry_notified: row.get::<_, i64>(3)? != 0,
                        })
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
    }

    /// Drop a registration that lapsed and has had its expiry notice, so a
    /// space does not carry it on every write for ever
    /// (0016 beta, §Registering for notifications).
    ///
    /// `expires_at` is checked again here: a syncer that reauthorized since
    /// the notice has a later expiry, and keeps its registration.
    pub async fn remove_lapsed_sync_registration(
        &self,
        space_uri: &str,
        endpoint: &str,
        token: &str,
        now: &str,
    ) -> Result<()> {
        let (space_uri, endpoint, token, now) = (
            space_uri.to_string(),
            endpoint.to_string(),
            token.to_string(),
            now.to_string(),
        );
        self.db
            .run(move |conn| {
                if has_sync_registration_table(conn)? {
                    conn.execute(
                        "DELETE FROM space_sync_registration \
                         WHERE space_uri = ?1 AND endpoint = ?2 AND token = ?3 \
                         AND expiry_notified = 1 AND expires_at <= ?4",
                        params![space_uri, endpoint, token, now],
                    )?;
                }
                Ok(())
            })
            .await
    }

    /// Record that a lapsed registration was sent its expiry notice; answers
    /// whether this call recorded it (and so should send it).
    pub async fn mark_expiry_notified(
        &self,
        space_uri: &str,
        endpoint: &str,
        token: &str,
    ) -> Result<bool> {
        let (space_uri, endpoint, token) = (
            space_uri.to_string(),
            endpoint.to_string(),
            token.to_string(),
        );
        self.db
            .run(move |conn| {
                let changed = conn.execute(
                    "UPDATE space_sync_registration SET expiry_notified = 1 \
                     WHERE space_uri = ?1 AND endpoint = ?2 AND token = ?3 \
                     AND expiry_notified = 0",
                    params![space_uri, endpoint, token],
                )?;
                Ok(changed == 1)
            })
            .await
    }

    pub async fn register_host_notify(
        &self,
        space_uri: &str,
        subscriber: &Subscriber,
        expires_at: &str,
    ) -> Result<()> {
        let (space_uri, endpoint, service, expires_at) = (
            space_uri.to_string(),
            subscriber.endpoint.clone(),
            subscriber.service.clone(),
            expires_at.to_string(),
        );
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO space_host_reg (space_uri, endpoint, expires_at, service) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (space_uri, endpoint) DO UPDATE SET \
                     expires_at = excluded.expires_at, service = excluded.service",
                    params![space_uri, endpoint, expires_at, service],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn unregister_host_notify(&self, space_uri: &str, endpoint: &str) -> Result<()> {
        let (space_uri, endpoint) = (space_uri.to_string(), endpoint.to_string());
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM space_host_reg WHERE space_uri = ?1 AND endpoint = ?2",
                    params![space_uri, endpoint],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn host_notify_endpoints(
        &self,
        space_uri: &str,
        now: &str,
    ) -> Result<Vec<Subscriber>> {
        let (space_uri, now) = (space_uri.to_string(), now.to_string());
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT endpoint, service FROM space_host_reg \
                     WHERE space_uri = ?1 AND expires_at > ?2 ORDER BY endpoint",
                )?;
                let rows = stmt
                    .query_map(params![space_uri, now], Subscriber::from_row)?
                    .collect::<Result<Vec<Subscriber>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Single-use nonce tracking. Returns true when `jti` was unseen; expired
    /// entries are purged opportunistically.
    pub async fn consume_jti(&self, jti: &str, exp: i64, now: i64) -> Result<bool> {
        let jti = jti.to_string();
        self.db
            .run(move |conn| {
                conn.execute("DELETE FROM space_used_jti WHERE exp < ?1", [now])?;
                let inserted = conn.execute(
                    "INSERT OR IGNORE INTO space_used_jti (jti, exp) VALUES (?1, ?2)",
                    params![jti, exp],
                )?;
                Ok(inserted > 0)
            })
            .await
    }
}

fn row_to_record(row: &rusqlite::Row) -> Result<SpaceRecordRow, rusqlite::Error> {
    Ok(SpaceRecordRow {
        collection: row.get(0)?,
        rkey: row.get(1)?,
        cid: row.get(2)?,
        rev: row.get(3)?,
        value: row.get(4)?,
    })
}

/// Encode each write's record, for [`apply_writes_tx`].
fn prepare_writes(writes: Vec<SpaceWrite>) -> Result<Vec<PreparedSpaceWrite>> {
    writes
        .into_iter()
        .map(|write| {
            let (action, new, swap_cid) = match &write {
                SpaceWrite::Create { value, .. } => (PreparedAction::Create, Some(value), None),
                SpaceWrite::Update {
                    value, swap_cid, ..
                } => (PreparedAction::Update, Some(value), Some(swap_cid.clone())),
                SpaceWrite::Delete { swap_cid, .. } => {
                    (PreparedAction::Delete, None, Some(swap_cid.clone()))
                }
            };
            let new = match new {
                Some(value) => {
                    let (cid, bytes) = encode_record(value)?;
                    Some((cid, bytes, blob_cids_in_record(value)))
                }
                None => None,
            };
            Ok(PreparedSpaceWrite {
                collection: write.collection().to_string(),
                rkey: write.rkey().to_string(),
                new,
                action,
                swap_cid,
            })
        })
        .collect::<Result<Vec<PreparedSpaceWrite>>>()
}

/// `putMember` semantics: add a member or replace their `read`/`write`
/// access together, restamping the row's rev and timestamp.
fn put_member_row(
    conn: &rusqlite::Connection,
    space_uri: &str,
    did: &str,
    read: bool,
    write: bool,
) -> Result<()> {
    let member_rev = TID::next_str(None)?;
    let added_at = rsky_common::now();
    conn.execute(
        "INSERT INTO space_member (space_uri, did, read, write, member_rev, added_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(space_uri, did) DO UPDATE SET \
         read = excluded.read, write = excluded.write, \
         member_rev = excluded.member_rev, added_at = excluded.added_at",
        params![
            space_uri,
            did,
            read as i64,
            write as i64,
            member_rev,
            added_at
        ],
    )?;
    Ok(())
}

/// Refuse a change to a space its authority has deleted, as part of the
/// transaction making it.
fn require_not_deleted(tx: &Transaction, space_uri: &str) -> Result<()> {
    let deleted: Option<bool> = tx
        .query_row(
            "SELECT deleted FROM space_def WHERE space_uri = ?1",
            [space_uri],
            |row| row.get(0),
        )
        .optional()?;
    if deleted == Some(true) {
        return Err(SpaceStoreError::SpaceDeleted(space_uri.to_string()).into());
    }
    Ok(())
}

/// Whether the store has made its registration table (made by the first
/// registration).
fn has_sync_registration_table(conn: &rusqlite::Connection) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [SYNC_REGISTRATION_TABLE],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// How long a removed repo stays in the writer set before it may be
/// collected (0016 beta, §The sync boundary: "at least 72 hrs"). A syncer
/// whose last space revision is older lists the whole writer set instead.
const REMOVED_WRITER_RETENTION: std::time::Duration = std::time::Duration::from_secs(72 * 3600);

/// Collect `space_uri`'s removed writers whose removal, read from its space
/// revision (a TID), is older than [`REMOVED_WRITER_RETENTION`]. Run as the
/// writer set is written to; no notification is sent.
fn collect_removed_writers(conn: &rusqlite::Connection, space_uri: &str) -> Result<()> {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .saturating_sub(REMOVED_WRITER_RETENTION)
        .as_micros() as usize;
    let cutoff = TID::from_time(micros, 0).to_string();
    conn.execute(
        "DELETE FROM space_writer WHERE space_uri = ?1 AND removed = 1 AND space_rev < ?2",
        params![space_uri, cutoff],
    )?;
    Ok(())
}

/// [`SpaceStore::upsert_writer`] on a connection or transaction.
fn upsert_writer_row(
    conn: &rusqlite::Connection,
    space_uri: &str,
    did: &str,
    rev: &str,
    hash: Option<String>,
) -> Result<Option<WriterAdvance>> {
    collect_removed_writers(conn, space_uri)?;
    // Each accepted update takes the next space revision: a TID after the
    // space's latest, so the writer set reads as a feed.
    let latest: Option<String> = conn.query_row(
        "SELECT MAX(space_rev) FROM space_writer WHERE space_uri = ?1",
        params![space_uri],
        |row| row.get(0),
    )?;
    let latest = latest.filter(|latest| !latest.is_empty());
    let space_rev = latest
        .clone()
        .and_then(|latest| rsky_common::tid::TID::next_str(Some(latest)).ok())
        .map_or_else(|| rsky_common::tid::TID::next_str(None), Ok)?;
    let changed = conn.execute(
        "INSERT INTO space_writer (space_uri, did, rev, hash, space_rev) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT (space_uri, did) DO UPDATE \
         SET rev = excluded.rev, hash = excluded.hash, space_rev = excluded.space_rev, \
         removed = 0 \
         WHERE excluded.rev > space_writer.rev \
            OR (excluded.rev = space_writer.rev \
                AND space_writer.hash IS NULL AND excluded.hash IS NOT NULL)",
        params![space_uri, did, rev, hash, space_rev],
    )?;
    Ok((changed > 0).then_some(WriterAdvance {
        space_rev,
        prev_space_rev: latest,
    }))
}

/// Removes a space's blob references and answers the blobs they named.
fn dereference_space_blobs_in(tx: &Transaction, space_uri: &str) -> Result<Vec<String>> {
    query_strings(
        tx,
        "DELETE FROM space_blob_ref WHERE space_uri = ?1 RETURNING blob_cid",
        &[space_uri],
    )
}

fn apply_writes_tx(
    tx: &Transaction,
    space: &SpaceId,
    writes: &[PreparedSpaceWrite],
    window: usize,
    coexistence: bool,
) -> Result<SpaceCommitResult> {
    let space_uri = space.uri();
    let space_uri = space_uri.as_str();
    let existing: Option<(String, Vec<u8>, i64)> = tx
        .query_row(
            "SELECT rev, lthash_state, deleted FROM space_repo WHERE space_uri = ?1",
            [space_uri],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let (prev_rev, mut lthash) = match existing {
        Some((_, _, deleted)) if deleted != 0 => {
            return Err(SpaceStoreError::SpaceDeleted(space_uri.to_string()).into())
        }
        Some((rev, state, _)) => {
            let mut buf = [0u8; 2048];
            buf.copy_from_slice(&state);
            (Some(rev), LtHash::from_state_bytes(&buf))
        }
        None => (None, LtHash::new()),
    };
    let rev = TID::next_str(prev_rev.clone())?;
    let now = rsky_common::now();
    let mut dereferenced = Vec::new();
    let mut results = Vec::with_capacity(writes.len());
    for write in writes {
        let path = format!("{}/{}", write.collection, write.rkey);
        let current: Option<String> = tx
            .query_row(
                "SELECT cid FROM space_record WHERE space_uri = ?1 AND collection = ?2 AND rkey = ?3",
                params![space_uri, write.collection, write.rkey],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(ref swap) = write.swap_cid {
            if swap.is_some() && *swap != current {
                return Err(SpaceStoreError::InvalidSwap(current).into());
            }
        }
        match write.action {
            PreparedAction::Create if current.is_some() => {
                return Err(SpaceStoreError::RecordExists(path).into())
            }
            PreparedAction::Update | PreparedAction::Delete if current.is_none() => {
                return Err(SpaceStoreError::RecordNotFound(path).into())
            }
            _ => {}
        }
        if let Some(ref old_cid) = current {
            lthash.remove(&element(&write.collection, &write.rkey, old_cid));
            dereferenced.extend(query_strings(
                tx,
                "DELETE FROM space_blob_ref \
                 WHERE space_uri = ?1 AND collection = ?2 AND rkey = ?3 RETURNING blob_cid",
                &[space_uri, &write.collection, &write.rkey],
            )?);
        }
        match &write.new {
            Some((cid, bytes, blob_cids)) => {
                lthash.add(&element(&write.collection, &write.rkey, cid));
                tx.execute(
                    "INSERT INTO space_record (space_uri, collection, rkey, cid, rev, value) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT (space_uri, collection, rkey) \
                     DO UPDATE SET cid = excluded.cid, rev = excluded.rev, value = excluded.value",
                    params![space_uri, write.collection, write.rkey, cid, rev, bytes],
                )?;
                for blob_cid in blob_cids {
                    tx.execute(
                        "INSERT OR IGNORE INTO space_blob_ref (space_uri, blob_cid, collection, rkey) \
                         VALUES (?1, ?2, ?3, ?4)",
                        params![space_uri, blob_cid, write.collection, write.rkey],
                    )?;
                }
            }
            None => {
                tx.execute(
                    "DELETE FROM space_record WHERE space_uri = ?1 AND collection = ?2 AND rkey = ?3",
                    params![space_uri, write.collection, write.rkey],
                )?;
            }
        }
        let cid = write.new.as_ref().map(|(cid, _, _)| cid.clone());
        tx.execute(
            "INSERT INTO space_oplog (space_uri, rev, collection, rkey, cid, prev) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![space_uri, rev, write.collection, write.rkey, cid, current],
        )?;
        results.push(SpaceWriteResult {
            collection: write.collection.clone(),
            rkey: write.rkey.clone(),
            cid,
            prev: current,
        });
    }
    release_blobs_in(tx, &dereferenced, coexistence, &now)?;
    let state = lthash.state_bytes().to_vec();
    if prev_rev.is_some() {
        tx.execute(
            "UPDATE space_repo SET rev = ?2, lthash_state = ?3 WHERE space_uri = ?1",
            params![space_uri, rev, state],
        )?;
    } else {
        tx.execute(
            "INSERT INTO space_repo \
             (space_uri, authority, space_type, skey, rev, lthash_state, oplog_floor_rev, deleted, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 0, ?7)",
            params![
                space_uri,
                space.authority,
                space.space_type,
                space.skey,
                rev,
                state,
                now
            ],
        )?;
    }
    compact_oplog(tx, space_uri, window)?;
    Ok(SpaceCommitResult {
        rev,
        hash: lthash.hash(),
        results,
    })
}

/// Keep at most `window` oplog rows per space, dropping whole revisions from
/// the oldest end and advancing `oplog_floor_rev` to the newest dropped rev.
fn compact_oplog(tx: &Transaction, space_uri: &str, window: usize) -> Result<()> {
    let cutoff_rev: Option<String> = tx
        .query_row(
            "SELECT rev FROM space_oplog WHERE space_uri = ?1 \
             ORDER BY id DESC LIMIT 1 OFFSET ?2",
            params![space_uri, (window - 1) as i64],
            |row| row.get(0),
        )
        .optional()?;
    let Some(cutoff_rev) = cutoff_rev else {
        return Ok(());
    };
    let floor: Option<String> = tx.query_row(
        "SELECT MAX(rev) FROM space_oplog WHERE space_uri = ?1 AND rev < ?2",
        params![space_uri, cutoff_rev],
        |row| row.get(0),
    )?;
    let Some(floor) = floor else {
        return Ok(());
    };
    tx.execute(
        "DELETE FROM space_oplog WHERE space_uri = ?1 AND rev < ?2",
        params![space_uri, cutoff_rev],
    )?;
    tx.execute(
        "UPDATE space_repo SET oplog_floor_rev = ?2 WHERE space_uri = ?1",
        params![space_uri, floor],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
