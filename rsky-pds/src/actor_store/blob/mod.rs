use crate::actor_store::blobstore::BlobStore;
use crate::actor_store::db::{ActorDb, Blob as BlobRow};
use crate::actor_store::repo::sql_repo::placeholders;
use crate::image;
use anyhow::{bail, Result};
use aws_sdk_s3::primitives::ByteStream;
use futures::try_join;
use lexicon_cid::Cid;
use rsky_common::ipld::sha256_to_cid;
use rsky_common::now;
use rsky_lexicon::blob_refs::BlobRef;
use rsky_lexicon::com::atproto::admin::StatusAttr;
use rsky_lexicon::com::atproto::repo::ListMissingBlobsRefRecordBlob;
use rsky_repo::types::{BlobConstraint, PreparedBlobRef, PreparedWrite};
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

pub struct BlobMetadata {
    pub temp_key: String,
    pub size: i64,
    pub cid: Cid,
    pub mime_type: String,
    pub width: Option<i32>,
    pub height: Option<i32>,
}

pub struct BlobReader {
    pub blobstore: Arc<dyn BlobStore>,
    pub db: ActorDb,
    /// Another implementation may still serve this store's objects, so
    /// nothing is deleted from object storage; dereferenced objects are
    /// journaled for a collector that runs once that is no longer true.
    pub coexistence: bool,
    /// Blobs of this actor still queued for a scan are not deleted.
    pub scan_hold: Option<(crate::blob_scan::queue::ScanQueue, String)>,
}

/// The state of one journaled unit of object-storage work. Every variant
/// is classified as terminal or not, and the drain and convergence
/// predicates use the classification rather than a list, so a variant added
/// later cannot escape them unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobWorkState {
    /// The object is dereferenced and will be deleted by the worker.
    DeletePending,
    /// The object is dereferenced but stays until a collector runs after
    /// every other implementation sharing the store is gone.
    GcDeferred,
    /// A taken-down object whose permanent copy is missing is being
    /// restored from quarantine; the row carries the moderation version the
    /// restoration was requested under.
    RestorePending,
    /// A newer moderation decision made the row moot.
    Superseded,
    Done,
    /// The collector is confirming the object is still unreferenced.
    Checking,
    /// The collector has journaled a delete attempt and sent it.
    Issuing,
    /// The delete's outcome is unknown; the key must not be reused.
    Ambiguous,
    /// The store refused the delete; the collector tries again later.
    Failed,
    /// The key was retired to the generation registry after an ambiguous
    /// delete; the next upload of the content lands at a new generation.
    Retired,
    /// An operator recorded that the object is abandoned where it is.
    Orphaned,
}

impl BlobWorkState {
    pub const ALL: [BlobWorkState; 11] = [
        BlobWorkState::DeletePending,
        BlobWorkState::GcDeferred,
        BlobWorkState::RestorePending,
        BlobWorkState::Superseded,
        BlobWorkState::Done,
        BlobWorkState::Checking,
        BlobWorkState::Issuing,
        BlobWorkState::Ambiguous,
        BlobWorkState::Failed,
        BlobWorkState::Retired,
        BlobWorkState::Orphaned,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BlobWorkState::DeletePending => "delete-pending",
            BlobWorkState::GcDeferred => "gc-deferred",
            BlobWorkState::RestorePending => "restore-pending",
            BlobWorkState::Superseded => "superseded",
            BlobWorkState::Done => "done",
            BlobWorkState::Checking => "checking",
            BlobWorkState::Issuing => "issuing",
            BlobWorkState::Ambiguous => "ambiguous",
            BlobWorkState::Failed => "failed",
            BlobWorkState::Retired => "retired",
            BlobWorkState::Orphaned => "orphaned",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|state| state.as_str() == value)
            .ok_or_else(|| anyhow::anyhow!("unknown blob work state: {value}"))
    }

    /// Whether the row needs no further action from any worker. A drain,
    /// hand-back, or convergence check waits only on non-terminal rows.
    pub fn is_terminal(self) -> bool {
        match self {
            BlobWorkState::DeletePending
            | BlobWorkState::RestorePending
            | BlobWorkState::Checking
            | BlobWorkState::Issuing
            | BlobWorkState::Ambiguous
            | BlobWorkState::Failed => false,
            BlobWorkState::GcDeferred
            | BlobWorkState::Superseded
            | BlobWorkState::Done
            | BlobWorkState::Retired
            | BlobWorkState::Orphaned => true,
        }
    }
}

/// Which object a `blob_work` row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobWorkKind {
    Permanent,
    Temp,
    Quarantine,
}

impl BlobWorkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BlobWorkKind::Permanent => "permanent",
            BlobWorkKind::Temp => "temp",
            BlobWorkKind::Quarantine => "quarantine",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "permanent" => Ok(BlobWorkKind::Permanent),
            "temp" => Ok(BlobWorkKind::Temp),
            "quarantine" => Ok(BlobWorkKind::Quarantine),
            other => bail!("unknown blob work kind: {other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobWork {
    pub id: i64,
    pub kind: BlobWorkKind,
    /// The CID of a permanent or quarantined object, or the temporary key of
    /// a temp object.
    pub key: String,
    pub cid: Option<String>,
    pub state: BlobWorkState,
    /// For a restoration, the moderation version it was requested under.
    pub version: Option<i64>,
    pub created_at: String,
}

/// How long one journaled deletion or restoration may keep the store's writes
/// waiting.
const BLOB_WORK_TIMEOUT: Duration = Duration::from_secs(60);

/// Where a restoration stopped; tests stop after a step to stand in for a
/// crash there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStep {
    Copied,
    Confirmed,
}

/// What a scanner's rejection of a blob came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanRejection {
    /// The blob is taken down and its object, if any, is in quarantine.
    Applied,
    /// A moderation decision was made on the blob after it was queued for
    /// the scan, and stands.
    Superseded,
}

/// A blob promoted out of temporary storage before a write's transaction;
/// the transaction records the promotion by clearing its temporary key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedBlob {
    pub cid: Cid,
    pub temp_key: String,
}

const SELECT_BLOB_WORK: &str =
    "SELECT id, kind, key, cid, state, version, \"createdAt\" FROM blob_work";

fn blob_work_from_row(row: &rusqlite::Row) -> Result<BlobWork> {
    Ok(BlobWork {
        id: row.get(0)?,
        kind: BlobWorkKind::parse(&row.get::<_, String>(1)?)?,
        key: row.get(2)?,
        cid: row.get(3)?,
        state: BlobWorkState::parse(&row.get::<_, String>(4)?)?,
        version: row.get(5)?,
        created_at: row.get(6)?,
    })
}
pub(crate) fn insert_blob_work_in(
    conn: &rusqlite::Connection,
    kind: BlobWorkKind,
    key: &str,
    cid: Option<&str>,
    state: BlobWorkState,
    version: Option<i64>,
    now: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO blob_work (kind, key, cid, state, version, \"createdAt\", \"updatedAt\") \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        rusqlite::params![kind.as_str(), key, cid, state.as_str(), version, now],
    )?;
    Ok(())
}

fn set_blob_work_state_in(
    conn: &rusqlite::Connection,
    id: i64,
    state: BlobWorkState,
    now: &str,
) -> Result<()> {
    conn.execute(
        "UPDATE blob_work SET state = ?1, \"updatedAt\" = ?2 WHERE id = ?3",
        rusqlite::params![state.as_str(), now, id],
    )?;
    Ok(())
}

/// Advances the blob's moderation version and marks every restoration
/// requested under an earlier version moot; returns the new version.
fn bump_moderation_version_in(conn: &rusqlite::Connection, cid: &str, now: &str) -> Result<i64> {
    conn.execute(
        "INSERT INTO blob_moderation (cid, version) VALUES (?1, 1) \
         ON CONFLICT (cid) DO UPDATE SET version = version + 1",
        [cid],
    )?;
    let version: i64 = conn.query_row(
        "SELECT version FROM blob_moderation WHERE cid = ?1",
        [cid],
        |row| row.get(0),
    )?;
    conn.execute(
        "UPDATE blob_work SET state = ?1, \"updatedAt\" = ?2 WHERE cid = ?3 AND state = ?4",
        rusqlite::params![
            BlobWorkState::Superseded.as_str(),
            now,
            cid,
            BlobWorkState::RestorePending.as_str()
        ],
    )?;
    Ok(version)
}

/// Clears the takedown only if no newer moderation decision was made since
/// `version`; returns whether it did.
fn clear_takedown_at_version_in(
    conn: &rusqlite::Connection,
    cid: &str,
    version: i64,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE blob SET \"takedownRef\" = NULL WHERE cid = ?1 \
         AND (SELECT version FROM blob_moderation WHERE cid = ?1) = ?2",
        rusqlite::params![cid, version],
    )?;
    Ok(changed == 1)
}

pub(crate) fn query_strings<P: rusqlite::ToSql>(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[P],
) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<String>, rusqlite::Error>>()?;
    Ok(rows)
}

fn written_blobs(writes: &[PreparedWrite]) -> Vec<(&PreparedBlobRef, &str)> {
    writes
        .iter()
        .flat_map(|write| match write {
            PreparedWrite::Create(w) | PreparedWrite::Update(w) => {
                w.blobs.iter().map(|blob| (blob, w.uri.as_str())).collect()
            }
            PreparedWrite::Delete(_) => Vec::new(),
        })
        .collect()
}

/// Removes the associations of the records a set of writes deletes or
/// replaces, and answers the blobs they named.
fn dereference_blobs_in(
    conn: &rusqlite::Connection,
    writes: &[PreparedWrite],
) -> Result<Vec<String>> {
    let uris: Vec<&str> = writes
        .iter()
        .filter_map(|w| match w {
            PreparedWrite::Delete(w) => Some(w.uri.as_str()),
            PreparedWrite::Update(w) => Some(w.uri.as_str()),
            PreparedWrite::Create(_) => None,
        })
        .collect();
    query_strings(
        conn,
        &format!(
            "DELETE FROM record_blob WHERE \"recordUri\" IN ({}) RETURNING \"blobCid\"",
            placeholders(uris.len())
        ),
        &uris,
    )
}

/// Drops the registration of each blob in `cids` that no record names any
/// more, public or in a space, and journals its object for deletion or
/// deferred collection. A taken-down blob keeps its registration, so the
/// takedown outlives the records and the content cannot be uploaded again. Runs in the transaction that removed the references,
/// after any new ones were added. Answers the blobs it released.
pub(crate) fn release_blobs_in(
    conn: &rusqlite::Connection,
    cids: &[String],
    coexistence: bool,
    now: &str,
) -> Result<Vec<String>> {
    if cids.is_empty() {
        return Ok(vec![]);
    }
    let released = query_strings(
        conn,
        "DELETE FROM blob WHERE cid IN (SELECT value FROM json_each(?1)) \
         AND \"takedownRef\" IS NULL \
         AND NOT EXISTS (SELECT 1 FROM record_blob WHERE \"blobCid\" = blob.cid) \
         AND NOT EXISTS (SELECT 1 FROM space_blob_ref WHERE blob_cid = blob.cid) \
         RETURNING cid",
        &[serde_json::to_string(cids)?],
    )?;
    let state = if coexistence {
        BlobWorkState::GcDeferred
    } else {
        BlobWorkState::DeletePending
    };
    for cid in &released {
        insert_blob_work_in(
            conn,
            BlobWorkKind::Permanent,
            cid,
            Some(cid),
            state,
            None,
            now,
        )?;
    }
    Ok(released)
}

/// Releases a blob whose takedown was just cleared if no record names it
/// any more: the takedown kept its registration when its last record was
/// deleted. An upload still in temporary storage is left as it is.
fn release_cleared_in(
    conn: &rusqlite::Connection,
    cid: &str,
    coexistence: bool,
    now: &str,
) -> Result<()> {
    let promoted = query_strings(
        conn,
        "SELECT cid FROM blob WHERE cid = ?1 AND \"tempKey\" IS NULL",
        &[cid],
    )?;
    release_blobs_in(conn, &promoted, coexistence, now)?;
    Ok(())
}

/// Records promotions: each temporary key is cleared, and under coexistence
/// the temporary object, which was copied rather than moved, is left for
/// the collector.
pub(crate) fn record_promotions_in(
    conn: &rusqlite::Connection,
    promoted: &[PromotedBlob],
    coexistence: bool,
    now: &str,
) -> Result<()> {
    for blob in promoted {
        let recorded = conn.execute(
            "UPDATE blob SET \"tempKey\" = NULL WHERE cid = ?1 AND \"tempKey\" = ?2",
            rusqlite::params![blob.cid.to_string(), blob.temp_key],
        )?;
        if coexistence && recorded > 0 {
            insert_blob_work_in(
                conn,
                BlobWorkKind::Temp,
                &blob.temp_key,
                Some(&blob.cid.to_string()),
                BlobWorkState::GcDeferred,
                None,
                now,
            )?;
        }
    }
    Ok(())
}

/// Records a write's blob effects on a connection inside a transaction:
/// promoted blobs lose their temporary key, the written records are
/// associated with their blobs, and blobs nothing names any more are
/// released. Answers the blobs it released.
pub fn apply_write_blobs_in(
    conn: &rusqlite::Connection,
    writes: &[PreparedWrite],
    promoted: &[PromotedBlob],
    coexistence: bool,
    now: &str,
) -> Result<Vec<String>> {
    let dereferenced = dereference_blobs_in(conn, writes)?;
    record_promotions_in(conn, promoted, coexistence, now)?;
    let mut associate = conn.prepare_cached(
        "INSERT INTO record_blob (\"blobCid\", \"recordUri\") VALUES (?1, ?2) \
         ON CONFLICT DO NOTHING",
    )?;
    for (blob, uri) in written_blobs(writes) {
        associate.execute(rusqlite::params![blob.cid.to_string(), uri])?;
    }
    release_blobs_in(conn, &dereferenced, coexistence, now)
}

pub struct ListMissingBlobsOpts {
    pub cursor: Option<String>,
    pub limit: u16,
}

pub struct ListBlobsOpts {
    pub since: Option<String>,
    pub cursor: Option<String>,
    pub limit: u16,
}

pub struct GetBlobOutput {
    pub size: i64,
    pub mime_type: Option<String>,
    pub stream: ByteStream,
}

pub struct GetBlobMetadataOutput {
    pub size: i64,
    pub mime_type: Option<String>,
}

fn blob_from_row(row: &rusqlite::Row) -> Result<BlobRow, rusqlite::Error> {
    Ok(BlobRow {
        cid: row.get("cid")?,
        mime_type: row.get("mimeType")?,
        size: row.get("size")?,
        temp_key: row.get("tempKey")?,
        width: row.get("width")?,
        height: row.get("height")?,
        created_at: row.get("createdAt")?,
        takedown_ref: row.get("takedownRef")?,
    })
}

// Handles blob metadata rows in the per-actor db plus blobstore lifecycle
impl BlobReader {
    pub fn new(blobstore: Arc<dyn BlobStore>, db: ActorDb, coexistence: bool) -> Self {
        BlobReader {
            blobstore,
            db,
            coexistence,
            scan_hold: None,
        }
    }

    pub async fn get_blob_metadata(&self, cid: Cid) -> Result<GetBlobMetadataOutput> {
        let found: Option<BlobRow> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT * FROM blob WHERE cid = ?1 AND \"takedownRef\" IS NULL \
                         AND \"tempKey\" IS NULL",
                        [cid.to_string()],
                        blob_from_row,
                    )
                    .optional()?)
            })
            .await?;
        match found {
            None => Err(crate::actor_store::blobstore::BlobNotFoundError.into()),
            Some(found) => Ok(GetBlobMetadataOutput {
                size: found.size,
                mime_type: Some(found.mime_type),
            }),
        }
    }

    pub async fn get_blob(&self, cid: Cid) -> Result<GetBlobOutput> {
        let metadata = self.get_blob_metadata(cid).await?;
        let blob_stream = self.blobstore.get_stream(cid).await?;
        Ok(GetBlobOutput {
            size: metadata.size,
            mime_type: metadata.mime_type,
            stream: blob_stream,
        })
    }

    pub async fn get_records_for_blob(&self, cid: Cid) -> Result<Vec<String>> {
        self.db
            .run(move |conn| {
                let mut stmt =
                    conn.prepare("SELECT \"recordUri\" FROM record_blob WHERE \"blobCid\" = ?1")?;
                let rows = stmt
                    .query_map([cid.to_string()], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    /// Whether any record in the **public** repo references this blob.
    ///
    /// `record_blob` holds links from public records only -- a space record's
    /// blobs are tracked by the space store, not here -- so this is the test
    /// for "may the public sync surface serve it". The reference gates
    /// `sync.getBlob` on the same predicate (`hasRecordsForBlob`).
    pub async fn has_records_for_blob(&self, cid: Cid) -> Result<bool> {
        self.db
            .run(move |conn| {
                let referenced: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM record_blob WHERE \"blobCid\" = ?1)",
                    [cid.to_string()],
                    |row| row.get(0),
                )?;
                Ok(referenced)
            })
            .await
    }

    pub async fn upload_blob_and_get_metadata(
        &self,
        user_suggested_mime: String,
        bytes: Vec<u8>,
    ) -> Result<BlobMetadata> {
        let size = bytes.len() as i64;
        let (temp_key, sha256, img_info, sniffed_mime) = try_join!(
            self.blobstore.put_temp(bytes.clone()),
            sha256_stream(bytes.clone()),
            image::maybe_get_info(bytes.clone()),
            image::mime_type_from_bytes(bytes.clone())
        )?;
        let cid = sha256_to_cid(sha256);
        let mime_type = sniffed_mime.unwrap_or(user_suggested_mime);

        Ok(BlobMetadata {
            temp_key,
            size,
            cid,
            mime_type,
            width: img_info.as_ref().map(|info| info.width as i32),
            height: img_info.map(|info| info.height as i32),
        })
    }

    /// Registers a spooled upload: hashed and sniffed from the file, then
    /// stored without being read into memory where the store allows it.
    pub async fn upload_blob_from_path(
        &self,
        user_suggested_mime: String,
        path: std::path::PathBuf,
    ) -> Result<BlobMetadata> {
        let hashed = tokio::task::spawn_blocking({
            let path = path.clone();
            move || -> Result<(Vec<u8>, i64, Vec<u8>)> {
                use std::io::Read;
                let mut file = std::fs::File::open(&path)?;
                let mut hasher = Sha256::new();
                let mut head = Vec::new();
                let mut size = 0i64;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    size += n as i64;
                    if head.len() < 8192 {
                        let take = (8192 - head.len()).min(n);
                        head.extend_from_slice(&buf[..take]);
                    }
                }
                Ok((hasher.finalize().to_vec(), size, head))
            }
        })
        .await??;
        let (sha256, size, head) = hashed;
        let cid = sha256_to_cid(sha256);
        self.refuse_taken_down(cid).await?;
        let (temp_key, img_info, sniffed_mime) = try_join!(
            self.blobstore.put_temp_from_path(path.clone()),
            image::maybe_get_info_from_path(path),
            image::mime_type_from_bytes(head)
        )?;
        Ok(BlobMetadata {
            temp_key,
            size,
            cid,
            mime_type: sniffed_mime.unwrap_or(user_suggested_mime),
            width: img_info.as_ref().map(|info| info.width as i32),
            height: img_info.map(|info| info.height as i32),
        })
    }

    async fn refuse_taken_down(&self, cid: Cid) -> Result<()> {
        let taken_down = self
            .get_blob_takedown_status(cid)
            .await?
            .is_some_and(|status| status.applied);
        if taken_down {
            bail!("Blob has been takendown, cannot re-upload")
        }
        Ok(())
    }

    /// Gets rid of a temporary object no registration names: deleted, or
    /// left for the collector while another implementation shares the store.
    pub async fn discard_temp(&self, temp_key: &str, cid: Cid) -> Result<()> {
        let (key, cid_str, stamp) = (temp_key.to_owned(), cid.to_string(), now());
        let coexistence = self.coexistence;
        let named: bool = self
            .db
            .run(move |conn| {
                let named = conn
                    .query_row(
                        "SELECT 1 FROM blob WHERE \"tempKey\" = ?1 LIMIT 1",
                        [&key],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !named && coexistence {
                    insert_blob_work_in(
                        conn,
                        BlobWorkKind::Temp,
                        &key,
                        Some(&cid_str),
                        BlobWorkState::GcDeferred,
                        None,
                        &stamp,
                    )?;
                }
                Ok(named)
            })
            .await?;
        if named || coexistence {
            return Ok(());
        }
        self.blobstore.delete_temp(temp_key.to_owned()).await
    }

    /// The temporary key the blob is registered under, if it is still
    /// temporary.
    pub async fn temp_key_of(&self, cid: Cid) -> Result<Option<String>> {
        self.db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT \"tempKey\" FROM blob WHERE cid = ?1",
                        [cid.to_string()],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten())
            })
            .await
    }

    pub async fn track_untethered_blob(&self, metadata: BlobMetadata) -> Result<BlobRef> {
        let BlobMetadata {
            temp_key,
            size,
            cid,
            mime_type,
            width,
            height,
        } = metadata;
        let mime_type_clone = mime_type.clone();
        let temp_key_for_row = temp_key.clone();
        let superseded: Option<String> = self
            .db
            .run(move |conn| {
                let found: Option<BlobRow> = conn
                    .query_row(
                        "SELECT * FROM blob WHERE cid = ?1",
                        [cid.to_string()],
                        blob_from_row,
                    )
                    .optional()?;
                if found.as_ref().is_some_and(|found| found.takedown_ref.is_some()) {
                    bail!("Blob has been takendown, cannot re-upload")
                }
                conn.execute(
                    "INSERT INTO blob (cid, \"mimeType\", size, \"tempKey\", width, height, \"createdAt\") \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT (cid) DO UPDATE SET \"tempKey\" = excluded.\"tempKey\" \
                     WHERE blob.\"tempKey\" IS NOT NULL",
                    rusqlite::params![
                        cid.to_string(),
                        mime_type_clone,
                        size,
                        temp_key_for_row,
                        width,
                        height,
                        now()
                    ],
                )?;
                Ok(found
                    .and_then(|found| found.temp_key)
                    .filter(|earlier| *earlier != temp_key_for_row))
            })
            .await?;
        // The temporary object an earlier upload of the same content left
        // is no longer named, and a re-upload of a blob that is already
        // permanent adopts nothing: neither object is kept.
        if let Some(earlier) = superseded {
            if let Err(error) = self.discard_temp(&earlier, cid).await {
                tracing::warn!(%error, cid = %cid, "could not discard superseded temp blob");
            }
        }
        if let Err(error) = self.discard_temp(&temp_key, cid).await {
            tracing::warn!(%error, cid = %cid, "could not discard unadopted temp blob");
        }
        // A blob uploaded after the record referencing it was imported is
        // already associated; promote it now or it stays temp forever.
        let cid_str = cid.to_string();
        let associated: bool = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT 1 FROM record_blob WHERE \"blobCid\" = ?1 LIMIT 1",
                        [cid_str.clone()],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some())
            })
            .await?;
        if associated {
            self.verify_blob_and_make_permanent(PreparedBlobRef {
                cid,
                mime_type: mime_type.clone(),
                constraints: BlobConstraint {
                    max_size: None,
                    accept: None,
                },
            })
            .await?;
        }
        Ok(BlobRef::new(cid, mime_type, size, None))
    }

    /// Verifies every blob the writes reference and moves it out of
    /// temporary storage, before the write's transaction. A blob a CAR
    /// import references typically arrives by uploadBlob afterwards, so an
    /// import tolerates a missing blob and the upload promotes it later
    /// (see `track_untethered_blob`); an ordinary write does not.
    pub async fn promote_write_blobs(
        &self,
        writes: &[PreparedWrite],
        tolerate_missing: bool,
    ) -> Result<Vec<PromotedBlob>> {
        let mut promoted = Vec::new();
        for (blob, _) in written_blobs(writes) {
            match self.promote_blob(blob).await {
                Err(error) if tolerate_missing && is_missing(&error) => {
                    tracing::debug!(cid = %blob.cid, "written record references a blob not yet uploaded");
                }
                promotion => promoted.extend(promotion?),
            }
        }
        Ok(promoted)
    }

    /// Moves a referenced blob out of temporary storage if it is still
    /// there. The caller records the promotion this answers.
    pub async fn promote_blob(&self, blob: &PreparedBlobRef) -> Result<Option<PromotedBlob>> {
        let cid = blob.cid;
        let found: Option<BlobRow> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT * FROM blob WHERE cid = ?1 AND \"takedownRef\" IS NULL",
                        [cid.to_string()],
                        blob_from_row,
                    )
                    .optional()?)
            })
            .await?;
        let found = found.ok_or(BlobMismatch::Missing(cid))?;
        let Some(temp_key) = found.temp_key.clone() else {
            return Ok(None);
        };
        verify_blob(blob, &found).await?;
        self.promote(&temp_key, cid).await?;
        Ok(Some(PromotedBlob { cid, temp_key }))
    }

    /// Promotes each blob in `cids` that is uploaded and still temporary. One
    /// that is uploaded later is promoted by its upload.
    pub async fn promote_uploaded(&self, cids: &[String]) -> Result<Vec<PromotedBlob>> {
        let cids = serde_json::to_string(cids)?;
        let temporary: Vec<(String, String)> = self
            .db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT cid, \"tempKey\" FROM blob WHERE \"tempKey\" IS NOT NULL \
                     AND \"takedownRef\" IS NULL \
                     AND cid IN (SELECT value FROM json_each(?1))",
                )?;
                let rows = stmt
                    .query_map([&cids], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<(String, String)>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await?;
        let mut promoted = Vec::with_capacity(temporary.len());
        for (cid, temp_key) in temporary {
            let cid = Cid::from_str(&cid)?;
            self.promote(&temp_key, cid).await?;
            promoted.push(PromotedBlob { cid, temp_key });
        }
        Ok(promoted)
    }

    /// Moves a temporary object to its permanent key, or copies it when
    /// another implementation may still read the temporary one.
    async fn promote(&self, temp_key: &str, cid: Cid) -> Result<()> {
        match self.coexistence {
            true => {
                self.blobstore
                    .make_permanent_copy_only(temp_key.to_owned(), cid)
                    .await
            }
            false => {
                self.blobstore
                    .make_permanent(temp_key.to_owned(), cid)
                    .await
            }
        }
    }

    /// The journaled deletions and restorations still to run, oldest first.
    pub async fn pending_blob_work(&self) -> Result<Vec<i64>> {
        self.db
            .run(|conn| {
                let mut stmt =
                    conn.prepare("SELECT id FROM blob_work WHERE state IN (?1, ?2) ORDER BY id")?;
                let ids = stmt
                    .query_map(
                        [
                            BlobWorkState::DeletePending.as_str(),
                            BlobWorkState::RestorePending.as_str(),
                        ],
                        |row| row.get(0),
                    )?
                    .collect::<Result<Vec<i64>, rusqlite::Error>>()?;
                Ok(ids)
            })
            .await
    }

    /// Runs one journaled deletion or restoration, unless it has been dealt
    /// with since it was listed. A failure is logged and the row stays
    /// pending for the next run. The caller keeps the store's writes out, or
    /// one could come to reference the object while it is being deleted.
    pub async fn run_blob_work(&self, id: i64) -> Result<()> {
        self.run_blob_work_within(id, BLOB_WORK_TIMEOUT).await
    }

    async fn run_blob_work_within(&self, id: i64, timeout: Duration) -> Result<()> {
        let work = self
            .db
            .run(move |conn| {
                let mut stmt = conn.prepare(&format!("{SELECT_BLOB_WORK} WHERE id = ?1"))?;
                let work = stmt.query_and_then([id], blob_work_from_row)?.next();
                work.transpose()
            })
            .await?;
        let Some(work) = work else { return Ok(()) };
        let run = async {
            match work.state {
                BlobWorkState::DeletePending => self.run_delete(&work).await,
                BlobWorkState::RestorePending => self.run_restore(&work, None).await,
                _ => Ok(()),
            }
        };
        let ran = tokio::time::timeout(timeout, run).await;
        if let Err(error) = ran.unwrap_or_else(|elapsed| Err(elapsed.into())) {
            tracing::error!(%error, id, key = work.key, "blob work failed and stays pending");
        }
        Ok(())
    }

    /// Deletes one released object, unless a record or an upload has named
    /// its content again since.
    async fn run_delete(&self, work: &BlobWork) -> Result<()> {
        if let Some((queue, did)) = &self.scan_hold {
            // deleted before its scan, the content would never be reported
            if queue.is_pending(did, &work.key).await? {
                return Ok(());
            }
        }
        let state = if self.is_referenced(&work.key).await? {
            BlobWorkState::Superseded
        } else {
            self.blobstore.delete(Cid::from_str(&work.key)?).await?;
            BlobWorkState::Done
        };
        self.set_blob_work_state(work.id, state).await
    }

    pub async fn blob_work(&self) -> Result<Vec<BlobWork>> {
        self.db
            .run(|conn| {
                let mut stmt = conn.prepare(&format!("{SELECT_BLOB_WORK} ORDER BY id"))?;
                let rows = stmt
                    .query_and_then([], blob_work_from_row)?
                    .collect::<Result<Vec<BlobWork>>>()?;
                Ok(rows)
            })
            .await
    }
    /// Moves one journaled row to `state`.
    pub async fn set_blob_work_state(&self, id: i64, state: BlobWorkState) -> Result<()> {
        let stamp = now();
        self.db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob_work SET state = ?1, \"updatedAt\" = ?2 WHERE id = ?3",
                    rusqlite::params![state.as_str(), stamp, id],
                )?;
                Ok(())
            })
            .await
    }

    /// Whether any record, public or in a space, or any registration still
    /// names the content.
    pub async fn is_referenced(&self, cid: &str) -> Result<bool> {
        let cid = cid.to_owned();
        self.db
            .run(move |conn| {
                let referenced: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM record_blob WHERE \"blobCid\" = ?1) \
                     OR EXISTS (SELECT 1 FROM space_blob_ref WHERE blob_cid = ?1) \
                     OR EXISTS (SELECT 1 FROM blob WHERE cid = ?1)",
                    [cid.as_str()],
                    |row| row.get(0),
                )?;
                Ok(referenced)
            })
            .await
    }

    /// Rows still owed to a worker; the drain and convergence predicates
    /// wait on this count.
    pub async fn nonterminal_blob_work(&self) -> Result<usize> {
        let states = BlobWorkState::ALL
            .into_iter()
            .filter(|state| !state.is_terminal())
            .map(BlobWorkState::as_str)
            .collect::<Vec<_>>();
        self.db
            .run(move |conn| {
                let count: i64 = conn.query_row(
                    &format!(
                        "SELECT count(*) FROM blob_work WHERE state IN ({})",
                        placeholders(states.len())
                    ),
                    rusqlite::params_from_iter(states.iter()),
                    |row| row.get(0),
                )?;
                Ok(count as usize)
            })
            .await
    }

    pub async fn verify_blob_and_make_permanent(&self, blob: PreparedBlobRef) -> Result<()> {
        let Some(promoted) = self.promote_blob(&blob).await? else {
            return Ok(());
        };
        let coexistence = self.coexistence;
        let now = now();
        self.db
            .tx(move |tx| {
                record_promotions_in(tx, std::slice::from_ref(&promoted), coexistence, &now)
            })
            .await
    }

    pub async fn associate_blob(&self, blob: PreparedBlobRef, record_uri: String) -> Result<()> {
        let cid = blob.cid.to_string();
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO record_blob (\"blobCid\", \"recordUri\") \
                     VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                    rusqlite::params![cid, record_uri],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn blob_count(&self) -> Result<i64> {
        self.db
            .run(|conn| Ok(conn.query_row("SELECT count(*) FROM blob", [], |row| row.get(0))?))
            .await
    }

    pub async fn record_blob_count(&self) -> Result<i64> {
        self.db
            .run(|conn| {
                Ok(conn.query_row(
                    "SELECT count(DISTINCT \"blobCid\") FROM record_blob",
                    [],
                    |row| row.get(0),
                )?)
            })
            .await
    }

    pub async fn get_blob_cids(&self) -> Result<Vec<Cid>> {
        let rows: Vec<String> = self
            .db
            .run(|conn| {
                let mut stmt = conn.prepare("SELECT cid FROM blob")?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await?;
        rows.into_iter()
            .map(|cid| Cid::from_str(&cid).map_err(anyhow::Error::new))
            .collect()
    }

    pub async fn list_missing_blobs(
        &self,
        opts: ListMissingBlobsOpts,
    ) -> Result<Vec<ListMissingBlobsRefRecordBlob>> {
        let ListMissingBlobsOpts { cursor, limit } = opts;
        if limit > 1000 {
            bail!("Limit too high. Max: 1000.");
        }
        self.db
            .run(move |conn| {
                let mut sql = String::from(
                    "SELECT \"blobCid\", \"recordUri\" FROM record_blob \
                     WHERE NOT EXISTS (SELECT 1 FROM blob WHERE blob.cid = record_blob.\"blobCid\")",
                );
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                if let Some(cursor) = &cursor {
                    sql.push_str(" AND \"blobCid\" > ?");
                    params.push(Box::new(cursor.clone()));
                }
                sql.push_str(" GROUP BY \"blobCid\" ORDER BY \"blobCid\" ASC LIMIT ?");
                params.push(Box::new(limit as i64));
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
                        |row| {
                            Ok(ListMissingBlobsRefRecordBlob {
                                cid: row.get(0)?,
                                record_uri: row.get(1)?,
                            })
                        },
                    )?
                    .collect::<Result<Vec<ListMissingBlobsRefRecordBlob>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn list_blobs(&self, opts: ListBlobsOpts) -> Result<Vec<String>> {
        let ListBlobsOpts {
            since,
            cursor,
            limit,
        } = opts;
        self.db
            .run(move |conn| {
                let mut sql = String::from("SELECT DISTINCT \"blobCid\" FROM record_blob");
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                if let Some(since) = &since {
                    sql.push_str(
                        " INNER JOIN record ON record.uri = record_blob.\"recordUri\" \
                         WHERE record.\"repoRev\" > ?",
                    );
                    params.push(Box::new(since.clone()));
                } else {
                    sql.push_str(" WHERE 1 = 1");
                }
                if let Some(cursor) = &cursor {
                    sql.push_str(" AND \"blobCid\" > ?");
                    params.push(Box::new(cursor.clone()));
                }
                sql.push_str(" ORDER BY \"blobCid\" ASC LIMIT ?");
                params.push(Box::new(limit as i64));
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
                        |row| row.get::<_, String>(0),
                    )?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn get_blob_takedown_status(&self, cid: Cid) -> Result<Option<StatusAttr>> {
        let res: Option<Option<String>> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT \"takedownRef\" FROM blob WHERE cid = ?1",
                        [cid.to_string()],
                        |row| row.get(0),
                    )
                    .optional()?)
            })
            .await?;
        match res {
            None => Ok(None),
            Some(Some(takedown_ref)) => Ok(Some(StatusAttr {
                applied: true,
                r#ref: Some(takedown_ref),
            })),
            Some(None) => Ok(Some(StatusAttr {
                applied: false,
                r#ref: None,
            })),
        }
    }

    // Transactors
    // -------------------

    /// Applies or reverses a takedown. Every decision advances the blob's
    /// moderation version and supersedes any restoration still pending, so
    /// a restoration that resumes after a newer decision cannot clear it.
    ///
    /// Outside coexistence the object is moved to or from quarantine as the
    /// reference implementation does. Under coexistence nothing is moved: a
    /// takedown is the flag alone, and a reversal clears the flag when the
    /// permanent object exists, or restores it by copy from a quarantine the
    /// reference implementation left and clears the flag once the copy is
    /// confirmed (see `run_restore`). A reversal releases a blob no record
    /// names any more, in the transaction that clears the flag.
    pub async fn update_blob_takedown_status(&self, blob: Cid, takedown: StatusAttr) -> Result<()> {
        let takedown_ref: Option<String> = match takedown.applied {
            true => match takedown.r#ref {
                Some(takedown_ref) => Some(takedown_ref),
                None => Some(now()),
            },
            false => None,
        };
        let cid = blob.to_string();
        let coexistence = self.coexistence;
        let restore_needed = coexistence
            && !takedown.applied
            && !self.blobstore.has_stored(blob).await?
            && (self.blobstore.has_quarantined(blob).await?
                || self.blobstore.has_preserved(blob).await?);
        let flag_now = takedown.applied || !restore_needed;
        let stamp = now();
        self.db
            .tx(move |tx| {
                let version = bump_moderation_version_in(tx, &cid, &stamp)?;
                if flag_now {
                    tx.execute(
                        "UPDATE blob SET \"takedownRef\" = ?1 WHERE cid = ?2",
                        rusqlite::params![takedown_ref, cid],
                    )?;
                    if takedown_ref.is_none() {
                        release_cleared_in(tx, &cid, coexistence, &stamp)?;
                    }
                } else {
                    insert_blob_work_in(
                        tx,
                        BlobWorkKind::Permanent,
                        &cid,
                        Some(&cid),
                        BlobWorkState::RestorePending,
                        Some(version),
                        &stamp,
                    )?;
                }
                Ok(())
            })
            .await?;
        if coexistence {
            // a restoration, when one was journaled, runs with the store's
            // other blob work
            return Ok(());
        }
        let res = match takedown.applied {
            true => self.blobstore.quarantine(blob).await,
            false => self.blobstore.unquarantine(blob).await,
        };
        if let Err(err) = res {
            tracing::error!(?err, cid = %blob, "could not update blob takedown status in blobstore");
        }
        Ok(())
    }

    /// The blob's moderation version; zero before any decision.
    pub async fn moderation_version(&self, cid: Cid) -> Result<i64> {
        self.db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT version FROM blob_moderation WHERE cid = ?1",
                        [cid.to_string()],
                        |row| row.get(0),
                    )
                    .optional()?
                    .unwrap_or(0))
            })
            .await
    }

    /// Takes down a blob a scanner rejected, unless a moderation decision
    /// was made on it since `mod_version` was read. A blob whose record was
    /// deleted while it was scanned is registered again as taken down, so
    /// the content cannot be uploaded again. Outside coexistence the object
    /// is moved to quarantine from wherever it is, as is the temporary
    /// object it was uploaded as. The caller holds the actor's write lock,
    /// and every step is safe to repeat.
    pub async fn reject_scanned(
        &self,
        cid: Cid,
        uploaded_as: Option<String>,
        mod_version: i64,
        takedown_ref: String,
        mime_type: String,
        size: i64,
    ) -> Result<ScanRejection> {
        let key = cid.to_string();
        let stamp = now();
        let temp_key: Option<Option<String>> = self
            .db
            .tx(move |tx| {
                let version: i64 = tx
                    .query_row(
                        "SELECT version FROM blob_moderation WHERE cid = ?1",
                        [&key],
                        |row| row.get(0),
                    )
                    .optional()?
                    .unwrap_or(0);
                if version != mod_version {
                    return Ok(None);
                }
                tx.execute(
                    "INSERT INTO blob (cid, \"mimeType\", size, \"createdAt\", \"takedownRef\") \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT (cid) DO UPDATE SET \"takedownRef\" = \
                     COALESCE(blob.\"takedownRef\", excluded.\"takedownRef\")",
                    rusqlite::params![key, mime_type, size, stamp, takedown_ref],
                )?;
                let temp_key: Option<String> = tx.query_row(
                    "SELECT \"tempKey\" FROM blob WHERE cid = ?1",
                    [&key],
                    |row| row.get(0),
                )?;
                Ok(Some(temp_key))
            })
            .await?;
        let Some(temp_key) = temp_key else {
            return Ok(ScanRejection::Superseded);
        };
        if self.coexistence {
            return Ok(ScanRejection::Applied);
        }
        if let Some(temp_key) = temp_key {
            if self.blobstore.has_temp(temp_key.clone()).await? {
                self.blobstore.preserve_temp(&temp_key, cid).await?;
            }
            let key = cid.to_string();
            self.db
                .run(move |conn| {
                    conn.execute(
                        "UPDATE blob SET \"tempKey\" = NULL WHERE cid = ?1 AND \"tempKey\" = ?2",
                        rusqlite::params![key, temp_key],
                    )?;
                    Ok(())
                })
                .await?;
        }
        // the upload that was scanned may be a copy no registration names
        if let Some(uploaded_as) = uploaded_as {
            if self.blobstore.has_temp(uploaded_as.clone()).await? {
                self.blobstore.preserve_temp(&uploaded_as, cid).await?;
            }
        }
        if self.blobstore.has_stored(cid).await? {
            self.blobstore.preserve(cid).await?;
        }
        Ok(ScanRejection::Applied)
    }

    /// Restores one taken-down object from quarantine by copy, confirms the
    /// copy, then clears the takedown only if no newer decision was made
    /// since the restoration was requested; the quarantined source stays
    /// for the collector. Every step is safe to repeat after a crash.
    pub async fn run_restore(
        &self,
        work: &BlobWork,
        stop_after: Option<RestoreStep>,
    ) -> Result<()> {
        let cid = Cid::from_str(&work.key)?;
        let version = work
            .version
            .ok_or_else(|| anyhow::anyhow!("restoration {} carries no version", work.id))?;
        self.blobstore.restore_copy_only(cid).await?;
        if stop_after == Some(RestoreStep::Copied) {
            return Ok(());
        }
        anyhow::ensure!(
            self.blobstore.has_stored(cid).await?,
            "restored object {cid} is not readable yet"
        );
        if stop_after == Some(RestoreStep::Confirmed) {
            return Ok(());
        }
        let id = work.id;
        let key = work.key.clone();
        let stamp = now();
        let coexistence = self.coexistence;
        self.db
            .tx(move |tx| {
                let state = match clear_takedown_at_version_in(tx, &key, version)? {
                    true => BlobWorkState::Done,
                    false => BlobWorkState::Superseded,
                };
                set_blob_work_state_in(tx, id, state, &stamp)?;
                if state == BlobWorkState::Done {
                    insert_blob_work_in(
                        tx,
                        BlobWorkKind::Quarantine,
                        &key,
                        Some(&key),
                        BlobWorkState::GcDeferred,
                        None,
                        &stamp,
                    )?;
                    release_cleared_in(tx, &key, coexistence, &stamp)?;
                }
                Ok(())
            })
            .await
    }
}

pub async fn accepted_mime(mime: String, accepted: Vec<String>) -> bool {
    if accepted.contains(&"*/*".to_owned()) {
        return true;
    }
    let globs = accepted.iter().filter_map(|a| a.strip_suffix("/*"));
    for glob in globs {
        if mime.starts_with(&format!("{glob}/")) {
            return true;
        }
    }
    accepted.contains(&mime)
}

/// A record's blob reference that disagrees with the stored blobs.
#[derive(Debug, thiserror::Error)]
pub enum BlobMismatch {
    #[error("Could not find blob: {0}")]
    Missing(Cid),
    #[error("Referenced Mimetype does not match stored blob. Expected: {expected}, Got: {got}")]
    MimeType { expected: String, got: String },
}

fn is_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref()
        .is_some_and(|mismatch| matches!(mismatch, BlobMismatch::Missing(_)))
}

/// The stored blob must be what the record says it is. Like the
/// reference, this checks the mime type only; lexicon size and type
/// constraints are not enforced on writes.
pub async fn verify_blob(blob: &PreparedBlobRef, found: &BlobRow) -> Result<()> {
    if blob.mime_type != found.mime_type {
        return Err(BlobMismatch::MimeType {
            expected: found.mime_type.clone(),
            got: blob.mime_type.clone(),
        }
        .into());
    }
    Ok(())
}

pub async fn sha256_stream(to_hash: Vec<u8>) -> Result<Vec<u8>> {
    let digest = Sha256::digest(&*to_hash);
    let hash: &[u8] = digest.as_ref();
    Ok(hash.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor_store::blobstore::MemoryBlobStore;
    use crate::actor_store::db::get_migrated_db;
    use rsky_repo::types::{BlobConstraint, PreparedCreateOrUpdate, PreparedDelete, WriteOpAction};

    struct TestBlobReader {
        reader: BlobReader,
        store: Arc<MemoryBlobStore>,
        _dir: tempfile::TempDir,
    }

    async fn test_reader() -> TestBlobReader {
        let dir = tempfile::tempdir().unwrap();
        let db = get_migrated_db(dir.path().join("store.sqlite"))
            .await
            .unwrap();
        let store = Arc::new(MemoryBlobStore::default());
        let reader = BlobReader::new(store.clone(), db, false);
        TestBlobReader {
            reader,
            store,
            _dir: dir,
        }
    }

    impl TestBlobReader {
        /// The blob half of a public write.
        async fn write(&self, writes: Vec<PreparedWrite>) -> Vec<String> {
            let promoted = self
                .reader
                .promote_write_blobs(&writes, false)
                .await
                .unwrap();
            let coexistence = self.reader.coexistence;
            self.reader
                .db
                .tx(move |tx| apply_write_blobs_in(tx, &writes, &promoted, coexistence, &now()))
                .await
                .unwrap()
        }

        async fn run_pending(&self) {
            for id in self.reader.pending_blob_work().await.unwrap() {
                self.reader.run_blob_work(id).await.unwrap();
            }
        }
    }

    async fn upload(t: &TestBlobReader, bytes: &[u8]) -> BlobRef {
        let metadata = t
            .reader
            .upload_blob_and_get_metadata("text/plain".to_owned(), bytes.to_vec())
            .await
            .unwrap();
        t.reader.track_untethered_blob(metadata).await.unwrap()
    }

    fn prepared_ref(blob: &BlobRef) -> PreparedBlobRef {
        PreparedBlobRef {
            cid: blob.get_cid().unwrap(),
            mime_type: blob.get_mime_type().to_string(),
            constraints: BlobConstraint {
                max_size: None,
                accept: None,
            },
        }
    }

    /// An uploaded blob is not served until a record references it and it
    /// has been promoted out of temporary storage, on both readers of a
    /// shared data directory.
    #[tokio::test]
    async fn unreferenced_uploads_are_not_served() {
        let t = test_reader().await;
        let blob = upload(&t, b"pending blob bytes").await;
        let cid = blob.get_cid().unwrap();
        let err = t.reader.get_blob_metadata(cid).await.map(drop).unwrap_err();
        assert_eq!(err.to_string(), "Blob not found");
        assert!(t.reader.get_blob(cid).await.is_err());
        // uploading the same bytes again changes nothing
        let again = upload(&t, b"pending blob bytes").await;
        assert_eq!(again.get_cid().unwrap(), cid);
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&blob))
            .await
            .unwrap();
        assert_eq!(t.reader.get_blob_metadata(cid).await.unwrap().size, 18);
    }

    #[tokio::test]
    async fn upload_track_and_promote_blob() {
        let t = test_reader().await;
        let blob = upload(&t, b"some blob bytes").await;
        let cid = blob.get_cid().unwrap();
        assert_eq!(blob.get_mime_type(), "text/plain");
        assert_eq!(t.reader.blob_count().await.unwrap(), 1);
        // still in temp storage
        assert!(!t.store.has_stored(cid).await.unwrap());

        // re-tracking the same blob refreshes the temp key rather than failing
        let metadata = t
            .reader
            .upload_blob_and_get_metadata("text/plain".to_owned(), b"some blob bytes".to_vec())
            .await
            .unwrap();
        t.reader.track_untethered_blob(metadata).await.unwrap();

        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&blob))
            .await
            .unwrap();
        assert!(t.store.has_stored(cid).await.unwrap());
        let metadata = t.reader.get_blob_metadata(cid).await.unwrap();
        assert_eq!(metadata.size, 15);
        assert_eq!(metadata.mime_type.as_deref(), Some("text/plain"));
        let output = t.reader.get_blob(cid).await.unwrap();
        assert_eq!(
            output.stream.collect().await.unwrap().to_vec(),
            b"some blob bytes"
        );
        // promoting again is a no-op
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&blob))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn verify_blob_checks_the_stored_mime_type_only() {
        let t = test_reader().await;
        let blob = upload(&t, b"constrained").await;
        let mut wrong_mime = prepared_ref(&blob);
        wrong_mime.mime_type = "image/png".to_owned();
        let err = t
            .reader
            .verify_blob_and_make_permanent(wrong_mime)
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<BlobMismatch>().is_some());
        assert_eq!(
            err.to_string(),
            "Referenced Mimetype does not match stored blob. Expected: text/plain, Got: image/png"
        );

        // lexicon constraints are not enforced on writes, as in the reference
        let mut too_large = prepared_ref(&blob);
        too_large.constraints.max_size = Some(1);
        t.reader
            .verify_blob_and_make_permanent(too_large)
            .await
            .unwrap();

        let mut wrong_accept = prepared_ref(&blob);
        wrong_accept.constraints.accept = Some(vec!["image/*".to_owned()]);
        t.reader
            .verify_blob_and_make_permanent(wrong_accept)
            .await
            .unwrap();

        let mut accept_any = prepared_ref(&blob);
        accept_any.constraints.accept = Some(vec!["*/*".to_owned()]);
        t.reader
            .verify_blob_and_make_permanent(accept_any)
            .await
            .unwrap();

        let missing = PreparedBlobRef {
            cid: sha256_to_cid(Sha256::digest(b"missing").to_vec()),
            mime_type: "text/plain".to_owned(),
            constraints: BlobConstraint {
                max_size: None,
                accept: None,
            },
        };
        assert!(t
            .reader
            .verify_blob_and_make_permanent(missing)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn accepted_mime_globs() {
        assert!(accepted_mime("image/png".to_owned(), vec!["*/*".to_owned()]).await);
        assert!(accepted_mime("image/png".to_owned(), vec!["image/*".to_owned()]).await);
        assert!(!accepted_mime("text/plain".to_owned(), vec!["image/*".to_owned()]).await);
        assert!(accepted_mime("text/plain".to_owned(), vec!["text/plain".to_owned()]).await);
        assert!(!accepted_mime("text/plain".to_owned(), vec!["image/png".to_owned()]).await);
    }

    #[tokio::test]
    async fn associates_blobs_with_records() {
        let t = test_reader().await;
        let blob = upload(&t, b"blob for record").await;
        let cid = blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a";
        t.reader
            .associate_blob(prepared_ref(&blob), record_uri.to_owned())
            .await
            .unwrap();
        // idempotent
        t.reader
            .associate_blob(prepared_ref(&blob), record_uri.to_owned())
            .await
            .unwrap();
        assert_eq!(
            t.reader.get_records_for_blob(cid).await.unwrap(),
            [record_uri]
        );
        assert_eq!(t.reader.record_blob_count().await.unwrap(), 1);
        assert_eq!(t.reader.get_blob_cids().await.unwrap(), [cid]);
    }

    #[tokio::test]
    async fn takedown_lifecycle() {
        let t = test_reader().await;
        let blob = upload(&t, b"takedown me").await;
        let cid = blob.get_cid().unwrap();
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/1",
            &blob,
        )])
        .await;

        let status = t
            .reader
            .get_blob_takedown_status(cid)
            .await
            .unwrap()
            .unwrap();
        assert!(!status.applied && status.r#ref.is_none());
        t.reader
            .update_blob_takedown_status(
                cid,
                StatusAttr {
                    applied: true,
                    r#ref: Some("ref-1".to_owned()),
                },
            )
            .await
            .unwrap();
        assert!(t.store.has_quarantined(&cid));
        let status = t
            .reader
            .get_blob_takedown_status(cid)
            .await
            .unwrap()
            .unwrap();
        assert!(status.applied);
        assert_eq!(status.r#ref.as_deref(), Some("ref-1"));
        // metadata is hidden while taken down
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        assert!(t.reader.get_blob(cid).await.is_err());
        // taken-down blob cannot be re-uploaded
        let metadata = t
            .reader
            .upload_blob_and_get_metadata("text/plain".to_owned(), b"takedown me".to_vec())
            .await
            .unwrap();
        assert!(t.reader.track_untethered_blob(metadata).await.is_err());

        // takedown without a ref defaults to a timestamp
        t.reader
            .update_blob_takedown_status(
                cid,
                StatusAttr {
                    applied: false,
                    r#ref: None,
                },
            )
            .await
            .unwrap();
        assert!(!t.store.has_quarantined(&cid));
        t.reader
            .update_blob_takedown_status(
                cid,
                StatusAttr {
                    applied: true,
                    r#ref: None,
                },
            )
            .await
            .unwrap();
        let status = t
            .reader
            .get_blob_takedown_status(cid)
            .await
            .unwrap()
            .unwrap();
        assert!(status.applied && status.r#ref.is_some());
        // unknown blob has no status
        let unknown = sha256_to_cid(Sha256::digest(b"unknown").to_vec());
        assert!(t
            .reader
            .get_blob_takedown_status(unknown)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn lists_blobs_and_missing_blobs() {
        let t = test_reader().await;
        let blob = upload(&t, b"listed blob").await;
        let cid = blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a";
        t.reader
            .associate_blob(prepared_ref(&blob), record_uri.to_owned())
            .await
            .unwrap();
        // record row for the `since` join
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO record (uri, cid, collection, rkey, \"repoRev\", \"indexedAt\") \
                     VALUES (?1, 'bafyfake', 'app.bsky.feed.post', '3jt5vlkoraa2a', 'rev-2', 'now')",
                    [record_uri],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        let all = t
            .reader
            .list_blobs(ListBlobsOpts {
                since: None,
                cursor: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(all, [cid.to_string()]);
        let since = t
            .reader
            .list_blobs(ListBlobsOpts {
                since: Some("rev-1".to_owned()),
                cursor: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(since, [cid.to_string()]);
        let since_after = t
            .reader
            .list_blobs(ListBlobsOpts {
                since: Some("rev-2".to_owned()),
                cursor: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert!(since_after.is_empty());
        let cursored = t
            .reader
            .list_blobs(ListBlobsOpts {
                since: None,
                cursor: Some(cid.to_string()),
                limit: 10,
            })
            .await
            .unwrap();
        assert!(cursored.is_empty());

        // a record_blob row without a blob row is a missing blob
        let missing_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkorbb2b";
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO record_blob (\"blobCid\", \"recordUri\") VALUES ('bafymissing', ?1)",
                    [missing_uri],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let missing = t
            .reader
            .list_missing_blobs(ListMissingBlobsOpts {
                cursor: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].cid, "bafymissing");
        assert_eq!(missing[0].record_uri, missing_uri);
        let missing_cursored = t
            .reader
            .list_missing_blobs(ListMissingBlobsOpts {
                cursor: Some("bafymissing".to_owned()),
                limit: 10,
            })
            .await
            .unwrap();
        assert!(missing_cursored.is_empty());
        assert!(t
            .reader
            .list_missing_blobs(ListMissingBlobsOpts {
                cursor: None,
                limit: 1001,
            })
            .await
            .is_err());
    }

    #[test]
    fn blob_work_states_are_all_classified_and_round_trip() {
        for state in BlobWorkState::ALL {
            assert_eq!(BlobWorkState::parse(state.as_str()).unwrap(), state);
            // every variant answers the terminal question without panicking
            let _ = state.is_terminal();
        }
        assert!(!BlobWorkState::DeletePending.is_terminal());
        assert!(!BlobWorkState::RestorePending.is_terminal());
        assert!(BlobWorkState::GcDeferred.is_terminal());
        assert!(BlobWorkState::Superseded.is_terminal());
        assert!(BlobWorkState::Done.is_terminal());
        assert!(BlobWorkState::parse("promote-someday").is_err());
        for kind in [
            BlobWorkKind::Permanent,
            BlobWorkKind::Temp,
            BlobWorkKind::Quarantine,
        ] {
            assert_eq!(BlobWorkKind::parse(kind.as_str()).unwrap(), kind);
        }
        assert!(BlobWorkKind::parse("generation").is_err());
    }

    fn post_with(uri: &str, blob: &BlobRef) -> PreparedWrite {
        PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: uri.to_owned(),
            cid: blob.get_cid().unwrap(),
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(blob)],
        })
    }

    fn deletion_of(uri: &str) -> PreparedWrite {
        PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: uri.to_owned(),
            swap_cid: None,
        })
    }

    fn takedown(applied: bool) -> StatusAttr {
        StatusAttr {
            applied,
            r#ref: Some("mod-ref".to_owned()),
        }
    }

    /// Under coexistence nothing is ever deleted or moved: promotion copies
    /// and journals the temporary object, a takedown is a flag, and a
    /// reversal with the permanent object present clears the flag alone.
    #[tokio::test]
    async fn coexistence_never_deletes_or_moves_an_object() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"shared object").await;
        let cid = blob.get_cid().unwrap();
        let uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a";
        t.write(vec![post_with(uri, &blob)]).await;
        t.run_pending().await;
        assert!(t.store.has_stored(cid).await.unwrap());
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].kind, BlobWorkKind::Temp);
        assert_eq!(work[0].state, BlobWorkState::GcDeferred);
        assert!(t.store.has_temp(&work[0].key), "the temporary object stays");
        assert_eq!(work[0].cid.as_deref(), Some(cid.to_string().as_str()));
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());

        // a re-upload of the same bytes leaves a temporary object nothing
        // will reference; it is journaled for the collector
        let again = upload(&t, b"shared object").await;
        assert_eq!(again.get_cid().unwrap(), cid);
        t.run_pending().await;
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work.len(), 2);
        assert_eq!(work[1].kind, BlobWorkKind::Temp);
        assert!(t.store.has_temp(&work[1].key));

        // takedown: flag only, object untouched, version advanced
        t.reader
            .update_blob_takedown_status(cid, takedown(true))
            .await
            .unwrap();
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        assert!(t.store.has_stored(cid).await.unwrap());
        assert!(!t.store.has_quarantined(&cid));
        assert_eq!(t.reader.moderation_version(cid).await.unwrap(), 1);
        // reversal with the permanent object present
        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();
        t.run_pending().await;
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());
        assert_eq!(t.reader.moderation_version(cid).await.unwrap(), 2);

        // dereferencing journals the permanent object instead of deleting it
        t.write(vec![PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: uri.to_owned(),
            swap_cid: None,
        })])
        .await;
        t.run_pending().await;
        assert!(t.store.has_stored(cid).await.unwrap());
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);
        assert_eq!(t.store.destructive_calls(), 0);
    }

    /// A takedown the reference implementation applied moved the object to
    /// quarantine; reversing it here restores the object by copy, confirms
    /// the copy, and only then clears the flag. Each step resumes after a
    /// crash, and the quarantined source is kept for the collector.
    #[tokio::test]
    async fn reversal_restores_a_reference_quarantine_by_copy() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"quarantined by the reference").await;
        let cid = blob.get_cid().unwrap();
        // the reference's takedown: flag set, permanent object moved away
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob SET \"takedownRef\" = 'ts-ref', \"tempKey\" = NULL WHERE cid = ?1",
                    [cid.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        t.store
            .put_quarantined(cid, b"quarantined by the reference".to_vec());
        assert!(!t.store.has_stored(cid).await.unwrap());
        let uri = "at://did:plc:a/app.bsky.feed.post/1".to_owned();
        t.reader
            .associate_blob(prepared_ref(&blob), uri)
            .await
            .unwrap();

        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();
        // the flag is not cleared until the object is back
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        let row = t.reader.blob_work().await.unwrap().remove(0);
        assert_eq!(row.kind, BlobWorkKind::Permanent);
        assert_eq!(row.state, BlobWorkState::RestorePending);
        assert_eq!(row.version, Some(1));
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 1);
        // crash after the copy: the object is back, the flag is not
        t.reader
            .run_restore(&row, Some(RestoreStep::Copied))
            .await
            .unwrap();
        assert!(t.store.has_stored(cid).await.unwrap());
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        // crash after the confirmation: same
        t.reader
            .run_restore(&row, Some(RestoreStep::Confirmed))
            .await
            .unwrap();
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        // the worker finishes what was left
        t.run_pending().await;
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());
        assert!(t.store.has_stored(cid).await.unwrap());
        assert!(t.store.has_quarantined(&cid), "the source is retained");
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work[0].state, BlobWorkState::Done);
        assert_eq!(work[1].kind, BlobWorkKind::Quarantine);
        assert_eq!(work[1].state, BlobWorkState::GcDeferred);
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);
        assert_eq!(t.store.destructive_calls(), 0);

        // a reversal with neither object present clears the flag, as the
        // reference does when there is nothing to move back, and releases
        // the blob, which no record names
        let ghost = sha256_to_cid(Sha256::digest(b"ghost").to_vec());
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO blob (cid, \"mimeType\", size, \"createdAt\", \"takedownRef\") \
                     VALUES (?1, 'text/plain', 5, '2024-01-01T00:00:00.000Z', 'ref')",
                    [ghost.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        t.reader
            .update_blob_takedown_status(ghost, takedown(false))
            .await
            .unwrap();
        assert!(t
            .reader
            .get_blob_takedown_status(ghost)
            .await
            .unwrap()
            .is_none());
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work[2].key, ghost.to_string());
        assert_eq!(work[2].state, BlobWorkState::GcDeferred);
        assert_eq!(t.store.destructive_calls(), 0);
    }

    /// A blob restored from quarantine after its record was deleted is
    /// released in the transaction that clears its takedown.
    #[tokio::test]
    async fn a_restoration_releases_a_blob_no_record_names() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"record deleted since").await;
        let cid = blob.get_cid().unwrap();
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob SET \"takedownRef\" = 'ts-ref', \"tempKey\" = NULL WHERE cid = ?1",
                    [cid.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        t.store
            .put_quarantined(cid, b"record deleted since".to_vec());

        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();
        assert!(row(&t, cid).await.unwrap().takedown_ref.is_some());
        t.run_pending().await;
        assert!(row(&t, cid).await.is_none());
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work[0].state, BlobWorkState::Done);
        assert_eq!(work[1].kind, BlobWorkKind::Quarantine);
        assert_eq!(work[2].kind, BlobWorkKind::Permanent);
        assert_eq!(work[2].state, BlobWorkState::GcDeferred);
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);
        assert!(t.store.has_quarantined(&cid));
        assert_eq!(t.store.destructive_calls(), 0);
    }

    /// Takedown, restoration copies then crashes, restriction cleared,
    /// takedown again, restoration resumes last: the resumed restoration
    /// finds a newer version and ends superseded, and the newer takedown
    /// stands.
    #[tokio::test]
    async fn a_resumed_restoration_never_clears_a_newer_takedown() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"aba").await;
        let cid = blob.get_cid().unwrap();
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob SET \"takedownRef\" = 'ts-ref', \"tempKey\" = NULL WHERE cid = ?1",
                    [cid.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        t.store.put_quarantined(cid, b"aba".to_vec());

        // request the restoration; the worker copies and then crashes
        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();
        let row = t.reader.blob_work().await.unwrap().remove(0);
        assert_eq!(row.version, Some(1));
        assert_eq!(row.state, BlobWorkState::RestorePending);
        t.reader
            .run_restore(&row, Some(RestoreStep::Copied))
            .await
            .unwrap();

        // a newer takedown lands while the restoration is pending
        t.reader
            .update_blob_takedown_status(cid, takedown(true))
            .await
            .unwrap();
        assert_eq!(t.reader.moderation_version(cid).await.unwrap(), 2);
        let superseded = t.reader.blob_work().await.unwrap().remove(0);
        assert_eq!(superseded.state, BlobWorkState::Superseded);

        // the crashed restoration resumes with its stale version
        t.reader.run_restore(&row, None).await.unwrap();
        assert!(t.reader.get_blob_metadata(cid).await.is_err());
        assert_eq!(
            t.reader.blob_work().await.unwrap()[0].state,
            BlobWorkState::Superseded
        );
        assert_eq!(t.reader.blob_work().await.unwrap().len(), 1);
        // a row without a version cannot be restored
        let bad = BlobWork {
            version: None,
            ..row
        };
        assert!(t.reader.run_restore(&bad, None).await.is_err());
        assert_eq!(t.store.destructive_calls(), 0);
    }

    /// The reference behaviour stays when this server owns the objects.
    async fn row(t: &TestBlobReader, cid: Cid) -> Option<BlobRow> {
        t.reader
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT * FROM blob WHERE cid = ?1",
                        [cid.to_string()],
                        blob_from_row,
                    )
                    .optional()?)
            })
            .await
            .unwrap()
    }

    async fn reject(t: &TestBlobReader, cid: Cid, mod_version: i64) -> ScanRejection {
        t.reader
            .reject_scanned(
                cid,
                None,
                mod_version,
                "scn_1".to_owned(),
                "image/jpeg".to_owned(),
                9,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_rejected_upload_is_quarantined_from_temporary_storage() {
        let t = test_reader().await;
        let blob = upload(&t, b"rejected before any record").await;
        let cid = blob.get_cid().unwrap();
        let temp_key = row(&t, cid).await.unwrap().temp_key.unwrap();

        assert_eq!(reject(&t, cid, 0).await, ScanRejection::Applied);
        let taken_down = row(&t, cid).await.unwrap();
        assert_eq!(taken_down.takedown_ref.as_deref(), Some("scn_1"));
        assert_eq!(taken_down.temp_key, None);
        assert!(!t.store.has_temp(&temp_key));
        assert!(t.store.has_preserved(cid).await.unwrap());
        // applying the same rejection again changes nothing
        assert_eq!(reject(&t, cid, 0).await, ScanRejection::Applied);
        assert!(t.store.has_preserved(cid).await.unwrap());

        let again = t
            .reader
            .upload_blob_and_get_metadata(
                "text/plain".to_owned(),
                b"rejected before any record".to_vec(),
            )
            .await
            .unwrap();
        let refused = t.reader.track_untethered_blob(again).await.unwrap_err();
        assert_eq!(
            refused.to_string(),
            "Blob has been takendown, cannot re-upload"
        );
        assert!(t.reader.promote_blob(&prepared_ref(&blob)).await.is_err());
    }

    #[tokio::test]
    async fn a_rejected_blob_in_a_record_is_quarantined_and_outlives_the_record() {
        let t = test_reader().await;
        let blob = upload(&t, b"rejected after posting").await;
        let cid = blob.get_cid().unwrap();
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/1",
            &blob,
        )])
        .await;
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());

        assert_eq!(reject(&t, cid, 0).await, ScanRejection::Applied);
        assert!(t.store.has_preserved(cid).await.unwrap());
        assert!(!BlobStore::has_stored(t.store.as_ref(), cid).await.unwrap());
        assert!(t.reader.get_blob_metadata(cid).await.is_err());

        let released = t
            .write(vec![deletion_of("at://did:plc:a/app.bsky.feed.post/1")])
            .await;
        assert!(released.is_empty());
        assert_eq!(
            row(&t, cid).await.unwrap().takedown_ref.as_deref(),
            Some("scn_1")
        );
        assert!(t.reader.blob_work().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_blob_deleted_while_it_was_scanned_is_registered_as_taken_down() {
        let t = test_reader().await;
        let blob = upload(&t, b"deleted mid scan").await;
        let cid = blob.get_cid().unwrap();
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/1",
            &blob,
        )])
        .await;
        let released = t
            .write(vec![deletion_of("at://did:plc:a/app.bsky.feed.post/1")])
            .await;
        assert_eq!(released, vec![cid.to_string()]);
        assert!(row(&t, cid).await.is_none());

        assert_eq!(reject(&t, cid, 0).await, ScanRejection::Applied);
        let tombstone = row(&t, cid).await.unwrap();
        assert_eq!(tombstone.takedown_ref.as_deref(), Some("scn_1"));
        assert_eq!(tombstone.mime_type, "image/jpeg");
        assert_eq!(tombstone.size, 9);
        assert!(t.store.has_preserved(cid).await.unwrap());
        // the deletion journaled with the record finds the content named again
        t.run_pending().await;
        assert!(t.store.has_preserved(cid).await.unwrap());
        let again = t
            .reader
            .upload_blob_and_get_metadata("text/plain".to_owned(), b"deleted mid scan".to_vec())
            .await
            .unwrap();
        assert!(t.reader.track_untethered_blob(again).await.is_err());

        // the object was already deleted: the registration alone is restored
        let gone = upload(&t, b"deleted and collected")
            .await
            .get_cid()
            .unwrap();
        t.reader
            .db
            .run(move |conn| {
                conn.execute("DELETE FROM blob WHERE cid = ?1", [gone.to_string()])?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(reject(&t, gone, 0).await, ScanRejection::Applied);
        assert!(row(&t, gone).await.unwrap().takedown_ref.is_some());
        assert!(!t.store.has_preserved(gone).await.unwrap());

        // an upload whose registration was never written is quarantined too
        let bytes = b"stored but never registered".to_vec();
        let lost = t
            .reader
            .upload_blob_and_get_metadata("image/jpeg".to_owned(), bytes)
            .await
            .unwrap();
        let rejection = t
            .reader
            .reject_scanned(
                lost.cid,
                Some(lost.temp_key.clone()),
                0,
                "scn_2".to_owned(),
                "image/jpeg".to_owned(),
                27,
            )
            .await
            .unwrap();
        assert_eq!(rejection, ScanRejection::Applied);
        assert!(!t.store.has_temp(&lost.temp_key));
        assert!(t.store.has_preserved(lost.cid).await.unwrap());
    }

    #[tokio::test]
    async fn a_rejection_never_overrides_a_later_moderation_decision() {
        let t = test_reader().await;
        let blob = upload(&t, b"reversed by a moderator").await;
        let cid = blob.get_cid().unwrap();
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/1",
            &blob,
        )])
        .await;
        let queued_at = t.reader.moderation_version(cid).await.unwrap();
        t.reader
            .update_blob_takedown_status(cid, takedown(true))
            .await
            .unwrap();
        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();

        assert_eq!(reject(&t, cid, queued_at).await, ScanRejection::Superseded);
        assert_eq!(row(&t, cid).await.unwrap().takedown_ref, None);
        assert!(BlobStore::has_stored(t.store.as_ref(), cid).await.unwrap());
        assert!(t.reader.get_blob_metadata(cid).await.is_ok());

        // a moderator's own takedown reference is kept
        let current = t.reader.moderation_version(cid).await.unwrap();
        t.reader
            .db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob SET \"takedownRef\" = 'moderator' WHERE cid = ?1",
                    [cid.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(reject(&t, cid, current).await, ScanRejection::Applied);
        assert_eq!(
            row(&t, cid).await.unwrap().takedown_ref.as_deref(),
            Some("moderator")
        );
    }

    #[tokio::test]
    async fn a_rejection_under_coexistence_is_the_flag_alone() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"shared store").await;
        let cid = blob.get_cid().unwrap();
        let before = t.store.destructive_calls();
        assert_eq!(reject(&t, cid, 0).await, ScanRejection::Applied);
        let taken_down = row(&t, cid).await.unwrap();
        assert!(taken_down.takedown_ref.is_some() && taken_down.temp_key.is_some());
        assert_eq!(t.store.destructive_calls(), before);
        assert!(!t.store.has_quarantined(&cid));
    }

    /// A takedown keeps a blob's registration when its record is deleted;
    /// clearing the takedown then releases the blob instead of serving
    /// content its owner deleted. The scan-quarantine copy is kept.
    #[tokio::test]
    async fn clearing_a_takedown_releases_a_blob_whose_record_was_deleted() {
        let t = test_reader().await;
        let uri = "at://did:plc:a/app.bsky.feed.post/1";
        let taken_down = upload(&t, b"taken down by a moderator").await;
        let rejected = upload(&t, b"rejected by a scan").await;
        let (taken_down_cid, rejected_cid) =
            (taken_down.get_cid().unwrap(), rejected.get_cid().unwrap());
        t.write(vec![post_with(uri, &taken_down)]).await;
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/2",
            &rejected,
        )])
        .await;
        t.reader
            .update_blob_takedown_status(taken_down_cid, takedown(true))
            .await
            .unwrap();
        assert_eq!(reject(&t, rejected_cid, 0).await, ScanRejection::Applied);

        // with the record still there, a reversal restores the blob
        t.reader
            .update_blob_takedown_status(taken_down_cid, takedown(false))
            .await
            .unwrap();
        assert!(t.reader.get_blob(taken_down_cid).await.is_ok());
        assert!(t.reader.blob_work().await.unwrap().is_empty());
        t.reader
            .update_blob_takedown_status(taken_down_cid, takedown(true))
            .await
            .unwrap();

        let released = t
            .write(vec![
                deletion_of(uri),
                deletion_of("at://did:plc:a/app.bsky.feed.post/2"),
            ])
            .await;
        assert!(released.is_empty());
        for cid in [taken_down_cid, rejected_cid] {
            t.reader
                .update_blob_takedown_status(cid, takedown(false))
                .await
                .unwrap();
            assert!(row(&t, cid).await.is_none());
            let unserved = t.reader.get_blob_metadata(cid).await.map(drop).unwrap_err();
            assert_eq!(unserved.to_string(), "Blob not found");
            assert!(BlobStore::has_stored(t.store.as_ref(), cid).await.unwrap());
        }
        assert!(!t.store.has_quarantined(&taken_down_cid));
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work.len(), 2);
        assert!(work.iter().all(|work| work.kind == BlobWorkKind::Permanent
            && work.state == BlobWorkState::DeletePending));

        t.run_pending().await;
        for cid in [taken_down_cid, rejected_cid] {
            assert!(!BlobStore::has_stored(t.store.as_ref(), cid).await.unwrap());
        }
        assert!(t.store.has_preserved(rejected_cid).await.unwrap());
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);

        // an upload still in temporary storage stays an upload
        let pending = upload(&t, b"never posted").await;
        let pending_cid = pending.get_cid().unwrap();
        for applied in [true, false] {
            t.reader
                .update_blob_takedown_status(pending_cid, takedown(applied))
                .await
                .unwrap();
        }
        let kept = row(&t, pending_cid).await.unwrap();
        assert!(kept.takedown_ref.is_none() && kept.temp_key.is_some());
        assert_eq!(t.reader.blob_work().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn takedown_moves_objects_when_not_coexisting() {
        let t = test_reader().await;
        let blob = upload(&t, b"owned object").await;
        let cid = blob.get_cid().unwrap();
        t.write(vec![post_with(
            "at://did:plc:a/app.bsky.feed.post/1",
            &blob,
        )])
        .await;
        t.reader
            .update_blob_takedown_status(cid, takedown(true))
            .await
            .unwrap();
        assert!(t.store.has_quarantined(&cid));
        assert_eq!(t.reader.moderation_version(cid).await.unwrap(), 1);
        t.reader
            .update_blob_takedown_status(cid, takedown(false))
            .await
            .unwrap();
        assert!(t.store.has_stored(cid).await.unwrap());
        assert!(t.reader.blob_work().await.unwrap().is_empty());
    }

    /// While another implementation may still serve the store's objects,
    /// dereferencing a blob journals it instead of deleting it.
    #[tokio::test]
    async fn coexistence_defers_dereferenced_blobs_instead_of_deleting() {
        let mut t = test_reader().await;
        t.reader.coexistence = true;
        let blob = upload(&t, b"keep me around").await;
        let cid = blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();
        let create = PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: record_uri.clone(),
            cid,
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(&blob)],
        });
        t.write(vec![create]).await;
        let delete = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: record_uri,
            swap_cid: None,
        });
        t.write(vec![delete]).await;
        t.run_pending().await;
        assert_eq!(t.reader.blob_count().await.unwrap(), 0);
        assert!(t.store.has_stored(cid).await.unwrap());
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work.len(), 2);
        assert_eq!(work[0].kind, BlobWorkKind::Temp);
        assert_eq!(work[1].kind, BlobWorkKind::Permanent);
        assert_eq!(work[1].key, cid.to_string());
        assert_eq!(work[1].state, BlobWorkState::GcDeferred);
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);
    }

    /// Outside coexistence the deletion is journaled first and runs after
    /// the write's transaction; a failing store leaves the row pending.
    #[tokio::test]
    async fn dereferenced_blob_deletion_is_journaled() {
        let t = test_reader().await;
        let blob = upload(&t, b"journal me").await;
        let cid = blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();
        let create = PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: record_uri.clone(),
            cid,
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(&blob)],
        });
        t.write(vec![create]).await;
        t.run_pending().await;
        let delete = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: record_uri,
            swap_cid: None,
        });
        let promoted = t
            .reader
            .promote_write_blobs(&[delete.clone()], false)
            .await
            .unwrap();
        assert!(promoted.is_empty());
        let writes = vec![delete];
        t.reader
            .db
            .tx(move |tx| apply_write_blobs_in(tx, &writes, &[], false, "2024-01-01T00:00:00.000Z"))
            .await
            .unwrap();
        let work = t.reader.blob_work().await.unwrap();
        assert_eq!(work[0].state, BlobWorkState::DeletePending);
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 1);
        assert!(t.store.has_stored(cid).await.unwrap());

        t.run_pending().await;
        assert!(!t.store.has_stored(cid).await.unwrap());
        assert_eq!(
            t.reader.blob_work().await.unwrap()[0].state,
            BlobWorkState::Done
        );
        assert_eq!(t.reader.nonterminal_blob_work().await.unwrap(), 0);
        // nothing pending is a no-op
        t.run_pending().await;
    }

    /// The object store may never answer; the store's writes wait for it only
    /// so long, and the deletion is tried again later.
    #[tokio::test]
    async fn a_deletion_the_store_never_answers_stays_pending() {
        let t = test_reader().await;
        let uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a";
        let blob = upload(&t, b"never answered").await;
        t.write(vec![post_with(uri, &blob)]).await;
        t.write(vec![deletion_of(uri)]).await;
        t.store.hang_deletes();
        let [id] = t.reader.pending_blob_work().await.unwrap()[..] else {
            panic!("one deletion is journaled")
        };
        t.reader
            .run_blob_work_within(id, Duration::from_millis(1))
            .await
            .unwrap();
        assert_eq!(t.reader.pending_blob_work().await.unwrap(), [id]);
        // a row that is gone, or was dealt with meanwhile, is left alone
        t.reader.run_blob_work(id + 1).await.unwrap();
        t.reader
            .set_blob_work_state(id, BlobWorkState::Done)
            .await
            .unwrap();
        t.reader.run_blob_work(id).await.unwrap();
    }

    /// The declared type is checked when a blob is first used. A blob already
    /// in permanent storage passed that check, and the reference does not
    /// repeat it.
    #[tokio::test]
    async fn a_mime_type_is_checked_only_until_the_blob_is_permanent() {
        let t = test_reader().await;
        let blob = upload(&t, b"declared otherwise").await;
        let mut declared_otherwise = prepared_ref(&blob);
        declared_otherwise.mime_type = "image/png".to_owned();
        let refused = t.reader.promote_blob(&declared_otherwise).await;
        assert!(matches!(
            refused.unwrap_err().downcast_ref::<BlobMismatch>(),
            Some(BlobMismatch::MimeType { .. })
        ));
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&blob))
            .await
            .unwrap();
        let promoted = t.reader.promote_blob(&declared_otherwise).await.unwrap();
        assert!(promoted.is_none());
    }

    #[tokio::test]
    async fn promotion_requires_the_blob_unless_tolerated() {
        let t = test_reader().await;
        let missing = PreparedBlobRef {
            cid: sha256_to_cid(Sha256::digest(b"never uploaded").to_vec()),
            mime_type: "text/plain".to_owned(),
            constraints: BlobConstraint {
                max_size: None,
                accept: None,
            },
        };
        let write = PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned(),
            cid: missing.cid,
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with missing blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![missing],
        });
        let err = t
            .reader
            .promote_write_blobs(std::slice::from_ref(&write), false)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("Could not find blob"));
        assert!(t
            .reader
            .promote_write_blobs(&[write], true)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn process_write_blobs_deletes_dereferenced() {
        let t = test_reader().await;
        let blob = upload(&t, b"dereference me").await;
        let cid = blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();

        let create = PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: record_uri.clone(),
            cid,
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "with blob",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(&blob)],
        });
        t.write(vec![create]).await;
        assert!(t.store.has_stored(cid).await.unwrap());
        assert_eq!(
            t.reader.get_records_for_blob(cid).await.unwrap(),
            [record_uri.clone()]
        );

        // deleting the record dereferences and deletes the blob
        let delete = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: record_uri.clone(),
            swap_cid: None,
        });
        t.write(vec![delete]).await;
        t.run_pending().await;
        assert_eq!(t.reader.blob_count().await.unwrap(), 0);
        assert!(!t.store.has_stored(cid).await.unwrap());
        assert!(t.reader.get_records_for_blob(cid).await.unwrap().is_empty());

        // deleting a record with no blobs is a no-op
        let delete_again = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: record_uri,
            swap_cid: None,
        });
        t.write(vec![delete_again]).await;
    }

    #[tokio::test]
    async fn process_write_blobs_handles_updates() {
        let t = test_reader().await;
        let old_blob = upload(&t, b"old media").await;
        let old_cid = old_blob.get_cid().unwrap();
        let record_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&old_blob))
            .await
            .unwrap();
        t.reader
            .associate_blob(prepared_ref(&old_blob), record_uri.clone())
            .await
            .unwrap();

        let new_blob = upload(&t, b"new media").await;
        let new_cid = new_blob.get_cid().unwrap();
        let update = PreparedWrite::Update(PreparedCreateOrUpdate {
            action: WriteOpAction::Update,
            uri: record_uri.clone(),
            cid: new_cid,
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "updated",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(&new_blob)],
        });
        t.write(vec![update]).await;
        t.run_pending().await;

        // old blob dereferenced and deleted, new blob permanent and associated
        assert!(!t.store.has_stored(old_cid).await.unwrap());
        assert!(t.store.has_stored(new_cid).await.unwrap());
        assert_eq!(
            t.reader.get_records_for_blob(new_cid).await.unwrap(),
            [record_uri]
        );
        assert_eq!(t.reader.blob_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn takedown_logs_missing_blobstore_entry() {
        let t = test_reader().await;
        // row exists but blob bytes were never promoted to storage
        let blob = upload(&t, b"row only").await;
        let cid = blob.get_cid().unwrap();
        t.reader
            .update_blob_takedown_status(
                cid,
                StatusAttr {
                    applied: true,
                    r#ref: Some("ref-x".to_owned()),
                },
            )
            .await
            .unwrap();
        let status = t
            .reader
            .get_blob_takedown_status(cid)
            .await
            .unwrap()
            .unwrap();
        assert!(status.applied);
    }

    #[tokio::test]
    async fn verify_blob_accepts_within_max_size() {
        let t = test_reader().await;
        let blob = upload(&t, b"small").await;
        let mut sized = prepared_ref(&blob);
        sized.constraints.max_size = Some(1024);
        t.reader
            .verify_blob_and_make_permanent(sized)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn mixed_delete_and_create_keeps_new_blobs() {
        let t = test_reader().await;
        let old_blob = upload(&t, b"replaced media").await;
        let old_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&old_blob))
            .await
            .unwrap();
        t.reader
            .associate_blob(prepared_ref(&old_blob), old_uri.clone())
            .await
            .unwrap();

        // re-upload the same bytes for a new record while deleting the old one
        let new_blob = upload(&t, b"replaced media").await;
        let new_uri = "at://did:example:alice/app.bsky.feed.post/3jt5vlkorbb2b".to_owned();
        let delete = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: old_uri,
            swap_cid: None,
        });
        let create = PreparedWrite::Create(PreparedCreateOrUpdate {
            action: WriteOpAction::Create,
            uri: new_uri.clone(),
            cid: new_blob.get_cid().unwrap(),
            swap_cid: None,
            record: serde_json::from_value(serde_json::json!({
                "$type": "app.bsky.feed.post",
                "text": "recreated",
                "createdAt": "2023-01-01T00:00:00.000Z",
            }))
            .unwrap(),
            blobs: vec![prepared_ref(&new_blob)],
        });
        t.write(vec![delete, create]).await;
        t.run_pending().await;
        // blob is kept because the create in the same commit references it
        let cid = new_blob.get_cid().unwrap();
        assert_eq!(t.reader.blob_count().await.unwrap(), 1);
        assert!(t.store.has_stored(cid).await.unwrap());
        assert_eq!(t.reader.get_records_for_blob(cid).await.unwrap(), [new_uri]);
    }

    #[tokio::test]
    async fn keeps_blobs_still_referenced_elsewhere() {
        let t = test_reader().await;
        let blob = upload(&t, b"shared blob").await;
        let cid = blob.get_cid().unwrap();
        let uri_one = "at://did:example:alice/app.bsky.feed.post/3jt5vlkoraa2a".to_owned();
        let uri_two = "at://did:example:alice/app.bsky.feed.post/3jt5vlkorbb2b".to_owned();
        t.reader
            .verify_blob_and_make_permanent(prepared_ref(&blob))
            .await
            .unwrap();
        t.reader
            .associate_blob(prepared_ref(&blob), uri_one.clone())
            .await
            .unwrap();
        t.reader
            .associate_blob(prepared_ref(&blob), uri_two)
            .await
            .unwrap();

        let delete = PreparedWrite::Delete(PreparedDelete {
            action: WriteOpAction::Delete,
            uri: uri_one,
            swap_cid: None,
        });
        t.write(vec![delete]).await;
        t.run_pending().await;
        // still referenced by uri_two, so blob row and bytes remain
        assert_eq!(t.reader.blob_count().await.unwrap(), 1);
        assert!(t.store.has_stored(cid).await.unwrap());
    }
}
