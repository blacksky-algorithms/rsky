//! A whole space repo read out from one snapshot, a batch of records at a
//! time, so that its size is never held in memory.

use super::{live_repo_state_in, row_to_record, SpaceRecordRow, SpaceRepoState, SpaceStore};
use anyhow::{Context, Result};
use futures::stream::{self, Stream};
use lexicon_cid::Cid;
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::{spawn_blocking, JoinHandle};
use tokio::time::{timeout_at, Instant};

/// A batch ends with the record that takes it to either of these.
const BATCH_BYTES: usize = 256 * 1024;
const BATCH_RECORDS: usize = 500;
/// Batches read ahead of the client.
const BATCHES_AHEAD: usize = 2;

/// A repo, with every record in it. They are read from one snapshot, so the
/// repo's digest is that of the records.
pub struct SpaceExport {
    pub repo: SpaceRepoState,
    /// Every record's path and cid, when asked for.
    pub index: BTreeMap<String, Cid>,
    batches: mpsc::Receiver<Vec<SpaceRecordRow>>,
    reader: JoinHandle<Result<()>>,
}

impl SpaceExport {
    /// The records in the order of their `collection/rkey` paths' bytes. It
    /// ends with an error when the repo was not read to its end.
    pub fn records(self) -> impl Stream<Item = Result<Vec<SpaceRecordRow>>> + Send + 'static {
        stream::try_unfold(
            (self.batches, self.reader),
            |(mut batches, reader)| async move {
                if let Some(batch) = batches.recv().await {
                    return Ok(Some((batch, (batches, reader))));
                }
                reader.await??;
                Ok(None)
            },
        )
    }
}

impl SpaceStore {
    /// Starts reading out a repo, erroring when it is missing or deleted, on
    /// a connection of its own. It stops when the export is dropped, and
    /// fails once `time` has passed. `slot` is held for as long as it reads.
    pub async fn export_repo<G: Send + 'static>(
        &self,
        space_uri: &str,
        with_index: bool,
        time: Duration,
        slot: G,
    ) -> Result<SpaceExport> {
        let (db, uri) = (self.db.clone(), space_uri.to_string());
        let (conn, repo, index) = spawn_blocking(move || -> Result<_> {
            let conn = db.reader()?;
            conn.execute_batch("BEGIN")?;
            let repo = live_repo_state_in(&conn, &uri)?;
            let index = match with_index {
                true => index_in(&conn, &uri)?,
                false => BTreeMap::new(),
            };
            Ok((conn, repo, index))
        })
        .await??;
        let (sender, batches) = mpsc::channel(BATCHES_AHEAD);
        let uri = space_uri.to_string();
        let deadline = Instant::now() + time;
        let reader = spawn_blocking(move || {
            let _slot = slot;
            read_records(&conn, &uri, |batch| {
                Handle::current()
                    .block_on(timeout_at(deadline, sender.send(batch)))
                    .context("the export took too long")?
                    .context("the export was abandoned")
            })
        });
        Ok(SpaceExport {
            repo,
            index,
            batches,
            reader,
        })
    }
}

fn index_in(conn: &Connection, space_uri: &str) -> Result<BTreeMap<String, Cid>> {
    let mut stmt = conn
        .prepare("SELECT collection || '/' || rkey, cid FROM space_record WHERE space_uri = ?1")?;
    let mut rows = stmt.query([space_uri])?;
    let mut index = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let cid = Cid::from_str(&row.get::<_, String>(1)?)?;
        index.insert(row.get(0)?, cid);
    }
    Ok(index)
}

fn read_records(
    conn: &Connection,
    space_uri: &str,
    send: impl Fn(Vec<SpaceRecordRow>) -> Result<()>,
) -> Result<()> {
    // By path: `a.b.c.d/x` comes before `a.b.c/x`.
    let collections = conn
        .prepare(
            "SELECT collection FROM space_record WHERE space_uri = ?1 \
             GROUP BY collection ORDER BY collection || '/'",
        )?
        .query_map([space_uri], |row| row.get(0))?
        .collect::<Result<Vec<String>, rusqlite::Error>>()?;
    let mut records = conn.prepare(
        "SELECT collection, rkey, cid, rev, value FROM space_record \
         WHERE space_uri = ?1 AND collection = ?2 ORDER BY rkey",
    )?;
    let (mut batch, mut bytes) = (Vec::new(), 0);
    for collection in collections {
        let mut rows = records.query(params![space_uri, collection])?;
        while let Some(row) = rows.next()? {
            let record = row_to_record(row)?;
            bytes += record.value.len();
            batch.push(record);
            if bytes >= BATCH_BYTES || batch.len() == BATCH_RECORDS {
                send(std::mem::take(&mut batch))?;
                bytes = 0;
            }
        }
    }
    send(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor_store::space::{SpaceWrite, DEFAULT_OPLOG_WINDOW};
    use futures::TryStreamExt;
    use rsky_space::lthash::{element, LtHash};
    use rsky_space::space_id::SpaceId;
    use serde_json::json;
    use std::sync::Arc;

    const MINUTE: Duration = Duration::from_secs(60);

    async fn store() -> (tempfile::TempDir, SpaceStore) {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::actor_store::db::get_migrated_db(dir.path().join("store.sqlite"));
        let store = SpaceStore::new("did:plc:author".to_string(), db.await.unwrap());
        (dir, store)
    }

    fn space() -> SpaceId {
        SpaceId::new("did:plc:auth", "com.example.forum", "self")
    }

    async fn write(store: &SpaceStore, records: &[(&str, String, usize)]) {
        let writes = records.iter().map(|(collection, rkey, size)| {
            let text = "x".repeat(*size);
            SpaceWrite::Create {
                collection: collection.to_string(),
                rkey: rkey.clone(),
                value: json!({ "text": text }),
            }
        });
        store
            .apply_writes(&space(), writes.collect(), vec![], DEFAULT_OPLOG_WINDOW)
            .await
            .unwrap();
    }

    /// Four records, each a batch of its own: more than are read ahead.
    async fn large_repo() -> (tempfile::TempDir, SpaceStore) {
        let (dir, store) = store().await;
        let rkeys = ["a", "b", "c", "d"];
        let records = rkeys.map(|rkey| ("com.example.post", rkey.to_string(), BATCH_BYTES));
        write(&store, &records).await;
        (dir, store)
    }

    /// An archive's keys must ascend byte by byte, and a longer collection
    /// sorts before the one it starts with: `.` and `-` come before `/`.
    #[tokio::test]
    async fn an_export_is_the_whole_repo_in_the_order_of_its_paths() {
        let (_dir, store) = store().await;
        let collections = [
            "com.example.post",
            "com.example.post.reply",
            "com.example-b.post",
        ];
        let mut records = Vec::new();
        for collection in collections {
            records.extend((0..BATCH_RECORDS).map(|n| (collection, format!("3k{n:04}"), 1)));
        }
        write(&store, &records).await;

        let uri = space().uri();
        let export = store.export_repo(&uri, true, MINUTE, ()).await.unwrap();
        // What is written from here on is not in the snapshot.
        write(&store, &[("com.example.post", "later".to_string(), 1)]).await;
        let (hash, index) = (export.repo.hash(), export.index.clone());
        let batches: Vec<Vec<SpaceRecordRow>> = export.records().try_collect().await.unwrap();
        assert!(batches.len() > BATCHES_AHEAD);

        let exported = batches.concat();
        let path = |record: &SpaceRecordRow| format!("{}/{}", record.collection, record.rkey);
        let paths: Vec<String> = exported.iter().map(path).collect();
        assert_eq!(paths.len(), records.len());
        assert!(paths.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(index.keys().eq(&paths));
        let cids: Vec<String> = index.values().map(Cid::to_string).collect();
        assert!(exported.iter().map(|record| &record.cid).eq(&cids));
        let mut digest = LtHash::new();
        for record in &exported {
            digest.add(&element(&record.collection, &record.rkey, &record.cid));
        }
        assert_eq!(digest.hash(), hash);
    }

    #[tokio::test]
    async fn an_export_out_of_time_ends_with_an_error() {
        let (_dir, store) = large_repo().await;
        let uri = space().uri();
        let export = store.export_repo(&uri, false, Duration::ZERO, ());
        let export = export.await.unwrap();
        while !export.reader.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let read: Vec<Result<_>> = futures::StreamExt::collect(export.records()).await;
        assert_eq!(read.len(), BATCHES_AHEAD + 1);
        let err = read.last().unwrap().as_ref().unwrap_err();
        assert!(err.to_string().contains("too long"), "{err}");
    }

    #[tokio::test]
    async fn an_abandoned_export_gives_its_slot_back() {
        let (_dir, store) = large_repo().await;
        let slot = Arc::new(());
        let held = Arc::downgrade(&slot);
        let uri = space().uri();
        let export = store.export_repo(&uri, false, MINUTE, slot).await.unwrap();
        assert!(held.upgrade().is_some());
        drop(export);
        while held.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
