//! One space's part of the daemon's database.

use crate::error::DaemonError;
use crate::host::db::{self, Db};
use crate::host::lock;
use crate::host::outbox::{self, Projector};
use crate::host::stream::log::{Cause, Log, ACTIVE, DELETED};
use crate::store::sqlite::{db_err, status_from_str, status_to_str};
use crate::store::{head_order, HeadOrder, SpaceStore};
use crate::types::{
    CanonicalRecord, Clock, Did, RecordOp, RepoHead, SpaceMeta, Tid, VerifiedRepoDelta,
    VerifiedRepoSnapshot, WriterStatus,
};
use async_trait::async_trait;
use chrono::DateTime;
use rsky_space::{LtHash, SpaceId};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use url::Url;

/// A handle to one space's rows, tied to one binding of the space. Each write
/// also goes to the outbox in the same transaction, so a destination misses
/// nothing that is stored. The handle stops writing once the space is bound
/// again, or has ended and been reopened.
#[derive(Clone)]
pub struct SpaceHandle {
    pub(crate) db: Db,
    pub(crate) id: i64,
    pub(crate) generation: i64,
    /// The number of times the space had ended when this handle was made.
    pub(crate) life: i64,
    pub(crate) space: SpaceId,
    pub(crate) projectors: Arc<[Projector]>,
    pub(crate) written: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    /// Per author, the account's epoch when its repo head was last read. The
    /// epoch counts how many times the account has stopped being active.
    pub(crate) epochs: Arc<Mutex<HashMap<String, i64>>>,
}

/// SQL filter: the spaces owned by `?1` that are being synced. `0` is the
/// character after `/`, so the range covers every space of that owner.
pub(crate) const OWNED: &str = "status = 'wanted' AND space > 'at:space/' || ?1 || '/'
     AND space < 'at:space/' || ?1 || '0'";

/// SQL filter: records the repo had the last time it was read.
const UNKEPT: &str = "AND kept = 0";

/// SQL filter: records a repo had at an earlier PDS and lacks at its current
/// one.
const KEPT: &str = "AND kept = 1";

/// SQL filter: the spaces owned by `?1` that were synced until the owner's
/// account was deleted.
const LEFT: &str = "status = 'left' AND space > 'at:space/' || ?1 || '/'
     AND space < 'at:space/' || ?1 || '0'";

/// What a write to one space's rows needs.
struct Scope<'a> {
    tx: &'a Transaction<'a>,
    id: i64,
    authority: &'a str,
    projectors: &'a [Projector],
    log: Option<Log<'a>>,
}

impl Scope<'_> {
    fn put(&self, repo: &Did, record: &CanonicalRecord, rev: &str) -> Result<(), DaemonError> {
        let (collection, rkey) = (record.collection.as_str(), record.rkey.as_str());
        if let Some(log) = self.log {
            let path = (repo.as_str(), collection, rkey);
            let is_held = self.held_cid(path)?.is_some_and(|cid| !cid.is_empty());
            let operation = if is_held { "update" } else { "create" };
            log.commit(operation, self.id, path, rev)?;
        }
        self.tx
            .execute(
                "INSERT INTO records (space_id, repo, collection, rkey, cid, cbor)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (space_id, repo, collection, rkey)
                 DO UPDATE SET cid = excluded.cid, cbor = excluded.cbor, kept = 0",
                params![
                    self.id,
                    repo.as_str(),
                    collection,
                    rkey,
                    record.cid.to_string(),
                    record.cbor.as_ref()
                ],
            )
            .map_err(db_err)?;
        self.enqueue(repo, collection, rkey, rev)
    }

    fn remove(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        rev: &str,
    ) -> Result<(), DaemonError> {
        if let Some(log) = self.log {
            let path = (repo.as_str(), collection, rkey);
            if self.held_cid(path)?.is_some_and(|cid| !cid.is_empty()) {
                log.commit("delete", self.id, path, rev)?;
            }
        }
        self.discard(repo, collection, rkey, rev)
    }

    /// Delete a record without a stream message of its own. The caller writes
    /// one message that covers it together with other records.
    fn discard(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        rev: &str,
    ) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "DELETE FROM records
                 WHERE space_id = ?1 AND repo = ?2 AND collection = ?3 AND rkey = ?4",
                params![self.id, repo.as_str(), collection, rkey],
            )
            .map_err(db_err)?;
        self.enqueue(repo, collection, rkey, rev)
    }

    fn enqueue(
        &self,
        repo: &Did,
        collection: &str,
        rkey: &str,
        rev: &str,
    ) -> Result<(), DaemonError> {
        for projector in self.projectors {
            if projector.takes(collection, repo.as_str() == self.authority) {
                let path = (repo.as_str(), collection, rkey);
                outbox::enqueue(self.tx, *projector, self.id, path, rev)?;
            }
        }
        Ok(())
    }

    fn held_cid(
        &self,
        (repo, collection, rkey): (&str, &str, &str),
    ) -> Result<Option<String>, DaemonError> {
        self.tx
            .query_row(
                "SELECT cid FROM records
                 WHERE space_id = ?1 AND repo = ?2 AND collection = ?3 AND rkey = ?4",
                params![self.id, repo, collection, rkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    /// Delete every record and the head stored for `repo` in this space.
    /// Returns the repo's last stored revision.
    fn forget(&self, repo: &Did) -> Result<Option<Tid>, DaemonError> {
        let last = self.stored_rev(repo)?;
        let rev = last.as_ref().map_or("", Tid::as_str);
        for (collection, rkey) in self.held(repo, "")?.keys() {
            self.discard(repo, collection, rkey, rev)?;
        }
        self.tx
            .execute(
                "DELETE FROM repo_heads WHERE space_id = ?1 AND repo = ?2",
                params![self.id, repo.as_str()],
            )
            .map_err(db_err)?;
        Ok(last)
    }

    /// Delete what is stored for `repo`, write the stream message for it, and
    /// mark the account for a check with its PDS.
    fn withdraw(&self, repo: &Did) -> Result<(), DaemonError> {
        let last = self.forget(repo)?;
        if let Some(log) = self.log {
            let last = last.as_ref().map(Tid::as_str);
            log.repo_removed(self.id, repo.as_str(), last, Cause::Inventory)?;
            log.doubt(repo.as_str())?;
        }
        Ok(())
    }

    /// Remove the records `repo` had at its current PDS, but only when the
    /// repo also has kept records that this PDS never had. The kept records
    /// stay. Returns whether there are any.
    fn empty(&self, repo: &Did) -> Result<bool, DaemonError> {
        if self.held(repo, KEPT)?.is_empty() {
            return Ok(false);
        }
        let last = self.stored_rev(repo)?;
        let rev = last.as_ref().map_or("", Tid::as_str);
        for (collection, rkey) in self.held(repo, UNKEPT)?.keys() {
            self.remove(repo, collection, rkey, rev)?;
        }
        let none = LtHash::new();
        self.tx
            .execute(
                "UPDATE repo_heads SET rev = NULL, data = ?3, lthash_state = ?4
                 WHERE space_id = ?1 AND repo = ?2",
                params![
                    self.id,
                    repo.as_str(),
                    none.hash().as_slice(),
                    none.state_bytes().as_slice()
                ],
            )
            .map_err(db_err)?;
        Ok(true)
    }

    /// The path and CID of every stored record of `repo` that matches the SQL
    /// filter `which`.
    fn held(
        &self,
        repo: &Did,
        which: &str,
    ) -> Result<HashMap<(String, String), String>, DaemonError> {
        let mut rows = self
            .tx
            .prepare(&format!(
                "SELECT collection, rkey, cid FROM records
                 WHERE space_id = ?1 AND repo = ?2 {which}"
            ))
            .map_err(db_err)?;
        let rows = rows
            .query_map(params![self.id, repo.as_str()], |row| {
                Ok(((row.get(0)?, row.get(1)?), row.get(2)?))
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Whether the repo has never been read from the PDS at `host` before.
    /// On that first read, records the PDS lacks are kept, because the move
    /// may not have carried them over. On later reads they count as deleted.
    fn is_new_host(&self, repo: &Did, host: Option<&Url>) -> Result<bool, DaemonError> {
        if self.log.is_none() {
            return Ok(false);
        }
        let before: Option<Option<String>> = self
            .tx
            .query_row(
                "SELECT host FROM repo_heads WHERE space_id = ?1 AND repo = ?2",
                params![self.id, repo.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let known = before.flatten().zip(host);
        Ok(known.is_some_and(|(before, host)| before != host.as_str()))
    }

    /// Mark a record as kept, because its repo at the current PDS lacks it.
    fn keep(&self, repo: &Did, collection: &str, rkey: &str) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "UPDATE records SET kept = 1
                 WHERE space_id = ?1 AND repo = ?2 AND collection = ?3 AND rkey = ?4",
                params![self.id, repo.as_str(), collection, rkey],
            )
            .map_err(db_err)?;
        Ok(())
    }

    fn stored_rev(&self, repo: &Did) -> Result<Option<Tid>, DaemonError> {
        let rev: Option<Option<String>> = self
            .tx
            .query_row(
                "SELECT rev FROM repo_heads WHERE space_id = ?1 AND repo = ?2",
                params![self.id, repo.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        rev.flatten().map(Tid::parse).transpose()
    }

    fn set_head(&self, repo: &Did, head: &RepoHead) -> Result<(), DaemonError> {
        self.tx
            .execute(
                "INSERT INTO repo_heads (space_id, repo, rev, data, lthash_state, status, host)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (space_id, repo) DO UPDATE SET rev = excluded.rev,
                 data = excluded.data, lthash_state = excluded.lthash_state,
                 status = excluded.status, host = excluded.host",
                params![
                    self.id,
                    repo.as_str(),
                    head.rev.as_ref().map(Tid::as_str),
                    head.data.as_slice(),
                    head.lthash_state.as_slice(),
                    status_to_str(head.status),
                    head.host.as_ref().map(Url::as_str)
                ],
            )
            .map_err(db_err)?;
        match self.log {
            // A PDS may still serve the repo of an account that has left it,
            // so only an account check shows the account is active again.
            Some(log) if head.rev.is_some() && log.standing(repo.as_str())?.0 == ACTIVE => {
                log.author(repo.as_str())
            }
            Some(log) => log.doubt(repo.as_str()),
            None => Ok(()),
        }
    }

    /// Whether records fetched for `repo` may be stored. A deleted account's
    /// records may not. It is an error if the account stopped being active
    /// after `epoch`, which was read before the fetch.
    fn admits(&self, repo: &Did, epoch: Option<i64>) -> Result<bool, DaemonError> {
        let Some(log) = self.log else {
            return Ok(true);
        };
        let (status, current) = log.standing(repo.as_str())?;
        if status == DELETED {
            log.doubt(repo.as_str())?;
            return Ok(false);
        }
        if epoch.is_some_and(|epoch| epoch != current) {
            let account = repo.as_str();
            return Err(DaemonError::Store(format!(
                "{account} ceased to be active while its repo was read"
            )));
        }
        Ok(true)
    }
}

impl SpaceHandle {
    fn epoch(&self, repo: &Did) -> Option<i64> {
        lock(&self.epochs).get(repo.as_str()).copied()
    }

    async fn write<T, F>(&self, work: F) -> Result<T, DaemonError>
    where
        T: Send + 'static,
        F: FnOnce(&Scope<'_>) -> Result<T, DaemonError> + Send + 'static,
    {
        let (id, generation, life) = (self.id, self.generation, self.life);
        let (authority, projectors) = (self.space.authority.clone(), self.projectors.clone());
        let now = self.clock.now();
        let done = self
            .db
            .write(move |tx| {
                let (status, bound): (String, i64) = tx
                    .query_row(
                        "SELECT status, generation FROM spaces WHERE id = ?1",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(db_err)?;
                if bound != generation {
                    return Err(DaemonError::LeaseLost("the space was bound anew".into()));
                }
                if status == "deleted" {
                    return Err(DaemonError::SpaceDeleted);
                }
                let log = Log::of(tx, now)?;
                if let Some(log) = log {
                    if log.life(id)? != life {
                        return Err(DaemonError::LeaseLost(
                            "the space ended and was opened anew".into(),
                        ));
                    }
                }
                work(&Scope {
                    tx,
                    id,
                    authority: &authority,
                    projectors: &projectors,
                    log,
                })
            })
            .await?;
        self.written.notify_waiters();
        Ok(done)
    }
}

/// Delete everything stored for an author, in every space.
pub(crate) fn forget_author(
    tx: &Transaction<'_>,
    did: &str,
    projectors: &[Projector],
) -> Result<(), DaemonError> {
    let repo = Did::parse(did)?;
    let mut spaces = tx
        .prepare(
            "SELECT id, space FROM spaces
             WHERE id IN (SELECT space_id FROM repo_heads WHERE repo = ?1)",
        )
        .map_err(db_err)?;
    let spaces: Vec<(i64, String)> = spaces
        .query_map([did], |row| Ok((row.get(0)?, row.get(1)?)))
        .and_then(Iterator::collect)
        .map_err(db_err)?;
    for (id, space) in spaces {
        let scope = Scope {
            tx,
            id,
            authority: &SpaceId::parse(&space)?.authority,
            projectors,
            log: None,
        };
        scope.forget(&repo)?;
    }
    Ok(())
}

/// Delete what is stored for every space an owner has, and stop syncing them.
/// Returns their ids.
pub(crate) fn forget_owner(
    tx: &Transaction<'_>,
    log: Log<'_>,
    did: &str,
) -> Result<Vec<i64>, DaemonError> {
    let mut owned = tx
        .prepare(&format!("SELECT id FROM spaces WHERE {OWNED}"))
        .map_err(db_err)?;
    let owned: Vec<i64> = owned
        .query_map([did], |row| row.get(0))
        .and_then(Iterator::collect)
        .map_err(db_err)?;
    for id in &owned {
        db::purge(tx, Some(log), *id, Cause::Authority)?;
        tx.execute("UPDATE spaces SET status = 'left' WHERE id = ?1", [id])
            .map_err(db_err)?;
    }
    Ok(owned)
}

/// Start syncing again the spaces that stopped when their owner's account was
/// deleted, whether or not the source still lists them.
pub(crate) fn recall_owner(tx: &Transaction<'_>, did: &str, now: i64) -> Result<(), DaemonError> {
    tx.execute(
        &format!("UPDATE spaces SET status = 'wanted', due_at = ?2 WHERE {LEFT}"),
        params![did, now],
    )
    .map_err(db_err)?;
    Ok(())
}

fn blob<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], DaemonError> {
    bytes
        .try_into()
        .map_err(|_| DaemonError::Store("a repo head of the wrong length".into()))
}

#[async_trait]
impl SpaceStore for SpaceHandle {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        let (id, space) = (self.id, self.space.clone());
        let row: (Option<String>, Option<i64>, Option<String>, Option<String>) = self
            .db
            .read(move |tx| {
                tx.query_row(
                    "SELECT space_rev, last_synced_at, authority_pds, listed_from
                     FROM spaces WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(db_err)
            })
            .await?;
        Ok(SpaceMeta {
            space,
            space_rev: row.0.map(Tid::parse).transpose()?,
            last_synced_at: row.1.and_then(|at| DateTime::from_timestamp(at, 0)),
            authority_pds: row.2.and_then(|url| Url::parse(&url).ok()),
            listed_pds: row.3.and_then(|url| Url::parse(&url).ok()),
        })
    }

    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        let meta = meta.clone();
        self.write(move |scope| {
            scope
                .tx
                .execute(
                    "UPDATE spaces SET space_rev = ?2, last_synced_at = ?3, authority_pds = ?4,
                     listed_from = ?5 WHERE id = ?1",
                    params![
                        scope.id,
                        meta.space_rev.as_ref().map(Tid::as_str),
                        meta.last_synced_at.map(|at| at.timestamp()),
                        meta.authority_pds.as_ref().map(Url::as_str),
                        meta.listed_pds.as_ref().map(Url::as_str)
                    ],
                )
                .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        let (id, did, now) = (self.id, repo.clone(), self.clock.now());
        let (epoch, row) = self
            .db
            .read(move |tx| {
                let epoch = match Log::of(tx, now)? {
                    Some(log) => Some(log.standing(did.as_str())?.1),
                    None => None,
                };
                type Row = (Option<String>, Vec<u8>, Vec<u8>, String, Option<String>);
                let row: Option<Row> = tx
                    .query_row(
                        "SELECT rev, data, lthash_state, status, host FROM repo_heads
                     WHERE space_id = ?1 AND repo = ?2",
                        params![id, did.as_str()],
                        |row| {
                            let head = (row.get(0)?, row.get(1)?, row.get(2)?);
                            Ok((head.0, head.1, head.2, row.get(3)?, row.get(4)?))
                        },
                    )
                    .optional()
                    .map_err(db_err)?;
                Ok((epoch, row))
            })
            .await?;
        if let Some(epoch) = epoch {
            lock(&self.epochs).insert(repo.as_str().into(), epoch);
        }
        row.map(|(rev, data, state, status, host)| {
            Ok(RepoHead {
                rev: rev.map(Tid::parse).transpose()?,
                data: blob(data)?,
                lthash_state: blob(state)?,
                status: status_from_str(&status)?,
                host: host.and_then(|url| Url::parse(&url).ok()),
            })
        })
        .transpose()
    }

    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let (repo, delta, head) = (repo.clone(), delta.clone(), new_head.clone());
        let epoch = self.epoch(&repo);
        let is_admitted = self
            .write(move |scope| {
                if !scope.admits(&repo, epoch)? {
                    return Ok(false);
                }
                let stored = scope.stored_rev(&repo)?;
                if head_order(stored.as_ref(), &delta.final_rev) == HeadOrder::Stale {
                    return Ok(true);
                }
                let rev = delta.final_rev.as_str();
                // With no stored head, the ops are the repo's full history, so
                // any stored record they do not leave in place is gone.
                let mut gone = match stored {
                    Some(_) => HashMap::new(),
                    None => scope.held(&repo, UNKEPT)?,
                };
                for op in &delta.ops {
                    match op {
                        RecordOp::Create(record) | RecordOp::Update { record, .. } => {
                            let path = (record.collection.to_string(), record.rkey.to_string());
                            if gone.remove(&path) != Some(record.cid.to_string()) {
                                scope.put(&repo, record, rev)?;
                            }
                        }
                        RecordOp::Delete {
                            collection, rkey, ..
                        } => {
                            gone.remove(&(collection.to_string(), rkey.to_string()));
                            scope.remove(&repo, collection.as_str(), rkey.as_str(), rev)?;
                        }
                        RecordOp::Superseded { .. } => {}
                    }
                }
                for (collection, rkey) in gone.keys() {
                    scope.remove(&repo, collection, rkey, rev)?;
                }
                scope.set_head(&repo, &head)?;
                Ok(true)
            })
            .await?;
        if is_admitted {
            Ok(())
        } else {
            Err(DaemonError::RepoDeactivated)
        }
    }

    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let (repo, snapshot, head) = (repo.clone(), snapshot.clone(), new_head.clone());
        let epoch = self.epoch(&repo);
        let is_admitted = self
            .write(move |scope| {
                if !scope.admits(&repo, epoch)? {
                    return Ok(false);
                }
                if let Some(stored) = scope.stored_rev(&repo)? {
                    if head_order(Some(&stored), &snapshot.rev) == HeadOrder::Stale {
                        return Err(DaemonError::StaleSnapshot {
                            snapshot: snapshot.rev.as_str().to_string(),
                            head: stored.as_str().to_string(),
                        });
                    }
                }
                let rev = snapshot.rev.as_str();
                let is_new_host = scope.is_new_host(&repo, head.host.as_ref())?;
                let mut gone = scope.held(&repo, UNKEPT)?;
                for record in &snapshot.records {
                    let path = (record.collection.to_string(), record.rkey.to_string());
                    if gone.remove(&path) != Some(record.cid.to_string()) {
                        scope.put(&repo, record, rev)?;
                    }
                }
                if is_new_host && !gone.is_empty() {
                    tracing::warn!(repo = repo.as_str(), host = ?head.host, kept = gone.len(), "keeping the records that a repo lacks at the PDS its account moved to");
                }
                for (collection, rkey) in gone.keys() {
                    match is_new_host {
                        true => scope.keep(&repo, collection, rkey)?,
                        false => scope.remove(&repo, collection, rkey, rev)?,
                    }
                }
                scope.set_head(&repo, &head)?;
                Ok(true)
            })
            .await?;
        if is_admitted {
            Ok(())
        } else {
            Err(DaemonError::RepoDeactivated)
        }
    }

    async fn empty_repo(&self, repo: &Did) -> Result<(), DaemonError> {
        let repo = repo.clone();
        self.write(move |scope| match scope.empty(&repo)? {
            true => Ok(()),
            false => scope.withdraw(&repo),
        })
        .await
    }

    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        let (repo, space_rev) = (repo.clone(), space_rev.cloned());
        self.write(move |scope| {
            scope.withdraw(&repo)?;
            if let Some(space_rev) = space_rev {
                scope
                    .tx
                    .execute(
                        "UPDATE spaces SET space_rev = ?2
                         WHERE id = ?1 AND (space_rev IS NULL OR space_rev < ?2)",
                        params![scope.id, space_rev.as_str()],
                    )
                    .map_err(db_err)?;
            }
            Ok(())
        })
        .await
    }

    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        let repo = repo.clone();
        self.write(move |scope| {
            let changed = scope
                .tx
                .execute(
                    "UPDATE repo_heads SET status = ?3 WHERE space_id = ?1 AND repo = ?2",
                    params![scope.id, repo.as_str(), status_to_str(status)],
                )
                .map_err(db_err)?;
            if changed > 0 {
                // This status is for the repo in one space. The account's own
                // status comes from a separate check with its PDS.
                return match scope.log {
                    Some(log) => log.doubt(repo.as_str()),
                    None => Ok(()),
                };
            }
            let empty = LtHash::new();
            let head = RepoHead {
                rev: None,
                data: empty.hash(),
                lthash_state: empty.state_bytes(),
                status,
                host: None,
            };
            scope.set_head(&repo, &head)
        })
        .await
    }

    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        let id = self.id;
        let repos: Vec<String> = self
            .db
            .read(move |tx| {
                let mut rows = tx
                    .prepare("SELECT repo FROM repo_heads WHERE space_id = ?1 ORDER BY repo")
                    .map_err(db_err)?;
                let rows = rows.query_map([id], |row| row.get(0)).map_err(db_err)?;
                rows.collect::<Result<_, _>>().map_err(db_err)
            })
            .await?;
        repos.into_iter().map(Did::parse).collect()
    }

    async fn purge_space(&self) -> Result<(), DaemonError> {
        let purge = |scope: &Scope<'_>| db::purge(scope.tx, scope.log, scope.id, Cause::Authority);
        match self.write(purge).await {
            Err(DaemonError::SpaceDeleted) => Ok(()),
            done => done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SystemClock;
    use chrono::Utc;

    fn handle(db: &Db, life: i64) -> SpaceHandle {
        SpaceHandle {
            db: db.clone(),
            id: 7,
            generation: 0,
            life,
            space: SpaceId::parse("at:space/did:plc:a/com.example.group/one").unwrap(),
            projectors: Arc::new([]),
            written: Arc::default(),
            clock: Arc::new(SystemClock),
            epochs: Arc::default(),
        }
    }

    /// The result of each kind of write to a space.
    async fn write_all(to: &SpaceHandle) -> Vec<Result<(), DaemonError>> {
        let bob = Did::parse("did:plc:b").unwrap();
        let rev = Tid::parse("2222222222223").unwrap();
        let empty = LtHash::new();
        let head = RepoHead {
            rev: Some(rev.clone()),
            data: empty.hash(),
            lthash_state: empty.state_bytes(),
            status: WriterStatus::Active,
            host: None,
        };
        let delta = VerifiedRepoDelta {
            ops: Vec::new(),
            final_rev: rev,
            final_data: empty.hash(),
        };
        let meta = to.space_meta().await.unwrap();
        vec![
            to.commit_repo_delta(&bob, &delta, &head).await,
            to.set_writer_status(&bob, WriterStatus::Active).await,
            to.remove_repo(&bob, None).await,
            to.save_space_meta(&meta).await,
            to.purge_space().await,
        ]
    }

    #[tokio::test]
    async fn what_was_fetched_of_a_deleted_space_is_not_stored_in_its_successor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        let before = handle(&db, 0);
        let space = before.space.space_ref();
        db.write(move |tx| {
            Log::create(tx, Utc::now())?;
            tx.execute("INSERT INTO spaces (id, space) VALUES (7, ?1)", [space])
                .map_err(db_err)
        })
        .await
        .unwrap();
        let first = write_all(&before).await;
        assert!(first.iter().all(Result::is_ok), "{first:?}");
        let mut ended = write_all(&before).await;
        assert!(ended.pop().unwrap().is_ok(), "it is purged already");
        for write in ended {
            assert!(matches!(write, Err(DaemonError::SpaceDeleted)), "{write:?}");
        }

        db.write(|tx| {
            tx.execute("UPDATE spaces SET status = 'wanted'", [])
                .map_err(db_err)
        })
        .await
        .unwrap();
        for write in write_all(&before).await {
            assert!(matches!(write, Err(DaemonError::LeaseLost(_))), "{write:?}");
        }
        let anew = write_all(&handle(&db, 1)).await;
        assert!(anew.iter().all(Result::is_ok), "{anew:?}");
    }

    #[tokio::test]
    async fn a_repo_read_before_the_one_held_does_not_replace_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("daemon.sqlite")).unwrap();
        let to = handle(&db, 0);
        let space = to.space.space_ref();
        db.write(move |tx| {
            tx.execute("INSERT INTO spaces (id, space) VALUES (7, ?1)", [space])
                .map_err(db_err)
        })
        .await
        .unwrap();
        let bob = Did::parse("did:plc:b").unwrap();
        let empty = LtHash::new();
        let read_at = |rev: &str| {
            let rev = Tid::parse(rev).unwrap();
            let snapshot = VerifiedRepoSnapshot {
                records: Vec::new(),
                rev: rev.clone(),
                data: empty.hash(),
            };
            let head = RepoHead {
                rev: Some(rev),
                data: empty.hash(),
                lthash_state: empty.state_bytes(),
                status: WriterStatus::Active,
                host: None,
            };
            (snapshot, head)
        };
        let (later, held) = read_at("2222222222224");
        to.replace_repo_snapshot(&bob, &later, &held).await.unwrap();
        let (earlier, head) = read_at("2222222222223");
        let refused = to.replace_repo_snapshot(&bob, &earlier, &head).await;
        let is_stale = matches!(refused, Err(DaemonError::StaleSnapshot { .. }));
        assert!(is_stale, "{refused:?}");
        assert_eq!(to.repo_head(&bob).await.unwrap(), Some(held));
    }
}
