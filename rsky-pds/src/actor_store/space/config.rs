//! Changes to a space's configuration, each in one transaction: the policy,
//! the member list, the writer set and the records published from them (spec
//! §Publishing to readers) change together or not at all.

use super::*;
use serde_json::json;
use std::collections::BTreeMap;

/// The collections published from a space's configuration, in the authority's
/// repo.
pub const POLICY_COLLECTION: &str = "com.atproto.space.policy";
pub const MEMBER_COLLECTION: &str = "com.atproto.memberspace.member";
pub const MANAGED_COLLECTIONS: [&str; 2] = [POLICY_COLLECTION, MEMBER_COLLECTION];
pub const POLICY_RECORD_KEY: &str = "self";

/// What a configuration change did that others have to be told of.
#[derive(Debug, Default)]
pub struct ConfigChange {
    /// The commit to the authority's repo, if published records changed.
    pub commit: Option<SpaceCommitResult>,
    /// The accounts taken out of the writer set.
    pub removed_writers: Vec<(String, WriterAdvance)>,
    /// The accounts given access as members.
    pub joined: Vec<String>,
    /// The accounts left without it.
    pub left: Vec<String>,
}

pub fn publishes_policy(policy: &SpacePolicy) -> bool {
    match policy {
        SpacePolicy::Personalspace(_) => false,
        SpacePolicy::Memberspace(m) => m.publish_policy.unwrap_or(false),
        SpacePolicy::Managedspace(m) => m.publish_policy.unwrap_or(false),
    }
}

pub fn publishes_members(policy: &SpacePolicy) -> bool {
    matches!(policy, SpacePolicy::Memberspace(m) if m.publish_members.unwrap_or(false))
}

pub fn policy_record(policy: &SpacePolicy) -> JsonValue {
    json!({ "$type": POLICY_COLLECTION, "policy": policy })
}

pub fn member_record(read: bool, write: bool) -> JsonValue {
    json!({ "$type": MEMBER_COLLECTION, "read": read, "write": write })
}

/// A member's DID as the record key of its published record.
///
/// A record key cannot contain `%`, so a localhost `did:web`'s encoded port is
/// left unencoded: `did:web:localhost%3A2583` becomes `did:web:localhost:2583`.
/// Upstream's `did_to_record_key`, a stopgap until Lexicon has a record-key
/// format for DIDs; like it, only the first `%3A` is replaced.
pub fn member_record_key(did: &str) -> String {
    did.replacen("%3A", ":", 1)
}

impl SpaceStore {
    /// Create a space, or create a deleted one anew, empty (§Space deletion).
    pub async fn create_space(
        &self,
        space: &SpaceId,
        policy: SpacePolicy,
        window: usize,
    ) -> Result<ConfigChange> {
        self.change(space, window, move |tx, space, coexistence| {
            let uri = space.uri();
            match stored_policy(tx, &uri)? {
                Some((_, false)) => return Err(SpaceStoreError::RecordExists(uri).into()),
                Some((_, true)) => empty_deleted_space(tx, space, coexistence)?,
                None => {}
            }
            let stored = serde_json::to_string(&policy)?;
            tx.execute(
                "INSERT INTO space_def \
                 (space_uri, space_type, skey, policy, deleted, created_at) \
                 VALUES (?1, ?2, ?3, ?4, 0, ?5) \
                 ON CONFLICT (space_uri) DO UPDATE \
                 SET policy = excluded.policy, deleted = 0, created_at = excluded.created_at",
                params![
                    uri,
                    space.space_type,
                    space.skey,
                    stored,
                    rsky_common::now()
                ],
            )?;
            Ok((
                ConfigChange::default(),
                published_changes(tx, space, &policy)?,
            ))
        })
        .await
    }

    /// Replace a space's policy. A policy of another `$type` starts without
    /// the members the last one had (§Space policy).
    pub async fn update_space(
        &self,
        space: &SpaceId,
        policy: SpacePolicy,
        window: usize,
    ) -> Result<ConfigChange> {
        self.change(space, window, move |tx, space, _| {
            let uri = space.uri();
            let replaced = live_policy(tx, &uri)?;
            let stored = serde_json::to_string(&policy)?;
            tx.execute(
                "UPDATE space_def SET policy = ?2 WHERE space_uri = ?1",
                params![uri, stored],
            )?;
            let mut change = ConfigChange::default();
            if replaced.type_name() != policy.type_name() {
                change.left = query_strings(
                    tx,
                    "DELETE FROM space_member WHERE space_uri = ?1 RETURNING did",
                    &[&uri],
                )?;
            }
            Ok((change, published_changes(tx, space, &policy)?))
        })
        .await
    }

    /// Add members or replace their `read`/`write` access together, the last
    /// entry of an account deciding. One that may not write leaves the writer
    /// set. The authority needs no entry and gets none (§memberspace).
    pub async fn put_members(
        &self,
        space: &SpaceId,
        members: Vec<(String, bool, bool)>,
        window: usize,
    ) -> Result<ConfigChange> {
        let members: BTreeMap<String, (bool, bool)> = members
            .into_iter()
            .filter(|(did, ..)| *did != space.authority)
            .map(|(did, read, write)| (did, (read, write)))
            .collect();
        self.change(space, window, move |tx, space, _| {
            let uri = space.uri();
            let published = publishes_members(&memberspace_policy(tx, &uri)?);
            let (mut change, mut writes) = (ConfigChange::default(), Vec::new());
            for (did, (read, write)) in &members {
                put_member_row(tx, &uri, did, *read, *write)?;
                if !write {
                    let removed = remove_writer_in(tx, &uri, did)?;
                    change
                        .removed_writers
                        .extend(removed.map(|r| (did.clone(), r)));
                }
                if published {
                    let record = Some(member_record(*read, *write));
                    writes.extend(member_change(tx, &uri, did, record)?);
                }
                let indexed = if *read || *write {
                    &mut change.joined
                } else {
                    &mut change.left
                };
                indexed.push(did.clone());
            }
            Ok((change, writes))
        })
        .await
    }

    /// Remove members, who leave the writer set too. A DID that is not a
    /// member is ignored.
    pub async fn remove_members(
        &self,
        space: &SpaceId,
        dids: Vec<String>,
        window: usize,
    ) -> Result<ConfigChange> {
        self.change(space, window, move |tx, space, _| {
            let uri = space.uri();
            memberspace_policy(tx, &uri)?;
            let (mut change, mut writes) = (ConfigChange::default(), Vec::new());
            for did in &dids {
                let removed = tx.execute(
                    "DELETE FROM space_member WHERE space_uri = ?1 AND did = ?2",
                    params![uri, did],
                )?;
                if removed == 0 {
                    continue;
                }
                change.left.push(did.clone());
                writes.extend(member_change(tx, &uri, did, None)?);
                // A store from before the authority was kept off its own
                // member list: it may write as ever.
                if *did != space.authority {
                    let removed = remove_writer_in(tx, &uri, did)?;
                    change
                        .removed_writers
                        .extend(removed.map(|r| (did.clone(), r)));
                }
            }
            Ok((change, writes))
        })
        .await
    }

    /// Runs `change` and commits the writes it answers to the authority's
    /// repo, in one transaction.
    async fn change<F>(&self, space: &SpaceId, window: usize, change: F) -> Result<ConfigChange>
    where
        F: Fn(&Transaction, &SpaceId, bool) -> Result<(ConfigChange, Vec<SpaceWrite>)>
            + Send
            + 'static,
    {
        self.ensure_json_policies().await?;
        self.ensure_sequenced_writer_set().await?;
        let (space, coexistence) = (space.clone(), self.coexistence);
        self.db
            .tx(move |tx| {
                let (mut change, writes) = change(tx, &space, coexistence)?;
                if !writes.is_empty() {
                    let writes = prepare_writes(writes)?;
                    let commit = apply_writes_tx(tx, &space, &writes, window, coexistence)?;
                    change.commit = Some(commit);
                }
                Ok(change)
            })
            .await
    }
}

/// A space's policy, and whether the space is deleted.
fn stored_policy(tx: &Transaction, uri: &str) -> Result<Option<(String, bool)>> {
    Ok(tx
        .query_row(
            "SELECT policy, deleted FROM space_def WHERE space_uri = ?1",
            [uri],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

fn live_policy(tx: &Transaction, uri: &str) -> Result<SpacePolicy> {
    match stored_policy(tx, uri)? {
        None => Err(SpaceStoreError::SpaceNotFound(uri.to_string()).into()),
        Some((_, true)) => Err(SpaceStoreError::SpaceDeleted(uri.to_string()).into()),
        Some((policy, false)) => Ok(serde_json::from_str(&policy)?),
    }
}

fn memberspace_policy(tx: &Transaction, uri: &str) -> Result<SpacePolicy> {
    match live_policy(tx, uri)? {
        policy @ SpacePolicy::Memberspace(_) => Ok(policy),
        other => Err(SpaceStoreError::PolicyMismatch(other.type_name().to_string()).into()),
    }
}

/// Drops what a deleted space still holds -- 1.15 kept all of it -- and
/// starts the authority's repo again, if it has one, at its next revision.
fn empty_deleted_space(tx: &Transaction, space: &SpaceId, coexistence: bool) -> Result<()> {
    let uri = space.uri();
    for table in ["space_member", "space_writer", "space_record"] {
        tx.execute(&format!("DELETE FROM {table} WHERE space_uri = ?1"), [&uri])?;
    }
    let now = rsky_common::now();
    let dereferenced = dereference_space_blobs_in(tx, &uri)?;
    release_blobs_in(tx, &dereferenced, coexistence, &now)?;
    if repo_state_in(tx, &uri)?.is_some() {
        restart_repo_in(tx, space, &LtHash::new(), &now)?;
        tx.execute(
            "UPDATE space_repo SET deleted = 0 WHERE space_uri = ?1",
            [&uri],
        )?;
    }
    Ok(())
}

/// The writes that bring the published records in step with `policy` and the
/// member list.
fn published_changes(
    tx: &Transaction,
    space: &SpaceId,
    policy: &SpacePolicy,
) -> Result<Vec<SpaceWrite>> {
    let uri = space.uri();
    let mut published = BTreeMap::new();
    if publishes_policy(policy) {
        published.insert(
            (POLICY_COLLECTION.to_string(), POLICY_RECORD_KEY.to_string()),
            policy_record(policy),
        );
    }
    if publishes_members(policy) {
        let mut members =
            tx.prepare("SELECT did, read, write FROM space_member WHERE space_uri = ?1")?;
        let mut members = members.query([&uri])?;
        while let Some(member) = members.next()? {
            let did: String = member.get(0)?;
            // A list from before the authority was kept off it.
            if did != space.authority {
                published.insert(
                    (MEMBER_COLLECTION.to_string(), member_record_key(&did)),
                    member_record(member.get(1)?, member.get(2)?),
                );
            }
        }
    }
    let mut writes = Vec::new();
    let mut stored = tx.prepare(
        "SELECT collection, rkey, cid FROM space_record \
         WHERE space_uri = ?1 AND collection IN (?2, ?3)",
    )?;
    let mut stored = stored.query([uri.as_str(), POLICY_COLLECTION, MEMBER_COLLECTION])?;
    while let Some(record) = stored.next()? {
        let path: (String, String) = (record.get(0)?, record.get(1)?);
        let value = published.remove(&path);
        writes.extend(record_change(path, Some(record.get(2)?), value)?);
    }
    for (path, value) in published {
        writes.extend(record_change(path, None, Some(value))?);
    }
    Ok(writes)
}

/// The write that makes `did`'s published record `record`.
fn member_change(
    tx: &Transaction,
    uri: &str,
    did: &str,
    record: Option<JsonValue>,
) -> Result<Option<SpaceWrite>> {
    let rkey = member_record_key(did);
    let stored = tx
        .query_row(
            "SELECT cid FROM space_record \
             WHERE space_uri = ?1 AND collection = ?2 AND rkey = ?3",
            [uri, MEMBER_COLLECTION, &rkey],
            |row| row.get(0),
        )
        .optional()?;
    record_change((MEMBER_COLLECTION.to_string(), rkey), stored, record)
}

/// The write that turns the record stored at a path, if any, into `value`.
/// None is needed when it is that already.
fn record_change(
    (collection, rkey): (String, String),
    stored: Option<String>,
    value: Option<JsonValue>,
) -> Result<Option<SpaceWrite>> {
    Ok(match (stored, value) {
        (None, None) => None,
        (Some(cid), Some(value)) if encode_record(&value)?.0 == cid => None,
        (None, Some(value)) => Some(SpaceWrite::Create {
            collection,
            rkey,
            value,
        }),
        (Some(_), Some(value)) => Some(SpaceWrite::Update {
            collection,
            rkey,
            value,
            swap_cid: None,
        }),
        (Some(_), None) => Some(SpaceWrite::Delete {
            collection,
            rkey,
            swap_cid: None,
        }),
    })
}
