//! The group's own repo in each of its spaces: records, an LtHash digest
//! over them, deniable signed commits, and the repo CAR.

use crate::error::{GroupHostError, Result};
use crate::lifecycle::{dag_cbor_cid, HostKey};
use crate::store::lifecycle::{RecordWrite, RepoCommit, StoredRecord};
use rsky_space::commit::{build_ctx, compute_mac};
use rsky_space::lthash::{element, LtHash};
use rsky_space::{SignedCommit, SpaceId};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

/// The key a space's repo is stored under.
pub fn space_key(space: &SpaceId) -> String {
    format!("{}/{}", space.space_type, space.skey)
}

fn internal(e: impl std::fmt::Display) -> GroupHostError {
    GroupHostError::Internal(format!("space repo: {e}"))
}

/// The LtHash digest over `(path, cid)` entries.
pub fn digest<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> [u8; 32] {
    let mut hash = LtHash::new();
    for (path, cid) in entries {
        let (collection, rkey) = path.split_once('/').unwrap_or((path, ""));
        hash.add(&element(collection, rkey, cid));
    }
    hash.hash()
}

pub fn records_digest(records: &[StoredRecord]) -> [u8; 32] {
    let paths: Vec<(String, &str)> = records
        .iter()
        .map(|r| (format!("{}/{}", r.collection, r.rkey), r.cid.as_str()))
        .collect();
    digest(paths.iter().map(|(p, c)| (p.as_str(), *c)))
}

/// A commit over `hash`, signed afresh with a new `ikm`.
pub fn signed_commit(
    space: &SpaceId,
    author: &str,
    key: &HostKey,
    rev: &str,
    hash: [u8; 32],
) -> Result<SignedCommit> {
    let ikm: [u8; 32] = rand::random();
    let ctx = build_ctx(&space.uri(), author, rev, &ikm);
    let sig = key.sign(&ctx);
    let mac = compute_mac(&ikm, &ctx, &hash).map_err(internal)?;
    Ok(SignedCommit {
        ver: 1,
        hash: hash.to_vec().into(),
        ikm: ikm.to_vec().into(),
        sig: sig.into(),
        mac: mac.to_vec().into(),
        rev: rev.to_string(),
    })
}

/// The commit applying `writes` (records keyed `collection/rkey` holding
/// `(cid, value)`) on top of `current`.
pub fn commit(
    group_did: &str,
    space: &SpaceId,
    key: &HostKey,
    rev: &str,
    current: &[StoredRecord],
    writes: &[(String, String, Option<Value>)],
) -> Result<(RepoCommit, SignedCommit)> {
    let mut entries: BTreeMap<String, String> = current
        .iter()
        .map(|r| (format!("{}/{}", r.collection, r.rkey), r.cid.clone()))
        .collect();
    let mut record_writes = Vec::with_capacity(writes.len());
    for (collection, rkey, value) in writes {
        let path = format!("{collection}/{rkey}");
        let value = match value {
            Some(v) => {
                let cid = dag_cbor_cid(v)?;
                entries.insert(path, cid.clone());
                Some((cid, v.to_string()))
            }
            None => {
                if entries.remove(&path).is_none() {
                    return Err(GroupHostError::NotFound(format!("RecordNotFound: {path}")));
                }
                None
            }
        };
        record_writes.push(RecordWrite {
            collection: collection.clone(),
            rkey: rkey.clone(),
            value,
        });
    }
    let hash = digest(entries.iter().map(|(p, c)| (p.as_str(), c.as_str())));
    let signed = signed_commit(space, group_did, key, rev, hash)?;
    let bytes = rsky_common::struct_to_cbor(&signed).map_err(internal)?;
    let commit_cid = rsky_space::car::cid_for_block(0x71, &bytes).to_string();
    Ok((
        RepoCommit {
            group_did: group_did.to_string(),
            space_key: space_key(space),
            rev: rev.to_string(),
            prev_rev: None,
            head: hex::encode(hash),
            writes: record_writes,
            blocks: vec![(commit_cid, bytes)],
        },
        signed,
    ))
}

/// The group's repo in `space` as a permissioned repo CAR.
pub async fn car(
    space: &SpaceId,
    author: &str,
    key: &HostKey,
    rev: &str,
    records: &[StoredRecord],
) -> Result<Vec<u8>> {
    let mut entries = BTreeMap::new();
    let mut blocks = HashMap::new();
    for r in records {
        let value: Value = serde_json::from_str(&r.value_json).map_err(internal)?;
        let bytes = rsky_common::struct_to_cbor(&value).map_err(internal)?;
        let cid = rsky_space::car::cid_for_block(0x71, &bytes);
        entries.insert(format!("{}/{}", r.collection, r.rkey), cid);
        blocks.insert(cid, bytes);
    }
    let signed = signed_commit(space, author, key, rev, records_digest(records))?;
    rsky_space::repo_car_bytes(&signed, &entries, |cid| blocks.get(cid).cloned())
        .await
        .map_err(internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn space() -> SpaceId {
        SpaceId::new("did:plc:g", "org.atgrp.meta", "self")
    }

    #[test]
    fn commit_verifies_and_tracks_writes() {
        let key = HostKey::generate();
        let writes = vec![
            (
                "a.b.c".to_string(),
                "1".to_string(),
                Some(json!({ "x": 1 })),
            ),
            (
                "a.b.c".to_string(),
                "2".to_string(),
                Some(json!({ "x": 2 })),
            ),
        ];
        let (rc, signed) = commit("did:plc:g", &space(), &key, "3k", &[], &writes).unwrap();
        assert_eq!(rc.space_key, "org.atgrp.meta/self");
        assert_eq!(rc.writes.len(), 2);
        rsky_space::commit::verify_commit(
            &key.did_key(),
            &space().uri(),
            "did:plc:g",
            "3k",
            &signed.ikm,
            &signed.sig,
            &signed.mac,
            &signed.hash,
        )
        .unwrap();
        let stored: Vec<StoredRecord> = rc
            .writes
            .iter()
            .map(|w| {
                let (cid, json) = w.value.clone().unwrap();
                StoredRecord {
                    collection: w.collection.clone(),
                    rkey: w.rkey.clone(),
                    cid,
                    value_json: json,
                    rev: "3k".into(),
                }
            })
            .collect();
        assert_eq!(hex::encode(records_digest(&stored)), rc.head);
        let delete = vec![("a.b.c".to_string(), "1".to_string(), None)];
        let (rc2, _) = commit("did:plc:g", &space(), &key, "3l", &stored, &delete).unwrap();
        assert_ne!(rc2.head, rc.head);
        let missing = vec![("a.b.c".to_string(), "9".to_string(), None)];
        assert!(commit("did:plc:g", &space(), &key, "3l", &stored, &missing).is_err());
    }

    #[tokio::test]
    async fn car_validates_with_the_space_reader() {
        let key = HostKey::generate();
        let value = json!({ "x": 1 });
        let records = vec![StoredRecord {
            collection: "a.b.c".into(),
            rkey: "1".into(),
            cid: dag_cbor_cid(&value).unwrap(),
            value_json: value.to_string(),
            rev: "3k".into(),
        }];
        let bytes = car(&space(), "did:plc:g", &key, "3k", &records)
            .await
            .unwrap();
        let reader = rsky_space::RepoCarValidator::new(std::io::Cursor::new(bytes))
            .await
            .unwrap();
        assert_eq!(reader.commit().rev, "3k");
        assert_eq!(
            reader.commit().hash.to_vec(),
            records_digest(&records).to_vec()
        );
    }
}
