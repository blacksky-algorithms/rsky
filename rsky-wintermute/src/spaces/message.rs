//! Parses the messages of a syncer's space stream into the changes wintermute stores.

use crate::types::WintermuteError;
use chrono::{DateTime, SecondsFormat, Utc};
use rsky_syntax::aturi::SpaceRef;
use serde::Deserialize;
use serde_json::Value;

/// A record whose URI is longer is not stored, so that every index entry fits.
pub const MAX_URI_BYTES: usize = 1024;

/// The space, author and record key that locate one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub space: SpaceRef,
    pub did: String,
    pub collection: String,
    pub rkey: String,
    pub uri: String,
}

/// The current version of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub at: Address,
    pub cid: String,
    pub rev: String,
    /// When the syncer synced the record.
    pub time: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Put(Box<Record>),
    Delete(Address),
    /// The syncer no longer holds any of an author's records in a space.
    RepoRemoved {
        space: String,
        did: String,
    },
    /// The syncer is about to send all of an author's records in a space again.
    Resent {
        space: String,
        did: String,
    },
    SpaceDeleted {
        space: String,
    },
    AccountDeleted {
        did: String,
    },
    /// Nothing to store.
    Nothing,
}

/// One stream message with its `seq`, which only an informational message lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub seq: Option<i64>,
    pub change: Change,
}

#[derive(Deserialize)]
struct Frame {
    #[serde(rename = "$type")]
    kind: String,
    #[serde(default)]
    payload: Value,
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Payload {
    #[serde(rename = "$type")]
    kind: String,
    seq: Option<i64>,
    time: String,
    did: Option<String>,
    space: Option<String>,
    operation: String,
    collection: String,
    rkey: String,
    rev: String,
    cid: Option<String>,
    record: Option<Value>,
    account: Value,
    name: String,
    message: String,
}

fn clean(text: &str) -> String {
    text.replace('\0', "")
}

/// `time` in the appview's timestamp format, or the current time if `time` is not a timestamp.
fn indexed_at(time: &str) -> String {
    DateTime::parse_from_rfc3339(time)
        .map_or_else(|_| Utc::now(), |time| time.with_timezone(&Utc))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

impl Payload {
    fn address(&self) -> Option<Address> {
        let space = SpaceRef::parse(self.space.as_deref()?).ok()?;
        let did = self.did.clone()?;
        let uri = space.record_uri(&did, &self.collection, &self.rkey).ok()?;
        let uri = uri.to_string();
        (uri.len() <= MAX_URI_BYTES).then(|| Address {
            space,
            did,
            collection: self.collection.clone(),
            rkey: self.rkey.clone(),
            uri,
        })
    }

    fn commit(self) -> Option<Change> {
        let at = self.address()?;
        if self.operation == "delete" {
            return Some(Change::Delete(at));
        }
        let is_put = matches!(self.operation.as_str(), "create" | "update");
        let (value, cid) = (self.record.filter(|_| is_put)?, self.cid?);
        Some(Change::Put(Box::new(Record {
            at,
            cid: clean(&cid),
            rev: clean(&self.rev),
            time: indexed_at(&self.time),
            value,
        })))
    }

    /// The space a message names and, if it is a valid DID, the author.
    fn scope(&self) -> Option<(String, Option<String>)> {
        let space = SpaceRef::parse(self.space.as_deref()?).ok()?;
        let did = self
            .did
            .clone()
            .filter(|did| rsky_syntax::did::ensure_valid_did(did.as_str()).is_ok());
        Some((space.to_string(), did))
    }

    fn change(self) -> Option<Change> {
        let kind = self.kind.rsplit('#').next().unwrap_or_default().to_owned();
        match (kind.as_str(), self.operation.as_str()) {
            ("commit", _) => self.commit(),
            ("scope", "spaceDeleted") => {
                let (space, _) = self.scope()?;
                Some(Change::SpaceDeleted { space })
            }
            ("scope", "repoRemoved") => match self.scope()? {
                (space, Some(did)) => Some(Change::RepoRemoved { space, did }),
                _ => None,
            },
            // A sync message without a space is about the author's public repo.
            ("sync", _) if self.space.is_some() => match self.scope()? {
                (space, Some(did)) => Some(Change::Resent { space, did }),
                _ => None,
            },
            ("account", _) if self.account["status"] == "deleted" => {
                let did = self.did.clone()?;
                rsky_syntax::did::ensure_valid_did(did.as_str()).ok()?;
                Some(Change::AccountDeleted { did })
            }
            ("sync" | "account" | "identity", _) => Some(Change::Nothing),
            ("info", _) => {
                tracing::info!("space stream notice {}: {}", self.name, self.message);
                Some(Change::Nothing)
            }
            _ => None,
        }
    }
}

/// Logs and counts a message that is not understood, and stores nothing for it.
fn skipped(seq: Option<i64>, kind: &str) -> Event {
    tracing::warn!("skipping space stream message {seq:?} of kind {kind:?}");
    crate::metrics::SPACE_STREAM_ERRORS_TOTAL
        .with_label_values(&["not_understood"])
        .inc();
    Event {
        seq,
        change: Change::Nothing,
    }
}

/// Reads one frame; an unknown message keeps its `seq` so the cursor can pass it, and an error frame ends the stream.
pub fn parse(frame: &str) -> Result<Event, WintermuteError> {
    let Ok(frame) = serde_json::from_str::<Frame>(frame) else {
        return Ok(skipped(None, "unreadable"));
    };
    if frame.kind == "error" {
        return Err(WintermuteError::Other(format!(
            "the space stream ended with {}: {}",
            frame.error, frame.message
        )));
    }
    let seq = frame.payload["seq"].as_i64();
    let Ok(payload) = serde_json::from_value::<Payload>(frame.payload) else {
        return Ok(skipped(seq, "unreadable"));
    };
    let kind = payload.kind.clone();
    Ok(payload
        .change()
        .map_or_else(|| skipped(seq, &kind), |change| Event { seq, change }))
}
