//! `community.blacksky.purge.record` — one instruction to delete one record.
//!
//! ```json
//! {
//!   "$type": "community.blacksky.purge.record",
//!   "collection": "community.blacksky.status.text",
//!   "rkey": "self",
//!   "cid": "bafyrei…",
//!   "purgeAt": "2026-12-27T12:00:00.000Z",
//!   "createdAt": "2026-12-24T12:00:00.000Z"
//! }
//! ```
//!
//! # Why the subject is named by parts
//!
//! There is no lexicon string format for a record inside a space. The complete
//! set is `datetime`, `uri`, `at-uri`, `did`, `handle`, `at-identifier`, `nsid`,
//! `cid`, `language`, `tid`, `record-key` and `space-ref` — and `space-ref`
//! names the four-part *space*, not a record in it. `com.atproto.repo.strongRef`
//! requires an `at-uri`, which an `at:space/` value is not. So a `subject` field
//! would be an unvalidated string.
//!
//! The protocol does not do it that way either: `com.atproto.space.getRecord`
//! addresses one record with four separate required parameters and has no URI in
//! its input at all. Naming by parts is the house style, not a workaround.
//!
//! And most of a URI would be redundant here, because a purge record is already
//! *in* its space and *in* its repo — so the authority, the space type, the skey
//! and the author DID are fixed by where it sits. Restating them would only
//! create the possibility of their disagreeing with their surroundings, which is
//! the one disagreement that must never happen: a delete has to trace to an
//! instruction written by the same account, in the same repo, under the same
//! authorization. With this shape that is true by construction, and there is
//! nothing to check.
//!
//! # What this module does and does not do
//!
//! It parses one record body and says whether a service may act on it. It does
//! **not** decide *when*: that is the schedule's job, which also has the purge
//! record's own record key — which comes from the listing that returned it, not
//! from the body — and the other purge records naming the same subject.

use crate::error::ReaperError;
use rsky_syntax::datetime::ensure_valid_datetime;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::ensure_valid_record_key;
use serde::{Deserialize, Serialize};

/// The NSID this record type is published under.
pub const NSID: &str = "community.blacksky.purge.record";

/// The collections the PDS writes and refuses writes to, in any repo: they are
/// the PDS's copy of the space's configuration rather than the account's
/// records, and every write handler rejects them.
///
/// A purge record naming one can never be acted on, so it is rejected here
/// rather than attempted and refused — the service must not even try.
pub const MANAGED_COLLECTIONS: [&str; 2] =
    ["com.atproto.space.policy", "com.atproto.memberspace.member"];

/// A purge record exactly as it sits on the wire.
///
/// `$type` is optional on the way in. A record returned by
/// `com.atproto.space.listRecords` or `listRepoOps` carries one, but the
/// collection it was listed under is what actually identifies it, and refusing
/// a record for the sake of a field whose value is already known would be
/// refusing to delete something a user asked to have deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeRecord {
    #[serde(rename = "$type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// The collection of the record to delete, in this same repo and space.
    pub collection: String,
    /// The record key of the record to delete.
    pub rkey: String,
    /// If present, the subject is deleted only while its CID still matches, so
    /// that editing it cancels the purge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    /// The instant at or after which the subject is to be deleted.
    pub purge_at: String,
    /// When this purge record was written.
    pub created_at: String,
}

/// A purge record that has been checked and whose `purgeAt` is an instant
/// rather than a string.
///
/// The instant is the point of this type. `purgeAt` is a lexicon `datetime`,
/// which permits a timezone offset as well as `Z`, so
/// `2026-12-27T01:23:45.678+01:00` is *earlier* than `2026-12-27T01:23:45.678Z`
/// as a moment and *later* as a string. A service that sorted its schedule as
/// strings would delete records an hour early, and nothing it deleted could be
/// got back. Parsing here, once, is what makes that mistake unavailable
/// downstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purge {
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
    pub purge_at: chrono::DateTime<chrono::Utc>,
}

impl Purge {
    /// Whether this instruction carries a `cid` guard.
    ///
    /// Worth a name of its own because it decides a good deal more than one
    /// field: a guarded purge is re-read before it is acted on, and is never
    /// pooled into a batch with other entries.
    pub fn is_guarded(&self) -> bool {
        self.cid.is_some()
    }
}

/// Why a purge record cannot be acted on.
///
/// Every one of these is a bug in whatever *wrote* the record rather than a
/// condition that might clear, so a service reports them and does not retry
/// them. They are distinguished rather than collapsed into one string because
/// the operator's question is "which client is doing this?", and the answer is
/// easier to give when the complaint names the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// `collection` is not an NSID.
    Collection(String),
    /// `rkey` is not a record key.
    RecordKey(String),
    /// `purgeAt` is not a lexicon datetime.
    PurgeAt(String),
    /// `createdAt` is not a lexicon datetime.
    CreatedAt(String),
    /// The subject is a collection the PDS manages, which no account may write
    /// to in any repo.
    ManagedCollection(String),
    /// `$type` is present and names something other than this record type.
    Type(String),
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejection::Collection(detail) => write!(f, "collection is not an NSID: {detail}"),
            Rejection::RecordKey(detail) => write!(f, "rkey is not a record key: {detail}"),
            Rejection::PurgeAt(detail) => write!(f, "purgeAt is not a datetime: {detail}"),
            Rejection::CreatedAt(detail) => write!(f, "createdAt is not a datetime: {detail}"),
            Rejection::ManagedCollection(collection) => write!(
                f,
                "{collection} records are managed by the space's policy and cannot be deleted by an account"
            ),
            Rejection::Type(found) => write!(f, "$type is `{found}`, not `{NSID}`"),
        }
    }
}

impl From<Rejection> for ReaperError {
    fn from(rejection: Rejection) -> Self {
        ReaperError::PurgeRecord(rejection.to_string())
    }
}

impl PurgeRecord {
    /// Check the record and resolve `purgeAt` to an instant.
    ///
    /// Everything required is checked, including `createdAt`, which the service
    /// never reads. Refusing a record over a field nobody uses may look severe,
    /// and the alternative is worse: a record that fails its own lexicon is one
    /// whose other fields were written by something that is not following the
    /// schema either, and acting on it would mean deleting on the say-so of a
    /// client already known to be wrong. Refusing is also the safe direction —
    /// the record lingers, which another purge record can fix, where deleting it
    /// in error cannot be undone.
    pub fn validate(&self) -> std::result::Result<Purge, Rejection> {
        if let Some(found) = &self.r#type {
            if found != NSID {
                return Err(Rejection::Type(found.clone()));
            }
        }
        ensure_valid_nsid(self.collection.as_str())
            .map_err(|error| Rejection::Collection(error.to_string()))?;
        if MANAGED_COLLECTIONS.contains(&self.collection.as_str()) {
            return Err(Rejection::ManagedCollection(self.collection.clone()));
        }
        ensure_valid_record_key(self.rkey.as_str())
            .map_err(|error| Rejection::RecordKey(error.to_string()))?;
        let purge_at = ensure_valid_datetime(self.purge_at.as_str())
            .map_err(|error| Rejection::PurgeAt(error.to_string()))?;
        ensure_valid_datetime(self.created_at.as_str())
            .map_err(|error| Rejection::CreatedAt(error.to_string()))?;
        Ok(Purge {
            collection: self.collection.clone(),
            rkey: self.rkey.clone(),
            cid: self.cid.clone(),
            purge_at: purge_at.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn record(value: serde_json::Value) -> PurgeRecord {
        serde_json::from_value(value).expect("fixture should deserialize")
    }

    fn unguarded() -> serde_json::Value {
        json!({
            "$type": NSID,
            "collection": "community.blacksky.status.text",
            "rkey": "self",
            "purgeAt": "2026-12-27T12:00:00.000Z",
            "createdAt": "2026-12-24T12:00:00.000Z",
        })
    }

    #[test]
    fn an_unguarded_record_validates_and_names_a_slot() {
        let purge = record(unguarded()).validate().expect("should validate");
        assert_eq!(purge.collection, "community.blacksky.status.text");
        assert_eq!(purge.rkey, "self");
        assert!(!purge.is_guarded());
        assert_eq!(
            purge.purge_at,
            chrono::Utc
                .with_ymd_and_hms(2026, 12, 27, 12, 0, 0)
                .unwrap()
        );
    }

    #[test]
    fn a_cid_makes_the_record_guarded() {
        let mut value = unguarded();
        value["cid"] = json!("bafyreia7zk4qj5wmxhbqnvd3xsl2pzrfmhq6tgxkqzjv5y7bnhqwmzxkqa");
        let purge = record(value).validate().expect("should validate");
        assert!(purge.is_guarded());
        assert_eq!(
            purge.cid.as_deref(),
            Some("bafyreia7zk4qj5wmxhbqnvd3xsl2pzrfmhq6tgxkqzjv5y7bnhqwmzxkqa")
        );
    }

    fn instant(purge_at: &str) -> chrono::DateTime<chrono::Utc> {
        let mut value = unguarded();
        value["purgeAt"] = json!(purge_at);
        record(value).validate().expect("should validate").purge_at
    }

    /// The trap §6.6 exists for: a schedule sorted as strings deletes records
    /// early, and nothing deleted can be got back.
    ///
    /// Two shapes of it, because only one of them is obvious. A **negative**
    /// offset reverses the order with the digits held identical: `-` is 0x2D
    /// and `Z` is 0x5A, so the offset string sorts first while naming the later
    /// moment.
    #[test]
    fn a_negative_offset_sorts_opposite_to_the_instant_it_names() {
        let minus_five = "2026-12-27T01:23:45.678-05:00";
        let zulu = "2026-12-27T01:23:45.678Z";
        assert!(minus_five < zulu, "the strings put -05:00 first");
        assert!(
            instant(minus_five) > instant(zulu),
            "the instants put it five hours later"
        );
    }

    /// And the shape that does not depend on the suffix at all: once the local
    /// time digits differ, the string comparison is reading a wall clock in an
    /// unknown timezone and the answer is simply unrelated to the ordering of
    /// the moments.
    #[test]
    fn differing_local_times_sort_opposite_to_the_instants_they_name() {
        let plus_two = "2026-12-27T02:00:00.000+02:00";
        let zulu = "2026-12-27T01:00:00.000Z";
        assert!(zulu < plus_two, "the strings put 01:00 first");
        assert!(
            instant(plus_two) < instant(zulu),
            "the instants put +02:00 an hour earlier"
        );
    }

    /// Worth pinning: with a **positive** offset and identical digits the two
    /// orderings coincide, because `+` is 0x2B and sorts before `Z` just as the
    /// moment does. A test built on that pair would pass against a service that
    /// compared strings, and prove nothing.
    #[test]
    fn a_positive_offset_happens_to_sort_the_same_way_and_proves_nothing() {
        let plus_one = "2026-12-27T01:23:45.678+01:00";
        let zulu = "2026-12-27T01:23:45.678Z";
        assert!(plus_one < zulu);
        assert!(instant(plus_one) < instant(zulu));
    }

    /// Legal to write and means "as soon as you can". Write-and-forget is a
    /// real use, and a client that could not assume it would have to do date
    /// arithmetic to avoid it.
    #[test]
    fn a_purge_at_already_in_the_past_is_valid() {
        let mut value = unguarded();
        value["purgeAt"] = json!("1985-04-12T23:20:50.123Z");
        assert!(record(value).validate().is_ok());
    }

    #[test]
    fn minus_zero_zero_is_refused() {
        let mut value = unguarded();
        value["purgeAt"] = json!("2026-12-27T12:00:00.000-00:00");
        assert!(matches!(
            record(value).validate(),
            Err(Rejection::PurgeAt(_))
        ));
    }

    #[test]
    fn a_purge_at_without_a_timezone_is_refused() {
        let mut value = unguarded();
        value["purgeAt"] = json!("2026-12-27T12:00:00.000");
        assert!(matches!(
            record(value).validate(),
            Err(Rejection::PurgeAt(_))
        ));
    }

    #[test]
    fn a_bad_created_at_is_refused_even_though_nothing_reads_it() {
        let mut value = unguarded();
        value["createdAt"] = json!("yesterday");
        assert!(matches!(
            record(value).validate(),
            Err(Rejection::CreatedAt(_))
        ));
    }

    #[test]
    fn a_collection_that_is_not_an_nsid_is_refused() {
        let mut value = unguarded();
        value["collection"] = json!("not an nsid");
        assert!(matches!(
            record(value).validate(),
            Err(Rejection::Collection(_))
        ));
    }

    #[test]
    fn an_rkey_that_is_not_a_record_key_is_refused() {
        let mut value = unguarded();
        value["rkey"] = json!("");
        assert!(matches!(
            record(value).validate(),
            Err(Rejection::RecordKey(_))
        ));
    }

    /// No account may write these in any repo, so an instruction to delete one
    /// can never be carried out. It is refused here rather than attempted and
    /// rejected by the PDS.
    #[test]
    fn a_managed_collection_is_refused() {
        for collection in MANAGED_COLLECTIONS {
            let mut value = unguarded();
            value["collection"] = json!(collection);
            assert_eq!(
                record(value).validate(),
                Err(Rejection::ManagedCollection(collection.to_string())),
                "{collection} should be refused"
            );
        }
    }

    /// A purge record naming another purge record is ordinary, including one
    /// naming itself: that is a self-deleting record, and a chain of them is a
    /// chain. The collection is treated like any other.
    #[test]
    fn a_purge_record_may_name_a_purge_record() {
        let mut value = unguarded();
        value["collection"] = json!(NSID);
        assert!(record(value).validate().is_ok());
    }

    #[test]
    fn a_missing_type_is_accepted_because_the_collection_already_identifies_it() {
        let mut value = unguarded();
        value.as_object_mut().unwrap().remove("$type");
        let purge = record(value).validate().expect("should validate");
        assert_eq!(purge.rkey, "self");
    }

    #[test]
    fn a_type_naming_something_else_is_refused() {
        let mut value = unguarded();
        value["$type"] = json!("app.bsky.feed.post");
        assert_eq!(
            record(value).validate(),
            Err(Rejection::Type("app.bsky.feed.post".to_string()))
        );
    }

    #[test]
    fn a_record_missing_a_required_field_does_not_deserialize() {
        let mut value = unguarded();
        value.as_object_mut().unwrap().remove("purgeAt");
        assert!(serde_json::from_value::<PurgeRecord>(value).is_err());
    }

    /// The wire names are camelCase, and `cid` is omitted rather than written
    /// as null when there is no guard.
    #[test]
    fn it_serializes_back_to_the_wire_shape() {
        let serialized = serde_json::to_value(record(unguarded())).expect("should serialize");
        assert_eq!(serialized, unguarded());
        assert!(serialized.get("cid").is_none());
    }

    #[test]
    fn rejections_say_which_field_was_wrong() {
        assert!(Rejection::PurgeAt("bad".into())
            .to_string()
            .starts_with("purgeAt is not a datetime"));
        assert!(Rejection::CreatedAt("bad".into())
            .to_string()
            .starts_with("createdAt is not a datetime"));
        assert!(Rejection::Collection("bad".into())
            .to_string()
            .starts_with("collection is not an NSID"));
        assert!(Rejection::RecordKey("bad".into())
            .to_string()
            .starts_with("rkey is not a record key"));
        assert!(
            Rejection::ManagedCollection("com.atproto.space.policy".into())
                .to_string()
                .contains("managed by the space's policy")
        );
        assert!(Rejection::Type("x".into()).to_string().contains(NSID));
    }

    #[test]
    fn a_rejection_becomes_a_reaper_error_carrying_its_message() {
        let error: ReaperError = Rejection::RecordKey("empty".to_string()).into();
        assert!(error.to_string().contains("rkey is not a record key"));
    }
}
