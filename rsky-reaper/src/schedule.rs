//! What is scheduled, what is due, and in what grouping it may be deleted.
//!
//! Pure: no network, no clock of its own, no state beyond what it is given.
//! The schedule is a **cache of what the purge records say**, and re-deriving
//! it is not an exceptional recovery path but the normal operating mode — a
//! host may truncate its operation log, and in the form this service uses a
//! truncated log is a successful page that is silently short, so the only
//! defence is to re-enumerate on a bounded cycle and rebuild.
//!
//! # The three rules that are easy to get wrong
//!
//! **The most recently written purge record wins, and it wins completely.**
//! Several purge records may name one subject. The one with the greatest
//! **record key** — a TID, which the PDS assigns in order — supersedes the rest
//! entirely: its time, its `cid` guard *or its absence of one*, and its
//! cancellation. A guard belonging to a superseded record does not apply —
//! otherwise a stale `cid` would let an old instruction cancel a deadline the
//! user set afterwards. And if the winner's guard cancels the purge, nothing is
//! deleted at all, not even by the older unguarded records naming the same
//! subject, which would otherwise delete the very record the user's edit was
//! meant to save.
//!
//! Write order rather than the greater `purgeAt`, because the deadline cannot
//! express a user *shortening* one, and because a single far-future record with
//! an unmatchable guard would otherwise cancel a subject's purges for good.
//!
//! **A deleted subject does not remove the entry.** An instruction that has
//! outlived its subject is still an instruction, and clearing it is the
//! service's job. Dropping the entry would strand the purge record in the repo
//! permanently — a growing, never-pruned index of what the account has already
//! deleted and roughly when, readable by every syncer of the space.
//!
//! **Guarded entries are not pooled into batches.** A guard must be re-read
//! immediately before the delete it authorizes, and a shared batch cannot
//! provide that: filling two hundred writes means the first guard was checked
//! a hundred and ninety-nine round trips earlier. That is not merely a wider
//! race — at a literal record key the thing that invalidates a guard is the
//! user writing a replacement, so a replacement landing inside the batch window
//! is deleted by an instruction written for its predecessor. The batch window
//! manufactures exactly the failure the guard was made required to prevent.

use crate::error::ReaperError;
use crate::purge_record::{Purge, PurgeRecord, Rejection, NSID as PURGE_COLLECTION};
use crate::space::{RecordRef, MAX_WRITES};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rsky_lexicon::com::atproto::space::{Record, RepoOp};
use std::collections::BTreeMap;
use std::time::Duration;

/// How long after `purgeAt` the service waits, and how wrong its own clock
/// might be.
///
/// Both exist for the same reason and it is not symmetry. A record deleted late
/// is a nuisance; a record deleted early is gone, with no copy kept anywhere
/// and no tombstone left behind. A grace margin of zero on a clock running
/// fast destroys data that was not yet due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Margin {
    grace: Duration,
    uncertainty: Duration,
}

impl Margin {
    /// `grace` must be greater than zero.
    pub fn new(grace: Duration, uncertainty: Duration) -> Result<Self, ReaperError> {
        if grace.is_zero() {
            return Err(ReaperError::Config(
                "the grace margin must be greater than zero: a margin of zero on a clock \
                 running fast deletes records that are not yet due, and nothing deleted can \
                 be recovered"
                    .to_string(),
            ));
        }
        Ok(Self { grace, uncertainty })
    }

    /// How long after `purgeAt` an entry may be acted on.
    ///
    /// The larger of the two rather than their sum: waiting out the grace
    /// margin already covers a clock wrong by less than it, and the margin is
    /// configured by an operator who should not have to add the two in their
    /// head.
    pub fn threshold(&self) -> Duration {
        self.grace.max(self.uncertainty)
    }

    fn due_at(&self, purge_at: DateTime<Utc>) -> DateTime<Utc> {
        purge_at + ChronoDuration::from_std(self.threshold()).unwrap_or(ChronoDuration::MAX)
    }
}

/// One purge record, as the schedule holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// The purge record's **own** record key, which is how it gets deleted
    /// once it has been acted on. It comes from the listing that returned the
    /// record, not from its body.
    pub rkey: String,
    pub purge: Purge,
}

impl Instruction {
    fn reference(&self) -> RecordRef {
        RecordRef {
            collection: PURGE_COLLECTION.to_string(),
            rkey: self.rkey.clone(),
        }
    }

    /// The greater record key wins: a purge record's key is a TID, which the
    /// PDS assigns in order, so the greater key is the later-written
    /// instruction.
    ///
    /// **Write order, and deliberately not the greater `purgeAt`.** The
    /// deadline is the obvious thing to sort on and it is wrong twice. It
    /// makes *shortening* a deadline unexpressible — the older, longer
    /// instruction keeps winning, so the user writes a new purge record,
    /// watches nothing happen, and has no way to tell why. And it opens a
    /// denial of purge: one record carrying a far-future date and a `cid` that
    /// can never match cancels every purge of that subject, permanently and
    /// silently, with nothing for §11 to report because nothing failed.
    ///
    /// Write order does what the other rule was chosen for — a stale record
    /// cannot defeat a deliberate extension — and these two as well.
    fn supersedes(&self, other: &Instruction) -> bool {
        self.rkey > other.rkey
    }
}

/// Everything scheduled against one subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub subject: RecordRef,
    /// Every instruction naming this subject, in no particular order. All of
    /// them are deleted when the subject is, so none is left behind to be
    /// re-discovered and re-acted on.
    pub instructions: Vec<Instruction>,
}

impl Entry {
    /// The instruction that supersedes the rest.
    pub fn winner(&self) -> &Instruction {
        self.instructions
            .iter()
            .reduce(|winner, next| {
                if next.supersedes(winner) {
                    next
                } else {
                    winner
                }
            })
            .expect("an entry always holds at least one instruction")
    }

    pub fn purge_at(&self) -> DateTime<Utc> {
        self.winner().purge.purge_at
    }

    /// The guard that applies, which is the winner's or none — never one
    /// inherited from a superseded instruction.
    pub fn guard(&self) -> Option<&str> {
        self.winner().purge.cid.as_deref()
    }

    pub fn is_guarded(&self) -> bool {
        self.guard().is_some()
    }

    /// Everything this entry deletes: the subject first, then every
    /// instruction naming it.
    ///
    /// Subject first matters if the two ever land in different commits — a
    /// crash between them then leaves an instruction with no subject, which
    /// the next pass clears harmlessly, where the other order leaves a subject
    /// with nothing left to delete it and nothing that will ever notice.
    pub fn records(&self) -> Vec<RecordRef> {
        let mut records = Vec::with_capacity(self.instructions.len() + 1);
        records.push(self.subject.clone());
        let mut instructions: Vec<&Instruction> = self.instructions.iter().collect();
        instructions.sort_by(|a, b| a.rkey.cmp(&b.rkey));
        records.extend(instructions.into_iter().map(Instruction::reference));
        records
    }
}

/// How many records one `applyWrites` may carry.
///
/// The commit limit is 200, and sizing every batch at it is the wrong
/// instinct. A batch is all-or-nothing: one subject that has already gone
/// rolls the whole call back, and the work is re-driven one record at a time
/// anyway. Batching buys one commit, one revision and one notification — not a
/// cheaper request — so the size to pick is the one that suits the ordinary
/// case rather than the maximum the protocol allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSize(usize);

impl BatchSize {
    /// Clamped into `1..=MAX_WRITES`: zero would plan nothing and more than a
    /// commit may carry would be refused by the host.
    pub fn new(records: usize) -> Self {
        Self(records.clamp(1, MAX_WRITES))
    }

    pub fn get(self) -> usize {
        self.0
    }
}

impl Default for BatchSize {
    fn default() -> Self {
        Self::new(DEFAULT_BATCH_SIZE)
    }
}

/// Small enough that a rolled-back batch costs little to re-drive, large
/// enough that clearing a backlog is not one commit per record.
pub const DEFAULT_BATCH_SIZE: usize = 25;

/// One `applyWrites` the runner should send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// Present when this batch must be authorized by a fresh read: re-read the
    /// subject, and send the batch only while its CID still equals this.
    ///
    /// A mismatch cancels the purge: the subject was edited or replaced, and
    /// nothing is deleted — not the subject, and not any instruction naming
    /// it.
    pub guard: Option<Guard>,
    pub records: Vec<RecordRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub subject: RecordRef,
    pub cid: String,
}

/// The purge records of one repo in one space, and what they schedule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Schedule {
    entries: BTreeMap<RecordRef, Entry>,
}

/// A purge record that could not be used, and why. Reported, never retried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusable {
    /// The purge record's own key.
    pub rkey: String,
    pub reason: String,
}

/// What rebuilding or updating a schedule produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    pub unusable: Vec<Unusable>,
    /// The highest revision seen, to ask from next time.
    pub rev: Option<String>,
    /// A change arrived that could not be applied, so the incremental view is
    /// no longer trustworthy and only a full re-enumeration will fix it.
    pub needs_reenumeration: bool,
}

impl Schedule {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// Build from a full enumeration of the purge collection.
    ///
    /// This is the source of truth. Anything previously held is discarded,
    /// which is the point: an incremental view cannot notice what a truncated
    /// operation log did not mention.
    pub fn rebuild(records: &[Record]) -> (Self, Outcome) {
        let mut schedule = Self::default();
        let mut outcome = Outcome::default();
        for record in records {
            match validate(record.value.as_ref(), &record.rkey) {
                Ok(instruction) => schedule.insert(instruction),
                Err(unusable) => outcome.unusable.push(unusable),
            }
        }
        (schedule, outcome)
    }

    /// Apply the operations since the last revision seen.
    ///
    /// The cheap path, and never a replacement for [`Schedule::rebuild`].
    pub fn apply(&mut self, ops: &[RepoOp]) -> Outcome {
        let mut outcome = Outcome::default();
        for op in ops {
            if outcome
                .rev
                .as_deref()
                .is_none_or(|rev| op.rev.as_str() > rev)
            {
                outcome.rev = Some(op.rev.clone());
            }
            if op.collection != PURGE_COLLECTION {
                // A subject's own op. A create or an update changes nothing
                // here -- whether an edit cancels anything is the guard's
                // question, asked at the moment of deletion. A delete does not
                // remove the entry either: the instruction outlives its
                // subject and clearing it is this service's job.
                continue;
            }
            if op.cid.is_none() {
                self.remove_instruction(&op.rkey);
                continue;
            }
            match validate(op.value.as_ref(), &op.rkey) {
                Ok(instruction) => {
                    // An update arrives as a fresh body, which may name a
                    // different subject than the one this key named before.
                    self.remove_instruction(&op.rkey);
                    self.insert(instruction);
                }
                // No body. The poll asks for none, so this is the ordinary
                // answer and not an error -- and a host omits one anyway for a
                // record that has changed again since. The op has said which
                // purge record moved, which is all it was asked for; the body
                // is read back from a filtered listing.
                Err(unusable) if unusable.reason == MISSING_VALUE => {
                    outcome.needs_reenumeration = true;
                }
                Err(unusable) => outcome.unusable.push(unusable),
            }
        }
        outcome
    }

    fn insert(&mut self, instruction: Instruction) {
        let subject = RecordRef {
            collection: instruction.purge.collection.clone(),
            rkey: instruction.purge.rkey.clone(),
        };
        self.entries
            .entry(subject.clone())
            .or_insert_with(|| Entry {
                subject,
                instructions: Vec::new(),
            })
            .instructions
            .push(instruction);
    }

    /// Forget whatever `record` names: the entry whose subject it is, or the
    /// instruction whose key it is.
    ///
    /// Called once a record has actually been deleted, or once the service has
    /// given up on it, so that the rest of the pass does not act on something
    /// that is no longer there and the next pass does not retry it until a
    /// fresh enumeration says otherwise.
    pub fn forget(&mut self, record: &RecordRef) {
        if record.collection == PURGE_COLLECTION {
            self.remove_instruction(&record.rkey);
        }
        self.entries.remove(record);
    }

    /// Drop one purge record wherever it is, and the entry with it if that was
    /// the last instruction naming its subject.
    fn remove_instruction(&mut self, rkey: &str) {
        self.entries.retain(|_, entry| {
            entry.instructions.retain(|held| held.rkey != rkey);
            !entry.instructions.is_empty()
        });
    }

    /// The entries whose time has come, earliest first.
    pub fn due(&self, now: DateTime<Utc>, margin: Margin) -> Vec<&Entry> {
        let mut due: Vec<&Entry> = self
            .entries
            .values()
            .filter(|entry| margin.due_at(entry.purge_at()) <= now)
            .collect();
        due.sort_by_key(|entry| (entry.purge_at(), entry.subject.clone()));
        due
    }

    /// When the next entry falls due, which is how long a poll may wait.
    pub fn next_due(&self, margin: Margin) -> Option<DateTime<Utc>> {
        self.entries
            .values()
            .map(|entry| margin.due_at(entry.purge_at()))
            .min()
    }
}

const MISSING_VALUE: &str = "the record's value was not returned";

fn validate(value: Option<&serde_json::Value>, rkey: &str) -> Result<Instruction, Unusable> {
    let unusable = |reason: String| Unusable {
        rkey: rkey.to_string(),
        reason,
    };
    let value = value.ok_or_else(|| unusable(MISSING_VALUE.to_string()))?;
    let record: PurgeRecord = serde_json::from_value(value.clone())
        .map_err(|error| unusable(format!("not a purge record: {error}")))?;
    let purge = record
        .validate()
        .map_err(|rejection: Rejection| unusable(rejection.to_string()))?;
    Ok(Instruction {
        rkey: rkey.to_string(),
        purge,
    })
}

/// Group due entries into the calls that delete them.
///
/// Guarded entries get a batch each, because a guard has to be checked
/// immediately before the write it authorizes. Unguarded entries are packed
/// together, counting **records** rather than entries: one entry is a subject
/// plus however many instructions name it, so a batch counted in entries would
/// overrun a commit's limit without ever looking like it.
pub fn plan(due: &[&Entry], batch: BatchSize) -> Vec<Batch> {
    let limit = batch.get();
    let mut batches = Vec::new();
    let mut packing: Vec<RecordRef> = Vec::new();
    for entry in due {
        let records = entry.records();
        if let Some(cid) = entry.guard() {
            let guard = Guard {
                subject: entry.subject.clone(),
                cid: cid.to_string(),
            };
            // Only the first chunk is guarded, and it carries the subject:
            // once the subject is gone there is nothing left to check.
            for (n, chunk) in records.chunks(limit).enumerate() {
                batches.push(Batch {
                    guard: (n == 0).then(|| guard.clone()),
                    records: chunk.to_vec(),
                });
            }
            continue;
        }
        for record in records {
            if packing.len() == limit {
                batches.push(Batch {
                    guard: None,
                    records: std::mem::take(&mut packing),
                });
            }
            packing.push(record);
        }
    }
    if !packing.is_empty() {
        batches.push(Batch {
            guard: None,
            records: packing,
        });
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEXT: &str = "community.blacksky.status.text";

    fn margin() -> Margin {
        Margin::new(Duration::from_secs(60), Duration::from_secs(5)).expect("a usable margin")
    }

    fn at(hour: u32) -> DateTime<Utc> {
        use chrono::TimeZone;
        Utc.with_ymd_and_hms(2026, 12, 27, hour, 0, 0).unwrap()
    }

    fn body(collection: &str, rkey: &str, purge_at: &str, cid: Option<&str>) -> serde_json::Value {
        let mut value = json!({
            "$type": PURGE_COLLECTION,
            "collection": collection,
            "rkey": rkey,
            "purgeAt": purge_at,
            "createdAt": "2026-12-24T12:00:00.000Z",
        });
        if let Some(cid) = cid {
            value["cid"] = json!(cid);
        }
        value
    }

    fn record(own_rkey: &str, value: serde_json::Value) -> Record {
        Record {
            collection: PURGE_COLLECTION.to_string(),
            rkey: own_rkey.to_string(),
            cid: "bafyown".to_string(),
            value: Some(value),
        }
    }

    fn op(rev: &str, collection: &str, rkey: &str, value: Option<serde_json::Value>) -> RepoOp {
        RepoOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: value.as_ref().map(|_| "bafynew".to_string()),
            prev: None,
            value,
        }
    }

    fn deletion(rev: &str, collection: &str, rkey: &str) -> RepoOp {
        RepoOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: None,
            prev: Some("bafyold".to_string()),
            value: None,
        }
    }

    fn subject(rkey: &str) -> RecordRef {
        RecordRef {
            collection: TEXT.to_string(),
            rkey: rkey.to_string(),
        }
    }

    #[test]
    fn a_grace_margin_of_zero_is_refused() {
        let error = Margin::new(Duration::ZERO, Duration::from_secs(5))
            .expect_err("zero should be refused");
        assert!(error.to_string().contains("not yet due"));
    }

    #[test]
    fn the_threshold_is_the_larger_of_the_two_rather_than_their_sum() {
        let wide_grace = Margin::new(Duration::from_secs(60), Duration::from_secs(5)).unwrap();
        assert_eq!(wide_grace.threshold(), Duration::from_secs(60));
        let bad_clock = Margin::new(Duration::from_secs(1), Duration::from_secs(90)).unwrap();
        assert_eq!(bad_clock.threshold(), Duration::from_secs(90));
    }

    #[test]
    fn a_schedule_is_built_from_the_records_and_keyed_by_subject() {
        let (schedule, outcome) = Schedule::rebuild(&[
            record("p1", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record("p2", body(TEXT, "other", "2026-12-27T02:00:00.000Z", None)),
        ]);
        assert_eq!(schedule.len(), 2);
        assert!(outcome.unusable.is_empty());
        assert!(!schedule.is_empty());
        let subjects: Vec<&RecordRef> = schedule.entries().map(|entry| &entry.subject).collect();
        assert_eq!(subjects, vec![&subject("other"), &subject("self")]);
    }

    /// The winner supersedes the rest entirely: its time, and its guard or its
    /// absence of one.
    #[test]
    fn the_latest_written_instruction_brings_its_own_lack_of_a_guard() {
        let (schedule, _) = Schedule::rebuild(&[
            record(
                "p1",
                body(TEXT, "self", "2026-12-27T01:00:00.000Z", Some("bafyold")),
            ),
            record("p2", body(TEXT, "self", "2026-12-27T05:00:00.000Z", None)),
        ]);
        let entry = schedule.entries().next().expect("one entry");
        assert_eq!(entry.purge_at(), at(5));
        assert_eq!(
            entry.guard(),
            None,
            "a guard from a superseded record must not apply"
        );
        assert_eq!(entry.instructions.len(), 2, "both are still deleted");
    }

    #[test]
    fn the_latest_written_instruction_brings_its_own_guard_too() {
        let (schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record(
                "p2",
                body(TEXT, "self", "2026-12-27T05:00:00.000Z", Some("bafynew")),
            ),
        ]);
        let entry = schedule.entries().next().expect("one entry");
        assert_eq!(entry.guard(), Some("bafynew"));
        assert!(entry.is_guarded());
    }

    /// The winner is whichever instruction has the greatest key, not whichever
    /// the listing happened to return last. A rebuild sees them in key order
    /// and an incremental apply sees them in whatever order they were written,
    /// so both must reach the same answer.
    #[test]
    fn the_winner_does_not_depend_on_the_order_records_arrive_in() {
        let written_first = record(
            "3m2kqf7u1c3d",
            body(TEXT, "self", "2026-12-27T05:00:00.000Z", None),
        );
        let written_later = record(
            "3m2kqf7u1c3e",
            body(TEXT, "self", "2026-12-27T01:00:00.000Z", Some("bafywinner")),
        );
        for records in [
            vec![written_first.clone(), written_later.clone()],
            vec![written_later, written_first],
        ] {
            let (schedule, _) = Schedule::rebuild(&records);
            let entry = schedule.entries().next().expect("one entry");
            assert_eq!(entry.purge_at(), at(1));
            assert_eq!(entry.guard(), Some("bafywinner"));
        }
    }

    /// Two instructions sharing a deadline are ordinary — a client rewriting
    /// one without moving its time produces a pair — and they may carry
    /// different guards. The key decides, as it does everywhere else.
    #[test]
    fn instructions_sharing_a_deadline_are_still_ordered_by_key() {
        let (schedule, _) = Schedule::rebuild(&[
            record(
                "3m2kqf7u1c3d",
                body(
                    TEXT,
                    "self",
                    "2026-12-27T05:00:00.000Z",
                    Some("bafyearlier"),
                ),
            ),
            record(
                "3m2kqf7u1c3e",
                body(TEXT, "self", "2026-12-27T05:00:00.000Z", Some("bafylater")),
            ),
        ]);
        let entry = schedule.entries().next().expect("one entry");
        assert_eq!(entry.guard(), Some("bafylater"));
    }

    /// §6.5: the most recently written instruction wins, and the record key
    /// is what says which that is. Shortening a deadline is the first thing
    /// §0's motivating user tries, and under a greatest-`purgeAt` rule it is
    /// simply unexpressible — the old, longer instruction keeps winning, the
    /// user watches nothing happen, and has no way to tell why.
    #[test]
    fn a_later_instruction_may_shorten_a_deadline() {
        let (schedule, _) = Schedule::rebuild(&[
            record(
                "3m2kqf7u1c3d",
                body(TEXT, "self", "2026-12-27T05:00:00.000Z", None),
            ),
            record(
                "3m2kqf7u1c3e",
                body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
            ),
        ]);
        let entry = schedule.entries().next().expect("one entry");
        assert_eq!(
            entry.purge_at(),
            at(1),
            "the later-written instruction wins, although it is the earlier deadline"
        );
    }

    /// §6.5: and it closes a denial of purge. Under a greatest-`purgeAt` rule
    /// a single record carrying a far-future date and a `cid` that can never
    /// match cancels **every** purge of that subject, permanently and
    /// silently — §11 has no row for it, because nothing failed.
    #[test]
    fn a_far_future_guard_cannot_cancel_a_later_instruction() {
        let (schedule, _) = Schedule::rebuild(&[
            record(
                "3m2kqf7u1c3d",
                body(
                    TEXT,
                    "self",
                    "2099-01-01T00:00:00.000Z",
                    Some("bafynevermatches"),
                ),
            ),
            record(
                "3m2kqf7u1c3e",
                body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
            ),
        ]);
        let entry = schedule.entries().next().expect("one entry");
        assert_eq!(entry.purge_at(), at(1));
        assert_eq!(
            entry.guard(),
            None,
            "a guard belonging to a superseded record must not apply"
        );
    }

    #[test]
    fn an_unusable_record_is_reported_and_the_rest_are_kept() {
        let (schedule, outcome) = Schedule::rebuild(&[
            record("good", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record("bad", body(TEXT, "self", "whenever", None)),
            record("notarecord", json!({ "nothing": "useful" })),
            Record {
                collection: PURGE_COLLECTION.to_string(),
                rkey: "novalue".to_string(),
                cid: "bafy".to_string(),
                value: None,
            },
        ]);
        assert_eq!(schedule.len(), 1);
        let reasons: Vec<(&str, &str)> = outcome
            .unusable
            .iter()
            .map(|u| (u.rkey.as_str(), u.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 3);
        assert!(reasons[0].1.contains("purgeAt is not a datetime"));
        assert!(reasons[1].1.contains("not a purge record"));
        assert_eq!(reasons[2].1, MISSING_VALUE);
    }

    #[test]
    fn an_op_creating_a_purge_record_adds_it_and_advances_the_revision() {
        let (mut schedule, _) = Schedule::rebuild(&[]);
        let outcome = schedule.apply(&[
            op(
                "3m2a",
                PURGE_COLLECTION,
                "p1",
                Some(body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            ),
            op(
                "3m2b",
                PURGE_COLLECTION,
                "p2",
                Some(body(TEXT, "other", "2026-12-27T02:00:00.000Z", None)),
            ),
        ]);
        assert_eq!(schedule.len(), 2);
        assert_eq!(outcome.rev.as_deref(), Some("3m2b"));
        assert!(!outcome.needs_reenumeration);
    }

    #[test]
    fn an_op_deleting_a_purge_record_removes_it_and_the_entry_if_it_was_the_last() {
        let (mut schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record("p2", body(TEXT, "self", "2026-12-27T05:00:00.000Z", None)),
        ]);
        schedule.apply(&[deletion("3m2a", PURGE_COLLECTION, "p2")]);
        let entry = schedule.entries().next().expect("still scheduled");
        assert_eq!(entry.purge_at(), at(1), "the survivor now decides");

        schedule.apply(&[deletion("3m2b", PURGE_COLLECTION, "p1")]);
        assert!(schedule.is_empty());
    }

    /// An instruction that has outlived its subject is still an instruction.
    /// Dropping it here would strand the purge record in the repo forever.
    #[test]
    fn an_op_deleting_the_subject_leaves_the_entry_to_be_cleared() {
        let (mut schedule, _) = Schedule::rebuild(&[record(
            "p1",
            body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
        )]);
        schedule.apply(&[deletion("3m2a", TEXT, "self")]);
        assert_eq!(schedule.len(), 1);
        assert_eq!(
            schedule.entries().next().unwrap().records(),
            vec![
                subject("self"),
                RecordRef {
                    collection: PURGE_COLLECTION.to_string(),
                    rkey: "p1".to_string()
                }
            ]
        );
    }

    /// A client that rewrites a record by delete-then-create produces exactly
    /// this, and an unguarded instruction names a slot rather than a version —
    /// so it still applies to whatever now occupies it.
    #[test]
    fn recreating_a_subject_changes_nothing_about_its_schedule() {
        let (mut schedule, _) = Schedule::rebuild(&[record(
            "p1",
            body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
        )]);
        schedule.apply(&[
            deletion("3m2a", TEXT, "self"),
            op(
                "3m2b",
                TEXT,
                "self",
                Some(json!({ "text": "a replacement" })),
            ),
        ]);
        assert_eq!(schedule.len(), 1);
        assert_eq!(schedule.entries().next().unwrap().purge_at(), at(1));
    }

    #[test]
    fn an_updated_purge_record_replaces_the_one_it_was() {
        let (mut schedule, _) = Schedule::rebuild(&[record(
            "p1",
            body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
        )]);
        schedule.apply(&[op(
            "3m2a",
            PURGE_COLLECTION,
            "p1",
            Some(body(TEXT, "other", "2026-12-27T09:00:00.000Z", None)),
        )]);
        assert_eq!(schedule.len(), 1, "it moved rather than multiplied");
        let entry = schedule.entries().next().unwrap();
        assert_eq!(entry.subject, subject("other"));
        assert_eq!(entry.purge_at(), at(9));
    }

    /// A host omits an op's value when the record has since changed. That is
    /// not a malformed record, and it is not reported as one — but the
    /// incremental view now has a hole and only a full re-enumeration closes
    /// it.
    #[test]
    fn an_op_without_its_value_asks_for_a_re_enumeration_rather_than_complaining() {
        let (mut schedule, _) = Schedule::rebuild(&[]);
        // A write -- the cid is present -- whose value the host left out
        // because the record has changed since. Not a delete, and not a
        // malformed record.
        let outcome = schedule.apply(&[RepoOp {
            rev: "3m2a".to_string(),
            collection: PURGE_COLLECTION.to_string(),
            rkey: "p1".to_string(),
            cid: Some("bafynew".to_string()),
            prev: None,
            value: None,
        }]);
        assert!(outcome.needs_reenumeration);
        assert!(outcome.unusable.is_empty());
    }

    #[test]
    fn an_op_carrying_a_malformed_purge_record_is_reported() {
        let (mut schedule, _) = Schedule::rebuild(&[]);
        let outcome = schedule.apply(&[op(
            "3m2a",
            PURGE_COLLECTION,
            "p1",
            Some(body(TEXT, "self", "whenever", None)),
        )]);
        assert_eq!(outcome.unusable.len(), 1);
        assert!(!outcome.needs_reenumeration);
        assert!(schedule.is_empty());
    }

    #[test]
    fn nothing_is_due_before_the_grace_margin_has_passed() {
        let (schedule, _) = Schedule::rebuild(&[record(
            "p1",
            body(TEXT, "self", "2026-12-27T01:00:00.000Z", None),
        )]);
        assert!(schedule.due(at(1), margin()).is_empty(), "not at purgeAt");
        assert!(
            schedule
                .due(at(1) + ChronoDuration::seconds(59), margin())
                .is_empty(),
            "not a second before the margin"
        );
        assert_eq!(
            schedule
                .due(at(1) + ChronoDuration::seconds(60), margin())
                .len(),
            1
        );
    }

    #[test]
    fn the_next_due_time_is_the_earliest_entrys() {
        let (schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "a", "2026-12-27T05:00:00.000Z", None)),
            record("p2", body(TEXT, "b", "2026-12-27T01:00:00.000Z", None)),
        ]);
        assert_eq!(
            schedule.next_due(margin()),
            Some(at(1) + ChronoDuration::seconds(60))
        );
        let (empty, _) = Schedule::rebuild(&[]);
        assert_eq!(empty.next_due(margin()), None);
    }

    #[test]
    fn due_entries_come_back_earliest_first() {
        let (schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "later", "2026-12-27T02:00:00.000Z", None)),
            record(
                "p2",
                body(TEXT, "earlier", "2026-12-27T01:00:00.000Z", None),
            ),
        ]);
        let due = schedule.due(at(9), margin());
        assert_eq!(due[0].subject, subject("earlier"));
        assert_eq!(due[1].subject, subject("later"));
    }

    #[test]
    fn an_entry_deletes_its_subject_first_then_every_instruction_naming_it() {
        let (schedule, _) = Schedule::rebuild(&[
            record("p2", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record("p1", body(TEXT, "self", "2026-12-27T05:00:00.000Z", None)),
        ]);
        let records = schedule.entries().next().unwrap().records();
        assert_eq!(records[0], subject("self"));
        assert_eq!(records[1].rkey, "p1");
        assert_eq!(records[2].rkey, "p2");
    }

    #[test]
    fn unguarded_entries_are_packed_together_and_guarded_ones_are_not() {
        let (schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "a", "2026-12-27T01:00:00.000Z", None)),
            record("p2", body(TEXT, "b", "2026-12-27T01:00:00.000Z", None)),
            record(
                "p3",
                body(TEXT, "c", "2026-12-27T01:00:00.000Z", Some("bafyguard")),
            ),
        ]);
        let batches = plan(&schedule.due(at(9), margin()), BatchSize::default());
        assert_eq!(batches.len(), 2);

        let guarded: Vec<&Batch> = batches.iter().filter(|b| b.guard.is_some()).collect();
        assert_eq!(guarded.len(), 1);
        assert_eq!(
            guarded[0].guard.as_ref().unwrap(),
            &Guard {
                subject: subject("c"),
                cid: "bafyguard".to_string()
            }
        );
        assert_eq!(
            guarded[0].records.len(),
            2,
            "its subject and its instruction"
        );

        let unguarded: Vec<&Batch> = batches.iter().filter(|b| b.guard.is_none()).collect();
        assert_eq!(unguarded.len(), 1);
        assert_eq!(
            unguarded[0].records.len(),
            4,
            "two subjects, two instructions"
        );
    }

    /// Counted in records rather than entries: one entry is a subject plus
    /// however many instructions name it, so a batch counted in entries would
    /// overrun a commit's limit without ever looking like it.
    #[test]
    fn unguarded_batches_are_counted_in_records_and_never_exceed_a_commit() {
        // 150 subjects, each with two instructions: 450 records.
        let mut records = Vec::new();
        for n in 0..150 {
            for instruction in 0..2 {
                records.push(record(
                    &format!("p{n}-{instruction}"),
                    body(TEXT, &format!("s{n}"), "2026-12-27T01:00:00.000Z", None),
                ));
            }
        }
        let (schedule, outcome) = Schedule::rebuild(&records);
        assert!(outcome.unusable.is_empty());
        let batches = plan(&schedule.due(at(9), margin()), BatchSize::new(MAX_WRITES));
        let total: usize = batches.iter().map(|batch| batch.records.len()).sum();
        assert_eq!(total, 450);
        assert_eq!(batches.len(), 3);
        for batch in &batches {
            assert!(batch.records.len() <= MAX_WRITES, "a commit's limit holds");
            assert!(batch.guard.is_none());
        }
    }

    /// The size is a choice, not the protocol's maximum: every record still
    /// goes, in batches of whatever was asked for.
    #[test]
    fn the_batch_size_is_what_was_configured() {
        let records: Vec<Record> = (0..10)
            .map(|n| {
                record(
                    &format!("p{n:04}"),
                    body(TEXT, &format!("s{n}"), "2026-12-27T01:00:00.000Z", None),
                )
            })
            .collect();
        let (schedule, _) = Schedule::rebuild(&records);
        let batches = plan(&schedule.due(at(9), margin()), BatchSize::new(3));
        assert_eq!(batches.len(), 7, "20 records in threes");
        let total: usize = batches.iter().map(|batch| batch.records.len()).sum();
        assert_eq!(total, 20, "a subject and an instruction each");
        assert!(batches.iter().all(|batch| batch.records.len() <= 3));
    }

    /// Zero would plan nothing and would quietly stop the service deleting
    /// anything; more than a commit may carry would be refused by the host.
    #[test]
    fn a_batch_size_is_clamped_to_something_a_commit_can_carry() {
        assert_eq!(BatchSize::new(0).get(), 1);
        assert_eq!(BatchSize::new(MAX_WRITES + 1).get(), MAX_WRITES);
        assert_eq!(BatchSize::new(7).get(), 7);
        assert_eq!(BatchSize::default().get(), DEFAULT_BATCH_SIZE);
    }

    /// Pathological but expressible: one subject with more instructions than a
    /// commit can carry. The subject goes in the first chunk, with the guard;
    /// the leftovers follow unguarded, since there is nothing left to check.
    #[test]
    fn a_single_entry_larger_than_a_commit_is_split_with_the_subject_first() {
        let records: Vec<Record> = (0..MAX_WRITES + 5)
            .map(|n| {
                record(
                    &format!("p{n:04}"),
                    body(TEXT, "self", "2026-12-27T01:00:00.000Z", Some("bafyguard")),
                )
            })
            .collect();
        let (schedule, _) = Schedule::rebuild(&records);
        let batches = plan(&schedule.due(at(9), margin()), BatchSize::new(MAX_WRITES));
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].records.len(), MAX_WRITES);
        assert_eq!(batches[0].records[0], subject("self"));
        assert!(batches[0].guard.is_some());
        assert_eq!(batches[1].records.len(), 6);
        assert!(
            batches[1].guard.is_none(),
            "the subject is already gone; there is nothing left to check"
        );
    }

    #[test]
    fn forgetting_a_subject_removes_its_entry_and_forgetting_an_instruction_removes_only_that() {
        let (mut schedule, _) = Schedule::rebuild(&[
            record("p1", body(TEXT, "self", "2026-12-27T01:00:00.000Z", None)),
            record("p2", body(TEXT, "self", "2026-12-27T05:00:00.000Z", None)),
            record("p3", body(TEXT, "other", "2026-12-27T01:00:00.000Z", None)),
        ]);
        schedule.forget(&RecordRef {
            collection: PURGE_COLLECTION.to_string(),
            rkey: "p2".to_string(),
        });
        assert_eq!(schedule.len(), 2);
        assert_eq!(
            schedule
                .entries()
                .find(|entry| entry.subject == subject("self"))
                .expect("still there")
                .instructions
                .len(),
            1
        );

        schedule.forget(&subject("self"));
        assert_eq!(schedule.len(), 1);
        assert_eq!(schedule.entries().next().unwrap().subject, subject("other"));

        // Something the schedule never held.
        schedule.forget(&subject("nothing"));
        assert_eq!(schedule.len(), 1);
    }

    #[test]
    fn nothing_due_plans_nothing() {
        assert!(plan(&[], BatchSize::default()).is_empty());
    }
}
