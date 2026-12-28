//! One pass over one account: find what is scheduled, and delete what is due.
//!
//! The pass takes the time as an argument and never sleeps. Everything that
//! waits is the binary's; everything that decides is here, which is what makes
//! "what happens when a guard fails on a retry" a test rather than a stopwatch.
//!
//! # Two cycles, and only one of them is optional
//!
//! `listRepoOps` is cheap and is how the schedule keeps up between passes.
//! `listRecords` is the source of truth and runs on its own slower cycle
//! whatever the operation log said — because a host may truncate that log, and
//! in the form this service uses a truncated log is not an error but a
//! successful page that is silently short. A service that trusted the cheap
//! path alone would lose purge records, delete nothing, and look perfectly
//! healthy while doing it.
//!
//! # What a failure costs
//!
//! A retryable failure leaves the entry in the schedule, so the next pass
//! tries again. A permanent one takes the entry out and writes it down, because
//! an entry that is quietly dropped is a record its author believes is
//! scheduled for deletion and which will now never be deleted — and nothing
//! can tell them. The operator is the only one who can act.

use crate::purge_record::NSID as PURGE_COLLECTION;
use crate::schedule::{plan, Batch, BatchSize, Margin, Schedule};
use crate::scope::SpaceSource;
use crate::space::{space_ref, RecordRef, SpaceClient};
use crate::store::{Abandoned, SqliteStore};
use crate::xrpc::{Disposition, Failure, Transport};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// What one pass did, for an operator and for the caller's next decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    pub spaces: usize,
    /// Spaces whose purge collection was read in full this pass.
    pub reenumerated: usize,
    pub deleted_records: usize,
    /// Entries whose `cid` guard no longer matched, so the purge was
    /// cancelled and nothing was deleted.
    pub cancelled: usize,
    /// Entries given up on. Each is also written to the store.
    pub abandoned: usize,
    /// Purge records that cannot be acted on, which is always a fault in
    /// whatever wrote them.
    pub unusable: usize,
    /// Failures worth retrying, which is why the next pass matters.
    pub retryable: Vec<Failure>,
    /// The time the earliest still-scheduled entry comes due, if any, so a
    /// caller can wait that long instead of a fixed interval.
    pub next_due: Option<DateTime<Utc>>,
}

impl PassReport {
    fn absorb(&mut self, other: PassReport) {
        self.spaces += other.spaces;
        self.reenumerated += other.reenumerated;
        self.deleted_records += other.deleted_records;
        self.cancelled += other.cancelled;
        self.abandoned += other.abandoned;
        self.unusable += other.unusable;
        self.retryable.extend(other.retryable);
        self.next_due = match (self.next_due, other.next_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
}

/// How long one entry's retryable failures are tolerated before it is given
/// up on.
///
/// A week: long enough to outlast an outage, a migration or a weekend, short
/// enough that an entry nobody is watching does not stay unreported forever.
/// §11's rule is that a service SHOULD NOT retry forever by default, and the
/// reason is that an unbounded retry is indistinguishable from working.
pub const DEFAULT_GIVE_UP_AFTER: Duration = Duration::from_secs(7 * 24 * 3600);

/// A space this pass will visit, and what was already known about it before
/// anything inside it was read.
struct Found {
    space: String,
    rev: Option<String>,
}

/// One account's repo in one space, on one host: what every step below needs
/// to say where it is acting.
#[derive(Debug, Clone, Copy)]
struct Target<'a> {
    did: &'a str,
    pds: &'a str,
    space: &'a str,
    /// The repo's revision as `listSpaces` reported it, which is from
    /// **before** anything in this pass was read. `None` for a grant that
    /// names one space outright, because that path makes no listing.
    rev: Option<&'a str>,
}

/// A purge record that cannot be acted on, which is always a fault in
/// whatever wrote it.
fn warn_unusable(did: &str, space: &str, unusable: &crate::schedule::Unusable) {
    tracing::warn!(did, space, rkey = %unusable.rkey, reason = %unusable.reason, "a purge record cannot be acted on");
}

/// Does the work for one enrolled account.
pub struct Runner<T: Transport> {
    client: SpaceClient<T>,
    margin: Margin,
    reenumerate_after: Duration,
    /// How many records one commit carries.
    batch: BatchSize,
    /// How long a retryable failure on an entry is tolerated before the entry
    /// is given up on and written down. `None` retries for as long as the
    /// service runs, which is a deliberate choice an operator has to make.
    give_up_after: Option<Duration>,
    /// The schedules held between passes, keyed by account **and** space.
    ///
    /// Both halves of the key are needed. A space holds one repo per writer,
    /// so two enrolled accounts that have both written into the same space --
    /// a reply in somebody's forum, a message in a shared thread -- have
    /// different purge records in the same place. Keyed by space alone, the
    /// second account's pass would act on the first account's schedule.
    ///
    /// A cache in the strong sense otherwise: losing it costs one full
    /// enumeration, which is a thing this already does on a timer.
    schedules: Mutex<HashMap<(String, String), Schedule>>,
}

impl<T: Transport> Runner<T> {
    pub fn new(client: SpaceClient<T>, margin: Margin, reenumerate_after: Duration) -> Self {
        Self {
            client,
            margin,
            reenumerate_after,
            batch: BatchSize::default(),
            give_up_after: Some(DEFAULT_GIVE_UP_AFTER),
            schedules: Mutex::new(HashMap::new()),
        }
    }

    /// How many records to put in one commit.
    pub fn with_batch_size(mut self, batch: BatchSize) -> Self {
        self.batch = batch;
        self
    }

    /// How long to keep retrying one entry. `None` is forever, which an
    /// operator may choose and which is not the default: a service that
    /// retries forever by default turns a condition nobody is watching into
    /// one nobody ever will.
    pub fn with_give_up_after(mut self, after: Option<Duration>) -> Self {
        self.give_up_after = after;
        self
    }

    /// One pass over one account.
    ///
    /// `did` is the enrollee, and it is also the only repo anything here will
    /// ever name: a write names the repo it targets, and the handler refuses
    /// anything that is not the authenticated account.
    pub async fn pass(
        &self,
        store: &SqliteStore,
        did: &str,
        pds: &str,
        sources: &[SpaceSource],
        now: DateTime<Utc>,
    ) -> Result<PassReport, Failure> {
        let mut report = PassReport::default();
        for found in self.spaces(pds, did, sources).await? {
            let target = Target {
                did,
                pds,
                space: &found.space,
                rev: found.rev.as_deref(),
            };
            report.absorb(self.pass_over_space(store, target, now).await?);
        }
        Ok(report)
    }

    /// The spaces this account's grant reaches.
    ///
    /// A grant that pins an authority, a space type and a key names exactly
    /// one space, so there is nothing to ask: the reference is built and no
    /// listing is made. Everything else is a listing filtered the way the
    /// grant allows — asking a wider question than the grant covers is refused
    /// outright, and it is the first call a pass makes.
    async fn spaces(
        &self,
        pds: &str,
        did: &str,
        sources: &[SpaceSource],
    ) -> Result<Vec<Found>, Failure> {
        let mut spaces: Vec<Found> = Vec::new();
        let seen = |spaces: &[Found], space: &str| spaces.iter().any(|f| f.space == space);
        for source in sources {
            match source {
                SpaceSource::Pinned {
                    authority,
                    space_type,
                    skey,
                } => {
                    let space = space_ref(authority, space_type, skey);
                    if !seen(&spaces, &space) {
                        // Nothing answered, so there is no revision to keep.
                        spaces.push(Found { space, rev: None });
                    }
                }
                SpaceSource::List {
                    space_type,
                    authority,
                } => {
                    let listed = self
                        .client
                        .list_spaces(pds, space_type.as_deref(), authority.as_deref())
                        .await?;
                    for space in listed {
                        // A space with no repo for this account holds nothing
                        // this service could have been asked to delete -- and
                        // the revision that says so is the one a later
                        // enumeration will poll on from.
                        if space.repo_rev.is_some() && !seen(&spaces, &space.space) {
                            spaces.push(Found {
                                space: space.space,
                                rev: space.repo_rev,
                            });
                        }
                    }
                }
            }
        }
        tracing::debug!(did, spaces = spaces.len(), "enumerated");
        Ok(spaces)
    }

    async fn pass_over_space(
        &self,
        store: &SqliteStore,
        target: Target<'_>,
        now: DateTime<Utc>,
    ) -> Result<PassReport, Failure> {
        let Target {
            did, pds, space, ..
        } = target;
        let mut report = PassReport {
            spaces: 1,
            ..PassReport::default()
        };
        let cursor = store
            .cursor(did, space)
            .map_err(|error| Failure::transport(error.to_string()))?;
        let key = (did.to_string(), space.to_string());
        let held = self.schedules.lock().expect("lock").contains_key(&key);
        let stale = cursor.enumerated_at.is_none_or(|at| {
            now.signed_duration_since(at).to_std().unwrap_or_default() >= self.reenumerate_after
        });

        if !held || stale {
            report.unusable += self.reenumerate(store, target, now).await?;
            report.reenumerated += 1;
        } else {
            let ops = self
                .client
                .list_repo_ops(pds, space, did, cursor.rev.as_deref())
                .await?;
            let outcome = {
                let mut schedules = self.schedules.lock().expect("lock");
                let schedule = schedules.entry(key.clone()).or_default();
                schedule.apply(&ops)
            };
            for unusable in &outcome.unusable {
                warn_unusable(did, space, unusable);
            }
            report.unusable += outcome.unusable.len();
            if let Some(rev) = &outcome.rev {
                store
                    .set_rev(did, space, rev)
                    .map_err(|error| Failure::transport(error.to_string()))?;
            }
            // An op with no body. That is the ordinary answer now -- the poll
            // asks for no values -- and it is also what a host sends for a
            // record that has changed again since. Either way the op says only
            // *that* a purge record moved, and the body comes from a listing
            // filtered to the purge collection.
            if outcome.needs_reenumeration {
                tracing::debug!(did, space, "a purge record changed; reading it back");
                report.unusable += self.reenumerate(store, target, now).await?;
                report.reenumerated += 1;
            }
        }

        let batches = {
            let schedules = self.schedules.lock().expect("lock");
            let schedule = schedules.get(&key).expect("just populated");
            plan(&schedule.due(now, self.margin), self.batch)
        };
        for batch in batches {
            self.act(store, target, &batch, now, &mut report).await?;
        }
        // Read after acting, not before: an entry this pass deleted or gave up
        // on is not a reason to come back early, and one it left for the next
        // pass is.
        report.next_due = self
            .schedules
            .lock()
            .expect("lock")
            .get(&key)
            .and_then(|schedule| schedule.next_due(self.margin));
        Ok(report)
    }

    /// Read the purge collection in full and rebuild from it.
    async fn reenumerate(
        &self,
        store: &SqliteStore,
        target: Target<'_>,
        now: DateTime<Utc>,
    ) -> Result<usize, Failure> {
        let Target {
            did, pds, space, ..
        } = target;
        let records = self
            .client
            .list_records(pds, space, did, PURGE_COLLECTION)
            .await?;
        let (schedule, outcome) = Schedule::rebuild(&records);
        for unusable in &outcome.unusable {
            warn_unusable(did, space, unusable);
        }
        tracing::debug!(did, space, entries = schedule.len(), "re-enumerated");
        self.schedules
            .lock()
            .expect("lock")
            .insert((did.to_string(), space.to_string()), schedule);
        // The revision stored beside it is the one `listSpaces` answered with,
        // from **before** this listing was read. That ordering is the whole
        // point: a revision read afterwards would silently skip anything
        // written while the enumeration was in flight, and nothing would ever
        // say so. One taken beforehand only re-reads ops this enumeration has
        // already accounted for, which is applied idempotently.
        //
        // A grant naming one space outright makes no listing, so it has no
        // revision to keep and the next poll reads the log from its start.
        store
            .set_enumerated(did, space, now, target.rev)
            .map_err(|error| Failure::transport(error.to_string()))?;
        Ok(outcome.unusable.len())
    }

    /// Check a guard if there is one, then delete.
    async fn act(
        &self,
        store: &SqliteStore,
        target: Target<'_>,
        batch: &Batch,
        now: DateTime<Utc>,
        report: &mut PassReport,
    ) -> Result<(), Failure> {
        let Target {
            did, pds, space, ..
        } = target;
        if let Some(guard) = &batch.guard {
            // Re-read immediately before the write it authorizes, and on every
            // attempt rather than once: a guard checked before a failed
            // attempt says nothing about the state before the next one.
            match self
                .client
                .get_record_cid(pds, space, did, &guard.subject)
                .await
            {
                Ok(Some(current)) if current != guard.cid => {
                    // The subject was edited, or -- at a key that is reused --
                    // replaced by one its author never scheduled. The purge is
                    // cancelled: nothing is deleted, not the subject and not
                    // any instruction naming it.
                    tracing::info!(did, space, subject = ?guard.subject, "a guard no longer matches; purge cancelled");
                    self.forget(target, &guard.subject);
                    report.cancelled += 1;
                    return Ok(());
                }
                // A match, or a subject already gone -- which is the outcome
                // reached by another route, and still leaves the instructions
                // to clear.
                Ok(_) => {}
                Err(failure) => return self.failed(store, target, batch, failure, now, report),
            }
        }

        match self.client.delete(pds, space, did, &batch.records).await {
            Ok(()) => {
                report.deleted_records += batch.records.len();
                for record in &batch.records {
                    // Whatever it had been through, it is through now.
                    if let Err(error) = store.clear_failure(did, space, record) {
                        tracing::warn!(did, space, %error, "could not clear a failure");
                    }
                    self.forget(target, record);
                }
                tracing::info!(did, space, records = batch.records.len(), "deleted");
                Ok(())
            }
            Err(failure) => self.failed(store, target, batch, failure, now, report),
        }
    }

    /// A batch that did not go through.
    ///
    /// Retryable leaves the entry where it is, so the next pass tries again.
    /// Permanent takes it out and writes it down: a service that retried a
    /// permanent failure forever would look healthy and do nothing, and one
    /// that dropped the entry without trace would be worse than one that never
    /// accepted the enrolment.
    fn failed(
        &self,
        store: &SqliteStore,
        target: Target<'_>,
        batch: &Batch,
        failure: Failure,
        now: DateTime<Utc>,
        report: &mut PassReport,
    ) -> Result<(), Failure> {
        let Target { did, space, .. } = target;
        if matches!(failure.disposition, Disposition::Permanent)
            || self.out_of_time(store, target, batch, now)
        {
            tracing::error!(did, space, %failure, "giving up on an entry");
            for record in &batch.records {
                let entry = Abandoned {
                    did: did.to_string(),
                    space: space.to_string(),
                    collection: record.collection.clone(),
                    rkey: record.rkey.clone(),
                    reason: failure.to_string(),
                    at: now,
                };
                if let Err(error) = store.abandon(&entry) {
                    // Logged rather than fatal: the pass has other accounts to
                    // serve, and a line in the log is not the silence the rule
                    // against dropping these is about.
                    tracing::error!(did, space, %error, "could not record an abandoned entry");
                }
                self.forget(target, record);
            }
            report.abandoned += 1;
            return Ok(());
        }
        tracing::warn!(did, space, %failure, "a delete will be retried");
        report.retryable.push(failure);
        Ok(())
    }

    /// Whether this batch has been failing for longer than it is worth
    /// retrying.
    ///
    /// Each record carries its own first-failure time, and the oldest decides:
    /// a batch that cannot go through has not gone through for whichever of
    /// its records has been stuck the longest. A store that will not answer is
    /// not taken as a reason to give up -- that would turn a local problem
    /// into deleted-record bookkeeping -- so it reads as "keep trying".
    fn out_of_time(
        &self,
        store: &SqliteStore,
        target: Target<'_>,
        batch: &Batch,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(limit) = self.give_up_after else {
            return false;
        };
        let Target { did, space, .. } = target;
        batch
            .records
            .iter()
            .any(|record| match store.note_failure(did, space, record, now) {
                Ok(since) => now
                    .signed_duration_since(since)
                    .to_std()
                    .is_ok_and(|failing| failing >= limit),
                Err(error) => {
                    tracing::warn!(did, space, %error, "could not note a failure");
                    false
                }
            })
    }

    /// Drop whatever in this space's schedule names `record`, whether it is a
    /// subject or an instruction.
    fn forget(&self, target: Target<'_>, record: &RecordRef) {
        let key = (target.did.to_string(), target.space.to_string());
        if let Some(schedule) = self.schedules.lock().expect("lock").get_mut(&key) {
            schedule.forget(record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrpc::tests::FakeTransport;
    use crate::xrpc::XrpcResponse;
    use chrono::TimeZone;
    use serde_json::json;

    const ALICE: &str = "did:plc:alice";
    const PDS: &str = "https://pds.example.com";
    const TYPE: &str = "community.blacksky.status";
    const TEXT: &str = "community.blacksky.status.text";
    const SPACE: &str = "at:space/did:plc:alice/community.blacksky.status/close-friends";

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 27, hour, 0, 0).unwrap()
    }

    fn margin() -> Margin {
        Margin::new(Duration::from_secs(60), Duration::from_secs(5)).expect("a margin")
    }

    fn runner(replies: Vec<Result<XrpcResponse, Failure>>) -> Runner<FakeTransport> {
        Runner::new(
            SpaceClient::new(FakeTransport::new(replies)),
            margin(),
            Duration::from_secs(21_600),
        )
    }

    fn store() -> SqliteStore {
        SqliteStore::in_memory().expect("a store")
    }

    fn listed_space() -> Result<XrpcResponse, Failure> {
        FakeTransport::ok(json!({
            "spaces": [{ "space": SPACE, "repoRev": "3m2a" }]
        }))
    }

    fn purge_record(
        own: &str,
        subject: &str,
        purge_at: &str,
        cid: Option<&str>,
    ) -> serde_json::Value {
        let mut value = json!({
            "$type": PURGE_COLLECTION,
            "collection": TEXT,
            "rkey": subject,
            "purgeAt": purge_at,
            "createdAt": "2026-12-24T12:00:00.000Z",
        });
        if let Some(cid) = cid {
            value["cid"] = json!(cid);
        }
        json!({ "collection": PURGE_COLLECTION, "rkey": own, "cid": "bafyown", "value": value })
    }

    fn listed(records: Vec<serde_json::Value>) -> Result<XrpcResponse, Failure> {
        FakeTransport::ok(json!({ "records": records }))
    }

    fn listing_source() -> Vec<SpaceSource> {
        vec![SpaceSource::List {
            space_type: Some(TYPE.to_string()),
            authority: None,
        }]
    }

    #[tokio::test]
    async fn a_due_unguarded_entry_is_deleted_with_its_instruction_in_one_commit() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let store = store();
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");

        assert_eq!(report.spaces, 1);
        assert_eq!(report.reenumerated, 1);
        assert_eq!(report.deleted_records, 2);
        assert_eq!(report.abandoned, 0);
        assert!(report.retryable.is_empty());

        let calls = runner.client.transport().taken();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].nsid, "com.atproto.space.applyWrites");
        let input: serde_json::Value =
            serde_json::from_slice(calls[2].body.as_ref().expect("a body")).expect("json");
        assert_eq!(
            input["repo"],
            json!(ALICE),
            "only ever the enrollee's own repo"
        );
        assert_eq!(input["writes"].as_array().expect("writes").len(), 2);
    }

    /// The user deleted the subject by hand, which §10.1 calls the normal
    /// state. The batch therefore holds a delete of a record that is not
    /// there, and `applyWrites` rolls the whole call back — so the orphaned
    /// purge record is still in the repo when the refusal arrives, and the
    /// pass has to finish the job one record at a time.
    #[tokio::test]
    async fn an_orphaned_instruction_is_cleared_after_its_batch_rolls_back() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::ok(json!({})),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("a rolled-back batch is routine, not a failure");

        assert_eq!(report.deleted_records, 2);
        assert_eq!(report.abandoned, 0);
        assert!(report.retryable.is_empty(), "nothing to retry");

        let calls = runner.client.transport().taken();
        assert_eq!(calls.len(), 5, "the batch, then both records singly");
        assert_eq!(calls[2].nsid, "com.atproto.space.applyWrites");
        assert_eq!(calls[3].nsid, "com.atproto.space.deleteRecord");
        assert_eq!(calls[4].nsid, "com.atproto.space.deleteRecord");
        let cleared: serde_json::Value =
            serde_json::from_slice(calls[4].body.as_ref().expect("a body")).expect("json");
        assert_eq!(
            cleared["collection"],
            json!(PURGE_COLLECTION),
            "the instruction is gone from the repo, not merely from the schedule"
        );
    }

    /// The revision the next poll asks from is the `repoRev` `listSpaces`
    /// already answered with — captured **before** the enumeration ran, so a
    /// purge record written while the enumeration was in flight is seen by the
    /// next poll rather than skipped.
    #[tokio::test]
    async fn the_revision_to_poll_from_is_captured_before_the_enumeration() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T05:00:00.000Z",
                None,
            )]),
        ]);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("should pass");
        let cursor = store.cursor(ALICE, SPACE).expect("a cursor");
        assert_eq!(
            cursor.rev.as_deref(),
            Some("3m2a"),
            "the revision listSpaces gave, from before the listing was read"
        );
        assert!(cursor.enumerated_at.is_some());
    }

    /// A grant that names one space outright never calls `listSpaces`, so
    /// there is no revision to capture and the next poll reads the log from
    /// its start. Oversized, and applied idempotently; the alternative is a
    /// revision read *after* the enumeration, which is the one thing that
    /// silently loses writes.
    #[tokio::test]
    async fn a_pinned_space_has_no_revision_to_capture() {
        let runner = runner(vec![listed(vec![purge_record(
            "p1",
            "self",
            "2026-12-27T05:00:00.000Z",
            None,
        )])]);
        let store = store();
        let pinned = vec![SpaceSource::Pinned {
            authority: ALICE.to_string(),
            space_type: TYPE.to_string(),
            skey: "close-friends".to_string(),
        }];
        runner
            .pass(&store, ALICE, PDS, &pinned, at(1))
            .await
            .expect("should pass");
        let cursor = store.cursor(ALICE, SPACE).expect("a cursor");
        assert_eq!(cursor.rev, None);
        assert!(cursor.enumerated_at.is_some());
    }

    #[tokio::test]
    async fn nothing_due_deletes_nothing_and_says_when_to_come_back() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T05:00:00.000Z",
                None,
            )]),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("should pass");
        assert_eq!(report.deleted_records, 0);
        assert_eq!(report.next_due, Some(at(5) + chrono::Duration::seconds(60)));
        assert_eq!(
            runner.client.transport().taken().len(),
            2,
            "nothing was written"
        );
    }

    /// A grant that names one space asks nobody which spaces there are.
    #[tokio::test]
    async fn a_pinned_grant_makes_no_listing_call() {
        let runner = runner(vec![listed(vec![])]);
        let report = runner
            .pass(
                &store(),
                ALICE,
                PDS,
                &[SpaceSource::Pinned {
                    authority: ALICE.to_string(),
                    space_type: TYPE.to_string(),
                    skey: "close-friends".to_string(),
                }],
                at(9),
            )
            .await
            .expect("should pass");
        assert_eq!(report.spaces, 1);
        let calls = runner.client.transport().taken();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].nsid, "com.atproto.space.listRecords");
    }

    /// A space the account has never written into holds nothing this service
    /// could have been asked to delete.
    #[tokio::test]
    async fn a_space_with_no_repo_for_this_account_is_skipped() {
        let runner = runner(vec![FakeTransport::ok(json!({
            "spaces": [{ "space": SPACE }]
        }))]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.spaces, 0);
    }

    #[tokio::test]
    async fn a_guard_that_still_matches_lets_the_delete_through() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                Some("bafyguard"),
            )]),
            FakeTransport::ok(json!({ "uri": "…", "cid": "bafyguard", "value": {} })),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.deleted_records, 2);
        assert_eq!(report.cancelled, 0);
        let calls = runner.client.transport().taken();
        assert_eq!(calls[2].nsid, "com.atproto.space.getRecord");
        assert_eq!(calls[3].nsid, "com.atproto.space.applyWrites");
    }

    /// At a key that is reused, what invalidates a guard is the author writing
    /// a replacement. Nothing is deleted -- not the subject, and not the
    /// instruction naming it.
    #[tokio::test]
    async fn a_guard_that_no_longer_matches_cancels_the_purge_entirely() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                Some("bafyold"),
            )]),
            FakeTransport::ok(json!({ "uri": "…", "cid": "bafynew", "value": {} })),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.cancelled, 1);
        assert_eq!(report.deleted_records, 0);
        assert_eq!(
            runner.client.transport().taken().len(),
            3,
            "nothing was written"
        );
    }

    /// Success by another route, and the instruction still has to be cleared.
    #[tokio::test]
    async fn a_guarded_subject_that_is_already_gone_still_clears_its_instruction() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                Some("bafyguard"),
            )]),
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.cancelled, 0);
        assert_eq!(report.deleted_records, 2);
    }

    /// Guarded entries are never pooled, so two of them are two commits.
    #[tokio::test]
    async fn two_guarded_entries_are_two_commits() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![
                purge_record("p1", "a", "2026-12-27T01:00:00.000Z", Some("bafy-a")),
                purge_record("p2", "b", "2026-12-27T01:00:00.000Z", Some("bafy-b")),
            ]),
            FakeTransport::ok(json!({ "cid": "bafy-a" })),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
            FakeTransport::ok(json!({ "cid": "bafy-b" })),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.deleted_records, 4);
        let writes = runner
            .client
            .transport()
            .taken()
            .into_iter()
            .filter(|call| call.nsid == "com.atproto.space.applyWrites")
            .count();
        assert_eq!(writes, 2);
    }

    #[tokio::test]
    async fn a_retryable_failure_leaves_the_entry_for_the_next_pass() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(503, ""),
        ]);
        let store = store();
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.retryable.len(), 1);
        assert_eq!(report.abandoned, 0);
        assert_eq!(report.deleted_records, 0);
        assert!(store.abandoned(10).expect("abandoned").is_empty());
        assert!(report.next_due.is_some(), "it is still scheduled");
    }

    /// A service that retried a permanent failure forever would look healthy
    /// and do nothing; one that dropped the entry without trace would be worse
    /// than one that never accepted the enrolment.
    #[tokio::test]
    async fn a_permanent_failure_is_given_up_on_and_written_down() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(400, "InvalidRequest"),
        ]);
        let store = store();
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.abandoned, 1);
        assert!(report.retryable.is_empty());

        let abandoned = store.abandoned(10).expect("abandoned");
        assert_eq!(abandoned.len(), 2, "the subject and its instruction");
        assert_eq!(abandoned[0].did, ALICE);
        assert_eq!(abandoned[0].space, SPACE);
        assert!(abandoned[0].reason.contains("InvalidRequest"));
        assert_eq!(abandoned[0].at, at(9));
        assert_eq!(report.next_due, None, "and it is no longer scheduled");
    }

    #[tokio::test]
    async fn a_second_pass_keeps_up_with_the_log_rather_than_re_reading_everything() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "a",
                "2026-12-27T05:00:00.000Z",
                None,
            )]),
            // The second pass.
            listed_space(),
            FakeTransport::ok(json!({ "ops": [{
                "rev": "3m2b",
                "collection": PURGE_COLLECTION,
                "rkey": "p2",
                "cid": "bafynew",
                "prev": null,
                "value": purge_record("p2", "b", "2026-12-27T06:00:00.000Z", None)["value"],
            }] })),
        ]);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("first pass");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(2))
            .await
            .expect("second pass");

        assert_eq!(report.reenumerated, 0, "the cheap path was enough");
        assert_eq!(
            store.cursor(ALICE, SPACE).expect("cursor").rev.as_deref(),
            Some("3m2b")
        );
        let calls = runner.client.transport().taken();
        assert_eq!(calls[3].nsid, "com.atproto.space.listRepoOps");
    }

    /// The ordinary shape of a change, now that the poll asks for no values:
    /// the op says a purge record was written, and the record itself is read
    /// back from a listing filtered to the purge collection. The service
    /// learns what changed without ever being handed a record body it did not
    /// ask for.
    #[tokio::test]
    async fn a_purge_record_written_since_the_last_poll_is_read_back() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![]),
            // The second pass: the op carries no value, as a host answering
            // `excludeValues=true` sends it.
            listed_space(),
            FakeTransport::ok(json!({ "ops": [{
                "rev": "3m2b",
                "collection": PURGE_COLLECTION,
                "rkey": "p1",
                "cid": "bafynew",
                "prev": null,
            }] })),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T05:00:00.000Z",
                None,
            )]),
        ]);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("first pass");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(2))
            .await
            .expect("second pass");

        assert_eq!(report.reenumerated, 1, "the op sent it back for the body");
        assert_eq!(report.unusable, 0, "a valueless op is not a bad record");
        assert_eq!(
            report.next_due,
            Some(at(5) + chrono::Duration::seconds(60)),
            "the record read back is scheduled"
        );
        let calls = runner.client.transport().taken();
        assert_eq!(calls[3].nsid, "com.atproto.space.listRepoOps");
        assert_eq!(calls[4].nsid, "com.atproto.space.listRecords");
        assert_eq!(
            calls[4]
                .query
                .iter()
                .find(|(name, _)| name == "collection")
                .map(|(_, value)| value.as_str()),
            Some(PURGE_COLLECTION),
            "filtered to the purge collection, never the whole repo"
        );
    }

    /// A failure that keeps being retryable still has to end somewhere. The
    /// entry is given up on once it has been failing for longer than the
    /// limit, and written where an operator can find it — abandoning it
    /// silently is the one outcome the reporting rules exist to prevent.
    #[tokio::test]
    async fn an_entry_that_keeps_failing_is_eventually_given_up_on() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(503, ""),
            // The second pass, two hours later.
            listed_space(),
            FakeTransport::ok(json!({ "ops": [] })),
            FakeTransport::err(503, ""),
        ])
        .with_give_up_after(Some(Duration::from_secs(3600)));
        let store = store();

        let first = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("first pass");
        assert_eq!(first.abandoned, 0, "a first failure is given time");
        assert_eq!(first.retryable.len(), 1);

        let later = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(11))
            .await
            .expect("second pass");
        assert_eq!(later.abandoned, 1, "two hours against a one-hour limit");
        let abandoned = store.abandoned(10).expect("abandoned");
        assert_eq!(abandoned.len(), 2, "the subject and its instruction");
        assert!(abandoned[0].reason.contains("503"), "{:?}", abandoned[0]);
    }

    /// The limit measures how long a thing has been failing, so a delete that
    /// goes through has to reset it. Otherwise an entry that failed once
    /// months ago is abandoned on its next bad day.
    #[tokio::test]
    async fn a_delete_that_goes_through_clears_the_failure_behind_it() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(503, ""),
            listed_space(),
            FakeTransport::ok(json!({ "ops": [] })),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ])
        .with_give_up_after(Some(Duration::from_secs(3600)));
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("first pass");
        let later = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(11))
            .await
            .expect("second pass");
        assert_eq!(later.deleted_records, 2);
        assert_eq!(later.abandoned, 0);
        assert!(store
            .note_failure(ALICE, SPACE, &subject_ref(), at(11))
            .is_ok_and(|since| since == at(11)));
    }

    /// Nothing says a service must batch at the protocol's maximum, and an
    /// operator who wants one commit per record can have it.
    #[tokio::test]
    async fn the_configured_batch_size_is_what_the_pass_sends() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::ok(json!({ "results": [{}] })),
            FakeTransport::ok(json!({ "results": [{}] })),
        ])
        .with_batch_size(BatchSize::new(1));
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.deleted_records, 2);
        let writes = runner
            .client
            .transport()
            .taken()
            .iter()
            .filter(|call| call.nsid == "com.atproto.space.applyWrites")
            .count();
        assert_eq!(writes, 2, "one commit per record");
    }

    /// Retrying forever is a choice an operator can make, and the service
    /// honours it rather than quietly bounding it anyway.
    #[tokio::test]
    async fn without_a_limit_an_entry_is_never_given_up_on() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(503, ""),
            listed_space(),
            FakeTransport::ok(json!({ "ops": [] })),
            FakeTransport::err(503, ""),
        ])
        .with_give_up_after(None);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("first pass");
        // The same two hours that give up above, with no limit configured.
        let later = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(11))
            .await
            .expect("second pass");
        assert_eq!(later.abandoned, 0, "still trying");
        assert_eq!(later.retryable.len(), 1);
    }

    /// A store that will not answer is a problem with this service, not a
    /// verdict on the user's records. It is logged, and the entry keeps its
    /// place rather than being given up on over local bookkeeping.
    #[tokio::test]
    async fn a_store_that_cannot_track_failures_does_not_cause_a_give_up() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(503, ""),
        ]);
        let store = store();
        store.break_table("failing");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("the pass survives it");
        assert_eq!(report.abandoned, 0);
        assert_eq!(report.retryable.len(), 1);
    }

    /// The same when a delete goes through: clearing the failure is
    /// bookkeeping, and failing to clear it must not fail the delete.
    #[tokio::test]
    async fn a_store_that_cannot_clear_a_failure_still_reports_the_delete() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let store = store();
        store.break_table("failing");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("the delete still happened");
        assert_eq!(report.deleted_records, 2);
    }

    fn subject_ref() -> RecordRef {
        RecordRef {
            collection: TEXT.to_string(),
            rkey: "self".to_string(),
        }
    }

    /// The expensive path is not an optimisation that can be skipped: a
    /// truncated log is a page that is silently short, so the only defence is
    /// to read the collection in full on a timer.
    #[tokio::test]
    async fn the_collection_is_read_in_full_again_once_the_cycle_has_passed() {
        let runner = Runner::new(
            SpaceClient::new(FakeTransport::new(vec![
                listed_space(),
                listed(vec![purge_record(
                    "p1",
                    "a",
                    "2026-12-27T09:00:00.000Z",
                    None,
                )]),
                listed_space(),
                listed(vec![purge_record(
                    "p1",
                    "a",
                    "2026-12-27T09:00:00.000Z",
                    None,
                )]),
            ])),
            margin(),
            Duration::from_secs(3600),
        );
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("first pass");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(3))
            .await
            .expect("second pass");
        assert_eq!(report.reenumerated, 1);
        assert_eq!(
            runner.client.transport().taken()[3].nsid,
            "com.atproto.space.listRecords"
        );
    }

    /// A host leaves an op's value out when the record has changed since. That
    /// is not a malformed record; it is a hole in the incremental view, and
    /// only a full read closes it.
    #[tokio::test]
    async fn an_op_without_its_value_forces_a_full_read_in_the_same_pass() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![]),
            listed_space(),
            FakeTransport::ok(json!({ "ops": [{
                "rev": "3m2b", "collection": PURGE_COLLECTION, "rkey": "p1",
                "cid": "bafynew", "prev": null,
            }] })),
            listed(vec![purge_record(
                "p1",
                "a",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("first pass");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(3))
            .await
            .expect("second pass");
        assert_eq!(report.reenumerated, 1, "forced by the op, not by the cycle");
        assert_eq!(report.deleted_records, 2);
    }

    #[tokio::test]
    async fn a_purge_record_that_cannot_be_acted_on_is_counted_and_the_rest_proceed() {
        let mut bad = purge_record("bad", "self", "2026-12-27T01:00:00.000Z", None);
        bad["value"]["purgeAt"] = json!("whenever");
        let runner = runner(vec![
            listed_space(),
            listed(vec![
                bad,
                purge_record("good", "other", "2026-12-27T01:00:00.000Z", None),
            ]),
            FakeTransport::ok(json!({ "results": [{}, {}] })),
        ]);
        let report = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.unusable, 1);
        assert_eq!(report.deleted_records, 2);
    }

    /// An incremental op can carry a record as malformed as one a full read
    /// finds, and it is reported the same way.
    #[tokio::test]
    async fn a_malformed_purge_record_arriving_as_an_op_is_reported() {
        let mut bad = purge_record("p1", "a", "2026-12-27T01:00:00.000Z", None);
        bad["value"]["purgeAt"] = json!("whenever");
        let runner = runner(vec![
            listed_space(),
            listed(vec![]),
            listed_space(),
            FakeTransport::ok(json!({ "ops": [{
                "rev": "3m2b", "collection": PURGE_COLLECTION, "rkey": "p1",
                "cid": "bafynew", "prev": null, "value": bad["value"],
            }] })),
        ]);
        let store = store();
        runner
            .pass(&store, ALICE, PDS, &listing_source(), at(1))
            .await
            .expect("first pass");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(2))
            .await
            .expect("second pass");
        assert_eq!(report.unusable, 1);
        assert_eq!(report.reenumerated, 0);
        assert_eq!(report.deleted_records, 0);
    }

    /// A guard that could not be read says nothing about the guard. The entry
    /// stays, and the next pass checks it again rather than reusing a read
    /// that never happened.
    #[tokio::test]
    async fn a_guard_that_cannot_be_read_leaves_the_entry_alone() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                Some("bafyguard"),
            )]),
            FakeTransport::err(503, ""),
        ]);
        let store = store();
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("should pass");
        assert_eq!(report.retryable.len(), 1);
        assert_eq!(report.deleted_records, 0);
        assert_eq!(report.cancelled, 0);
        assert!(report.next_due.is_some(), "still scheduled");
        assert!(store.abandoned(10).expect("abandoned").is_empty());
    }

    /// Losing the record of an abandonment is bad and is not worth abandoning
    /// every other account over. It is logged, and the pass goes on.
    #[tokio::test]
    async fn a_store_that_cannot_record_an_abandonment_does_not_stop_the_pass() {
        let runner = runner(vec![
            listed_space(),
            listed(vec![purge_record(
                "p1",
                "self",
                "2026-12-27T01:00:00.000Z",
                None,
            )]),
            FakeTransport::err(400, "InvalidRequest"),
        ]);
        let store = store();
        store.break_table("abandoned");
        let report = runner
            .pass(&store, ALICE, PDS, &listing_source(), at(9))
            .await
            .expect("the pass still completes");
        assert_eq!(report.abandoned, 1);
        assert_eq!(report.next_due, None, "and the entry is still dropped");
    }

    #[tokio::test]
    async fn a_failure_enumerating_stops_the_pass_rather_than_half_doing_it() {
        let runner = runner(vec![FakeTransport::err(400, "InvalidToken")]);
        let failure = runner
            .pass(&store(), ALICE, PDS, &listing_source(), at(9))
            .await
            .expect_err("should fail");
        assert_eq!(failure.disposition, Disposition::Permanent);
    }

    #[tokio::test]
    async fn two_sources_naming_one_space_read_it_once() {
        let runner = runner(vec![listed_space(), listed_space(), listed(vec![])]);
        let report = runner
            .pass(
                &store(),
                ALICE,
                PDS,
                &[
                    SpaceSource::List {
                        space_type: Some(TYPE.to_string()),
                        authority: None,
                    },
                    SpaceSource::List {
                        space_type: Some(TYPE.to_string()),
                        authority: Some(ALICE.to_string()),
                    },
                ],
                at(9),
            )
            .await
            .expect("should pass");
        assert_eq!(report.spaces, 1);
    }

    #[test]
    fn a_report_absorbs_another() {
        let mut report = PassReport {
            spaces: 1,
            deleted_records: 2,
            next_due: Some(at(5)),
            ..PassReport::default()
        };
        report.absorb(PassReport {
            spaces: 1,
            cancelled: 1,
            abandoned: 1,
            unusable: 1,
            reenumerated: 1,
            retryable: vec![Failure::transport("x")],
            next_due: Some(at(3)),
            ..PassReport::default()
        });
        assert_eq!(report.spaces, 2);
        assert_eq!(report.deleted_records, 2);
        assert_eq!(report.cancelled, 1);
        assert_eq!(report.abandoned, 1);
        assert_eq!(report.unusable, 1);
        assert_eq!(report.reenumerated, 1);
        assert_eq!(report.retryable.len(), 1);
        assert_eq!(report.next_due, Some(at(3)), "the earliest wins");

        let mut empty = PassReport::default();
        empty.absorb(PassReport {
            next_due: Some(at(7)),
            ..PassReport::default()
        });
        assert_eq!(empty.next_due, Some(at(7)));
    }
}
