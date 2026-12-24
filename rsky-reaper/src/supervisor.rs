//! When to act on each account, and what to do about the answer.
//!
//! The pass decides what to delete. This decides *when a pass happens*, which
//! is a different question and mostly a question about cost: a deployment is
//! bounded by requests per egress address, shared across every account it
//! serves, so the useful lever is not doing work there is no reason to do.
//!
//! Nothing here sleeps either. Each decision comes back as a time to come
//! back at, and the binary is what waits.
//!
//! # Polling bounds the shortest fuse, not the accuracy of long ones
//!
//! A purge record three days out is found long before it is due, whatever the
//! interval. The interval only matters for one whose time arrives before the
//! next pass. So an account whose next entry is days away does not need
//! hourly attention, and the schedule says when it does: a pass reports when
//! its earliest remaining entry comes due, and that is when the account is
//! visited again — bounded by the configured interval, so a new purge record
//! written in the meantime is still found.
//!
//! # The standing check is on its own cycle
//!
//! Asking where an account is costs a DID resolution and a request, per
//! account, and the answer changes rarely. It runs on a slow cycle, and
//! immediately after a failure that might mean the account has moved — which
//! is the case worth catching quickly, because a migrated account's session
//! fails in a way that looks like any other refusal.

use crate::lifecycle::{check, Standing};
use crate::runner::{PassReport, Runner};
use crate::scope;
use crate::store::SqliteStore;
use crate::xrpc::{Disposition, Failure, Transport};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rsky_oauth_client::store::SessionStore;
use rsky_oauth_client::IdentityResolver;
use std::time::Duration;

/// The least time between two passes over one account, whatever anything else
/// says. A schedule full of entries that are due cannot turn into a spin.
pub const MIN_WAIT: Duration = Duration::from_secs(5);

/// What one account's turn produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub did: String,
    pub standing: Option<Standing>,
    pub report: Option<PassReport>,
    pub failure: Option<Failure>,
    /// When this account is worth visiting again.
    pub next: DateTime<Utc>,
}

/// How long to wait after `failures` consecutive failures.
///
/// Doubling from the poll interval, capped. The cap matters more than the
/// curve: a host that is down for a day should not leave an account unvisited
/// for a week afterwards, because the records waiting on it have deadlines
/// that passed while nobody was asking.
pub fn backoff(failures: u32, base: Duration, cap: Duration) -> Duration {
    let shifted = base
        .checked_mul(1u32.checked_shl(failures.min(16)).unwrap_or(u32::MAX))
        .unwrap_or(cap);
    shifted.min(cap)
}

/// Serve one account, if it is in a state to be served.
///
/// `public` reaches a host without a session, which is what makes the standing
/// check work at the moment it is most needed.
#[allow(clippy::too_many_arguments)]
pub async fn visit<T: Transport, P: Transport, I: IdentityResolver + ?Sized>(
    store: &SqliteStore,
    runner: &Runner<T>,
    public: &P,
    identity: &I,
    did: &str,
    check_standing: bool,
    poll: Duration,
    now: DateTime<Utc>,
) -> Visit {
    let mut visit = Visit {
        did: did.to_string(),
        standing: None,
        report: None,
        failure: None,
        next: now + chrono_duration(poll),
    };

    let Ok(Some(session)) = store.get(did).await else {
        // The session is gone, which the store already knows and has already
        // recorded. Nothing to serve and nothing to say twice.
        visit.failure = Some(Failure {
            disposition: Disposition::Permanent,
            error: "SessionLost".to_string(),
            message: Some("no session; the account must enrol again".to_string()),
            status: None,
        });
        return visit;
    };

    if check_standing {
        match check(identity, public, did, &session.pds_url).await {
            Ok(standing) => {
                let servable = standing.is_servable();
                if standing.is_final() {
                    tracing::info!(did, "the account is gone; forgetting it");
                    if let Err(error) = store.forget(did) {
                        tracing::error!(did, %error, "could not forget an account");
                    }
                }
                visit.standing = Some(standing);
                if !servable {
                    return visit;
                }
            }
            Err(failure) => {
                // Not knowing where an account is is not a reason to act on
                // it blindly, nor to give up on it.
                tracing::warn!(did, %failure, "could not check an account's standing");
                visit.failure = Some(failure);
                return visit;
            }
        }
    }

    let sources = match scope::accept(&session.scope, did) {
        Ok(enrolment) => enrolment.sources,
        Err(refusal) => {
            // The grant was acceptable when it was given. If it is not now,
            // the authorization server narrowed it on a refresh, and acting
            // under a grant this service would refuse is not a thing to do
            // quietly.
            tracing::error!(did, %refusal, "an enrolment's grant is no longer acceptable");
            visit.failure = Some(Failure {
                disposition: Disposition::Permanent,
                error: "GrantRefused".to_string(),
                message: Some(refusal.to_string()),
                status: None,
            });
            return visit;
        }
    };

    match runner
        .pass(store, did, &session.pds_url, &sources, now)
        .await
    {
        Ok(report) => {
            // Come back when there is something to do, or at the interval,
            // whichever is sooner -- a purge record written in the meantime
            // is only found by the interval.
            if let Some(due) = report.next_due {
                visit.next = visit.next.min(due);
            }
            visit.report = Some(report);
        }
        Err(failure) => {
            tracing::warn!(did, %failure, "a pass did not finish");
            visit.failure = Some(failure);
        }
    }
    visit
}

impl Visit {
    /// Whether the next visit should re-check where the account is.
    ///
    /// A failure that might be a migration is worth one question: a moved
    /// account's session fails in a way that looks like any other refusal, and
    /// the difference is only visible by asking the directory.
    pub fn warrants_standing_check(&self) -> bool {
        self.failure
            .as_ref()
            .is_some_and(|failure| matches!(failure.disposition, Disposition::Permanent))
    }

    /// Whether this visit achieved nothing, so the next one should wait longer.
    pub fn failed(&self) -> bool {
        self.failure.is_some()
    }

    /// Apply a backoff to a failed visit, never shortening the wait it already
    /// has and never letting it collapse to nothing.
    pub fn with_backoff(
        mut self,
        failures: u32,
        base: Duration,
        cap: Duration,
        now: DateTime<Utc>,
    ) -> Self {
        let wait = if self.failed() {
            backoff(failures, base, cap).max(MIN_WAIT)
        } else {
            MIN_WAIT
        };
        let floor = now + chrono_duration(wait);
        if self.next < floor {
            self.next = floor;
        }
        self
    }
}

fn chrono_duration(duration: Duration) -> ChronoDuration {
    ChronoDuration::from_std(duration).unwrap_or(ChronoDuration::MAX)
}

/// How long the binary should sleep, given when each account is next wanted.
///
/// `cap` bounds it so a service with nothing to do still wakes up to notice
/// an account that enrolled while it slept.
pub fn sleep_for(nexts: &[DateTime<Utc>], now: DateTime<Utc>, cap: Duration) -> Duration {
    nexts
        .iter()
        .map(|next| {
            next.signed_duration_since(now)
                .to_std()
                .unwrap_or(Duration::ZERO)
        })
        .min()
        .unwrap_or(cap)
        .clamp(MIN_WAIT, cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::Margin;
    use crate::space::SpaceClient;
    use crate::xrpc::tests::FakeTransport;
    use crate::xrpc::XrpcResponse;
    use async_trait::async_trait;
    use chrono::TimeZone;
    use rsky_identity::types::DidDocument;
    use rsky_oauth::jwk::EcCurve;
    use rsky_oauth_client::types::StoredSession;
    use serde_json::json;

    const ALICE: &str = "did:plc:alice";
    const PDS: &str = "https://pds.example.com";
    const TYPE: &str = "community.blacksky.status";
    const SPACE: &str = "at:space/did:plc:alice/community.blacksky.status/close-friends";
    const PURGE: &str = "community.blacksky.purge.record";

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 27, hour, 0, 0).unwrap()
    }

    struct Directory(String);

    #[async_trait]
    impl IdentityResolver for Directory {
        async fn resolve_handle(&self, _handle: &str) -> Result<Option<String>, String> {
            Ok(None)
        }
        async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, String> {
            Ok(Some(
                serde_json::from_value(json!({
                    "id": ALICE,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": self.0,
                    }],
                }))
                .expect("a DID document"),
            ))
        }
    }

    fn scope_for() -> String {
        format!(
            "atproto space:{TYPE}?authority=*&action=read_self&action=delete\
             &collection=community.blacksky.status.text&collection={PURGE}"
        )
    }

    async fn store_with(scope: &str) -> SqliteStore {
        let store = SqliteStore::in_memory().expect("a store");
        store
            .set(
                ALICE,
                StoredSession {
                    sub: ALICE.to_string(),
                    issuer: "https://as.example.test".to_string(),
                    pds_url: PDS.to_string(),
                    client_key_kid: "k1".to_string(),
                    dpop_key: rsky_oauth::generate_key(EcCurve::P256).expect("a key"),
                    access_token: "at-1".to_string(),
                    token_type: "DPoP".to_string(),
                    refresh_token: Some("rt-1".to_string()),
                    scope: scope.to_string(),
                    expires_at: Some(u64::MAX / 2),
                },
            )
            .await
            .expect("store the session");
        store
    }

    fn runner(replies: Vec<Result<XrpcResponse, Failure>>) -> Runner<FakeTransport> {
        Runner::new(
            SpaceClient::new(FakeTransport::new(replies)),
            Margin::new(Duration::from_secs(60), Duration::from_secs(5)).expect("a margin"),
            Duration::from_secs(21_600),
        )
    }

    fn purge_record(own: &str, subject: &str, purge_at: &str) -> serde_json::Value {
        json!({
            "collection": PURGE,
            "rkey": own,
            "cid": "bafyown",
            "value": {
                "$type": PURGE,
                "collection": "community.blacksky.status.text",
                "rkey": subject,
                "purgeAt": purge_at,
                "createdAt": "2026-12-24T12:00:00.000Z",
            },
        })
    }

    fn healthy() -> Result<XrpcResponse, Failure> {
        FakeTransport::ok(json!({ "did": ALICE, "active": true }))
    }

    fn spaces() -> Result<XrpcResponse, Failure> {
        FakeTransport::ok(json!({ "spaces": [{ "space": SPACE, "repoRev": "3m2a" }] }))
    }

    #[tokio::test]
    async fn a_healthy_account_is_served_and_comes_back_when_its_next_entry_is_due() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![
            spaces(),
            FakeTransport::ok(json!({
                "records": [purge_record("p1", "self", "2026-12-27T05:00:00.000Z")]
            })),
        ]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(86_400),
            at(1),
        )
        .await;

        assert!(!visit.failed());
        assert_eq!(
            visit.standing,
            Some(Standing::Active {
                pds: PDS.to_string()
            })
        );
        assert_eq!(visit.report.expect("a report").spaces, 1);
        assert_eq!(
            visit.next,
            at(5) + ChronoDuration::seconds(60),
            "when its earliest entry falls due, not a day later"
        );
    }

    /// Polling bounds the shortest fuse. A schedule with nothing in it still
    /// gets looked at, because a purge record written in the meantime is only
    /// found by the interval.
    #[tokio::test]
    async fn an_account_with_nothing_scheduled_still_comes_back_at_the_interval() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![spaces(), FakeTransport::ok(json!({ "records": [] }))]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert_eq!(visit.next, at(1) + ChronoDuration::seconds(900));
    }

    /// An entry already overdue does not shorten the wait below the floor: a
    /// schedule full of due entries must not turn into a spin.
    #[tokio::test]
    async fn an_overdue_entry_does_not_become_a_spin() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![
            spaces(),
            FakeTransport::ok(json!({
                "records": [purge_record("p1", "self", "2026-12-27T01:00:00.000Z")]
            })),
            FakeTransport::err(503, ""),
        ]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(9),
        )
        .await
        .with_backoff(
            0,
            Duration::from_secs(900),
            Duration::from_secs(3600),
            at(9),
        );
        assert!(visit.next >= at(9) + ChronoDuration::from_std(MIN_WAIT).unwrap());
    }

    #[tokio::test]
    async fn an_account_that_moved_is_not_served_and_keeps_its_enrolment() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![]),
            &Directory("https://elsewhere.example.com".to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(matches!(visit.standing, Some(Standing::Moved { .. })));
        assert!(visit.report.is_none(), "nothing was attempted");
        assert_eq!(
            store.enrolments().expect("enrolments").len(),
            1,
            "the enrolment is kept; only the user can fix this"
        );
    }

    #[tokio::test]
    async fn an_account_that_is_gone_is_forgotten() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![FakeTransport::ok(
                json!({ "did": ALICE, "active": false, "status": "deleted" }),
            )]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert_eq!(visit.standing, Some(Standing::Gone));
        assert!(store.enrolments().expect("enrolments").is_empty());
    }

    /// Forgetting is the right thing and is not worth failing a whole visit
    /// over: the account is gone either way, and the row left behind is
    /// something an operator can see and clear.
    #[tokio::test]
    async fn a_store_that_cannot_forget_a_gone_account_does_not_fail_the_visit() {
        let store = store_with(&scope_for()).await;
        store.break_table("cursor");
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![FakeTransport::ok(
                json!({ "did": ALICE, "active": false, "status": "deleted" }),
            )]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert_eq!(visit.standing, Some(Standing::Gone));
        assert!(!visit.failed(), "the account is still gone");
    }

    #[tokio::test]
    async fn a_paused_account_is_not_served_and_nothing_is_thrown_away() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![FakeTransport::ok(
                json!({ "did": ALICE, "active": false, "status": "suspended" }),
            )]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(matches!(visit.standing, Some(Standing::Paused { .. })));
        assert!(visit.report.is_none());
        assert_eq!(store.enrolments().expect("enrolments").len(), 1);
    }

    /// Not knowing where an account is is not a reason to act on it blindly,
    /// nor to give up on it.
    #[tokio::test]
    async fn a_standing_check_that_fails_stops_the_visit_without_condemning_it() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![FakeTransport::err(503, "")]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(visit.failed());
        assert!(!visit.warrants_standing_check(), "it was just asked");
        assert!(visit.report.is_none());
        assert_eq!(store.enrolments().expect("enrolments").len(), 1);
    }

    /// The standing check costs a DID resolution and a request per account,
    /// and the answer changes rarely.
    #[tokio::test]
    async fn the_standing_check_can_be_skipped() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![spaces(), FakeTransport::ok(json!({ "records": [] }))]);
        let public = FakeTransport::new(vec![]);
        let visit = visit(
            &store,
            &runner,
            &public,
            &Directory(PDS.to_string()),
            ALICE,
            false,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert_eq!(visit.standing, None);
        assert!(visit.report.is_some());
        assert!(
            public.taken().is_empty(),
            "nothing was asked of the directory"
        );
    }

    #[tokio::test]
    async fn an_account_with_no_session_is_not_served() {
        let store = SqliteStore::in_memory().expect("a store");
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(visit.failed());
        assert!(visit.warrants_standing_check());
        assert_eq!(visit.failure.expect("a failure").error, "SessionLost");
    }

    /// The grant was acceptable when it was given. If a refresh narrowed it,
    /// acting under a grant this service would refuse is not a thing to do
    /// quietly.
    #[tokio::test]
    async fn a_grant_that_is_no_longer_acceptable_stops_the_account() {
        let store = store_with("atproto space:community.blacksky.status?action=read").await;
        let runner = runner(vec![]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert_eq!(visit.failure.expect("a failure").error, "GrantRefused");
        assert!(visit.report.is_none());
    }

    #[tokio::test]
    async fn a_pass_that_fails_is_reported_and_retried_later() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![FakeTransport::err(503, "")]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            true,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(visit.failed());
        assert!(!visit.warrants_standing_check(), "a 503 is not a migration");
        assert!(visit.report.is_none());
    }

    /// A migrated account's session fails in a way that looks like any other
    /// refusal; the difference is only visible by asking the directory.
    #[tokio::test]
    async fn a_permanent_failure_earns_a_standing_check_next_time() {
        let store = store_with(&scope_for()).await;
        let runner = runner(vec![FakeTransport::err(400, "InvalidToken")]);
        let visit = visit(
            &store,
            &runner,
            &FakeTransport::new(vec![healthy()]),
            &Directory(PDS.to_string()),
            ALICE,
            false,
            Duration::from_secs(900),
            at(1),
        )
        .await;
        assert!(visit.warrants_standing_check());
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let base = Duration::from_secs(60);
        let cap = Duration::from_secs(3600);
        assert_eq!(backoff(0, base, cap), Duration::from_secs(60));
        assert_eq!(backoff(1, base, cap), Duration::from_secs(120));
        assert_eq!(backoff(4, base, cap), Duration::from_secs(960));
        assert_eq!(backoff(10, base, cap), cap, "and stops there");
        assert_eq!(backoff(u32::MAX, base, cap), cap, "however many times");
    }

    #[test]
    fn a_backoff_never_shortens_a_wait_that_is_already_longer() {
        let visit = Visit {
            did: ALICE.to_string(),
            standing: None,
            report: None,
            failure: Some(Failure::transport("x")),
            next: at(9),
        };
        let backed_off = visit.clone().with_backoff(
            1,
            Duration::from_secs(60),
            Duration::from_secs(3600),
            at(1),
        );
        assert_eq!(backed_off.next, at(9), "the schedule already said later");

        let soon = Visit {
            next: at(1),
            ..visit
        };
        let backed_off =
            soon.with_backoff(1, Duration::from_secs(60), Duration::from_secs(3600), at(1));
        assert_eq!(backed_off.next, at(1) + ChronoDuration::seconds(120));
    }

    #[test]
    fn a_successful_visit_is_only_held_off_by_the_floor() {
        let visit = Visit {
            did: ALICE.to_string(),
            standing: None,
            report: Some(PassReport::default()),
            failure: None,
            next: at(1),
        };
        let held = visit.with_backoff(9, Duration::from_secs(60), Duration::from_secs(3600), at(1));
        assert_eq!(
            held.next,
            at(1) + ChronoDuration::from_std(MIN_WAIT).unwrap()
        );
    }

    #[test]
    fn the_sleep_is_until_the_earliest_account_wants_attention() {
        let cap = Duration::from_secs(900);
        assert_eq!(
            sleep_for(&[at(2), at(1) + ChronoDuration::seconds(30)], at(1), cap),
            Duration::from_secs(30)
        );
        // Nothing enrolled: still wake up, to notice somebody who did.
        assert_eq!(sleep_for(&[], at(1), cap), cap);
        // Everything overdue: the floor, not a spin.
        assert_eq!(sleep_for(&[at(0)], at(1), cap), MIN_WAIT);
        // Something far away: the cap, for the same reason as the empty case.
        assert_eq!(sleep_for(&[at(20)], at(1), cap), cap);
    }
}
