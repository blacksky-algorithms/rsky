//! How the notices of what happens in a space are delivered, to the space's
//! host (`write_notices`) and to its syncers (`syncer_notices`): retried on
//! "network failures and transient HTTP statuses with exponential backoff",
//! but not "on permanent HTTP errors" (0016 beta, §Write notifications).
//!
//! The policy is kept apart from HTTP: each attempt answers the status, or
//! the network error, so it is tested without a network.

use crate::actor_store::local_table_exists;
use crate::apis::com::atproto::space::syncer_notice_body;
use crate::background::BackgroundQueue;
use crate::db::sqlite::Db;
use crate::metrics;
use crate::space_auth::mint_space_service_token;
use crate::write_notices::WriteNotice;
use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt, TryStreamExt};
use rsky_lexicon::com::atproto::space::NotifyWriteInput;
use secp256k1::Keypair;
use serde::Serialize;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How long a notice that is owed reliably is retried for.
pub const RETENTION: Duration = Duration::from_secs(72 * 3600);
/// The wait before the first retry; it doubles from there.
pub const FIRST_RETRY: Duration = Duration::from_secs(5);
/// The longest a server that did not answer is left alone.
pub const MAX_REST: Duration = Duration::from_secs(600);
/// The longest wait between attempts for any other reason.
pub const MAX_RETRY: Duration = Duration::from_secs(3600);
/// How long a new notice is left to its first attempt before a pass takes it.
pub const FIRST_ATTEMPT: Duration = Duration::from_secs(60);
/// How often the background pass runs.
pub const PASS_INTERVAL: Duration = Duration::from_secs(5);
/// How many notices are attempted at once.
pub const CONCURRENCY: usize = 16;
/// How long a server has to answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How many of the notices sent once are on their way at a time.
const MAX_SENDS: usize = 256;
/// How many of one account's may be, or wait to be, before its next are not
/// sent.
const MAX_UNDER_WAY: usize = 1024;

/// Why an attempt did not deliver a notice.
#[derive(Debug, PartialEq, Eq)]
pub enum Undelivered {
    /// It was refused, it is too old, or the account or the space it is about
    /// is gone: a later attempt would go the same way.
    Dropped(String),
    /// `server` did not answer.
    Unanswered { server: String, reason: String },
    /// Not attempted, because `server` did not answer a short while ago.
    Resting { server: String },
    /// Something else, which says nothing of the server's other notices.
    Failed(String),
}

impl From<anyhow::Error> for Undelivered {
    fn from(error: anyhow::Error) -> Self {
        Undelivered::Failed(error.to_string())
    }
}

impl Undelivered {
    pub fn label(&self) -> &'static str {
        match self {
            Undelivered::Dropped(_) => "dropped",
            Undelivered::Unanswered { .. } => "unanswered",
            Undelivered::Resting { .. } => "resting",
            Undelivered::Failed(_) => "failed",
        }
    }
}

/// How long a server that did not answer is left alone.
#[derive(Debug, Clone, Copy)]
struct Rest {
    until: DateTime<Utc>,
    length: Duration,
}

/// The servers that did not answer. A managing app is named by its DID, and
/// any other server by its endpoint.
#[derive(Default)]
pub struct Resting(Mutex<HashMap<String, Rest>>);

impl Resting {
    /// Make a request of `server`, unless it did not answer a short while
    /// ago. `request` answers why `server` did not, when it does not.
    pub async fn ask<T>(
        &self,
        server: &str,
        now: DateTime<Utc>,
        request: impl Future<Output = Result<T, String>>,
    ) -> Result<T, Undelivered> {
        let server = server.to_string();
        let resting = |rest: &Rest| rest.until > now;
        if self.rests().get(&server).is_some_and(resting) {
            return Err(Undelivered::Resting { server });
        }
        match request.await {
            Ok(answer) => {
                self.wake(&server);
                Ok(answer)
            }
            Err(reason) => {
                let mut rests = self.rests();
                let length = match rests.get(&server) {
                    // Another request made at the same time failed first.
                    Some(rest) if rest.until > now => rest.length,
                    Some(rest) => (rest.length * 2).min(MAX_REST),
                    None => FIRST_RETRY,
                };
                let until = now + length;
                rests.insert(server.clone(), Rest { until, length });
                Err(Undelivered::Unanswered { server, reason })
            }
        }
    }

    /// Leave `server` alone no longer: it has just been heard from.
    pub fn wake(&self, server: &str) {
        self.rests().remove(server);
    }

    /// The servers to leave alone at `now`.
    pub fn at(&self, now: DateTime<Utc>) -> Vec<String> {
        self.rests()
            .iter()
            .filter(|(_, rest)| rest.until > now)
            .map(|(server, _)| server.clone())
            .collect()
    }

    /// Forget each server whose rest ended so long ago that no notice still
    /// waits on it.
    pub fn forget_old(&self, now: DateTime<Utc>) {
        self.rests().retain(|_, rest| rest.until + MAX_REST > now);
    }

    fn rests(&self) -> MutexGuard<'_, HashMap<String, Rest>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sends notices once each, in the background. Servers that are slow to
/// answer take up no more than one account's share.
#[derive(Clone)]
pub struct BestEffort {
    batches: BackgroundQueue,
    slots: Arc<Semaphore>,
    /// How many notices are on their way, or wait for a slot, by the account
    /// they are of.
    under_way: Arc<Mutex<HashMap<String, usize>>>,
    resting: Arc<Resting>,
}

impl BestEffort {
    pub fn new(resting: Arc<Resting>) -> Self {
        BestEffort {
            batches: BackgroundQueue::new(Semaphore::MAX_PERMITS),
            slots: Arc::new(Semaphore::new(MAX_SENDS)),
            under_way: Arc::default(),
            resting,
        }
    }

    /// Make `requests`, each of the server named with it, for `account`. One
    /// of a server that did not answer a short while ago is not made, and
    /// none is when too many of the account's are still under way.
    pub fn send<F>(&self, account: &str, requests: Vec<(String, F)>)
    where
        F: Future<Output = Result<u16, String>> + Send + 'static,
    {
        let (account, count) = (account.to_string(), requests.len());
        if count == 0 {
            return;
        }
        {
            let mut under_way = self.under_way();
            let of_account = under_way.entry(account.clone()).or_default();
            if *of_account >= MAX_UNDER_WAY {
                tracing::warn!(%account, count, "space notices not sent: too many under way");
                (0..count).for_each(|_| metrics::record_space_syncer_notice("missed"));
                return;
            }
            *of_account += count;
        }
        let sender = self.clone();
        self.batches.add(async move {
            stream::iter(requests)
                .for_each_concurrent(CONCURRENCY, |(server, request)| {
                    sender.make(server, request)
                })
                .await;
            let mut under_way = sender.under_way();
            let left = under_way.remove(&account).unwrap_or_default() - count;
            if left > 0 {
                under_way.insert(account, left);
            }
            Ok(())
        });
    }

    /// Wait for the notices under way.
    pub async fn sent(&self) {
        self.batches.process_all().await;
    }

    async fn make(&self, server: String, request: impl Future<Output = Result<u16, String>>) {
        let _slot = self.slots.acquire().await.expect("never closed");
        let answered = async { answer(request.await?) };
        let outcome = match self.resting.ask(&server, Utc::now(), answered).await {
            Ok(200..=299) => "told",
            Err(Undelivered::Resting { .. }) => "missed",
            answer => {
                tracing::warn!(%server, ?answer, "space notice not delivered");
                "missed"
            }
        };
        metrics::record_space_syncer_notice(outcome);
    }

    fn under_way(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// A server that is too busy, or down, has not answered for itself.
pub fn answer(status: u16) -> Result<u16, String> {
    match status {
        429 | 502..=504 => Err(format!("answered {status}")),
        status => Ok(status),
    }
}

/// Attempt the notices `due` answers, [`CONCURRENCY`] at a time, until it
/// answers none.
pub async fn attempt_all<T, D, A>(due: impl Fn() -> D, attempt: impl Fn(T) -> A) -> Result<()>
where
    D: Future<Output = Result<Vec<T>>>,
    A: Future<Output = Result<()>>,
{
    loop {
        let due = due().await?;
        if due.is_empty() {
            return Ok(());
        }
        stream::iter(due.into_iter().map(Ok))
            .try_for_each_concurrent(CONCURRENCY, &attempt)
            .await?;
    }
}

/// How many notices wait in `table`, which the first one kept creates.
pub async fn waiting(db: &Db, table: &'static str) -> Result<usize> {
    db.run(move |conn| {
        if !local_table_exists(conn, table)? {
            return Ok(0);
        }
        let count = format!("SELECT COUNT(*) FROM {table}");
        let count: i64 = conn.query_row(&count, [], |row| row.get(0))?;
        Ok(count as usize)
    })
    .await
}

/// Run `pass` every `interval`, for the life of the process. One that fails
/// on a store fault is logged, and the next tries again.
pub fn spawn_passes<F>(interval: Duration, pass: impl Fn(DateTime<Utc>) -> F + Send + 'static)
where
    F: Future<Output = Result<()>> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            if let Err(error) = pass(Utc::now()).await {
                tracing::warn!(%error, "space notice pass failed");
            }
        }
    });
}

/// Whether a status is worth retrying: a timeout, too early, too many
/// requests, or a server error other than a method not implemented.
pub fn is_transient(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500 | 502..=599)
}

/// One attempt at a write notice: the 0016 beta's `notifyRepoUpdate`, then the
/// alpha's `notifyWrite` when the host refuses that. One that does not serve
/// the beta's answers 400, 401, 404 or 501, depending on what it runs. When it
/// takes neither, its answer to the first stands. `post` sends one method (by NSID) and answers the status, or a network
/// error.
pub async fn send_write_notice<P, Fut>(mut post: P) -> Result<u16, String>
where
    P: FnMut(&'static str) -> Fut,
    Fut: Future<Output = Result<u16, String>>,
{
    let settles = |status: u16| (200..300).contains(&status) || is_transient(status);
    let status = post(NOTIFY_REPO_UPDATE).await?;
    if settles(status) {
        return Ok(status);
    }
    let of_alpha = post(NOTIFY_WRITE).await?;
    Ok(if settles(of_alpha) { of_alpha } else { status })
}

/// The 0016 beta's write notice.
pub const NOTIFY_REPO_UPDATE: &str = "com.atproto.space.notifyRepoUpdate";
/// The alpha's, for a space host that does not serve the beta's.
pub const NOTIFY_WRITE: &str = "com.atproto.space.notifyWrite";

/// Send `notice` to the space host at `endpoint`: issued by the writer, and
/// addressed to `aud`. Answers the status, or why there was no answer.
pub async fn post_write_notice(
    keypair: &Keypair,
    notice: &WriteNotice,
    aud: &str,
    endpoint: &str,
) -> Result<u16, String> {
    send_write_notice(|nsid| {
        // The beta's notice names the space at:space/; the alpha's the way
        // alpha hosts read it.
        let space = if nsid == NOTIFY_REPO_UPDATE {
            notice.space.space_ref()
        } else {
            notice.space.uri()
        };
        let body = syncer_notice_body(&NotifyWriteInput {
            space,
            repo: notice.repo.clone(),
            rev: notice.repo_rev.clone(),
            data: notice.data.clone(),
            ..Default::default()
        });
        let token = mint_space_service_token(keypair, &notice.repo, aud, nsid);
        async move {
            let token = token.map_err(|error| error.to_string())?;
            post(endpoint, nsid, Some(token), &body).await
        }
    })
    .await
}

/// Call the method `nsid` of the server at `endpoint` with `body`. Answers the
/// status, or why there was no answer.
pub async fn post(
    endpoint: &str,
    nsid: &str,
    token: Option<String>,
    body: &impl Serialize,
) -> Result<u16, String> {
    let client = crate::outbound::client();
    let url = format!("{}/xrpc/{nsid}", endpoint.trim_end_matches('/'));
    let url = client.checked(&url).map_err(|error| error.to_string())?;
    let mut request = client.transport().post(url).timeout(TIMEOUT).json(body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request
        .send()
        .await
        .map(|response| response.status().as_u16())
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::task::yield_now;

    const HOST: &str = "https://host.test";

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).unwrap()
    }

    /// Ask `HOST` at `now`: it answers, or it does not.
    async fn ask(resting: &Resting, now: i64, answers: bool) -> Result<(), &'static str> {
        let answer = answers.then_some(()).ok_or_else(|| "timed out".to_string());
        let asked = resting.ask(HOST, at(now), async { answer }).await;
        asked.map_err(|undelivered| undelivered.label())
    }

    #[tokio::test]
    async fn a_server_is_left_alone_longer_each_time_it_does_not_answer() {
        let resting = Resting::default();
        let mut now = 0;
        for rest in [5, 10, 20, 40, 80, 160, 320, 600, 600] {
            assert_eq!(ask(&resting, now, false).await, Err("unanswered"));
            assert_eq!(resting.at(at(now + rest - 1)), [HOST]);
            assert_eq!(
                ask(&resting, now + rest - 1, true).await,
                Err("resting"),
                "asked again before {rest} seconds had passed"
            );
            now += rest;
            assert!(resting.at(at(now)).is_empty(), "still resting at {rest}");
        }
        // Once it answers, it starts over.
        assert_eq!(ask(&resting, now, true).await, Ok(()));
        assert_eq!(ask(&resting, now, false).await, Err("unanswered"));
        assert!(resting.at(at(now + 5)).is_empty());
    }

    #[tokio::test]
    async fn a_server_heard_from_is_asked_again_at_once() {
        let resting = Resting::default();
        assert_eq!(ask(&resting, 0, false).await, Err("unanswered"));
        assert_eq!(ask(&resting, 1, true).await, Err("resting"));
        resting.wake(HOST);
        assert_eq!(ask(&resting, 1, true).await, Ok(()));
    }

    #[tokio::test]
    async fn requests_that_fail_at_the_same_time_count_once() {
        let resting = Resting::default();
        let request = || async {
            let failure = async {
                tokio::task::yield_now().await;
                Err::<(), _>("timed out".to_string())
            };
            resting.ask(HOST, at(0), failure).await.unwrap_err().label()
        };
        assert_eq!(
            tokio::join!(request(), request()),
            ("unanswered", "unanswered")
        );
        assert!(resting.at(at(5)).is_empty());
    }

    #[tokio::test]
    async fn a_server_no_notice_waits_on_any_more_is_forgotten() {
        let resting = Resting::default();
        assert_eq!(ask(&resting, 0, false).await, Err("unanswered"));
        resting.forget_old(at(5 + 599));
        assert_eq!(resting.rests().len(), 1);
        resting.forget_old(at(5 + 600));
        assert!(resting.rests().is_empty());
    }

    #[test]
    fn a_busy_or_absent_server_has_not_answered() {
        let answered = |status| answer(status).is_ok();
        assert!([200, 400, 404, 408, 500].into_iter().all(answered));
        assert!(![429, 502, 503, 504].into_iter().any(answered));
    }

    /// A [`BestEffort`], and requests that count themselves as they start and
    /// answer once the gate opens.
    struct Gated {
        sender: BestEffort,
        started: Arc<AtomicUsize>,
        gate: Arc<Semaphore>,
    }

    impl Gated {
        fn new() -> Self {
            Gated {
                sender: BestEffort::new(Arc::default()),
                started: Arc::default(),
                gate: Arc::new(Semaphore::new(0)),
            }
        }

        fn send(&self, account: &str, count: usize) {
            let requests = (0..count)
                .map(|n| {
                    let (started, gate) = (self.started.clone(), self.gate.clone());
                    (format!("https://{n}.test"), async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        gate.acquire().await.unwrap().forget();
                        Ok(200)
                    })
                })
                .collect();
            self.sender.send(account, requests);
        }

        /// Let `count` requests answer.
        fn answer(&self, count: usize) {
            self.gate.add_permits(count);
        }

        /// How many requests have started, once every task has gone as far as
        /// it can.
        async fn started(&self) -> usize {
            let mut started = self.started.load(Ordering::SeqCst);
            loop {
                for _ in 0..100 {
                    yield_now().await;
                }
                let now = self.started.load(Ordering::SeqCst);
                if now == started {
                    return now;
                }
                started = now;
            }
        }
    }

    #[tokio::test]
    async fn an_account_with_too_many_notices_under_way_sends_no_more() {
        let gated = Gated::new();
        gated.send("did:plc:busy", MAX_UNDER_WAY);
        assert_eq!(gated.started().await, CONCURRENCY);
        gated.send("did:plc:busy", 1);
        assert_eq!(gated.started().await, CONCURRENCY);
        // Another account's are sent.
        gated.send("did:plc:other", 1);
        assert_eq!(gated.started().await, CONCURRENCY + 1);

        gated.answer(MAX_UNDER_WAY + 1);
        assert_eq!(gated.started().await, MAX_UNDER_WAY + 1);
        assert!(gated.sender.under_way().is_empty());
        gated.send("did:plc:busy", 1);
        assert_eq!(gated.started().await, MAX_UNDER_WAY + 2);
    }

    #[tokio::test]
    async fn the_notices_of_every_account_share_the_slots() {
        let gated = Gated::new();
        for n in 0..=MAX_SENDS {
            gated.send(&format!("did:plc:{n}"), 1);
        }
        assert_eq!(gated.started().await, MAX_SENDS);
        gated.answer(1);
        assert_eq!(gated.started().await, MAX_SENDS + 1);
    }

    #[tokio::test]
    async fn one_account_keeps_count_of_what_is_still_under_way() {
        let gated = Gated::new();
        gated.send("did:plc:busy", 2);
        assert_eq!(gated.started().await, 2);
        gated.send("did:plc:busy", 3);
        assert_eq!(gated.started().await, 5);
        // The first two answer, being the first to wait.
        gated.answer(2);
        gated.started().await;
        assert_eq!(gated.sender.under_way().get("did:plc:busy"), Some(&3));
    }

    #[test]
    fn transient_statuses_are_timeouts_rate_limits_and_server_errors() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            assert!(is_transient(status), "{status}");
        }
        for status in [200, 400, 401, 403, 404, 409, 413, 501] {
            assert!(!is_transient(status), "{status}");
        }
    }

    #[tokio::test]
    async fn the_beta_notice_falls_back_to_notify_write_where_it_is_refused() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let post = |answers: &[(&'static str, u16)]| {
            let answers = answers.to_vec();
            let sent = sent.clone();
            move |nsid: &'static str| {
                sent.lock().unwrap().push(nsid);
                let status = answers.iter().find(|(n, _)| *n == nsid).map(|(_, s)| *s);
                std::future::ready(status.ok_or_else(|| "no answer".to_string()))
            }
        };
        // A beta host takes notifyRepoUpdate.
        assert_eq!(
            send_write_notice(post(&[("com.atproto.space.notifyRepoUpdate", 200)])).await,
            Ok(200)
        );
        assert_eq!(
            *sent.lock().unwrap(),
            vec!["com.atproto.space.notifyRepoUpdate"]
        );
        // An alpha host does not serve it, and takes notifyWrite.
        sent.lock().unwrap().clear();
        assert_eq!(
            send_write_notice(post(&[
                ("com.atproto.space.notifyRepoUpdate", 404),
                ("com.atproto.space.notifyWrite", 200),
            ]))
            .await,
            Ok(200)
        );
        assert_eq!(
            *sent.lock().unwrap(),
            vec![
                "com.atproto.space.notifyRepoUpdate",
                "com.atproto.space.notifyWrite"
            ]
        );
        // rsky before 1.16 answers as its proxy does, without an account.
        for refusal in [400, 401, 501] {
            let answers = [
                ("com.atproto.space.notifyRepoUpdate", refusal),
                ("com.atproto.space.notifyWrite", 200),
            ];
            assert_eq!(send_write_notice(post(&answers)).await, Ok(200));
        }
        // A host that takes neither is taken at its first word.
        let answers = [
            ("com.atproto.space.notifyRepoUpdate", 403),
            ("com.atproto.space.notifyWrite", 404),
        ];
        assert_eq!(send_write_notice(post(&answers)).await, Ok(403));
        // Any other answer to notifyRepoUpdate is the answer.
        sent.lock().unwrap().clear();
        assert_eq!(
            send_write_notice(post(&[("com.atproto.space.notifyRepoUpdate", 503)])).await,
            Ok(503)
        );
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_resting_server_is_not_sent_a_best_effort_notice() {
        let sender = BestEffort::new(Arc::default());
        let asked = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let asked = asked.clone();
            let request = async move {
                asked.fetch_add(1, Ordering::SeqCst);
                Err("timed out".to_string())
            };
            sender.send("did:example:alice", vec![(HOST.to_string(), request)]);
            sender.sent().await;
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_pass_that_fails_is_followed_by_the_next() {
        let (made, mut passes) = tokio::sync::mpsc::unbounded_channel();
        spawn_passes(Duration::from_millis(1), move |_| {
            let _ = made.send(());
            async { anyhow::bail!("store fault") }
        });
        for _ in 0..2 {
            passes.recv().await.unwrap();
        }
    }
}
