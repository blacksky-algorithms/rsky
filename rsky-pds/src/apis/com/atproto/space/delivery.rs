//! How the notices of what happens in a space are delivered, to the space's
//! host (`write_notices`) and to its syncers (`syncer_notices`): retried on
//! "network failures and transient HTTP statuses with exponential backoff",
//! but not "on permanent HTTP errors" (0016 beta, §Write notifications).
//!
//! The policy is kept apart from HTTP: each attempt answers the status, or
//! the network error, so it is tested without a network.

use crate::actor_store::local_table_exists;
use crate::db::sqlite::Db;
use crate::space_auth::mint_space_service_token;
use crate::write_notices::WriteNotice;
use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::stream::{self, TryStreamExt};
use rsky_lexicon::com::atproto::space::NotifyWriteInput;
use secp256k1::Keypair;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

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
        if self.at(now).contains(&server) {
            return Err(Undelivered::Resting { server });
        }
        match request.await {
            Ok(answer) => {
                self.rests().remove(&server);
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

/// How a delivery ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// A 2xx answer.
    Delivered,
    /// An answer not worth retrying: the status.
    Refused(u16),
    /// Transient failures until the attempts ran out.
    GaveUp,
}

/// Exponential backoff: `first`, then doubling, for at most `attempts` tries.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub first: Duration,
    pub max_delay: Duration,
    pub attempts: u32,
}

/// Whether a status is worth retrying: a timeout, too early, too many
/// requests, or a server error.
pub fn is_transient(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..=599).contains(&status)
}

/// Make attempts until one is delivered or refused, or the attempts run out.
/// `attempt` is given the attempt's number from 0 and answers the status, or
/// a network error.
pub async fn with_retries<F, Fut>(backoff: &Backoff, mut attempt: F) -> Delivery
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<u16, String>>,
{
    let mut delay = backoff.first;
    for n in 0..backoff.attempts {
        match attempt(n).await {
            Ok(status) if (200..300).contains(&status) => return Delivery::Delivered,
            Ok(status) if !is_transient(status) => return Delivery::Refused(status),
            Ok(_) | Err(_) => {}
        }
        if n + 1 < backoff.attempts {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(backoff.max_delay);
        }
    }
    Delivery::GaveUp
}

/// One attempt at a write notice: the 0016 beta's `notifyRepoUpdate`, then the
/// alpha's `notifyWrite` when the host answers 404, as it does not serve it.
/// `post` sends one method (by NSID) and answers the status, or a network
/// error.
pub async fn send_write_notice<P, Fut>(mut post: P) -> Result<u16, String>
where
    P: FnMut(&'static str) -> Fut,
    Fut: Future<Output = Result<u16, String>>,
{
    match post(NOTIFY_REPO_UPDATE).await? {
        404 => post(NOTIFY_WRITE).await,
        status => Ok(status),
    }
}

/// The 0016 beta's write notice.
pub const NOTIFY_REPO_UPDATE: &str = "com.atproto.space.notifyRepoUpdate";
/// The alpha's, for a space host that does not serve the beta's.
pub const NOTIFY_WRITE: &str = "com.atproto.space.notifyWrite";

/// The production backoff: from a second, doubling to five minutes between
/// tries, twelve tries in all (about half an hour).
pub const WRITE_NOTICE_BACKOFF: Backoff = Backoff {
    first: Duration::from_secs(1),
    max_delay: Duration::from_secs(300),
    attempts: 12,
};

/// Send `notice` to the space host, or the subscriber, at `endpoint`: issued
/// by the writer, and addressed to `aud`. Answers the status, or why there was
/// no answer.
pub async fn post_write_notice(
    keypair: &Keypair,
    notice: &WriteNotice,
    aud: &str,
    endpoint: &str,
) -> Result<u16, String> {
    let client = crate::outbound::client();
    send_write_notice(|nsid| {
        // The beta's notice names the space at:space/; the alpha's the way
        // alpha hosts read it.
        let space = if nsid == NOTIFY_REPO_UPDATE {
            notice.space.space_ref()
        } else {
            notice.space.uri()
        };
        let body = serde_json::to_value(NotifyWriteInput {
            space,
            repo: notice.repo.clone(),
            rev: notice.repo_rev.clone(),
            data: notice.data.clone(),
            ..Default::default()
        })
        .expect("NotifyWriteInput serializes");
        let token = mint_space_service_token(keypair, &notice.repo, aud, nsid);
        let url = format!("{}/xrpc/{nsid}", endpoint.trim_end_matches('/'));
        async move {
            let token = token.map_err(|error| error.to_string())?;
            let url = client.checked(&url).map_err(|error| error.to_string())?;
            client
                .transport()
                .post(url)
                .timeout(Duration::from_secs(10))
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .map(|response| response.status().as_u16())
                .map_err(|error| error.to_string())
        }
    })
    .await
}

/// [`post_write_notice`], retried as [`with_retries`] does, in a task of its
/// own: retries can take half an hour, and must not hold a slot in the
/// background queue. Not kept across a restart.
pub fn spawn_write_notice(keypair: Keypair, notice: WriteNotice, aud: String, endpoint: String) {
    tokio::spawn(async move {
        let outcome = with_retries(&WRITE_NOTICE_BACKOFF, |_| {
            post_write_notice(&keypair, &notice, &aud, &endpoint)
        })
        .await;
        match outcome {
            Delivery::Delivered => tracing::debug!(%endpoint, "write notice delivered"),
            other => tracing::warn!(%endpoint, ?other, "write notice not delivered"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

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

    const FAST: Backoff = Backoff {
        first: Duration::from_millis(1),
        max_delay: Duration::from_millis(4),
        attempts: 5,
    };

    /// Attempts that answer `answers` in turn, recording how many were made.
    fn scripted(
        answers: Vec<Result<u16, String>>,
    ) -> (
        Arc<Mutex<u32>>,
        impl FnMut(u32) -> std::future::Ready<Result<u16, String>>,
    ) {
        let made = Arc::new(Mutex::new(0));
        let counter = made.clone();
        let attempt = move |n: u32| {
            *counter.lock().unwrap() += 1;
            std::future::ready(answers.get(n as usize).cloned().unwrap_or(Ok(503)))
        };
        (made, attempt)
    }

    #[test]
    fn transient_statuses_are_timeouts_rate_limits_and_server_errors() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            assert!(is_transient(status), "{status}");
        }
        for status in [200, 400, 401, 403, 404, 409, 413] {
            assert!(!is_transient(status), "{status}");
        }
    }

    #[tokio::test]
    async fn network_errors_and_transient_statuses_are_retried() {
        let (made, attempt) = scripted(vec![Err("refused".into()), Ok(503), Ok(429), Ok(200)]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::Delivered);
        assert_eq!(*made.lock().unwrap(), 4);
    }

    #[tokio::test]
    async fn a_permanent_status_stops_at_once() {
        let (made, attempt) = scripted(vec![Ok(400), Ok(200)]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::Refused(400));
        assert_eq!(*made.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn transient_failures_give_up_after_the_attempts() {
        let (made, attempt) = scripted(vec![]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::GaveUp);
        assert_eq!(*made.lock().unwrap(), FAST.attempts);
    }

    #[tokio::test]
    async fn the_beta_notice_falls_back_to_notify_write_on_404() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let post = |answers: &'static [(&'static str, u16)]| {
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
        // Any other answer to notifyRepoUpdate is the answer.
        sent.lock().unwrap().clear();
        assert_eq!(
            send_write_notice(post(&[("com.atproto.space.notifyRepoUpdate", 503)])).await,
            Ok(503)
        );
        assert_eq!(sent.lock().unwrap().len(), 1);
    }
}
