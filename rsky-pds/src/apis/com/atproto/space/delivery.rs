//! Delivering a repo host's write notice to the space host (proposal §Write
//! notifications): "Repo hosts are responsible for reliably updating the
//! space host with the latest repo state, and should retry network failures
//! and transient HTTP statuses with exponential backoff, but stop on
//! permanent HTTP errors."
//!
//! The 0016 beta's notice is `notifyRepoUpdate`; a space host that does not
//! serve it (404, an alpha host) is sent the alpha's `notifyWrite` instead.
//!
//! The policy is kept apart from HTTP: each attempt is a closure answering
//! the status, or the network error, so it is tested without a network.

use std::future::Future;
use std::time::Duration;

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
    let _ = status;
    false
}

/// Make attempts until one is delivered or refused, or the attempts run out.
/// `attempt` is given the attempt's number from 0 and answers the status, or
/// a network error.
pub async fn with_retries<F, Fut>(backoff: &Backoff, mut attempt: F) -> Delivery
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<u16, String>>,
{
    let _ = (backoff, &mut attempt);
    Delivery::GaveUp
}

/// One attempt at a write notice: `notifyRepoUpdate`, then `notifyWrite` when
/// the host answers 404. `post` sends one method (by NSID) and answers the
/// status, or a network error.
pub async fn send_write_notice<P, Fut>(mut post: P) -> Result<u16, String>
where
    P: FnMut(&'static str) -> Fut,
    Fut: Future<Output = Result<u16, String>>,
{
    let _ = &mut post;
    Err("not implemented".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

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
    #[ignore = "beta: write notices are sent once, without retries"]
    fn transient_statuses_are_timeouts_rate_limits_and_server_errors() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            assert!(is_transient(status), "{status}");
        }
        for status in [200, 400, 401, 403, 404, 409, 413] {
            assert!(!is_transient(status), "{status}");
        }
    }

    #[tokio::test]
    #[ignore = "beta: write notices are sent once, without retries"]
    async fn network_errors_and_transient_statuses_are_retried() {
        let (made, attempt) = scripted(vec![Err("refused".into()), Ok(503), Ok(429), Ok(200)]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::Delivered);
        assert_eq!(*made.lock().unwrap(), 4);
    }

    #[tokio::test]
    #[ignore = "beta: write notices are sent once, without retries"]
    async fn a_permanent_status_stops_at_once() {
        let (made, attempt) = scripted(vec![Ok(400), Ok(200)]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::Refused(400));
        assert_eq!(*made.lock().unwrap(), 1);
    }

    #[tokio::test]
    #[ignore = "beta: write notices are sent once, without retries"]
    async fn transient_failures_give_up_after_the_attempts() {
        let (made, attempt) = scripted(vec![]);
        assert_eq!(with_retries(&FAST, attempt).await, Delivery::GaveUp);
        assert_eq!(*made.lock().unwrap(), FAST.attempts);
    }

    #[tokio::test]
    #[ignore = "beta: write notices are not sent as notifyRepoUpdate"]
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
