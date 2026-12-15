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

use crate::space_auth::mint_space_service_token;
use crate::write_notices::WriteNotice;
use rsky_lexicon::com::atproto::space::NotifyWriteInput;
use secp256k1::Keypair;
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

/// One attempt at a write notice: `notifyRepoUpdate`, then `notifyWrite` when
/// the host answers 404. `post` sends one method (by NSID) and answers the
/// status, or a network error.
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
