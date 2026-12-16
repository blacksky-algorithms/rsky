//! Sending a destination what its outbox holds.

use crate::error::DaemonError;
use crate::host::identity::ServiceIdentity;
use crate::host::outbox::{self, Batch, Op, Projector, DAY_SECS, HOUR_SECS};
use crate::host::Host;
use serde_json::json;
use std::sync::{Mutex, PoisonError};

pub const PROJECT_RECORDS: &str = "community.blacksky.space.projectRecords";
const FIRST_PAUSE_SECS: i64 = 5;
const LONGEST_PAUSE_SECS: i64 = 300;
/// Refusals in a row that are put down to the destination, not to what it
/// was sent.
const REFUSALS_BEFORE_PAUSE: u32 = 3;

pub struct Destination {
    pub projector: Projector,
    pub url: String,
    pub audience: String,
    pace: Mutex<Pace>,
}

/// How much to send at once and when. A request that is refused is halved
/// until one operation is left, which is then known to be the one at fault.
#[derive(Debug, Clone, Copy)]
struct Pace {
    limit: usize,
    failures: u32,
    paused_until: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Delivered,
    /// The destination can take nothing for now.
    Unavailable,
    /// It does not know the space as active, or us as its syncer.
    SpaceRefused,
    /// It does not admit an author to the space.
    AuthorRefused,
    Refused {
        longest_wait: i64,
    },
}

fn answer(status: u16, body: &str) -> Answer {
    match status {
        200..=299 => Answer::Delivered,
        _ if body.contains("author is not admitted to this space") => Answer::AuthorRefused,
        _ if body.contains("unknown or inactive space")
            || body.contains("issuer is not authorized for this space") =>
        {
            Answer::SpaceRefused
        }
        401 | 408 | 425 | 429 | 502..=504 => Answer::Unavailable,
        500..=599 => Answer::Refused {
            longest_wait: HOUR_SECS,
        },
        _ => Answer::Refused {
            longest_wait: DAY_SECS,
        },
    }
}

impl Destination {
    #[must_use]
    pub fn new(projector: Projector, url: &str, audience: &str) -> Self {
        Self {
            projector,
            url: format!("{}/xrpc/{PROJECT_RECORDS}", url.trim_end_matches('/')),
            audience: audience.to_string(),
            pace: Mutex::new(Pace {
                limit: projector.limits().0,
                failures: 0,
                paused_until: 0,
            }),
        }
    }

    fn pace(&self) -> Pace {
        *self.pace.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_pace(&self, change: impl FnOnce(&mut Pace)) {
        change(&mut self.pace.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn pause(&self, now: i64) {
        self.set_pace(|pace| {
            let wait = FIRST_PAUSE_SECS << pace.failures.min(20);
            pace.failures += 1;
            pace.paused_until = now + wait.min(LONGEST_PAUSE_SECS);
        });
    }

    async fn send(
        &self,
        http: &reqwest::Client,
        identity: &ServiceIdentity,
        now: i64,
        batch: &Batch,
    ) -> (Answer, String) {
        let ops: Vec<_> = batch.ops.iter().map(|op| &op.body).collect();
        let sent = http
            .post(&self.url)
            .bearer_auth(identity.mint(&self.audience, PROJECT_RECORDS, now))
            .json(&json!({ "ops": ops }))
            .send()
            .await;
        match sent {
            Ok(response) => {
                let status = response.status().as_u16();
                let body = response.text().await.unwrap_or_default();
                let said = format!("{status} {}", body.chars().take(300).collect::<String>());
                (answer(status, &body), said)
            }
            Err(error) => (Answer::Unavailable, error.without_url().to_string()),
        }
    }
}

impl Host {
    /// Send `to` one request, if there is something to send. False when there
    /// is nothing more it can be sent now.
    pub async fn deliver(&self, to: &Destination) -> Result<bool, DaemonError> {
        let now = self.now();
        let pace = to.pace();
        if now < pace.paused_until || !self.is_ready() {
            return Ok(false);
        }
        let projector = to.projector;
        let Some(batch) = self
            .db
            .write(move |tx| outbox::claim(tx, projector, now, pace.limit))
            .await?
        else {
            return Ok(false);
        };
        let [first, rest @ ..] = batch.ops.as_slice() else {
            return Ok(true);
        };
        let (answer, said) = to.send(&self.http, &self.identity, now, &batch).await;
        self.metrics
            .sent(projector, answer == Answer::Delivered, batch.ops.len());
        if answer != Answer::Delivered {
            let (ops, space) = (batch.ops.len(), batch.space_id);
            tracing::warn!(destination = projector.name(), space, ops, said, "refused");
        }
        match answer {
            Answer::Delivered => {
                to.set_pace(|pace| {
                    pace.limit = (pace.limit * 2).min(projector.limits().0);
                    pace.failures = 0;
                });
                self.db
                    .write(move |tx| outbox::delivered(tx, projector, &batch))
                    .await?;
            }
            Answer::Unavailable => to.pause(now),
            Answer::SpaceRefused => {
                self.rediscover.notify_one();
                let (space, until) = (batch.space_id, now + self.config.sweep_interval_secs);
                self.db
                    .write(move |tx| {
                        outbox::hold_all(tx, projector, space, None, "space refused", until)
                    })
                    .await?;
            }
            Answer::AuthorRefused | Answer::Refused { .. } if !rest.is_empty() => {
                to.set_pace(|pace| pace.limit = batch.ops.len() / 2);
            }
            Answer::AuthorRefused => {
                let (space, op) = (batch.space_id, first.clone());
                self.db
                    .write(move |tx| hold_author(tx, projector, space, &op, now))
                    .await?;
            }
            Answer::Refused { longest_wait } => {
                let op = first.clone();
                self.db
                    .write(move |tx| outbox::hold(tx, projector, &op, "refused", now, longest_wait))
                    .await?;
                if pace.failures + 1 >= REFUSALS_BEFORE_PAUSE {
                    to.pause(now);
                } else {
                    to.set_pace(|pace| pace.failures += 1);
                }
            }
        }
        Ok(true)
    }
}

/// Everything of an author who is not admitted would be refused alike.
fn hold_author(
    tx: &rusqlite::Transaction<'_>,
    projector: Projector,
    space_id: i64,
    op: &Op,
    now: i64,
) -> Result<(), DaemonError> {
    const REASON: &str = "author refused";
    let until = outbox::hold(tx, projector, op, REASON, now, HOUR_SECS)?;
    let author = op.body["author"].as_str();
    outbox::hold_all(tx, projector, space_id, author, REASON, until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_put_down_to_what_caused_it() {
        let hour = Answer::Refused {
            longest_wait: HOUR_SECS,
        };
        let day = Answer::Refused {
            longest_wait: DAY_SECS,
        };
        for (status, body, expected) in [
            (200, "", Answer::Delivered),
            (
                403,
                "author is not admitted to this space",
                Answer::AuthorRefused,
            ),
            (
                401,
                "author is not admitted to this space",
                Answer::AuthorRefused,
            ),
            (400, "unknown or inactive space", Answer::SpaceRefused),
            (
                403,
                "issuer is not authorized for this space",
                Answer::SpaceRefused,
            ),
            (401, "untrusted projection issuer", Answer::Unavailable),
            (429, "", Answer::Unavailable),
            (503, "", Answer::Unavailable),
            (500, "", hour),
            (413, "", day),
        ] {
            assert_eq!(answer(status, body), expected, "{status} {body}");
        }
    }
}
