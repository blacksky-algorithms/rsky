//! Reads account and identity events from a relay. An account's PDS announces
//! there when the account is deactivated, taken down, deleted or active
//! again, and when its DID document changes, as it does for public repos.

use crate::client::xrpc_url;
use crate::error::DaemonError;
use crate::host::accounts::state_of;
use crate::host::Host;
use crate::store::sqlite::db_err;
use futures_util::StreamExt;
use rsky_lexicon::com::atproto::sync::SubscribeReposIdentity;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use url::Url;

const SUBSCRIBE_REPOS: &str = "com.atproto.sync.subscribeRepos";
const ACCOUNT: &str = "#account";
const IDENTITY: &str = "#identity";
const INFO: &str = "#info";
const OUTDATED_CURSOR: &str = "OutdatedCursor";
const FUTURE_CURSOR: &str = "FutureCursor";
const RECONNECT_WAIT: Duration = Duration::from_secs(5);
/// The relay cursor is saved at least once per this many events.
pub const PLACE_EVERY: u32 = 1000;
/// A relay that sends nothing for this long is treated as disconnected.
pub const SILENCE: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
struct Header {
    op: i8,
    t: Option<String>,
}

#[derive(Deserialize)]
struct Info {
    name: String,
}

#[derive(Deserialize)]
struct Numbered {
    seq: i64,
}

/// An account event. An unknown status still means the account is inactive.
#[derive(Debug, Deserialize)]
pub struct Account {
    pub did: String,
    pub seq: i64,
    pub active: bool,
    pub status: Option<String>,
}

/// The part of a relay frame the daemon uses.
#[derive(Debug)]
pub enum Heard {
    Account(Account),
    /// An account event that could not be parsed, so its account is unknown.
    Unread,
    /// The DID whose document changed.
    Identity(String),
    /// The relay no longer has the events after the cursor and continues
    /// from its oldest event.
    Behind,
    /// The relay returned an error and ends the connection.
    Refused(serde_json::Value),
    Other,
}

fn unreadable(error: impl std::fmt::Display) -> DaemonError {
    DaemonError::Store(format!("unreadable frame of a relay: {error}"))
}

fn unheard(error: impl std::fmt::Display) -> DaemonError {
    DaemonError::UpstreamHttp {
        status: 0,
        error: "RelayUnheard".into(),
        message: error.to_string(),
    }
}

/// Parse a relay frame. Returns its content and its `seq`, if it has one.
pub fn read_frame(frame: &[u8]) -> Result<(Heard, Option<i64>), DaemonError> {
    let mut reader = Cursor::new(frame);
    let header: Header = ciborium::de::from_reader(&mut reader).map_err(unreadable)?;
    let read = usize::try_from(reader.position()).map_err(unreadable)?;
    let body = &frame[read..];
    if header.op == -1 {
        let refusal = serde_ipld_dagcbor::from_slice(body).unwrap_or_default();
        return Ok((Heard::Refused(refusal), None));
    }
    let seq = serde_ipld_dagcbor::from_slice(body).ok();
    let seq = seq.map(|event: Numbered| event.seq);
    let heard = match header.t.as_deref() {
        Some(ACCOUNT) => serde_ipld_dagcbor::from_slice(body).map_or(Heard::Unread, Heard::Account),
        Some(IDENTITY) => {
            let identity: SubscribeReposIdentity =
                serde_ipld_dagcbor::from_slice(body).map_err(unreadable)?;
            Heard::Identity(identity.did)
        }
        Some(INFO) => {
            let info: Info = serde_ipld_dagcbor::from_slice(body).map_err(unreadable)?;
            if info.name == OUTDATED_CURSOR {
                Heard::Behind
            } else {
                Heard::Other
            }
        }
        _ => Heard::Other,
    };
    Ok((heard, seq))
}

/// The `meta` key under which the cursor for `relay` is saved.
pub(crate) fn cursor_key(relay: &Url) -> String {
    format!("relay:{relay}")
}

impl Host {
    /// Store the status a relay gave for an account and mark its PDS to be
    /// asked. Returns whether the daemon holds records or spaces of it.
    pub async fn hear(&self, relay: &Url, account: Account) -> Result<bool, DaemonError> {
        let said = state_of(account.active, &account.status);
        let (key, did, seq) = (cursor_key(relay), account.did, account.seq);
        let is_held: bool = self
            .db
            .write(move |tx| {
                let held = tx
                    .execute(
                        "UPDATE accounts SET heard = ?2, ask_at = 0 WHERE did = ?1",
                        params![did, said],
                    )
                    .map_err(db_err)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, seq],
                )
                .map_err(db_err)?;
                if held > 0 {
                    tracing::info!(did, said, seq, "a relay told of an account");
                }
                Ok(held > 0)
            })
            .await?;
        self.metrics.relay_account(relay, is_held, seq);
        if is_held {
            self.doubted.notify_one();
        }
        Ok(is_held)
    }

    /// Handle an identity event: drop the cached DID document and mark the
    /// account's PDS to be asked, because the account may have moved.
    async fn hear_moved(&self, did: String) -> Result<(), DaemonError> {
        self.resolver.forget(&did).await?;
        self.metrics.relay_identity();
        // Most events are for accounts the daemon does not hold. Those need
        // no write.
        let known = did.clone();
        let held = "SELECT EXISTS (SELECT 1 FROM accounts WHERE did = ?1)";
        let is_held: bool = self
            .db
            .read(move |tx| {
                tx.query_row(held, [known], |row| row.get(0))
                    .map_err(db_err)
            })
            .await?;
        if !is_held {
            return Ok(());
        }
        let ask = "UPDATE accounts SET ask_at = 0 WHERE did = ?1";
        self.db
            .write(move |tx| tx.execute(ask, [did]).map_err(db_err))
            .await?;
        self.doubted.notify_one();
        Ok(())
    }

    /// Save the relay cursor, so the next connection resumes from it.
    async fn keep_place(&self, relay: &Url, seq: i64) -> Result<(), DaemonError> {
        let key = cursor_key(relay);
        self.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, seq],
                )
                .map_err(db_err)
            })
            .await?;
        self.metrics.relay_seq(relay, seq);
        Ok(())
    }

    /// Mark the PDS of every account to be asked, because the daemon may have
    /// missed relay events.
    async fn ask_all(&self, relay: &Url, reason: &str) -> Result<(), DaemonError> {
        let count = self
            .db
            .write(|tx| {
                tx.execute("UPDATE accounts SET ask_at = 0", [])
                    .map_err(db_err)
            })
            .await?;
        tracing::warn!(%relay, reason, count, "a relay was not heard throughout, so every account is asked about");
        self.metrics.relay_gap();
        self.doubted.notify_one();
        Ok(())
    }

    /// Read a relay from the saved cursor until the connection closes.
    pub async fn listen(&self, relay: &Url, silence: Duration) -> Result<(), DaemonError> {
        let key = cursor_key(relay);
        let known = key.clone();
        let cursor: Option<i64> = self
            .db
            .read(move |tx| {
                let cursor = "SELECT value FROM meta WHERE key = ?1";
                tx.query_row(cursor, [known], |row| row.get(0))
                    .optional()
                    .map_err(db_err)
            })
            .await?;
        let mut url = xrpc_url(relay, SUBSCRIBE_REPOS)?;
        let scheme = if matches!(url.scheme(), "http" | "ws") {
            "ws"
        } else {
            "wss"
        };
        url.set_scheme(scheme)
            .map_err(|()| unheard("not the address of a relay"))?;
        if let Some(cursor) = cursor {
            url.query_pairs_mut()
                .append_pair("cursor", &cursor.to_string());
        }
        let (mut socket, _) = tokio_tungstenite::connect_async(url.as_str())
            .await
            .map_err(unheard)?;
        tracing::info!(%relay, cursor, "hearing a relay");
        self.metrics.relay_connected(relay, true);
        if cursor.is_none() {
            self.ask_all(relay, "there is no place to go on from")
                .await?;
        }
        let (mut has_place, mut since) = (cursor.is_some(), 0);
        loop {
            let message = match tokio::time::timeout(silence, socket.next()).await {
                Ok(Some(message)) => message.map_err(unheard)?,
                Ok(None) => return Ok(()),
                Err(_) => return Err(unheard("nothing was sent for too long")),
            };
            let Message::Binary(frame) = message else {
                continue;
            };
            let (heard, seq) = match read_frame(&frame) {
                Ok(read) => read,
                Err(error) => {
                    tracing::warn!(%relay, %error, "skipped a frame");
                    continue;
                }
            };
            match heard {
                Heard::Account(account) => drop(self.hear(relay, account).await?),
                Heard::Identity(did) => self.hear_moved(did).await?,
                Heard::Behind => self.ask_all(relay, "its cursor is outdated").await?,
                Heard::Unread => {
                    self.ask_all(relay, "an account event could not be read")
                        .await?;
                }
                Heard::Other => {}
                Heard::Refused(refusal) => {
                    // A cursor ahead of the relay is useless, so it is dropped.
                    if refusal["error"] == FUTURE_CURSOR {
                        self.db
                            .write(move |tx| {
                                tx.execute("DELETE FROM meta WHERE key = ?1", [key])
                                    .map_err(db_err)
                            })
                            .await?;
                    }
                    return Err(unheard(refusal));
                }
            }
            // An account event is stored together with its cursor. For other
            // events the cursor is saved every `PLACE_EVERY` events, because
            // replaying them is harmless.
            let Some(seq) = seq else { continue };
            since += 1;
            if !has_place || since >= PLACE_EVERY {
                self.keep_place(relay, seq).await?;
                (has_place, since) = (true, 0);
            }
        }
    }

    pub(crate) async fn keep_hearing(self: Arc<Self>, relay: Url, stop: CancellationToken) {
        while !stop.is_cancelled() {
            tokio::select! {
                () = stop.cancelled() => {}
                heard = self.listen(&relay, SILENCE) => match heard {
                    Ok(()) => tracing::warn!(%relay, "a relay closed the connection"),
                    Err(error) => tracing::error!(%relay, %error, "could not hear a relay"),
                }
            }
            self.metrics.relay_connected(&relay, false);
            tokio::select! {
                () = stop.cancelled() => {}
                () = tokio::time::sleep(RECONNECT_WAIT) => {}
            }
        }
    }
}
