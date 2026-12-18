//! The account and identity events of a relay. There the host of an account
//! says when it is deactivated, taken down, deleted or active again, and when
//! its DID document has changed, as for public repos.

use crate::client::xrpc_url;
use crate::error::DaemonError;
use crate::host::accounts::state_of;
use crate::host::Host;
use crate::store::sqlite::db_err;
use futures_util::StreamExt;
use rsky_lexicon::com::atproto::sync::{SubscribeReposAccount, SubscribeReposIdentity};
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
/// A relay that sends nothing for this long is taken to be gone.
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

/// What a frame of a relay holds, as far as it is of use here.
#[derive(Debug)]
pub enum Heard {
    Account(SubscribeReposAccount),
    /// The DID whose document has changed.
    Identity(String),
    /// The relay no longer has what follows the cursor, and goes on from the
    /// oldest that it has.
    Behind,
    /// The relay sends no more on this connection.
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

pub fn read_frame(frame: &[u8]) -> Result<Heard, DaemonError> {
    let mut reader = Cursor::new(frame);
    let header: Header = ciborium::de::from_reader(&mut reader).map_err(unreadable)?;
    if header.op == -1 {
        let refusal: serde_json::Value =
            serde_ipld_dagcbor::from_reader(&mut reader).unwrap_or_default();
        return Ok(Heard::Refused(refusal));
    }
    Ok(match header.t.as_deref() {
        Some(ACCOUNT) => {
            Heard::Account(serde_ipld_dagcbor::from_reader(&mut reader).map_err(unreadable)?)
        }
        Some(IDENTITY) => {
            let identity: SubscribeReposIdentity =
                serde_ipld_dagcbor::from_reader(&mut reader).map_err(unreadable)?;
            Heard::Identity(identity.did)
        }
        Some(INFO) => {
            let info: Info = serde_ipld_dagcbor::from_reader(&mut reader).map_err(unreadable)?;
            if info.name == OUTDATED_CURSOR {
                Heard::Behind
            } else {
                Heard::Other
            }
        }
        _ => Heard::Other,
    })
}

/// Where the number of the last event heard from `relay` is kept.
fn cursor_key(relay: &Url) -> String {
    format!("relay:{relay}")
}

impl Host {
    /// Note what a relay says of an account, for its host to be asked. Returns
    /// whether records or spaces of the account are held.
    pub async fn hear(
        &self,
        relay: &Url,
        account: SubscribeReposAccount,
    ) -> Result<bool, DaemonError> {
        let said = state_of(account.active, &account.status);
        let (key, did, seq) = (cursor_key(relay), account.did, account.seq);
        let is_held = self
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
        self.metrics.relay_account(is_held, seq);
        if is_held {
            self.doubted.notify_one();
        }
        Ok(is_held)
    }

    /// Have the host of every account asked, as what a relay said of some may
    /// not have been heard.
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

    /// Hear a relay until it closes the connection, from where it was last
    /// heard.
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
        self.metrics.relay_connected(true);
        if cursor.is_none() {
            self.ask_all(relay, "there is no place to go on from")
                .await?;
        }
        loop {
            let message = match tokio::time::timeout(silence, socket.next()).await {
                Ok(Some(message)) => message.map_err(unheard)?,
                Ok(None) => return Ok(()),
                Err(_) => return Err(unheard("nothing was sent for too long")),
            };
            let Message::Binary(frame) = message else {
                continue;
            };
            match read_frame(&frame) {
                Ok(Heard::Account(account)) => drop(self.hear(relay, account).await?),
                Ok(Heard::Identity(did)) => {
                    self.resolver.forget(&did).await?;
                    self.metrics.relay_identity();
                }
                Ok(Heard::Behind) => self.ask_all(relay, "its cursor is outdated").await?,
                Ok(Heard::Other) => {}
                Ok(Heard::Refused(refusal)) => {
                    // A cursor ahead of the relay is of no use the next time.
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
                Err(error) => tracing::warn!(%relay, %error, "skipped a frame"),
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
            self.metrics.relay_connected(false);
            tokio::select! {
                () = stop.cancelled() => {}
                () = tokio::time::sleep(RECONNECT_WAIT) => {}
            }
        }
    }
}
