use super::log::{self, Page};
use super::query::{Filter, Query};
use crate::error::DaemonError;
use crate::host::relay::cursor_key;
use crate::host::server::{failed, refuse, unauthorized};
use crate::host::{rows, Host};
use crate::store::sqlite::db_err;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rsky_identity::safe_fetch::NetworkPolicy;
use rsky_space::SpaceId;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::Url;

pub const SUBSCRIBE: &str = "network.bsky.jetstream.spaces.subscribeEvents";
pub const GET_STATUS: &str = "network.bsky.jetstream.spaces.getStatus";
const SUBPROTOCOL: &str = "xrpc.v1.json";
const PAGE: usize = 200;
const PING_EVERY: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INBOUND_BYTES: usize = 4096;

/// Whether an address is reachable only from a private network.
#[must_use]
pub fn is_private(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !NetworkPolicy::PUBLIC.permits(ip)
}

/// Wait until every subscription has closed, for at most `patience`.
async fn farewell(closed: &mut mpsc::Receiver<()>, patience: Duration) {
    let all_told = tokio::time::timeout(patience, closed.recv()).await;
    if all_told.is_err() {
        tracing::warn!("a subscriber did not close in time");
    }
}

/// The connection to a subscriber.
trait Socket {
    async fn recv(&mut self) -> Option<Result<Message, axum::Error>>;
    async fn send(&mut self, message: Message) -> Result<(), axum::Error>;
}

impl Socket for WebSocket {
    async fn recv(&mut self) -> Option<Result<Message, axum::Error>> {
        Self::recv(self).await
    }

    async fn send(&mut self, message: Message) -> Result<(), axum::Error> {
        Self::send(self, message).await
    }
}

#[derive(Clone)]
struct Serving {
    host: Arc<Host>,
    stop: CancellationToken,
    /// Each subscription holds a clone until it has closed.
    _open: mpsc::Sender<()>,
}

impl Host {
    /// Serve the stream until `stop`, then close every subscription.
    pub async fn serve_stream(
        self: Arc<Self>,
        listener: TcpListener,
        stop: CancellationToken,
    ) -> std::io::Result<()> {
        let (open, mut closed) = mpsc::channel(1);
        let serving = Serving {
            host: self,
            stop: stop.clone(),
            _open: open,
        };
        let router = Router::new()
            .route(&format!("/xrpc/{SUBSCRIBE}"), get(subscribe))
            .route(&format!("/xrpc/{GET_STATUS}"), get(status))
            .with_state(serving);
        axum::serve(listener, router)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await?;
        farewell(&mut closed, GOODBYE_TIMEOUT).await;
        Ok(())
    }

    async fn subscriber(&self, headers: &HeaderMap, method: &str) -> Option<String> {
        self.caller(headers, &self.config.stream_subscribers, method)
            .await
    }
}

async fn subscribe(
    State(serving): State<Serving>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Some(subscriber) = serving.host.subscriber(&headers, SUBSCRIBE).await else {
        return unauthorized();
    };
    let query = match Query::parse(raw.as_deref().unwrap_or_default()) {
        Ok(query) => query,
        Err(refused) => {
            return refuse(StatusCode::BAD_REQUEST, refused.error, &refused.message);
        }
    };
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    let cursor = query.cursor;
    let found = serving.host.db.read(move |tx| log::start(tx, cursor)).await;
    let (start, info) = match found {
        Ok(found) => found,
        Err(error) => return failed(&error),
    };
    tracing::info!(subscriber, cursor, start, "subscribed");
    upgrade
        .protocols([SUBPROTOCOL])
        .max_message_size(MAX_INBOUND_BYTES)
        .on_upgrade(move |socket| async move {
            let streams = serving.host.metrics.stream.clone();
            let gauge = streams.with_label_values(&["subscribers"]);
            gauge.inc();
            let mut feed = Feed {
                serving: &serving,
                socket,
                filter: query.filter,
                next: start,
            };
            let ended = feed.run(info).await;
            gauge.dec();
            tracing::info!(subscriber, next = feed.next, ended, "a subscription ended");
        })
}

struct Feed<'a, S> {
    serving: &'a Serving,
    socket: S,
    filter: Filter,
    next: i64,
}

impl<S: Socket> Feed<'_, S> {
    /// Send messages from `next` on, first the stored ones and then new ones
    /// as they are written, until either side ends the subscription. Returns
    /// the reason it ended.
    async fn run(&mut self, info: Option<String>) -> &'static str {
        let host = &self.serving.host;
        if let Some(info) = info {
            if !self.send(Message::Text(info)).await {
                return "could not write";
            }
        }
        loop {
            // Registered before the read, so a write that lands after the
            // page is read still wakes this loop.
            let written = host.written.notified();
            let from = self.next;
            let page = match host.db.read(move |tx| log::read(tx, from, PAGE)).await {
                Ok(page) => page,
                Err(error) => {
                    tracing::error!(%error, "could not read the stream");
                    self.close(close_code::ERROR, "could not read the stream")
                        .await;
                    return "could not read";
                }
            };
            let is_last = page.is_last;
            if !self.send_page(page).await {
                return "could not write";
            }
            let wait = async {
                if is_last {
                    tokio::select! {
                        () = written => false,
                        () = tokio::time::sleep(PING_EVERY) => true,
                    }
                } else {
                    false
                }
            };
            let is_idle = tokio::select! {
                biased;
                () = self.serving.stop.cancelled() => {
                    self.close(close_code::AWAY, "shutting down").await;
                    return "shutting down";
                }
                received = self.socket.recv() => match received {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => false,
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                        self.close(close_code::POLICY, "this stream takes no messages").await;
                        return "sent a message";
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return "closed by the subscriber",
                },
                is_idle = wait => is_idle,
            };
            if is_idle && !self.send(Message::Ping(Vec::new())).await {
                return "could not write";
            }
        }
    }

    async fn send_page(&mut self, page: Page) -> bool {
        let mut sent = 0;
        for message in &page.messages {
            if self.serving.stop.is_cancelled() {
                return true;
            }
            if self.filter.wants(message) {
                let frame = message.frame();
                if self.filter.fits(&frame) {
                    if !self.send(Message::Text(frame)).await {
                        return false;
                    }
                    sent += 1;
                }
            }
            self.next = message.seq + 1;
        }
        self.next = page.next;
        self.serving.host.metrics.streamed(sent);
        true
    }

    async fn send(&mut self, message: Message) -> bool {
        let sent = tokio::time::timeout(WRITE_TIMEOUT, self.socket.send(message)).await;
        matches!(sent, Ok(Ok(())))
    }

    async fn close(&mut self, code: u16, reason: &'static str) {
        let reason = reason.into();
        self.send(Message::Close(Some(CloseFrame { code, reason })))
            .await;
    }
}

const MAX_SOURCES: i64 = 1000;

/// Report what is synced and the id of the database it is synced to. A
/// cursor is only valid for the database it came from.
async fn status(
    State(serving): State<Serving>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    let host = &serving.host;
    if host.subscriber(&headers, GET_STATUS).await.is_none() {
        return unauthorized();
    }
    let (mut limit, mut after) = (100, String::new());
    for (name, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let parsed = match &*name {
            "limit" => value.parse().ok().map(|number| limit = number),
            "cursor" => SpaceId::parse(&value)
                .ok()
                .map(|space| after = space.space_ref()),
            _ => None,
        };
        if parsed.is_none() || !(1..=MAX_SOURCES).contains(&limit) {
            let message = format!("invalid parameter {name:?}");
            return refuse(StatusCode::BAD_REQUEST, "InvalidRequest", &message);
        }
    }
    let relays = host.config.relay_urls.iter();
    let relays: Vec<_> = relays
        .map(|relay| (relay.clone(), host.metrics.is_relay_connected(relay)))
        .collect();
    let described = move |tx: &rusqlite::Transaction<'_>| describe(tx, limit, &after, &relays);
    match host.db.read(described).await {
        Ok(status) => Json(status).into_response(),
        Err(error) => failed(&error),
    }
}

/// The status has one `account` entry, so it summarizes every relay:
/// connected if any relay is, with the cursor of the first connected one.
fn account(tx: &rusqlite::Transaction<'_>, relays: &[(Url, bool)]) -> Result<Value, DaemonError> {
    let heard = relays.iter().find(|(_, is_connected)| *is_connected);
    let of = heard.or(relays.first()).map(|(relay, _)| cursor_key(relay));
    let place = "SELECT value FROM meta WHERE key = ?1";
    let place: Option<i64> = tx
        .query_row(place, [of], |row| row.get(0))
        .optional()
        .map_err(db_err)?;
    let place = place.map(|seq| seq.to_string()).unwrap_or_default();
    let mut account = json!({
        "connected": heard.is_some(), "receivedCursor": place, "appliedCursor": place,
    });
    let unheard = relays.iter().filter(|(_, is_connected)| !is_connected);
    let unheard: Vec<&str> = unheard.map(|(relay, _)| relay.as_str()).collect();
    if !unheard.is_empty() {
        account["error"] = format!("not connected: {}", unheard.join(", ")).into();
    }
    Ok(account)
}

fn describe(
    tx: &rusqlite::Transaction<'_>,
    limit: i64,
    after: &str,
    relays: &[(Url, bool)],
) -> Result<Value, DaemonError> {
    let (known, completed): (i64, i64) = rows(
        tx,
        "SELECT COUNT(*), COUNT(last_synced_at) FROM spaces
         WHERE status = 'wanted' AND sources != 0 AND absent_since IS NULL",
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?
    .remove(0);
    let mut statement = tx
        .prepare(
            "SELECT space, status != 'wanted' OR last_synced_at IS NOT NULL,
             transient_failures + permanent_failures FROM spaces
             WHERE space > ?1 ORDER BY space LIMIT ?2",
        )
        .map_err(db_err)?;
    let sources: Vec<Value> = statement
        .query_map(params![after, limit], |row| {
            let (is_complete, failures): (bool, i64) = (row.get(1)?, row.get(2)?);
            let mut source = json!({ "space": row.get::<_, String>(0)?, "complete": is_complete });
            if failures > 0 {
                source["error"] = format!("{failures} failed syncs in a row").into();
            }
            Ok(source)
        })
        .and_then(Iterator::collect)
        .map_err(db_err)?;
    let mut status = json!({
        "archiveId": log::archive_id(tx)?,
        "phase": if completed < known { "catchup" } else { "steady" },
        "knownSpaces": known,
        "completedSpaces": completed,
        "account": account(tx, relays)?,
    });
    if sources.len() as i64 == limit {
        status["cursor"] = sources[sources.len() - 1]["space"].clone();
    }
    status["sources"] = sources.into();
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::config::HostConfig;
    use crate::host::db::Db;
    use crate::SystemClock;
    use clap::Parser;
    use std::future::Future;

    /// A subscriber that sends nothing and accepts `takes` messages, then
    /// refuses the next.
    struct Silent {
        takes: usize,
        took: Vec<Message>,
        /// Cancelled as soon as the first message is taken.
        stop: Option<CancellationToken>,
    }

    impl Socket for Silent {
        fn recv(&mut self) -> impl Future<Output = Option<Result<Message, axum::Error>>> {
            std::future::pending()
        }

        async fn send(&mut self, message: Message) -> Result<(), axum::Error> {
            if self.took.len() == self.takes {
                return Err(axum::Error::new(std::io::Error::other("gone")));
            }
            self.took.push(message);
            self.stop.take().iter().for_each(CancellationToken::cancel);
            Ok(())
        }
    }

    /// Run a subscription over a stream of two messages. Returns why it
    /// ended, the sequence number it would resume from, and what was taken.
    async fn fed(
        takes: usize,
        info: Option<&str>,
        stops: bool,
    ) -> (&'static str, i64, Vec<Message>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.sqlite");
        let held =
            "INSERT INTO spaces (id, space) VALUES (7, 'at:space/did:plc:a/com.example.group/one');
            INSERT INTO records (space_id, repo, collection, rkey, cid, cbor)
            VALUES (7, 'did:plc:a', 'a.b.c', '1', 'cid', x'a0'),
            (7, 'did:plc:a', 'a.b.c', '2', 'cid', x'a0');";
        let db = Db::open(&path).unwrap();
        db.write(move |tx| tx.execute_batch(held).map_err(db_err))
            .await
            .unwrap();
        let key = hex::encode([7u8; 32]);
        let mut arguments = vec!["rsky-daemon", "--service-did", "did:web:daemon.test"];
        arguments.extend(["--signing-key", &key, "--db-path", path.to_str().unwrap()]);
        arguments.extend(["--stream-bind", "127.0.0.1:0"]);
        arguments.extend(["--stream-subscribers", "did:web:indexer.test"]);
        arguments.extend(["--relay-url", "https://relay.test"]);
        let config = HostConfig::parse_from(arguments);
        let host = Host::open(config, Arc::new(SystemClock)).await.unwrap();
        let stop = CancellationToken::new();
        let serving = Serving {
            host,
            stop: stop.clone(),
            _open: mpsc::channel(1).0,
        };
        let mut feed = Feed {
            serving: &serving,
            socket: Silent {
                takes,
                took: Vec::new(),
                stop: stops.then_some(stop),
            },
            filter: Filter::default(),
            next: 0,
        };
        let ended = feed.run(info.map(str::to_string)).await;
        (ended, feed.next, feed.socket.took)
    }

    #[tokio::test(start_paused = true)]
    async fn a_subscriber_who_takes_no_more_is_fed_no_more() {
        let (ended, next, took) = fed(0, Some("info"), false).await;
        assert_eq!((ended, next, took.len()), ("could not write", 0, 0));
        let (ended, _, took) = fed(0, None, false).await;
        assert_eq!((ended, took.len()), ("could not write", 0));
        let (ended, _, took) = fed(1, None, false).await;
        assert_eq!((ended, took.len()), ("could not write", 1));

        // Every message is taken. The ping sent once nothing more is written
        // is not.
        let (ended, _, took) = fed(2, None, false).await;
        assert_eq!((ended, took.len()), ("could not write", 2));
        let (ended, _, took) = fed(3, None, false).await;
        assert_eq!(ended, "could not write");
        assert!(matches!(&took[..], [_, _, Message::Ping(_)]), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_between_two_messages_leaves_the_second_for_next_time() {
        let (ended, next, took) = fed(2, None, true).await;
        assert_eq!(ended, "shutting down");
        let [Message::Text(first), Message::Close(Some(goodbye))] = &took[..] else {
            panic!("{took:?}");
        };
        let seq = serde_json::from_str::<Value>(first).unwrap()["payload"]["seq"].clone();
        assert_eq!((json!(next - 1), goodbye.code), (seq, close_code::AWAY));
    }

    #[tokio::test(start_paused = true)]
    async fn subscribers_are_waited_for_only_so_long() {
        let (open, mut closed) = mpsc::channel::<()>(1);
        let began = tokio::time::Instant::now();
        farewell(&mut closed, GOODBYE_TIMEOUT).await;
        assert_eq!(began.elapsed(), GOODBYE_TIMEOUT);
        drop(open);
        farewell(&mut closed, GOODBYE_TIMEOUT).await;
        assert_eq!(began.elapsed(), GOODBYE_TIMEOUT);
    }

    #[test]
    fn only_an_address_of_a_private_network_will_do() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["0.0.0.0", "::", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }
}
