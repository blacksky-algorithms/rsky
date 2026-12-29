//! Subscribes to the private space streams of syncers and stores the records they send.

pub mod message;
mod notify;
pub mod source;
pub mod store;
#[cfg(test)]
mod tests;

use crate::indexer::labels::Limits;
use crate::ingester::labels::{claim_when_free, database_limit, within};
use crate::types::WintermuteError;
use crate::{SHUTDOWN, metrics};
use deadpool_postgres::Pool;
use futures::stream::StreamExt;
use futures::{FutureExt, SinkExt};
use message::Event;
use source::{GET_STATUS, Identity, SUBSCRIBE, Source};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use store::Stream;
use tokio::time::{Instant, interval};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};

const SUBPROTOCOL: &str = "xrpc.v1.json";
/// The most messages stored in one batch.
const BATCH: usize = 256;

pub struct SpaceStreamManager {
    sources: Vec<Source>,
    identity: Arc<Identity>,
    database_url: String,
}

impl SpaceStreamManager {
    /// Pairs each syncer's URL with the DID at the same position; `None` when no syncer is configured.
    pub fn new(
        urls: &[String],
        dids: &[String],
        did: Option<&str>,
        key: Option<&str>,
        tells: bool,
        database_url: &str,
    ) -> Result<Option<Self>, WintermuteError> {
        let unpaired = || {
            WintermuteError::Other(
                "space stream: SPACE_STREAM_URLS and SPACE_STREAM_DIDS list the same syncers in the same order"
                    .into(),
            )
        };
        if urls.len() != dids.len() {
            return Err(unpaired());
        }
        let mut sources = Vec::new();
        for (url, did) in std::iter::zip(urls, dids) {
            // Entries are paired before a blank pair is skipped, so that a stray comma cannot pair a URL with another syncer's DID.
            match (url.trim().is_empty(), did.trim().is_empty()) {
                (true, true) => {}
                (false, false) => sources.push(Source::new(did, url)?.telling(tells)),
                _ => return Err(unpaired()),
            }
        }
        if sources.is_empty() {
            return Ok(None);
        }
        let (Some(did), Some(key)) = (did, key) else {
            return Err(WintermuteError::Other(
                "space stream: SERVICE_DID and SERVICE_SIGNING_KEY say who subscribes".into(),
            ));
        };
        Ok(Some(Self {
            sources,
            identity: Arc::new(Identity::new(did, key)?),
            database_url: database_url.to_owned(),
        }))
    }

    /// A pool whose connections have no temporary tables, since each stream keeps one for as long as it runs.
    pub(crate) fn pool(&self) -> Result<Pool, WintermuteError> {
        crate::config::create_plain_pg_pool(
            &self.database_url,
            crate::config::pg_pool_config(self.sources.len() + 1),
        )
    }

    /// Follows every stream until shutdown, on its own runtime and database pool.
    pub fn run(self) -> Result<(), WintermuteError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| WintermuteError::Other(format!("failed to create runtime: {e}")))?;
        runtime.block_on(async {
            let pool = self.pool()?;
            metrics::register_pool("spaces", &pool);
            let limits = Limits::default();
            let follow = |source| follow(source, &self.identity, &pool, &limits);
            futures::future::join_all(self.sources.iter().map(follow)).await;
            Ok(())
        })
    }
}

/// Follows one syncer until shutdown, reconnecting whenever its stream ends.
pub(crate) async fn follow(source: &Source, identity: &Identity, pool: &Pool, limits: &Limits) {
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let ended = connect_and_stream(source, identity, pool, limits).await;
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        let name = &source.did;
        match ended {
            Ok(()) => tracing::warn!(
                "space stream of {name} closed, reconnecting in {:?}",
                limits.reconnect
            ),
            Err(e) => {
                metrics::SPACE_STREAM_ERRORS_TOTAL
                    .with_label_values(&["connection"])
                    .inc();
                tracing::error!(
                    "space stream of {name} failed: {e}, retrying in {:?}",
                    limits.reconnect
                );
            }
        }
        tokio::time::sleep(limits.reconnect).await;
    }
    tracing::info!("no longer following the space stream of {}", source.did);
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The `archiveId` of the database the syncer serves its stream from.
async fn archive(source: &Source, identity: &Identity) -> Result<String, WintermuteError> {
    let token = identity.token(&source.did, GET_STATUS, now());
    let asked = reqwest::Client::new().get(source.status_url().clone());
    let answer = asked.bearer_auth(token).send().await?;
    let (code, said) = (answer.status(), answer.text().await?);
    let status = serde_json::from_str::<serde_json::Value>(&said).ok();
    let status = status.filter(|_| code.is_success());
    let archive = status
        .as_ref()
        .and_then(|status| status["archiveId"].as_str());
    let archive = archive.filter(|id| !id.is_empty()).map(str::to_owned);
    archive.ok_or_else(|| {
        let said: String = said.chars().take(300).collect();
        WintermuteError::Other(format!("{} names no archive: {code} {said}", source.did))
    })
}

/// Puts the syncer's response body into the error of a refused connection, which otherwise omits it.
fn refusal(error: SocketError) -> WintermuteError {
    match error {
        SocketError::Http(refused) => {
            let said = refused.body().as_deref().unwrap_or_default();
            let said: String = String::from_utf8_lossy(said).chars().take(300).collect();
            WintermuteError::Other(format!("stream refused: {} {said}", refused.status()))
        }
        error => error.into(),
    }
}

pub(crate) async fn connect_and_stream(
    source: &Source,
    identity: &Identity,
    pool: &Pool,
    limits: &Limits,
) -> Result<(), WintermuteError> {
    let claim = || Stream::claim(pool, &source.did, limits);
    let Some(stream) = claim_when_free(&source.did, limits, claim).await? else {
        return Ok(());
    };
    let mut stream = stream.telling(source.tells);
    let serves = || {
        let asked = archive(source, identity);
        within(limits.connect, "asking a syncer of its archive", asked)
    };
    let adopted = serves().await?;
    stream.adopt(&adopted, limits).await?;

    // The stream resends the message the cursor names, and a cursor of 0 would mean the live end.
    let url = source.subscribe_url(stream.cursor().max(1));
    tracing::info!("connecting to the space stream at {url}");
    let mut request = url.as_str().into_client_request()?;
    let token = identity.token(&source.did, SUBSCRIBE, now());
    let token = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|e| WintermuteError::Other(format!("space stream token: {e}")))?;
    request.headers_mut().insert(AUTHORIZATION, token);
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let connecting = Box::pin(async {
        let connected = tokio_tungstenite::connect_async(request).await;
        connected.map_err(refusal)
    });
    let connected = within(limits.connect, "connecting to a space stream", connecting);
    let (socket, _) = connected.await?;
    // A syncer that was reset while the connection opened numbers its messages for another archive.
    if serves().await? != adopted {
        let name = &source.did;
        let moved = format!("{name} began to serve another archive");
        return Err(WintermuteError::Other(moved));
    }
    let (mut write, mut read) = socket.split();

    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["spaces"])
        .inc();
    let mut ping = interval(limits.silence / 3);
    let pinging = tokio::spawn(async move {
        loop {
            ping.tick().await;
            if write.send(Message::Ping(vec![])).await.is_err() {
                break;
            }
        }
    });
    let streamed = store_stream(&source.did, &mut stream, &mut read, limits).await;
    pinging.abort();
    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["spaces"])
        .dec();
    streamed
}

/// Parses `first` and every frame already waiting, up to `BATCH`, and also returns how the stream ended if it did.
fn ready<S, E>(
    first: Option<Result<Message, E>>,
    read: &mut S,
) -> (Vec<Event>, Option<Result<(), WintermuteError>>)
where
    S: futures::Stream<Item = Result<Message, E>> + Unpin,
    WintermuteError: From<E>,
{
    let mut events = Vec::new();
    let mut next = Some(first);
    while let Some(frame) = next {
        match frame {
            Some(Ok(Message::Text(text))) => match message::parse(&text) {
                Ok(event) => events.push(event),
                Err(e) => return (events, Some(Err(e))),
            },
            Some(Ok(Message::Close(_))) | None => return (events, Some(Ok(()))),
            Some(Ok(_)) => {}
            Some(Err(e)) => return (events, Some(Err(e.into()))),
        }
        if events.len() >= BATCH {
            break;
        }
        next = read.next().now_or_never();
    }
    (events, None)
}

/// Stores messages in arrival order; the first that cannot be stored ends the stream, and so does silence longer than `limits.silence`.
pub(crate) async fn store_stream<S, E>(
    name: &str,
    stream: &mut Stream,
    read: &mut S,
    limits: &Limits,
) -> Result<(), WintermuteError>
where
    S: futures::Stream<Item = Result<Message, E>> + Unpin,
    WintermuteError: From<E>,
{
    let mut heard = Instant::now();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        within(
            database_limit(limits),
            "keeping a space stream",
            stream.keep(limits.idle / 4),
        )
        .await?;
        let first = tokio::select! {
            frame = read.next() => frame,
            () = tokio::time::sleep(Duration::from_millis(100)) => {
                if heard.elapsed() < limits.silence {
                    continue;
                }
                return Err(WintermuteError::Other(format!(
                    "nothing heard for {:?}",
                    limits.silence
                )));
            }
        };
        heard = Instant::now();
        let (events, ended) = ready(first, read);
        if let Err(error) = stream.store(&events, limits).await {
            if SHUTDOWN.load(Ordering::Relaxed) {
                break;
            }
            metrics::SPACE_STREAM_ERRORS_TOTAL
                .with_label_values(&["store"])
                .inc();
            return Err(error);
        }
        if let Some(ended) = ended {
            return ended;
        }
    }
    tracing::info!("shutdown requested, closing the space stream of {name}");
    Ok(())
}
