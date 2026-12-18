use super::{INTAKE_BATCH_MAX, StreamEnd, drain_ready, subscribe_url};
use crate::config::DB_POOL_SIZE;
use crate::indexer::labels::{Limits, Stream};
use crate::types::{Label, LabelEvent, WintermuteError};
use crate::{SHUTDOWN, metrics, storage::Storage};
use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
use futures::SinkExt;
use futures::stream::StreamExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::{Instant, interval};
use tokio_postgres::NoTls;
use tokio_tungstenite::tungstenite::Message;

const SUBSCRIBE_LABELS: &str = "com.atproto.label.subscribeLabels";

pub async fn subscribe_labels(
    storage: Arc<Storage>,
    labeler_host: String,
    database_url: String,
) -> Result<(), WintermuteError> {
    // Create postgres pool for cursor storage
    let pool_size = *DB_POOL_SIZE;
    tracing::info!("label DB pool size: {pool_size}");
    let mut pg_config = Config::new();
    pg_config.url = Some(database_url);
    pg_config.manager = Some(ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    });
    pg_config.pool = Some(crate::config::pg_pool_config(pool_size));

    let pool = Arc::new(
        pg_config
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .map_err(|e| WintermuteError::Other(format!("label pool creation failed: {e}")))?,
    );

    // One pool per labeler host, the second multiplier on the connection ceiling.
    crate::metrics::register_pool(format!("labels:{labeler_host}"), &pool);

    follow(&storage, &labeler_host, &pool, &Limits::default()).await;
    Ok(())
}

/// Follows one service from one connection to the next, until shutdown.
pub(crate) async fn follow(storage: &Storage, labeler_host: &str, pool: &Pool, limits: &Limits) {
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            tracing::info!("shutdown requested for label subscriber {labeler_host}");
            break;
        }

        match connect_and_stream(storage, labeler_host, pool, limits).await {
            Ok(()) => {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                tracing::warn!(
                    "label connection closed for {labeler_host}, reconnecting in {:?}",
                    limits.reconnect
                );
            }
            Err(e) => {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                tracing::error!(
                    "label connection error for {labeler_host}: {e}, retrying in {:?}",
                    limits.reconnect
                );
            }
        }
        tokio::time::sleep(limits.reconnect).await;
    }
}

/// Ends `work` with an error if it takes longer than `limit`.
async fn within<T, E: Into<WintermuteError>>(
    limit: Duration,
    what: &str,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, WintermuteError> {
    tokio::time::timeout(limit, work).await.map_or_else(
        |_| {
            Err(WintermuteError::Other(format!(
                "{what} took longer than {limit:?}"
            )))
        },
        |done| done.map_err(Into::into),
    )
}

/// How long work on the database may take, if it does not even answer that a
/// statement took too long.
fn database_limit(limits: &Limits) -> Duration {
    limits.statement * 2
}

/// Waits until no other instance stores the labels of `service`, holding
/// nothing meanwhile; `None` at shutdown.
async fn claim(
    pool: &Pool,
    service: &str,
    limits: &Limits,
) -> Result<Option<Stream>, WintermuteError> {
    let attempt = || {
        within(
            database_limit(limits),
            "claiming a label stream",
            Stream::claim(pool, service, limits),
        )
    };
    let mut claimed = attempt().await?;
    if claimed.is_none() {
        tracing::info!("another instance stores {service}, waiting");
    }
    while claimed.is_none() && !SHUTDOWN.load(Ordering::Relaxed) {
        tokio::time::sleep(limits.claim_again).await;
        claimed = attempt().await?;
    }
    Ok(claimed)
}

/// Where the label stream of a host is. Only a loopback address can ask to be
/// reached without encryption.
pub(crate) fn label_stream_url(labeler_host: &str) -> Result<url::Url, WintermuteError> {
    let url_of = |host: &str| {
        subscribe_url(host, SUBSCRIBE_LABELS)
            .map_err(|e| WintermuteError::Other(format!("invalid url: {e}")))
    };
    let url = url_of(labeler_host)?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    match labeler_host.split_once("://") {
        Some((_, host)) if !loopback => url_of(host),
        _ => Ok(url),
    }
}

/// What the stream at `url` is claimed and its cursor saved as, however the
/// host was written. One reached over TLS goes by its bare name, which is how
/// hosts are usually written.
pub(crate) fn label_service(url: &url::Url) -> String {
    let endpoint = url.as_str().trim_end_matches(SUBSCRIBE_LABELS);
    let endpoint = endpoint.trim_end_matches("/xrpc/");
    let endpoint = endpoint.strip_prefix("wss://").unwrap_or(endpoint);
    let host = url.host_str().unwrap_or_default();
    let endpoint = endpoint.replacen(host, host.trim_end_matches('.'), 1);
    format!("labels:{endpoint}")
}

pub(crate) async fn connect_and_stream(
    _storage: &Storage,
    labeler_host: &str,
    pool: &Pool,
    limits: &Limits,
) -> Result<(), WintermuteError> {
    let mut url = label_stream_url(labeler_host)?;
    let service = label_service(&url);
    let Some(mut stream) = claim(pool, &service, limits).await? else {
        return Ok(());
    };
    within(
        database_limit(limits),
        "reading a label cursor",
        stream.adopt_cursor(&format!("labels:{labeler_host}")),
    )
    .await?;
    let cursor = stream.received();

    // Always pass cursor - if 0, starts from beginning (replays all historical labels)
    url.query_pairs_mut()
        .append_pair("cursor", &cursor.to_string());

    if cursor > 0 {
        tracing::info!("connecting to label stream at {url} resuming from cursor {cursor}");
    } else {
        tracing::info!(
            "connecting to label stream at {url} starting from cursor 0 (replaying historical labels)"
        );
    }

    let (ws_stream, _) = within(
        limits.connect,
        "connecting to a label service",
        Box::pin(tokio_tungstenite::connect_async(url.as_str())),
    )
    .await?;
    let (mut write, mut read) = ws_stream.split();

    // Track active connection
    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["labels"])
        .inc();

    let mut ping_interval = interval(limits.silence / 3);
    let ping_task = tokio::spawn(async move {
        loop {
            ping_interval.tick().await;
            if write.send(Message::Ping(vec![])).await.is_err() {
                break;
            }
        }
    });

    let streamed = store_stream(labeler_host, &mut stream, &mut read, limits).await;
    ping_task.abort();
    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["labels"])
        .dec();
    streamed
}

/// Stores label events in the order they arrive. The first that cannot be
/// stored ends the stream, so that none after it is stored ahead of it, and
/// so does silence, so that another connection or subscriber is tried.
pub(crate) async fn store_stream<S, E>(
    labeler_host: &str,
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
            "keeping a label stream",
            stream.keep(limits.idle / 4),
        )
        .await?;
        let first = tokio::select! {
            msg = read.next() => msg,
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
        let (frames, end) = drain_ready(first, read, INTAKE_BATCH_MAX);
        let events: Vec<LabelEvent> = frames
            .iter()
            .filter_map(|data| parse_or_skip(data, labeler_host))
            .collect();
        within(
            database_limit(limits),
            "storing labels",
            stream.store(&events),
        )
        .await
        .inspect_err(|_| {
            metrics::INGESTER_ERRORS_TOTAL
                .with_label_values(&["label_store"])
                .inc();
        })?;
        metrics::INGESTER_FIREHOSE_EVENTS_TOTAL
            .with_label_values(&["label_live"])
            .inc_by(events.len() as u64);
        match end {
            StreamEnd::Open => {}
            StreamEnd::Closed => return Ok(()),
            StreamEnd::Error(e) => return Err(e.into()),
        }
    }
    tracing::info!("shutdown requested, closing label connection to {labeler_host}");
    Ok(())
}

/// A message that cannot be parsed is skipped, because the stream would
/// otherwise reconnect to it forever.
fn parse_or_skip(data: &[u8], labeler_host: &str) -> Option<LabelEvent> {
    parse_label_message(data).unwrap_or_else(|e| {
        tracing::warn!(
            "skipping unparseable label message from {labeler_host}: {e} ({}B)",
            data.len()
        );
        metrics::INGESTER_ERRORS_TOTAL
            .with_label_values(&["label_parse"])
            .inc();
        None
    })
}

pub fn parse_label_message(data: &[u8]) -> Result<Option<LabelEvent>, WintermuteError> {
    // AT Protocol sends two concatenated CBOR messages:
    // 1. Header (parsed with ciborium): {t: "#labels", op: 1}
    // 2. Body (parsed with serde_ipld_dagcbor): {seq: N, labels: [...]}

    #[derive(serde::Deserialize)]
    struct Header {
        #[serde(rename = "t")]
        type_: String,
        // AT Protocol uses op=1 for regular messages, op=-1 for error/info.
        // Must be signed to handle negative values.
        #[serde(rename = "op")]
        operation: i8,
    }

    #[derive(serde::Deserialize)]
    struct SubscribeLabels {
        seq: i64,
        labels: Vec<RawLabel>,
    }

    #[derive(serde::Deserialize)]
    struct RawLabel {
        src: String,
        uri: String,
        #[serde(default)]
        cid: Option<String>,
        val: String,
        #[serde(default)]
        neg: Option<bool>,
        cts: String,
        #[serde(default)]
        exp: Option<String>,
    }

    let mut cursor = std::io::Cursor::new(data);

    // Parse header with ciborium
    let header: Header = ciborium::from_reader(&mut cursor)
        .map_err(|e| WintermuteError::Serialization(format!("failed to parse header: {e}")))?;

    // op=-1 is an error/info message from the server, not a label event
    if header.operation != 1 || header.type_ != "#labels" {
        return Ok(None);
    }

    // Parse body with serde_ipld_dagcbor
    let body: SubscribeLabels = serde_ipld_dagcbor::from_reader(&mut cursor)
        .map_err(|e| WintermuteError::Serialization(format!("failed to parse body: {e}")))?;

    let labels = body
        .labels
        .into_iter()
        .map(|raw| Label {
            src: raw.src,
            uri: raw.uri,
            cid: raw.cid,
            val: raw.val,
            neg: raw.neg.unwrap_or(false),
            cts: raw.cts,
            exp: raw.exp,
        })
        .collect();

    Ok(Some(LabelEvent {
        seq: body.seq,
        labels,
    }))
}
