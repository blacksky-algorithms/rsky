use super::{INTAKE_BATCH_MAX, StreamEnd, drain_ready};
use crate::config::DB_POOL_SIZE;
use crate::types::{Label, LabelEvent, WintermuteError};
use crate::{SHUTDOWN, metrics, storage::Storage};
use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
use futures::SinkExt;
use futures::stream::StreamExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::interval;
use tokio_postgres::NoTls;
use tokio_tungstenite::tungstenite::Message;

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

    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            tracing::info!("shutdown requested for label subscriber {labeler_host}");
            break;
        }

        match connect_and_stream(&storage, &labeler_host, &pool).await {
            Ok(()) => {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                tracing::warn!("label connection closed for {labeler_host}, reconnecting in 5s");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                tracing::error!("label connection error for {labeler_host}: {e}, retrying in 5s");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
    Ok(())
}

async fn connect_and_stream(
    _storage: &Storage,
    labeler_host: &str,
    pool: &Pool,
) -> Result<(), WintermuteError> {
    let cursor_key = format!("labels:{labeler_host}");

    // Get cursor from postgres sub_state table
    let cursor = get_cursor_from_postgres(pool, &cursor_key).await?;

    let clean_hostname = labeler_host
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');

    let mut url = url::Url::parse(&format!(
        "wss://{clean_hostname}/xrpc/com.atproto.label.subscribeLabels"
    ))
    .map_err(|e| WintermuteError::Other(format!("invalid url: {e}")))?;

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

    let (ws_stream, _) = tokio_tungstenite::connect_async(url.as_str()).await?;
    let (mut write, mut read) = ws_stream.split();

    // Track active connection
    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["labels"])
        .inc();

    let ping_task = tokio::spawn(async move {
        let mut ping_interval = interval(Duration::from_secs(30));
        loop {
            ping_interval.tick().await;
            if write.send(Message::Ping(vec![])).await.is_err() {
                break;
            }
        }
    });

    let streamed = store_stream(pool, labeler_host, &cursor_key, &mut read).await;
    ping_task.abort();
    metrics::INGESTER_WEBSOCKET_CONNECTIONS
        .with_label_values(&["labels"])
        .dec();
    streamed
}

/// Stores label events in the order they arrive. The first that cannot be
/// stored ends the stream, so that none after it is stored ahead of it.
pub(crate) async fn store_stream<S, E>(
    pool: &Pool,
    labeler_host: &str,
    cursor_key: &str,
    read: &mut S,
) -> Result<(), WintermuteError>
where
    S: futures::Stream<Item = Result<Message, E>> + Unpin,
    WintermuteError: From<E>,
{
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let first = tokio::select! {
            msg = read.next() => msg,
            () = tokio::time::sleep(Duration::from_millis(100)) => continue,
        };
        let (frames, end) = drain_ready(first, read, INTAKE_BATCH_MAX);
        let events: Vec<LabelEvent> = frames
            .iter()
            .filter_map(|data| parse_or_skip(data, labeler_host))
            .collect();
        crate::indexer::labels::store(pool, &events, Some(cursor_key))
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

async fn get_cursor_from_postgres(pool: &Pool, service: &str) -> Result<i64, WintermuteError> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT cursor FROM sub_state WHERE service = $1",
            &[&service],
        )
        .await?;

    Ok(row.map_or(0, |r| r.get::<_, i64>("cursor")))
}
