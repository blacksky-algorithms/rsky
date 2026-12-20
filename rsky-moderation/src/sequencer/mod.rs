use async_trait::async_trait;
use rsky_moderation_core::ModError;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

pub const LABEL_CHANNEL: &str = "label_channel";
pub const LABELS_FRAME_TYPE: &str = "#labels";
pub const INFO_FRAME_TYPE: &str = "#info";

#[derive(Debug, Clone)]
pub struct SequencerConfig {
    pub channel_capacity: usize,
    pub backfill_batch_size: i64,
    pub poll_fallback_ms: u64,
    pub min_cursor: i64,
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
            backfill_batch_size: 500,
            poll_fallback_ms: 5_000,
            min_cursor: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SequencedLabel {
    #[serde(skip_serializing)]
    pub seq: i64,
    pub ver: u8,
    pub src: String,
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub val: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neg: Option<bool>,
    pub cts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<String>,
    #[serde(with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    pub sig: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct LabelsBody<'a> {
    seq: i64,
    labels: &'a [SequencedLabel],
}

#[derive(Serialize)]
struct InfoBody<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

fn stream_err(e: rsky_common::stream::StreamError) -> ModError {
    ModError::Internal(format!("label frame encoding failed: {e}"))
}

pub fn encode_labels_frame(seq: i64, labels: Vec<SequencedLabel>) -> Result<Vec<u8>, ModError> {
    let body = LabelsBody {
        seq,
        labels: &labels,
    };
    rsky_common::stream::encode_message_frame(Some(LABELS_FRAME_TYPE), &body).map_err(stream_err)
}

pub fn encode_info_frame(name: &str, message: Option<&str>) -> Result<Vec<u8>, ModError> {
    rsky_common::stream::encode_message_frame(Some(INFO_FRAME_TYPE), &InfoBody { name, message })
        .map_err(stream_err)
}

pub fn encode_stream_error_frame(code: &str, message: Option<&str>) -> Result<Vec<u8>, ModError> {
    rsky_common::stream::encode_error_frame(code, message).map_err(stream_err)
}

#[derive(Debug, Clone)]
pub enum HubMessage {
    Frame { seq: i64, bytes: Arc<[u8]> },
    Close(Arc<[u8]>),
}

struct HubState {
    next_id: u64,
    head: Option<i64>,
    closed: bool,
    subscribers: HashMap<u64, mpsc::Sender<HubMessage>>,
}

pub struct LiveHub {
    capacity: usize,
    too_slow_frame: Arc<[u8]>,
    state: Mutex<HubState>,
}

impl LiveHub {
    pub fn new(channel_capacity: usize) -> Result<Self, ModError> {
        let too_slow =
            encode_stream_error_frame("ConsumerTooSlow", Some("Stream consumer too slow"))?;
        Ok(Self {
            capacity: channel_capacity.max(1),
            too_slow_frame: Arc::from(too_slow),
            state: Mutex::new(HubState {
                next_id: 0,
                head: None,
                closed: false,
                subscribers: HashMap::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn head(&self) -> Option<i64> {
        self.lock().head
    }

    pub fn init_head(&self, seq: i64) {
        let mut st = self.lock();
        if st.head.is_none_or(|h| seq > h) {
            st.head = Some(seq);
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.lock().subscribers.len()
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    pub fn is_subscribed(&self, id: u64) -> bool {
        self.lock().subscribers.contains_key(&id)
    }

    /// The reserved slot (capacity + 1) guarantees the ConsumerTooSlow frame always fits.
    pub fn subscribe(&self) -> (u64, mpsc::Receiver<HubMessage>) {
        let (tx, rx) = mpsc::channel(self.capacity + 1);
        let mut st = self.lock();
        let id = st.next_id;
        st.next_id += 1;
        if !st.closed {
            st.subscribers.insert(id, tx);
        }
        (id, rx)
    }

    pub fn unsubscribe(&self, id: u64) {
        self.lock().subscribers.remove(&id);
    }

    pub fn close_all(&self) {
        let mut st = self.lock();
        st.closed = true;
        st.subscribers.clear();
    }

    /// Returns false when `seq` is not newer than the head and was dropped as a duplicate.
    pub fn publish(&self, seq: i64, bytes: Arc<[u8]>) -> bool {
        let mut st = self.lock();
        if st.head.is_some_and(|h| seq <= h) {
            return false;
        }
        st.head = Some(seq);
        let too_slow = &self.too_slow_frame;
        st.subscribers.retain(|id, tx| {
            if tx.capacity() <= 1 {
                let _ = tx.try_send(HubMessage::Close(too_slow.clone()));
                tracing::warn!(subscriber = id, seq, "label subscriber too slow, dropping");
                return false;
            }
            match tx.try_send(HubMessage::Frame {
                seq,
                bytes: bytes.clone(),
            }) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => false,
            }
        });
        true
    }
}

#[async_trait]
pub trait LabelSource: Send + Sync {
    async fn current_seq(&self) -> Result<Option<i64>, ModError>;
    async fn labels_after(&self, cursor: i64, limit: i64) -> Result<Vec<SequencedLabel>, ModError>;
}

#[derive(Debug)]
pub enum StreamRejection {
    FutureCursor,
}

impl StreamRejection {
    pub fn error_frame(&self) -> Result<Vec<u8>, ModError> {
        match self {
            Self::FutureCursor => {
                encode_stream_error_frame("FutureCursor", Some("Cursor in the future."))
            }
        }
    }
}

pub struct LabelSequencer {
    config: SequencerConfig,
    hub: Arc<LiveHub>,
    source: Arc<dyn LabelSource>,
    poll_lock: tokio::sync::Mutex<()>,
}

impl LabelSequencer {
    pub fn new(config: SequencerConfig, source: Arc<dyn LabelSource>) -> Result<Self, ModError> {
        let hub = Arc::new(LiveHub::new(config.channel_capacity)?);
        Ok(Self {
            config,
            hub,
            source,
            poll_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn config(&self) -> &SequencerConfig {
        &self.config
    }

    pub fn hub(&self) -> &Arc<LiveHub> {
        &self.hub
    }

    fn batch(&self) -> i64 {
        self.config.backfill_batch_size.max(1)
    }

    pub async fn init_head(&self) -> Result<(), ModError> {
        if self.hub.head().is_none() {
            let curr = self.source.current_seq().await?.unwrap_or(0);
            self.hub.init_head(curr);
        }
        Ok(())
    }

    /// Publishes every label newer than the hub head; returns how many were published.
    pub async fn poll_once(&self) -> Result<usize, ModError> {
        let _guard = self.poll_lock.lock().await;
        self.init_head().await?;
        let batch = self.batch();
        let mut published = 0usize;
        loop {
            let from = self.hub.head().unwrap_or(0);
            let page = self.source.labels_after(from, batch).await?;
            let page_len = page.len();
            for label in page {
                let seq = label.seq;
                let frame = encode_labels_frame(seq, vec![label])?;
                if self.hub.publish(seq, Arc::from(frame)) {
                    published += 1;
                }
            }
            if (page_len as i64) < batch {
                return Ok(published);
            }
        }
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        cursor: Option<i64>,
    ) -> Result<Result<LabelStream, StreamRejection>, ModError> {
        if self.hub.is_closed() {
            return Ok(Ok(LabelStream::new(
                self.clone(),
                0,
                Phase::Done,
                None,
                VecDeque::new(),
            )));
        }
        let Some(cursor) = cursor else {
            let (id, rx) = self.hub.subscribe();
            let head = self.hub.head().unwrap_or(0);
            return Ok(Ok(LabelStream::new(
                self.clone(),
                head,
                Phase::Live,
                Some((id, rx)),
                VecDeque::new(),
            )));
        };
        let curr = self.source.current_seq().await?.unwrap_or(0);
        if cursor > curr {
            return Ok(Err(StreamRejection::FutureCursor));
        }
        let mut pending = VecDeque::new();
        let mut start = cursor;
        if cursor < self.config.min_cursor {
            let info = encode_info_frame(
                "OutdatedCursor",
                Some("Requested cursor exceeded limit. Possibly missing events"),
            )?;
            pending.push_back(Arc::from(info));
            start = self.config.min_cursor;
        }
        Ok(Ok(LabelStream::new(
            self.clone(),
            start,
            Phase::Backfill,
            None,
            pending,
        )))
    }

    pub fn shutdown(&self) {
        self.hub.close_all();
    }

    /// Drives polling from an external wake signal plus a fallback interval until shutdown.
    pub async fn run_with_wakeups(
        &self,
        mut wake: mpsc::Receiver<()>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> WakeLoopExit {
        let mut fallback = tokio::time::interval(std::time::Duration::from_millis(
            self.config.poll_fallback_ms.max(1),
        ));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.poll_logged().await;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return WakeLoopExit::Shutdown;
                    }
                }
                msg = wake.recv() => {
                    if msg.is_none() {
                        return WakeLoopExit::WakeSourceClosed;
                    }
                    self.poll_logged().await;
                }
                _ = fallback.tick() => self.poll_logged().await,
            }
        }
    }

    async fn poll_logged(&self) {
        if let Err(e) = self.poll_once().await {
            tracing::warn!(error = %e, "label sequencer poll failed");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeLoopExit {
    Shutdown,
    WakeSourceClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Backfill,
    CatchUp,
    Live,
    Done,
}

/// Backfill pages from the source until close to the hub head, then subscribes, re-reads from
/// the last sent seq, and drains live frames skipping any seq already sent.
pub struct LabelStream {
    sequencer: Arc<LabelSequencer>,
    last_sent: i64,
    phase: Phase,
    sub: Option<(u64, mpsc::Receiver<HubMessage>)>,
    pending: VecDeque<Arc<[u8]>>,
}

impl LabelStream {
    fn new(
        sequencer: Arc<LabelSequencer>,
        last_sent: i64,
        phase: Phase,
        sub: Option<(u64, mpsc::Receiver<HubMessage>)>,
        pending: VecDeque<Arc<[u8]>>,
    ) -> Self {
        Self {
            sequencer,
            last_sent,
            phase,
            sub,
            pending,
        }
    }

    pub fn last_sent(&self) -> i64 {
        self.last_sent
    }

    fn subscribe(&mut self) {
        if self.sub.is_none() {
            self.sub = Some(self.sequencer.hub.subscribe());
        }
        self.phase = Phase::CatchUp;
    }

    async fn fetch_page(&mut self) -> Result<usize, ModError> {
        let batch = self.sequencer.batch();
        let page = self
            .sequencer
            .source
            .labels_after(self.last_sent, batch)
            .await?;
        let len = page.len();
        let mut frames = Vec::with_capacity(len);
        let mut last = self.last_sent;
        for label in page {
            if label.seq <= last {
                continue;
            }
            last = label.seq;
            frames.push(Arc::from(encode_labels_frame(label.seq, vec![label])?));
        }
        self.pending.extend(frames);
        self.last_sent = last;
        Ok(len)
    }

    fn catch_up_threshold(&self) -> i64 {
        i64::try_from((self.sequencer.config.channel_capacity / 2).max(1)).unwrap_or(1)
    }

    fn sub_was_evicted(&self) -> bool {
        self.sub
            .as_ref()
            .is_some_and(|(id, _)| !self.sequencer.hub.is_subscribed(*id))
    }

    /// Cancel-safe: state only changes after each await completes.
    pub async fn next_frame(&mut self) -> Result<Option<Arc<[u8]>>, ModError> {
        loop {
            if self.sequencer.hub.is_closed() {
                self.pending.clear();
                self.phase = Phase::Done;
                return Ok(None);
            }
            if let Some(frame) = self.pending.pop_front() {
                return Ok(Some(frame));
            }
            match self.phase {
                Phase::Done => return Ok(None),
                Phase::Backfill => {
                    let head = self.sequencer.hub.head().unwrap_or(0);
                    if head.saturating_sub(self.last_sent) <= self.catch_up_threshold() {
                        self.subscribe();
                        continue;
                    }
                    if self.fetch_page().await? == 0 {
                        self.subscribe();
                    }
                }
                Phase::CatchUp => {
                    if self.sub_was_evicted() {
                        self.sub = None;
                        self.phase = Phase::Backfill;
                        continue;
                    }
                    let fetched = self.fetch_page().await?;
                    if self.sub_was_evicted() {
                        self.sub = None;
                        self.phase = Phase::Backfill;
                        continue;
                    }
                    if fetched == 0 {
                        self.phase = Phase::Live;
                    }
                }
                Phase::Live => {
                    let Some((_, rx)) = self.sub.as_mut() else {
                        self.phase = Phase::Done;
                        continue;
                    };
                    match rx.recv().await {
                        None => self.phase = Phase::Done,
                        Some(HubMessage::Close(bytes)) => {
                            self.phase = Phase::Done;
                            return Ok(Some(bytes));
                        }
                        Some(HubMessage::Frame { seq, bytes }) => {
                            if seq > self.last_sent {
                                self.last_sent = seq;
                                return Ok(Some(bytes));
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Drop for LabelStream {
    fn drop(&mut self) {
        if let Some((id, _)) = self.sub.take() {
            self.sequencer.hub.unsubscribe(id);
        }
    }
}

#[cfg(feature = "postgres")]
pub use pg::{
    label_from_row, run_postgres_listener, run_postgres_listener_with_tls, PgLabelSource,
};

#[cfg(feature = "postgres")]
mod pg {
    use super::{LabelSequencer, LabelSource, SequencedLabel, WakeLoopExit, LABEL_CHANNEL};
    use async_trait::async_trait;
    use deadpool_postgres::Pool;
    use rsky_moderation_core::ModError;
    use std::sync::Arc;
    use tokio::sync::{mpsc, watch};
    use tokio_postgres::{AsyncMessage, NoTls, Row};

    const SQL_CURRENT_SEQ: &str = "SELECT max(id)::bigint FROM public.label";
    const SQL_LABELS_AFTER: &str = r#"
SELECT id::bigint AS id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId"
FROM public.label
WHERE id > $1::bigint
ORDER BY id ASC
LIMIT $2::bigint
"#;

    pub struct PgLabelSource {
        pool: Pool,
        signer: Option<crate::store::ozone_pg::LabelSigner>,
    }

    impl PgLabelSource {
        pub fn new(pool: Pool) -> Self {
            Self { pool, signer: None }
        }

        pub fn with_signer(mut self, signer: crate::store::ozone_pg::LabelSigner) -> Self {
            self.signer = Some(signer);
            self
        }

        async fn client(&self) -> Result<deadpool_postgres::Object, ModError> {
            self.pool
                .get()
                .await
                .map_err(crate::store::ozone_pg::pool_err)
        }
    }

    pub fn label_from_row(row: &Row) -> Result<SequencedLabel, ModError> {
        let get_err = |e: tokio_postgres::Error| ModError::Internal(format!("label row: {e}"));
        let cid: Option<String> = row.try_get("cid").map_err(get_err)?;
        let neg: Option<bool> = row.try_get("neg").map_err(get_err)?;
        Ok(SequencedLabel {
            seq: row.try_get("id").map_err(get_err)?,
            ver: 1,
            src: row.try_get("src").map_err(get_err)?,
            uri: row.try_get("uri").map_err(get_err)?,
            cid: cid.filter(|c| !c.is_empty()),
            val: row.try_get("val").map_err(get_err)?,
            neg: neg.filter(|n| *n),
            cts: row.try_get("cts").map_err(get_err)?,
            exp: row.try_get("exp").map_err(get_err)?,
            sig: row.try_get("sig").map_err(get_err)?,
        })
    }

    #[async_trait]
    impl LabelSource for PgLabelSource {
        async fn current_seq(&self) -> Result<Option<i64>, ModError> {
            let client = self.client().await?;
            let row = client
                .query_one(SQL_CURRENT_SEQ, &[])
                .await
                .map_err(|e| ModError::Internal(format!("label head query failed: {e}")))?;
            row.try_get(0)
                .map_err(|e| ModError::Internal(format!("label head row: {e}")))
        }

        async fn labels_after(
            &self,
            cursor: i64,
            limit: i64,
        ) -> Result<Vec<SequencedLabel>, ModError> {
            let client = self.client().await?;
            let rows = client
                .query(SQL_LABELS_AFTER, &[&cursor, &limit])
                .await
                .map_err(|e| ModError::Internal(format!("label range query failed: {e}")))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                if let Some(signer) = self.signer.as_ref() {
                    let mut signed_row =
                        crate::store::ozone_pg::labels::SignedLabelRow::from_row(row)?;
                    crate::store::ozone_pg::labels::ensure_label_sig(
                        &**client,
                        &mut signed_row,
                        &signer.src,
                        &signer.signing_key_hex,
                        Some(signer.signing_key_id),
                    )
                    .await?;
                    out.push(SequencedLabel {
                        seq: signed_row.id,
                        ver: 1,
                        src: signed_row.src,
                        uri: signed_row.uri,
                        cid: if signed_row.cid.is_empty() {
                            None
                        } else {
                            Some(signed_row.cid)
                        },
                        val: signed_row.val,
                        neg: if signed_row.neg { Some(true) } else { None },
                        cts: signed_row.cts,
                        exp: signed_row.exp,
                        sig: signed_row.sig,
                    });
                } else {
                    out.push(label_from_row(row)?);
                }
            }
            Ok(out)
        }
    }

    fn spawn_connection_driver<S, T>(
        mut connection: tokio_postgres::Connection<S, T>,
    ) -> (mpsc::Receiver<()>, tokio::task::JoinHandle<()>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<()>(1);
        let driver = tokio::spawn(async move {
            loop {
                match std::future::poll_fn(|cx| connection.poll_message(cx)).await {
                    Some(Ok(AsyncMessage::Notification(n))) => {
                        if n.channel() == LABEL_CHANNEL {
                            let _ = tx.try_send(());
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "label listener connection error");
                        return;
                    }
                    None => return,
                }
            }
        });
        (rx, driver)
    }

    async fn connect_listener(
        config: &tokio_postgres::Config,
        tls_mode: &crate::store::pg_tls::PgTlsMode,
    ) -> Result<
        (
            tokio_postgres::Client,
            mpsc::Receiver<()>,
            tokio::task::JoinHandle<()>,
        ),
        ModError,
    > {
        let (client, rx, driver) = match tls_mode {
            crate::store::pg_tls::PgTlsMode::Disable => {
                let (client, connection) = config.connect(NoTls).await.map_err(|e| {
                    ModError::Unavailable(format!("label listener connect failed: {e}"))
                })?;
                let (rx, driver) = spawn_connection_driver(connection);
                (client, rx, driver)
            }
            crate::store::pg_tls::PgTlsMode::Require { ca_cert_pem } => {
                let connector =
                    crate::store::pg_tls::build_rustls_connector(ca_cert_pem.as_deref())?;
                let (client, connection) = config.connect(connector).await.map_err(|e| {
                    ModError::Unavailable(format!("label listener TLS connect failed: {e}"))
                })?;
                let (rx, driver) = spawn_connection_driver(connection);
                (client, rx, driver)
            }
        };
        if let Err(e) = client
            .batch_execute(&format!("LISTEN {LABEL_CHANNEL}"))
            .await
        {
            driver.abort();
            return Err(ModError::Unavailable(format!("LISTEN failed: {e}")));
        }
        Ok((client, rx, driver))
    }

    /// Dedicated non-pooled LISTEN connection; LISTEN is issued before the initial poll so no
    /// notification between head read and subscription is lost. Reconnects after the fallback
    /// interval, polling in between.
    pub async fn run_postgres_listener(
        sequencer: Arc<LabelSequencer>,
        config: tokio_postgres::Config,
        shutdown: watch::Receiver<bool>,
    ) {
        run_postgres_listener_with_tls(
            sequencer,
            config,
            crate::store::pg_tls::PgTlsMode::Disable,
            shutdown,
        )
        .await;
    }

    pub async fn run_postgres_listener_with_tls(
        sequencer: Arc<LabelSequencer>,
        config: tokio_postgres::Config,
        tls_mode: crate::store::pg_tls::PgTlsMode,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let fallback = std::time::Duration::from_millis(sequencer.config().poll_fallback_ms.max(1));
        loop {
            if *shutdown.borrow() {
                break;
            }
            let conn_result = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = connect_listener(&config, &tls_mode) => res,
            };
            match conn_result {
                Ok((client, wake, driver)) => {
                    let exit = sequencer.run_with_wakeups(wake, &mut shutdown).await;
                    driver.abort();
                    drop(client);
                    if exit == WakeLoopExit::Shutdown {
                        break;
                    }
                    tracing::warn!("label listener lost; falling back to polling");
                }
                Err(e) => tracing::warn!(error = %e, "label listener unavailable"),
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(fallback) => {}
            }
            if *shutdown.borrow() {
                break;
            }
            sequencer.poll_logged().await;
        }
        sequencer.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_common::stream::{decode_frame, DecodedFrame};
    use serde::Deserialize;

    const GOLDEN_CASE3_FRAME: &str = "a2617467236c6162656c73626f7001a263736571182a666c6162656c7381a6636374737818323032362d31322d31375432333a34353a30302e3030305a637369675840c781e352b0f595f7d33c396f0bdf3c265f1cb025885dd9a8e03f0aa2c20ad92d590b2e43440d95b683a4efd1467893b63ac1e37da0b47705e9c740363e78d3af6373726378206469643a706c633a64326d6b646473626d6e72677233646f6d7a6735716578666375726978206469643a706c633a65777669376e787a796f756e367a687872687336346f697a6376616c692174616b65646f776e6376657201";
    const GOLDEN_CASE2_SIG: &str = "c781e352b0f595f7d33c396f0bdf3c265f1cb025885dd9a8e03f0aa2c20ad92d590b2e43440d95b683a4efd1467893b63ac1e37da0b47705e9c740363e78d3af";
    const GOLDEN_CASE4_FRAME: &str = "a1626f7020a2656572726f726c467574757265437572736f72676d65737361676577437572736f7220697320696e2074686520667574757265";

    #[derive(Debug, Deserialize)]
    struct WireLabel {
        val: String,
        #[serde(default, with = "serde_bytes")]
        sig: Option<Vec<u8>>,
    }

    #[derive(Debug, Deserialize)]
    struct WireMsg {
        seq: i64,
        labels: Vec<WireLabel>,
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn label(seq: i64) -> SequencedLabel {
        SequencedLabel {
            seq,
            ver: 1,
            src: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            uri: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            cid: None,
            val: format!("v{seq}"),
            neg: None,
            cts: "2026-12-17T23:45:00.000Z".to_owned(),
            exp: None,
            sig: None,
        }
    }

    fn decode_seq(frame: &[u8]) -> i64 {
        let decoded = decode_frame::<WireMsg>(frame).unwrap();
        assert!(
            matches!(decoded, DecodedFrame::Message { .. }),
            "unexpected error frame {decoded:?}"
        );
        let DecodedFrame::Message { t, body } = decoded else {
            return -1;
        };
        assert_eq!(t.as_deref(), Some(LABELS_FRAME_TYPE));
        assert_eq!(body.labels.len(), 1);
        assert_eq!(body.labels[0].val, format!("v{}", body.seq));
        body.seq
    }

    #[test]
    fn labels_frame_matches_ozone_golden_and_roundtrips() {
        let l = SequencedLabel {
            seq: 42,
            val: "!takedown".to_owned(),
            sig: Some(from_hex(GOLDEN_CASE2_SIG)),
            ..label(42)
        };
        let frame = encode_labels_frame(42, vec![l]).unwrap();
        assert_eq!(to_hex(&frame), GOLDEN_CASE3_FRAME);
        let decoded = decode_frame::<WireMsg>(&frame).unwrap();
        assert!(
            matches!(decoded, DecodedFrame::Message { .. }),
            "unexpected {decoded:?}"
        );
        if let DecodedFrame::Message { t, body } = decoded {
            assert_eq!(t.as_deref(), Some("#labels"));
            assert_eq!(body.seq, 42);
            assert_eq!(body.labels[0].val, "!takedown");
            assert_eq!(body.labels[0].sig, Some(from_hex(GOLDEN_CASE2_SIG)));
        }
    }

    #[test]
    fn error_frames_match_golden_and_roundtrip() {
        let frame =
            encode_stream_error_frame("FutureCursor", Some("Cursor is in the future")).unwrap();
        assert_eq!(to_hex(&frame), GOLDEN_CASE4_FRAME);
        for code in ["OutdatedCursor", "ConsumerTooSlow"] {
            let frame = encode_stream_error_frame(code, None).unwrap();
            let decoded = decode_frame::<WireMsg>(&frame).unwrap();
            assert!(
                matches!(decoded, DecodedFrame::Error(_)),
                "expected error frame, got {decoded:?}"
            );
            if let DecodedFrame::Error(e) = decoded {
                assert_eq!(e.error, code);
                assert_eq!(e.message, None);
            }
        }
    }

    #[test]
    fn info_frame_uses_info_type() {
        #[derive(Debug, Deserialize)]
        struct Info {
            name: String,
        }
        let frame = encode_info_frame("OutdatedCursor", Some("x")).unwrap();
        let decoded = decode_frame::<Info>(&frame).unwrap();
        assert!(
            matches!(decoded, DecodedFrame::Message { .. }),
            "unexpected {decoded:?}"
        );
        if let DecodedFrame::Message { t, body } = decoded {
            assert_eq!(t.as_deref(), Some("#info"));
            assert_eq!(body.name, "OutdatedCursor");
        }
    }

    #[tokio::test]
    async fn slow_consumer_gets_consumer_too_slow_and_is_dropped() {
        let hub = LiveHub::new(2).unwrap();
        let (_id, mut rx) = hub.subscribe();
        let (_fast_id, mut fast_rx) = hub.subscribe();
        for seq in 1..=5 {
            hub.publish(
                seq,
                Arc::from(encode_labels_frame(seq, vec![label(seq)]).unwrap()),
            );
            while let Ok(HubMessage::Frame { .. }) = fast_rx.try_recv() {}
        }
        assert_eq!(hub.subscriber_count(), 1);

        let mut seqs = Vec::new();
        let mut closed_with = None;
        while let Some(msg) = rx.recv().await {
            match msg {
                HubMessage::Frame { seq, .. } => seqs.push(seq),
                HubMessage::Close(bytes) => closed_with = Some(bytes),
            }
        }
        assert_eq!(seqs, vec![1, 2]);
        let bytes = closed_with.expect("ConsumerTooSlow frame");
        let decoded = decode_frame::<WireMsg>(&bytes).unwrap();
        assert!(
            matches!(decoded, DecodedFrame::Error(_)),
            "expected error frame, got {decoded:?}"
        );
        if let DecodedFrame::Error(e) = decoded {
            assert_eq!(e.error, "ConsumerTooSlow");
        }
    }

    #[test]
    fn hub_drops_duplicate_and_stale_seqs() {
        let hub = LiveHub::new(8).unwrap();
        let (_id, mut rx) = hub.subscribe();
        let f: Arc<[u8]> = Arc::from(vec![0u8]);
        assert!(hub.publish(1, f.clone()));
        assert!(!hub.publish(1, f.clone()));
        assert!(hub.publish(3, f.clone()));
        assert!(!hub.publish(2, f));
        let mut seqs = Vec::new();
        while let Ok(HubMessage::Frame { seq, .. }) = rx.try_recv() {
            seqs.push(seq);
        }
        assert_eq!(seqs, vec![1, 3]);
    }

    /// Every fetch appends one new row and publishes it live before returning the page, so the
    /// same seq arrives through both the catch-up read and the live channel.
    struct RacingSource {
        rows: Mutex<Vec<SequencedLabel>>,
        hub: Mutex<Option<Arc<LiveHub>>>,
        max_seq: i64,
    }

    impl RacingSource {
        fn grow_and_publish(&self) {
            let mut rows = self.rows.lock().unwrap();
            let next = rows.last().map_or(1, |l| l.seq + 1);
            if next > self.max_seq {
                return;
            }
            rows.push(label(next));
            if let Some(hub) = self.hub.lock().unwrap().as_ref() {
                let frame = encode_labels_frame(next, vec![label(next)]).unwrap();
                hub.publish(next, Arc::from(frame));
            }
        }
    }

    #[async_trait]
    impl LabelSource for RacingSource {
        async fn current_seq(&self) -> Result<Option<i64>, ModError> {
            Ok(self.rows.lock().unwrap().last().map(|l| l.seq))
        }

        async fn labels_after(
            &self,
            cursor: i64,
            limit: i64,
        ) -> Result<Vec<SequencedLabel>, ModError> {
            self.grow_and_publish();
            Ok(self
                .rows
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.seq > cursor)
                .take(limit as usize)
                .cloned()
                .collect())
        }
    }

    async fn collect_until(stream: &mut LabelStream, last: i64) -> Vec<i64> {
        let mut seqs = Vec::new();
        while seqs.last().copied() != Some(last) {
            let frame =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.next_frame())
                    .await
                    .expect("stream stalled")
                    .unwrap()
                    .expect("stream ended early");
            seqs.push(decode_seq(&frame));
        }
        seqs
    }

    #[tokio::test]
    async fn backfill_to_live_handoff_has_no_duplicates_or_gaps() {
        let source = Arc::new(RacingSource {
            rows: Mutex::new((1..=20).map(label).collect()),
            hub: Mutex::new(None),
            max_seq: 40,
        });
        let config = SequencerConfig {
            channel_capacity: 64,
            backfill_batch_size: 4,
            ..SequencerConfig::default()
        };
        let seq = Arc::new(LabelSequencer::new(config, source.clone()).unwrap());
        seq.init_head().await.unwrap();
        *source.hub.lock().unwrap() = Some(seq.hub().clone());

        let mut stream = seq.open_stream(Some(3)).await.unwrap().unwrap();
        let mut seqs = Vec::new();
        let mut idle_rounds = 0;
        while seqs.last().copied() != Some(40) {
            match tokio::time::timeout(std::time::Duration::from_millis(20), stream.next_frame())
                .await
            {
                Ok(frame) => seqs.push(decode_seq(&frame.unwrap().expect("stream ended"))),
                Err(_) => {
                    idle_rounds += 1;
                    assert!(idle_rounds < 100, "stream stalled at {:?}", seqs.last());
                    source.grow_and_publish();
                }
            }
        }

        assert_eq!(seqs, (4..=40).collect::<Vec<_>>());
        assert_eq!(seq.hub().subscriber_count(), 1);
        drop(stream);
        assert_eq!(seq.hub().subscriber_count(), 0);
    }

    #[tokio::test]
    async fn future_cursor_is_rejected_and_outdated_cursor_emits_info() {
        let source = Arc::new(RacingSource {
            rows: Mutex::new((1..=5).map(label).collect()),
            hub: Mutex::new(None),
            max_seq: 5,
        });
        let config = SequencerConfig {
            min_cursor: 2,
            ..SequencerConfig::default()
        };
        let seq = Arc::new(LabelSequencer::new(config, source).unwrap());
        assert!(matches!(
            seq.open_stream(Some(6)).await.unwrap(),
            Err(StreamRejection::FutureCursor)
        ));

        let mut stream = seq.open_stream(Some(0)).await.unwrap().unwrap();
        let first = stream.next_frame().await.unwrap().unwrap();
        #[derive(Debug, Deserialize)]
        struct Info {
            name: String,
        }
        let decoded = decode_frame::<Info>(&first).unwrap();
        assert!(
            matches!(decoded, DecodedFrame::Message { .. }),
            "unexpected {decoded:?}"
        );
        if let DecodedFrame::Message { t, body } = decoded {
            assert_eq!(t.as_deref(), Some("#info"));
            assert_eq!(body.name, "OutdatedCursor");
        }
        assert_eq!(collect_until(&mut stream, 5).await, vec![3, 4, 5]);
    }

    #[tokio::test]
    async fn live_only_stream_receives_polled_labels() {
        let source = Arc::new(RacingSource {
            rows: Mutex::new((1..=3).map(label).collect()),
            hub: Mutex::new(None),
            max_seq: 6,
        });
        let seq = Arc::new(LabelSequencer::new(SequencerConfig::default(), source).unwrap());
        seq.init_head().await.unwrap();
        let mut stream = seq.open_stream(None).await.unwrap().unwrap();
        seq.poll_once().await.unwrap();
        assert_eq!(collect_until(&mut stream, 4).await, vec![4]);
    }

    #[tokio::test]
    async fn catch_up_burst_exceeding_channel_capacity_recovers_without_eviction() {
        let source = Arc::new(RacingSource {
            rows: Mutex::new((1..=6).map(label).collect()),
            hub: Mutex::new(None),
            max_seq: 31,
        });
        let config = SequencerConfig {
            channel_capacity: 4,
            backfill_batch_size: 8,
            ..SequencerConfig::default()
        };
        let seq = Arc::new(LabelSequencer::new(config, source.clone()).unwrap());
        seq.init_head().await.unwrap();
        *source.hub.lock().unwrap() = Some(seq.hub().clone());

        let mut stream = seq.open_stream(Some(4)).await.unwrap().unwrap();
        // Advance into CatchUp by pulling one frame, then flood well past channel_capacity.
        let first = stream.next_frame().await.unwrap().expect("seq 5");
        assert_eq!(decode_seq(&first), 5);
        for _ in 0..20 {
            source.grow_and_publish();
        }
        let mut seqs = vec![5];
        seqs.extend(collect_until(&mut stream, 30).await);
        // Pull one more frame so Backfill completes its transition back into Live.
        seqs.push(decode_seq(
            &tokio::time::timeout(std::time::Duration::from_secs(2), stream.next_frame())
                .await
                .expect("transition to live")
                .unwrap()
                .expect("seq 31"),
        ));
        assert_eq!(seqs, (5..=31).collect::<Vec<_>>());
        assert_eq!(seq.hub().subscriber_count(), 1);
    }

    #[tokio::test]
    async fn shutdown_terminates_backfill_and_catch_up_streams_immediately() {
        let source = Arc::new(RacingSource {
            rows: Mutex::new((1..=100).map(label).collect()),
            hub: Mutex::new(None),
            max_seq: 100,
        });
        let config = SequencerConfig {
            channel_capacity: 4,
            backfill_batch_size: 2,
            ..SequencerConfig::default()
        };
        let seq = Arc::new(LabelSequencer::new(config, source).unwrap());
        seq.init_head().await.unwrap();

        let mut backfill = seq.open_stream(Some(0)).await.unwrap().unwrap();
        let _ = backfill.next_frame().await.unwrap().expect("frame");
        let mut catch_up = seq.open_stream(Some(99)).await.unwrap().unwrap();
        let _ = catch_up.next_frame().await.unwrap().expect("frame");

        seq.shutdown();
        assert!(backfill.next_frame().await.unwrap().is_none());
        assert!(catch_up.next_frame().await.unwrap().is_none());
        assert!(seq
            .open_stream(None)
            .await
            .unwrap()
            .unwrap()
            .next_frame()
            .await
            .unwrap()
            .is_none());
    }
}
