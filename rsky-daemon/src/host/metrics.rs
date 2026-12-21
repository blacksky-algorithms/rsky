use crate::error::ErrorDisposition;
use crate::host::outbox::Projector;
use crate::metrics::SyncMetrics;
use prometheus::{Encoder, IntCounter, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder};
use url::Url;

/// The label value for a relay in metrics.
fn name_of(relay: &Url) -> String {
    format!(
        "{}{}",
        relay.authority(),
        relay.path().trim_end_matches('/')
    )
}

/// Counts without a label for each space, of which there may be many.
pub struct HostMetrics {
    registry: Registry,
    sweeps: IntCounter,
    writers: IntCounter,
    recoveries: IntCounterVec,
    mac_retries: IntCounter,
    errors: IntCounterVec,
    notices: IntCounterVec,
    discoveries: IntCounterVec,
    sent: IntCounterVec,
    pub(crate) spaces: IntGaugeVec,
    pub(crate) outbox: IntGaugeVec,
    streamed: IntCounterVec,
    pub(crate) stream: IntGaugeVec,
    blobs: IntCounterVec,
    relay_accounts: IntCounterVec,
    relay_identities: IntCounterVec,
    relay_gaps: IntCounterVec,
    relay: IntGaugeVec,
}

impl Default for HostMetrics {
    fn default() -> Self {
        let registry = Registry::new();
        let counter = |name: &str, help: &str| {
            let counter = IntCounter::new(name, help).expect("a valid name");
            registry
                .register(Box::new(counter.clone()))
                .expect("a name used once");
            counter
        };
        let counters = |name: &str, help: &str, labels: &[&str]| {
            let counters = IntCounterVec::new(Opts::new(name, help), labels).expect("a valid name");
            registry
                .register(Box::new(counters.clone()))
                .expect("a name used once");
            counters
        };
        let gauges = |name: &str, help: &str, labels: &[&str]| {
            let gauges = IntGaugeVec::new(Opts::new(name, help), labels).expect("a valid name");
            registry
                .register(Box::new(gauges.clone()))
                .expect("a name used once");
            gauges
        };
        Self {
            sweeps: counter("daemon_sweeps_total", "Sweeps of a space that succeeded"),
            writers: counter("daemon_writers_synced_total", "Repos brought up to date"),
            recoveries: counters(
                "daemon_recoveries_total",
                "Repos fetched whole",
                &["result"],
            ),
            mac_retries: counter("daemon_mac_retries_total", "Responses whose MAC was wrong"),
            errors: counters("daemon_errors_total", "Failures by what follows", &["kind"]),
            notices: counters(
                "daemon_notices_total",
                "Notices from authorities",
                &["kind"],
            ),
            discoveries: counters(
                "daemon_discoveries_total",
                "Listings of the spaces to sync",
                &["result"],
            ),
            sent: counters(
                "daemon_projected_ops_total",
                "Operations sent to a destination",
                &["destination", "result"],
            ),
            spaces: gauges("daemon_spaces", "Spaces by state", &["state"]),
            outbox: gauges(
                "daemon_outbox_rows",
                "Records a destination is yet to be told of",
                &["destination", "reason"],
            ),
            streamed: counters(
                "daemon_stream_messages_total",
                "Messages sent to subscribers",
                &[],
            ),
            stream: gauges("daemon_stream", "State of the stream", &["value"]),
            blobs: counters("daemon_blobs_total", "Blobs asked for", &["result"]),
            relay_accounts: counters(
                "daemon_relay_account_events_total",
                "Account events heard on the relay",
                &["held"],
            ),
            relay_identities: counters(
                "daemon_relay_identity_events_total",
                "Identity events heard on the relay",
                &[],
            ),
            relay_gaps: counters(
                "daemon_relay_gaps_total",
                "Times every account was to be asked about as the relay was not heard throughout",
                &[],
            ),
            relay: gauges(
                "daemon_relay",
                "State of the connection to a relay",
                &["relay", "value"],
            ),
            registry,
        }
    }
}

fn result(succeeded: bool) -> &'static str {
    if succeeded {
        "ok"
    } else {
        "error"
    }
}

impl HostMetrics {
    pub(crate) fn notice(&self, kind: &str) {
        self.notices.with_label_values(&[kind]).inc();
    }

    pub(crate) fn discovery(&self, succeeded: bool) {
        self.discoveries
            .with_label_values(&[result(succeeded)])
            .inc();
    }

    pub(crate) fn sent(&self, projector: Projector, succeeded: bool, ops: usize) {
        self.sent
            .with_label_values(&[projector.name(), result(succeeded)])
            .inc_by(ops as u64);
    }

    pub(crate) fn streamed(&self, messages: u64) {
        self.streamed.with_label_values(&[]).inc_by(messages);
    }

    pub(crate) fn relay_account(&self, relay: &Url, is_held: bool, seq: i64) {
        let held = if is_held { "yes" } else { "no" };
        self.relay_accounts.with_label_values(&[held]).inc();
        self.relay_seq(relay, seq);
    }

    pub(crate) fn relay_seq(&self, relay: &Url, seq: i64) {
        let relay = name_of(relay);
        self.relay.with_label_values(&[&relay, "seq"]).set(seq);
    }

    pub(crate) fn relay_identity(&self) {
        self.relay_identities.with_label_values(&[]).inc();
    }

    pub(crate) fn relay_gap(&self) {
        self.relay_gaps.with_label_values(&[]).inc();
    }

    pub(crate) fn is_relay_connected(&self, relay: &Url) -> bool {
        let relay = name_of(relay);
        self.relay.with_label_values(&[&relay, "connected"]).get() == 1
    }

    pub(crate) fn relay_connected(&self, relay: &Url, is_connected: bool) {
        let (relay, connected) = (name_of(relay), i64::from(is_connected));
        self.relay
            .with_label_values(&[&relay, "connected"])
            .set(connected);
    }

    pub(crate) fn blob(&self, result: &str) {
        self.blobs.with_label_values(&[result]).inc();
    }

    pub(crate) fn render(&self) -> String {
        let mut text = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut text)
            .expect("writing to memory");
        String::from_utf8(text).expect("the text format is UTF-8")
    }
}

impl SyncMetrics for HostMetrics {
    fn record_sweep(&self, writers_synced: usize) {
        self.sweeps.inc();
        self.writers.inc_by(writers_synced as u64);
    }

    fn record_recovery(&self, succeeded: bool) {
        self.recoveries
            .with_label_values(&[result(succeeded)])
            .inc();
    }

    fn record_mac_retry(&self) {
        self.mac_retries.inc();
    }

    fn record_error(&self, disposition: ErrorDisposition) {
        self.errors
            .with_label_values(&[&format!("{disposition:?}")])
            .inc();
    }
}
