use crate::error::ErrorDisposition;

/// Observability hooks for a single-space syncer.
pub trait SyncMetrics: Send + Sync {
    fn record_sweep(&self, writers_synced: usize);
    fn record_recovery(&self, succeeded: bool);
    fn record_mac_retry(&self);
    fn record_error(&self, disposition: ErrorDisposition);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetrics;

impl SyncMetrics for NoopMetrics {
    fn record_sweep(&self, _writers_synced: usize) {}
    fn record_recovery(&self, _succeeded: bool) {}
    fn record_mac_retry(&self) {}
    fn record_error(&self, _disposition: ErrorDisposition) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_metrics_methods_are_callable() {
        let m = NoopMetrics;
        m.record_sweep(3);
        m.record_recovery(true);
        m.record_mac_retry();
        m.record_error(ErrorDisposition::Retryable);
    }
}
