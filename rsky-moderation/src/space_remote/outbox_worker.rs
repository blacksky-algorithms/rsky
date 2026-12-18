use rsky_moderation_core::ModError;
use std::sync::Arc;
use tokio::sync::Notify;

pub struct SpaceLabelOutboxWorker {
    wakeup: Arc<Notify>,
}

impl SpaceLabelOutboxWorker {
    pub fn new(wakeup: Arc<Notify>) -> Self {
        Self { wakeup }
    }

    pub fn notify(&self) {
        self.wakeup.notify_one();
    }

    pub async fn drain_once(&self) -> Result<usize, ModError> {
        Err(ModError::NotImplemented(
            "SpaceLabelOutboxWorker::drain_once",
        ))
    }
}
