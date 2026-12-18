use crate::config::DaemonConfig;
use rsky_moderation_core::ModError;

pub struct DaemonRunner {
    config: DaemonConfig,
}

impl DaemonRunner {
    pub fn new(config: DaemonConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub async fn run_once(&self) -> Result<(), ModError> {
        Err(ModError::NotImplemented("DaemonRunner::run_once"))
    }
}
