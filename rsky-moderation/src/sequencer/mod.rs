use rsky_moderation_core::ModError;

#[derive(Debug, Clone)]
pub struct SequencerConfig {
    pub channel_capacity: usize,
    pub backfill_batch_size: i64,
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 512,
            backfill_batch_size: 200,
        }
    }
}

pub struct LabelSequencer {
    config: SequencerConfig,
}

impl LabelSequencer {
    pub fn new(config: SequencerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &SequencerConfig {
        &self.config
    }

    pub async fn start(&self) -> Result<(), ModError> {
        Err(ModError::NotImplemented("LabelSequencer::start"))
    }
}
