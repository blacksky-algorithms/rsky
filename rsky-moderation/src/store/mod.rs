#[cfg(feature = "postgres")]
pub mod ozone_pg;
#[cfg(feature = "postgres")]
pub mod pg_tls;
#[cfg(feature = "postgres")]
pub mod space_pg;

use async_trait::async_trait;
use rsky_moderation_core::{ModError, SpaceWritePlan};
#[cfg(feature = "postgres")]
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct SpaceCommitOutcome {
    pub event_id: Option<i64>,
    pub status_id: Option<i64>,
}

#[async_trait]
pub trait SpaceModStore: Send + Sync {
    async fn apply_space_plan(&self, plan: &SpaceWritePlan)
        -> Result<SpaceCommitOutcome, ModError>;
}

#[derive(Clone, Default)]
pub enum ModerationStorage {
    #[default]
    InMemoryStub,
    #[cfg(feature = "postgres")]
    Postgres {
        ozone: Arc<ozone_pg::OzonePgStore>,
        spaces: Arc<dyn SpaceModStore>,
    },
}
