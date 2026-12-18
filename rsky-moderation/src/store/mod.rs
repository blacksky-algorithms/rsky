#[cfg(feature = "postgres")]
pub mod ozone_pg;
#[cfg(feature = "postgres")]
pub mod pg_tls;
#[cfg(feature = "postgres")]
pub mod space_pg;

#[cfg(feature = "postgres")]
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct SpaceCommitOutcome {
    pub event_id: Option<i64>,
    pub status_id: Option<i64>,
}

#[derive(Clone, Default)]
pub enum ModerationStorage {
    #[default]
    InMemoryStub,
    #[cfg(feature = "postgres")]
    Postgres { ozone: Arc<ozone_pg::OzonePgStore> },
}
