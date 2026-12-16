//! Keeps copies of AT Protocol permissioned spaces in step with their authorities.

pub mod auth;
pub mod client;
pub mod driver;
pub mod error;
#[cfg(feature = "host")]
pub mod host;
pub mod identity;
pub mod metrics;
#[cfg(feature = "server")]
pub mod server;
pub mod store;
pub mod sync;
// Kept under tests/ so coverage tooling classifies the harness as test code.
#[cfg(feature = "test-support")]
#[path = "../tests/harness/mod.rs"]
pub mod test_support;
pub mod types;

pub use auth::{NoopAuthProvider, SyncAssertions, SyncAuthProvider};
pub use driver::{
    DriverConfig, DriverStopReason, FailureAction, FailurePolicy, FailureState, SpaceDriver,
};
pub use error::{DaemonError, ErrorDisposition};
pub use identity::{IdentityResolver, ResolvedIdentity, RskyIdentityResolver};
pub use metrics::{NoopMetrics, SyncMetrics};
pub use rsky_space::SpaceId;
#[cfg(feature = "sqlite")]
pub use store::SqliteStore;
pub use store::{InMemoryStore, NotifyingStore, SpaceStore};
pub use sync::{
    confirm_registration, SpaceSyncer, SweepReport, SyncerResources, UpdateAction,
    DEFAULT_MAX_BLOB_BYTES,
};
pub use types::{
    CanonicalRecord, Clock, Did, NotifyConfig, NotifyToken, Nsid, RecordKey, RecordOp, RepoHead,
    SecretString, SpaceCredential, SpaceMeta, SpaceSyncerConfig, SystemClock, Tid,
    VerifiedRepoDelta, VerifiedRepoSnapshot, WriterStatus,
};
