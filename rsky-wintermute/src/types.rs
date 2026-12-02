use rsky_syntax::aturi::AtUri;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WintermuteError {
    #[error("storage error: {0}")]
    Storage(#[from] fjall::Error),
    #[error("postgres error: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("pool error: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
    #[error("websocket error: {0}")]
    WebSocket(Box<tokio_tungstenite::tungstenite::Error>),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("repo error: {0}")]
    Repo(String),
    #[error("other: {0}")]
    Other(String),
    /// The actor is fenced for reconciliation; the job must wait.
    #[error("fenced: {0}")]
    Fenced(String),
    /// The job was obtained under an older generation; its source must be
    /// fetched again.
    #[error("stale generation: {0}")]
    StaleGeneration(String),
}

impl WintermuteError {
    /// Returns true if this error indicates storage corruption that requires recovery
    #[must_use]
    pub fn is_storage_corrupted(&self) -> bool {
        match self {
            Self::Storage(fjall_err) => {
                // Check error message for corruption indicators
                let msg = format!("{fjall_err:?}");
                msg.contains("Poisoned")
                    || msg.contains("JournalRecovery")
                    || msg.contains("InvalidVersion")
            }
            _ => false,
        }
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for WintermuteError {
    fn from(error: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(error))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirehoseEvent {
    pub seq: i64,
    pub did: String,
    pub time: String,
    pub kind: String,
    pub commit: Option<CommitData>,
    pub identity: Option<IdentityData>,
    pub account: Option<AccountData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityData {
    pub handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountData {
    pub active: bool,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitData {
    pub rev: String,
    pub ops: Vec<RepoOp>,
    pub blocks: Vec<u8>,
    /// The commit's CID, so commit-level progress can name it.
    #[serde(default)]
    pub cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoOp {
    pub action: String,
    pub path: String,
    pub cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackfillJob {
    pub did: String,
    pub retry_count: u32,
    #[serde(default)]
    pub priority: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexJob {
    pub uri: String,
    pub cid: String,
    pub action: WriteAction,
    pub record: Option<serde_json::Value>,
    pub indexed_at: String,
    pub rev: String,
    /// Where and under which generation the job's data was obtained;
    /// absent on jobs persisted before provenance was recorded.
    #[serde(default)]
    pub provenance: Option<crate::reconcile::Provenance>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WriteAction {
    Create,
    Update,
    Delete,
    /// A commit event itself, carried so that commit-level progress is
    /// recorded even when the commit changed no record. `uri` is the
    /// actor's `at://` URI and `cid` the commit's.
    Commit,
}

/// The AT URI of the record at `collection/rkey` in an actor's repo.
pub fn record_uri(did: &str, collection: &str, rkey: &str) -> Result<AtUri, WintermuteError> {
    AtUri::make(
        did.to_owned(),
        Some(collection.to_owned()),
        Some(rkey.to_owned()),
    )
    .map_err(|e| WintermuteError::Other(format!("invalid uri: {e}")))
}

/// The AT URI of the record at a repo path (`collection/rkey`), unchecked.
///
/// For a path already known to be well formed, such as a firehose op path.
/// A key read from a repo export goes through [`checked_path_uri`].
#[must_use]
pub fn path_uri(did: &str, path: &str) -> AtUri {
    AtUri::from_parts(did.to_owned(), format!("/{path}"))
}

/// The AT URI of the record at a repo path (`collection/rkey`), or `None`
/// when the path does not form a valid one.
#[must_use]
pub fn checked_path_uri(did: &str, path: &str) -> Option<AtUri> {
    let (collection, rkey) = path.split_once('/')?;
    record_uri(did, collection, rkey).ok()
}

/// The AT URI of an actor's repo, which a commit job carries.
#[must_use]
pub fn actor_uri(did: &str) -> String {
    AtUri::from_parts(did.to_owned(), String::new()).get_origin()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabelEvent {
    pub seq: i64,
    pub labels: Vec<Label>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Label {
    pub src: String,
    pub uri: String,
    pub cid: Option<String>,
    pub val: String,
    pub neg: bool,
    pub cts: String,
    pub exp: Option<String>,
}
