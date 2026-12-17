use rsky_identity::safe_fetch::FetchError;
use rsky_space::SpaceError;
use thiserror::Error;

/// Recovery/retry classification for every [`DaemonError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorDisposition {
    /// Transient failure: 5xx, 429, network, transient DNS, or authority suspension.
    Retryable,
    /// Incremental sync cannot continue; run full-state STAR recovery.
    RecoverFullRepo,
    /// MAC verification failed; force-refresh the writer's DID doc and retry once.
    RefreshDidAndRetry,
    /// Permanent configuration/authorization failure; backoff and park.
    PermanentPark,
    /// Authority confirmed `SpaceDeleted`; purge local state and halt.
    SpaceDeleted,
    /// Individual writer is unavailable (takendown/deactivated/suspended); isolate.
    WriterUnavailable,
    /// Individual writer repo does not exist (empty/GC'd equivalence).
    WriterEmpty,
    /// Inbound notification/confirm request failed validation; reject without parking the space.
    InvalidInboundRequest,
    /// Store ownership moved to another holder; stop all work for the space without retrying.
    Abort,
}

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("invalid identifier ({kind}): {value}")]
    InvalidSyntax { kind: &'static str, value: String },

    #[error("space deleted by authority")]
    SpaceDeleted,

    #[error("space authority temporarily unavailable: {0}")]
    AuthorityUnavailable(String),

    #[error("space not found: {0}")]
    SpaceNotFound(String),

    #[error("application not authorized: {0}")]
    AppNotAuthorized(String),

    #[error("account not authorized: {0}")]
    AccountNotAuthorized(String),

    #[error("not authorized: {0}")]
    NotAuthorized(String),

    #[error("space credential rejected: {0}")]
    CredentialRejected(String),

    #[error("invalid client attestation: {0}")]
    InvalidClientAttestation(String),

    #[error("invalid delegation token: {0}")]
    InvalidDelegationToken(String),

    #[error("notification registration not confirmed: {0}")]
    RegistrationNotConfirmed(String),

    #[error("invalid notify token")]
    InvalidNotifyToken,

    #[error("space mismatch: expected {expected}, got {actual}")]
    SpaceMismatch { expected: String, actual: String },

    #[error("oplog history unavailable: {0}")]
    HistoryUnavailable(String),

    #[error("invalid cursor: {0}")]
    InvalidCursor(String),

    #[error("repo state diverged: {0}")]
    Diverged(String),

    #[error("response MAC verification failed: {0}")]
    MacVerificationFailed(String),

    #[error("repo not found (empty or GC'd)")]
    RepoNotFound,

    #[error("repo takendown")]
    RepoTakendown,

    #[error("repo deactivated")]
    RepoDeactivated,

    #[error("no repo at the host its account moved to")]
    RepoMissing,

    #[error("repo suspended")]
    RepoSuspended,

    #[error("upstream HTTP {status} ({error}): {message}")]
    UpstreamHttp {
        status: u16,
        error: String,
        message: String,
    },

    #[error("network/fetch error: {0}")]
    Fetch(#[from] FetchError),

    #[error("identity resolution failed: {0}")]
    Identity(String),

    #[error("protocol/codec error: {0}")]
    Protocol(#[from] SpaceError),

    #[error("blob CID mismatch: expected {expected}, got {actual}")]
    BlobCidMismatch { expected: String, actual: String },

    #[error("blob not found: {0}")]
    BlobNotFound(String),

    #[error("store error: {0}")]
    Store(String),

    #[error("snapshot at {snapshot} is older than the stored head at {head}")]
    StaleSnapshot { snapshot: String, head: String },

    #[error("auth provider error: {0}")]
    AuthProvider(String),

    #[error("pagination limit exceeded: {0}")]
    PaginationLimit(String),

    #[error("store lease lost: {0}")]
    LeaseLost(String),
}

fn credential_rejected(status: u16, code: &str) -> bool {
    status == 401
        || matches!(
            code,
            "InvalidToken" | "ExpiredToken" | "CredentialRevoked" | "AuthMissing"
        )
}

impl DaemonError {
    /// Exhaustive, pure classification of how the syncer/driver should react.
    #[must_use]
    pub fn disposition(&self) -> ErrorDisposition {
        match self {
            Self::SpaceDeleted => ErrorDisposition::SpaceDeleted,
            Self::LeaseLost(_) => ErrorDisposition::Abort,
            Self::InvalidNotifyToken | Self::SpaceMismatch { .. } => {
                ErrorDisposition::InvalidInboundRequest
            }
            Self::HistoryUnavailable(_) | Self::InvalidCursor(_) | Self::Diverged(_) => {
                ErrorDisposition::RecoverFullRepo
            }
            Self::MacVerificationFailed(_) => ErrorDisposition::RefreshDidAndRetry,
            Self::Protocol(SpaceError::BadMac | SpaceError::BadHttpSignature(_)) => {
                ErrorDisposition::RefreshDidAndRetry
            }
            Self::Protocol(SpaceError::IndexHashMismatch | SpaceError::BlockCidMismatch(_)) => {
                ErrorDisposition::RecoverFullRepo
            }
            Self::Protocol(SpaceError::InvalidSpaceUri(_) | SpaceError::InvalidRecordUri(_)) => {
                ErrorDisposition::PermanentPark
            }
            Self::RepoTakendown
            | Self::RepoDeactivated
            | Self::RepoSuspended
            | Self::RepoMissing => ErrorDisposition::WriterUnavailable,
            Self::RepoNotFound => ErrorDisposition::WriterEmpty,
            Self::SpaceNotFound(_)
            | Self::AppNotAuthorized(_)
            | Self::AccountNotAuthorized(_)
            | Self::NotAuthorized(_)
            | Self::InvalidClientAttestation(_)
            | Self::InvalidDelegationToken(_)
            | Self::RegistrationNotConfirmed(_)
            | Self::InvalidSyntax { .. } => ErrorDisposition::PermanentPark,
            Self::UpstreamHttp { status, .. } if *status == 409 || *status == 412 => {
                ErrorDisposition::PermanentPark
            }
            Self::Fetch(FetchError::Refused { .. } | FetchError::InvalidUrl(_)) => {
                ErrorDisposition::PermanentPark
            }
            Self::AuthorityUnavailable(_)
            | Self::CredentialRejected(_)
            | Self::StaleSnapshot { .. }
            | Self::UpstreamHttp { .. }
            | Self::Fetch(_)
            | Self::Identity(_)
            | Self::Protocol(_)
            | Self::BlobCidMismatch { .. }
            | Self::BlobNotFound(_)
            | Self::Store(_)
            | Self::AuthProvider(_)
            | Self::PaginationLimit(_) => ErrorDisposition::Retryable,
        }
    }

    /// Map an XRPC error from the **space host** (`authorizeSpaceSync`, `listWriters`).
    /// Only the space authority may confirm `SpaceDeleted` or `AppNotAuthorized`;
    /// authority takedown/deactivation maps to [`Self::AuthorityUnavailable`] (retain data & retry).
    #[must_use]
    pub fn from_space_host_xrpc(status: u16, error_code: Option<&str>, message: String) -> Self {
        match error_code.unwrap_or("") {
            "SpaceDeleted" => Self::SpaceDeleted,
            "SpaceNotFound" => Self::SpaceNotFound(message),
            "AppNotAuthorized" => Self::AppNotAuthorized(message),
            "AccountNotAuthorized" => Self::AccountNotAuthorized(message),
            "NotAuthorized" => Self::NotAuthorized(message),
            "InvalidClientAttestation" => Self::InvalidClientAttestation(message),
            "InvalidDelegationToken" => Self::InvalidDelegationToken(message),
            "RegistrationNotConfirmed" => Self::RegistrationNotConfirmed(message),
            "InvalidCursor" => Self::InvalidCursor(message),
            "RepoTakendown" | "AccountTakedown" | "RepoDeactivated" | "AccountDeactivated"
            | "RepoSuspended" | "AccountSuspended" => Self::AuthorityUnavailable(message),
            code if credential_rejected(status, code) => Self::CredentialRejected(message),
            code => Self::UpstreamHttp {
                status,
                error: code.to_string(),
                message,
            },
        }
    }

    /// Map an XRPC error from a **writer's repo host** (`listRepoOps`, `getRepo`,
    /// `listBlobs`, `getBlob`). Untrusted repo hosts cannot spoof `SpaceDeleted`
    /// or `AppNotAuthorized`.
    #[must_use]
    pub fn from_repo_host_xrpc(status: u16, error_code: Option<&str>, message: String) -> Self {
        match error_code.unwrap_or("") {
            "HistoryUnavailable" => Self::HistoryUnavailable(message),
            "InvalidCursor" => Self::InvalidCursor(message),
            "InvalidSpaceMac" => Self::MacVerificationFailed(message),
            "RepoNotFound" => Self::RepoNotFound,
            "SpaceNotFound" => Self::SpaceNotFound(message),
            "RepoTakendown" | "AccountTakedown" => Self::RepoTakendown,
            "RepoDeactivated" | "AccountDeactivated" => Self::RepoDeactivated,
            "RepoSuspended" | "AccountSuspended" => Self::RepoSuspended,
            "BlobNotFound" => Self::BlobNotFound(message),
            code if credential_rejected(status, code) => Self::CredentialRejected(message),
            code => Self::UpstreamHttp {
                status,
                error: code.to_string(),
                message,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_refusal_asks_for_depends_on_its_name() {
        type Classify = fn(u16, &str, String) -> DaemonError;
        let authority: Classify =
            |status, name, message| DaemonError::from_space_host_xrpc(status, Some(name), message);
        let writer: Classify =
            |status, name, message| DaemonError::from_repo_host_xrpc(status, Some(name), message);
        let cases: [(Classify, u16, &str, ErrorDisposition); 8] = [
            (
                authority,
                403,
                "AccountNotAuthorized",
                ErrorDisposition::PermanentPark,
            ),
            (
                authority,
                400,
                "NotAuthorized",
                ErrorDisposition::PermanentPark,
            ),
            (authority, 400, "ExpiredToken", ErrorDisposition::Retryable),
            (authority, 401, "Anything", ErrorDisposition::Retryable),
            (
                writer,
                401,
                "CredentialRevoked",
                ErrorDisposition::Retryable,
            ),
            (writer, 400, "InvalidToken", ErrorDisposition::Retryable),
            (
                writer,
                404,
                "SpaceNotFound",
                ErrorDisposition::PermanentPark,
            ),
            (writer, 404, "RepoNotFound", ErrorDisposition::WriterEmpty),
        ];
        for (classify, status, name, expected) in cases {
            let error = classify(status, name, String::new());
            assert_eq!(error.disposition(), expected, "{status} {name}");
        }
    }

    #[test]
    fn disposition_covers_every_variant() {
        assert_eq!(
            DaemonError::SpaceDeleted.disposition(),
            ErrorDisposition::SpaceDeleted
        );
        assert_eq!(
            DaemonError::LeaseLost("fenced".into()).disposition(),
            ErrorDisposition::Abort
        );
        for err in [
            DaemonError::InvalidNotifyToken,
            DaemonError::SpaceMismatch {
                expected: "a".into(),
                actual: "b".into(),
            },
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::InvalidInboundRequest);
        }
        for err in [
            DaemonError::HistoryUnavailable("gap".into()),
            DaemonError::InvalidCursor("bad".into()),
            DaemonError::Diverged("lthash".into()),
            DaemonError::Protocol(SpaceError::IndexHashMismatch),
            DaemonError::Protocol(SpaceError::BlockCidMismatch("c".into())),
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::RecoverFullRepo);
        }
        for err in [
            DaemonError::MacVerificationFailed("bad".into()),
            DaemonError::Protocol(SpaceError::BadMac),
            DaemonError::Protocol(SpaceError::BadHttpSignature("sig".into())),
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::RefreshDidAndRetry);
        }
        for err in [
            DaemonError::RepoTakendown,
            DaemonError::RepoDeactivated,
            DaemonError::RepoSuspended,
            DaemonError::RepoMissing,
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::WriterUnavailable);
        }
        assert_eq!(
            DaemonError::RepoNotFound.disposition(),
            ErrorDisposition::WriterEmpty
        );
        for err in [
            DaemonError::SpaceNotFound("x".into()),
            DaemonError::AppNotAuthorized("x".into()),
            DaemonError::InvalidClientAttestation("x".into()),
            DaemonError::InvalidDelegationToken("x".into()),
            DaemonError::RegistrationNotConfirmed("x".into()),
            DaemonError::InvalidSyntax {
                kind: "did",
                value: "bad".into(),
            },
            DaemonError::Protocol(SpaceError::InvalidSpaceUri("x".into())),
            DaemonError::Protocol(SpaceError::InvalidRecordUri("x".into())),
            DaemonError::UpstreamHttp {
                status: 409,
                error: "Conflict".into(),
                message: "m".into(),
            },
            DaemonError::UpstreamHttp {
                status: 412,
                error: "Precondition".into(),
                message: "m".into(),
            },
            DaemonError::Fetch(FetchError::Refused {
                url: "http://127.0.0.1".into(),
                reason: "loopback".into(),
            }),
            DaemonError::Fetch(FetchError::InvalidUrl("bad".into())),
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::PermanentPark);
        }
        for err in [
            DaemonError::AuthorityUnavailable("td".into()),
            DaemonError::UpstreamHttp {
                status: 503,
                error: "UpstreamFailure".into(),
                message: "m".into(),
            },
            DaemonError::Fetch(FetchError::TooManyRedirects("http://x".into())),
            DaemonError::Identity("timeout".into()),
            DaemonError::Protocol(SpaceError::Expired),
            DaemonError::BlobCidMismatch {
                expected: "a".into(),
                actual: "b".into(),
            },
            DaemonError::BlobNotFound("cid".into()),
            DaemonError::Store("io".into()),
            DaemonError::AuthProvider("down".into()),
            DaemonError::PaginationLimit("cycle".into()),
        ] {
            assert_eq!(err.disposition(), ErrorDisposition::Retryable);
        }
    }

    #[test]
    fn from_space_host_and_repo_host_xrpc_isolate_trust_boundaries() {
        assert!(matches!(
            DaemonError::from_space_host_xrpc(410, Some("SpaceDeleted"), "gone".into()),
            DaemonError::SpaceDeleted
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("SpaceNotFound"), "nf".into()),
            DaemonError::SpaceNotFound(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(403, Some("AppNotAuthorized"), "no".into()),
            DaemonError::AppNotAuthorized(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("InvalidClientAttestation"), "bad".into()),
            DaemonError::InvalidClientAttestation(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("InvalidDelegationToken"), "bad".into()),
            DaemonError::InvalidDelegationToken(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("RegistrationNotConfirmed"), "bad".into()),
            DaemonError::RegistrationNotConfirmed(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("InvalidCursor"), "cur".into()),
            DaemonError::InvalidCursor(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(400, Some("RepoTakendown"), "td".into()),
            DaemonError::AuthorityUnavailable(_)
        ));
        assert!(matches!(
            DaemonError::from_space_host_xrpc(502, Some("UpstreamFailure"), "err".into()),
            DaemonError::UpstreamHttp { status: 502, .. }
        ));

        // Repo host cannot spoof SpaceDeleted or AppNotAuthorized.
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(410, Some("SpaceDeleted"), "spoof".into()),
            DaemonError::UpstreamHttp { status: 410, .. }
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("HistoryUnavailable"), "old".into()),
            DaemonError::HistoryUnavailable(_)
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("InvalidCursor"), "cur".into()),
            DaemonError::InvalidCursor(_)
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("InvalidSpaceMac"), "mac".into()),
            DaemonError::MacVerificationFailed(_)
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(404, Some("RepoNotFound"), "nf".into()),
            DaemonError::RepoNotFound
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("RepoTakendown"), "td".into()),
            DaemonError::RepoTakendown
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("RepoDeactivated"), "de".into()),
            DaemonError::RepoDeactivated
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(400, Some("RepoSuspended"), "su".into()),
            DaemonError::RepoSuspended
        ));
        assert!(matches!(
            DaemonError::from_repo_host_xrpc(404, Some("BlobNotFound"), "cid".into()),
            DaemonError::BlobNotFound(_)
        ));
    }
}
