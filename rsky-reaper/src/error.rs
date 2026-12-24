//! The crate's error type.
//!
//! Deliberately coarse. A purge service's interesting failures are not
//! represented here at all: whether a refused delete can ever succeed on a
//! retry is a judgement about an XRPC response, and it is made where that
//! response is read rather than by the shape of an enum. What this type covers
//! is the ordinary local kind — a deployment that is misconfigured, a store
//! that will not answer — where there is nothing to classify and nothing to
//! retry.
//!
//! Later stages add variants as they add the things that can fail.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReaperError {
    /// The deployment is misconfigured, and was already misconfigured before
    /// anything was attempted: a scope the service will not accept, a missing
    /// key, a `client_id` that is not a URL. Always fatal at startup, never
    /// mid-flight.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// The durable store could not be read or written.
    ///
    /// This one is more serious than it looks. The schedule is a cache and can
    /// be rebuilt by re-enumerating, but the enrolments cannot: losing a
    /// refresh token or a session's DPoP key means the user has to authorize
    /// the service again by hand, and nothing in the protocol will tell them
    /// that they need to.
    #[error("store error: {0}")]
    Store(String),

    /// A purge record cannot be acted on, and no retry will change that.
    ///
    /// Always a bug in whatever *wrote* the record rather than anything the
    /// service did, and the user will not find out: there is no channel from a
    /// purge service back to the account whose instruction it could not carry
    /// out. The operator is the only one who can act, so this is reported
    /// rather than swallowed.
    #[error("unusable purge record: {0}")]
    PurgeRecord(String),

    /// The grant an account gave is not one the service will act under.
    ///
    /// Permanent in the same way: no retry changes a grant, and only
    /// re-authorization with a different one does. Reported to the operator as
    /// a misconfigured enrolment, because the account that granted it has no
    /// way of finding out on its own.
    #[error("enrolment refused: {0}")]
    Enrolment(String),
}

pub type Result<T> = std::result::Result<T, ReaperError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_errors_name_what_was_wrong() {
        let error = ReaperError::Config("scope names no action".to_string());
        assert_eq!(
            error.to_string(),
            "invalid configuration: scope names no action"
        );
    }

    #[test]
    fn store_errors_name_what_was_wrong() {
        let error = ReaperError::Store("database is locked".to_string());
        assert_eq!(error.to_string(), "store error: database is locked");
    }

    /// The `Debug` impl is what reaches an operator through `tracing`, so it
    /// has to carry the detail too rather than only the variant's name.
    #[test]
    fn debug_carries_the_detail() {
        let error = ReaperError::Store("disk full".to_string());
        assert!(format!("{error:?}").contains("disk full"));
    }
}
