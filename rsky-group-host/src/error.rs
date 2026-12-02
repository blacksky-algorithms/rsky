//! XRPC-shaped failures: an HTTP status plus `{error, message}` JSON.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

pub type Result<T> = std::result::Result<T, GroupHostError>;

#[derive(Debug, thiserror::Error)]
pub enum GroupHostError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Gone(String),
    #[error("{0} is not a method this host answers")]
    NotImplemented(String),
    #[error("{0}")]
    Internal(String),
    #[error("removing the last member able to configure the group")]
    LastConfigurer,
    #[error("token does not hold scope {0}")]
    ScopeNotHeld(String),
    #[error("{0} is not a member of the group")]
    NotMember(String),
    #[error("{0} is banned from the group")]
    Banned(String),
    #[error("group not found: {0}")]
    GroupNotFound(String),
    #[error("group is deactivated: {0}")]
    GroupDeactivated(String),
    #[error("handle not available: {0}")]
    HandleUnavailable(String),
    #[error("{0}")]
    InvalidInvite(String),
    #[error("storage: {0}")]
    Storage(String),
    #[error("space host: {0}")]
    SpaceHost(String),
    #[error("{0}")]
    OAuth(String),
}

impl GroupHostError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_)
            | Self::LastConfigurer
            | Self::GroupNotFound(_)
            | Self::GroupDeactivated(_)
            | Self::HandleUnavailable(_)
            | Self::InvalidInvite(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) | Self::OAuth(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::ScopeNotHeld(_) | Self::NotMember(_) | Self::Banned(_) => {
                StatusCode::FORBIDDEN
            }
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Gone(_) => StatusCode::GONE,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            Self::Internal(_) | Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::SpaceHost(_) => StatusCode::BAD_GATEWAY,
        }
    }

    /// The XRPC error name, matching the reference group host where it has one.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "InvalidRequest",
            Self::Unauthorized(_) => "AuthenticationRequired",
            Self::Forbidden(_) => "Forbidden",
            Self::NotFound(_) => "NotFound",
            Self::Conflict(_) => "Conflict",
            Self::Gone(_) => "Gone",
            Self::NotImplemented(_) => "MethodNotImplemented",
            Self::Internal(_) | Self::Storage(_) => "InternalServerError",
            Self::LastConfigurer => "LastConfigurer",
            Self::ScopeNotHeld(_) => "ScopeMissing",
            Self::NotMember(_) => "NotMember",
            Self::Banned(_) => "Banned",
            Self::GroupNotFound(_) => "GroupNotFound",
            Self::GroupDeactivated(_) => "RepoDeactivated",
            Self::HandleUnavailable(_) => "HandleNotAvailable",
            Self::InvalidInvite(_) => "InvalidInvite",
            Self::SpaceHost(_) => "UpstreamFailure",
            Self::OAuth(_) => "InvalidToken",
        }
    }

    pub fn not_implemented(what: impl Into<String>) -> Self {
        Self::NotImplemented(what.into())
    }
}

impl From<rusqlite::Error> for GroupHostError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

impl IntoResponse for GroupHostError {
    fn into_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!(error = self.code(), message = %self, "request failed");
        }
        let body = serde_json::json!({ "error": self.code(), "message": self.to_string() });
        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn statuses_and_codes() {
        let cases = [
            (GroupHostError::BadRequest(s("x")), 400, "InvalidRequest"),
            (
                GroupHostError::Unauthorized(s("x")),
                401,
                "AuthenticationRequired",
            ),
            (GroupHostError::Forbidden(s("x")), 403, "Forbidden"),
            (GroupHostError::NotFound(s("x")), 404, "NotFound"),
            (GroupHostError::Conflict(s("x")), 409, "Conflict"),
            (GroupHostError::Gone(s("x")), 410, "Gone"),
            (
                GroupHostError::NotImplemented(s("x")),
                501,
                "MethodNotImplemented",
            ),
            (GroupHostError::Internal(s("x")), 500, "InternalServerError"),
            (GroupHostError::LastConfigurer, 400, "LastConfigurer"),
            (GroupHostError::ScopeNotHeld(s("x")), 403, "ScopeMissing"),
            (GroupHostError::NotMember(s("x")), 403, "NotMember"),
            (GroupHostError::Banned(s("x")), 403, "Banned"),
            (GroupHostError::GroupNotFound(s("x")), 400, "GroupNotFound"),
            (
                GroupHostError::GroupDeactivated(s("x")),
                400,
                "RepoDeactivated",
            ),
            (
                GroupHostError::HandleUnavailable(s("x")),
                400,
                "HandleNotAvailable",
            ),
            (GroupHostError::InvalidInvite(s("x")), 400, "InvalidInvite"),
            (GroupHostError::Storage(s("x")), 500, "InternalServerError"),
            (GroupHostError::SpaceHost(s("x")), 502, "UpstreamFailure"),
            (GroupHostError::OAuth(s("x")), 401, "InvalidToken"),
        ];
        for (err, status, code) in cases {
            assert_eq!(err.status().as_u16(), status, "{err:?}");
            assert_eq!(err.code(), code, "{err:?}");
        }
    }

    #[test]
    fn rusqlite_errors_are_storage() {
        let err: GroupHostError = rusqlite::Error::QueryReturnedNoRows.into();
        assert!(matches!(err, GroupHostError::Storage(_)));
    }

    #[tokio::test]
    async fn response_body_is_xrpc_shaped() {
        let res = GroupHostError::Banned(s("did:plc:abc")).into_response();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "Banned");
        assert_eq!(json["message"], "did:plc:abc is banned from the group");
    }

    #[tokio::test]
    async fn server_errors_still_respond() {
        let res = GroupHostError::Storage(s("disk")).into_response();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
