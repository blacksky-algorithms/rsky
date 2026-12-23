use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("authentication required: {0}")]
    AuthRequired(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("{code}: {msg}")]
    ForbiddenCoded { code: &'static str, msg: String },
    #[error("{code}: {msg}")]
    NotFound { code: &'static str, msg: String },
    #[error("{code}: {msg}")]
    HttpNotFound { code: &'static str, msg: String },
    #[error("{code}: {msg}")]
    Conflict { code: &'static str, msg: String },
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("service unavailable: {0}")]
    Unavailable(String),
    #[error("bad gateway: {0}")]
    BadGateway(String),
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ModError {
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidRequest(_) => 400,
            Self::AuthRequired(_) => 401,
            Self::Forbidden(_) | Self::ForbiddenCoded { .. } => 403,
            Self::NotFound { .. } => 400,
            Self::HttpNotFound { .. } => 404,
            Self::Conflict { .. } => 400,
            Self::NotImplemented(_) => 501,
            Self::Unavailable(_) => 503,
            Self::BadGateway(_) => 502,
            Self::UnsupportedMediaType(_) => 415,
            Self::RateLimited(_) => 429,
            Self::Internal(_) => 500,
        }
    }

    pub fn xrpc_error_name(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::AuthRequired(_) => "AuthenticationRequired",
            Self::Forbidden(_) => "Forbidden",
            Self::ForbiddenCoded { code, .. } => code,
            Self::NotFound { code, .. } | Self::HttpNotFound { code, .. } => code,
            Self::Conflict { code, .. } => code,
            Self::NotImplemented(_) => "NotImplemented",
            Self::Unavailable(_) => "ServiceUnavailable",
            Self::BadGateway(_) => "BadGateway",
            Self::UnsupportedMediaType(_) => "UnsupportedMediaType",
            Self::RateLimited(_) => "RateLimitExceeded",
            Self::Internal(_) => "InternalServerError",
        }
    }

    pub fn client_message(&self) -> String {
        match self {
            Self::InvalidRequest(m)
            | Self::AuthRequired(m)
            | Self::Forbidden(m)
            | Self::Unavailable(m)
            | Self::BadGateway(m)
            | Self::UnsupportedMediaType(m)
            | Self::RateLimited(m) => m.clone(),
            Self::NotFound { msg, .. }
            | Self::HttpNotFound { msg, .. }
            | Self::ForbiddenCoded { msg, .. }
            | Self::Conflict { msg, .. } => msg.clone(),
            Self::NotImplemented(op) => format!("not implemented: {op}"),
            Self::Internal(_) => "internal server error".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xrpc_not_found_is_400_and_http_not_found_is_404() {
        let msg = "record not found".to_owned();
        let xrpc = ModError::NotFound {
            code: "RecordNotFound",
            msg: msg.clone(),
        };
        let http = ModError::HttpNotFound {
            code: "NotFound",
            msg: msg.clone(),
        };
        for (err, status, name) in [(xrpc, 400, "RecordNotFound"), (http, 404, "NotFound")] {
            assert_eq!(err.http_status_code(), status);
            assert_eq!(err.xrpc_error_name(), name);
            assert_eq!(err.client_message(), msg);
        }
        let bg = ModError::BadGateway("bad upstream".to_owned());
        assert_eq!(bg.http_status_code(), 502);
        assert_eq!(bg.xrpc_error_name(), "BadGateway");
        assert_eq!(bg.client_message(), "bad upstream");
        let umt = ModError::UnsupportedMediaType("bad media".to_owned());
        assert_eq!(umt.http_status_code(), 415);
        assert_eq!(umt.xrpc_error_name(), "UnsupportedMediaType");
        assert_eq!(umt.client_message(), "bad media");
        let fc = ModError::ForbiddenCoded {
            code: "AlreadyAppealed",
            msg: "Awaiting decision on previous appeal".to_owned(),
        };
        assert_eq!(fc.http_status_code(), 403);
        assert_eq!(fc.xrpc_error_name(), "AlreadyAppealed");
        assert_eq!(fc.client_message(), "Awaiting decision on previous appeal");
    }
}
