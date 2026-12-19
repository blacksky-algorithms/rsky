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
    NotFound { code: &'static str, msg: String },
    #[error("{code}: {msg}")]
    Conflict { code: &'static str, msg: String },
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("service unavailable: {0}")]
    Unavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ModError {
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::InvalidRequest(_) => 400,
            Self::AuthRequired(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound { .. } => 404,
            Self::Conflict { .. } => 400,
            Self::NotImplemented(_) => 501,
            Self::Unavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    pub fn xrpc_error_name(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::AuthRequired(_) => "AuthenticationRequired",
            Self::Forbidden(_) => "Forbidden",
            Self::NotFound { code, .. } => code,
            Self::Conflict { code, .. } => code,
            Self::NotImplemented(_) => "NotImplemented",
            Self::Unavailable(_) => "ServiceUnavailable",
            Self::Internal(_) => "InternalServerError",
        }
    }

    pub fn client_message(&self) -> String {
        match self {
            Self::InvalidRequest(m)
            | Self::AuthRequired(m)
            | Self::Forbidden(m)
            | Self::Unavailable(m) => m.clone(),
            Self::NotFound { msg, .. } | Self::Conflict { msg, .. } => msg.clone(),
            Self::NotImplemented(op) => format!("not implemented: {op}"),
            Self::Internal(_) => "internal server error".to_owned(),
        }
    }
}
