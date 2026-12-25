//! Error model (spec §5.5). Every error is `{"error":{code,msg,retry,detail?}}`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UnknownField,
    /// A `[REDACTED:id]` or `[SECRET:name]` token that this file or the secret
    /// store cannot resolve (spec §15.6).
    UnknownPlaceholder,
    Unauthorized,
    Forbidden,
    NotFound,
    UnsupportedOp,
    Exists,
    Conflict,
    /// The request's `Ych-Expected-Host` differs from this daemon's host_id (ADR-0010).
    HostMismatch,
    TooLarge,
    IdempotencyMismatch,
    /// Text is not a lossless round trip in the file's encoding (spec §15.2).
    EncodingMismatch,
    Locked,
    Busy,
    UnsupportedFeature,
    Unavailable,
    Internal,
}

impl ErrorCode {
    /// HTTP status for this code. The mapping is normative.
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::BadRequest | ErrorCode::UnknownField | ErrorCode::UnknownPlaceholder => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::Forbidden => 403,
            ErrorCode::NotFound | ErrorCode::UnsupportedOp => 404,
            ErrorCode::Exists | ErrorCode::Conflict | ErrorCode::HostMismatch => 409,
            ErrorCode::TooLarge => 413,
            ErrorCode::IdempotencyMismatch | ErrorCode::EncodingMismatch => 422,
            ErrorCode::Locked => 423,
            ErrorCode::Busy => 429,
            ErrorCode::UnsupportedFeature => 501,
            ErrorCode::Unavailable => 503,
            ErrorCode::Internal => 500,
        }
    }

    /// Whether the identical request may be retried as-is.
    pub fn retry(self) -> bool {
        matches!(self, ErrorCode::Busy | ErrorCode::Unavailable)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: ErrorCode,
    pub msg: String,
    pub retry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, msg: impl Into<String>) -> Self {
        ErrorBody { error: ErrorDetail { code, msg: msg.into(), retry: code.retry(), detail: None } }
    }

    pub fn with_detail(mut self, detail: serde_json::Value) -> Self {
        self.error.detail = Some(detail);
        self
    }
}
