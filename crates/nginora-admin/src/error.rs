//! Structured OpenAPI 3.1 error envelopes and HTTP status mapping for `nginora-admin`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nginora_config::{Diagnostic, Severity};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Diagnostic item schema matching `components.schemas.DiagnosticItem` in `openapi-admin-v1.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticItem {
    /// Stable diagnostic code (`NGN-E*`, `NGN-W*`, `NGN-I*`).
    pub code: String,
    /// Severity level (`error`, `warning`, `info`).
    pub severity: String,
    /// Human-readable message.
    pub message: String,
    /// Optional source file label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Optional 1-based line number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Optional 1-based column number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Optional actionable remediation hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl From<&Diagnostic> for DiagnosticItem {
    fn from(diag: &Diagnostic) -> Self {
        let severity = match diag.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        let (file, line, column) = match diag.span {
            Some(span) => (
                Some(format!("file:{}", span.file_id.0)),
                Some(span.line),
                Some(span.col),
            ),
            None => (None, None, None),
        };
        Self {
            code: diag.code.as_str().to_owned(),
            severity: severity.to_owned(),
            message: diag.message.clone(),
            file,
            line,
            column,
            hint: diag.help.clone(),
        }
    }
}

/// Inner error object of [`ErrorEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable Nginora error code.
    pub code: String,
    /// Sanitized human-readable error message.
    pub message: String,
    /// Current active snapshot epoch, included on `409 Conflict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_epoch: Option<u64>,
    /// Optional structured configuration diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<DiagnosticItem>,
}

/// Canonical error envelope matching `components.schemas.ErrorEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    /// Structured error payload.
    pub error: ErrorBody,
}

/// Typed Control Plane errors mapped cleanly to HTTP responses.
#[derive(Debug, Error)]
pub enum AdminError {
    /// Missing or invalid authentication credentials (`401 Unauthorized`).
    #[error("authentication required: {message}")]
    Unauthorized {
        /// Diagnostic error code.
        code: String,
        /// Sanitized explanation.
        message: String,
    },
    /// Authenticated caller lacks required RBAC role or config forbids operation (`403 Forbidden`).
    #[error("forbidden: {message}")]
    Forbidden {
        /// Diagnostic error code.
        code: String,
        /// Sanitized explanation.
        message: String,
    },
    /// Requested resource (upstream, server, ban, epoch, cert, cache zone) not found (`404 Not Found`).
    #[error("not found: {message}")]
    NotFound {
        /// Diagnostic error code.
        code: String,
        /// Sanitized explanation.
        message: String,
    },
    /// Malformed request query, header, or JSON payload (`400 Bad Request`).
    #[error("bad request: {message}")]
    BadRequest {
        /// Diagnostic error code.
        code: String,
        /// Sanitized explanation.
        message: String,
    },
    /// Optimistic concurrency `If-Match` epoch mismatch (`409 Conflict`).
    #[error("epoch conflict: expected {expected}, current {current}")]
    EpochConflict {
        /// Epoch provided by caller in `If-Match`.
        expected: u64,
        /// Active snapshot epoch.
        current: u64,
    },
    /// Configuration or payload validation failure (`422 Unprocessable Entity`).
    #[error("validation failed: {message}")]
    Validation {
        /// Diagnostic error code.
        code: String,
        /// Summary message.
        message: String,
        /// Detailed diagnostics list.
        diagnostics: Vec<DiagnosticItem>,
    },
    /// Too many failed authentication attempts (`429 Too Many Requests`).
    #[error("rate limited: {message}")]
    RateLimited {
        /// Diagnostic error code.
        code: String,
        /// Sanitized explanation.
        message: String,
        /// Suggested retry wait in seconds (`Retry-After`).
        retry_after_secs: u64,
    },
    /// Server startup or internal Control Plane failure (`500 Internal Server Error`).
    #[error("internal control plane error: {message}")]
    Internal {
        /// Diagnostic error code.
        code: String,
        /// Sanitized summary (never exposes internal secrets or stack traces).
        message: String,
    },
}

impl AdminError {
    /// Returns the HTTP [`StatusCode`] associated with this error.
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized { .. } => StatusCode::UNAUTHORIZED,
            Self::Forbidden { .. } => StatusCode::FORBIDDEN,
            Self::NotFound { .. } => StatusCode::NOT_FOUND,
            Self::BadRequest { .. } => StatusCode::BAD_REQUEST,
            Self::EpochConflict { .. } => StatusCode::CONFLICT,
            Self::Validation { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Converts this error into an OpenAPI [`ErrorEnvelope`].
    #[must_use]
    pub fn to_envelope(&self) -> ErrorEnvelope {
        let body = match self {
            Self::Unauthorized { code, message }
            | Self::Forbidden { code, message }
            | Self::NotFound { code, message }
            | Self::BadRequest { code, message }
            | Self::RateLimited { code, message, .. }
            | Self::Internal { code, message } => ErrorBody {
                code: code.clone(),
                message: message.clone(),
                current_epoch: None,
                diagnostics: Vec::new(),
            },
            Self::EpochConflict { expected, current } => ErrorBody {
                code: "NGN-E0409".to_owned(),
                message: format!(
                    "If-Match epoch mismatch: expected {expected}, active epoch is {current}"
                ),
                current_epoch: Some(*current),
                diagnostics: Vec::new(),
            },
            Self::Validation {
                code,
                message,
                diagnostics,
            } => ErrorBody {
                code: code.clone(),
                message: message.clone(),
                current_epoch: None,
                diagnostics: diagnostics.clone(),
            },
        };
        ErrorEnvelope { error: body }
    }

    /// Convenience constructor for `401 Unauthorized`.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized {
            code: "NGN-E0401".to_owned(),
            message: message.into(),
        }
    }

    /// Convenience constructor for `403 Forbidden`.
    #[must_use]
    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Forbidden {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Convenience constructor for `404 Not Found`.
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound {
            code: "NGN-E0404".to_owned(),
            message: message.into(),
        }
    }

    /// Convenience constructor for `400 Bad Request`.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest {
            code: "NGN-E0400".to_owned(),
            message: message.into(),
        }
    }

    /// Convenience constructor for `422 Unprocessable Entity`.
    #[must_use]
    pub fn validation(
        code: impl Into<String>,
        message: impl Into<String>,
        diagnostics: Vec<DiagnosticItem>,
    ) -> Self {
        Self::Validation {
            code: code.into(),
            message: message.into(),
            diagnostics,
        }
    }

    /// Convenience constructor for `429 Too Many Requests`.
    #[must_use]
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::RateLimited {
            code: "NGN-E0429".to_owned(),
            message: message.into(),
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    /// Convenience constructor for `500 Internal Server Error`.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            code: "NGN-E0500".to_owned(),
            message: message.into(),
        }
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let retry_after = match &self {
            Self::RateLimited {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        };
        let status = self.status_code();
        let envelope = self.to_envelope();
        let mut resp = (status, Json(envelope)).into_response();
        if let Some(secs) = retry_after
            && let Ok(val) = axum::http::HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        resp
    }
}
