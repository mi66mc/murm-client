use serde::{Deserialize, Serialize};
use thiserror::Error;

/// RFC 9457 Problem Details returned by a Murm relay (MIP-03).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_bits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_expires_at: Option<i64>,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),

    #[error("invalid event: {0}")]
    InvalidEvent(String),

    #[error("invalid event id: expected {expected}, got {actual}")]
    InvalidId { expected: String, actual: String },

    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("unsupported version: {0}")]
    UnsupportedVersion(i64),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("proof-of-work required: {required_bits} bits")]
    PowRequired {
        required_bits: u32,
        challenge: Option<String>,
        challenge_expires_at: Option<i64>,
    },

    #[error("relay error ({status} {code}): {detail}")]
    RelayProblem {
        status: u16,
        code: String,
        detail: String,
        problem: ProblemDetails,
    },

    #[error("transport error: {0}")]
    Transport(String),

    #[error("fail-closed privacy violation prevented: {0}")]
    FailClosed(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("keystore error: {0}")]
    KeyStore(String),

    #[error("bundle error: {0}")]
    Bundle(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for CoreError {
    fn from(err: rusqlite::Error) -> Self {
        CoreError::Storage(err.to_string())
    }
}
