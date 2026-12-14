use serde::{Deserialize, Serialize};

use crate::event::Event;
use crate::json::JsonValue;

/// MIP-03 header condition inside a filter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderCondition {
    pub path: String,
    pub op: String,
    pub value: JsonValue,
}

/// MIP-03 query/sync filter object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<Vec<HeaderCondition>>,
}

/// MIP-03 `POST /events/query` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventQuery {
    pub filters: Vec<Filter>,
    pub limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
}

/// MIP-03 `POST /events/sync` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRequest {
    pub filters: Vec<Filter>,
    pub cursor: Option<String>,
    pub limit: i64,
}

/// Verified `POST /events/query` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResponse {
    pub events: Vec<Event>,
    pub next_cursor: Option<String>,
}

/// Verified `POST /events/sync` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub events: Vec<Event>,
    pub cursor: String,
    pub has_more: bool,
}

/// Result of `POST /events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishOutcome {
    pub id: String,
    pub status: String,
    pub retain_until: Option<i64>,
    pub pow_solved_bits: Option<u32>,
}

/// Result of `GET /events/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FetchEventOutcome {
    NotModified,
    Found { event: Event, etag: Option<String> },
}

/// Parsed subset of `GET /info` (preserving full JSON for inspection).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    pub protocol: String,
    pub versions: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_pubkey: Option<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub accepted_kinds: Vec<i64>,
    #[serde(default)]
    pub validated_kinds: Vec<i64>,
    #[serde(default)]
    pub accept_unknown_kinds: bool,
    #[serde(default)]
    pub supports_relay_announcements: bool,
    #[serde(default)]
    pub supports_delegation: bool,
    pub raw_json: String,
}
