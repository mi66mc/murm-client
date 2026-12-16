mod cache;
mod events;
mod profiles;
mod query;
mod relays;
mod social;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::publication::{Publication, PublicationReference};
use crate::transport::Filter;

pub use cache::{
    AutoCleanupSchedule, CacheDateField, CacheFilter, CacheKindCount, CachePurgeReport, CacheStats,
    CachedEventSummary, CachedEventsPage,
};
pub use query::matches_filters;

/// Transport classification for configured relays (MIP-06 / MIP-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayTransport {
    Https,
    StealthHttps,
    Onion,
}

impl RelayTransport {
    pub fn as_str(&self) -> &'static str {
        match self {
            RelayTransport::Https => "https",
            RelayTransport::StealthHttps => "stealth-https",
            RelayTransport::Onion => "onion",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "stealth-https" => RelayTransport::StealthHttps,
            "onion" => RelayTransport::Onion,
            _ => RelayTransport::Https,
        }
    }

    /// Infers transport type from a relay base URL.
    pub fn infer_from_url(base_url: &str) -> Self {
        if let Ok(parsed) = url::Url::parse(base_url) {
            if let Some(host) = parsed.host_str() {
                if host.ends_with(".onion") {
                    return RelayTransport::Onion;
                }
            }
            if parsed.path().trim_matches('/').len() >= 16 {
                return RelayTransport::StealthHttps;
            }
        }
        RelayTransport::Https
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub id: i64,
    pub name: String,
    pub base_url: String,
    pub transport: RelayTransport,
    pub enabled: bool,
    pub last_synced_at: Option<i64>,
    pub last_info_json: Option<String>,
}

/// Local client privacy & PoW preferences (MIP-09).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSettings {
    /// When true, ALL network traffic MUST traverse `socks5_proxy` (`socks5h://`) fail-closed.
    pub tor_fail_closed: bool,
    /// SOCKS5 proxy address (e.g. `socks5h://127.0.0.1:9050` or `socks5h://127.0.0.1:9150`).
    pub socks5_proxy: String,
    /// Maximum submission PoW difficulty the client will automatically solve on `422 pow_required`.
    pub auto_pow_max_bits: u32,
    /// Optional default event-bound `header.pow` bits mined on authored events (0 = off).
    pub default_event_pow_bits: u32,
    /// Optional timestamp coarsening interval in seconds (0 = exact time, e.g. 600 = 10 min per MIP-09).
    pub timestamp_coarsening_seconds: i64,
}

impl Default for ClientSettings {
    fn default() -> Self {
        Self {
            tor_fail_closed: false,
            socks5_proxy: "socks5h://127.0.0.1:9050".to_string(),
            auto_pow_max_bits: 22,
            default_event_pow_bits: 0,
            timestamp_coarsening_seconds: 0,
        }
    }
}

/// Queued outbound signed event waiting to be delivered to relays (offline-first queue).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub event_id: String,
    pub created_at: i64,
    pub attempts: i64,
    pub last_error: Option<String>,
}

/// Logical publication key starred locally by a profile (never sent to relays).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarredKey {
    pub signer: String,
    pub publication: String,
    pub starred_at: i64,
}

/// Unsigned local draft saved in SQLite before signing & publishing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDraft {
    pub id: Option<i64>,
    pub profile_pubkey: String,
    pub publication: String,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub topics: Vec<String>,
    pub language: Option<String>,
    pub references: Vec<PublicationReference>,
    pub content: String,
    pub pow_bits: u32,
    pub updated_at: i64,
}

/// View projection mode matching MIP-03 (`current` vs raw historical revisions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryViewMode {
    #[default]
    Current,
    Raw,
}

/// Unified publication result item returned by both `view: current` and `raw` queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryResultItem {
    pub current: Publication,
    pub revision_count: usize,
    pub has_conflict: bool,
    pub conflicting_event_ids: Vec<String>,
    pub is_raw_view: bool,
}

/// Paginated result for local SQLite publication queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalQueryPage {
    pub items: Vec<QueryResultItem>,
    pub total: usize,
    pub has_more: bool,
}

/// Local SQLite query options mirroring full MIP-03 + MIP-04 filter semantics plus local text search & stars.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalQueryOptions {
    #[serde(default)]
    pub filters: Vec<Filter>,
    #[serde(default)]
    pub view: QueryViewMode,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: usize,
    /// When set, restrict results to publications starred by this profile pubkey.
    #[serde(default)]
    pub starred_by_profile: Option<String>,
    /// Local-only case-insensitive search across slug, title, summary, topics, signer, and content.
    #[serde(default)]
    pub search_text: Option<String>,
}

/// Local SQLite database storing verified events, anti-rollback high-water state,
/// configured relays, sync cursors, offline outbox queue, stars, drafts, and settings.
pub struct LocalStore {
    pub(super) conn: Connection,
}

impl LocalStore {
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), CoreError> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY NOT NULL,
                signer TEXT NOT NULL,
                kind INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                publication TEXT,
                revision INTEGER,
                status TEXT,
                raw_json TEXT NOT NULL,
                received_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_kind_created
                ON events(kind, created_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_pub
                ON events(signer, kind, publication, revision DESC, id DESC);

            CREATE TABLE IF NOT EXISTS publication_high_water (
                signer TEXT NOT NULL,
                kind INTEGER NOT NULL,
                publication TEXT NOT NULL,
                max_revision INTEGER NOT NULL,
                max_event_id TEXT NOT NULL,
                status TEXT NOT NULL,
                PRIMARY KEY (signer, kind, publication)
            );

            CREATE TABLE IF NOT EXISTS relays (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL UNIQUE,
                transport TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_synced_at INTEGER,
                last_info_json TEXT
            );

            CREATE TABLE IF NOT EXISTS sync_cursors (
                relay_url TEXT NOT NULL,
                filter_hash TEXT NOT NULL,
                cursor TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (relay_url, filter_hash)
            );

            CREATE TABLE IF NOT EXISTS outbox_queue (
                event_id TEXT PRIMARY KEY NOT NULL,
                queued_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS starred_publications (
                profile_pubkey TEXT NOT NULL,
                signer TEXT NOT NULL,
                kind INTEGER NOT NULL,
                publication TEXT NOT NULL,
                starred_at INTEGER NOT NULL,
                PRIMARY KEY (profile_pubkey, signer, kind, publication)
            );

            CREATE TABLE IF NOT EXISTS local_drafts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_pubkey TEXT NOT NULL,
                publication TEXT NOT NULL,
                title TEXT,
                summary TEXT,
                topics_json TEXT NOT NULL,
                language TEXT,
                references_json TEXT NOT NULL,
                content TEXT NOT NULL,
                pow_bits INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_local_drafts_profile
                ON local_drafts(profile_pubkey, updated_at DESC);

            CREATE TABLE IF NOT EXISTS delegations (
                delegation_id TEXT PRIMARY KEY NOT NULL,
                master TEXT NOT NULL,
                delegate TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_delegations_master
                ON delegations(master);
            CREATE INDEX IF NOT EXISTS idx_delegations_delegate
                ON delegations(delegate);

            CREATE TABLE IF NOT EXISTS revocations (
                event_id TEXT PRIMARY KEY NOT NULL,
                master TEXT NOT NULL,
                revoked_delegation TEXT,
                revoked_delegate TEXT,
                raw_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_revocations_master
                ON revocations(master);

            CREATE TABLE IF NOT EXISTS entity_high_water (
                logical_author TEXT NOT NULL,
                kind INTEGER NOT NULL,
                slot TEXT NOT NULL,
                max_revision INTEGER NOT NULL,
                max_event_id TEXT NOT NULL,
                status TEXT NOT NULL,
                winning_signer TEXT NOT NULL,
                winning_delegation_id TEXT,
                PRIMARY KEY (logical_author, kind, slot)
            );
            "#,
        )?;
        Ok(())
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Applies optional MIP-09 timestamp coarsening (e.g. rounding down to 10-minute boundaries).
pub fn coarsen_timestamp(ts: i64, coarsen_seconds: i64) -> i64 {
    if coarsen_seconds <= 1 {
        return ts;
    }
    (ts / coarsen_seconds) * coarsen_seconds
}
