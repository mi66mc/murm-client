mod cache;
mod events;
mod profiles;
mod query;
mod relays;
mod social;

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::publication::{Publication, PublicationReference};
use crate::transport::Filter;

const CRYPTO_SCHEMA_KEY: &str = "crypto_schema_version";
const CRYPTO_SCHEMA_ML_DSA_65_V1: &str = "ml-dsa-65-v1";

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
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), CoreError> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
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
                received_at INTEGER NOT NULL,
                thread_root TEXT,
                reply_to TEXT,
                title TEXT,
                preview TEXT,
                size_bytes INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_events_kind_created
                ON events(kind, created_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_pub
                ON events(signer, kind, publication, revision DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_kind_signer
                ON events(kind, signer);
            CREATE INDEX IF NOT EXISTS idx_events_received
                ON events(received_at DESC, created_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_kind_received
                ON events(kind, received_at DESC, created_at DESC, id DESC);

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
        self.migrate_crypto_schema_if_needed()?;
        self.ensure_event_index_columns()?;
        Ok(())
    }

    /// Ensures newly added indexed metadata columns exist on pre-existing `events` tables
    /// and backfills any unpopulated rows once.
    fn ensure_event_index_columns(&self) -> Result<(), CoreError> {
        let mut existing = HashSet::new();
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(events)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for name in rows {
                existing.insert(name?);
            }
        }

        let additions = [
            ("thread_root", "ALTER TABLE events ADD COLUMN thread_root TEXT"),
            ("reply_to", "ALTER TABLE events ADD COLUMN reply_to TEXT"),
            ("title", "ALTER TABLE events ADD COLUMN title TEXT"),
            ("preview", "ALTER TABLE events ADD COLUMN preview TEXT"),
            ("size_bytes", "ALTER TABLE events ADD COLUMN size_bytes INTEGER"),
        ];
        for (col, ddl) in additions {
            if !existing.contains(col) {
                self.conn.execute(ddl, [])?;
            }
        }

        self.conn.execute_batch(
            r#"
            CREATE INDEX IF NOT EXISTS idx_events_thread_root
                ON events(kind, thread_root, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_events_reply_to
                ON events(kind, reply_to, created_at ASC);
            "#,
        )?;

        // Backfill metadata columns once for any rows written before this schema upgrade.
        let pending: Vec<(String, i64, String)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id, kind, raw_json FROM events WHERE size_bytes IS NULL")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            list
        };

        if !pending.is_empty() {
            let tx = self.conn.unchecked_transaction()?;
            {
                let mut upd = tx.prepare(
                    r#"
                    UPDATE events
                    SET thread_root = ?1, reply_to = ?2, title = ?3, preview = ?4, size_bytes = ?5
                    WHERE id = ?6
                    "#,
                )?;
                for (id, kind, raw_json) in pending {
                    let meta = cache::extract_event_index_meta(kind, &raw_json);
                    upd.execute(params![
                        meta.thread_root,
                        meta.reply_to,
                        meta.title,
                        meta.preview,
                        raw_json.len() as i64,
                        id
                    ])?;
                }
            }
            tx.commit()?;
        }
        Ok(())
    }

    /// Ensures a pre-existing SQLite database from the legacy Ed25519 draft never retains
    /// incompatible 8-field Ed25519 events, delegations, high-water marks, or sync cursors
    /// (MIP-02 forbids accepting or converting old Ed25519 events).
    /// Preserves user relays, settings, and unsigned local drafts.
    fn migrate_crypto_schema_if_needed(&self) -> Result<(), CoreError> {
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![CRYPTO_SCHEMA_KEY],
                |row| row.get(0),
            )
            .optional()?;

        if current.as_deref() == Some(CRYPTO_SCHEMA_ML_DSA_65_V1) {
            return Ok(());
        }

        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch(
            r#"
            DELETE FROM outbox_queue;
            DELETE FROM events;
            DELETE FROM delegations;
            DELETE FROM revocations;
            DELETE FROM entity_high_water;
            DELETE FROM publication_high_water;
            DELETE FROM sync_cursors;
            DELETE FROM starred_publications;
            "#,
        )?;
        tx.execute(
            r#"
            INSERT INTO settings (key, value) VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            "#,
            params![CRYPTO_SCHEMA_KEY, CRYPTO_SCHEMA_ML_DSA_65_V1],
        )?;
        tx.commit()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    #[test]
    fn upgrades_legacy_ed25519_db_preserving_relays_settings_and_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("murm.db");

        // Simulate a legacy Ed25519 database (no crypto_schema_version marker, 8-field event stored)
        {
            let store = LocalStore::open(&db_path).unwrap();
            store
                .add_relay("local", "http://127.0.0.1:8080", None)
                .unwrap();
            let mut cfg = ClientSettings::default();
            cfg.tor_fail_closed = true;
            store.save_settings(&cfg).unwrap();
            store
                .save_draft(&LocalDraft {
                    id: None,
                    profile_pubkey: "legacy".to_string(),
                    publication: "my-draft".to_string(),
                    title: Some("Draft".to_string()),
                    summary: None,
                    topics: vec![],
                    language: None,
                    references: vec![],
                    content: "Keep me!".to_string(),
                    pow_bits: 0,
                    updated_at: 100,
                })
                .unwrap();

            // Inject a legacy 8-field Ed25519 event and remove the schema marker
            let legacy_event = r#"{"version":1,"id":"945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791","signer":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","created_at":1710000000,"kind":1,"header":{"publication":"hello-murm","revision":1,"status":"published"},"content":"Hello Murm.","signature":"d30f034ebad9ab92134afa4949a64620c16544c220deaf0cfdb76797629b8c87570834b45f8602cec2bf5e7629a4953489ae1177dcfb9d86b1d6c0f2181cf200"}"#;
            store
                .conn
                .execute(
                    "INSERT INTO events (id, signer, kind, created_at, publication, revision, status, raw_json, received_at) VALUES (?1, ?2, 1, 1710000000, 'hello-murm', 1, 'published', ?3, 1710000000)",
                    params![
                        "945708370d265a3825922c890b2ac7f09fb0d5a68fa5e12e9b768ec0e3790791",
                        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                        legacy_event
                    ],
                )
                .unwrap();
            store
                .conn
                .execute(
                    "DELETE FROM settings WHERE key = ?1",
                    params![CRYPTO_SCHEMA_KEY],
                )
                .unwrap();
        }

        // Reopen with ML-DSA-65 client: legacy 8-field event is purged; relays, settings & drafts survive
        let upgraded = LocalStore::open(&db_path).unwrap();
        assert!(upgraded.list_all_events().unwrap().is_empty());
        assert!(
            upgraded
                .query_local_publications_page(&LocalQueryOptions::default())
                .unwrap()
                .items
                .is_empty()
        );
        assert_eq!(upgraded.list_relays().unwrap().len(), 1);
        assert!(upgraded.load_settings().unwrap().tor_fail_closed);
        assert_eq!(upgraded.list_drafts("legacy").unwrap().len(), 1);
    }

    #[test]
    fn indexed_profiles_comments_and_cache_filters_avoid_cross_leakage() {
        use crate::keys::IdentityKey;
        use crate::publication::PublicationStatus;
        use crate::social::{CommentDraft, ProfileDraft};

        let store = LocalStore::open_in_memory().unwrap();
        let alice = IdentityKey::generate();
        let bob = IdentityKey::generate();
        let alice_pk = alice.signer_hex();
        let bob_pk = bob.signer_hex();

        let p_alice = ProfileDraft {
            revision: 1,
            status: PublicationStatus::Published,
            name: Some("alice".to_string()),
            display_name: Some("Alice".to_string()),
            about: None,
            website: None,
            avatar: None,
            links: vec![],
            delegation: None,
        }
        .into_unsigned_event(alice_pk.clone(), 1710000000)
        .unwrap()
        .sign(&alice)
        .unwrap();

        let p_bob = ProfileDraft {
            revision: 1,
            status: PublicationStatus::Published,
            name: Some("bob".to_string()),
            display_name: Some("Bob".to_string()),
            about: None,
            website: None,
            avatar: None,
            links: vec![],
            delegation: None,
        }
        .into_unsigned_event(bob_pk.clone(), 1710000001)
        .unwrap()
        .sign(&bob)
        .unwrap();

        store.put_verified_event(&p_alice).unwrap();
        store.put_verified_event(&p_bob).unwrap();

        // Scoped signer profile lookup returns ONLY requested author
        let only_alice = store
            .list_author_profiles_for_signers(&[alice_pk.clone()])
            .unwrap();
        assert_eq!(only_alice.len(), 1);
        assert_eq!(only_alice.get(&alice_pk).unwrap().name.as_deref(), Some("alice"));
        assert!(store.has_cached_profile_for_signer(&alice_pk).unwrap());
        assert!(!store.has_cached_profile_for_signer(&"0".repeat(64)).unwrap());

        // Indexed comment lookup isolates thread_root cleanly
        let root_a = "1".repeat(64);
        let root_b = "2".repeat(64);
        let c_a = CommentDraft {
            comment: "c-a".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            reply_to: root_a.clone(),
            root: Some(root_a.clone()),
            language: None,
            content: Some("Thread A comment".to_string()),
            delegation: None,
        }
        .into_unsigned_event(alice_pk.clone(), 1710000010)
        .unwrap()
        .sign(&alice)
        .unwrap();
        let c_b = CommentDraft {
            comment: "c-b".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            reply_to: root_b.clone(),
            root: Some(root_b.clone()),
            language: None,
            content: Some("Thread B comment".to_string()),
            delegation: None,
        }
        .into_unsigned_event(bob_pk, 1710000011)
        .unwrap()
        .sign(&bob)
        .unwrap();

        store.put_verified_event(&c_a).unwrap();
        store.put_verified_event(&c_b).unwrap();

        let thread_a = store.list_comments_for_root(&root_a, false).unwrap();
        assert_eq!(thread_a.len(), 1);
        assert_eq!(thread_a[0].comment, "c-a");

        // SQL-pushed cache filter matches kind & signer cleanly using indexed metadata columns
        let page = store
            .list_cached_events_page(
                &CacheFilter {
                    kinds: vec![2],
                    signer: Some(alice_pk[..12].to_string()),
                    ..Default::default()
                },
                &[],
                None,
            )
            .unwrap();
        assert_eq!(page.total_matched, 1);
        assert_eq!(page.items[0].event_id, c_a.id);
        assert!(page.items[0].size_bytes > 7000);
    }
}
