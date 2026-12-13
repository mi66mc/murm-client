use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::event::Event;
use crate::publication::{
    CurrentPublication, KIND_PUBLICATION, Publication, parse_publication,
    resolve_current_publications,
};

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

/// Local SQLite database storing verified events, anti-rollback high-water state,
/// configured relays, sync cursors, offline outbox queue, and settings.
pub struct LocalStore {
    conn: Connection,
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

            -- MIP-04 local anti-rollback high-water state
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
            "#,
        )?;
        Ok(())
    }

    /// Persists a verified event and updates MIP-04 anti-rollback high-water state atomically.
    /// Returns `true` if newly inserted, `false` if already present.
    pub fn put_verified_event(&self, event: &Event) -> Result<bool, CoreError> {
        let now = unix_now();
        let canonical = event.to_canonical_json();

        let (pub_slug, rev, status) = if event.kind == KIND_PUBLICATION {
            let parsed = parse_publication(event)?;
            (
                Some(parsed.publication),
                Some(parsed.revision),
                Some(parsed.status.as_str().to_string()),
            )
        } else {
            (None, None, None)
        };

        let inserted = self.conn.execute(
            r#"
            INSERT OR IGNORE INTO events
                (id, signer, kind, created_at, publication, revision, status, raw_json, received_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                event.id,
                event.signer,
                event.kind,
                event.created_at,
                pub_slug,
                rev,
                status,
                canonical,
                now
            ],
        )? > 0;

        if let (Some(slug), Some(revision), Some(st)) = (pub_slug, rev, status) {
            self.update_high_water(&event.signer, event.kind, &slug, revision, &event.id, &st)?;
        }

        Ok(inserted)
    }

    fn update_high_water(
        &self,
        signer: &str,
        kind: i64,
        publication: &str,
        revision: i64,
        event_id: &str,
        status: &str,
    ) -> Result<(), CoreError> {
        let existing: Option<(i64, String)> = self
            .conn
            .query_row(
                r#"
                SELECT max_revision, max_event_id FROM publication_high_water
                WHERE signer = ?1 AND kind = ?2 AND publication = ?3
                "#,
                params![signer, kind, publication],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let should_update = match existing {
            None => true,
            Some((cur_rev, cur_id)) => {
                revision > cur_rev || (revision == cur_rev && event_id > cur_id.as_str())
            }
        };

        if should_update {
            self.conn.execute(
                r#"
                INSERT INTO publication_high_water
                    (signer, kind, publication, max_revision, max_event_id, status)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(signer, kind, publication) DO UPDATE SET
                    max_revision = excluded.max_revision,
                    max_event_id = excluded.max_event_id,
                    status = excluded.status
                "#,
                params![signer, kind, publication, revision, event_id, status],
            )?;
        }
        Ok(())
    }

    /// Returns a verified event by exact ID.
    pub fn get_event(&self, id: &str) -> Result<Option<Event>, CoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT raw_json FROM events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(Event::from_strict_json_bytes(json.as_bytes())?)),
            None => Ok(None),
        }
    }

    /// Lists all stored events ordered by `created_at DESC, id DESC`.
    pub fn list_all_events(&self) -> Result<Vec<Event>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT raw_json FROM events ORDER BY created_at DESC, id DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut events = Vec::new();
        for raw in rows {
            let raw = raw?;
            events.push(Event::from_strict_json_bytes(raw.as_bytes())?);
        }
        Ok(events)
    }

    /// Returns resolved `view: current` MIP-04 publications with anti-rollback enforcement.
    pub fn list_current_publications(
        &self,
        include_withdrawn: bool,
        topic_filter: Option<&str>,
        language_filter: Option<&str>,
        signer_filter: Option<&str>,
    ) -> Result<Vec<CurrentPublication>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM events WHERE kind = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![KIND_PUBLICATION], |row| row.get::<_, String>(0))?;
        let mut pubs = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_strict_json_bytes(raw.as_bytes())?;
            if let Ok(parsed) = parse_publication(&ev) {
                pubs.push(parsed);
            }
        }

        let resolved = resolve_current_publications(pubs);

        // Enforce local high-water anti-rollback & apply post-selection filters (MIP-04).
        let mut out = Vec::new();
        for item in resolved {
            if let Some((hw_rev, hw_id)) = self.get_high_water(
                &item.current.signer,
                KIND_PUBLICATION,
                &item.current.publication,
            )? {
                if item.current.revision < hw_rev
                    || (item.current.revision == hw_rev && item.current.event_id < hw_id)
                {
                    continue;
                }
            }

            if !include_withdrawn
                && item.current.status == crate::publication::PublicationStatus::Withdrawn
            {
                continue;
            }
            if let Some(signer) = signer_filter.filter(|s| !s.is_empty()) {
                if item.current.signer != signer {
                    continue;
                }
            }
            if let Some(topic) = topic_filter.filter(|t| !t.is_empty()) {
                if !item.current.topics.iter().any(|t| t == topic) {
                    continue;
                }
            }
            if let Some(lang) = language_filter.filter(|l| !l.is_empty()) {
                if item.current.language.as_deref() != Some(lang) {
                    continue;
                }
            }
            out.push(item);
        }
        Ok(out)
    }

    /// Lists all stored revisions for a logical publication `(signer, kind=1, publication)`.
    pub fn list_publication_revisions(
        &self,
        signer: &str,
        publication: &str,
    ) -> Result<Vec<Publication>, CoreError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT raw_json FROM events
            WHERE signer = ?1 AND kind = ?2 AND publication = ?3
            ORDER BY revision DESC, id DESC
            "#,
        )?;
        let rows = stmt.query_map(params![signer, KIND_PUBLICATION, publication], |row| {
            row.get::<_, String>(0)
        })?;
        let mut revs = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_strict_json_bytes(raw.as_bytes())?;
            revs.push(parse_publication(&ev)?);
        }
        Ok(revs)
    }

    /// Returns the next revision number (`highest_known + 1`, or `1` if new) for a publication.
    pub fn next_revision_for(&self, signer: &str, publication: &str) -> Result<i64, CoreError> {
        match self.get_high_water(signer, KIND_PUBLICATION, publication)? {
            Some((max_rev, _)) => max_rev.checked_add(1).ok_or_else(|| {
                CoreError::Validation("revision counter exhausted".to_string())
            }),
            None => Ok(1),
        }
    }

    pub fn get_high_water(
        &self,
        signer: &str,
        kind: i64,
        publication: &str,
    ) -> Result<Option<(i64, String)>, CoreError> {
        self.conn
            .query_row(
                r#"
                SELECT max_revision, max_event_id FROM publication_high_water
                WHERE signer = ?1 AND kind = ?2 AND publication = ?3
                "#,
                params![signer, kind, publication],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(CoreError::from)
    }

    // --- Relay configuration ---

    pub fn add_relay(
        &self,
        name: &str,
        base_url: &str,
        transport: Option<RelayTransport>,
    ) -> Result<RelayConfig, CoreError> {
        let normalized = base_url.trim().trim_end_matches('/').to_string();
        let parsed = url::Url::parse(&normalized)
            .map_err(|e| CoreError::Validation(format!("invalid relay URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(CoreError::Validation(
                "relay URL scheme must be http or https".to_string(),
            ));
        }

        let resolved_transport =
            transport.unwrap_or_else(|| RelayTransport::infer_from_url(&normalized));
        let display_name = if name.trim().is_empty() {
            parsed.host_str().unwrap_or("relay").to_string()
        } else {
            name.trim().to_string()
        };

        self.conn.execute(
            r#"
            INSERT INTO relays (name, base_url, transport, enabled)
            VALUES (?1, ?2, ?3, 1)
            ON CONFLICT(base_url) DO UPDATE SET
                name = excluded.name,
                transport = excluded.transport,
                enabled = 1
            "#,
            params![display_name, normalized, resolved_transport.as_str()],
        )?;

        self.get_relay_by_url(&normalized)?
            .ok_or_else(|| CoreError::Storage("failed to reload saved relay".to_string()))
    }

    pub fn get_relay_by_url(&self, base_url: &str) -> Result<Option<RelayConfig>, CoreError> {
        self.conn
            .query_row(
                r#"
                SELECT id, name, base_url, transport, enabled, last_synced_at, last_info_json
                FROM relays WHERE base_url = ?1
                "#,
                params![base_url],
                |row| {
                    Ok(RelayConfig {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        base_url: row.get(2)?,
                        transport: RelayTransport::from_str(&row.get::<_, String>(3)?),
                        enabled: row.get::<_, i64>(4)? != 0,
                        last_synced_at: row.get(5)?,
                        last_info_json: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn list_relays(&self) -> Result<Vec<RelayConfig>, CoreError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, name, base_url, transport, enabled, last_synced_at, last_info_json
            FROM relays ORDER BY id ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RelayConfig {
                id: row.get(0)?,
                name: row.get(1)?,
                base_url: row.get(2)?,
                transport: RelayTransport::from_str(&row.get::<_, String>(3)?),
                enabled: row.get::<_, i64>(4)? != 0,
                last_synced_at: row.get(5)?,
                last_info_json: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_relay(&self, id: i64) -> Result<bool, CoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM relays WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn set_relay_enabled(&self, id: i64, enabled: bool) -> Result<(), CoreError> {
        self.conn.execute(
            "UPDATE relays SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        )?;
        Ok(())
    }

    pub fn save_relay_info(&self, base_url: &str, info_json: &str) -> Result<(), CoreError> {
        self.conn.execute(
            "UPDATE relays SET last_info_json = ?1 WHERE base_url = ?2",
            params![info_json, base_url],
        )?;
        Ok(())
    }

    pub fn mark_relay_synced(&self, base_url: &str) -> Result<(), CoreError> {
        self.conn.execute(
            "UPDATE relays SET last_synced_at = ?1 WHERE base_url = ?2",
            params![unix_now(), base_url],
        )?;
        Ok(())
    }

    // --- Sync cursors ---

    pub fn get_sync_cursor(
        &self,
        relay_url: &str,
        filter_hash: &str,
    ) -> Result<Option<String>, CoreError> {
        self.conn
            .query_row(
                "SELECT cursor FROM sync_cursors WHERE relay_url = ?1 AND filter_hash = ?2",
                params![relay_url, filter_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn save_sync_cursor(
        &self,
        relay_url: &str,
        filter_hash: &str,
        cursor: &str,
    ) -> Result<(), CoreError> {
        self.conn.execute(
            r#"
            INSERT INTO sync_cursors (relay_url, filter_hash, cursor, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(relay_url, filter_hash) DO UPDATE SET
                cursor = excluded.cursor,
                updated_at = excluded.updated_at
            "#,
            params![relay_url, filter_hash, cursor, unix_now()],
        )?;
        Ok(())
    }

    pub fn clear_sync_cursor(&self, relay_url: &str, filter_hash: &str) -> Result<(), CoreError> {
        self.conn.execute(
            "DELETE FROM sync_cursors WHERE relay_url = ?1 AND filter_hash = ?2",
            params![relay_url, filter_hash],
        )?;
        Ok(())
    }

    // --- Offline outbox queue (MIP-09) ---

    pub fn enqueue_outbox(&self, event_id: &str, last_error: Option<&str>) -> Result<(), CoreError> {
        self.conn.execute(
            r#"
            INSERT INTO outbox_queue (event_id, queued_at, attempts, last_error)
            VALUES (?1, ?2, 0, ?3)
            ON CONFLICT(event_id) DO UPDATE SET
                attempts = outbox_queue.attempts + 1,
                last_error = excluded.last_error
            "#,
            params![event_id, unix_now(), last_error],
        )?;
        Ok(())
    }

    pub fn remove_from_outbox(&self, event_id: &str) -> Result<(), CoreError> {
        self.conn.execute(
            "DELETE FROM outbox_queue WHERE event_id = ?1",
            params![event_id],
        )?;
        Ok(())
    }

    pub fn list_outbox(&self) -> Result<Vec<OutboxItem>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT event_id, queued_at, attempts, last_error FROM outbox_queue ORDER BY queued_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(OutboxItem {
                event_id: row.get(0)?,
                created_at: row.get(1)?,
                attempts: row.get(2)?,
                last_error: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // --- Settings ---

    pub fn load_settings(&self) -> Result<ClientSettings, CoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'client_settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => serde_json::from_str(&json)
                .map_err(|e| CoreError::Storage(format!("corrupt settings JSON: {e}"))),
            None => Ok(ClientSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &ClientSettings) -> Result<(), CoreError> {
        let json = serde_json::to_string(settings)
            .map_err(|e| CoreError::Storage(format!("serialize settings failed: {e}")))?;
        self.conn.execute(
            r#"
            INSERT INTO settings (key, value) VALUES ('client_settings', ?1)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            "#,
            params![json],
        )?;
        Ok(())
    }

    // --- Active profile selection ---

    pub fn get_active_pubkey(&self) -> Result<Option<String>, CoreError> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'active_pubkey'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(CoreError::from)
    }

    pub fn set_active_pubkey(&self, pubkey: Option<&str>) -> Result<(), CoreError> {
        match pubkey {
            Some(pk) => {
                self.conn.execute(
                    r#"
                    INSERT INTO settings (key, value) VALUES ('active_pubkey', ?1)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    "#,
                    params![pk],
                )?;
            }
            None => {
                self.conn
                    .execute("DELETE FROM settings WHERE key = 'active_pubkey'", [])?;
            }
        }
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
    use crate::keys::IdentityKey;
    use crate::publication::{PublicationDraft, PublicationStatus};

    #[test]
    fn stores_events_resolves_current_and_enforces_outbox() {
        let store = LocalStore::open_in_memory().unwrap();
        let key = IdentityKey::generate();
        let signer = key.public_key_hex();

        let ev1 = PublicationDraft {
            publication: "my-essay".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("Draft 1".to_string()),
            summary: None,
            topics: vec!["privacy".to_string()],
            language: Some("pt-BR".to_string()),
            references: vec![],
            content: Some("Hello world".to_string()),
        }
        .into_unsigned_event(signer.clone(), 1710000000)
        .unwrap()
        .sign(&key.signing_key())
        .unwrap();

        assert!(store.put_verified_event(&ev1).unwrap());
        assert!(!store.put_verified_event(&ev1).unwrap());
        assert_eq!(store.next_revision_for(&signer, "my-essay").unwrap(), 2);

        store.enqueue_outbox(&ev1.id, Some("offline")).unwrap();
        assert_eq!(store.list_outbox().unwrap().len(), 1);
        store.remove_from_outbox(&ev1.id).unwrap();
        assert_eq!(store.list_outbox().unwrap().len(), 0);

        let current = store
            .list_current_publications(false, Some("privacy"), Some("pt-BR"), None)
            .unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].current.event_id, ev1.id);
    }
}
