use rusqlite::{OptionalExtension, params};

use crate::error::CoreError;

use super::{ClientSettings, LocalStore, OutboxItem, RelayConfig, RelayTransport, unix_now};

impl LocalStore {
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

    // --- Settings & active profile ---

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
