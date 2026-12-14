use rusqlite::{OptionalExtension, params};

use crate::error::CoreError;
use crate::event::Event;
use crate::publication::{
    CurrentPublication, KIND_PUBLICATION, Publication, PublicationStatus, parse_publication,
    resolve_current_publications,
};

use super::{LocalStore, unix_now};

impl LocalStore {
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

    /// Lists all verified events signed by a specific signer hex pubkey.
    pub fn list_events_by_signer(&self, signer: &str) -> Result<Vec<Event>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM events WHERE signer = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![signer], |row| row.get::<_, String>(0))?;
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

            if !include_withdrawn && item.current.status == PublicationStatus::Withdrawn {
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
            Some((max_rev, _)) => max_rev
                .checked_add(1)
                .ok_or_else(|| CoreError::Validation("revision counter exhausted".to_string())),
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
}
