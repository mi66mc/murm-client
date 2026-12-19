use rusqlite::{OptionalExtension, params};

use crate::delegation::{KIND_DELEGATION, KIND_REVOCATION, parse_delegation, parse_revocation};
use crate::error::CoreError;
use crate::event::{Event, validate_known_kind};
use crate::publication::{
    CurrentPublication, KIND_PUBLICATION, Publication, PublicationStatus, parse_publication,
    resolve_current_publications,
};

use super::cache::extract_event_index_meta;
use super::social::extract_versioned_slot;
use super::{LocalStore, unix_now};

impl LocalStore {
    /// Persists a verified event and updates MIP-04/MIP-10 anti-rollback & revocation-safe high-water state.
    /// Returns `true` if newly inserted, `false` if already present.
    pub fn put_verified_event(&self, event: &Event) -> Result<bool, CoreError> {
        validate_known_kind(event)?;
        let now = unix_now();
        let canonical = event.to_canonical_json();

        let versioned = extract_versioned_slot(event)?;
        let (pub_slug, rev, status) = match &versioned {
            Some((slot, r, st)) => (
                if slot.is_empty() { None } else { Some(slot.clone()) },
                Some(*r),
                Some(st.clone()),
            ),
            None => (None, None, None),
        };

        let meta = extract_event_index_meta(event.kind, &canonical);
        let size_bytes = canonical.len() as i64;

        let inserted = self.conn.execute(
            r#"
            INSERT OR IGNORE INTO events
                (id, signer, kind, created_at, publication, revision, status, raw_json, received_at,
                 thread_root, reply_to, title, preview, size_bytes)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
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
                now,
                meta.thread_root,
                meta.reply_to,
                meta.title,
                meta.preview,
                size_bytes
            ],
        )? > 0;

        if event.kind == KIND_DELEGATION {
            let grant = parse_delegation(event)?;
            self.conn.execute(
                r#"
                INSERT OR IGNORE INTO delegations
                    (delegation_id, master, delegate, raw_json, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5)
                "#,
                params![
                    grant.delegation_id,
                    grant.master,
                    grant.delegate,
                    canonical,
                    grant.created_at
                ],
            )?;
            self.recompute_high_water_for_master(&grant.master)?;
        } else if event.kind == KIND_REVOCATION {
            let rev_ev = parse_revocation(event)?;
            self.conn.execute(
                r#"
                INSERT OR IGNORE INTO revocations
                    (event_id, master, revoked_delegation, revoked_delegate, raw_json, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
                params![
                    rev_ev.event_id,
                    rev_ev.master,
                    rev_ev.revoked_delegation,
                    rev_ev.revoked_delegate,
                    canonical,
                    rev_ev.created_at
                ],
            )?;
            self.recompute_high_water_for_master(&rev_ev.master)?;
        } else if let Some((slot, revision, st)) = versioned {
            let resolver = self.build_delegation_resolver()?;
            let auth = resolver.resolve(event);
            if !auth.is_revoked_or_invalid_delegate {
                self.upsert_entity_high_water(
                    &auth.logical_author,
                    event.kind,
                    &slot,
                    revision,
                    &event.id,
                    &st,
                    &event.signer,
                    auth.delegation_id.as_deref(),
                )?;
            }
        }

        Ok(inserted)
    }

    pub(super) fn update_high_water(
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
            Some(json) => Ok(Some(Event::from_stored_json(&json)?)),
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
            events.push(Event::from_stored_json(&raw)?);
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
            events.push(Event::from_stored_json(&raw)?);
        }
        Ok(events)
    }

    /// Returns resolved `view: current` MIP-04 publications with MIP-10 revocation-safe precedence & anti-rollback.
    pub fn list_current_publications(
        &self,
        include_withdrawn: bool,
        topic_filter: Option<&str>,
        language_filter: Option<&str>,
        signer_filter: Option<&str>,
    ) -> Result<Vec<CurrentPublication>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM events WHERE kind = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![KIND_PUBLICATION], |row| row.get::<_, String>(0))?;
        let mut pubs = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate {
                continue;
            }
            if let Ok(mut parsed) = parse_publication(&ev) {
                parsed.logical_author = auth.logical_author;
                parsed.delegation_id = auth.delegation_id;
                pubs.push(parsed);
            }
        }

        let resolved = resolve_current_publications(pubs);
        let mut out = Vec::new();
        for item in resolved {
            if let Some((hw_rev, hw_id)) = self.get_entity_high_water(
                &item.current.logical_author,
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
                if item.current.logical_author != signer && item.current.signer != signer {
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

    /// Lists all non-revoked stored revisions for a logical publication `(logical_author, kind=1, publication)`.
    pub fn list_publication_revisions(
        &self,
        logical_author: &str,
        publication: &str,
    ) -> Result<Vec<Publication>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self.conn.prepare(
            r#"
            SELECT raw_json FROM events
            WHERE kind = ?1 AND publication = ?2
            ORDER BY revision DESC, id DESC
            "#,
        )?;
        let rows = stmt.query_map(params![KIND_PUBLICATION, publication], |row| {
            row.get::<_, String>(0)
        })?;
        let mut revs = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate {
                continue;
            }
            if auth.logical_author != logical_author && ev.signer != logical_author {
                continue;
            }
            let mut parsed = parse_publication(&ev)?;
            parsed.logical_author = auth.logical_author;
            parsed.delegation_id = auth.delegation_id;
            revs.push(parsed);
        }
        Ok(revs)
    }

    /// Returns the next revision number (`highest_known + 1`, or `1` if new) for a publication.
    pub fn next_revision_for(&self, signer: &str, publication: &str) -> Result<i64, CoreError> {
        self.next_revision_for_kind(signer, KIND_PUBLICATION, publication)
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
