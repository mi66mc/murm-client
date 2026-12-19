use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{OptionalExtension, params, params_from_iter};

use crate::delegation::{
    DelegationGrant, DelegationResolver, Revocation, parse_delegation, parse_revocation,
};
use crate::discovery::{
    KIND_RELAY_ANNOUNCEMENT, KIND_RELAY_LIST, RelayAnnouncement, UserRelayList,
    parse_relay_announcement, parse_relay_list,
};
use crate::error::CoreError;
use crate::event::Event;
use crate::publication::{KIND_PUBLICATION, PublicationStatus, parse_publication};
use crate::social::{
    AuthorProfile, Comment, KIND_COMMENT, KIND_PROFILE, compare_revision_id, parse_comment,
    parse_profile,
};

use super::{LocalStore, unix_now};

impl LocalStore {
    /// Builds an in-memory order-independent MIP-10 delegation & revocation resolver.
    pub fn build_delegation_resolver(&self) -> Result<DelegationResolver, CoreError> {
        let grants = self.list_all_delegations()?;
        let revocations = self.list_all_revocations()?;
        Ok(DelegationResolver::from_records(grants, revocations))
    }

    /// Lists all verified `kind: 6` delegation grants in the local cache.
    pub fn list_all_delegations(&self) -> Result<Vec<DelegationGrant>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT raw_json FROM delegations ORDER BY created_at DESC, delegation_id DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            if let Ok(g) = parse_delegation(&ev) {
                out.push(g);
            }
        }
        Ok(out)
    }

    /// Lists all `kind: 6` delegation grants issued by `master`.
    pub fn list_delegations_for_master(
        &self,
        master: &str,
    ) -> Result<Vec<DelegationGrant>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM delegations WHERE master = ?1 ORDER BY created_at DESC, delegation_id DESC",
        )?;
        let rows = stmt.query_map(params![master], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            if let Ok(g) = parse_delegation(&ev) {
                out.push(g);
            }
        }
        Ok(out)
    }

    /// Lists all active (non-revoked) `kind: 6` delegation grants issued to `device`.
    pub fn list_active_delegations_for_device(
        &self,
        device: &str,
    ) -> Result<Vec<DelegationGrant>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM delegations WHERE delegate = ?1 ORDER BY created_at DESC, delegation_id DESC",
        )?;
        let rows = stmt.query_map(params![device], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            if let Ok(g) = parse_delegation(&ev) {
                if !resolver.is_grant_revoked(&g) {
                    out.push(g);
                }
            }
        }
        Ok(out)
    }

    /// Lists all verified `kind: 7` revocation events in the local cache.
    pub fn list_all_revocations(&self) -> Result<Vec<Revocation>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT raw_json FROM revocations ORDER BY created_at DESC, event_id DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            if let Ok(r) = parse_revocation(&ev) {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// Lists all `kind: 7` revocation events issued by `master`.
    pub fn list_revocations_for_master(&self, master: &str) -> Result<Vec<Revocation>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM revocations WHERE master = ?1 ORDER BY created_at DESC, event_id DESC",
        )?;
        let rows = stmt.query_map(params![master], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            if let Ok(r) = parse_revocation(&ev) {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// Returns the next safe revision number for any versioned entity `(logical_author, kind, slot)`.
    /// Ignores revisions signed by revoked delegates so a compromised key cannot lock out recovery (MIP-10).
    pub fn next_revision_for_kind(
        &self,
        logical_author: &str,
        kind: i64,
        slot: &str,
    ) -> Result<i64, CoreError> {
        let hw = self.get_entity_high_water(logical_author, kind, slot)?;
        match hw {
            Some((max_rev, _)) => max_rev
                .checked_add(1)
                .ok_or_else(|| CoreError::Validation("revision counter exhausted".to_string())),
            None => Ok(1),
        }
    }

    /// Returns all known signer fingerprints related to `master` (itself + any delegated devices).
    fn related_signers_for_master(&self, master: &str) -> Result<Vec<String>, CoreError> {
        let mut signers = vec![master.to_string()];
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT delegate FROM delegations WHERE master = ?1")?;
        let rows = stmt.query_map(params![master], |row| row.get::<_, String>(0))?;
        for r in rows {
            let dev = r?;
            if dev != master {
                signers.push(dev);
            }
        }
        Ok(signers)
    }

    /// Returns the resolved `view: current` `kind: 0` profile for `logical_author` (MIP-11)
    /// using an indexed signer lookup rather than scanning all cached profiles.
    pub fn get_author_profile(
        &self,
        logical_author: &str,
    ) -> Result<Option<AuthorProfile>, CoreError> {
        let map = self.list_author_profiles_for_signers(&[logical_author.to_string()])?;
        Ok(map.get(logical_author).cloned())
    }

    /// Returns active (published) `kind: 0` profiles strictly for the requested `logical_authors`
    /// using indexed `WHERE kind = 0 AND signer IN (...)` lookups.
    pub fn list_author_profiles_for_signers(
        &self,
        logical_authors: &[String],
    ) -> Result<HashMap<String, AuthorProfile>, CoreError> {
        if logical_authors.is_empty() {
            return Ok(HashMap::new());
        }
        let target_set: HashSet<&str> = logical_authors.iter().map(String::as_str).collect();
        let mut query_signers: Vec<String> = Vec::with_capacity(logical_authors.len());
        let mut seen = HashSet::new();
        for author in logical_authors {
            for s in self.related_signers_for_master(author)? {
                if seen.insert(s.clone()) {
                    query_signers.push(s);
                }
            }
        }
        if query_signers.is_empty() {
            return Ok(HashMap::new());
        }

        let resolver = self.build_delegation_resolver()?;
        let placeholders = vec!["?"; query_signers.len()].join(", ");
        let sql = format!(
            "SELECT raw_json FROM events WHERE kind = {KIND_PROFILE} AND signer IN ({placeholders})"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(query_signers.iter()), |row| {
            row.get::<_, String>(0)
        })?;

        let mut winners: HashMap<String, AuthorProfile> = HashMap::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate
                || !target_set.contains(auth.logical_author.as_str())
            {
                continue;
            }
            let Ok(mut parsed) = parse_profile(&ev) else {
                continue;
            };
            parsed.logical_author = auth.logical_author.clone();

            let replace = match winners.get(&auth.logical_author) {
                None => true,
                Some(cur) => {
                    compare_revision_id(
                        parsed.revision,
                        &parsed.event_id,
                        cur.revision,
                        &cur.event_id,
                    )
                    .is_gt()
                }
            };
            if replace {
                winners.insert(auth.logical_author, parsed);
            }
        }

        winners.retain(|_, p| p.status == PublicationStatus::Published);
        Ok(winners)
    }

    /// Returns whether the local cache already has at least one `kind: 0` event (published or withdrawn)
    /// for `signer` or any of its delegated devices.
    pub fn has_cached_profile_for_signer(&self, signer: &str) -> Result<bool, CoreError> {
        let signers = self.related_signers_for_master(signer)?;
        let placeholders = vec!["?"; signers.len()].join(", ");
        let sql = format!(
            "SELECT 1 FROM events WHERE kind = {KIND_PROFILE} AND signer IN ({placeholders}) LIMIT 1"
        );
        let found: Option<i64> = self
            .conn
            .query_row(&sql, params_from_iter(signers.iter()), |row| row.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    /// Returns all active (published) `kind: 0` author profiles keyed by `logical_author`.
    pub fn list_author_profiles_map(&self) -> Result<HashMap<String, AuthorProfile>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self
            .conn
            .prepare("SELECT raw_json FROM events WHERE kind = ?1")?;
        let rows = stmt.query_map(params![KIND_PROFILE], |row| row.get::<_, String>(0))?;

        let mut winners: HashMap<String, AuthorProfile> = HashMap::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate {
                continue;
            }
            let Ok(mut parsed) = parse_profile(&ev) else {
                continue;
            };
            parsed.logical_author = auth.logical_author.clone();

            let replace = match winners.get(&auth.logical_author) {
                None => true,
                Some(cur) => {
                    compare_revision_id(
                        parsed.revision,
                        &parsed.event_id,
                        cur.revision,
                        &cur.event_id,
                    )
                    .is_gt()
                }
            };
            if replace {
                winners.insert(auth.logical_author, parsed);
            }
        }

        // Exclude withdrawn profiles from the active profile map (anti-resurrection is still tracked in entity_high_water).
        winners.retain(|_, p| p.status == PublicationStatus::Published);
        Ok(winners)
    }

    /// Lists resolved `view: current` MIP-11 `kind: 2` comments belonging to `root_or_reply_id`,
    /// using the indexed `thread_root` / `reply_to` columns instead of scanning all comments.
    pub fn list_comments_for_root(
        &self,
        root_or_reply_id: &str,
        include_withdrawn: bool,
    ) -> Result<Vec<Comment>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self.conn.prepare(
            r#"
            SELECT raw_json FROM events
            WHERE kind = ?1 AND (thread_root = ?2 OR reply_to = ?2)
            "#,
        )?;
        let rows = stmt.query_map(params![KIND_COMMENT, root_or_reply_id], |row| {
            row.get::<_, String>(0)
        })?;

        let mut grouped: BTreeMap<(String, String), Comment> = BTreeMap::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate {
                continue;
            }
            let Ok(mut parsed) = parse_comment(&ev) else {
                continue;
            };
            parsed.logical_author = auth.logical_author.clone();

            let key = (auth.logical_author, parsed.comment.clone());
            let replace = match grouped.get(&key) {
                None => true,
                Some(cur) => {
                    compare_revision_id(
                        parsed.revision,
                        &parsed.event_id,
                        cur.revision,
                        &cur.event_id,
                    )
                    .is_gt()
                }
            };
            if replace {
                grouped.insert(key, parsed);
            }
        }

        let mut out: Vec<Comment> = grouped
            .into_values()
            .filter(|c| {
                let matches_thread = c.reply_to == root_or_reply_id
                    || c.root.as_deref() == Some(root_or_reply_id);
                matches_thread && (include_withdrawn || c.status == PublicationStatus::Published)
            })
            .collect();

        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
        Ok(out)
    }

    /// Lists active, non-expired MIP-06 `kind: 4` relay announcements (one winning revision per `relay_signer`).
    pub fn list_relay_announcements(&self) -> Result<Vec<RelayAnnouncement>, CoreError> {
        let now = unix_now();
        let mut stmt = self
            .conn
            .prepare("SELECT raw_json FROM events WHERE kind = ?1")?;
        let rows = stmt.query_map(params![KIND_RELAY_ANNOUNCEMENT], |row| row.get::<_, String>(0))?;

        let mut winners: HashMap<String, RelayAnnouncement> = HashMap::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let Ok(parsed) = parse_relay_announcement(&ev) else {
                continue;
            };
            let replace = match winners.get(&parsed.relay_signer) {
                None => true,
                Some(cur) => {
                    compare_revision_id(
                        parsed.revision,
                        &parsed.event_id,
                        cur.revision,
                        &cur.event_id,
                    )
                    .is_gt()
                }
            };
            if replace {
                winners.insert(parsed.relay_signer.clone(), parsed);
            }
        }

        let mut out: Vec<RelayAnnouncement> = winners
            .into_values()
            .filter(|a| a.status == PublicationStatus::Published && a.expires_at > now)
            .collect();
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.event_id.cmp(&a.event_id))
        });
        Ok(out)
    }

    /// Returns the resolved `view: current` MIP-06 `kind: 5` user relay list for `logical_author`
    /// using an indexed signer query rather than scanning all `kind: 5` events.
    pub fn get_user_relay_list(
        &self,
        logical_author: &str,
    ) -> Result<Option<UserRelayList>, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let signers = self.related_signers_for_master(logical_author)?;
        let placeholders = vec!["?"; signers.len()].join(", ");
        let sql = format!(
            "SELECT raw_json FROM events WHERE kind = {KIND_RELAY_LIST} AND signer IN ({placeholders})"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(signers.iter()), |row| {
            row.get::<_, String>(0)
        })?;

        let mut winner: Option<UserRelayList> = None;
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate || auth.logical_author != logical_author {
                continue;
            }
            let Ok(mut parsed) = parse_relay_list(&ev) else {
                continue;
            };
            parsed.logical_author = auth.logical_author;
            let replace = match &winner {
                None => true,
                Some(cur) => {
                    compare_revision_id(
                        parsed.revision,
                        &parsed.event_id,
                        cur.revision,
                        &cur.event_id,
                    )
                    .is_gt()
                }
            };
            if replace {
                winner = Some(parsed);
            }
        }
        Ok(winner)
    }

    /// Recomputes revocation-safe high-water state for `master` across all versioned kinds (`0`, `1`, `2`, `5`)
    /// after a `kind: 6` delegation or `kind: 7` revocation arrives (MIP-10).
    pub(super) fn recompute_high_water_for_master(&self, master: &str) -> Result<(), CoreError> {
        let resolver = self.build_delegation_resolver()?;

        // Clear master's existing entity_high_water and publication_high_water rows and rebuild
        // strictly from non-revoked verified events in local storage.
        self.conn.execute(
            "DELETE FROM entity_high_water WHERE logical_author = ?1 AND kind IN (0, 1, 2, 5)",
            params![master],
        )?;
        self.conn.execute(
            "DELETE FROM publication_high_water WHERE signer = ?1 AND kind = ?2",
            params![master, KIND_PUBLICATION],
        )?;

        let signers = self.related_signers_for_master(master)?;
        let placeholders = vec!["?"; signers.len()].join(", ");
        let sql = format!(
            "SELECT raw_json FROM events WHERE kind IN (0, 1, 2, 5) AND signer IN ({placeholders})"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(signers.iter()), |row| {
            row.get::<_, String>(0)
        })?;

        for raw in rows {
            let raw = raw?;
            let ev = Event::from_stored_json(&raw)?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate || auth.logical_author != master {
                continue;
            }
            if let Some((slot, rev, status)) = extract_versioned_slot(&ev)? {
                self.upsert_entity_high_water(
                    &auth.logical_author,
                    ev.kind,
                    &slot,
                    rev,
                    &ev.id,
                    &status,
                    &ev.signer,
                    auth.delegation_id.as_deref(),
                )?;
            }
        }
        Ok(())
    }

    pub fn get_entity_high_water(
        &self,
        logical_author: &str,
        kind: i64,
        slot: &str,
    ) -> Result<Option<(i64, String)>, CoreError> {
        let hw: Option<(i64, String)> = self
            .conn
            .query_row(
                r#"
                SELECT max_revision, max_event_id FROM entity_high_water
                WHERE logical_author = ?1 AND kind = ?2 AND slot = ?3
                "#,
                params![logical_author, kind, slot],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if hw.is_some() {
            return Ok(hw);
        }
        // Fallback to legacy publication_high_water for pre-existing DBs upgraded in-place.
        if kind == KIND_PUBLICATION {
            return self.get_high_water(logical_author, kind, slot);
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn upsert_entity_high_water(
        &self,
        logical_author: &str,
        kind: i64,
        slot: &str,
        revision: i64,
        event_id: &str,
        status: &str,
        winning_signer: &str,
        winning_delegation_id: Option<&str>,
    ) -> Result<(), CoreError> {
        let existing = self.get_entity_high_water(logical_author, kind, slot)?;
        let should_update = match existing {
            None => true,
            Some((cur_rev, cur_id)) => {
                revision > cur_rev || (revision == cur_rev && event_id > cur_id.as_str())
            }
        };

        if should_update {
            self.conn.execute(
                r#"
                INSERT INTO entity_high_water
                    (logical_author, kind, slot, max_revision, max_event_id, status, winning_signer, winning_delegation_id)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(logical_author, kind, slot) DO UPDATE SET
                    max_revision = excluded.max_revision,
                    max_event_id = excluded.max_event_id,
                    status = excluded.status,
                    winning_signer = excluded.winning_signer,
                    winning_delegation_id = excluded.winning_delegation_id
                "#,
                params![
                    logical_author,
                    kind,
                    slot,
                    revision,
                    event_id,
                    status,
                    winning_signer,
                    winning_delegation_id
                ],
            )?;
            if kind == KIND_PUBLICATION {
                self.update_high_water(logical_author, kind, slot, revision, event_id, status)?;
            }
        }
        Ok(())
    }
}

/// Extracts `(slot, revision, status)` for standardized versioned kinds (`0`, `1`, `2`, `4`, `5`).
pub(super) fn extract_versioned_slot(
    event: &Event,
) -> Result<Option<(String, i64, String)>, CoreError> {
    match event.kind {
        KIND_PROFILE => {
            let p = parse_profile(event)?;
            Ok(Some((String::new(), p.revision, p.status.as_str().to_string())))
        }
        KIND_PUBLICATION => {
            let p = parse_publication(event)?;
            Ok(Some((p.publication, p.revision, p.status.as_str().to_string())))
        }
        KIND_COMMENT => {
            let c = parse_comment(event)?;
            Ok(Some((c.comment, c.revision, c.status.as_str().to_string())))
        }
        KIND_RELAY_ANNOUNCEMENT => {
            let a = parse_relay_announcement(event)?;
            Ok(Some((String::new(), a.revision, a.status.as_str().to_string())))
        }
        KIND_RELAY_LIST => {
            let r = parse_relay_list(event)?;
            Ok(Some((String::new(), r.revision, r.status.as_str().to_string())))
        }
        _ => Ok(None),
    }
}
