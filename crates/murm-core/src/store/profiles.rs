use rusqlite::params;

use crate::error::CoreError;
use crate::publication::KIND_PUBLICATION;

use super::{LocalDraft, LocalStore, StarredKey, unix_now};

impl LocalStore {
    // --- Per-profile local starred publications (never sent to relays) ---

    pub fn toggle_star(
        &self,
        profile_pubkey: &str,
        signer: &str,
        publication: &str,
    ) -> Result<bool, CoreError> {
        let deleted = self.conn.execute(
            r#"
            DELETE FROM starred_publications
            WHERE profile_pubkey = ?1 AND signer = ?2 AND kind = ?3 AND publication = ?4
            "#,
            params![profile_pubkey, signer, KIND_PUBLICATION, publication],
        )?;
        if deleted > 0 {
            return Ok(false);
        }
        self.conn.execute(
            r#"
            INSERT INTO starred_publications
                (profile_pubkey, signer, kind, publication, starred_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![profile_pubkey, signer, KIND_PUBLICATION, publication, unix_now()],
        )?;
        Ok(true)
    }

    pub fn list_starred_keys(&self, profile_pubkey: &str) -> Result<Vec<StarredKey>, CoreError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT signer, publication, starred_at
            FROM starred_publications
            WHERE profile_pubkey = ?1 AND kind = ?2
            ORDER BY starred_at DESC
            "#,
        )?;
        let rows = stmt.query_map(params![profile_pubkey, KIND_PUBLICATION], |row| {
            Ok(StarredKey {
                signer: row.get(0)?,
                publication: row.get(1)?,
                starred_at: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // --- Unsigned local drafts per profile ---

    pub fn save_draft(&self, draft: &LocalDraft) -> Result<LocalDraft, CoreError> {
        let now = unix_now();
        let topics_json = serde_json::to_string(&draft.topics)
            .map_err(|e| CoreError::Storage(format!("serialize draft topics failed: {e}")))?;
        let references_json = serde_json::to_string(&draft.references)
            .map_err(|e| CoreError::Storage(format!("serialize draft references failed: {e}")))?;

        let saved_id = if let Some(id) = draft.id {
            let updated = self.conn.execute(
                r#"
                UPDATE local_drafts SET
                    publication = ?1,
                    title = ?2,
                    summary = ?3,
                    topics_json = ?4,
                    language = ?5,
                    references_json = ?6,
                    content = ?7,
                    pow_bits = ?8,
                    updated_at = ?9
                WHERE id = ?10 AND profile_pubkey = ?11
                "#,
                params![
                    draft.publication,
                    draft.title,
                    draft.summary,
                    topics_json,
                    draft.language,
                    references_json,
                    draft.content,
                    draft.pow_bits as i64,
                    now,
                    id,
                    draft.profile_pubkey
                ],
            )?;
            if updated > 0 {
                id
            } else {
                self.insert_draft_row(draft, &topics_json, &references_json, now)?
            }
        } else {
            self.insert_draft_row(draft, &topics_json, &references_json, now)?
        };

        let mut saved = draft.clone();
        saved.id = Some(saved_id);
        saved.updated_at = now;
        Ok(saved)
    }

    fn insert_draft_row(
        &self,
        draft: &LocalDraft,
        topics_json: &str,
        references_json: &str,
        now: i64,
    ) -> Result<i64, CoreError> {
        self.conn.execute(
            r#"
            INSERT INTO local_drafts
                (profile_pubkey, publication, title, summary, topics_json, language, references_json, content, pow_bits, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                draft.profile_pubkey,
                draft.publication,
                draft.title,
                draft.summary,
                topics_json,
                draft.language,
                references_json,
                draft.content,
                draft.pow_bits as i64,
                now
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_drafts(&self, profile_pubkey: &str) -> Result<Vec<LocalDraft>, CoreError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, profile_pubkey, publication, title, summary, topics_json, language, references_json, content, pow_bits, updated_at
            FROM local_drafts
            WHERE profile_pubkey = ?1
            ORDER BY updated_at DESC, id DESC
            "#,
        )?;
        let rows = stmt.query_map(params![profile_pubkey], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (
                id,
                profile_pubkey,
                publication,
                title,
                summary,
                topics_str,
                language,
                refs_str,
                content,
                pow_bits,
                updated_at,
            ) = r?;
            out.push(LocalDraft {
                id: Some(id),
                profile_pubkey,
                publication,
                title,
                summary,
                topics: serde_json::from_str(&topics_str).unwrap_or_default(),
                language,
                references: serde_json::from_str(&refs_str).unwrap_or_default(),
                content,
                pow_bits: pow_bits.max(0) as u32,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn delete_draft(&self, id: i64, profile_pubkey: &str) -> Result<bool, CoreError> {
        let changed = self.conn.execute(
            "DELETE FROM local_drafts WHERE id = ?1 AND profile_pubkey = ?2",
            params![id, profile_pubkey],
        )?;
        Ok(changed > 0)
    }
}
