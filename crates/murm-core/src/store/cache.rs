use std::collections::{BTreeMap, HashSet};

use rusqlite::{OptionalExtension, params, params_from_iter};
use rusqlite::types::Value as SqlValue;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

use super::{LocalStore, unix_now};

const CLEANUP_SCHEDULE_KEY: &str = "auto_cleanup_schedule";

/// Timestamp basis for filtering or scheduling cache cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheDateField {
    #[default]
    Received,
    Created,
}

/// Filter used both for browsing downloaded cache items and for targeted purging.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheFilter {
    #[serde(default)]
    pub kinds: Vec<i64>,
    #[serde(default)]
    pub date_field: CacheDateField,
    /// Match items strictly older than this Unix timestamp (seconds).
    #[serde(default)]
    pub before_ts: Option<i64>,
    /// Match items at or after this Unix timestamp (seconds).
    #[serde(default)]
    pub after_ts: Option<i64>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub search_text: Option<String>,
    /// When true, excludes events authored by local profiles, starred publications, and pending outbox items.
    #[serde(default)]
    pub protect_own_and_starred: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: usize,
}

/// Paginated response for browsing downloaded cache items with exact total count and byte size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedEventsPage {
    pub items: Vec<CachedEventSummary>,
    pub total_matched: usize,
    pub total_matched_bytes: usize,
    pub has_more: bool,
}

/// Lightweight summary of a cached event stored locally in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedEventSummary {
    pub event_id: String,
    pub kind: i64,
    pub signer: String,
    pub created_at: i64,
    pub received_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    pub size_bytes: usize,
    pub is_mine: bool,
    pub is_starred: bool,
    pub is_queued: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheKindCount {
    pub kind: i64,
    pub count: usize,
    pub total_bytes: usize,
}

/// Aggregate local cache usage statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    pub total_events: usize,
    pub total_bytes: usize,
    pub own_events: usize,
    pub starred_events: usize,
    pub outbox_events: usize,
    pub oldest_received_at: Option<i64>,
    pub newest_received_at: Option<i64>,
    pub by_kind: Vec<CacheKindCount>,
}

/// Persisted auto-cleanup schedule configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoCleanupSchedule {
    pub enabled: bool,
    pub retention_days: i64,
    #[serde(default)]
    pub date_field: CacheDateField,
    #[serde(default = "default_true")]
    pub protect_own_and_starred: bool,
    /// Empty means all kinds; non-empty restricts cleanup to listed kinds.
    #[serde(default)]
    pub kinds: Vec<i64>,
    #[serde(default)]
    pub last_run_at: Option<i64>,
    #[serde(default)]
    pub last_deleted_count: usize,
}

fn default_true() -> bool {
    true
}

impl Default for AutoCleanupSchedule {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_days: 30,
            date_field: CacheDateField::Received,
            protect_own_and_starred: true,
            kinds: Vec::new(),
            last_run_at: None,
            last_deleted_count: 0,
        }
    }
}

/// Result of a manual or scheduled cache purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeReport {
    pub deleted_count: usize,
    pub freed_bytes: usize,
    pub ran_at: i64,
}

impl LocalStore {
    /// Computes aggregate statistics for all locally cached events.
    pub fn get_cache_stats(
        &self,
        owned_pubkeys: &[String],
        active_profile: Option<&str>,
    ) -> Result<CacheStats, CoreError> {
        let (owned_set, starred_set, outbox_set) =
            self.load_protection_sets(owned_pubkeys, active_profile)?;

        let mut stmt = self.conn.prepare(
            "SELECT id, signer, kind, publication, received_at, COALESCE(size_bytes, LENGTH(CAST(raw_json AS BLOB))) FROM events",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)? as usize,
            ))
        })?;

        let mut total_events = 0usize;
        let mut total_bytes = 0usize;
        let mut own_events = 0usize;
        let mut starred_events = 0usize;
        let mut outbox_events = 0usize;
        let mut oldest: Option<i64> = None;
        let mut newest: Option<i64> = None;
        let mut by_kind_map: BTreeMap<i64, (usize, usize)> = BTreeMap::new();

        for row in rows {
            let (id, signer, kind, slug, received_at, bytes) = row?;
            total_events += 1;
            total_bytes += bytes;
            if owned_set.contains(&signer) {
                own_events += 1;
            }
            if let Some(ref s) = slug {
                if starred_set.contains(&(signer.clone(), s.clone())) {
                    starred_events += 1;
                }
            }
            if outbox_set.contains(&id) {
                outbox_events += 1;
            }
            oldest = Some(oldest.map_or(received_at, |cur| cur.min(received_at)));
            newest = Some(newest.map_or(received_at, |cur| cur.max(received_at)));

            let entry = by_kind_map.entry(kind).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += bytes;
        }

        let by_kind = by_kind_map
            .into_iter()
            .map(|(kind, (count, kind_bytes))| CacheKindCount {
                kind,
                count,
                total_bytes: kind_bytes,
            })
            .collect();

        Ok(CacheStats {
            total_events,
            total_bytes,
            own_events,
            starred_events,
            outbox_events,
            oldest_received_at: oldest,
            newest_received_at: newest,
            by_kind,
        })
    }

    /// Lists locally downloaded/cached events matching `filter`, newest downloaded first.
    pub fn list_cached_events(
        &self,
        filter: &CacheFilter,
        owned_pubkeys: &[String],
        active_profile: Option<&str>,
    ) -> Result<Vec<CachedEventSummary>, CoreError> {
        Ok(self
            .list_cached_events_page(filter, owned_pubkeys, active_profile)?
            .items)
    }

    /// Returns a paginated slice of cached events along with exact `total_matched` and `total_matched_bytes`.
    pub fn list_cached_events_page(
        &self,
        filter: &CacheFilter,
        owned_pubkeys: &[String],
        active_profile: Option<&str>,
    ) -> Result<CachedEventsPage, CoreError> {
        let (owned_set, starred_set, outbox_set) =
            self.load_protection_sets(owned_pubkeys, active_profile)?;

        let signer_needle = filter
            .signer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let text_needle = filter
            .search_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut where_clauses: Vec<String> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();

        if !filter.kinds.is_empty() {
            let ph = vec!["?"; filter.kinds.len()].join(", ");
            where_clauses.push(format!("kind IN ({ph})"));
            for &k in &filter.kinds {
                sql_params.push(SqlValue::Integer(k));
            }
        }
        let date_col = match filter.date_field {
            CacheDateField::Received => "received_at",
            CacheDateField::Created => "created_at",
        };
        if let Some(before) = filter.before_ts {
            where_clauses.push(format!("{date_col} < ?"));
            sql_params.push(SqlValue::Integer(before));
        }
        if let Some(after) = filter.after_ts {
            where_clauses.push(format!("{date_col} >= ?"));
            sql_params.push(SqlValue::Integer(after));
        }
        if let Some(ref s_needle) = signer_needle {
            where_clauses.push("LOWER(signer) LIKE ?".to_string());
            sql_params.push(SqlValue::Text(format!("%{s_needle}%")));
        }

        let where_sql = if where_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_clauses.join(" AND "))
        };

        let sql = format!(
            r#"
            SELECT id, signer, kind, created_at, publication, revision, status, received_at,
                   title, preview, COALESCE(size_bytes, LENGTH(CAST(raw_json AS BLOB)))
            FROM events
            {where_sql}
            ORDER BY received_at DESC, created_at DESC, id DESC
            "#
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(sql_params.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, i64>(10)? as usize,
            ))
        })?;

        let mut total_matched = 0usize;
        let mut total_matched_bytes = 0usize;
        let mut page_items = Vec::new();
        let page_start = filter.offset;
        let page_limit = filter.limit;

        for row in rows {
            let (
                id,
                signer,
                kind,
                created_at,
                slug,
                revision,
                status,
                received_at,
                title,
                preview,
                size_bytes,
            ) = row?;

            let is_mine = owned_set.contains(&signer);
            let is_starred = slug
                .as_ref()
                .is_some_and(|s| starred_set.contains(&(signer.clone(), s.clone())));
            let is_queued = outbox_set.contains(&id);

            if filter.protect_own_and_starred && (is_mine || is_starred || is_queued || kind == 7) {
                continue;
            }

            if let Some(ref needle) = text_needle {
                let matched = id.to_lowercase().contains(needle)
                    || signer.to_lowercase().contains(needle)
                    || slug
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(needle)
                    || title
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(needle)
                    || preview
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(needle);
                if !matched {
                    continue;
                }
            }

            let match_idx = total_matched;
            total_matched += 1;
            total_matched_bytes += size_bytes;

            let in_window = match page_limit {
                Some(lim) => match_idx >= page_start && page_items.len() < lim,
                None => match_idx >= page_start,
            };
            if in_window {
                page_items.push(CachedEventSummary {
                    event_id: id,
                    kind,
                    signer,
                    created_at,
                    received_at,
                    slug,
                    revision,
                    status,
                    title,
                    preview,
                    size_bytes,
                    is_mine,
                    is_starred,
                    is_queued,
                });
            }
        }

        let has_more = page_start + page_items.len() < total_matched;
        Ok(CachedEventsPage {
            items: page_items,
            total_matched,
            total_matched_bytes,
            has_more,
        })
    }

    /// Deletes a single cached event by exact ID (retaining MIP-04/MIP-10 anti-rollback & revocations).
    pub fn delete_cached_event(&self, event_id: &str) -> Result<bool, CoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM events WHERE id = ?1", params![event_id])?;
        Ok(changed > 0)
    }

    /// Purges all cached events matching `filter` atomically, preserving MIP-04 anti-rollback
    /// high-water records and MIP-10 revocations.
    pub fn purge_cached_events(
        &self,
        filter: &CacheFilter,
        owned_pubkeys: &[String],
        active_profile: Option<&str>,
        vacuum: bool,
    ) -> Result<CachePurgeReport, CoreError> {
        let mut unbounded = filter.clone();
        unbounded.limit = None;
        unbounded.offset = 0;
        let matches = self.list_cached_events(&unbounded, owned_pubkeys, active_profile)?;
        let mut deleted_count = 0usize;
        let mut freed_bytes = 0usize;

        if !matches.is_empty() {
            let tx = self.conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare("DELETE FROM events WHERE id = ?1")?;
                for item in &matches {
                    if stmt.execute(params![item.event_id])? > 0 {
                        deleted_count += 1;
                        freed_bytes += item.size_bytes;
                    }
                }
            }
            tx.commit()?;
            if vacuum && deleted_count > 0 {
                let _ = self.conn.execute_batch("VACUUM;");
            }
        }

        Ok(CachePurgeReport {
            deleted_count,
            freed_bytes,
            ran_at: unix_now(),
        })
    }

    /// Loads the persisted auto-cleanup schedule from SQLite settings.
    pub fn load_cleanup_schedule(&self) -> Result<AutoCleanupSchedule, CoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![CLEANUP_SCHEDULE_KEY],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => serde_json::from_str(&json)
                .map_err(|e| CoreError::Storage(format!("corrupt cleanup schedule JSON: {e}"))),
            None => Ok(AutoCleanupSchedule::default()),
        }
    }

    /// Persists the auto-cleanup schedule into SQLite settings.
    pub fn save_cleanup_schedule(
        &self,
        schedule: &AutoCleanupSchedule,
    ) -> Result<AutoCleanupSchedule, CoreError> {
        let mut clean = schedule.clone();
        clean.retention_days = clean.retention_days.clamp(1, 3650);
        let json = serde_json::to_string(&clean)
            .map_err(|e| CoreError::Storage(format!("serialize cleanup schedule failed: {e}")))?;
        self.conn.execute(
            r#"
            INSERT INTO settings (key, value) VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            "#,
            params![CLEANUP_SCHEDULE_KEY, json],
        )?;
        Ok(clean)
    }

    /// Runs the configured auto-cleanup schedule (if enabled or `force == true`), updating `last_run_at`.
    pub fn run_scheduled_cleanup(
        &self,
        owned_pubkeys: &[String],
        active_profile: Option<&str>,
        force: bool,
    ) -> Result<CachePurgeReport, CoreError> {
        let mut schedule = self.load_cleanup_schedule()?;
        let now = unix_now();
        if !force && !schedule.enabled {
            return Ok(CachePurgeReport {
                deleted_count: 0,
                freed_bytes: 0,
                ran_at: now,
            });
        }

        let cutoff = now.saturating_sub(schedule.retention_days.max(1) * 86_400);
        let filter = CacheFilter {
            kinds: schedule.kinds.clone(),
            date_field: schedule.date_field,
            before_ts: Some(cutoff),
            after_ts: None,
            signer: None,
            search_text: None,
            protect_own_and_starred: schedule.protect_own_and_starred,
            limit: None,
            offset: 0,
        };

        let report = self.purge_cached_events(&filter, owned_pubkeys, active_profile, false)?;
        schedule.last_run_at = Some(report.ran_at);
        schedule.last_deleted_count = report.deleted_count;
        let _ = self.save_cleanup_schedule(&schedule)?;
        Ok(report)
    }

    fn load_protection_sets(
        &self,
        owned_pubkeys: &[String],
        _active_profile: Option<&str>,
    ) -> Result<(HashSet<String>, HashSet<(String, String)>, HashSet<String>), CoreError> {
        let owned_set: HashSet<String> = owned_pubkeys.iter().cloned().collect();

        // Protect publications starred by ANY local profile so switching profiles never risks losing stars.
        let mut starred_set = HashSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT signer, publication FROM starred_publications")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for r in rows {
            starred_set.insert(r?);
        }

        let outbox_set: HashSet<String> = self
            .list_outbox()?
            .into_iter()
            .map(|o| o.event_id)
            .collect();

        Ok((owned_set, starred_set, outbox_set))
    }
}

/// Lightweight indexed metadata extracted once on insert so browsing the downloaded cache
/// and loading comment threads never scan or re-parse `raw_json` blobs.
pub(super) struct EventIndexMeta {
    pub thread_root: Option<String>,
    pub reply_to: Option<String>,
    pub title: Option<String>,
    pub preview: Option<String>,
}

pub(super) fn extract_event_index_meta(kind: i64, raw_json: &str) -> EventIndexMeta {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return EventIndexMeta {
            thread_root: None,
            reply_to: None,
            title: None,
            preview: None,
        };
    };
    let header = val.get("header").and_then(|v| v.as_object());
    let content = val.get("content");

    let (reply_to, thread_root) = if kind == 2 {
        let r = header
            .and_then(|h| h.get("reply_to"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let root = header
            .and_then(|h| h.get("root"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .or_else(|| r.clone());
        (r, root)
    } else {
        (None, None)
    };

    let (title, preview) = extract_title_and_preview_from_parts(kind, header, content);
    EventIndexMeta {
        thread_root,
        reply_to,
        title,
        preview,
    }
}

fn extract_title_and_preview_from_parts(
    kind: i64,
    header: Option<&serde_json::Map<String, serde_json::Value>>,
    content: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>) {

    match kind {
        0 => {
            let obj = content.and_then(|v| v.as_object());
            let title = obj
                .and_then(|o| o.get("display_name").or_else(|| o.get("name")))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let preview = obj
                .and_then(|o| o.get("about"))
                .and_then(|v| v.as_str())
                .map(|s| truncate_preview(s, 120));
            (title, preview)
        }
        1 => {
            let title = header
                .and_then(|h| h.get("title"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let summary = header
                .and_then(|h| h.get("summary"))
                .and_then(|v| v.as_str())
                .map(|s| truncate_preview(s, 120));
            let preview = summary.or_else(|| {
                content
                    .and_then(|v| v.as_str())
                    .map(|s| truncate_preview(s, 120))
            });
            (title, preview)
        }
        2 => {
            let reply_to = header
                .and_then(|h| h.get("reply_to"))
                .and_then(|v| v.as_str())
                .map(|s| format!("Reply to {}…", &s[..s.len().min(10)]));
            let preview = content
                .and_then(|v| v.as_str())
                .map(|s| truncate_preview(s, 120));
            (reply_to, preview)
        }
        4 => {
            let title = content
                .and_then(|v| v.get("name"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .or_else(|| Some("Relay announcement".to_string()));
            let preview = content
                .and_then(|v| v.get("description"))
                .and_then(|v| v.as_str())
                .map(|s| truncate_preview(s, 120));
            (title, preview)
        }
        5 => {
            let count = content
                .and_then(|v| v.get("relays"))
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            (
                Some("User relay list".to_string()),
                Some(format!("{count} public relay(s)")),
            )
        }
        6 => {
            let delegate = header
                .and_then(|h| h.get("delegate"))
                .and_then(|v| v.as_str())
                .map(|s| format!("Delegate {}…", &s[..s.len().min(12)]));
            (Some("Delegation grant".to_string()), delegate)
        }
        7 => (
            Some("Delegation revocation".to_string()),
            Some("MIP-10 revocation record".to_string()),
        ),
        _ => (Some(format!("Event kind:{kind}")), None),
    }
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let single_line: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max_chars {
        single_line
    } else {
        let cut: String = single_line.chars().take(max_chars).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;
    use crate::publication::{PublicationDraft, PublicationStatus};

    #[test]
    fn filters_purges_and_runs_scheduled_cleanup_with_protections() {
        let store = LocalStore::open_in_memory().unwrap();
        let me = IdentityKey::generate();
        let other = IdentityKey::generate();
        let me_pk = me.public_key_hex();
        let other_pk = other.public_key_hex();

        let make_pub = |key: &IdentityKey, slug: &str, created_at: i64| {
            PublicationDraft {
                publication: slug.to_string(),
                revision: 1,
                status: PublicationStatus::Published,
                title: Some(format!("Title {slug}")),
                summary: None,
                topics: vec![],
                language: None,
                references: vec![],
                content: Some("Body text".to_string()),
                delegation: None,
            }
            .into_unsigned_event(key.public_key_hex(), created_at)
            .unwrap()
            .sign(key)
            .unwrap()
        };

        let my_old = make_pub(&me, "my-old-post", 1_000);
        let other_old_starred = make_pub(&other, "other-starred", 1_000);
        let other_old_plain = make_pub(&other, "other-old", 1_000);
        let other_recent = make_pub(&other, "other-new", unix_now());

        for ev in [&my_old, &other_old_starred, &other_old_plain, &other_recent] {
            store.put_verified_event(ev).unwrap();
        }
        // Backdate received_at for the 3 old events to 45 days ago.
        let old_rx = unix_now() - 45 * 86_400;
        for id in [&my_old.id, &other_old_starred.id, &other_old_plain.id] {
            store
                .conn
                .execute(
                    "UPDATE events SET received_at = ?1 WHERE id = ?2",
                    params![old_rx, id],
                )
                .unwrap();
        }
        store
            .toggle_star(&me_pk, &other_pk, "other-starred")
            .unwrap();

        let stats = store.get_cache_stats(&[me_pk.clone()], Some(&me_pk)).unwrap();
        assert_eq!(stats.total_events, 4);
        assert_eq!(stats.own_events, 1);
        assert_eq!(stats.starred_events, 1);

        // Verify pagination returns exact total_matched & has_more even with small page limit
        let page1 = store
            .list_cached_events_page(
                &CacheFilter {
                    limit: Some(2),
                    offset: 0,
                    ..Default::default()
                },
                &[me_pk.clone()],
                Some(&me_pk),
            )
            .unwrap();
        assert_eq!(page1.total_matched, 4);
        assert_eq!(page1.items.len(), 2);
        assert!(page1.has_more);

        let page2 = store
            .list_cached_events_page(
                &CacheFilter {
                    limit: Some(2),
                    offset: 2,
                    ..Default::default()
                },
                &[me_pk.clone()],
                Some(&me_pk),
            )
            .unwrap();
        assert_eq!(page2.items.len(), 2);
        assert!(!page2.has_more);

        // Configure 30-day auto-cleanup protecting own & starred posts
        store
            .save_cleanup_schedule(&AutoCleanupSchedule {
                enabled: true,
                retention_days: 30,
                date_field: CacheDateField::Received,
                protect_own_and_starred: true,
                kinds: vec![],
                last_run_at: None,
                last_deleted_count: 0,
            })
            .unwrap();

        let report = store
            .run_scheduled_cleanup(&[me_pk.clone()], Some(&me_pk), false)
            .unwrap();
        // Only other_old_plain should be purged; my_old, other_old_starred, and other_recent stay!
        assert_eq!(report.deleted_count, 1);
        assert!(store.get_event(&other_old_plain.id).unwrap().is_none());
        assert!(store.get_event(&my_old.id).unwrap().is_some());
        assert!(store.get_event(&other_old_starred.id).unwrap().is_some());
        assert!(store.get_event(&other_recent.id).unwrap().is_some());
    }
}
