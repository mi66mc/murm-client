use std::collections::{HashMap, HashSet};

use rusqlite::params;

use crate::error::CoreError;
use crate::event::Event;
use crate::json::{JsonValue, to_jcs_string};
use crate::publication::{
    KIND_PUBLICATION, Publication, parse_publication, resolve_current_publications,
};
use crate::transport::{Filter, HeaderCondition};

use super::{LocalQueryOptions, LocalQueryPage, LocalStore, QueryResultItem, QueryViewMode};

impl LocalStore {
    /// Executes a local MIP-03 + MIP-04 + MIP-10 query against the verified SQLite cache.
    pub fn query_local_publications(
        &self,
        opts: &LocalQueryOptions,
    ) -> Result<Vec<QueryResultItem>, CoreError> {
        Ok(self.query_local_publications_page(opts)?.items)
    }

    /// Executes a paginated local query returning exact `total` count and `has_more` flag.
    pub fn query_local_publications_page(
        &self,
        opts: &LocalQueryOptions,
    ) -> Result<LocalQueryPage, CoreError> {
        let resolver = self.build_delegation_resolver()?;
        let mut stmt = self.conn.prepare(
            "SELECT raw_json FROM events WHERE kind = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![KIND_PUBLICATION], |row| row.get::<_, String>(0))?;

        let mut events_with_pubs: Vec<(Event, Publication)> = Vec::new();
        for raw in rows {
            let raw = raw?;
            let ev = Event::from_strict_json_bytes(raw.as_bytes())?;
            let auth = resolver.resolve(&ev);
            if auth.is_revoked_or_invalid_delegate {
                continue;
            }
            if let Ok(mut parsed) = parse_publication(&ev) {
                parsed.logical_author = auth.logical_author;
                parsed.delegation_id = auth.delegation_id;
                events_with_pubs.push((ev, parsed));
            }
        }

        let starred_set: Option<HashSet<(String, String)>> =
            if let Some(ref profile) = opts.starred_by_profile {
                let keys = self.list_starred_keys(profile)?;
                Some(keys.into_iter().map(|k| (k.signer, k.publication)).collect())
            } else {
                None
            };

        let search_needle = opts
            .search_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut out: Vec<QueryResultItem> = Vec::new();

        match opts.view {
            QueryViewMode::Current => {
                let mut event_by_id: HashMap<String, Event> =
                    HashMap::with_capacity(events_with_pubs.len());
                let mut pubs = Vec::with_capacity(events_with_pubs.len());
                for (ev, p) in events_with_pubs {
                    event_by_id.insert(ev.id.clone(), ev);
                    pubs.push(p);
                }

                // MIP-04 + MIP-10: select preferred non-revoked winning revision FIRST, then apply filters.
                for item in resolve_current_publications(pubs) {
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

                    if let Some(ref stars) = starred_set {
                        let starred = stars.contains(&(
                            item.current.logical_author.clone(),
                            item.current.publication.clone(),
                        )) || stars.contains(&(
                            item.current.signer.clone(),
                            item.current.publication.clone(),
                        ));
                        if !starred {
                            continue;
                        }
                    }

                    let Some(ev) = event_by_id.get(&item.current.event_id) else {
                        continue;
                    };
                    if !matches_filters_with_author(ev, Some(&item.current.logical_author), &opts.filters) {
                        continue;
                    }
                    if let Some(ref needle) = search_needle {
                        if !matches_local_text(&item.current, needle) {
                            continue;
                        }
                    }

                    out.push(QueryResultItem {
                        current: item.current,
                        revision_count: item.revision_count,
                        has_conflict: item.has_conflict,
                        conflicting_event_ids: item.conflicting_event_ids,
                        is_raw_view: false,
                    });
                }
            }
            QueryViewMode::Raw => {
                let mut rev_counts: HashMap<(String, String), usize> = HashMap::new();
                for (_, p) in &events_with_pubs {
                    *rev_counts
                        .entry((p.signer.clone(), p.publication.clone()))
                        .or_insert(0) += 1;
                }

                for (ev, p) in events_with_pubs {
                    if let Some(ref stars) = starred_set {
                        if !stars.contains(&(p.signer.clone(), p.publication.clone())) {
                            continue;
                        }
                    }
                    if !matches_filters_with_author(&ev, Some(&p.logical_author), &opts.filters) {
                        continue;
                    }
                    if let Some(ref needle) = search_needle {
                        if !matches_local_text(&p, needle) {
                            continue;
                        }
                    }
                    let count = rev_counts
                        .get(&(p.signer.clone(), p.publication.clone()))
                        .copied()
                        .unwrap_or(1);
                    out.push(QueryResultItem {
                        current: p,
                        revision_count: count,
                        has_conflict: false,
                        conflicting_event_ids: Vec::new(),
                        is_raw_view: true,
                    });
                }
            }
        }

        let total = out.len();
        let start = opts.offset.min(total);
        let items: Vec<QueryResultItem> = match opts.limit {
            Some(limit) => out.into_iter().skip(start).take(limit).collect(),
            None => out.into_iter().skip(start).collect(),
        };
        let has_more = start + items.len() < total;
        Ok(LocalQueryPage {
            items,
            total,
            has_more,
        })
    }
}

/// Evaluates MIP-03 filter list: empty matches all; non-empty is OR across filters, AND within each filter.
pub fn matches_filters(event: &Event, filters: &[Filter]) -> bool {
    matches_filters_with_author(event, None, filters)
}

fn matches_filters_with_author(
    event: &Event,
    logical_author: Option<&str>,
    filters: &[Filter],
) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters
        .iter()
        .any(|f| matches_single_filter(event, logical_author, f))
}

fn matches_single_filter(event: &Event, logical_author: Option<&str>, filter: &Filter) -> bool {
    if let Some(ref kinds) = filter.kinds {
        if !kinds.contains(&event.kind) {
            return false;
        }
    }
    if let Some(ref signers) = filter.signers {
        if !signers
            .iter()
            .any(|s| s == &event.signer || logical_author.is_some_and(|la| s == la))
        {
            return false;
        }
    }
    if let Some(since) = filter.since {
        if event.created_at < since {
            return false;
        }
    }
    if let Some(until) = filter.until {
        if event.created_at >= until {
            return false;
        }
    }
    if let Some(ref conditions) = filter.header {
        for cond in conditions {
            if !matches_header_condition(event, cond) {
                return false;
            }
        }
    }
    true
}

fn matches_header_condition(event: &Event, cond: &HeaderCondition) -> bool {
    let header_root = JsonValue::Object(event.header.clone());
    let Some(target) = resolve_json_pointer(&header_root, &cond.path) else {
        return false;
    };
    match cond.op.as_str() {
        "eq" => to_jcs_string(target) == to_jcs_string(&cond.value),
        "contains" => match target {
            JsonValue::Array(items) => {
                let needle = to_jcs_string(&cond.value);
                items.iter().any(|it| to_jcs_string(it) == needle)
            }
            _ => false,
        },
        _ => false,
    }
}

/// Resolves an RFC 6901 JSON Pointer relative to `root`.
fn resolve_json_pointer<'a>(root: &'a JsonValue, pointer: &str) -> Option<&'a JsonValue> {
    if pointer.is_empty() {
        return Some(root);
    }
    if !pointer.starts_with('/') {
        return None;
    }
    let mut current = root;
    for raw_seg in pointer[1..].split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        match current {
            JsonValue::Object(map) => current = map.get(&seg)?,
            JsonValue::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn matches_local_text(pub_item: &Publication, needle_lower: &str) -> bool {
    pub_item.publication.to_lowercase().contains(needle_lower)
        || pub_item
            .title
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .contains(needle_lower)
        || pub_item
            .summary
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .contains(needle_lower)
        || pub_item.signer.to_lowercase().contains(needle_lower)
        || pub_item
            .topics
            .iter()
            .any(|t| t.to_lowercase().contains(needle_lower))
        || pub_item
            .content
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .contains(needle_lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKey;
    use crate::publication::{PublicationDraft, PublicationStatus};
    use crate::store::LocalDraft;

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
            delegation: None,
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

    #[test]
    fn per_profile_stars_drafts_and_advanced_local_queries() {
        let store = LocalStore::open_in_memory().unwrap();
        let alice = IdentityKey::generate();
        let bob = IdentityKey::generate();
        let alice_pk = alice.public_key_hex();
        let bob_pk = bob.public_key_hex();

        let ev_a1 = PublicationDraft {
            publication: "note-a".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("Tor Notes v1".to_string()),
            summary: None,
            topics: vec!["tor".to_string(), "privacy".to_string()],
            language: Some("pt-BR".to_string()),
            references: vec![],
            content: Some("First version".to_string()),
            delegation: None,
        }
        .into_unsigned_event(alice_pk.clone(), 1710000100)
        .unwrap()
        .sign(&alice.signing_key())
        .unwrap();

        let ev_a2 = PublicationDraft {
            publication: "note-a".to_string(),
            revision: 2,
            status: PublicationStatus::Published,
            title: Some("Tor Notes v2".to_string()),
            summary: None,
            topics: vec!["tor".to_string()],
            language: Some("pt-BR".to_string()),
            references: vec![],
            content: Some("Updated version".to_string()),
            delegation: None,
        }
        .into_unsigned_event(alice_pk.clone(), 1710000200)
        .unwrap()
        .sign(&alice.signing_key())
        .unwrap();

        let ev_b1 = PublicationDraft {
            publication: "note-b".to_string(),
            revision: 1,
            status: PublicationStatus::Published,
            title: Some("English Essay".to_string()),
            summary: None,
            topics: vec!["research".to_string()],
            language: Some("en".to_string()),
            references: vec![],
            content: Some("Body B".to_string()),
            delegation: None,
        }
        .into_unsigned_event(bob_pk.clone(), 1710000300)
        .unwrap()
        .sign(&bob.signing_key())
        .unwrap();

        store.put_verified_event(&ev_a1).unwrap();
        store.put_verified_event(&ev_a2).unwrap();
        store.put_verified_event(&ev_b1).unwrap();

        assert!(store.toggle_star(&alice_pk, &bob_pk, "note-b").unwrap());
        assert_eq!(store.list_starred_keys(&alice_pk).unwrap().len(), 1);
        assert_eq!(store.list_starred_keys(&bob_pk).unwrap().len(), 0);

        let starred_for_alice = store
            .query_local_publications(&LocalQueryOptions {
                starred_by_profile: Some(alice_pk.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(starred_for_alice.len(), 1);
        assert_eq!(starred_for_alice[0].current.publication, "note-b");

        assert!(!store.toggle_star(&alice_pk, &bob_pk, "note-b").unwrap());

        let privacy_current = store
            .query_local_publications(&LocalQueryOptions {
                filters: vec![Filter {
                    kinds: Some(vec![1]),
                    header: Some(vec![HeaderCondition {
                        path: "/topics".to_string(),
                        op: "contains".to_string(),
                        value: JsonValue::String("privacy".to_string()),
                    }]),
                    ..Default::default()
                }],
                view: QueryViewMode::Current,
                ..Default::default()
            })
            .unwrap();
        assert!(privacy_current.is_empty());

        let privacy_raw = store
            .query_local_publications(&LocalQueryOptions {
                filters: vec![Filter {
                    kinds: Some(vec![1]),
                    header: Some(vec![HeaderCondition {
                        path: "/topics".to_string(),
                        op: "contains".to_string(),
                        value: JsonValue::String("privacy".to_string()),
                    }]),
                    ..Default::default()
                }],
                view: QueryViewMode::Raw,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(privacy_raw.len(), 1);
        assert_eq!(privacy_raw[0].current.revision, 1);

        let or_results = store
            .query_local_publications(&LocalQueryOptions {
                filters: vec![
                    Filter {
                        kinds: Some(vec![1]),
                        header: Some(vec![HeaderCondition {
                            path: "/language".to_string(),
                            op: "eq".to_string(),
                            value: JsonValue::String("en".to_string()),
                        }]),
                        ..Default::default()
                    },
                    Filter {
                        kinds: Some(vec![1]),
                        header: Some(vec![HeaderCondition {
                            path: "/topics".to_string(),
                            op: "contains".to_string(),
                            value: JsonValue::String("tor".to_string()),
                        }]),
                        ..Default::default()
                    },
                ],
                view: QueryViewMode::Current,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(or_results.len(), 2);

        let draft = store
            .save_draft(&LocalDraft {
                id: None,
                profile_pubkey: alice_pk.clone(),
                publication: "wip-article".to_string(),
                title: Some("Work in progress".to_string()),
                summary: None,
                topics: vec!["draft".to_string()],
                language: Some("pt-BR".to_string()),
                references: vec![],
                content: "# Unfinished".to_string(),
                pow_bits: 0,
                updated_at: 0,
            })
            .unwrap();
        assert!(draft.id.is_some());
        assert_eq!(store.list_drafts(&alice_pk).unwrap().len(), 1);
        assert_eq!(store.list_drafts(&bob_pk).unwrap().len(), 0);
        assert!(store.delete_draft(draft.id.unwrap(), &alice_pk).unwrap());
    }
}
