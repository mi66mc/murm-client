use std::collections::HashMap;

use murm_core::delegation::{KIND_DELEGATION, KIND_REVOCATION};
use murm_core::discovery::KIND_RELAY_LIST;
use murm_core::error::CoreError;
use murm_core::event::Event;
use murm_core::publication::{
    KIND_PUBLICATION, Publication, parse_publication, resolve_current_publications,
};
use murm_core::social::{KIND_COMMENT, KIND_PROFILE};
use murm_core::store::{
    ClientSettings, QueryResultItem, QueryViewMode, RelayConfig, RelayTransport,
};
use murm_core::transport::{
    EventQuery, FetchEventOutcome, Filter, RelayClient, RelayInfo, SyncRequest, compute_filter_hash,
};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
pub struct RelaySyncReport {
    pub relay_id: i64,
    pub relay_name: String,
    pub new_events: usize,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayQueryRequest {
    pub filters: Vec<Filter>,
    pub limit: i64,
    #[serde(default)]
    pub view: QueryViewMode,
    #[serde(default)]
    pub relay_id: Option<i64>,
    #[serde(default)]
    pub cursors: HashMap<i64, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayQueryReport {
    pub relay_id: i64,
    pub relay_name: String,
    pub fetched: usize,
    pub newly_cached: usize,
    pub has_more: bool,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayQueryResponse {
    pub items: Vec<QueryResultItem>,
    pub next_cursors: HashMap<i64, String>,
    pub reports: Vec<RelayQueryReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchByIdResult {
    pub publication: Publication,
    pub source_relay: String,
    pub from_cache: bool,
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<ClientSettings, String> {
    let store = state.open_store()?;
    store.load_settings().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_settings(
    state: State<'_, AppState>,
    settings: ClientSettings,
) -> Result<ClientSettings, String> {
    let store = state.open_store()?;
    store.save_settings(&settings).map_err(|e| e.to_string())?;
    Ok(settings)
}

#[tauri::command]
pub fn list_relays(state: State<'_, AppState>) -> Result<Vec<RelayConfig>, String> {
    let store = state.open_store()?;
    store.list_relays().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn add_relay(
    state: State<'_, AppState>,
    name: String,
    base_url: String,
    transport: Option<RelayTransport>,
) -> Result<RelayConfig, String> {
    let store = state.open_store()?;
    store
        .add_relay(&name, &base_url, transport)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remove_relay(state: State<'_, AppState>, id: i64) -> Result<bool, String> {
    let store = state.open_store()?;
    store.remove_relay(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_relay_enabled(state: State<'_, AppState>, id: i64, enabled: bool) -> Result<(), String> {
    let store = state.open_store()?;
    store
        .set_relay_enabled(id, enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn probe_relay_info(
    state: State<'_, AppState>,
    base_url: String,
) -> Result<RelayInfo, String> {
    let settings = {
        let store = state.open_store()?;
        store.load_settings().map_err(|e| e.to_string())?
    };
    let client = RelayClient::new(&base_url, &settings).map_err(|e| e.to_string())?;
    let info = client.get_info().await.map_err(|e| e.to_string())?;
    let store = state.open_store()?;
    let normalized = base_url.trim().trim_end_matches('/');
    let _ = store.save_relay_info(normalized, &info.raw_json);
    Ok(info)
}

#[tauri::command]
pub async fn sync_all_relays(state: State<'_, AppState>) -> Result<Vec<RelaySyncReport>, String> {
    let (settings, relays) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let relays: Vec<_> = store
            .list_relays()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| r.enabled)
            .collect();
        (settings, relays)
    };

    let full_filters = vec![Filter {
        kinds: Some(vec![
            KIND_PROFILE,
            KIND_PUBLICATION,
            KIND_COMMENT,
            KIND_RELAY_LIST,
            KIND_DELEGATION,
            KIND_REVOCATION,
        ]),
        ..Default::default()
    }];
    let fallback_filters = vec![Filter {
        kinds: Some(vec![KIND_PUBLICATION]),
        ..Default::default()
    }];
    let full_hash = compute_filter_hash(&full_filters).map_err(|e| e.to_string())?;
    let fallback_hash = compute_filter_hash(&fallback_filters).map_err(|e| e.to_string())?;

    let mut reports = Vec::with_capacity(relays.len());
    for relay in relays {
        let client = match RelayClient::new(&relay.base_url, &settings) {
            Ok(c) => c,
            Err(err) => {
                reports.push(RelaySyncReport {
                    relay_id: relay.id,
                    relay_name: relay.name,
                    new_events: 0,
                    ok: false,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };

        let mut active_filters = full_filters.clone();
        let mut active_hash = full_hash.clone();
        let mut used_fallback = false;
        let mut cursor = {
            let store = state.open_store()?;
            store
                .get_sync_cursor(&relay.base_url, &active_hash)
                .map_err(|e| e.to_string())?
        };

        let mut new_events = 0usize;
        let mut sync_err: Option<String> = None;
        let mut pages = 0usize;

        while pages < 50 {
            pages += 1;
            let req = SyncRequest {
                filters: active_filters.clone(),
                cursor: cursor.clone(),
                limit: 100,
            };
            match client.sync_events(&req).await {
                Ok(resp) => {
                    let store = state.open_store()?;
                    for ev in &resp.events {
                        if store.put_verified_event(ev).map_err(|e| e.to_string())? {
                            new_events += 1;
                        }
                    }
                    store
                        .save_sync_cursor(&relay.base_url, &active_hash, &resp.cursor)
                        .map_err(|e| e.to_string())?;
                    cursor = Some(resp.cursor);
                    if !resp.has_more {
                        break;
                    }
                }
                Err(CoreError::RelayProblem { ref code, .. }) if code == "cursor_expired" => {
                    let store = state.open_store()?;
                    store
                        .clear_sync_cursor(&relay.base_url, &active_hash)
                        .map_err(|e| e.to_string())?;
                    cursor = None;
                }
                Err(CoreError::RelayProblem { ref code, .. })
                    if !used_fallback
                        && (code == "unsupported_kind" || code == "invalid_filter") =>
                {
                    used_fallback = true;
                    active_filters = fallback_filters.clone();
                    active_hash = fallback_hash.clone();
                    let store = state.open_store()?;
                    cursor = store
                        .get_sync_cursor(&relay.base_url, &active_hash)
                        .map_err(|e| e.to_string())?;
                }
                Err(err) => {
                    sync_err = Some(err.to_string());
                    break;
                }
            }
        }

        if sync_err.is_none() {
            let store = state.open_store()?;
            let _ = store.mark_relay_synced(&relay.base_url);
        }

        reports.push(RelaySyncReport {
            relay_id: relay.id,
            relay_name: relay.name,
            new_events,
            ok: sync_err.is_none(),
            error: sync_err,
        });
    }

    Ok(reports)
}

#[tauri::command]
pub async fn query_relays(
    state: State<'_, AppState>,
    request: RelayQueryRequest,
) -> Result<RelayQueryResponse, String> {
    let (settings, target_relays) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let all = store.list_relays().map_err(|e| e.to_string())?;
        let selected: Vec<_> = match request.relay_id {
            Some(rid) => all.into_iter().filter(|r| r.id == rid).collect(),
            None => all.into_iter().filter(|r| r.enabled).collect(),
        };
        (settings, selected)
    };

    if target_relays.is_empty() {
        return Err("no enabled relay configured (add or enable a relay in Relays)".to_string());
    }

    let limit = request.limit.clamp(1, 100);
    let mut filters = if request.filters.is_empty() {
        vec![Filter {
            kinds: Some(vec![KIND_PUBLICATION]),
            ..Default::default()
        }]
    } else {
        request.filters
    };
    for f in &mut filters {
        if f.kinds.as_ref().map(|k| k.is_empty()).unwrap_or(true) {
            f.kinds = Some(vec![KIND_PUBLICATION]);
        }
    }

    let view_str = match request.view {
        QueryViewMode::Current => Some("current".to_string()),
        QueryViewMode::Raw => None,
    };

    let mut collected_events: HashMap<String, Event> = HashMap::new();
    let mut next_cursors: HashMap<i64, String> = HashMap::new();
    let mut reports: Vec<RelayQueryReport> = Vec::with_capacity(target_relays.len());
    let is_continuation = !request.cursors.is_empty();

    for relay in target_relays {
        if is_continuation && !request.cursors.contains_key(&relay.id) {
            continue;
        }
        let cursor = request.cursors.get(&relay.id).cloned();

        let client = match RelayClient::new(&relay.base_url, &settings) {
            Ok(c) => c,
            Err(err) => {
                reports.push(RelayQueryReport {
                    relay_id: relay.id,
                    relay_name: relay.name,
                    fetched: 0,
                    newly_cached: 0,
                    has_more: false,
                    ok: false,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };

        let query = EventQuery {
            filters: filters.clone(),
            limit,
            cursor,
            view: view_str.clone(),
        };

        match client.query_events(&query).await {
            Ok(resp) => {
                let store = state.open_store()?;
                let mut newly_cached = 0usize;
                let fetched = resp.events.len();
                for ev in resp.events {
                    if store.put_verified_event(&ev).map_err(|e| e.to_string())? {
                        newly_cached += 1;
                    }
                    collected_events.insert(ev.id.clone(), ev);
                }
                let has_more = resp.next_cursor.is_some();
                if let Some(next_c) = resp.next_cursor {
                    next_cursors.insert(relay.id, next_c);
                }
                reports.push(RelayQueryReport {
                    relay_id: relay.id,
                    relay_name: relay.name,
                    fetched,
                    newly_cached,
                    has_more,
                    ok: true,
                    error: None,
                });
            }
            Err(err) => {
                reports.push(RelayQueryReport {
                    relay_id: relay.id,
                    relay_name: relay.name,
                    fetched: 0,
                    newly_cached: 0,
                    has_more: false,
                    ok: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let resolver = {
        let store = state.open_store()?;
        store
            .build_delegation_resolver()
            .map_err(|e| e.to_string())?
    };

    let mut pubs: Vec<Publication> = collected_events
        .values()
        .filter_map(|ev| {
            let auth = resolver.resolve(ev);
            if auth.is_revoked_or_invalid_delegate {
                return None;
            }
            let mut parsed = parse_publication(ev).ok()?;
            parsed.logical_author = auth.logical_author;
            parsed.delegation_id = auth.delegation_id;
            Some(parsed)
        })
        .collect();

    let items: Vec<QueryResultItem> = match request.view {
        QueryViewMode::Current => resolve_current_publications(pubs)
            .into_iter()
            .map(|c| QueryResultItem {
                current: c.current,
                revision_count: c.revision_count,
                has_conflict: c.has_conflict,
                conflicting_event_ids: c.conflicting_event_ids,
                is_raw_view: false,
            })
            .collect(),
        QueryViewMode::Raw => {
            pubs.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| b.event_id.cmp(&a.event_id))
            });
            pubs.into_iter()
                .map(|p| QueryResultItem {
                    current: p,
                    revision_count: 1,
                    has_conflict: false,
                    conflicting_event_ids: Vec::new(),
                    is_raw_view: true,
                })
                .collect()
        }
    };

    Ok(RelayQueryResponse {
        items,
        next_cursors,
        reports,
    })
}

#[tauri::command]
pub async fn fetch_event_by_id(
    state: State<'_, AppState>,
    event_id: String,
    relay_id: Option<i64>,
) -> Result<FetchByIdResult, String> {
    let clean_id = event_id.trim().to_lowercase();
    if !murm_core::event::is_lower_hex(&clean_id, 64) {
        return Err("event ID must be exactly 64 lowercase hexadecimal characters".to_string());
    }

    let (settings, relays, cached) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let all = store.list_relays().map_err(|e| e.to_string())?;
        let selected: Vec<_> = match relay_id {
            Some(rid) => all.into_iter().filter(|r| r.id == rid).collect(),
            None => all.into_iter().filter(|r| r.enabled).collect(),
        };
        let cached = store.get_event(&clean_id).map_err(|e| e.to_string())?;
        (settings, selected, cached)
    };

    let etag_header = cached.as_ref().map(|e| format!("\"{}\"", e.id));
    let mut last_err: Option<String> = None;

    for relay in relays {
        let client = match RelayClient::new(&relay.base_url, &settings) {
            Ok(c) => c,
            Err(err) => {
                last_err = Some(err.to_string());
                continue;
            }
        };
        match client.get_event(&clean_id, etag_header.as_deref()).await {
            Ok(FetchEventOutcome::NotModified) => {
                if let Some(ev) = cached {
                    let pub_item = parse_publication(&ev).map_err(|e| e.to_string())?;
                    return Ok(FetchByIdResult {
                        publication: pub_item,
                        source_relay: relay.name,
                        from_cache: true,
                    });
                }
            }
            Ok(FetchEventOutcome::Found { event, .. }) => {
                let pub_item = parse_publication(&event).map_err(|e| e.to_string())?;
                let store = state.open_store()?;
                store
                    .put_verified_event(&event)
                    .map_err(|e| e.to_string())?;
                return Ok(FetchByIdResult {
                    publication: pub_item,
                    source_relay: relay.name,
                    from_cache: false,
                });
            }
            Err(err) => last_err = Some(format!("{}: {err}", relay.name)),
        }
    }

    if let Some(ev) = cached {
        let pub_item = parse_publication(&ev).map_err(|e| e.to_string())?;
        return Ok(FetchByIdResult {
            publication: pub_item,
            source_relay: "local cache".to_string(),
            from_cache: true,
        });
    }

    Err(last_err.unwrap_or_else(|| "event not found on any enabled relay".to_string()))
}
