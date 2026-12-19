use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::event::Event;
use murm_core::pow::mine_event_pow;
use murm_core::publication::{
    CurrentPublication, Publication, PublicationDraft, PublicationReference, PublicationStatus,
    parse_publication,
};
use murm_core::store::{
    ClientSettings, LocalDraft, LocalQueryOptions, LocalQueryPage, OutboxItem, QueryResultItem,
    StarredKey, coarsen_timestamp, unix_now,
};
use murm_core::transport::RelayClient;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::state::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct PublishInput {
    pub publication: String,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub topics: Vec<String>,
    pub language: Option<String>,
    pub references: Vec<PublicationReference>,
    pub content: String,
    pub pow_bits: Option<u32>,
    pub offline_only: bool,
    #[serde(default)]
    pub draft_id: Option<i64>,
    #[serde(default)]
    pub delegation: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveDraftInput {
    pub id: Option<i64>,
    pub publication: String,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub topics: Vec<String>,
    pub language: Option<String>,
    pub references: Vec<PublicationReference>,
    pub content: String,
    pub pow_bits: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayDeliveryReport {
    pub relay_name: String,
    pub ok: bool,
    pub status: Option<String>,
    pub pow_solved_bits: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishResult {
    pub event_id: String,
    pub revision: i64,
    pub queued_offline: bool,
    pub deliveries: Vec<RelayDeliveryReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleImportSummary {
    pub total_lines: usize,
    pub imported_new: usize,
    pub valid_count: usize,
    pub duplicate_count: usize,
    pub error_count: usize,
    pub errors: Vec<String>,
}

#[tauri::command]
pub fn list_publications(
    state: State<'_, AppState>,
    include_withdrawn: bool,
    topic: Option<String>,
    language: Option<String>,
    signer: Option<String>,
) -> Result<Vec<CurrentPublication>, String> {
    let store = state.open_store()?;
    store
        .list_current_publications(
            include_withdrawn,
            topic.as_deref(),
            language.as_deref(),
            signer.as_deref(),
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_publication_revisions(
    state: State<'_, AppState>,
    signer: String,
    publication: String,
) -> Result<Vec<Publication>, String> {
    let store = state.open_store()?;
    store
        .list_publication_revisions(&signer, &publication)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_outbox(state: State<'_, AppState>) -> Result<Vec<OutboxItem>, String> {
    let store = state.open_store()?;
    store.list_outbox().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn query_local_publications(
    state: State<'_, AppState>,
    mut options: LocalQueryOptions,
) -> Result<Vec<QueryResultItem>, String> {
    if options.starred_by_profile.as_deref() == Some("__active__") {
        options.starred_by_profile = Some(state.active_profile_scope()?);
    }
    let store = state.open_store()?;
    store
        .query_local_publications(&options)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn query_local_publications_page(
    state: State<'_, AppState>,
    mut options: LocalQueryOptions,
) -> Result<LocalQueryPage, String> {
    if options.starred_by_profile.as_deref() == Some("__active__") {
        options.starred_by_profile = Some(state.active_profile_scope()?);
    }
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        store
            .query_local_publications_page(&options)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("query worker failed: {e}"))?
}

#[tauri::command]
pub fn get_local_publication_by_id(
    state: State<'_, AppState>,
    event_id: String,
) -> Result<Option<QueryResultItem>, String> {
    let store = state.open_store()?;
    let Some(ev) = store.get_event(&event_id).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let resolver = store
        .build_delegation_resolver()
        .map_err(|e| e.to_string())?;
    let auth = resolver.resolve(&ev);
    let mut parsed = parse_publication(&ev).map_err(|e| e.to_string())?;
    parsed.logical_author = auth.logical_author;
    parsed.delegation_id = auth.delegation_id;
    let revs = store
        .list_publication_revisions(&parsed.logical_author, &parsed.publication)
        .unwrap_or_default();
    Ok(Some(QueryResultItem {
        current: parsed,
        revision_count: revs.len().max(1),
        has_conflict: false,
        conflicting_event_ids: Vec::new(),
        is_raw_view: true,
    }))
}

#[tauri::command]
pub fn toggle_star(
    state: State<'_, AppState>,
    signer: String,
    publication: String,
) -> Result<bool, String> {
    let scope = state.active_profile_scope()?;
    let store = state.open_store()?;
    store
        .toggle_star(&scope, &signer, &publication)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_starred_keys(state: State<'_, AppState>) -> Result<Vec<StarredKey>, String> {
    let scope = state.active_profile_scope()?;
    let store = state.open_store()?;
    store.list_starred_keys(&scope).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_drafts(state: State<'_, AppState>) -> Result<Vec<LocalDraft>, String> {
    let scope = state.active_profile_scope()?;
    let store = state.open_store()?;
    store.list_drafts(&scope).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_draft(state: State<'_, AppState>, input: SaveDraftInput) -> Result<LocalDraft, String> {
    let scope = state.active_profile_scope()?;
    let store = state.open_store()?;
    let draft = LocalDraft {
        id: input.id,
        profile_pubkey: scope,
        publication: input.publication,
        title: input.title,
        summary: input.summary,
        topics: input.topics,
        language: input.language,
        references: input.references,
        content: input.content,
        pow_bits: input.pow_bits,
        updated_at: unix_now(),
    };
    store.save_draft(&draft).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_draft(state: State<'_, AppState>, id: i64) -> Result<bool, String> {
    let scope = state.active_profile_scope()?;
    let store = state.open_store()?;
    store.delete_draft(id, &scope).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn publish_publication(
    state: State<'_, AppState>,
    input: PublishInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();

    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for(&signer, &input.publication)
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = PublicationDraft {
        publication: input.publication,
        revision,
        status: PublicationStatus::Published,
        title: input.title,
        summary: input.summary,
        topics: input.topics,
        language: input.language,
        references: input.references,
        content: Some(input.content),
        delegation: input.delegation,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let target_pow = input.pow_bits.unwrap_or(settings.default_event_pow_bits);
    let final_unsigned = if target_pow > 0 {
        tokio::task::spawn_blocking(move || mine_event_pow(&unsigned, target_pow, None))
            .await
            .map_err(|e| format!("PoW thread failed: {e}"))?
            .map_err(|e| e.to_string())?
    } else {
        unsigned
    };

    let event = final_unsigned
        .sign(&key)
        .map_err(|e| e.to_string())?;

    {
        let store = state.open_store()?;
        store
            .put_verified_event(&event)
            .map_err(|e| e.to_string())?;
        if let Some(draft_id) = input.draft_id {
            let _ = store.delete_draft(draft_id, &event.signer);
        }
        if input.offline_only {
            store
                .enqueue_outbox(&event.id, Some("saved offline"))
                .map_err(|e| e.to_string())?;
            return Ok(PublishResult {
                event_id: event.id,
                revision,
                queued_offline: true,
                deliveries: Vec::new(),
            });
        }
    }

    let (queued, deliveries) = deliver_event_to_enabled_relays(&state, &settings, &event).await?;
    Ok(PublishResult {
        event_id: event.id,
        revision,
        queued_offline: queued,
        deliveries,
    })
}

#[tauri::command]
pub async fn withdraw_publication(
    state: State<'_, AppState>,
    publication: String,
    offline_only: bool,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();

    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for(&signer, &publication)
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = PublicationDraft {
        publication,
        revision,
        status: PublicationStatus::Withdrawn,
        title: None,
        summary: None,
        topics: Vec::new(),
        language: None,
        references: Vec::new(),
        content: None,
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key)
        .map_err(|e| e.to_string())?;

    {
        let store = state.open_store()?;
        store
            .put_verified_event(&event)
            .map_err(|e| e.to_string())?;
        if offline_only {
            store
                .enqueue_outbox(&event.id, Some("saved offline"))
                .map_err(|e| e.to_string())?;
            return Ok(PublishResult {
                event_id: event.id,
                revision,
                queued_offline: true,
                deliveries: Vec::new(),
            });
        }
    }

    let (queued, deliveries) = deliver_event_to_enabled_relays(&state, &settings, &event).await?;
    Ok(PublishResult {
        event_id: event.id,
        revision,
        queued_offline: queued,
        deliveries,
    })
}

#[tauri::command]
pub async fn retry_outbox(state: State<'_, AppState>) -> Result<Vec<RelayDeliveryReport>, String> {
    let (settings, items) = {
        let store = state.open_store()?;
        (
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_outbox().map_err(|e| e.to_string())?,
        )
    };

    let mut all_reports = Vec::new();
    for item in items {
        let event_opt = {
            let store = state.open_store()?;
            store.get_event(&item.event_id).map_err(|e| e.to_string())?
        };
        if let Some(ev) = event_opt {
            let (_, mut reports) = deliver_event_to_enabled_relays(&state, &settings, &ev).await?;
            all_reports.append(&mut reports);
        }
    }
    Ok(all_reports)
}

#[tauri::command]
pub async fn export_bundle_string(state: State<'_, AppState>) -> Result<String, String> {
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        let events = store.list_all_events().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        export_bundle_ndjson(&events, &mut out).map_err(|e| e.to_string())?;
        String::from_utf8(out).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("export worker failed: {e}"))?
}

#[tauri::command]
pub async fn export_my_posts_bundle(state: State<'_, AppState>) -> Result<String, String> {
    let active = state
        .current_active_pubkey()?
        .ok_or_else(|| "no active profile selected".to_string())?;
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        let events = store
            .list_events_by_signer(&active)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        export_bundle_ndjson(&events, &mut out).map_err(|e| e.to_string())?;
        String::from_utf8(out).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("export worker failed: {e}"))?
}

#[tauri::command]
pub async fn import_bundle_string(
    state: State<'_, AppState>,
    ndjson: String,
) -> Result<BundleImportSummary, String> {
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        // ML-DSA-65 verification runs off the main thread before acquiring the SQLite lock.
        let report = import_bundle_ndjson(ndjson.as_bytes(), BundleImportLimits::default())
            .map_err(|e| e.to_string())?;
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        let mut imported_new = 0usize;
        for ev in &report.valid_events {
            if store.put_verified_event(ev).map_err(|e| e.to_string())? {
                imported_new += 1;
            }
        }
        Ok(BundleImportSummary {
            total_lines: report.total_lines,
            imported_new,
            valid_count: report.valid_events.len(),
            duplicate_count: report.duplicate_count,
            error_count: report.errors.len(),
            errors: report
                .errors
                .into_iter()
                .take(10)
                .map(|e| format!("line {}: {}", e.line_number, e.reason))
                .collect(),
        })
    })
    .await
    .map_err(|e| format!("import worker failed: {e}"))?
}

pub(crate) async fn deliver_event_to_enabled_relays(
    state: &State<'_, AppState>,
    settings: &ClientSettings,
    event: &Event,
) -> Result<(bool, Vec<RelayDeliveryReport>), String> {
    let relays: Vec<_> = {
        let store = state.open_store()?;
        store
            .list_relays()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| r.enabled)
            .collect()
    };

    if relays.is_empty() {
        let store = state.open_store()?;
        store
            .enqueue_outbox(&event.id, Some("no enabled relays configured"))
            .map_err(|e| e.to_string())?;
        return Ok((true, Vec::new()));
    }

    let mut deliveries = Vec::with_capacity(relays.len());
    let mut any_ack = false;
    let mut last_err: Option<String> = None;

    for relay in relays {
        match RelayClient::new(&relay.base_url, settings) {
            Ok(client) => match client
                .publish_event_with_auto_pow(event, settings.auto_pow_max_bits)
                .await
            {
                Ok(ack) => {
                    any_ack = true;
                    deliveries.push(RelayDeliveryReport {
                        relay_name: relay.name,
                        ok: true,
                        status: Some(ack.status),
                        pow_solved_bits: ack.pow_solved_bits,
                        error: None,
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    last_err = Some(msg.clone());
                    deliveries.push(RelayDeliveryReport {
                        relay_name: relay.name,
                        ok: false,
                        status: None,
                        pow_solved_bits: None,
                        error: Some(msg),
                    });
                }
            },
            Err(err) => {
                let msg = err.to_string();
                last_err = Some(msg.clone());
                deliveries.push(RelayDeliveryReport {
                    relay_name: relay.name,
                    ok: false,
                    status: None,
                    pow_solved_bits: None,
                    error: Some(msg),
                });
            }
        }
    }

    let store = state.open_store()?;
    if any_ack {
        store
            .remove_from_outbox(&event.id)
            .map_err(|e| e.to_string())?;
        Ok((false, deliveries))
    } else {
        store
            .enqueue_outbox(&event.id, last_err.as_deref())
            .map_err(|e| e.to_string())?;
        Ok((true, deliveries))
    }
}
