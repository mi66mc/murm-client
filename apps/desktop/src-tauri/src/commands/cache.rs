use murm_core::keys::list_profiles;
use murm_core::store::{
    AutoCleanupSchedule, CacheFilter, CachePurgeReport, CacheStats, CachedEventsPage,
};
use tauri::State;

use crate::state::AppState;

fn owned_pubkeys(state: &AppState) -> Vec<String> {
    list_profiles(&state.data_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.pubkey)
        .collect()
}

#[tauri::command]
pub fn get_cache_stats(state: State<'_, AppState>) -> Result<CacheStats, String> {
    let owned = owned_pubkeys(&state);
    let active = state.current_active_pubkey()?;
    let store = state.open_store()?;
    store
        .get_cache_stats(&owned, active.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_cached_events(
    state: State<'_, AppState>,
    filter: CacheFilter,
) -> Result<CachedEventsPage, String> {
    let owned = owned_pubkeys(&state);
    let active = state.current_active_pubkey()?;
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        store
            .list_cached_events_page(&filter, &owned, active.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("cache worker failed: {e}"))?
}

#[tauri::command]
pub fn delete_cached_event(state: State<'_, AppState>, event_id: String) -> Result<bool, String> {
    let store = state.open_store()?;
    store
        .delete_cached_event(&event_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn purge_cached_events(
    state: State<'_, AppState>,
    filter: CacheFilter,
    vacuum: bool,
) -> Result<CachePurgeReport, String> {
    let owned = owned_pubkeys(&state);
    let active = state.current_active_pubkey()?;
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        store
            .purge_cached_events(&filter, &owned, active.as_deref(), vacuum)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("purge worker failed: {e}"))?
}

#[tauri::command]
pub fn get_cleanup_schedule(state: State<'_, AppState>) -> Result<AutoCleanupSchedule, String> {
    let store = state.open_store()?;
    store.load_cleanup_schedule().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_cleanup_schedule(
    state: State<'_, AppState>,
    schedule: AutoCleanupSchedule,
) -> Result<AutoCleanupSchedule, String> {
    let store = state.open_store()?;
    store
        .save_cleanup_schedule(&schedule)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn run_cleanup_schedule(
    state: State<'_, AppState>,
    force: bool,
) -> Result<CachePurgeReport, String> {
    let owned = owned_pubkeys(&state);
    let active = state.current_active_pubkey()?;
    let store_handle = state.store_handle();
    tokio::task::spawn_blocking(move || {
        let store = store_handle
            .lock()
            .map_err(|_| "local store lock poisoned".to_string())?;
        store
            .run_scheduled_cleanup(&owned, active.as_deref(), force)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("cleanup worker failed: {e}"))?
}
