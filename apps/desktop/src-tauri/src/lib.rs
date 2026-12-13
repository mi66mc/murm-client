use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::default_data_dir;
use murm_core::error::CoreError;
use murm_core::event::Event;
use murm_core::keys::{
    IdentityKey, delete_profile as delete_profile_file, list_profiles, load_profile,
    migrate_legacy_identity, rename_profile as rename_profile_file, save_profile,
};
use murm_core::pow::mine_event_pow;
use murm_core::publication::{
    CurrentPublication, KIND_PUBLICATION, Publication, PublicationDraft, PublicationReference,
    PublicationStatus,
};
use murm_core::store::{
    ClientSettings, LocalStore, OutboxItem, RelayConfig, RelayTransport, coarsen_timestamp,
    unix_now,
};
use murm_core::transport::{Filter, RelayClient, RelayInfo, SyncRequest, compute_filter_hash};
use serde::{Deserialize, Serialize};
use tauri::State;

pub struct AppState {
    data_dir: PathBuf,
    unlocked_keys: Mutex<HashMap<String, IdentityKey>>,
    active_pubkey: Mutex<Option<String>>,
}

impl AppState {
    fn new(data_dir: PathBuf) -> Self {
        let _ = migrate_legacy_identity(&data_dir);
        let profiles = list_profiles(&data_dir).unwrap_or_default();

        // Auto-unlock only unencrypted profiles; encrypted profiles remain locked until passphrase entry.
        let mut unlocked_map = HashMap::new();
        for p in &profiles {
            if !p.encrypted {
                if let Ok((key, _)) = load_profile(&data_dir, &p.pubkey, None) {
                    unlocked_map.insert(p.pubkey.clone(), key);
                }
            }
        }

        let persisted_active = LocalStore::open(&data_dir.join("murm.db"))
            .ok()
            .and_then(|s| s.get_active_pubkey().ok().flatten());

        let initial_active = match persisted_active {
            Some(pk) if profiles.iter().any(|p| p.pubkey == pk) => Some(pk),
            _ => profiles.first().map(|p| p.pubkey.clone()),
        };

        Self {
            data_dir,
            unlocked_keys: Mutex::new(unlocked_map),
            active_pubkey: Mutex::new(initial_active),
        }
    }

    fn db_path(&self) -> PathBuf {
        self.data_dir.join("murm.db")
    }

    fn open_store(&self) -> Result<LocalStore, String> {
        LocalStore::open(&self.db_path()).map_err(|e| e.to_string())
    }

    fn current_active_pubkey(&self) -> Result<Option<String>, String> {
        self.active_pubkey
            .lock()
            .map_err(|_| "active profile lock poisoned".to_string())
            .map(|g| g.clone())
    }

    fn set_active_pubkey(&self, pubkey: Option<String>) -> Result<(), String> {
        let store = self.open_store()?;
        store
            .set_active_pubkey(pubkey.as_deref())
            .map_err(|e| e.to_string())?;
        *self
            .active_pubkey
            .lock()
            .map_err(|_| "active profile lock poisoned".to_string())? = pubkey;
        Ok(())
    }

    fn current_key(&self) -> Result<IdentityKey, String> {
        let active = self.current_active_pubkey()?.ok_or_else(|| {
            "no active signing profile (create or select a profile first)".to_string()
        })?;
        self.unlocked_keys
            .lock()
            .map_err(|_| "keystore lock poisoned".to_string())?
            .get(&active)
            .cloned()
            .ok_or_else(|| {
                "active signing profile is locked (unlock it with its passphrase first)".to_string()
            })
    }

    fn build_identity_status(&self) -> Result<IdentityStatus, String> {
        let all = list_profiles(&self.data_dir).map_err(|e| e.to_string())?;
        let unlocked_map = self
            .unlocked_keys
            .lock()
            .map_err(|_| "keystore lock poisoned".to_string())?;

        let mut active = self.current_active_pubkey()?;
        if let Some(ref pk) = active {
            if !all.iter().any(|p| &p.pubkey == pk) {
                active = all.first().map(|p| p.pubkey.clone());
                drop(unlocked_map);
                let _ = self.set_active_pubkey(active.clone());
                return self.build_identity_status();
            }
        } else if let Some(first) = all.first() {
            active = Some(first.pubkey.clone());
            drop(unlocked_map);
            let _ = self.set_active_pubkey(active.clone());
            return self.build_identity_status();
        }

        let profiles: Vec<ProfileStatus> = all
            .into_iter()
            .map(|p| {
                let is_active = active.as_deref() == Some(p.pubkey.as_str());
                let unlocked = unlocked_map.contains_key(&p.pubkey);
                ProfileStatus {
                    pubkey: p.pubkey,
                    label: p.label,
                    encrypted: p.encrypted,
                    unlocked,
                    is_active,
                }
            })
            .collect();

        let active_profile = profiles.iter().find(|p| p.is_active);
        Ok(IdentityStatus {
            has_keystore: !profiles.is_empty(),
            unlocked: active_profile.map(|p| p.unlocked).unwrap_or(false),
            encrypted: active_profile.map(|p| p.encrypted).unwrap_or(false),
            pubkey: active_profile.map(|p| p.pubkey.clone()),
            label: active_profile.map(|p| p.label.clone()),
            profiles,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileStatus {
    pub pubkey: String,
    pub label: String,
    pub encrypted: bool,
    pub unlocked: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityStatus {
    pub has_keystore: bool,
    pub unlocked: bool,
    pub encrypted: bool,
    pub pubkey: Option<String>,
    pub label: Option<String>,
    pub profiles: Vec<ProfileStatus>,
}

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
pub struct RelaySyncReport {
    pub relay_id: i64,
    pub relay_name: String,
    pub new_events: usize,
    pub ok: bool,
    pub error: Option<String>,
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
fn get_identity_status(state: State<'_, AppState>) -> Result<IdentityStatus, String> {
    state.build_identity_status()
}

#[tauri::command]
fn generate_identity(
    state: State<'_, AppState>,
    label: String,
    passphrase: Option<String>,
) -> Result<IdentityStatus, String> {
    let key = IdentityKey::generate();
    let clean_label = if label.trim().is_empty() {
        "default".to_string()
    } else {
        label.trim().to_string()
    };
    let ks = save_profile(&state.data_dir, &key, clean_label, passphrase.as_deref())
        .map_err(|e| e.to_string())?;

    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(ks.pubkey.clone(), key);
    state.set_active_pubkey(Some(ks.pubkey))?;

    state.build_identity_status()
}

#[tauri::command]
fn import_identity(
    state: State<'_, AppState>,
    seed_hex: String,
    label: String,
    passphrase: Option<String>,
) -> Result<IdentityStatus, String> {
    let key = IdentityKey::from_seed_hex(&seed_hex).map_err(|e| e.to_string())?;
    let clean_label = if label.trim().is_empty() {
        "imported".to_string()
    } else {
        label.trim().to_string()
    };
    let ks = save_profile(&state.data_dir, &key, clean_label, passphrase.as_deref())
        .map_err(|e| e.to_string())?;

    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(ks.pubkey.clone(), key);
    state.set_active_pubkey(Some(ks.pubkey))?;

    state.build_identity_status()
}

#[tauri::command]
fn switch_profile(state: State<'_, AppState>, pubkey: String) -> Result<IdentityStatus, String> {
    let all = list_profiles(&state.data_dir).map_err(|e| e.to_string())?;
    let target = all
        .into_iter()
        .find(|p| p.pubkey == pubkey)
        .ok_or_else(|| "profile not found".to_string())?;

    if !target.encrypted {
        if let Ok((key, _)) = load_profile(&state.data_dir, &target.pubkey, None) {
            state
                .unlocked_keys
                .lock()
                .map_err(|_| "keystore lock poisoned".to_string())?
                .insert(target.pubkey.clone(), key);
        }
    }

    state.set_active_pubkey(Some(target.pubkey))?;
    state.build_identity_status()
}

#[tauri::command]
fn unlock_identity(
    state: State<'_, AppState>,
    pubkey: Option<String>,
    passphrase: String,
) -> Result<IdentityStatus, String> {
    let target = match pubkey {
        Some(pk) => pk,
        None => state
            .current_active_pubkey()?
            .ok_or_else(|| "no active profile to unlock".to_string())?,
    };
    let (key, _) = load_profile(&state.data_dir, &target, Some(passphrase.as_str()))
        .map_err(|e| e.to_string())?;
    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(target, key);
    state.build_identity_status()
}

#[tauri::command]
fn lock_identity(
    state: State<'_, AppState>,
    pubkey: Option<String>,
) -> Result<IdentityStatus, String> {
    let target = match pubkey {
        Some(pk) => Some(pk),
        None => state.current_active_pubkey()?,
    };
    if let Some(pk) = target {
        state
            .unlocked_keys
            .lock()
            .map_err(|_| "keystore lock poisoned".to_string())?
            .remove(&pk);
    }
    state.build_identity_status()
}

#[tauri::command]
fn rename_profile(
    state: State<'_, AppState>,
    pubkey: String,
    label: String,
) -> Result<IdentityStatus, String> {
    rename_profile_file(&state.data_dir, &pubkey, label).map_err(|e| e.to_string())?;
    state.build_identity_status()
}

#[tauri::command]
fn delete_profile(state: State<'_, AppState>, pubkey: String) -> Result<IdentityStatus, String> {
    delete_profile_file(&state.data_dir, &pubkey).map_err(|e| e.to_string())?;
    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .remove(&pubkey);

    if state.current_active_pubkey()?.as_deref() == Some(pubkey.as_str()) {
        let next = list_profiles(&state.data_dir)
            .map_err(|e| e.to_string())?
            .first()
            .map(|p| p.pubkey.clone());
        state.set_active_pubkey(next)?;
    }
    state.build_identity_status()
}

#[tauri::command]
fn export_identity_seed(
    state: State<'_, AppState>,
    pubkey: Option<String>,
) -> Result<String, String> {
    let target = match pubkey {
        Some(pk) => pk,
        None => state
            .current_active_pubkey()?
            .ok_or_else(|| "no active signing profile".to_string())?,
    };
    let map = state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?;
    let key = map
        .get(&target)
        .ok_or_else(|| "profile is locked; unlock it before exporting its seed".to_string())?;
    Ok(key.export_seed_hex())
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<ClientSettings, String> {
    let store = state.open_store()?;
    store.load_settings().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: ClientSettings) -> Result<ClientSettings, String> {
    let store = state.open_store()?;
    store.save_settings(&settings).map_err(|e| e.to_string())?;
    Ok(settings)
}

#[tauri::command]
fn list_relays(state: State<'_, AppState>) -> Result<Vec<RelayConfig>, String> {
    let store = state.open_store()?;
    store.list_relays().map_err(|e| e.to_string())
}

#[tauri::command]
fn add_relay(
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
fn remove_relay(state: State<'_, AppState>, id: i64) -> Result<bool, String> {
    let store = state.open_store()?;
    store.remove_relay(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_relay_enabled(state: State<'_, AppState>, id: i64, enabled: bool) -> Result<(), String> {
    let store = state.open_store()?;
    store
        .set_relay_enabled(id, enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn probe_relay_info(state: State<'_, AppState>, base_url: String) -> Result<RelayInfo, String> {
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
fn list_publications(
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
fn list_publication_revisions(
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
fn list_outbox(state: State<'_, AppState>) -> Result<Vec<OutboxItem>, String> {
    let store = state.open_store()?;
    store.list_outbox().map_err(|e| e.to_string())
}

#[tauri::command]
async fn publish_publication(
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
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let target_pow = input
        .pow_bits
        .unwrap_or(settings.default_event_pow_bits);

    let final_unsigned = if target_pow > 0 {
        tokio::task::spawn_blocking(move || mine_event_pow(&unsigned, target_pow, None))
            .await
            .map_err(|e| format!("PoW thread failed: {e}"))?
            .map_err(|e| e.to_string())?
    } else {
        unsigned
    };

    let event = final_unsigned
        .sign(&key.signing_key())
        .map_err(|e| e.to_string())?;

    {
        let store = state.open_store()?;
        store
            .put_verified_event(&event)
            .map_err(|e| e.to_string())?;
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
async fn withdraw_publication(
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
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key.signing_key())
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
async fn retry_outbox(state: State<'_, AppState>) -> Result<Vec<RelayDeliveryReport>, String> {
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
async fn sync_all_relays(state: State<'_, AppState>) -> Result<Vec<RelaySyncReport>, String> {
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

    let filters = vec![Filter {
        kinds: Some(vec![KIND_PUBLICATION]),
        ..Default::default()
    }];
    let filter_hash = compute_filter_hash(&filters).map_err(|e| e.to_string())?;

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

        let mut cursor = {
            let store = state.open_store()?;
            store
                .get_sync_cursor(&relay.base_url, &filter_hash)
                .map_err(|e| e.to_string())?
        };

        let mut new_events = 0usize;
        let mut sync_err: Option<String> = None;
        let mut pages = 0usize;

        while pages < 50 {
            pages += 1;
            let req = SyncRequest {
                filters: filters.clone(),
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
                        .save_sync_cursor(&relay.base_url, &filter_hash, &resp.cursor)
                        .map_err(|e| e.to_string())?;
                    cursor = Some(resp.cursor);
                    if !resp.has_more {
                        break;
                    }
                }
                Err(CoreError::RelayProblem { ref code, .. }) if code == "cursor_expired" => {
                    let store = state.open_store()?;
                    store
                        .clear_sync_cursor(&relay.base_url, &filter_hash)
                        .map_err(|e| e.to_string())?;
                    cursor = None;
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
fn export_bundle_string(state: State<'_, AppState>) -> Result<String, String> {
    let store = state.open_store()?;
    let events = store.list_all_events().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    export_bundle_ndjson(&events, &mut out).map_err(|e| e.to_string())?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_bundle_string(
    state: State<'_, AppState>,
    ndjson: String,
) -> Result<BundleImportSummary, String> {
    let report =
        import_bundle_ndjson(ndjson.as_bytes(), BundleImportLimits::default()).map_err(|e| e.to_string())?;
    let store = state.open_store()?;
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
}

async fn deliver_event_to_enabled_relays(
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = default_data_dir();
    tauri::Builder::default()
        .manage(AppState::new(data_dir))
        .invoke_handler(tauri::generate_handler![
            get_identity_status,
            generate_identity,
            import_identity,
            switch_profile,
            unlock_identity,
            lock_identity,
            rename_profile,
            delete_profile,
            export_identity_seed,
            get_settings,
            save_settings,
            list_relays,
            add_relay,
            remove_relay,
            set_relay_enabled,
            probe_relay_info,
            list_publications,
            list_publication_revisions,
            list_outbox,
            publish_publication,
            withdraw_publication,
            retry_outbox,
            sync_all_relays,
            export_bundle_string,
            import_bundle_string,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Murm desktop application");
}
