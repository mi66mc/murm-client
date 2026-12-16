use murm_core::keys::{
    IdentityKey, delete_profile as delete_profile_file, list_profiles, load_profile,
    rename_profile as rename_profile_file, save_profile,
};
use tauri::State;

use crate::state::{AppState, IdentityStatus};

#[tauri::command]
pub fn get_identity_status(state: State<'_, AppState>) -> Result<IdentityStatus, String> {
    state.build_identity_status()
}

#[tauri::command]
pub async fn generate_identity(
    state: State<'_, AppState>,
    label: String,
    passphrase: Option<String>,
) -> Result<IdentityStatus, String> {
    let data_dir = state.data_dir.clone();
    let clean_label = if label.trim().is_empty() {
        "default".to_string()
    } else {
        label.trim().to_string()
    };

    let (key, ks) = tokio::task::spawn_blocking(move || {
        let key = IdentityKey::generate();
        let ks = save_profile(&data_dir, &key, clean_label, passphrase.as_deref())
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((key, ks))
    })
    .await
    .map_err(|e| format!("keygen worker failed: {e}"))??;

    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(ks.pubkey.clone(), key);
    state.set_active_pubkey(Some(ks.pubkey))?;

    state.build_identity_status()
}

#[tauri::command]
pub async fn import_identity(
    state: State<'_, AppState>,
    seed_hex: String,
    label: String,
    passphrase: Option<String>,
) -> Result<IdentityStatus, String> {
    let data_dir = state.data_dir.clone();
    let clean_label = if label.trim().is_empty() {
        "imported".to_string()
    } else {
        label.trim().to_string()
    };

    let (key, ks) = tokio::task::spawn_blocking(move || {
        let key = IdentityKey::from_seed_hex(&seed_hex).map_err(|e| e.to_string())?;
        let ks = save_profile(&data_dir, &key, clean_label, passphrase.as_deref())
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((key, ks))
    })
    .await
    .map_err(|e| format!("import worker failed: {e}"))??;

    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(ks.pubkey.clone(), key);
    state.set_active_pubkey(Some(ks.pubkey))?;

    state.build_identity_status()
}

#[tauri::command]
pub fn switch_profile(state: State<'_, AppState>, pubkey: String) -> Result<IdentityStatus, String> {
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
pub async fn unlock_identity(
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
    let data_dir = state.data_dir.clone();
    let target_clone = target.clone();
    let (key, _) = tokio::task::spawn_blocking(move || {
        load_profile(&data_dir, &target_clone, Some(passphrase.as_str())).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("unlock worker failed: {e}"))??;

    state
        .unlocked_keys
        .lock()
        .map_err(|_| "keystore lock poisoned".to_string())?
        .insert(target, key);
    state.build_identity_status()
}

#[tauri::command]
pub fn lock_identity(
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
pub fn rename_profile(
    state: State<'_, AppState>,
    pubkey: String,
    label: String,
) -> Result<IdentityStatus, String> {
    rename_profile_file(&state.data_dir, &pubkey, label).map_err(|e| e.to_string())?;
    state.build_identity_status()
}

#[tauri::command]
pub fn delete_profile(state: State<'_, AppState>, pubkey: String) -> Result<IdentityStatus, String> {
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
pub fn export_identity_seed(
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
