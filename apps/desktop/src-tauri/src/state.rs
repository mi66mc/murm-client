use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use murm_core::keys::{IdentityKey, list_profiles, load_profile, migrate_legacy_identity};
use murm_core::store::LocalStore;
use serde::Serialize;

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

pub struct AppState {
    pub data_dir: PathBuf,
    pub unlocked_keys: Mutex<HashMap<String, IdentityKey>>,
    pub active_pubkey: Mutex<Option<String>>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = migrate_legacy_identity(&data_dir);
        let profiles = list_profiles(&data_dir).unwrap_or_default();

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

    pub fn open_store(&self) -> Result<LocalStore, String> {
        LocalStore::open(&self.data_dir.join("murm.db")).map_err(|e| e.to_string())
    }

    pub fn current_active_pubkey(&self) -> Result<Option<String>, String> {
        self.active_pubkey
            .lock()
            .map_err(|_| "active profile lock poisoned".to_string())
            .map(|g| g.clone())
    }

    pub fn active_profile_scope(&self) -> Result<String, String> {
        Ok(self
            .current_active_pubkey()?
            .unwrap_or_else(|| "_global".to_string()))
    }

    pub fn set_active_pubkey(&self, pubkey: Option<String>) -> Result<(), String> {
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

    pub fn current_key(&self) -> Result<IdentityKey, String> {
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

    pub fn build_identity_status(&self) -> Result<IdentityStatus, String> {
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
