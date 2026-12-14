use murm_core::delegation::{DelegationDraft, DelegationGrant, Revocation, RevocationDraft};
use murm_core::discovery::{
    KIND_RELAY_LIST, RelayAnnouncement, RelayListDraft, RelayListEntry, UserRelayList,
};
use murm_core::publication::PublicationStatus;
use murm_core::store::{coarsen_timestamp, unix_now};
use murm_core::transport::RelayClient;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::commands::publications::{PublishResult, deliver_event_to_enabled_relays};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverRelaysResponse {
    pub announcements: Vec<RelayAnnouncement>,
    pub fetched_count: usize,
    pub newly_cached: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishRelayListInput {
    pub relays: Vec<RelayListEntry>,
    pub offline_only: bool,
    #[serde(default)]
    pub delegation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DelegationsOverview {
    pub issued_grants: Vec<DelegationGrant>,
    pub received_grants: Vec<DelegationGrant>,
    pub revocations: Vec<Revocation>,
    pub revoked_grant_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishDelegationInput {
    pub delegate: String,
    pub allowed_kinds: Vec<i64>,
    pub can_withdraw: bool,
    #[serde(default)]
    pub not_before: Option<i64>,
    #[serde(default)]
    pub not_after: Option<i64>,
    pub offline_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishRevocationInput {
    #[serde(default)]
    pub revoked_delegation: Option<String>,
    #[serde(default)]
    pub revoked_delegate: Option<String>,
    pub offline_only: bool,
}

#[tauri::command]
pub async fn discover_relays(
    state: State<'_, AppState>,
    relay_id: Option<i64>,
) -> Result<DiscoverRelaysResponse, String> {
    let (settings, relays) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let all = store.list_relays().map_err(|e| e.to_string())?;
        let target: Vec<_> = match relay_id {
            Some(rid) => all.into_iter().filter(|r| r.id == rid).collect(),
            None => all.into_iter().filter(|r| r.enabled).collect(),
        };
        (settings, target)
    };

    let mut fetched_count = 0usize;
    let mut newly_cached = 0usize;
    let mut errors = Vec::new();

    for relay in relays {
        let client = match RelayClient::new(&relay.base_url, &settings) {
            Ok(c) => c,
            Err(err) => {
                errors.push(format!("{}: {err}", relay.name));
                continue;
            }
        };
        match client.get_relays().await {
            Ok(events) => {
                fetched_count += events.len();
                let store = state.open_store()?;
                for ev in &events {
                    if store.put_verified_event(ev).map_err(|e| e.to_string())? {
                        newly_cached += 1;
                    }
                }
            }
            Err(err) => errors.push(format!("{}: {err}", relay.name)),
        }
    }

    let store = state.open_store()?;
    let announcements = store
        .list_relay_announcements()
        .map_err(|e| e.to_string())?;
    Ok(DiscoverRelaysResponse {
        announcements,
        fetched_count,
        newly_cached,
        errors,
    })
}

#[tauri::command]
pub fn list_discovered_relays(state: State<'_, AppState>) -> Result<Vec<RelayAnnouncement>, String> {
    let store = state.open_store()?;
    store.list_relay_announcements().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_user_relay_list(
    state: State<'_, AppState>,
    pubkey: Option<String>,
) -> Result<Option<UserRelayList>, String> {
    let target = match pubkey.filter(|p| !p.trim().is_empty()) {
        Some(pk) => pk,
        None => match state.current_active_pubkey()? {
            Some(pk) => pk,
            None => return Ok(None),
        },
    };
    let store = state.open_store()?;
    store
        .get_user_relay_list(&target)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn publish_user_relay_list(
    state: State<'_, AppState>,
    input: PublishRelayListInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();
    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for_kind(&signer, KIND_RELAY_LIST, "")
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = RelayListDraft {
        revision,
        status: PublicationStatus::Published,
        relays: input.relays,
        delegation: input.delegation,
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
pub fn list_delegations_state(state: State<'_, AppState>) -> Result<DelegationsOverview, String> {
    let Some(active) = state.current_active_pubkey()? else {
        return Ok(DelegationsOverview {
            issued_grants: Vec::new(),
            received_grants: Vec::new(),
            revocations: Vec::new(),
            revoked_grant_ids: Vec::new(),
        });
    };
    let store = state.open_store()?;
    let resolver = store
        .build_delegation_resolver()
        .map_err(|e| e.to_string())?;
    let issued_grants = store
        .list_delegations_for_master(&active)
        .map_err(|e| e.to_string())?;
    let received_grants = store
        .list_active_delegations_for_device(&active)
        .map_err(|e| e.to_string())?;
    let revocations = store
        .list_revocations_for_master(&active)
        .map_err(|e| e.to_string())?;
    let revoked_grant_ids: Vec<String> = issued_grants
        .iter()
        .filter(|g| resolver.is_grant_revoked(g))
        .map(|g| g.delegation_id.clone())
        .collect();

    Ok(DelegationsOverview {
        issued_grants,
        received_grants,
        revocations,
        revoked_grant_ids,
    })
}

#[tauri::command]
pub async fn publish_delegation(
    state: State<'_, AppState>,
    input: PublishDelegationInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let master = key.public_key_hex();
    let settings = {
        let store = state.open_store()?;
        store.load_settings().map_err(|e| e.to_string())?
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = DelegationDraft {
        delegate: input.delegate.trim().to_lowercase(),
        allowed_kinds: input.allowed_kinds,
        can_withdraw: input.can_withdraw,
        not_before: input.not_before,
        not_after: input.not_after,
    }
    .into_unsigned_event(master, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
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
                revision: 1,
                queued_offline: true,
                deliveries: Vec::new(),
            });
        }
    }

    let (queued, deliveries) = deliver_event_to_enabled_relays(&state, &settings, &event).await?;
    Ok(PublishResult {
        event_id: event.id,
        revision: 1,
        queued_offline: queued,
        deliveries,
    })
}

#[tauri::command]
pub async fn publish_revocation(
    state: State<'_, AppState>,
    input: PublishRevocationInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let master = key.public_key_hex();
    let settings = {
        let store = state.open_store()?;
        store.load_settings().map_err(|e| e.to_string())?
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = RevocationDraft {
        revoked_delegation: input
            .revoked_delegation
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty()),
        revoked_delegate: input
            .revoked_delegate
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty()),
    }
    .into_unsigned_event(master, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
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
                revision: 1,
                queued_offline: true,
                deliveries: Vec::new(),
            });
        }
    }

    let (queued, deliveries) = deliver_event_to_enabled_relays(&state, &settings, &event).await?;
    Ok(PublishResult {
        event_id: event.id,
        revision: 1,
        queued_offline: queued,
        deliveries,
    })
}
