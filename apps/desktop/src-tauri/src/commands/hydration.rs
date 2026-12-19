use std::collections::HashSet;

use murm_core::delegation::{KIND_DELEGATION, KIND_REVOCATION, parse_delegation};
use murm_core::event::{Event, is_lower_hex};
use murm_core::json::JsonValue;
use murm_core::social::KIND_PROFILE;
use murm_core::store::{ClientSettings, RelayConfig};
use murm_core::transport::{EventQuery, FetchEventOutcome, Filter, RelayClient};
use tokio::task::JoinSet;

use crate::state::AppState;

const PROFILE_BATCH_SIZE: usize = 50;

/// Best-effort, on-demand batch hydration for newly fetched events:
/// 1. Fetches missing MIP-10 `kind: 6` delegation grants referenced by `header.delegation`,
///    plus `kind: 7` revocations for their `master` signers (preserving revocation-safe precedence).
/// 2. Batch-fetches missing MIP-11 `kind: 0` author profiles strictly for signers appearing
///    in `events` (instead of vacuuming all profiles on the relay).
pub async fn hydrate_events_metadata(
    state: &AppState,
    settings: &ClientSettings,
    relays: &[RelayConfig],
    events: &[Event],
) {
    if relays.is_empty() || events.is_empty() {
        return;
    }

    // --- 1. On-demand MIP-10 delegation grants & master revocations ---
    let mut referenced_delegations: Vec<String> = Vec::new();
    let mut seen_del = HashSet::new();
    for ev in events {
        if let Some(del_id) = ev.header.get("delegation").and_then(JsonValue::as_str) {
            if is_lower_hex(del_id, 64) && seen_del.insert(del_id.to_string()) {
                referenced_delegations.push(del_id.to_string());
            }
        }
    }

    if !referenced_delegations.is_empty() {
        let missing_delegations: Vec<String> = match state.open_store() {
            Ok(store) => referenced_delegations
                .iter()
                .filter(|id| store.get_event(id).ok().flatten().is_none())
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        };

        if !missing_delegations.is_empty() {
            let mut join_set = JoinSet::new();
            for del_id in missing_delegations {
                let relays_owned = relays.to_vec();
                let settings_owned = settings.clone();
                join_set.spawn(async move {
                    for relay in relays_owned {
                        let Ok(client) = RelayClient::new(&relay.base_url, &settings_owned) else {
                            continue;
                        };
                        if let Ok(FetchEventOutcome::Found { event, .. }) =
                            client.get_event(&del_id, None).await
                        {
                            if event.kind == KIND_DELEGATION {
                                return Some(event);
                            }
                        }
                    }
                    None
                });
            }
            let mut fetched_grants = Vec::new();
            while let Some(res) = join_set.join_next().await {
                if let Ok(Some(ev)) = res {
                    fetched_grants.push(ev);
                }
            }
            if !fetched_grants.is_empty() {
                if let Ok(store) = state.open_store() {
                    for ev in &fetched_grants {
                        let _ = store.put_verified_event(ev);
                    }
                }
            }
        }

        // Collect masters of all referenced delegations so we also fetch any kind:7 revocations.
        let masters: Vec<String> = match state.open_store() {
            Ok(store) => {
                let mut mset = HashSet::new();
                for del_id in &referenced_delegations {
                    if let Ok(Some(ev)) = store.get_event(del_id) {
                        if let Ok(grant) = parse_delegation(&ev) {
                            mset.insert(grant.master);
                        }
                    }
                }
                mset.into_iter().collect()
            }
            Err(_) => Vec::new(),
        };

        if !masters.is_empty() {
            fetch_batch_kind_for_signers(state, settings, relays, KIND_REVOCATION, &masters, None)
                .await;
        }
    }

    // --- 2. On-demand batch MIP-11 kind:0 profiles for missing authors only ---
    let missing_authors: Vec<String> = match state.open_store() {
        Ok(store) => {
            let resolver = store.build_delegation_resolver().unwrap_or_default();
            let mut candidates = HashSet::new();
            for ev in events {
                let auth = resolver.resolve(ev);
                if !auth.is_revoked_or_invalid_delegate {
                    candidates.insert(auth.logical_author);
                }
            }
            candidates
                .into_iter()
                .filter(|pk| !store.has_cached_profile_for_signer(pk).unwrap_or(false))
                .collect()
        }
        Err(_) => Vec::new(),
    };

    if !missing_authors.is_empty() {
        fetch_batch_kind_for_signers(
            state,
            settings,
            relays,
            KIND_PROFILE,
            &missing_authors,
            Some("current"),
        )
        .await;
    }
}

/// Queries enabled relays in parallel for a specific `kind` scoped strictly to `signers` (in batches of 50).
pub async fn fetch_batch_kind_for_signers(
    state: &AppState,
    settings: &ClientSettings,
    relays: &[RelayConfig],
    kind: i64,
    signers: &[String],
    view: Option<&str>,
) {
    if relays.is_empty() || signers.is_empty() {
        return;
    }

    for chunk in signers.chunks(PROFILE_BATCH_SIZE) {
        let query = EventQuery {
            filters: vec![Filter {
                kinds: Some(vec![kind]),
                signers: Some(chunk.to_vec()),
                ..Default::default()
            }],
            limit: 100,
            cursor: None,
            view: view.map(ToString::to_string),
        };

        let mut join_set = JoinSet::new();
        for relay in relays {
            let base_url = relay.base_url.clone();
            let settings_owned = settings.clone();
            let q = query.clone();
            join_set.spawn(async move {
                let client = RelayClient::new(&base_url, &settings_owned).ok()?;
                client.query_events(&q).await.ok().map(|resp| resp.events)
            });
        }

        let mut fetched = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(evs)) = res {
                fetched.extend(evs);
            }
        }

        if !fetched.is_empty() {
            if let Ok(store) = state.open_store() {
                for ev in &fetched {
                    let _ = store.put_verified_event(ev);
                }
            }
        }
    }
}
