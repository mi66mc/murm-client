use std::collections::HashSet;
use std::fs::File;
use std::path::PathBuf;

use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::error::CoreError;
use murm_core::event::Event;
use murm_core::keys::{list_profiles, load_profile};
use murm_core::pow::mine_event_pow;
use murm_core::publication::{KIND_PUBLICATION, PublicationDraft, PublicationStatus};
use murm_core::social::KIND_PROFILE;
use murm_core::store::{ClientSettings, LocalStore, coarsen_timestamp, unix_now};
use murm_core::transport::{
    EventQuery, Filter, RelayClient, SyncRequest, compute_filter_hash,
};

/// Upper bound on sync pages per relay to prevent an infinite loop from a malicious relay.
const MAX_CLI_SYNC_PAGES: usize = 50;

pub fn resolve_active_pubkey(data_dir: &PathBuf, store: &LocalStore) -> Result<String, CoreError> {
    let profiles = list_profiles(data_dir)?;
    if let Some(active) = store.get_active_pubkey()? {
        if profiles.iter().any(|p| p.pubkey == active) {
            return Ok(active);
        }
    }
    if let Some(first) = profiles.first() {
        store.set_active_pubkey(Some(&first.pubkey))?;
        return Ok(first.pubkey.clone());
    }
    Err(CoreError::KeyStore(
        "no signing profile configured (run `murm keygen` first)".to_string(),
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_publish(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    slug: String,
    title: Option<String>,
    summary: Option<String>,
    topics: Vec<String>,
    language: Option<String>,
    body: Option<String>,
    file: Option<PathBuf>,
    pow_bits: u32,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let signer = key.public_key_hex();
    let content = match (body, file) {
        (Some(text), _) => text,
        (None, Some(path)) => std::fs::read_to_string(path)?,
        (None, None) => {
            return Err(CoreError::Validation(
                "provide either --body or --file".to_string(),
            ));
        }
    };

    let revision = store.next_revision_for(&signer, &slug)?;
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let mut unsigned = PublicationDraft {
        publication: slug,
        revision,
        status: PublicationStatus::Published,
        title,
        summary,
        topics,
        language,
        references: Vec::new(),
        content: Some(content),
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)?;

    let target_pow = if pow_bits > 0 {
        pow_bits
    } else {
        settings.default_event_pow_bits
    };
    if target_pow > 0 {
        eprintln!("mining event-bound PoW ({target_pow} bits)...");
        unsigned = mine_event_pow(&unsigned, target_pow, None)?;
    }

    let event = unsigned.sign(&key)?;
    store.put_verified_event(&event)?;
    println!("signed event {} (revision {})", event.id, revision);

    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        println!("queued offline (not submitted)");
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}

pub async fn handle_withdraw(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    slug: String,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let signer = key.public_key_hex();
    let revision = store.next_revision_for(&signer, &slug)?;
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = PublicationDraft {
        publication: slug,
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
    .into_unsigned_event(signer, created_at)?;

    let event = unsigned.sign(&key)?;
    store.put_verified_event(&event)?;
    println!("signed withdrawal {} (revision {})", event.id, revision);

    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}

pub async fn handle_sync(
    store: &LocalStore,
    settings: &ClientSettings,
    limit: i64,
) -> Result<(), CoreError> {
    let filters = vec![Filter {
        kinds: Some(vec![KIND_PUBLICATION]),
        ..Default::default()
    }];
    let filter_hash = compute_filter_hash(&filters)?;
    let relays: Vec<_> = store
        .list_relays()?
        .into_iter()
        .filter(|r| r.enabled)
        .collect();

    if relays.is_empty() {
        println!("no enabled relays configured (use `murm relay add <url>`)");
        return Ok(());
    }

    for relay in relays {
        let client = match RelayClient::new(&relay.base_url, settings) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("relay {} skipped: {err}", relay.name);
                continue;
            }
        };
        let mut cursor = store.get_sync_cursor(&relay.base_url, &filter_hash)?;
        let mut imported = 0usize;
        let mut synced_signers = HashSet::new();

        for _page in 0..MAX_CLI_SYNC_PAGES {
            let req = SyncRequest {
                filters: filters.clone(),
                cursor: cursor.clone(),
                limit,
            };
            match client.sync_events(&req).await {
                Ok(resp) => {
                    for ev in &resp.events {
                        synced_signers.insert(ev.signer.clone());
                        if store.put_verified_event(ev)? {
                            imported += 1;
                        }
                    }
                    store.save_sync_cursor(&relay.base_url, &filter_hash, &resp.cursor)?;
                    cursor = Some(resp.cursor);
                    if !resp.has_more {
                        break;
                    }
                }
                Err(CoreError::RelayProblem { ref code, .. }) if code == "cursor_expired" => {
                    store.clear_sync_cursor(&relay.base_url, &filter_hash)?;
                    cursor = None;
                }
                Err(err) => {
                    eprintln!("sync error on {}: {err}", relay.name);
                    break;
                }
            }
        }

        // Batch-fetch missing kind:0 author profiles strictly for authors synced in this batch.
        let missing_authors: Vec<String> = synced_signers
            .into_iter()
            .filter(|pk| !store.has_cached_profile_for_signer(pk).unwrap_or(false))
            .collect();
        for chunk in missing_authors.chunks(50) {
            let q = EventQuery {
                filters: vec![Filter {
                    kinds: Some(vec![KIND_PROFILE]),
                    signers: Some(chunk.to_vec()),
                    ..Default::default()
                }],
                limit: 100,
                cursor: None,
                view: Some("current".to_string()),
            };
            if let Ok(resp) = client.query_events(&q).await {
                for ev in &resp.events {
                    let _ = store.put_verified_event(ev);
                }
            }
        }

        let _ = store.mark_relay_synced(&relay.base_url);
        println!("synced {}: {} new events", relay.name, imported);
    }
    Ok(())
}

pub fn handle_bundle_export(store: &LocalStore, path: PathBuf) -> Result<(), CoreError> {
    let events = store.list_all_events()?;
    let mut file = File::create(&path)?;
    let count = export_bundle_ndjson(&events, &mut file)?;
    println!("exported {} events to {}", count, path.display());
    Ok(())
}

pub fn handle_bundle_import(store: &LocalStore, path: PathBuf) -> Result<(), CoreError> {
    let file = File::open(&path)?;
    let report = import_bundle_ndjson(file, BundleImportLimits::default())?;
    let mut inserted = 0usize;
    for ev in &report.valid_events {
        if store.put_verified_event(ev)? {
            inserted += 1;
        }
    }
    println!(
        "imported {} new events ({} valid, {} duplicates, {} invalid lines)",
        inserted,
        report.valid_events.len(),
        report.duplicate_count,
        report.errors.len()
    );
    Ok(())
}

pub async fn submit_to_relays(
    store: &LocalStore,
    settings: &ClientSettings,
    event: &Event,
) -> Result<(), CoreError> {
    let relays: Vec<_> = store
        .list_relays()?
        .into_iter()
        .filter(|r| r.enabled)
        .collect();
    if relays.is_empty() {
        store.enqueue_outbox(&event.id, Some("no enabled relays configured"))?;
        println!("no enabled relays configured; queued in offline outbox");
        return Ok(());
    }

    let mut any_ack = false;
    let mut last_err = None;
    for relay in relays {
        match RelayClient::new(&relay.base_url, settings) {
            Ok(client) => match client
                .publish_event_with_auto_pow(event, settings.auto_pow_max_bits)
                .await
            {
                Ok(ack) => {
                    any_ack = true;
                    println!("relay {}: {}", relay.name, ack.status);
                }
                Err(err) => {
                    eprintln!("relay {} failed: {err}", relay.name);
                    last_err = Some(err.to_string());
                }
            },
            Err(err) => {
                eprintln!("relay {} skipped: {err}", relay.name);
                last_err = Some(err.to_string());
            }
        }
    }

    if any_ack {
        store.remove_from_outbox(&event.id)?;
    } else {
        store.enqueue_outbox(&event.id, last_err.as_deref())?;
        println!("queued in offline outbox (no relay acknowledged storage)");
    }
    Ok(())
}
