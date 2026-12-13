use std::fs::File;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use murm_core::bundle::{BundleImportLimits, export_bundle_ndjson, import_bundle_ndjson};
use murm_core::default_data_dir;
use murm_core::error::CoreError;
use murm_core::keys::{IdentityKey, list_profiles, load_profile, save_profile};
use murm_core::pow::mine_event_pow;
use murm_core::publication::{KIND_PUBLICATION, PublicationDraft, PublicationStatus};
use murm_core::store::{LocalStore, coarsen_timestamp, unix_now};
use murm_core::transport::{Filter, RelayClient, SyncRequest, compute_filter_hash};

#[derive(Parser)]
#[command(
    name = "murm",
    about = "Minimal local-first CLI for the Murm protocol (publications-test-v1)"
)]
struct Cli {
    /// Custom data directory (defaults to OS local data dir)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Optional passphrase for unlocking/encrypting the local keystore (or set MURM_PASSPHRASE)
    #[arg(long, global = true)]
    passphrase: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 profile and set it as active
    Keygen {
        #[arg(long, default_value = "default")]
        label: String,
    },
    /// Import a 64-char hex Ed25519 seed as a profile and set it as active
    ImportKey {
        seed_hex: String,
        #[arg(long, default_value = "imported")]
        label: String,
    },
    /// List all stored signing profiles
    Profiles,
    /// Switch the active signing profile by label or public key prefix
    Use {
        /// Label or hex public key prefix
        target: String,
    },
    /// Print the active public key (signer)
    Whoami,
    /// Manage configured relays
    Relay {
        #[command(subcommand)]
        action: RelayAction,
    },
    /// Publish or revise a kind:1 publication
    Publish {
        /// Stable publication slug ([A-Za-z0-9][A-Za-z0-9._~-]{0,127})
        slug: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        summary: Option<String>,
        #[arg(long, value_delimiter = ',')]
        topics: Vec<String>,
        #[arg(long)]
        language: Option<String>,
        /// Markdown body (or provide --file)
        #[arg(long)]
        body: Option<String>,
        /// Path to Markdown file
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional event-bound PoW target bits (0 = none)
        #[arg(long, default_value_t = 0)]
        pow_bits: u32,
        /// Sign and store locally without submitting to relays
        #[arg(long)]
        offline: bool,
    },
    /// Withdraw a publication by publishing a higher withdrawn revision
    Withdraw {
        slug: String,
        #[arg(long)]
        offline: bool,
    },
    /// List locally cached publications (view: current)
    List {
        #[arg(long)]
        include_withdrawn: bool,
        #[arg(long)]
        topic: Option<String>,
        #[arg(long)]
        language: Option<String>,
    },
    /// Sync kind:1 publications from all enabled relays
    Sync {
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// Export or import offline .murm NDJSON bundles
    Bundle {
        #[command(subcommand)]
        action: BundleAction,
    },
}

#[derive(Subcommand)]
enum RelayAction {
    Add {
        url: String,
        #[arg(long, default_value = "")]
        name: String,
    },
    List,
    Info {
        url: String,
    },
    Remove {
        id: i64,
    },
}

#[derive(Subcommand)]
enum BundleAction {
    Export { path: PathBuf },
    Import { path: PathBuf },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn resolve_active_pubkey(data_dir: &PathBuf, store: &LocalStore) -> Result<String, CoreError> {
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

async fn run() -> Result<(), CoreError> {
    let mut cli = Cli::parse();
    if cli.passphrase.is_none() {
        cli.passphrase = std::env::var("MURM_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty());
    }
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let db_path = data_dir.join("murm.db");
    let store = LocalStore::open(&db_path)?;
    let settings = store.load_settings()?;

    match cli.command {
        Commands::Keygen { label } => {
            let key = IdentityKey::generate();
            let ks = save_profile(&data_dir, &key, label, cli.passphrase.as_deref())?;
            store.set_active_pubkey(Some(&ks.pubkey))?;
            println!("generated profile '{}' (active)", ks.label);
            println!("public key (signer): {}", ks.pubkey);
        }
        Commands::ImportKey { seed_hex, label } => {
            let key = IdentityKey::from_seed_hex(&seed_hex)?;
            let ks = save_profile(&data_dir, &key, label, cli.passphrase.as_deref())?;
            store.set_active_pubkey(Some(&ks.pubkey))?;
            println!("imported profile '{}' (active)", ks.label);
            println!("public key (signer): {}", ks.pubkey);
        }
        Commands::Profiles => {
            let profiles = list_profiles(&data_dir)?;
            let active = store.get_active_pubkey()?;
            if profiles.is_empty() {
                println!("no profiles stored (run `murm keygen`)");
                return Ok(());
            }
            for p in profiles {
                let marker = if active.as_deref() == Some(p.pubkey.as_str()) {
                    "*"
                } else {
                    " "
                };
                println!(
                    "{marker} {} [{}] {}",
                    p.label,
                    if p.encrypted { "encrypted" } else { "plain" },
                    p.pubkey
                );
            }
        }
        Commands::Use { target } => {
            let profiles = list_profiles(&data_dir)?;
            let query = target.trim().to_lowercase();
            let matched = profiles
                .iter()
                .find(|p| p.pubkey == query || p.label.to_lowercase() == query)
                .or_else(|| profiles.iter().find(|p| p.pubkey.starts_with(&query)))
                .ok_or_else(|| {
                    CoreError::KeyStore(format!("no profile matching '{target}'"))
                })?;
            store.set_active_pubkey(Some(&matched.pubkey))?;
            println!("active profile switched to '{}' ({})", matched.label, matched.pubkey);
        }
        Commands::Whoami => {
            let pubkey = resolve_active_pubkey(&data_dir, &store)?;
            let (key, ks) = load_profile(&data_dir, &pubkey, cli.passphrase.as_deref())?;
            println!("label: {}", ks.label);
            println!("public key (signer): {}", key.public_key_hex());
            println!("encrypted: {}", ks.encrypted);
        }
        Commands::Relay { action } => match action {
            RelayAction::Add { url, name } => {
                let relay = store.add_relay(&name, &url, None)?;
                println!(
                    "added relay #{} ({}) [{}]",
                    relay.id,
                    relay.name,
                    relay.transport.as_str()
                );
            }
            RelayAction::List => {
                for r in store.list_relays()? {
                    println!(
                        "#{} [{}] {} ({})",
                        r.id,
                        r.transport.as_str(),
                        r.name,
                        if r.enabled { "enabled" } else { "disabled" }
                    );
                }
            }
            RelayAction::Info { url } => {
                let client = RelayClient::new(&url, &settings)?;
                let info = client.get_info().await?;
                println!("{}", info.raw_json);
            }
            RelayAction::Remove { id } => {
                if store.remove_relay(id)? {
                    println!("removed relay #{id}");
                } else {
                    println!("relay #{id} not found");
                }
            }
        },
        Commands::Publish {
            slug,
            title,
            summary,
            topics,
            language,
            body,
            file,
            pow_bits,
            offline,
        } => {
            let active = resolve_active_pubkey(&data_dir, &store)?;
            let (key, _) = load_profile(&data_dir, &active, cli.passphrase.as_deref())?;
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

            let event = unsigned.sign(&key.signing_key())?;
            store.put_verified_event(&event)?;
            println!("signed event {} (revision {})", event.id, revision);

            if offline {
                store.enqueue_outbox(&event.id, Some("saved offline"))?;
                println!("queued offline (not submitted)");
                return Ok(());
            }

            submit_to_relays(&store, &settings, &event).await?;
        }
        Commands::Withdraw { slug, offline } => {
            let active = resolve_active_pubkey(&data_dir, &store)?;
            let (key, _) = load_profile(&data_dir, &active, cli.passphrase.as_deref())?;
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
            }
            .into_unsigned_event(signer, created_at)?;

            let event = unsigned.sign(&key.signing_key())?;
            store.put_verified_event(&event)?;
            println!("signed withdrawal {} (revision {})", event.id, revision);

            if offline {
                store.enqueue_outbox(&event.id, Some("saved offline"))?;
                return Ok(());
            }
            submit_to_relays(&store, &settings, &event).await?;
        }
        Commands::List {
            include_withdrawn,
            topic,
            language,
        } => {
            let items = store.list_current_publications(
                include_withdrawn,
                topic.as_deref(),
                language.as_deref(),
                None,
            )?;
            for item in items {
                let p = item.current;
                println!(
                    "{} [r{} {}] {} ({})",
                    p.publication,
                    p.revision,
                    p.status.as_str(),
                    p.title.as_deref().unwrap_or("(untitled)"),
                    &p.event_id[..12]
                );
            }
        }
        Commands::Sync { limit } => {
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
                let client = match RelayClient::new(&relay.base_url, &settings) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("relay {} skipped: {err}", relay.name);
                        continue;
                    }
                };
                let mut cursor = store.get_sync_cursor(&relay.base_url, &filter_hash)?;
                let mut imported = 0usize;

                loop {
                    let req = SyncRequest {
                        filters: filters.clone(),
                        cursor: cursor.clone(),
                        limit,
                    };
                    match client.sync_events(&req).await {
                        Ok(resp) => {
                            for ev in &resp.events {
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
                        Err(CoreError::RelayProblem { ref code, .. })
                            if code == "cursor_expired" =>
                        {
                            store.clear_sync_cursor(&relay.base_url, &filter_hash)?;
                            cursor = None;
                        }
                        Err(err) => {
                            eprintln!("sync error on {}: {err}", relay.name);
                            break;
                        }
                    }
                }
                let _ = store.mark_relay_synced(&relay.base_url);
                println!("synced {}: {} new events", relay.name, imported);
            }
        }
        Commands::Bundle { action } => match action {
            BundleAction::Export { path } => {
                let events = store.list_all_events()?;
                let mut file = File::create(&path)?;
                let count = export_bundle_ndjson(&events, &mut file)?;
                println!("exported {} events to {}", count, path.display());
            }
            BundleAction::Import { path } => {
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
            }
        },
    }
    Ok(())
}

async fn submit_to_relays(
    store: &LocalStore,
    settings: &murm_core::store::ClientSettings,
    event: &murm_core::event::Event,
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
