mod handlers;
mod social_handlers;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use murm_core::default_data_dir;
use murm_core::error::CoreError;
use murm_core::keys::{IdentityKey, list_profiles, load_profile, save_profile};
use murm_core::store::LocalStore;
use murm_core::transport::RelayClient;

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
    /// Generate a new ML-DSA-65 (FIPS 204) profile and set it as active
    Keygen {
        #[arg(long, default_value = "default")]
        label: String,
    },
    /// Import a 64-char hex ML-DSA-65 seed as a profile and set it as active
    ImportKey {
        seed_hex: String,
        #[arg(long, default_value = "imported")]
        label: String,
    },
    /// List all stored signing profiles
    Profiles,
    /// Switch the active signing profile by label or signer fingerprint prefix
    Use {
        /// Label or hex signer fingerprint prefix
        target: String,
    },
    /// Print the active ML-DSA-65 signer fingerprint
    Whoami,
    /// Manage configured relays
    Relay {
        #[command(subcommand)]
        action: RelayAction,
    },
    /// Publish or revise a kind:1 publication
    Publish {
        slug: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        summary: Option<String>,
        #[arg(long, value_delimiter = ',')]
        topics: Vec<String>,
        #[arg(long)]
        language: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        pow_bits: u32,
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
    /// Manage signed MIP-11 kind:0 public author profile
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Publish or list MIP-11 kind:2 threaded comments
    Comment {
        #[command(subcommand)]
        action: CommentAction,
    },
    /// Manage MIP-10 kind:6/kind:7 device key delegations and revocations
    Delegate {
        #[command(subcommand)]
        action: DelegateAction,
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
    /// Fetch and verify public kind:4 relay announcements via GET /relays (MIP-06)
    Discover {
        url: String,
    },
    Remove {
        id: i64,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    Show,
    Set {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        about: Option<String>,
        #[arg(long)]
        website: Option<String>,
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Subcommand)]
enum CommentAction {
    Add {
        #[arg(long)]
        reply_to: String,
        #[arg(long)]
        root: Option<String>,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        body: String,
        #[arg(long)]
        offline: bool,
    },
    List {
        root_id: String,
    },
}

#[derive(Subcommand)]
enum DelegateAction {
    Grant {
        delegate_pubkey: String,
        #[arg(long, value_delimiter = ',')]
        kinds: Vec<i64>,
        #[arg(long)]
        no_withdraw: bool,
        #[arg(long)]
        offline: bool,
    },
    Revoke {
        #[arg(long)]
        delegation: Option<String>,
        #[arg(long)]
        delegate: Option<String>,
        #[arg(long)]
        offline: bool,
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

async fn run() -> Result<(), CoreError> {
    let mut cli = Cli::parse();
    if cli.passphrase.is_none() {
        cli.passphrase = std::env::var("MURM_PASSPHRASE")
            .ok()
            .filter(|s| !s.is_empty());
    }
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let store = LocalStore::open(&data_dir.join("murm.db"))?;
    let settings = store.load_settings()?;

    match cli.command {
        Commands::Keygen { label } => {
            let key = IdentityKey::generate();
            let ks = save_profile(&data_dir, &key, label, cli.passphrase.as_deref())?;
            store.set_active_pubkey(Some(&ks.pubkey))?;
            println!("generated ML-DSA-65 profile '{}' (active)", ks.label);
            println!("signer fingerprint: {}", ks.pubkey);
        }
        Commands::ImportKey { seed_hex, label } => {
            let key = IdentityKey::from_seed_hex(&seed_hex)?;
            let ks = save_profile(&data_dir, &key, label, cli.passphrase.as_deref())?;
            store.set_active_pubkey(Some(&ks.pubkey))?;
            println!("imported ML-DSA-65 profile '{}' (active)", ks.label);
            println!("signer fingerprint: {}", ks.pubkey);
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
                .ok_or_else(|| CoreError::KeyStore(format!("no profile matching '{target}'")))?;
            store.set_active_pubkey(Some(&matched.pubkey))?;
            println!(
                "active profile switched to '{}' ({})",
                matched.label, matched.pubkey
            );
        }
        Commands::Whoami => {
            let pubkey = handlers::resolve_active_pubkey(&data_dir, &store)?;
            let (key, ks) = load_profile(&data_dir, &pubkey, cli.passphrase.as_deref())?;
            println!("label: {}", ks.label);
            println!("algorithm: ML-DSA-65 (FIPS 204)");
            println!("signer fingerprint: {}", key.signer_hex());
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
            RelayAction::Discover { url } => {
                social_handlers::handle_relay_discover(&store, &settings, url).await?;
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
            handlers::handle_publish(
                &data_dir,
                &store,
                &settings,
                cli.passphrase.as_deref(),
                slug,
                title,
                summary,
                topics,
                language,
                body,
                file,
                pow_bits,
                offline,
            )
            .await?;
        }
        Commands::Withdraw { slug, offline } => {
            handlers::handle_withdraw(
                &data_dir,
                &store,
                &settings,
                cli.passphrase.as_deref(),
                slug,
                offline,
            )
            .await?;
        }
        Commands::List {
            include_withdrawn,
            topic,
            language,
        } => {
            for item in store.list_current_publications(
                include_withdrawn,
                topic.as_deref(),
                language.as_deref(),
                None,
            )? {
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
        Commands::Sync { limit } => handlers::handle_sync(&store, &settings, limit).await?,
        Commands::Bundle { action } => match action {
            BundleAction::Export { path } => handlers::handle_bundle_export(&store, path)?,
            BundleAction::Import { path } => handlers::handle_bundle_import(&store, path)?,
        },
        Commands::Profile { action } => match action {
            ProfileAction::Show => social_handlers::handle_profile_show(&data_dir, &store)?,
            ProfileAction::Set {
                name,
                display_name,
                about,
                website,
                offline,
            } => {
                social_handlers::handle_profile_set(
                    &data_dir,
                    &store,
                    &settings,
                    cli.passphrase.as_deref(),
                    name,
                    display_name,
                    about,
                    website,
                    offline,
                )
                .await?;
            }
        },
        Commands::Comment { action } => match action {
            CommentAction::Add {
                reply_to,
                root,
                slug,
                body,
                offline,
            } => {
                social_handlers::handle_comment_add(
                    &data_dir,
                    &store,
                    &settings,
                    cli.passphrase.as_deref(),
                    reply_to,
                    root,
                    slug,
                    body,
                    offline,
                )
                .await?;
            }
            CommentAction::List { root_id } => {
                social_handlers::handle_comment_list(&store, &root_id)?;
            }
        },
        Commands::Delegate { action } => match action {
            DelegateAction::Grant {
                delegate_pubkey,
                kinds,
                no_withdraw,
                offline,
            } => {
                social_handlers::handle_delegate_grant(
                    &data_dir,
                    &store,
                    &settings,
                    cli.passphrase.as_deref(),
                    delegate_pubkey,
                    kinds,
                    !no_withdraw,
                    offline,
                )
                .await?;
            }
            DelegateAction::Revoke {
                delegation,
                delegate,
                offline,
            } => {
                social_handlers::handle_delegate_revoke(
                    &data_dir,
                    &store,
                    &settings,
                    cli.passphrase.as_deref(),
                    delegation,
                    delegate,
                    offline,
                )
                .await?;
            }
        },
    }
    Ok(())
}
