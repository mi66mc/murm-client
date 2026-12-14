use std::path::PathBuf;

use murm_core::delegation::{DelegationDraft, RevocationDraft};
use murm_core::error::CoreError;
use murm_core::keys::load_profile;
use murm_core::publication::PublicationStatus;
use murm_core::social::{
    CommentDraft, KIND_COMMENT, KIND_PROFILE, ProfileDraft, generate_comment_slug,
};
use murm_core::store::{ClientSettings, LocalStore, coarsen_timestamp, unix_now};
use murm_core::transport::RelayClient;

use crate::handlers::{resolve_active_pubkey, submit_to_relays};

pub async fn handle_relay_discover(
    store: &LocalStore,
    settings: &ClientSettings,
    url: String,
) -> Result<(), CoreError> {
    let client = RelayClient::new(&url, settings)?;
    let events = client.get_relays().await?;
    let mut newly = 0usize;
    for ev in &events {
        if store.put_verified_event(ev)? {
            newly += 1;
        }
    }
    println!(
        "verified {} public relay announcements ({} newly cached):",
        events.len(),
        newly
    );
    for ann in store.list_relay_announcements()? {
        let urls: Vec<String> = ann
            .transports
            .iter()
            .map(|t| format!("[{}] {}", t.transport_type.as_str(), t.url))
            .collect();
        println!(
            "  {} {} — {}",
            &ann.relay_pubkey[..12],
            ann.name.as_deref().unwrap_or("(unnamed)"),
            urls.join(", ")
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_profile_set(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    name: Option<String>,
    display_name: Option<String>,
    about: Option<String>,
    website: Option<String>,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let signer = key.public_key_hex();
    let revision = store.next_revision_for_kind(&signer, KIND_PROFILE, "")?;
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);

    let event = ProfileDraft {
        revision,
        status: PublicationStatus::Published,
        name,
        display_name,
        about,
        website,
        avatar: None,
        links: Vec::new(),
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)?
    .sign(&key.signing_key())?;

    store.put_verified_event(&event)?;
    println!("signed kind:0 profile {} (revision {})", event.id, revision);
    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}

pub fn handle_profile_show(data_dir: &PathBuf, store: &LocalStore) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    match store.get_author_profile(&active)? {
        Some(p) => {
            println!("pubkey: {}", p.logical_author);
            println!("revision: {}", p.revision);
            if let Some(v) = p.display_name {
                println!("display_name: {v}");
            }
            if let Some(v) = p.name {
                println!("name: @{v}");
            }
            if let Some(v) = p.about {
                println!("about: {v}");
            }
            if let Some(v) = p.website {
                println!("website: {v}");
            }
        }
        None => println!("no kind:0 profile cached for {active}"),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_comment_add(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    reply_to: String,
    root: Option<String>,
    slug: Option<String>,
    body: String,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let signer = key.public_key_hex();
    let comment_slug = slug.unwrap_or_else(generate_comment_slug);
    let revision = store.next_revision_for_kind(&signer, KIND_COMMENT, &comment_slug)?;
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);

    let event = CommentDraft {
        comment: comment_slug,
        revision,
        status: PublicationStatus::Published,
        reply_to: reply_to.clone(),
        root: root.or(Some(reply_to)),
        language: None,
        content: Some(body),
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)?
    .sign(&key.signing_key())?;

    store.put_verified_event(&event)?;
    println!("signed kind:2 comment {} (revision {})", event.id, revision);
    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}

pub fn handle_comment_list(store: &LocalStore, root_id: &str) -> Result<(), CoreError> {
    let comments = store.list_comments_for_root(root_id, false)?;
    if comments.is_empty() {
        println!("no comments cached for {root_id}");
        return Ok(());
    }
    for c in comments {
        println!(
            "{} [{} r{}] {}: {}",
            &c.event_id[..12],
            c.comment,
            c.revision,
            &c.logical_author[..12],
            c.content.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

pub async fn handle_delegate_grant(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    delegate: String,
    kinds: Vec<i64>,
    can_withdraw: bool,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let master = key.public_key_hex();
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);

    let event = DelegationDraft {
        delegate,
        allowed_kinds: if kinds.is_empty() {
            vec![0, 1, 2, 5]
        } else {
            kinds
        },
        can_withdraw,
        not_before: None,
        not_after: None,
    }
    .into_unsigned_event(master, created_at)?
    .sign(&key.signing_key())?;

    store.put_verified_event(&event)?;
    println!("signed kind:6 delegation {}", event.id);
    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}

pub async fn handle_delegate_revoke(
    data_dir: &PathBuf,
    store: &LocalStore,
    settings: &ClientSettings,
    passphrase: Option<&str>,
    delegation: Option<String>,
    delegate: Option<String>,
    offline: bool,
) -> Result<(), CoreError> {
    let active = resolve_active_pubkey(data_dir, store)?;
    let (key, _) = load_profile(data_dir, &active, passphrase)?;
    let master = key.public_key_hex();
    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);

    let event = RevocationDraft {
        revoked_delegation: delegation,
        revoked_delegate: delegate,
    }
    .into_unsigned_event(master, created_at)?
    .sign(&key.signing_key())?;

    store.put_verified_event(&event)?;
    println!("signed kind:7 revocation {}", event.id);
    if offline {
        store.enqueue_outbox(&event.id, Some("saved offline"))?;
        return Ok(());
    }
    submit_to_relays(store, settings, &event).await
}
