use std::collections::HashMap;

use murm_core::event::Event;
use murm_core::json::JsonValue;
use murm_core::publication::PublicationStatus;
use murm_core::social::{
    AuthorProfile, Comment, CommentDraft, KIND_COMMENT, KIND_PROFILE, ProfileDraft, ProfileLink,
    generate_comment_slug,
};
use murm_core::store::{coarsen_timestamp, unix_now};
use murm_core::transport::{EventQuery, Filter, HeaderCondition, RelayClient};
use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::task::JoinSet;

use crate::commands::hydration::hydrate_events_metadata;
use crate::commands::publications::{PublishResult, deliver_event_to_enabled_relays};
use crate::state::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct PublishProfileInput {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub about: Option<String>,
    pub website: Option<String>,
    pub avatar: Option<String>,
    #[serde(default)]
    pub links: Vec<ProfileLink>,
    pub offline_only: bool,
    #[serde(default)]
    pub delegation: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishCommentInput {
    #[serde(default)]
    pub comment: Option<String>,
    pub reply_to: String,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    pub content: String,
    pub offline_only: bool,
    #[serde(default)]
    pub delegation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchCommentsResponse {
    pub comments: Vec<Comment>,
    pub fetched: usize,
    pub newly_cached: usize,
    pub errors: Vec<String>,
}

#[tauri::command]
pub fn get_author_profiles_map(
    state: State<'_, AppState>,
) -> Result<HashMap<String, AuthorProfile>, String> {
    let store = state.open_store()?;
    store.list_author_profiles_map().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_author_profiles_for(
    state: State<'_, AppState>,
    signers: Vec<String>,
) -> Result<HashMap<String, AuthorProfile>, String> {
    let store = state.open_store()?;
    store
        .list_author_profiles_for_signers(&signers)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn publish_profile(
    state: State<'_, AppState>,
    input: PublishProfileInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();
    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for_kind(&signer, KIND_PROFILE, "")
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = ProfileDraft {
        revision,
        status: PublicationStatus::Published,
        name: input.name,
        display_name: input.display_name,
        about: input.about,
        website: input.website,
        avatar: input.avatar,
        links: input.links,
        delegation: input.delegation,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key)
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
pub async fn withdraw_profile(
    state: State<'_, AppState>,
    offline_only: bool,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();
    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for_kind(&signer, KIND_PROFILE, "")
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = ProfileDraft {
        revision,
        status: PublicationStatus::Withdrawn,
        name: None,
        display_name: None,
        about: None,
        website: None,
        avatar: None,
        links: Vec::new(),
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key)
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
pub fn list_comments(
    state: State<'_, AppState>,
    root_id: String,
    include_withdrawn: bool,
) -> Result<Vec<Comment>, String> {
    let store = state.open_store()?;
    store
        .list_comments_for_root(&root_id, include_withdrawn)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn fetch_comments_from_relays(
    state: State<'_, AppState>,
    root_id: String,
) -> Result<FetchCommentsResponse, String> {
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

    let query = EventQuery {
        filters: vec![
            Filter {
                kinds: Some(vec![KIND_COMMENT]),
                header: Some(vec![HeaderCondition {
                    path: "/root".to_string(),
                    op: "eq".to_string(),
                    value: JsonValue::String(root_id.clone()),
                }]),
                ..Default::default()
            },
            Filter {
                kinds: Some(vec![KIND_COMMENT]),
                header: Some(vec![HeaderCondition {
                    path: "/reply_to".to_string(),
                    op: "eq".to_string(),
                    value: JsonValue::String(root_id.clone()),
                }]),
                ..Default::default()
            },
        ],
        limit: 100,
        cursor: None,
        view: Some("current".to_string()),
    };

    let mut fetched = 0usize;
    let mut newly_cached = 0usize;
    let mut fetched_events: Vec<Event> = Vec::new();
    let mut errors = Vec::new();

    // Query all enabled relays concurrently instead of blocking on a single slow relay.
    let mut join_set = JoinSet::new();
    for relay in relays.clone() {
        let settings_owned = settings.clone();
        let query_owned = query.clone();
        join_set.spawn(async move {
            let client = match RelayClient::new(&relay.base_url, &settings_owned) {
                Ok(c) => c,
                Err(err) => return (relay.name, Vec::new(), Some(err.to_string())),
            };
            let mut cursor: Option<String> = None;
            let mut relay_events = Vec::new();
            let mut relay_err = None;
            for _page in 0..5 {
                let mut paged_query = query_owned.clone();
                paged_query.cursor = cursor.clone();
                match client.query_events(&paged_query).await {
                    Ok(resp) => {
                        relay_events.extend(resp.events);
                        cursor = resp.next_cursor;
                        if cursor.is_none() {
                            break;
                        }
                    }
                    Err(err) => {
                        relay_err = Some(err.to_string());
                        break;
                    }
                }
            }
            (relay.name, relay_events, relay_err)
        });
    }

    while let Some(res) = join_set.join_next().await {
        let Ok((relay_name, evs, err_opt)) = res else {
            continue;
        };
        if let Some(err) = err_opt {
            errors.push(format!("{relay_name}: {err}"));
        }
        fetched += evs.len();
        if !evs.is_empty() {
            let store = state.open_store()?;
            for ev in &evs {
                if store.put_verified_event(ev).map_err(|e| e.to_string())? {
                    newly_cached += 1;
                }
            }
            fetched_events.extend(evs);
        }
    }

    // Batch-hydrate missing kind:0 commenter profiles & referenced kind:6/7 delegations on demand.
    if !fetched_events.is_empty() {
        hydrate_events_metadata(&state, &settings, &relays, &fetched_events).await;
    }

    let store = state.open_store()?;
    let comments = store
        .list_comments_for_root(&root_id, false)
        .map_err(|e| e.to_string())?;
    Ok(FetchCommentsResponse {
        comments,
        fetched,
        newly_cached,
        errors,
    })
}

#[tauri::command]
pub async fn publish_comment(
    state: State<'_, AppState>,
    input: PublishCommentInput,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();
    let comment_slug = input
        .comment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(generate_comment_slug);

    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for_kind(&signer, KIND_COMMENT, &comment_slug)
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = CommentDraft {
        comment: comment_slug,
        revision,
        status: PublicationStatus::Published,
        reply_to: input.reply_to,
        root: input.root,
        language: input.language,
        content: Some(input.content),
        delegation: input.delegation,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key)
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
pub async fn withdraw_comment(
    state: State<'_, AppState>,
    comment: String,
    reply_to: String,
    root: Option<String>,
    offline_only: bool,
) -> Result<PublishResult, String> {
    let key = state.current_key()?;
    let signer = key.public_key_hex();
    let (settings, revision) = {
        let store = state.open_store()?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let revision = store
            .next_revision_for_kind(&signer, KIND_COMMENT, &comment)
            .map_err(|e| e.to_string())?;
        (settings, revision)
    };

    let created_at = coarsen_timestamp(unix_now(), settings.timestamp_coarsening_seconds);
    let unsigned = CommentDraft {
        comment,
        revision,
        status: PublicationStatus::Withdrawn,
        reply_to,
        root,
        language: None,
        content: None,
        delegation: None,
    }
    .into_unsigned_event(signer, created_at)
    .map_err(|e| e.to_string())?;

    let event = unsigned
        .sign(&key)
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
