mod commands;
mod state;

use murm_core::default_data_dir;

use commands::cache::{
    delete_cached_event, get_cache_stats, get_cleanup_schedule, list_cached_events,
    purge_cached_events, run_cleanup_schedule, save_cleanup_schedule,
};
use commands::discovery::{
    discover_relays, get_user_relay_list, list_delegations_state, list_discovered_relays,
    publish_delegation, publish_revocation, publish_user_relay_list,
};
use commands::identity::{
    delete_profile, export_identity_seed, generate_identity, get_identity_status, import_identity,
    lock_identity, rename_profile, switch_profile, unlock_identity,
};
use commands::publications::{
    delete_draft, export_bundle_string, export_my_posts_bundle, get_local_publication_by_id,
    import_bundle_string, list_drafts, list_outbox, list_publication_revisions, list_publications,
    list_starred_keys, publish_publication, query_local_publications,
    query_local_publications_page, retry_outbox, save_draft, toggle_star, withdraw_publication,
};
use commands::relays::{
    add_relay, fetch_event_by_id, get_settings, list_relays, probe_relay_info, query_relays,
    remove_relay, save_settings, set_relay_enabled, sync_all_relays,
};
use commands::social::{
    fetch_comments_from_relays, get_author_profiles_for, get_author_profiles_map, list_comments,
    publish_comment, publish_profile, withdraw_comment, withdraw_profile,
};
use state::AppState;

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
            sync_all_relays,
            query_relays,
            fetch_event_by_id,
            list_publications,
            list_publication_revisions,
            list_outbox,
            publish_publication,
            withdraw_publication,
            retry_outbox,
            export_bundle_string,
            export_my_posts_bundle,
            import_bundle_string,
            toggle_star,
            list_starred_keys,
            list_drafts,
            save_draft,
            delete_draft,
            query_local_publications,
            query_local_publications_page,
            get_local_publication_by_id,
            get_author_profiles_map,
            get_author_profiles_for,
            publish_profile,
            withdraw_profile,
            list_comments,
            fetch_comments_from_relays,
            publish_comment,
            withdraw_comment,
            discover_relays,
            list_discovered_relays,
            get_user_relay_list,
            publish_user_relay_list,
            list_delegations_state,
            publish_delegation,
            publish_revocation,
            get_cache_stats,
            list_cached_events,
            delete_cached_event,
            purge_cached_events,
            get_cleanup_schedule,
            save_cleanup_schedule,
            run_cleanup_schedule,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Murm desktop application");
}
