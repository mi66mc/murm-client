import { invoke } from "@tauri-apps/api/core";
import type {
  AuthorProfile,
  AutoCleanupSchedule,
  BundleImportSummary,
  CachedEventsPage,
  CacheFilter,
  CachePurgeReport,
  CacheStats,
  ClientSettings,
  Comment,
  CurrentPublication,
  DelegationsOverview,
  DiscoverRelaysResponse,
  FetchByIdResult,
  FetchCommentsResponse,
  IdentityStatus,
  LocalDraft,
  LocalQueryOptions,
  LocalQueryPage,
  OutboxItem,
  Publication,
  PublishCommentInput,
  PublishDelegationInput,
  PublishInput,
  PublishProfileInput,
  PublishRelayListInput,
  PublishResult,
  PublishRevocationInput,
  QueryResultItem,
  RelayAnnouncement,
  RelayConfig,
  RelayDeliveryReport,
  RelayInfo,
  RelayQueryRequest,
  RelayQueryResponse,
  RelaySyncReport,
  RelayTransport,
  SaveDraftInput,
  StarredKey,
  UserRelayList,
} from "./types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export const api = {
  getIdentityStatus: () => invoke<IdentityStatus>("get_identity_status"),
  generateIdentity: (label: string, passphrase?: string) =>
    invoke<IdentityStatus>("generate_identity", {
      label,
      passphrase: passphrase || null,
    }),
  importIdentity: (seedHex: string, label: string, passphrase?: string) =>
    invoke<IdentityStatus>("import_identity", {
      seedHex,
      label,
      passphrase: passphrase || null,
    }),
  switchProfile: (pubkey: string) =>
    invoke<IdentityStatus>("switch_profile", { pubkey }),
  unlockIdentity: (passphrase: string, pubkey?: string) =>
    invoke<IdentityStatus>("unlock_identity", {
      pubkey: pubkey || null,
      passphrase,
    }),
  lockIdentity: (pubkey?: string) =>
    invoke<IdentityStatus>("lock_identity", { pubkey: pubkey || null }),
  renameProfile: (pubkey: string, label: string) =>
    invoke<IdentityStatus>("rename_profile", { pubkey, label }),
  deleteProfile: (pubkey: string) =>
    invoke<IdentityStatus>("delete_profile", { pubkey }),
  exportIdentitySeed: (pubkey?: string) =>
    invoke<string>("export_identity_seed", { pubkey: pubkey || null }),

  getSettings: () => invoke<ClientSettings>("get_settings"),
  saveSettings: (settings: ClientSettings) =>
    invoke<ClientSettings>("save_settings", { settings }),

  listRelays: () => invoke<RelayConfig[]>("list_relays"),
  addRelay: (name: string, baseUrl: string, transport?: RelayTransport) =>
    invoke<RelayConfig>("add_relay", {
      name,
      baseUrl,
      transport: transport || null,
    }),
  removeRelay: (id: number) => invoke<boolean>("remove_relay", { id }),
  setRelayEnabled: (id: number, enabled: boolean) =>
    invoke<void>("set_relay_enabled", { id, enabled }),
  probeRelayInfo: (baseUrl: string) =>
    invoke<RelayInfo>("probe_relay_info", { baseUrl }),

  listPublications: (params: {
    includeWithdrawn: boolean;
    topic?: string;
    language?: string;
    signer?: string;
  }) =>
    invoke<CurrentPublication[]>("list_publications", {
      includeWithdrawn: params.includeWithdrawn,
      topic: params.topic || null,
      language: params.language || null,
      signer: params.signer || null,
    }),
  listPublicationRevisions: (signer: string, publication: string) =>
    invoke<Publication[]>("list_publication_revisions", {
      signer,
      publication,
    }),
  listOutbox: () => invoke<OutboxItem[]>("list_outbox"),

  publishPublication: (input: PublishInput) =>
    invoke<PublishResult>("publish_publication", { input }),
  withdrawPublication: (publication: string, offlineOnly: boolean) =>
    invoke<PublishResult>("withdraw_publication", {
      publication,
      offlineOnly,
    }),
  retryOutbox: () => invoke<RelayDeliveryReport[]>("retry_outbox"),
  syncAllRelays: () => invoke<RelaySyncReport[]>("sync_all_relays"),

  exportBundleString: () => invoke<string>("export_bundle_string"),
  exportMyPostsBundle: () => invoke<string>("export_my_posts_bundle"),
  importBundleString: (ndjson: string) =>
    invoke<BundleImportSummary>("import_bundle_string", { ndjson }),

  toggleStar: (signer: string, publication: string) =>
    invoke<boolean>("toggle_star", { signer, publication }),
  listStarredKeys: () => invoke<StarredKey[]>("list_starred_keys"),

  listDrafts: () => invoke<LocalDraft[]>("list_drafts"),
  saveDraft: (input: SaveDraftInput) => invoke<LocalDraft>("save_draft", { input }),
  deleteDraft: (id: number) => invoke<boolean>("delete_draft", { id }),

  queryLocalPublications: (options: LocalQueryOptions) =>
    invoke<QueryResultItem[]>("query_local_publications", { options }),
  queryLocalPublicationsPage: (options: LocalQueryOptions) =>
    invoke<LocalQueryPage>("query_local_publications_page", { options }),
  getLocalPublicationById: (eventId: string) =>
    invoke<QueryResultItem | null>("get_local_publication_by_id", { eventId }),
  queryRelays: (request: RelayQueryRequest) =>
    invoke<RelayQueryResponse>("query_relays", { request }),
  fetchEventById: (eventId: string, relayId?: number | null) =>
    invoke<FetchByIdResult>("fetch_event_by_id", {
      eventId,
      relayId: relayId ?? null,
    }),

  // MIP-11 Profiles & Comments
  getAuthorProfilesMap: () =>
    invoke<Record<string, AuthorProfile>>("get_author_profiles_map"),
  getAuthorProfilesFor: (signers: string[]) =>
    invoke<Record<string, AuthorProfile>>("get_author_profiles_for", { signers }),
  publishProfile: (input: PublishProfileInput) =>
    invoke<PublishResult>("publish_profile", { input }),
  withdrawProfile: (offlineOnly: boolean) =>
    invoke<PublishResult>("withdraw_profile", { offlineOnly }),
  listComments: (rootId: string, includeWithdrawn = false) =>
    invoke<Comment[]>("list_comments", { rootId, includeWithdrawn }),
  fetchCommentsFromRelays: (rootId: string) =>
    invoke<FetchCommentsResponse>("fetch_comments_from_relays", { rootId }),
  publishComment: (input: PublishCommentInput) =>
    invoke<PublishResult>("publish_comment", { input }),
  withdrawComment: (
    comment: string,
    replyTo: string,
    root: string | null,
    offlineOnly: boolean
  ) =>
    invoke<PublishResult>("withdraw_comment", {
      comment,
      replyTo,
      root,
      offlineOnly,
    }),

  // MIP-06 Discovery & User Relay List
  discoverRelays: (relayId?: number | null) =>
    invoke<DiscoverRelaysResponse>("discover_relays", {
      relayId: relayId ?? null,
    }),
  listDiscoveredRelays: () =>
    invoke<RelayAnnouncement[]>("list_discovered_relays"),
  getUserRelayList: (pubkey?: string | null) =>
    invoke<UserRelayList | null>("get_user_relay_list", {
      pubkey: pubkey ?? null,
    }),
  publishUserRelayList: (input: PublishRelayListInput) =>
    invoke<PublishResult>("publish_user_relay_list", { input }),

  // MIP-10 Delegations & Revocations
  listDelegationsState: () =>
    invoke<DelegationsOverview>("list_delegations_state"),
  publishDelegation: (input: PublishDelegationInput) =>
    invoke<PublishResult>("publish_delegation", { input }),
  publishRevocation: (input: PublishRevocationInput) =>
    invoke<PublishResult>("publish_revocation", { input }),

  // Local Downloaded Cache & Auto-Cleanup Schedule
  getCacheStats: () => invoke<CacheStats>("get_cache_stats"),
  listCachedEvents: (filter: CacheFilter) =>
    invoke<CachedEventsPage>("list_cached_events", { filter }),
  deleteCachedEvent: (eventId: string) =>
    invoke<boolean>("delete_cached_event", { eventId }),
  purgeCachedEvents: (filter: CacheFilter, vacuum = false) =>
    invoke<CachePurgeReport>("purge_cached_events", { filter, vacuum }),
  getCleanupSchedule: () =>
    invoke<AutoCleanupSchedule>("get_cleanup_schedule"),
  saveCleanupSchedule: (schedule: AutoCleanupSchedule) =>
    invoke<AutoCleanupSchedule>("save_cleanup_schedule", { schedule }),
  runCleanupSchedule: (force = false) =>
    invoke<CachePurgeReport>("run_cleanup_schedule", { force }),
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function shortHex(hex: string, head = 8, tail = 6): string {
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function formatUnixTime(ts: number): string {
  if (!ts) return "—";
  try {
    return new Date(ts * 1000).toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(ts);
  }
}

export function isSafeHttpUrl(raw?: string): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export function redactRelayDisplay(rawUrl: string, transport: RelayTransport): string {
  try {
    const parsed = new URL(rawUrl);
    if (transport === "stealth-https" && parsed.pathname.replace(/\//g, "").length > 0) {
      return `${parsed.origin}/<secret-path>`;
    }
    return rawUrl;
  } catch {
    return rawUrl;
  }
}
