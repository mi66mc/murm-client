export type RelayTransport = "https" | "stealth-https" | "onion";

export interface ProfileStatus {
  pubkey: string;
  label: string;
  encrypted: boolean;
  unlocked: boolean;
  is_active: boolean;
}

export interface IdentityStatus {
  has_keystore: boolean;
  unlocked: boolean;
  encrypted: boolean;
  pubkey: string | null;
  label: string | null;
  profiles: ProfileStatus[];
}

export interface ClientSettings {
  tor_fail_closed: boolean;
  socks5_proxy: string;
  auto_pow_max_bits: number;
  default_event_pow_bits: number;
  timestamp_coarsening_seconds: number;
}

export interface RelayConfig {
  id: number;
  name: string;
  base_url: string;
  transport: RelayTransport;
  enabled: boolean;
  last_synced_at: number | null;
  last_info_json: string | null;
}

export interface RelayInfo {
  protocol: string;
  versions: number[];
  relay_pubkey?: string | null;
  profiles: string[];
  accepted_kinds: number[];
  validated_kinds: number[];
  accept_unknown_kinds: boolean;
  supports_relay_announcements?: boolean;
  supports_delegation?: boolean;
  raw_json: string;
}

export interface PublicationReference {
  id: string;
  title: string;
  authors?: string[];
  published?: string;
  url?: string;
  note?: string;
}

export interface Publication {
  event_id: string;
  signer: string;
  logical_author?: string;
  delegation_id?: string | null;
  created_at: number;
  publication: string;
  revision: number;
  status: "published" | "withdrawn";
  title?: string;
  summary?: string;
  topics: string[];
  language?: string;
  references: PublicationReference[];
  content?: string | null;
}

export interface CurrentPublication {
  current: Publication;
  revision_count: number;
  has_conflict: boolean;
  conflicting_event_ids: string[];
}

export interface OutboxItem {
  event_id: string;
  created_at: number;
  attempts: number;
  last_error: string | null;
}

export interface PublishInput {
  publication: string;
  title?: string;
  summary?: string;
  topics: string[];
  language?: string;
  references: PublicationReference[];
  content: string;
  pow_bits?: number;
  offline_only: boolean;
  draft_id?: number;
}

export interface StarredKey {
  signer: string;
  publication: string;
  starred_at: number;
}

export interface LocalDraft {
  id: number | null;
  profile_pubkey: string;
  publication: string;
  title?: string | null;
  summary?: string | null;
  topics: string[];
  language?: string | null;
  references: PublicationReference[];
  content: string;
  pow_bits: number;
  updated_at: number;
}

export interface SaveDraftInput {
  id: number | null;
  publication: string;
  title?: string;
  summary?: string;
  topics: string[];
  language?: string;
  references: PublicationReference[];
  content: string;
  pow_bits: number;
}

export type QueryViewMode = "current" | "raw";

export interface HeaderCondition {
  path: string;
  op: "eq" | "contains";
  value: string | number | boolean | null;
}

export interface ProtocolFilter {
  kinds?: number[];
  signers?: string[];
  since?: number;
  until?: number;
  header?: HeaderCondition[];
}

export interface LocalQueryOptions {
  filters: ProtocolFilter[];
  view: QueryViewMode;
  limit?: number;
  offset?: number;
  starred_by_profile?: string;
  search_text?: string;
}

export interface LocalQueryPage {
  items: QueryResultItem[];
  total: number;
  has_more: boolean;
}

export interface QueryResultItem {
  current: Publication;
  revision_count: number;
  has_conflict: boolean;
  conflicting_event_ids: string[];
  is_raw_view: boolean;
}

export interface RelayQueryRequest {
  filters: ProtocolFilter[];
  limit: number;
  view: QueryViewMode;
  relay_id?: number | null;
  cursors?: Record<number, string>;
}

export interface RelayQueryReport {
  relay_id: number;
  relay_name: string;
  fetched: number;
  newly_cached: number;
  has_more: boolean;
  ok: boolean;
  error: string | null;
}

export interface RelayQueryResponse {
  items: QueryResultItem[];
  next_cursors: Record<number, string>;
  reports: RelayQueryReport[];
}

export interface FetchByIdResult {
  publication: Publication;
  source_relay: string;
  from_cache: boolean;
}

export interface RelayDeliveryReport {
  relay_name: string;
  ok: boolean;
  status: string | null;
  pow_solved_bits: number | null;
  error: string | null;
}

export interface PublishResult {
  event_id: string;
  revision: number;
  queued_offline: boolean;
  deliveries: RelayDeliveryReport[];
}

export interface RelaySyncReport {
  relay_id: number;
  relay_name: string;
  new_events: number;
  ok: boolean;
  error: string | null;
}

export interface BundleImportSummary {
  total_lines: number;
  imported_new: number;
  valid_count: number;
  duplicate_count: number;
  error_count: number;
  errors: string[];
}

// --- MIP-11: Profiles (kind: 0) & Comments (kind: 2) ---

export interface ProfileLink {
  label: string;
  url: string;
}

export interface AuthorProfile {
  event_id: string;
  signer: string;
  logical_author: string;
  created_at: number;
  revision: number;
  status: "published" | "withdrawn";
  name?: string;
  display_name?: string;
  about?: string;
  website?: string;
  avatar?: string;
  links: ProfileLink[];
}

export interface PublishProfileInput {
  name?: string;
  display_name?: string;
  about?: string;
  website?: string;
  avatar?: string;
  links: ProfileLink[];
  offline_only: boolean;
  delegation?: string;
}

export interface Comment {
  event_id: string;
  signer: string;
  logical_author: string;
  created_at: number;
  comment: string;
  revision: number;
  status: "published" | "withdrawn";
  reply_to: string;
  root?: string;
  language?: string;
  content?: string | null;
}

export interface PublishCommentInput {
  comment?: string;
  reply_to: string;
  root?: string;
  language?: string;
  content: string;
  offline_only: boolean;
  delegation?: string;
}

export interface FetchCommentsResponse {
  comments: Comment[];
  fetched: number;
  newly_cached: number;
  errors: string[];
}

// --- MIP-06: Relay Announcements (kind: 4) & User Relay Lists (kind: 5) ---

export type AnnouncedTransportType = "https" | "onion";

export interface AnnouncedTransport {
  type: AnnouncedTransportType;
  url: string;
}

export interface RelayAnnouncement {
  event_id: string;
  relay_pubkey: string;
  created_at: number;
  revision: number;
  status: "published" | "withdrawn";
  expires_at: number;
  transports: AnnouncedTransport[];
  name?: string;
  description?: string;
  profiles: string[];
  accepted_kinds: number[];
}

export interface DiscoverRelaysResponse {
  announcements: RelayAnnouncement[];
  fetched_count: number;
  newly_cached: number;
  errors: string[];
}

export type RelayRole = "both" | "read" | "write";

export interface RelayListEntry {
  url: string;
  transport: AnnouncedTransportType;
  role: RelayRole;
}

export interface UserRelayList {
  event_id: string;
  signer: string;
  logical_author: string;
  created_at: number;
  revision: number;
  status: "published" | "withdrawn";
  relays: RelayListEntry[];
}

export interface PublishRelayListInput {
  relays: RelayListEntry[];
  offline_only: boolean;
  delegation?: string;
}

// --- MIP-10: Key Delegation (kind: 6) & Revocation (kind: 7) ---

export interface DelegationGrant {
  delegation_id: string;
  master: string;
  delegate: string;
  created_at: number;
  allowed_kinds: number[];
  can_withdraw: boolean;
  not_before?: number;
  not_after?: number;
}

export interface Revocation {
  event_id: string;
  master: string;
  created_at: number;
  revoked_delegation?: string;
  revoked_delegate?: string;
}

export interface DelegationsOverview {
  issued_grants: DelegationGrant[];
  received_grants: DelegationGrant[];
  revocations: Revocation[];
  revoked_grant_ids: string[];
}

export interface PublishDelegationInput {
  delegate: string;
  allowed_kinds: number[];
  can_withdraw: boolean;
  not_before?: number;
  not_after?: number;
  offline_only: boolean;
}

export interface PublishRevocationInput {
  revoked_delegation?: string;
  revoked_delegate?: string;
  offline_only: boolean;
}

// --- Local Downloaded Cache & Auto-Cleanup Schedule ---

export type CacheDateField = "received" | "created";

export interface CacheFilter {
  kinds: number[];
  date_field: CacheDateField;
  before_ts?: number | null;
  after_ts?: number | null;
  signer?: string | null;
  search_text?: string | null;
  protect_own_and_starred: boolean;
  limit?: number | null;
  offset?: number;
}

export interface CachedEventsPage {
  items: CachedEventSummary[];
  total_matched: number;
  total_matched_bytes: number;
  has_more: boolean;
}

export interface CachedEventSummary {
  event_id: string;
  kind: number;
  signer: string;
  created_at: number;
  received_at: number;
  slug?: string;
  revision?: number;
  status?: string;
  title?: string;
  preview?: string;
  size_bytes: number;
  is_mine: boolean;
  is_starred: boolean;
  is_queued: boolean;
}

export interface CacheKindCount {
  kind: number;
  count: number;
  total_bytes: number;
}

export interface CacheStats {
  total_events: number;
  total_bytes: number;
  own_events: number;
  starred_events: number;
  outbox_events: number;
  oldest_received_at: number | null;
  newest_received_at: number | null;
  by_kind: CacheKindCount[];
}

export interface AutoCleanupSchedule {
  enabled: boolean;
  retention_days: number;
  date_field: CacheDateField;
  protect_own_and_starred: boolean;
  kinds: number[];
  last_run_at: number | null;
  last_deleted_count: number;
}

export interface CachePurgeReport {
  deleted_count: number;
  freed_bytes: number;
  ran_at: number;
}
