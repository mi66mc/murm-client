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
  profiles: string[];
  accepted_kinds: number[];
  validated_kinds: number[];
  accept_unknown_kinds: boolean;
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
  starred_by_profile?: string;
  search_text?: string;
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
