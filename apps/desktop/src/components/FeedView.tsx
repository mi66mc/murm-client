import React from "react";
import {
  Download,
  Edit3,
  FileText,
  RefreshCw,
  Search,
  Send,
  SlidersHorizontal,
  Sparkles,
  Star,
  X,
} from "lucide-react";
import type {
  AuthorProfile,
  LocalDraft,
  OutboxItem,
  Publication,
  QueryResultItem,
  RelayConfig,
} from "../types";
import { AdvancedFilters } from "./AdvancedFilters";
import { ArticleReader } from "./ArticleReader";
import { DraftsSection } from "./DraftsSection";
import { FeedListItem } from "./FeedListItem";
import {
  type AdvancedFilterState,
  countActiveFilterFields,
} from "./filterUtils";

export type PostsSection = "feed" | "mine" | "starred";

interface FeedViewProps {
  section: PostsSection;
  onSwitchSection: (section: PostsSection) => void;
  items: QueryResultItem[];
  selectedKey: string | null;
  onSelect: (key: string | null) => void;
  activePubkey: string | null;
  authorProfiles: Record<string, AuthorProfile>;
  hasMultipleProfiles: boolean;
  showAllMyProfiles: boolean;
  onToggleAllMyProfiles: (v: boolean) => void;
  drafts: LocalDraft[];
  onEditDraft: (draft: LocalDraft) => void;
  onDeleteDraft: (id: number) => void;
  onExportMyPosts: () => void;
  starredSet: Set<string>;
  onToggleStar: (signer: string, publication: string) => void;
  relays: RelayConfig[];
  syncing: boolean;
  queryingRelays: boolean;
  onFetchLatest10: () => Promise<void>;
  onSync: () => void;
  searchQuery: string;
  onSearchQuery: (q: string) => void;
  advancedOpen: boolean;
  onToggleAdvanced: () => void;
  advancedFilters: AdvancedFilterState;
  onAdvancedFiltersChange: (next: AdvancedFilterState) => void;
  onApplyAdvancedFilters: (state: AdvancedFilterState) => Promise<void>;
  onResetAdvancedFilters: () => void;
  onFetchById: (eventId: string, relayId: number | null) => Promise<void>;
  isShowingRelayResults: boolean;
  hasMoreRelayPages: boolean;
  onLoadMoreRelayResults: () => Promise<void>;
  onClearRelayResults: () => void;
  localTotalCount: number;
  hasMoreLocalPages: boolean;
  loadingMoreLocal: boolean;
  onLoadMoreLocal: () => Promise<void>;
  directReaderItem: QueryResultItem | null;
  onClearDirectReader: () => void;
  outbox: OutboxItem[];
  onRetryOutbox: () => void;
  onNewPublication: () => void;
  onEdit: (pub: Publication) => void;
  onWithdraw: (publication: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function pubItemKey(item: QueryResultItem): string {
  return item.is_raw_view
    ? `raw:${item.current.event_id}`
    : `${item.current.signer}:${item.current.publication}`;
}

export function starKey(signer: string, publication: string): string {
  return `${signer}:${publication}`;
}

export const FeedView: React.FC<FeedViewProps> = ({
  section,
  onSwitchSection,
  items,
  selectedKey,
  onSelect,
  activePubkey,
  authorProfiles,
  hasMultipleProfiles,
  showAllMyProfiles,
  onToggleAllMyProfiles,
  drafts,
  onEditDraft,
  onDeleteDraft,
  onExportMyPosts,
  starredSet,
  onToggleStar,
  relays,
  syncing,
  queryingRelays,
  onFetchLatest10,
  onSync,
  searchQuery,
  onSearchQuery,
  advancedOpen,
  onToggleAdvanced,
  advancedFilters,
  onAdvancedFiltersChange,
  onApplyAdvancedFilters,
  onResetAdvancedFilters,
  onFetchById,
  isShowingRelayResults,
  hasMoreRelayPages,
  onLoadMoreRelayResults,
  onClearRelayResults,
  localTotalCount,
  hasMoreLocalPages,
  loadingMoreLocal,
  onLoadMoreLocal,
  directReaderItem,
  onClearDirectReader,
  outbox,
  onRetryOutbox,
  onNewPublication,
  onEdit,
  onWithdraw,
  onNotify,
}) => {
  const outboxIds = React.useMemo(
    () => new Set(outbox.map((o) => o.event_id)),
    [outbox]
  );

  const trimmedSearch = searchQuery.trim();
  const filteredDrafts = React.useMemo(() => {
    const q = trimmedSearch.toLowerCase();
    if (!q) return drafts;
    return drafts.filter(
      (d) =>
        d.publication.toLowerCase().includes(q) ||
        (d.title ?? "").toLowerCase().includes(q) ||
        (d.summary ?? "").toLowerCase().includes(q) ||
        d.content.toLowerCase().includes(q)
    );
  }, [drafts, trimmedSearch]);

  const filtered = React.useMemo(() => {
    const q = trimmedSearch.toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const p = item.current;
      return (
        p.publication.toLowerCase().includes(q) ||
        (p.title ?? "").toLowerCase().includes(q) ||
        (p.summary ?? "").toLowerCase().includes(q) ||
        p.signer.toLowerCase().includes(q) ||
        p.topics.some((t) => t.toLowerCase().includes(q)) ||
        (p.content ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, trimmedSearch]);

  const selectedItem =
    directReaderItem ??
    filtered.find((it) => pubItemKey(it) === selectedKey) ??
    items.find((it) => pubItemKey(it) === selectedKey) ??
    null;

  const activeFilterCount = countActiveFilterFields(advancedFilters);
  const sectionTitle =
    section === "feed" ? "Feed" : section === "mine" ? "My Posts" : "Starred";
  const sectionSubtitle =
    section === "feed"
      ? isShowingRelayResults
        ? `Live relay query (${advancedFilters.view})`
        : `Local verified cache (${advancedFilters.view})`
      : section === "mine"
        ? "Your drafts, published works, withdrawals & offline queue"
        : "Local favorites for active profile (never sent to relays)";

  if (selectedItem) {
    return (
      <section className="feed-reader-full" aria-label="Article reader">
        <ArticleReader
          item={selectedItem}
          activePubkey={activePubkey}
          authorProfiles={authorProfiles}
          isStarred={starredSet.has(
            starKey(selectedItem.current.signer, selectedItem.current.publication)
          )}
          onToggleStar={onToggleStar}
          onBack={() => {
            onSelect(null);
            onClearDirectReader();
          }}
          onEdit={onEdit}
          onWithdraw={onWithdraw}
          onNotify={onNotify}
        />
      </section>
    );
  }

  return (
    <div className="feed-stage">
      <section className="feed-container" aria-label={`${sectionTitle} list`}>
        <div className="mobile-section-tabs">
          <button
            type="button"
            className={section === "feed" ? "is-active" : ""}
            onClick={() => onSwitchSection("feed")}
          >
            Feed
          </button>
          <button
            type="button"
            className={section === "mine" ? "is-active" : ""}
            onClick={() => onSwitchSection("mine")}
          >
            My Posts
          </button>
          <button
            type="button"
            className={section === "starred" ? "is-active" : ""}
            onClick={() => onSwitchSection("starred")}
          >
            Starred
          </button>
        </div>

        <div className="pane-header">
          <div className="pane-header-title">
            <h2>{sectionTitle}</h2>
            <p className="muted-sm">{sectionSubtitle}</p>
          </div>

          {section === "feed" && (
            <div className="header-btn-group">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={onFetchLatest10}
                disabled={queryingRelays}
                title="Fetch the 10 most recent publications from enabled relays (POST /events/query)"
              >
                <Sparkles size={14} className={queryingRelays ? "spin" : ""} />
                <span>{queryingRelays ? "Fetching…" : "Latest 10"}</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={onSync}
                disabled={syncing}
                title="Full incremental sync from all enabled relays (POST /events/sync)"
              >
                <RefreshCw size={14} className={syncing ? "spin" : ""} />
                <span className="hide-xs">{syncing ? "Syncing…" : "Sync"}</span>
              </button>
            </div>
          )}

          {section === "mine" && (
            <div className="header-btn-group">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={onExportMyPosts}
                disabled={!activePubkey}
                title="Export all signed events from active profile as a .murm bundle"
              >
                <Download size={14} />
                <span className="hide-xs">.murm</span>
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={onNewPublication}
              >
                <Edit3 size={14} />
                <span>Write</span>
              </button>
            </div>
          )}
        </div>

        {outbox.length > 0 && (section === "feed" || section === "mine") && (
          <div className="outbox-strip">
            <div>
              <strong>{outbox.length} queued offline</strong>
              <span>Signed locally, waiting for relay ack</span>
            </div>
            <button type="button" className="btn btn-sm" onClick={onRetryOutbox}>
              <Send size={13} /> Retry
            </button>
          </div>
        )}

        <div className="feed-filters">
          <div className="filter-row">
            <div className="input-with-icon">
              <Search size={15} />
              <input
                type="search"
                placeholder={
                  section === "feed"
                    ? "Search cached articles…"
                    : section === "mine"
                      ? "Search your posts…"
                      : "Search starred…"
                }
                value={searchQuery}
                onChange={(e) => onSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <button
                  type="button"
                  className="search-clear-btn"
                  aria-label="Clear search"
                  onClick={() => onSearchQuery("")}
                >
                  <X size={13} />
                </button>
              )}
            </div>

            {section === "feed" && (
              <button
                type="button"
                className={`btn btn-secondary btn-sm ${advancedOpen ? "is-active-filter" : ""}`}
                onClick={onToggleAdvanced}
                title="Toggle MIP-03 / MIP-04 advanced protocol filters"
              >
                <SlidersHorizontal size={14} />
                <span>Filters</span>
                {activeFilterCount > 0 && (
                  <span className="filter-badge">{activeFilterCount}</span>
                )}
              </button>
            )}
          </div>

          {section === "mine" && hasMultipleProfiles && (
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={showAllMyProfiles}
                onChange={(e) => onToggleAllMyProfiles(e.target.checked)}
              />
              <span>Show signed posts from all local profiles</span>
            </label>
          )}

          {section === "feed" && isShowingRelayResults && (
            <div className="relay-result-bar">
              <span>
                Relay query: <strong>{items.length}</strong> result(s)
              </span>
              <button
                type="button"
                className="btn-inline"
                onClick={onClearRelayResults}
              >
                <X size={13} /> Back to local cache
              </button>
            </div>
          )}

          {section === "feed" && advancedOpen && (
            <AdvancedFilters
              value={advancedFilters}
              relays={relays}
              activePubkey={activePubkey}
              busy={queryingRelays}
              onChange={onAdvancedFiltersChange}
              onApply={onApplyAdvancedFilters}
              onReset={onResetAdvancedFilters}
              onFetchById={onFetchById}
            />
          )}
        </div>

        <div className="feed-cards">
          {section === "mine" && (
            <DraftsSection
              drafts={filteredDrafts}
              onEditDraft={onEditDraft}
              onDeleteDraft={onDeleteDraft}
            />
          )}

          {section === "mine" && filteredDrafts.length > 0 && filtered.length > 0 && (
            <div className="sublist-label">
              Signed Publications ({filtered.length}
              {hasMoreLocalPages ? ` of ${localTotalCount}` : ""})
            </div>
          )}

          {filtered.length === 0 ? (
            section === "mine" && filteredDrafts.length > 0 ? null : trimmedSearch ? (
              <div className="empty-state">
                <Search size={30} />
                <h3>No matches for &ldquo;{trimmedSearch}&rdquo;</h3>
                <p>
                  No publications in {sectionTitle} matched your search query.
                </p>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onSearchQuery("")}
                >
                  <X size={13} /> Clear search
                </button>
              </div>
            ) : (
              <div className="empty-state">
                {section === "starred" ? <Star size={32} /> : <FileText size={32} />}
                <h3>
                  {section === "feed"
                    ? "No publications found"
                    : section === "mine"
                      ? activePubkey
                        ? "No posts signed by this profile yet"
                        : "No active signing profile"
                      : "No starred publications yet"}
                </h3>
                <p>
                  {section === "feed"
                    ? "Click Latest 10 to pull recent posts from your relays, run Sync, or write a local article."
                    : section === "mine"
                      ? "Write a draft locally or publish a signed article with your active ML-DSA-65 profile."
                      : "Star any publication in the Feed or Reader to bookmark it locally for this profile."}
                </p>
                {section === "feed" && (
                  <div className="form-actions">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={onFetchLatest10}
                      disabled={queryingRelays}
                    >
                      <Sparkles size={15} /> Fetch Latest 10
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={onNewPublication}
                    >
                      Write article
                    </button>
                  </div>
                )}
                {section === "mine" && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={onNewPublication}
                  >
                    Write first publication
                  </button>
                )}
              </div>
            )
          ) : (
            <>
              {filtered.map((item) => {
                const key = pubItemKey(item);
                const p = item.current;
                return (
                  <FeedListItem
                    key={key}
                    item={item}
                    authorProfiles={authorProfiles}
                    isSelected={key === selectedKey}
                    isStarred={starredSet.has(starKey(p.signer, p.publication))}
                    isQueued={outboxIds.has(p.event_id)}
                    onSelect={() => onSelect(key)}
                    onToggleStar={() => onToggleStar(p.signer, p.publication)}
                  />
                );
              })}

              {section === "feed" && isShowingRelayResults && hasMoreRelayPages && (
                <button
                  type="button"
                  className="btn btn-secondary load-more-btn"
                  disabled={queryingRelays}
                  onClick={onLoadMoreRelayResults}
                >
                  {queryingRelays
                    ? "Loading more…"
                    : `Load more from relays (${advancedFilters.limit})`}
                </button>
              )}

              {!(section === "feed" && isShowingRelayResults) && hasMoreLocalPages && (
                <button
                  type="button"
                  className="btn btn-secondary load-more-btn"
                  disabled={loadingMoreLocal}
                  onClick={onLoadMoreLocal}
                >
                  {loadingMoreLocal
                    ? "Loading more…"
                    : `Load more (${items.length} of ${localTotalCount})`}
                </button>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  );
};
