import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  CalendarClock,
  ExternalLink,
  HardDrive,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { api, formatBytes, formatUnixTime, shortHex } from "../api";
import type {
  AuthorProfile,
  CacheDateField,
  CachedEventSummary,
  CacheFilter,
  CacheStats,
} from "../types";
import { CleanupScheduleCard } from "./CleanupScheduleCard";
import { Identicon } from "./Identicon";

interface DownloadedViewProps {
  authorProfiles: Record<string, AuthorProfile>;
  onOpenPublication: (eventId: string) => Promise<void> | void;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

type DownloadedSubTab = "items" | "schedule";
type AgePreset = "all" | "7d" | "30d" | "90d" | "custom";

const CACHE_PAGE_SIZE = 50;

const KIND_LABELS: Record<number, string> = {
  0: "profile",
  1: "publication",
  2: "comment",
  4: "relay-ann",
  5: "relay-list",
  6: "delegation",
  7: "revocation",
};

const KIND_FILTER_CHIPS: Array<{ label: string; kinds: number[]; hint: string }> = [
  { label: "All", kinds: [], hint: "All cached event kinds" },
  { label: "Publications", kinds: [1], hint: "MIP-04 kind: 1" },
  { label: "Comments", kinds: [2], hint: "MIP-11 kind: 2" },
  { label: "Profiles", kinds: [0], hint: "MIP-11 kind: 0" },
  { label: "Relays", kinds: [4, 5], hint: "MIP-06 kinds: 4, 5" },
  { label: "Delegations", kinds: [6, 7], hint: "MIP-10 kinds: 6, 7" },
];

function parseDateInputToUnix(raw: string, endOfDay: boolean): number | null {
  if (!raw.trim()) return null;
  const ms = Date.parse(endOfDay ? `${raw}T23:59:59` : `${raw}T00:00:00`);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

export const DownloadedView: React.FC<DownloadedViewProps> = ({
  authorProfiles,
  onOpenPublication,
  onRefreshAll,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<DownloadedSubTab>("items");
  const [stats, setStats] = useState<CacheStats | null>(null);
  const [items, setItems] = useState<CachedEventSummary[]>([]);
  const [pageProfiles, setPageProfiles] = useState<Record<string, AuthorProfile>>({});
  const [totalMatched, setTotalMatched] = useState(0);
  const [totalMatchedBytes, setTotalMatchedBytes] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [purging, setPurging] = useState(false);

  const [selectedKinds, setSelectedKinds] = useState<number[]>([]);
  const [agePreset, setAgePreset] = useState<AgePreset>("all");
  const [dateField, setDateField] = useState<CacheDateField>("received");
  const [afterDate, setAfterDate] = useState("");
  const [beforeDate, setBeforeDate] = useState("");
  const [signerFilter, setSignerFilter] = useState("");
  const [searchText, setSearchText] = useState("");
  const [debouncedSigner, setDebouncedSigner] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [protectOwn, setProtectOwn] = useState(true);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setDebouncedSigner(signerFilter.trim());
      setDebouncedSearch(searchText.trim());
    }, 180);
    return () => window.clearTimeout(t);
  }, [signerFilter, searchText]);

  const hasActiveFilters =
    selectedKinds.length > 0 ||
    agePreset !== "all" ||
    searchText.trim().length > 0 ||
    signerFilter.trim().length > 0;

  const handleResetFilters = () => {
    setSelectedKinds([]);
    setAgePreset("all");
    setAfterDate("");
    setBeforeDate("");
    setSignerFilter("");
    setSearchText("");
  };

  const baseFilter = useMemo<Omit<CacheFilter, "limit" | "offset">>(() => {
    const now = Math.floor(Date.now() / 1000);
    let beforeTs: number | null = null;
    let afterTs: number | null = null;

    if (agePreset === "7d") beforeTs = now - 7 * 86400;
    else if (agePreset === "30d") beforeTs = now - 30 * 86400;
    else if (agePreset === "90d") beforeTs = now - 90 * 86400;
    else if (agePreset === "custom") {
      afterTs = parseDateInputToUnix(afterDate, false);
      beforeTs = parseDateInputToUnix(beforeDate, true);
    }

    return {
      kinds: selectedKinds,
      date_field: dateField,
      before_ts: beforeTs,
      after_ts: afterTs,
      signer: debouncedSigner || null,
      search_text: debouncedSearch || null,
      protect_own_and_starred: protectOwn,
    };
  }, [
    selectedKinds,
    agePreset,
    dateField,
    afterDate,
    beforeDate,
    debouncedSigner,
    debouncedSearch,
    protectOwn,
  ]);

  const loadCache = useCallback(async () => {
    setLoading(true);
    try {
      const [s, page] = await Promise.all([
        api.getCacheStats(),
        api.listCachedEvents({
          ...baseFilter,
          limit: CACHE_PAGE_SIZE,
          offset: 0,
        }),
      ]);
      setStats(s);
      setItems(page.items);
      setTotalMatched(page.total_matched);
      setTotalMatchedBytes(page.total_matched_bytes);
      setHasMore(page.has_more);
      const signers = Array.from(new Set(page.items.map((it) => it.signer)));
      if (signers.length > 0) {
        api
          .getAuthorProfilesFor(signers)
          .then((map) => setPageProfiles((prev) => ({ ...prev, ...map })))
          .catch(() => {});
      }
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setLoading(false);
    }
  }, [baseFilter, onNotify]);

  useEffect(() => {
    loadCache();
  }, [loadCache]);

  const handleLoadMore = async () => {
    if (loadingMore || !hasMore) return;
    setLoadingMore(true);
    try {
      const page = await api.listCachedEvents({
        ...baseFilter,
        limit: CACHE_PAGE_SIZE,
        offset: items.length,
      });
      setItems((prev) => [...prev, ...page.items]);
      setTotalMatched(page.total_matched);
      setTotalMatchedBytes(page.total_matched_bytes);
      setHasMore(page.has_more);
      const signers = Array.from(new Set(page.items.map((it) => it.signer)));
      if (signers.length > 0) {
        api
          .getAuthorProfilesFor(signers)
          .then((map) => setPageProfiles((prev) => ({ ...prev, ...map })))
          .catch(() => {});
      }
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setLoadingMore(false);
    }
  };

  const handleDeleteOne = async (item: CachedEventSummary) => {
    try {
      await api.deleteCachedEvent(item.event_id);
      await loadCache();
      await onRefreshAll();
      onNotify(`Removed ${shortHex(item.event_id, 8, 6)} from local cache.`);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handlePurgeMatching = async (vacuum: boolean) => {
    if (totalMatched === 0) return;
    const protectNote = protectOwn
      ? "Protected: posts from all your local profiles, starred items across all profiles, offline outbox, and MIP-10 revocations."
      : "WARNING: Protection is OFF — own/starred items matching this filter WILL be deleted.";
    if (
      !window.confirm(
        `Delete ALL ${totalMatched} downloaded item(s) (${formatBytes(totalMatchedBytes)}) matching the current filters?\n\n${protectNote}`
      )
    ) {
      return;
    }
    setPurging(true);
    try {
      const report = await api.purgeCachedEvents(
        { ...baseFilter, limit: null, offset: 0 },
        vacuum
      );
      await loadCache();
      await onRefreshAll();
      onNotify(
        `Cleaned ${report.deleted_count} item(s) (${formatBytes(report.freed_bytes)} freed).`
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setPurging(false);
    }
  };

  return (
    <div className="single-pane">
      <div className="pane-header">
        <div>
          <h2>Downloaded &amp; Local Cache</h2>
          <p className="muted-sm">
            Inspect verified events stored in SQLite, clean by date/kind/author, and
            schedule automatic retention rules
          </p>
        </div>
      </div>

      {stats && (
        <div className="cache-stats-grid">
          <div className="cache-stat-card">
            <span className="cache-stat-label">Cached Events</span>
            <strong className="cache-stat-value">{stats.total_events}</strong>
          </div>
          <div className="cache-stat-card">
            <span className="cache-stat-label">Payload Size</span>
            <strong className="cache-stat-value">{formatBytes(stats.total_bytes)}</strong>
          </div>
          <div className="cache-stat-card">
            <span className="cache-stat-label">My Posts / Starred</span>
            <strong className="cache-stat-value">
              {stats.own_events} / {stats.starred_events}
            </strong>
          </div>
          <div className="cache-stat-card">
            <span className="cache-stat-label">Oldest Download</span>
            <strong className="cache-stat-value sm">
              {stats.oldest_received_at
                ? formatUnixTime(stats.oldest_received_at)
                : "—"}
            </strong>
          </div>
        </div>
      )}

      <div className="subtabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "items"}
          className={`subtab-btn ${subTab === "items" ? "is-active" : ""}`}
          onClick={() => setSubTab("items")}
        >
          <HardDrive size={14} /> Cached Items
          {stats && <span className="subtab-count">{stats.total_events}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "schedule"}
          className={`subtab-btn ${subTab === "schedule" ? "is-active" : ""}`}
          onClick={() => setSubTab("schedule")}
        >
          <CalendarClock size={14} /> Auto-Cleanup Schedule
        </button>
      </div>

      {subTab === "schedule" ? (
        <CleanupScheduleCard
          onAfterCleanup={async () => {
            await loadCache();
            await onRefreshAll();
          }}
          onNotify={onNotify}
        />
      ) : (
        <>
          <div className="card form-card">
            <div className="cache-chip-row">
              {KIND_FILTER_CHIPS.map((chip) => {
                const active =
                  chip.kinds.length === selectedKinds.length &&
                  chip.kinds.every((k, i) => selectedKinds[i] === k);
                const count = stats
                  ? chip.kinds.length === 0
                    ? stats.total_events
                    : stats.by_kind
                        .filter((entry) => chip.kinds.includes(entry.kind))
                        .reduce((sum, entry) => sum + entry.count, 0)
                  : 0;
                return (
                  <button
                    key={chip.label}
                    type="button"
                    title={chip.hint}
                    className={`btn btn-sm ${active ? "btn-primary" : "btn-secondary"}`}
                    onClick={() => setSelectedKinds(chip.kinds)}
                  >
                    <span>{chip.label}</span>
                    {stats && <span className="chip-count">{count}</span>}
                  </button>
                );
              })}
            </div>

            <div className="cache-chip-row">
              {(
                [
                  ["all", "All dates"],
                  ["7d", "Older than 7d"],
                  ["30d", "Older than 30d"],
                  ["90d", "Older than 90d"],
                  ["custom", "Custom dates"],
                ] as Array<[AgePreset, string]>
              ).map(([preset, label]) => (
                <button
                  key={preset}
                  type="button"
                  className={`btn btn-sm ${agePreset === preset ? "btn-primary" : "btn-ghost"}`}
                  onClick={() => setAgePreset(preset)}
                >
                  {label}
                </button>
              ))}

              <select
                className="cache-inline-select"
                value={dateField}
                onChange={(e) => setDateField(e.target.value as CacheDateField)}
                aria-label="Date field"
              >
                <option value="received">By download date</option>
                <option value="created">By published date</option>
              </select>
            </div>

            {agePreset === "custom" && (
              <div className="form-grid-2">
                <label className="field">
                  <span>From date (inclusive)</span>
                  <input
                    type="date"
                    value={afterDate}
                    onChange={(e) => setAfterDate(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span>Before date (inclusive)</span>
                  <input
                    type="date"
                    value={beforeDate}
                    onChange={(e) => setBeforeDate(e.target.value)}
                  />
                </label>
              </div>
            )}

            <div className="form-grid-2">
              <div className="input-with-icon input-compact">
                <Search size={14} />
                <input
                  type="search"
                  placeholder="Search title, slug, event ID, text…"
                  value={searchText}
                  onChange={(e) => setSearchText(e.target.value)}
                />
                {searchText && (
                  <button
                    type="button"
                    className="search-clear-btn"
                    aria-label="Clear search"
                    onClick={() => setSearchText("")}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
              <input
                type="text"
                className="cache-signer-input"
                placeholder="Filter by author pubkey (hex prefix)…"
                value={signerFilter}
                onChange={(e) => setSignerFilter(e.target.value)}
              />
            </div>

            <div className="cache-purge-bar">
              <label className="checkbox-inline">
                <input
                  type="checkbox"
                  checked={protectOwn}
                  onChange={(e) => setProtectOwn(e.target.checked)}
                />
                <ShieldCheck size={14} />
                <span>Protect my posts, starred, outbox &amp; revocations</span>
              </label>

              <div className="header-btn-group">
                {hasActiveFilters && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={handleResetFilters}
                  >
                    <RotateCcw size={13} /> Reset
                  </button>
                )}
                <span className="muted-sm m-0">
                  Showing {items.length} of {totalMatched} ·{" "}
                  {formatBytes(totalMatchedBytes)}
                </span>
                <button
                  type="button"
                  className="btn btn-danger-ghost btn-sm"
                  disabled={purging || totalMatched === 0}
                  onClick={() => handlePurgeMatching(true)}
                >
                  <Trash2 size={14} />
                  <span>
                    {purging ? "Cleaning…" : `Clean All Matching (${totalMatched})`}
                  </span>
                </button>
              </div>
            </div>
            <p className="muted-sm m-0">
              Note: MIP-04 anti-rollback high-water marks and MIP-10 revocation records
              remain protected in SQLite even after clearing cached payloads.
            </p>
          </div>

          <div className="cache-list">
            {loading && items.length === 0 ? (
              <div className="pad-18">
                <p className="muted-sm m-0">Loading local cache…</p>
              </div>
            ) : items.length === 0 ? (
              <div className="empty-state">
                <HardDrive size={28} />
                <h3>No matching downloaded items</h3>
                <p>
                  {protectOwn && stats && stats.total_events > 0
                    ? "Your cached events are currently hidden by the protection toggle (own posts, starred items, or outbox)."
                    : "Try widening or resetting your date, kind, or search filters."}
                </p>
                <div className="form-actions">
                  {protectOwn && stats && stats.total_events > 0 && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setProtectOwn(false)}
                    >
                      Show protected items
                    </button>
                  )}
                  {hasActiveFilters && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={handleResetFilters}
                    >
                      <RotateCcw size={13} /> Reset filters
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <>
                {items.map((item) => {
                  const prof = pageProfiles[item.signer] ?? authorProfiles[item.signer];
                  return (
                    <div key={item.event_id} className="cache-row">
                      <div className="cache-row-main">
                        <div className="cache-row-top">
                          <span className="rev-badge">
                            k{item.kind} {KIND_LABELS[item.kind] ?? "event"}
                          </span>
                          {item.revision && (
                            <span className="rev-badge">r{item.revision}</span>
                          )}
                          <strong className="cache-row-title">
                            {item.title || item.slug || shortHex(item.event_id, 10, 8)}
                          </strong>
                          {item.is_mine && <span className="you-tag">mine</span>}
                          {item.is_starred && (
                            <span className="status-pill is-warn">starred</span>
                          )}
                          {item.is_queued && (
                            <span className="status-pill is-warn">outbox</span>
                          )}
                          {item.kind === 7 && (
                            <span className="status-pill is-ok">security record</span>
                          )}
                        </div>

                        {item.preview && (
                          <p className="cache-row-preview">{item.preview}</p>
                        )}

                        <div className="cache-row-meta">
                          <Identicon pubkey={item.signer} size={15} />
                          <span>
                            {prof?.display_name || shortHex(item.signer, 6, 4)}
                          </span>
                          <span>· downloaded {formatUnixTime(item.received_at)}</span>
                          <span>· published {formatUnixTime(item.created_at)}</span>
                          <span>· {formatBytes(item.size_bytes)}</span>
                        </div>
                      </div>

                      <div className="cache-row-actions">
                        {item.kind === 1 && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => onOpenPublication(item.event_id)}
                            title="Open this exact cached revision in Reader"
                          >
                            <ExternalLink size={13} /> Open
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-icon btn-danger-ghost"
                          onClick={() => handleDeleteOne(item)}
                          title="Remove from local cache"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  );
                })}

                {hasMore && (
                  <div className="pad-12">
                    <button
                      type="button"
                      className="btn btn-secondary load-more-btn m-0 w-full"
                      disabled={loadingMore}
                      onClick={handleLoadMore}
                    >
                      {loadingMore
                        ? "Loading more…"
                        : `Load more (${items.length} of ${totalMatched})`}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
};
