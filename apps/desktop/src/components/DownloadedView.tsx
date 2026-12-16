import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  CalendarClock,
  ExternalLink,
  HardDrive,
  Search,
  ShieldCheck,
  Trash2,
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
  onOpenPublication: (signer: string, slug: string) => void;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

type DownloadedSubTab = "items" | "schedule";
type AgePreset = "all" | "7d" | "30d" | "90d" | "custom";

const KIND_LABELS: Record<number, string> = {
  0: "profile",
  1: "publication",
  2: "comment",
  4: "relay-ann",
  5: "relay-list",
  6: "delegation",
  7: "revocation",
};

const KIND_FILTER_CHIPS: Array<{ label: string; kinds: number[] }> = [
  { label: "All", kinds: [] },
  { label: "Publications (1)", kinds: [1] },
  { label: "Comments (2)", kinds: [2] },
  { label: "Profiles (0)", kinds: [0] },
  { label: "Relays (4/5)", kinds: [4, 5] },
  { label: "Delegations (6/7)", kinds: [6, 7] },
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
  const [loading, setLoading] = useState(false);
  const [purging, setPurging] = useState(false);

  const [selectedKinds, setSelectedKinds] = useState<number[]>([]);
  const [agePreset, setAgePreset] = useState<AgePreset>("all");
  const [dateField, setDateField] = useState<CacheDateField>("received");
  const [afterDate, setAfterDate] = useState("");
  const [beforeDate, setBeforeDate] = useState("");
  const [signerFilter, setSignerFilter] = useState("");
  const [searchText, setSearchText] = useState("");
  const [protectOwn, setProtectOwn] = useState(true);

  const activeFilter = useMemo<CacheFilter>(() => {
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
      signer: signerFilter.trim() || null,
      search_text: searchText.trim() || null,
      protect_own_and_starred: protectOwn,
      limit: 500,
    };
  }, [
    selectedKinds,
    agePreset,
    dateField,
    afterDate,
    beforeDate,
    signerFilter,
    searchText,
    protectOwn,
  ]);

  const loadCache = useCallback(async () => {
    setLoading(true);
    try {
      const [s, list] = await Promise.all([
        api.getCacheStats(),
        api.listCachedEvents(activeFilter),
      ]);
      setStats(s);
      setItems(list);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setLoading(false);
    }
  }, [activeFilter, onNotify]);

  useEffect(() => {
    loadCache();
  }, [loadCache]);

  const matchedBytes = useMemo(
    () => items.reduce((sum, item) => sum + item.size_bytes, 0),
    [items]
  );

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
    if (items.length === 0) return;
    const protectNote = protectOwn
      ? "Your own posts, starred items, and offline outbox are protected."
      : "WARNING: Protection is OFF — own/starred items matching this filter WILL be deleted.";
    if (
      !window.confirm(
        `Delete ${items.length} downloaded item(s) (${formatBytes(matchedBytes)}) matching the current filters?\n\n${protectNote}`
      )
    ) {
      return;
    }
    setPurging(true);
    try {
      const report = await api.purgeCachedEvents(activeFilter, vacuum);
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
            Inspect verified events stored in SQLite, clean by date/kind, and schedule
            automatic retention rules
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
                return (
                  <button
                    key={chip.label}
                    type="button"
                    className={`btn btn-sm ${active ? "btn-primary" : "btn-secondary"}`}
                    onClick={() => setSelectedKinds(chip.kinds)}
                  >
                    {chip.label}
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
                <span>Protect my posts, starred &amp; outbox</span>
              </label>

              <div className="header-btn-group">
                <span className="muted-sm" style={{ margin: 0 }}>
                  {items.length} item(s) · {formatBytes(matchedBytes)}
                </span>
                <button
                  type="button"
                  className="btn btn-danger-ghost btn-sm"
                  disabled={purging || items.length === 0}
                  onClick={() => handlePurgeMatching(true)}
                >
                  <Trash2 size={14} />
                  <span>
                    {purging ? "Cleaning…" : `Clean Filtered (${items.length})`}
                  </span>
                </button>
              </div>
            </div>
          </div>

          <div className="cache-list">
            {loading && items.length === 0 ? (
              <p className="muted-sm">Loading local cache…</p>
            ) : items.length === 0 ? (
              <div className="empty-state card">
                <HardDrive size={28} />
                <h3>No matching downloaded items</h3>
                <p>
                  Try widening your date/kind filters or unchecking the protection toggle
                  to inspect your own posts.
                </p>
              </div>
            ) : (
              items.map((item) => {
                const prof = authorProfiles[item.signer];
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
                      {item.kind === 1 && item.slug && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => onOpenPublication(item.signer, item.slug!)}
                          title="Open in Reader"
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
              })
            )}
          </div>
        </>
      )}
    </div>
  );
};
