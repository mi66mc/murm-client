import React, { useState } from "react";
import {
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import type { QueryViewMode, RelayConfig } from "../types";
import {
  type AdvancedFilterState,
  type FilterGroupDraft,
  type FilterSource,
  compileProtocolFilters,
  createEmptyFilterGroup,
} from "./filterUtils";

interface AdvancedFiltersProps {
  value: AdvancedFilterState;
  relays: RelayConfig[];
  activePubkey: string | null;
  busy: boolean;
  onChange: (next: AdvancedFilterState) => void;
  onApply: (state: AdvancedFilterState) => Promise<void>;
  onReset: () => void;
  onFetchById: (eventId: string, relayId: number | null) => Promise<void>;
}

export const AdvancedFilters: React.FC<AdvancedFiltersProps> = ({
  value,
  relays,
  activePubkey,
  busy,
  onChange,
  onApply,
  onReset,
  onFetchById,
}) => {
  const [exactId, setExactId] = useState("");
  const [fetchingId, setFetchingId] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const updateGroup = (idx: number, patch: Partial<FilterGroupDraft>) => {
    const groups = value.groups.map((g, i) =>
      i === idx ? { ...g, ...patch } : g
    );
    onChange({ ...value, groups });
  };

  const addOrGroup = () => {
    if (value.groups.length >= 10) return;
    onChange({
      ...value,
      groups: [...value.groups, createEmptyFilterGroup()],
    });
  };

  const removeGroup = (idx: number) => {
    if (value.groups.length <= 1) {
      onChange({ ...value, groups: [createEmptyFilterGroup()] });
      return;
    }
    onChange({
      ...value,
      groups: value.groups.filter((_, i) => i !== idx),
    });
  };

  const handleApply = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      compileProtocolFilters(value.groups, true);
      await onApply(value);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExactLookup = async () => {
    setError(null);
    const trimmed = exactId.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(trimmed)) {
      setError("Event ID must be exactly 64 lowercase hexadecimal characters.");
      return;
    }
    setFetchingId(true);
    try {
      await onFetchById(trimmed, value.relayId);
      setExactId("");
    } catch (err) {
      setError(String(err));
    } finally {
      setFetchingId(false);
    }
  };

  return (
    <form className="adv-filters-panel" onSubmit={handleApply}>
      <div className="adv-head">
        <strong>
          <SlidersHorizontal size={14} /> Protocol Filters (MIP-03 / MIP-04)
        </strong>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => {
            setError(null);
            onReset();
          }}
        >
          <RotateCcw size={13} /> Reset
        </button>
      </div>

      {error && <div className="banner banner-error compact-banner">{error}</div>}

      <div className="adv-top-grid">
        <label className="field">
          <span>Query Source</span>
          <select
            value={value.source}
            onChange={(e) =>
              onChange({ ...value, source: e.target.value as FilterSource })
            }
          >
            <option value="local">Local Cache (offline, private)</option>
            <option value="relays">Query Relays (POST /events/query)</option>
          </select>
        </label>

        <label className="field">
          <span>View Mode</span>
          <select
            value={value.view}
            onChange={(e) =>
              onChange({ ...value, view: e.target.value as QueryViewMode })
            }
          >
            <option value="current">view: current (latest revision)</option>
            <option value="raw">raw (all historical revisions)</option>
          </select>
        </label>

        <label className="field">
          <span>Limit</span>
          <select
            value={value.limit}
            onChange={(e) =>
              onChange({ ...value, limit: Number(e.target.value) || 10 })
            }
          >
            <option value={10}>10 latest</option>
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
        </label>

        {value.source === "relays" && (
          <label className="field">
            <span>Target Relay</span>
            <select
              value={value.relayId === null ? "" : String(value.relayId)}
              onChange={(e) =>
                onChange({
                  ...value,
                  relayId: e.target.value === "" ? null : Number(e.target.value),
                })
              }
            >
              <option value="">All enabled relays</option>
              {relays.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.transport}){!r.enabled ? " [disabled]" : ""}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {value.source === "relays" && (
        <div className="adv-privacy-note">
          <ShieldAlert size={14} />
          <span>
            Relay queries reveal filter criteria to the contacted relay (MIP-03). For
            private local filtering, sync first and query Local Cache.
          </span>
        </div>
      )}

      <div className="adv-groups">
        {value.groups.map((g, idx) => (
          <div key={idx} className="adv-group-card">
            <div className="adv-group-head">
              <span className="adv-group-label">
                {idx === 0 ? "Filter Group 1 (AND)" : `OR Filter Group ${idx + 1} (AND)`}
              </span>
              {value.groups.length > 1 && (
                <button
                  type="button"
                  className="btn btn-icon btn-danger-ghost"
                  onClick={() => removeGroup(idx)}
                  title="Remove OR filter group"
                >
                  <Trash2 size={14} />
                </button>
              )}
            </div>

            <div className="adv-fields-grid">
              <label className="field">
                <span className="field-label-row">
                  <span>Signers (hex, comma-separated)</span>
                  {activePubkey && (
                    <button
                      type="button"
                      className="btn-inline"
                      onClick={() => updateGroup(idx, { signersRaw: activePubkey })}
                    >
                      + Active profile
                    </button>
                  )}
                </span>
                <input
                  type="text"
                  value={g.signersRaw}
                  onChange={(e) => updateGroup(idx, { signersRaw: e.target.value })}
                  placeholder="64-char hex public key(s)"
                />
              </label>

              <label className="field">
                <span>Publication Slug (/publication eq)</span>
                <input
                  type="text"
                  value={g.publication}
                  onChange={(e) => updateGroup(idx, { publication: e.target.value })}
                  placeholder="exact-slug"
                />
              </label>

              <label className="field">
                <span>Topics (/topics contains, comma = AND)</span>
                <input
                  type="text"
                  value={g.topicsRaw}
                  onChange={(e) => updateGroup(idx, { topicsRaw: e.target.value })}
                  placeholder="tor, privacy"
                />
              </label>

              <label className="field">
                <span>Language (/language eq)</span>
                <input
                  type="text"
                  value={g.language}
                  onChange={(e) => updateGroup(idx, { language: e.target.value })}
                  placeholder="pt-BR or en"
                />
              </label>

              <label className="field">
                <span>Status (/status eq)</span>
                <select
                  value={g.status}
                  onChange={(e) =>
                    updateGroup(idx, {
                      status: e.target.value as "" | "published" | "withdrawn",
                    })
                  }
                >
                  <option value="">Any status</option>
                  <option value="published">published</option>
                  <option value="withdrawn">withdrawn</option>
                </select>
              </label>

              <label className="field">
                <span>Revision # (/revision eq)</span>
                <input
                  type="number"
                  min={1}
                  value={g.revisionRaw}
                  onChange={(e) => updateGroup(idx, { revisionRaw: e.target.value })}
                  placeholder="e.g. 2"
                />
              </label>

              <label className="field">
                <span>Since (created_at &ge;)</span>
                <input
                  type="datetime-local"
                  value={g.sinceIso}
                  onChange={(e) => updateGroup(idx, { sinceIso: e.target.value })}
                />
              </label>

              <label className="field">
                <span>Until (created_at &lt;)</span>
                <input
                  type="datetime-local"
                  value={g.untilIso}
                  onChange={(e) => updateGroup(idx, { untilIso: e.target.value })}
                />
              </label>
            </div>
          </div>
        ))}
      </div>

      <div className="adv-actions-row">
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={addOrGroup}
          disabled={value.groups.length >= 10}
        >
          <Plus size={14} /> Add OR group
        </button>

        <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
          <Search size={14} />
          <span>
            {busy
              ? "Querying…"
              : value.source === "relays"
                ? `Run Relay Query (${value.limit})`
                : "Apply Local Filters"}
          </span>
        </button>
      </div>

      <div className="adv-exact-id">
        <span className="muted-sm">
          Exact Event ID (<code>GET /events/&#123;id&#125;</code>):
        </span>
        <div className="inline-form compact">
          <input
            type="text"
            value={exactId}
            onChange={(e) => setExactId(e.target.value)}
            placeholder="Paste 64-char hex event ID…"
          />
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={fetchingId || !exactId.trim()}
            onClick={handleExactLookup}
          >
            {fetchingId ? "Fetching…" : "Fetch ID"}
          </button>
        </div>
      </div>
    </form>
  );
};
