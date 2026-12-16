import React, { useCallback, useEffect, useState } from "react";
import { CalendarClock, Play, Save, ShieldCheck } from "lucide-react";
import { api, formatBytes, formatUnixTime } from "../api";
import type { AutoCleanupSchedule, CacheDateField } from "../types";

interface CleanupScheduleCardProps {
  onAfterCleanup: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

const RETENTION_PRESETS = [7, 14, 30, 90];

const CLEANUP_KINDS = [
  { kind: 1, label: "Publications (kind 1)" },
  { kind: 2, label: "Comments (kind 2)" },
  { kind: 0, label: "Profiles (kind 0)" },
  { kind: 4, label: "Relay announcements (kind 4)" },
  { kind: 5, label: "Relay lists (kind 5)" },
  { kind: 6, label: "Delegations (kind 6)" },
];

export const CleanupScheduleCard: React.FC<CleanupScheduleCardProps> = ({
  onAfterCleanup,
  onNotify,
}) => {
  const [schedule, setSchedule] = useState<AutoCleanupSchedule>({
    enabled: false,
    retention_days: 30,
    date_field: "received",
    protect_own_and_starred: true,
    kinds: [],
    last_run_at: null,
    last_deleted_count: 0,
  });
  const [previewCount, setPreviewCount] = useState(0);
  const [previewBytes, setPreviewBytes] = useState(0);
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState(false);

  const loadSchedule = useCallback(async () => {
    try {
      const saved = await api.getCleanupSchedule();
      setSchedule(saved);
    } catch {
      // keep defaults
    }
  }, []);

  useEffect(() => {
    loadSchedule();
  }, [loadSchedule]);

  useEffect(() => {
    let cancelled = false;
    const cutoff = Math.floor(Date.now() / 1000) - Math.max(1, schedule.retention_days) * 86400;
    api
      .listCachedEvents({
        kinds: schedule.kinds,
        date_field: schedule.date_field,
        before_ts: cutoff,
        after_ts: null,
        signer: null,
        search_text: null,
        protect_own_and_starred: schedule.protect_own_and_starred,
        limit: null,
      })
      .then((items) => {
        if (!cancelled) {
          setPreviewCount(items.length);
          setPreviewBytes(items.reduce((sum, i) => sum + i.size_bytes, 0));
        }
      })
      .catch(() => {
        if (!cancelled) {
          setPreviewCount(0);
          setPreviewBytes(0);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [
    schedule.retention_days,
    schedule.date_field,
    schedule.protect_own_and_starred,
    schedule.kinds,
  ]);

  const toggleKind = (k: number) => {
    setSchedule((prev) => {
      const exists = prev.kinds.includes(k);
      const next = exists
        ? prev.kinds.filter((x) => x !== k)
        : [...prev.kinds, k].sort((a, b) => a - b);
      return { ...prev, kinds: next };
    });
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const saved = await api.saveCleanupSchedule(schedule);
      setSchedule(saved);
      onNotify(
        saved.enabled
          ? `Auto-cleanup enabled (remove items older than ${saved.retention_days} days).`
          : "Auto-cleanup schedule saved (disabled)."
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setSaving(false);
    }
  };

  const handleRunNow = async () => {
    if (
      previewCount > 0 &&
      !window.confirm(
        `Remove ${previewCount} cached item(s) (${formatBytes(previewBytes)}) older than ${schedule.retention_days} day(s)?`
      )
    ) {
      return;
    }
    setRunning(true);
    try {
      await api.saveCleanupSchedule(schedule);
      const report = await api.runCleanupSchedule(true);
      await loadSchedule();
      await onAfterCleanup();
      onNotify(
        report.deleted_count > 0
          ? `Cleaned ${report.deleted_count} item(s) (${formatBytes(report.freed_bytes)} freed).`
          : "No expired cached items matched this schedule."
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setRunning(false);
    }
  };

  return (
    <form className="card form-card" onSubmit={handleSave}>
      <div className="pane-header compact">
        <div>
          <h3>
            <CalendarClock size={16} /> Automatic Cache Cleanup Schedule
          </h3>
          <p className="muted-sm">
            Automatically purges old downloaded events on startup and every 30 minutes
            while open. MIP-04 anti-rollback and MIP-10 revocation records are always
            preserved.
          </p>
        </div>
        <span className={`status-pill ${schedule.enabled ? "is-ok" : ""}`}>
          {schedule.enabled ? "Active" : "Paused"}
        </span>
      </div>

      <label className="settings-row">
        <div>
          <strong>Enable Scheduled Cleanup</strong>
          <p className="muted-sm">
            Automatically delete downloaded cache items older than the retention window
            below.
          </p>
        </div>
        <input
          type="checkbox"
          className="switch-input"
          checked={schedule.enabled}
          onChange={(e) =>
            setSchedule({ ...schedule, enabled: e.target.checked })
          }
        />
      </label>

      <hr />

      <div className="form-grid-2">
        <div className="field">
          <span>Retention Window (days)</span>
          <div className="preset-pill-row">
            {RETENTION_PRESETS.map((days) => (
              <button
                key={days}
                type="button"
                className={`btn btn-sm ${
                  schedule.retention_days === days ? "btn-primary" : "btn-secondary"
                }`}
                onClick={() => setSchedule({ ...schedule, retention_days: days })}
              >
                {days}d
              </button>
            ))}
            <input
              type="number"
              min={1}
              max={3650}
              style={{ width: 84 }}
              value={schedule.retention_days}
              onChange={(e) =>
                setSchedule({
                  ...schedule,
                  retention_days: Math.max(1, Number(e.target.value) || 1),
                })
              }
            />
          </div>
        </div>

        <label className="field">
          <span>Date Reference</span>
          <select
            value={schedule.date_field}
            onChange={(e) =>
              setSchedule({
                ...schedule,
                date_field: e.target.value as CacheDateField,
              })
            }
          >
            <option value="received">Downloaded date (received_at)</option>
            <option value="created">Published date (created_at)</option>
          </select>
        </label>
      </div>

      <div className="field">
        <span>
          Event Kinds to Clean ({schedule.kinds.length === 0 ? "All kinds" : `${schedule.kinds.length} selected`})
        </span>
        <div className="delegation-kinds-row">
          {CLEANUP_KINDS.map((item) => (
            <label key={item.kind} className="checkbox-inline">
              <input
                type="checkbox"
                checked={schedule.kinds.includes(item.kind)}
                onChange={() => toggleKind(item.kind)}
              />
              <span>{item.label}</span>
            </label>
          ))}
        </div>
        <span className="muted-sm">
          Leave all unchecked to clean all cached kinds.
        </span>
      </div>

      <label className="settings-row">
        <div>
          <strong>
            <ShieldCheck size={14} style={{ verticalAlign: "-2px" }} /> Protect my own
            posts, starred favorites &amp; offline outbox
          </strong>
          <p className="muted-sm">
            Never auto-delete events signed by your local profiles, publications you
            starred, or events waiting in the offline outbox queue.
          </p>
        </div>
        <input
          type="checkbox"
          className="switch-input"
          checked={schedule.protect_own_and_starred}
          onChange={(e) =>
            setSchedule({
              ...schedule,
              protect_own_and_starred: e.target.checked,
            })
          }
        />
      </label>

      <div className="cache-schedule-summary">
        <div>
          <strong>
            Eligible right now: {previewCount} item(s) ({formatBytes(previewBytes)})
          </strong>
          <div className="muted-sm">
            Last run:{" "}
            {schedule.last_run_at
              ? `${formatUnixTime(schedule.last_run_at)} (${schedule.last_deleted_count} cleaned)`
              : "Never"}
          </div>
        </div>
        <div className="header-btn-group">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={running}
            onClick={handleRunNow}
          >
            <Play size={13} /> {running ? "Cleaning…" : "Run Now"}
          </button>
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={saving}
          >
            <Save size={13} /> {saving ? "Saving…" : "Save Schedule"}
          </button>
        </div>
      </div>
    </form>
  );
};
