import React, { useEffect, useState } from "react";
import { Monitor, Moon, Save, Shield, Sun } from "lucide-react";
import type { ClientSettings } from "../types";

export type ThemeMode = "system" | "light" | "dark";

interface SettingsViewProps {
  settings: ClientSettings;
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  onSave: (s: ClientSettings) => Promise<void>;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  theme,
  onThemeChange,
  onSave,
}) => {
  const [draft, setDraft] = useState<ClientSettings>(settings);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const hasChanges =
    draft.tor_fail_closed !== settings.tor_fail_closed ||
    draft.socks5_proxy !== settings.socks5_proxy ||
    draft.auto_pow_max_bits !== settings.auto_pow_max_bits ||
    draft.default_event_pow_bits !== settings.default_event_pow_bits ||
    draft.timestamp_coarsening_seconds !== settings.timestamp_coarsening_seconds;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSave(draft);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="single-pane">
      <div className="pane-header">
        <div>
          <h2>Settings</h2>
          <p className="muted-sm">
            Tor routing (MIP-09), Proof-of-Work budgets, metadata hygiene, and theme
          </p>
        </div>
      </div>

      <form className="card form-card" onSubmit={handleSubmit}>
        <h3>
          <Shield size={16} /> Network &amp; Tor Routing (MIP-09)
        </h3>

        <div className="settings-callout">
          <strong>How routing works:</strong>
          <ul>
            <li>
              <strong>.onion relays:</strong> Always routed through Tor automatically
              (even when the switch below is OFF).
            </li>
            <li>
              <strong>HTTPS relays &amp; stealth bridges:</strong> Connect directly over
              HTTPS/TLS by default — no local Tor required unless you turn the switch ON.
            </li>
            <li>
              <strong>Force All Traffic Through Tor:</strong> Turn ON only if you want to
              hide your IP from every HTTPS relay and bridge too. If Tor is closed,
              requests fail safely instead of leaking your real IP.
            </li>
          </ul>
        </div>

        <label className="settings-row">
          <div>
            <strong>Force All Traffic Through Tor (Fail-Closed)</strong>
            <p className="muted-sm">
              Optional — leave OFF for local relays or normal stealth-https bridges. Turn
              ON to require a running Tor proxy for 100% of relay requests.
            </p>
          </div>
          <input
            type="checkbox"
            className="switch-input"
            checked={draft.tor_fail_closed}
            onChange={(e) =>
              setDraft({ ...draft, tor_fail_closed: e.target.checked })
            }
          />
        </label>

        <div className="field">
          <span>Local Tor SOCKS5 Proxy Address</span>
          <input
            type="text"
            value={draft.socks5_proxy}
            onChange={(e) => setDraft({ ...draft, socks5_proxy: e.target.value })}
            placeholder="socks5h://127.0.0.1:9050"
          />
          <div className="preset-pill-row">
            <button
              type="button"
              className={`btn btn-sm ${
                draft.socks5_proxy === "socks5h://127.0.0.1:9050"
                  ? "btn-primary"
                  : "btn-secondary"
              }`}
              onClick={() =>
                setDraft({ ...draft, socks5_proxy: "socks5h://127.0.0.1:9050" })
              }
            >
              Tor Service (:9050)
            </button>
            <button
              type="button"
              className={`btn btn-sm ${
                draft.socks5_proxy === "socks5h://127.0.0.1:9150"
                  ? "btn-primary"
                  : "btn-secondary"
              }`}
              onClick={() =>
                setDraft({ ...draft, socks5_proxy: "socks5h://127.0.0.1:9150" })
              }
            >
              Tor Browser (:9150)
            </button>
            <span className="field-hint">
              Always uses remote DNS (<code>socks5h://</code>) to prevent DNS leaks.
            </span>
          </div>
        </div>

        <hr />

        <h3>Proof-of-Work &amp; Metadata Hygiene</h3>

        <div className="form-grid-3">
          <label className="field">
            <span>Auto Submission PoW Max Bits</span>
            <input
              type="number"
              min={0}
              max={30}
              value={draft.auto_pow_max_bits}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  auto_pow_max_bits: Number(e.target.value) || 0,
                })
              }
            />
            <span className="field-hint">
              Max difficulty solved automatically on relay 422 challenges.
            </span>
          </label>
          <label className="field">
            <span>Default Event PoW Bits</span>
            <input
              type="number"
              min={0}
              max={24}
              value={draft.default_event_pow_bits}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  default_event_pow_bits: Number(e.target.value) || 0,
                })
              }
            />
            <span className="field-hint">
              Pre-mined leading zero bits embedded in new events (0 = off).
            </span>
          </label>
          <label className="field">
            <span>Timestamp Coarsening (sec)</span>
            <input
              type="number"
              min={0}
              max={86400}
              step={60}
              value={draft.timestamp_coarsening_seconds}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  timestamp_coarsening_seconds: Number(e.target.value) || 0,
                })
              }
            />
            <span className="field-hint">
              Rounds signed timestamps down to reduce timing correlation (0 = exact).
            </span>
          </label>
        </div>

        <div className="form-actions">
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={saving || !hasChanges}
          >
            <Save size={14} />
            <span>
              {saving ? "Saving…" : hasChanges ? "Save Settings" : "Settings Saved"}
            </span>
          </button>
        </div>
      </form>

      <div className="card">
        <div className="settings-row is-static">
          <div>
            <h3>Appearance</h3>
            <p className="muted-sm">
              Editorial light paper or deep graphite dark mode.
            </p>
          </div>
          <div className="segmented-control">
            <button
              type="button"
              className={theme === "system" ? "is-active" : ""}
              onClick={() => onThemeChange("system")}
            >
              <Monitor size={14} /> System
            </button>
            <button
              type="button"
              className={theme === "light" ? "is-active" : ""}
              onClick={() => onThemeChange("light")}
            >
              <Sun size={14} /> Light
            </button>
            <button
              type="button"
              className={theme === "dark" ? "is-active" : ""}
              onClick={() => onThemeChange("dark")}
            >
              <Moon size={14} /> Dark
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
