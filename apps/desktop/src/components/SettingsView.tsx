import React, { useEffect, useState } from "react";
import { Moon, Save, Shield, Sun, Monitor } from "lucide-react";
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
          <h2>Privacy, Network &amp; PoW Settings</h2>
          <p className="muted-sm">
            MIP-09 fail-closed Tor routing, Proof-of-Work budgets, and appearance
          </p>
        </div>
      </div>

      <form className="card form-card" onSubmit={handleSubmit}>
        <h3>
          <Shield size={17} /> Network Anonymization (MIP-09)
        </h3>

        <label className="toggle-row">
          <div>
            <strong>Tor Fail-Closed Mode (All Traffic)</strong>
            <p className="muted-sm">
              Force 100% of relay requests (including clearnet HTTPS &amp; stealth
              bridges) through SOCKS5 with remote DNS (<code>socks5h://</code>). Never
              silently falls back to direct IP on proxy failure.
            </p>
          </div>
          <input
            type="checkbox"
            checked={draft.tor_fail_closed}
            onChange={(e) =>
              setDraft({ ...draft, tor_fail_closed: e.target.checked })
            }
          />
        </label>

        <label className="field">
          <span>Tor SOCKS5 Proxy Address (always used for .onion relays)</span>
          <input
            type="text"
            value={draft.socks5_proxy}
            onChange={(e) => setDraft({ ...draft, socks5_proxy: e.target.value })}
            placeholder="socks5h://127.0.0.1:9050"
          />
        </label>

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
          </label>
        </div>

        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <Save size={15} />
            <span>{saving ? "Saving…" : "Save Settings"}</span>
          </button>
        </div>
      </form>

      <div className="card">
        <h3>Appearance</h3>
        <div className="segmented-control">
          <button
            type="button"
            className={theme === "system" ? "is-active" : ""}
            onClick={() => onThemeChange("system")}
          >
            <Monitor size={15} /> System
          </button>
          <button
            type="button"
            className={theme === "light" ? "is-active" : ""}
            onClick={() => onThemeChange("light")}
          >
            <Sun size={15} /> Light
          </button>
          <button
            type="button"
            className={theme === "dark" ? "is-active" : ""}
            onClick={() => onThemeChange("dark")}
          >
            <Moon size={15} /> Dark
          </button>
        </div>
      </div>
    </div>
  );
};
