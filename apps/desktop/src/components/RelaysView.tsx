import React, { useState } from "react";
import {
  Activity,
  Globe,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  EyeOff,
} from "lucide-react";
import { api, formatUnixTime, redactRelayDisplay } from "../api";
import type { RelayConfig, RelayInfo, RelayTransport } from "../types";

interface RelaysViewProps {
  relays: RelayConfig[];
  torFailClosed: boolean;
  syncing: boolean;
  onRefresh: () => Promise<void>;
  onSync: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const RelaysView: React.FC<RelaysViewProps> = ({
  relays,
  torFailClosed,
  syncing,
  onRefresh,
  onSync,
  onNotify,
}) => {
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [transport, setTransport] = useState<"" | RelayTransport>("");
  const [probingId, setProbingId] = useState<number | null>(null);
  const [inspectedInfo, setInspectedInfo] = useState<{
    name: string;
    info: RelayInfo;
  } | null>(null);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!baseUrl.trim()) return;
    try {
      await api.addRelay(
        name.trim(),
        baseUrl.trim(),
        transport === "" ? undefined : transport
      );
      setName("");
      setBaseUrl("");
      setTransport("");
      await onRefresh();
      onNotify("Relay added.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleToggle = async (relay: RelayConfig) => {
    try {
      await api.setRelayEnabled(relay.id, !relay.enabled);
      await onRefresh();
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleRemove = async (id: number) => {
    try {
      await api.removeRelay(id);
      await onRefresh();
      onNotify("Relay removed.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleProbe = async (relay: RelayConfig) => {
    setProbingId(relay.id);
    try {
      const info = await api.probeRelayInfo(relay.base_url);
      setInspectedInfo({ name: relay.name, info });
      await onRefresh();
      onNotify(`Checked /info on ${relay.name}`);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setProbingId(null);
    }
  };

  return (
    <div className="single-pane">
      <div className="pane-header">
        <div>
          <h2>Relays &amp; Bridges</h2>
          <p className="muted-sm">
            HTTPS, disposable <code>stealth-https</code> capability bridges, and Tor{" "}
            <code>.onion</code> core relays (MIP-03 / MIP-06)
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={syncing || relays.length === 0}
          onClick={onSync}
        >
          <RefreshCw size={16} className={syncing ? "spin" : ""} />
          <span>{syncing ? "Syncing…" : "Sync All"}</span>
        </button>
      </div>

      {torFailClosed && (
        <div className="banner banner-ok">
          <Shield size={17} />
          <span>
            <strong>Tor Fail-Closed Active:</strong> All relay traffic routes strictly
            through SOCKS5 (remote DNS). Direct clearnet fallback is disabled.
          </span>
        </div>
      )}

      <form className="card form-card" onSubmit={handleAdd}>
        <h3>Add Relay or Private Bridge</h3>
        <div className="form-grid-3">
          <label className="field">
            <span>Label</span>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Local relay / Bridge A"
            />
          </label>
          <label className="field">
            <span>Base URL (include stealth prefix if applicable)</span>
            <input
              type="url"
              required
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="http://127.0.0.1:8080 or http://...onion"
            />
          </label>
          <label className="field">
            <span>Transport</span>
            <select
              value={transport}
              onChange={(e) => setTransport(e.target.value as "" | RelayTransport)}
            >
              <option value="">Auto-detect</option>
              <option value="https">HTTPS / Local HTTP</option>
              <option value="stealth-https">Stealth HTTPS Bridge</option>
              <option value="onion">Tor v3 .onion</option>
            </select>
          </label>
        </div>
        <div className="form-actions">
          <button type="submit" className="btn btn-primary">
            <Plus size={16} /> Add Relay
          </button>
        </div>
      </form>

      <div className="stack-list">
        {relays.length === 0 ? (
          <div className="empty-state card">
            <Globe size={30} />
            <h3>No relays configured</h3>
            <p>
              Point to your local <code>murm-relay</code> (e.g.{" "}
              <code>http://127.0.0.1:8080</code>), a <code>stealth-https</code> bridge, or
              a <code>.onion</code> core relay.
            </p>
          </div>
        ) : (
          relays.map((relay) => (
            <div
              key={relay.id}
              className={`card relay-card ${relay.enabled ? "" : "is-disabled"}`}
            >
              <div className="relay-card-main">
                <div className="relay-title-row">
                  <strong>{relay.name}</strong>
                  <span className={`transport-badge is-${relay.transport}`}>
                    {relay.transport === "onion" && <Shield size={12} />}
                    {relay.transport === "stealth-https" && <EyeOff size={12} />}
                    {relay.transport}
                  </span>
                </div>
                <code className="relay-url">
                  {redactRelayDisplay(relay.base_url, relay.transport)}
                </code>
                <div className="muted-sm">
                  Last sync:{" "}
                  {relay.last_synced_at
                    ? formatUnixTime(relay.last_synced_at)
                    : "Never"}
                </div>
              </div>

              <div className="relay-card-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={probingId === relay.id}
                  onClick={() => handleProbe(relay)}
                >
                  <Activity size={14} />
                  <span>{probingId === relay.id ? "Checking…" : "/info"}</span>
                </button>
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={relay.enabled}
                    onChange={() => handleToggle(relay)}
                  />
                  <span>Enabled</span>
                </label>
                <button
                  type="button"
                  className="btn btn-icon btn-danger-ghost"
                  onClick={() => handleRemove(relay.id)}
                  title="Remove relay"
                >
                  <Trash2 size={15} />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {inspectedInfo && (
        <div className="card info-inspector">
          <div className="pane-header compact">
            <h3>Relay Capabilities — {inspectedInfo.name}</h3>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setInspectedInfo(null)}
            >
              Close
            </button>
          </div>
          <div className="topic-row">
            {inspectedInfo.info.profiles.map((p) => (
              <span key={p} className="status-pill is-ok">
                {p}
              </span>
            ))}
            <span className="mono-chip">
              kinds: [{inspectedInfo.info.accepted_kinds.join(", ")}]
            </span>
          </div>
          <pre className="raw-source-box compact">{inspectedInfo.info.raw_json}</pre>
        </div>
      )}
    </div>
  );
};
