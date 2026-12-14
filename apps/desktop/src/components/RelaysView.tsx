import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Compass,
  EyeOff,
  Globe,
  ListChecks,
  Plus,
  Radio,
  RefreshCw,
  Shield,
  Trash2,
} from "lucide-react";
import { api, formatUnixTime, redactRelayDisplay, shortHex } from "../api";
import type {
  RelayAnnouncement,
  RelayConfig,
  RelayInfo,
  RelayTransport,
} from "../types";
import { RelayListCard } from "./RelayListCard";

interface RelaysViewProps {
  relays: RelayConfig[];
  torFailClosed: boolean;
  canSign: boolean;
  syncing: boolean;
  onRefresh: () => Promise<void>;
  onSync: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

type RelaySubTab = "configured" | "discover" | "relay-list";

export const RelaysView: React.FC<RelaysViewProps> = ({
  relays,
  torFailClosed,
  canSign,
  syncing,
  onRefresh,
  onSync,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<RelaySubTab>("configured");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [transport, setTransport] = useState<"" | RelayTransport>("");
  const [probingId, setProbingId] = useState<number | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [discovered, setDiscovered] = useState<RelayAnnouncement[]>([]);
  const [inspectedInfo, setInspectedInfo] = useState<{
    name: string;
    info: RelayInfo;
  } | null>(null);

  const loadDiscovered = useCallback(async () => {
    try {
      const list = await api.listDiscoveredRelays();
      setDiscovered(list);
    } catch {
      setDiscovered([]);
    }
  }, []);

  useEffect(() => {
    loadDiscovered();
  }, [loadDiscovered]);

  const handleDiscover = async (relayId?: number) => {
    setDiscovering(true);
    try {
      const res = await api.discoverRelays(relayId ?? null);
      setDiscovered(res.announcements);
      setSubTab("discover");
      if (res.errors.length > 0 && res.fetched_count === 0) {
        onNotify(`Relay discovery failed: ${res.errors[0]}`, true);
      } else {
        onNotify(
          `Verified ${res.fetched_count} relay announcement(s) via GET /relays (${res.newly_cached} new).`
        );
      }
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setDiscovering(false);
    }
  };

  const handleAddDiscovered = async (
    label: string,
    url: string,
    type: "https" | "onion"
  ) => {
    try {
      await api.addRelay(label, url, type);
      await onRefresh();
      onNotify(`Added discovered ${type} relay.`);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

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
        <div className="header-btn-group">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={discovering || relays.length === 0}
            onClick={() => handleDiscover()}
            title="Fetch signed public kind:4 relay announcements from enabled relays (MIP-06 GET /relays)"
          >
            <Compass size={14} className={discovering ? "spin" : ""} />
            <span>{discovering ? "Discovering…" : "Discover"}</span>
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={syncing || relays.length === 0}
            onClick={onSync}
          >
            <RefreshCw size={14} className={syncing ? "spin" : ""} />
            <span>{syncing ? "Syncing…" : "Sync All"}</span>
          </button>
        </div>
      </div>

      {torFailClosed && (
        <div className="banner banner-ok">
          <Shield size={16} />
          <span>
            <strong>Tor Fail-Closed Active:</strong> All relay traffic routes strictly
            through SOCKS5 (remote DNS). Direct clearnet fallback is disabled.
          </span>
        </div>
      )}

      <div className="subtabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "configured"}
          className={`subtab-btn ${subTab === "configured" ? "is-active" : ""}`}
          onClick={() => setSubTab("configured")}
        >
          <Radio size={14} /> Configured
          <span className="subtab-count">{relays.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "discover"}
          className={`subtab-btn ${subTab === "discover" ? "is-active" : ""}`}
          onClick={() => setSubTab("discover")}
        >
          <Compass size={14} /> Discover (/relays)
          {discovered.length > 0 && (
            <span className="subtab-count">{discovered.length}</span>
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "relay-list"}
          className={`subtab-btn ${subTab === "relay-list" ? "is-active" : ""}`}
          onClick={() => setSubTab("relay-list")}
        >
          <ListChecks size={14} /> My Relay List (kind: 5)
        </button>
      </div>

      {subTab === "configured" && (
        <>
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
              <button type="submit" className="btn btn-primary btn-sm">
                <Plus size={14} /> Add Relay
              </button>
            </div>
          </form>

          <div className="stack-list">
            {relays.length === 0 ? (
              <div className="empty-state card">
                <Globe size={28} />
                <h3>No relays configured</h3>
                <p>
                  Point to your local <code>murm-relay</code> (e.g.{" "}
                  <code>http://127.0.0.1:8080</code>), a <code>stealth-https</code> bridge,
                  or a <code>.onion</code> core relay.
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
                        {relay.transport === "onion" && <Shield size={11} />}
                        {relay.transport === "stealth-https" && <EyeOff size={11} />}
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
                      <Activity size={13} />
                      <span>{probingId === relay.id ? "Checking…" : "/info"}</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={discovering}
                      onClick={() => handleDiscover(relay.id)}
                      title="Query GET /relays on this relay (MIP-06)"
                    >
                      <Compass size={13} />
                      <span>/relays</span>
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
                      <Trash2 size={14} />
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
                {inspectedInfo.info.relay_pubkey && (
                  <span className="mono-chip" title={inspectedInfo.info.relay_pubkey}>
                    pubkey: {shortHex(inspectedInfo.info.relay_pubkey, 8, 6)}
                  </span>
                )}
                {inspectedInfo.info.supports_relay_announcements && (
                  <span className="status-pill is-ok">MIP-06 /relays</span>
                )}
                {inspectedInfo.info.supports_delegation && (
                  <span className="status-pill is-ok">MIP-10 delegation</span>
                )}
              </div>
              <pre className="raw-source-box compact">{inspectedInfo.info.raw_json}</pre>
            </div>
          )}
        </>
      )}

      {subTab === "discover" && (
        <RelayListCard
          mode="discover"
          relays={relays}
          discovered={discovered}
          canSign={canSign}
          discovering={discovering}
          onDiscover={() => handleDiscover()}
          onAddDiscovered={handleAddDiscovered}
          onNotify={onNotify}
        />
      )}

      {subTab === "relay-list" && (
        <RelayListCard
          mode="relay-list"
          relays={relays}
          discovered={discovered}
          canSign={canSign}
          discovering={discovering}
          onDiscover={() => handleDiscover()}
          onAddDiscovered={handleAddDiscovered}
          onNotify={onNotify}
        />
      )}
    </div>
  );
};
