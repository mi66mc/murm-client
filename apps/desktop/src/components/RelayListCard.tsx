import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Compass, Plus, Send, Shield } from "lucide-react";
import { api, formatUnixTime, shortHex } from "../api";
import type {
  RelayAnnouncement,
  RelayConfig,
  RelayListEntry,
  RelayRole,
  UserRelayList,
} from "../types";

interface RelayListCardProps {
  mode: "discover" | "relay-list";
  relays: RelayConfig[];
  discovered: RelayAnnouncement[];
  canSign: boolean;
  discovering: boolean;
  onDiscover: () => Promise<void>;
  onAddDiscovered: (name: string, url: string, type: "https" | "onion") => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const RelayListCard: React.FC<RelayListCardProps> = ({
  mode,
  relays,
  discovered,
  canSign,
  discovering,
  onDiscover,
  onAddDiscovered,
  onNotify,
}) => {
  const [currentList, setCurrentList] = useState<UserRelayList | null>(null);
  const [roles, setRoles] = useState<Record<string, RelayRole>>({});
  const [publishing, setPublishing] = useState(false);

  const loadUserList = useCallback(async () => {
    try {
      const list = await api.getUserRelayList();
      setCurrentList(list);
    } catch {
      setCurrentList(null);
    }
  }, []);

  useEffect(() => {
    loadUserList();
  }, [loadUserList, relays]);

  const publicEligibleRelays = relays.filter(
    (r) => r.enabled && r.transport !== "stealth-https"
  );
  const hiddenStealthCount = relays.filter(
    (r) => r.enabled && r.transport === "stealth-https"
  ).length;
  const configuredUrls = new Set(relays.map((r) => r.base_url.replace(/\/+$/, "")));

  const handlePublishRelayList = async () => {
    if (!canSign) {
      onNotify("Unlock a signing profile in Identities first.", true);
      return;
    }
    setPublishing(true);
    try {
      const entries: RelayListEntry[] = publicEligibleRelays.map((r) => ({
        url: r.base_url.replace(/\/+$/, ""),
        transport: r.transport === "onion" ? "onion" : "https",
        role: roles[r.base_url] ?? "both",
      }));
      const res = await api.publishUserRelayList({
        relays: entries,
        offline_only: false,
      });
      await loadUserList();
      onNotify(
        res.queued_offline
          ? `Signed kind:5 relay list r${res.revision} (queued offline).`
          : `Published kind:5 public relay list r${res.revision} (${entries.length} relay(s)).`
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setPublishing(false);
    }
  };

  if (mode === "discover") {
    return (
      <div className="card">
        <div className="pane-header compact">
          <div>
            <h3>
              <Compass size={16} /> Verified Relay Announcements (MIP-06{" "}
              <code>GET /relays</code> · <code>kind: 4</code>)
            </h3>
            <p className="muted-sm">
              Cryptographically signed, non-expired public relay announcements.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={discovering || relays.length === 0}
            onClick={onDiscover}
          >
            <Compass size={13} className={discovering ? "spin" : ""} />
            <span>{discovering ? "Discovering…" : "Refresh /relays"}</span>
          </button>
        </div>

        {discovered.length === 0 ? (
          <div className="empty-state">
            <Compass size={28} />
            <h3>No discovered relays yet</h3>
            <p>
              Query <code>GET /relays</code> on any enabled relay to fetch and verify
              signed <code>kind: 4</code> announcements.
            </p>
          </div>
        ) : (
          <div className="stack-list">
            {discovered.map((ann) => (
              <div key={ann.event_id} className="delegation-item">
                <div>
                  <div className="relay-title-row">
                    <strong>{ann.name || shortHex(ann.relay_signer, 10, 6)}</strong>
                    <span className="mono-chip">r{ann.revision}</span>
                    {ann.profiles.map((p) => (
                      <span key={p} className="status-pill is-ok">
                        {p}
                      </span>
                    ))}
                  </div>
                  {ann.description && <p className="muted-sm">{ann.description}</p>}
                  <div className="muted-sm">
                    Relay signer: <code>{shortHex(ann.relay_signer, 8, 6)}</code> · Expires{" "}
                    {formatUnixTime(ann.expires_at)}
                  </div>
                  <div className="discovered-transports">
                    {ann.transports.map((t) => {
                      const norm = t.url.replace(/\/+$/, "");
                      const alreadyAdded = configuredUrls.has(norm);
                      return (
                        <div key={t.url} className="discovered-transport-row">
                          <span className={`transport-badge is-${t.type}`}>
                            {t.type === "onion" && <Shield size={11} />}
                            {t.type}
                          </span>
                          <code className="relay-url">{t.url}</code>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={alreadyAdded}
                            onClick={() =>
                              onAddDiscovered(ann.name || "", t.url, t.type)
                            }
                          >
                            <Plus size={13} /> {alreadyAdded ? "Added" : "Add"}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="card form-card">
      <div className="pane-header compact">
        <div>
          <h3>
            Public Outbox / Inbox Relay List (MIP-06 <code>kind: 5</code>)
          </h3>
          <p className="muted-sm">
            Publish which public relays readers should check for your posts and comments.
          </p>
        </div>
        {currentList && (
          <span className="status-pill is-ok">
            r{currentList.revision} · {currentList.relays.length} relay(s)
          </span>
        )}
      </div>

      {hiddenStealthCount > 0 && (
        <div className="banner banner-warn">
          <AlertTriangle size={16} />
          <span>
            <strong>{hiddenStealthCount} stealth-https bridge(s) excluded:</strong> MIP-06
            forbids publishing private bridge capability URLs in public{" "}
            <code>kind: 5</code> lists.
          </span>
        </div>
      )}

      {publicEligibleRelays.length === 0 ? (
        <p className="muted-sm">
          Enable at least one public <code>https</code> or <code>.onion</code> relay in
          Configured to publish your <code>kind: 5</code> relay list.
        </p>
      ) : (
        <div className="stack-list">
          {publicEligibleRelays.map((r) => (
            <div key={r.id} className="delegation-item">
              <div>
                <strong>{r.name}</strong>{" "}
                <span className={`transport-badge is-${r.transport}`}>
                  {r.transport}
                </span>
                <div className="muted-sm">
                  <code>{r.base_url}</code>
                </div>
              </div>
              <select
                value={roles[r.base_url] ?? "both"}
                onChange={(e) =>
                  setRoles((prev) => ({
                    ...prev,
                    [r.base_url]: e.target.value as RelayRole,
                  }))
                }
              >
                <option value="both">read + write (both)</option>
                <option value="write">outbox (write)</option>
                <option value="read">inbox (read)</option>
              </select>
            </div>
          ))}
        </div>
      )}

      <div className="form-actions">
        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={publishing || !canSign || publicEligibleRelays.length === 0}
          onClick={handlePublishRelayList}
        >
          <Send size={14} />{" "}
          {publishing ? "Publishing…" : "Publish Public Relay List (kind: 5)"}
        </button>
      </div>
    </div>
  );
};
