import React, { useCallback, useEffect, useState } from "react";
import {
  FileText,
  KeyRound,
  PenSquare,
  Radio,
  Settings,
  Shield,
  ShieldOff,
} from "lucide-react";
import { api, isTauriRuntime, shortHex } from "./api";
import { ComposerModal } from "./components/ComposerModal";
import { FeedView, pubItemKey } from "./components/FeedView";
import { IdentityView } from "./components/IdentityView";
import { RelaysView } from "./components/RelaysView";
import { SettingsView, type ThemeMode } from "./components/SettingsView";
import type {
  ClientSettings,
  CurrentPublication,
  IdentityStatus,
  OutboxItem,
  Publication,
  PublishInput,
  RelayConfig,
} from "./types";

type NavTab = "feed" | "relays" | "identity" | "settings";

const DEFAULT_SETTINGS: ClientSettings = {
  tor_fail_closed: false,
  socks5_proxy: "socks5h://127.0.0.1:9050",
  auto_pow_max_bits: 22,
  default_event_pow_bits: 0,
  timestamp_coarsening_seconds: 0,
};

const EMPTY_IDENTITY: IdentityStatus = {
  has_keystore: false,
  unlocked: false,
  encrypted: false,
  pubkey: null,
  label: null,
  profiles: [],
};

export const App: React.FC = () => {
  const [tab, setTab] = useState<NavTab>("feed");
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem("murm-theme");
    return saved === "light" || saved === "dark" ? saved : "system";
  });

  const [identity, setIdentity] = useState<IdentityStatus>(EMPTY_IDENTITY);
  const [settings, setSettings] = useState<ClientSettings>(DEFAULT_SETTINGS);
  const [relays, setRelays] = useState<RelayConfig[]>([]);
  const [publications, setPublications] = useState<CurrentPublication[]>([]);
  const [outbox, setOutbox] = useState<OutboxItem[]>([]);

  const [selectedPubKey, setSelectedPubKey] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [topicFilter, setTopicFilter] = useState("");
  const [includeWithdrawn, setIncludeWithdrawn] = useState(false);

  const [composerOpen, setComposerOpen] = useState(false);
  const [editingPub, setEditingPub] = useState<Publication | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const [toast, setToast] = useState<{ msg: string; isError: boolean } | null>(
    null
  );

  const notify = useCallback((msg: string, isError = false) => {
    setToast({ msg, isError });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4200);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    localStorage.setItem("murm-theme", theme);
    const root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
    } else {
      root.setAttribute("data-theme", theme);
    }
  }, [theme]);

  const loadPublications = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const [pubs, queued] = await Promise.all([
      api.listPublications({
        includeWithdrawn,
        topic: topicFilter.trim() || undefined,
      }),
      api.listOutbox(),
    ]);
    setPublications(pubs);
    setOutbox(queued);
  }, [includeWithdrawn, topicFilter]);

  const loadAll = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const [idStatus, cfg, relayList] = await Promise.all([
        api.getIdentityStatus(),
        api.getSettings(),
        api.listRelays(),
      ]);
      setIdentity(idStatus);
      setSettings(cfg);
      setRelays(relayList);
      await loadPublications();
    } catch (err) {
      notify(String(err), true);
    }
  }, [loadPublications, notify]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    loadPublications().catch((err) => notify(String(err), true));
  }, [loadPublications, notify]);

  const handleSync = async () => {
    if (!isTauriRuntime()) return;
    setSyncing(true);
    try {
      const reports = await api.syncAllRelays();
      await loadAll();
      if (reports.length === 0) {
        notify("No enabled relays configured. Add one in Relays.", true);
      } else {
        const totalNew = reports.reduce((acc, r) => acc + r.new_events, 0);
        const failures = reports.filter((r) => !r.ok);
        if (failures.length > 0) {
          notify(
            `Synced ${totalNew} new events (${failures.length} relay error: ${failures[0].error})`,
            true
          );
        } else {
          notify(`Synced ${totalNew} new verified events across ${reports.length} relay(s).`);
        }
      }
    } catch (err) {
      notify(String(err), true);
    } finally {
      setSyncing(false);
    }
  };

  const handleOpenNew = () => {
    if (!identity.unlocked) {
      setTab("identity");
      notify("Generate, import, or unlock an Ed25519 identity before writing.", true);
      return;
    }
    setEditingPub(null);
    setComposerOpen(true);
  };

  const handleEdit = (pub: Publication) => {
    if (!identity.unlocked) {
      setTab("identity");
      notify("Unlock your identity first.", true);
      return;
    }
    setEditingPub(pub);
    setComposerOpen(true);
  };

  const handlePublish = async (input: PublishInput) => {
    setSubmitting(true);
    try {
      const result = await api.publishPublication(input);
      setComposerOpen(false);
      setEditingPub(null);
      await loadPublications();
      if (identity.pubkey) {
        setSelectedPubKey(`${identity.pubkey}:${input.publication}`);
      }
      setTab("feed");
      if (result.queued_offline) {
        notify(
          `Signed r${result.revision} locally and queued in offline outbox.`
        );
      } else {
        const okCount = result.deliveries.filter((d) => d.ok).length;
        notify(
          `Published r${result.revision} (acknowledged by ${okCount}/${result.deliveries.length} relay(s)).`
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleWithdraw = async (publication: string) => {
    if (
      !window.confirm(
        `Publish a withdrawn revision for "${publication}"? Earlier revisions remain verifiable in history.`
      )
    ) {
      return;
    }
    try {
      const result = await api.withdrawPublication(publication, false);
      await loadPublications();
      notify(
        result.queued_offline
          ? `Signed withdrawal r${result.revision} (queued offline).`
          : `Published withdrawal r${result.revision}.`
      );
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleRetryOutbox = async () => {
    try {
      const reports = await api.retryOutbox();
      await loadPublications();
      const ok = reports.filter((r) => r.ok).length;
      notify(`Outbox retry complete (${ok} relay acknowledgements).`);
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleSaveSettings = async (next: ClientSettings) => {
    try {
      const saved = await api.saveSettings(next);
      setSettings(saved);
      notify("Settings saved.");
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleQuickSwitchProfile = async (pubkey: string) => {
    try {
      const updated = await api.switchProfile(pubkey);
      setIdentity(updated);
      notify(`Active profile: ${updated.label ?? shortHex(pubkey, 6, 4)}`);
    } catch (err) {
      notify(String(err), true);
    }
  };

  const enabledRelays = relays.filter((r) => r.enabled).length;
  const tauriReady = isTauriRuntime();

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          <div className="brand-mark">M</div>
          <div>
            <div className="brand-title">Murm</div>
            <div className="brand-sub">Local-first v1</div>
          </div>
        </div>

        <button
          type="button"
          className="btn btn-primary btn-compose"
          onClick={handleOpenNew}
        >
          <PenSquare size={17} />
          <span>New Publication</span>
        </button>

        <nav className="nav-list">
          <button
            type="button"
            className={`nav-item ${tab === "feed" ? "is-active" : ""}`}
            onClick={() => setTab("feed")}
          >
            <FileText size={18} />
            <span>Feed</span>
            {publications.length > 0 && (
              <span className="nav-count">{publications.length}</span>
            )}
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "relays" ? "is-active" : ""}`}
            onClick={() => setTab("relays")}
          >
            <Radio size={18} />
            <span>Relays</span>
            <span className="nav-count">{enabledRelays}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "identity" ? "is-active" : ""}`}
            onClick={() => setTab("identity")}
          >
            <KeyRound size={18} />
            <span>Identity &amp; .murm</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "settings" ? "is-active" : ""}`}
            onClick={() => setTab("settings")}
          >
            <Settings size={18} />
            <span>Privacy &amp; Settings</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          {identity.profiles.length > 0 && (
            <label className="sidebar-profile-box">
              <span className="sidebar-profile-caption">Active Profile</span>
              <select
                className="sidebar-profile-select"
                value={identity.pubkey ?? ""}
                onChange={(e) => handleQuickSwitchProfile(e.target.value)}
              >
                {identity.profiles.map((p) => (
                  <option key={p.pubkey} value={p.pubkey}>
                    {p.label} ({p.unlocked ? "open" : "locked"}) · {shortHex(p.pubkey, 6, 4)}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div
            className={`privacy-pill ${
              settings.tor_fail_closed ? "is-tor" : "is-direct"
            }`}
            title={
              settings.tor_fail_closed
                ? `Fail-closed via ${settings.socks5_proxy}`
                : "Direct HTTPS (IP visible to clearnet relays; .onion still uses SOCKS5)"
            }
          >
            {settings.tor_fail_closed ? (
              <>
                <Shield size={14} /> Tor Fail-Closed
              </>
            ) : (
              <>
                <ShieldOff size={14} /> Direct Mode
              </>
            )}
          </div>
        </div>
      </aside>

      <main className="main-area">
        {!tauriReady && (
          <div className="banner banner-warn runtime-banner">
            Running outside Tauri WebView — launch via <code>npm run tauri dev</code>{" "}
            to enable SQLite, Ed25519 signing, and Tor SOCKS5 networking.
          </div>
        )}

        {tab === "feed" && (
          <FeedView
            items={publications}
            selectedKey={selectedPubKey}
            onSelect={setSelectedPubKey}
            activePubkey={identity.unlocked ? identity.pubkey : null}
            syncing={syncing}
            onSync={handleSync}
            searchQuery={searchQuery}
            onSearchQuery={setSearchQuery}
            topicFilter={topicFilter}
            onTopicFilter={setTopicFilter}
            includeWithdrawn={includeWithdrawn}
            onToggleWithdrawn={setIncludeWithdrawn}
            outbox={outbox}
            onRetryOutbox={handleRetryOutbox}
            onNewPublication={handleOpenNew}
            onEdit={handleEdit}
            onWithdraw={handleWithdraw}
          />
        )}

        {tab === "relays" && (
          <RelaysView
            relays={relays}
            torFailClosed={settings.tor_fail_closed}
            syncing={syncing}
            onRefresh={loadAll}
            onSync={handleSync}
            onNotify={notify}
          />
        )}

        {tab === "identity" && (
          <IdentityView
            identity={identity}
            onRefresh={loadAll}
            onNotify={notify}
          />
        )}

        {tab === "settings" && (
          <SettingsView
            settings={settings}
            theme={theme}
            onThemeChange={setTheme}
            onSave={handleSaveSettings}
          />
        )}
      </main>

      <nav className="mobile-tabbar" aria-label="Mobile navigation">
        <button
          type="button"
          className={tab === "feed" ? "is-active" : ""}
          onClick={() => {
            setTab("feed");
            setSelectedPubKey(null);
          }}
        >
          <FileText size={20} />
          <span>Feed</span>
        </button>
        <button type="button" onClick={handleOpenNew}>
          <PenSquare size={20} />
          <span>Write</span>
        </button>
        <button
          type="button"
          className={tab === "relays" ? "is-active" : ""}
          onClick={() => setTab("relays")}
        >
          <Radio size={20} />
          <span>Relays</span>
        </button>
        <button
          type="button"
          className={tab === "identity" ? "is-active" : ""}
          onClick={() => setTab("identity")}
        >
          <KeyRound size={20} />
          <span>Identity</span>
        </button>
        <button
          type="button"
          className={tab === "settings" ? "is-active" : ""}
          onClick={() => setTab("settings")}
        >
          <Settings size={20} />
          <span>Settings</span>
        </button>
      </nav>

      {composerOpen && (
        <ComposerModal
          initial={editingPub}
          defaultPowBits={settings.default_event_pow_bits}
          submitting={submitting}
          onClose={() => {
            if (!submitting) {
              setComposerOpen(false);
              setEditingPub(null);
            }
          }}
          onSubmit={handlePublish}
        />
      )}

      {toast && (
        <div
          className={`toast ${toast.isError ? "is-error" : "is-ok"}`}
          role="status"
          aria-live="polite"
        >
          {toast.msg}
        </div>
      )}
    </div>
  );
};

// Keep pubItemKey referenced if needed externally
export { pubItemKey };
