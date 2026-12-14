import React from "react";
import {
  BookOpen,
  KeyRound,
  PenLine,
  Radio,
  Settings,
  Shield,
  ShieldOff,
  Star,
  User,
} from "lucide-react";
import { shortHex } from "../api";
import type { ClientSettings, IdentityStatus } from "../types";
import type { PostsSection } from "./FeedView";
import { Identicon } from "./Identicon";

export type NavTab = "feed" | "mine" | "starred" | "relays" | "identity" | "settings";

interface SidebarProps {
  tab: NavTab;
  feedCount: number;
  myCount: number;
  starredCount: number;
  enabledRelays: number;
  identity: IdentityStatus;
  settings: ClientSettings;
  onNavigateSection: (s: PostsSection) => void;
  onSelectTab: (t: NavTab) => void;
  onNewPublication: () => void;
  onSwitchProfile: (pubkey: string) => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  tab,
  feedCount,
  myCount,
  starredCount,
  enabledRelays,
  identity,
  settings,
  onNavigateSection,
  onSelectTab,
  onNewPublication,
  onSwitchProfile,
}) => (
  <aside className="sidebar" aria-label="Primary navigation">
    <div className="brand">
      <div className="brand-mark">M</div>
      <div>
        <div className="brand-title">Murm</div>
        <div className="brand-sub">MIP-01 · 11 Local-first</div>
      </div>
    </div>

    <button
      type="button"
      className="btn btn-compose"
      onClick={onNewPublication}
    >
      <PenLine size={15} />
      <span>Write Article</span>
    </button>

    <nav className="nav-list">
      <div className="nav-group-label">Reading</div>

      <button
        type="button"
        className={`nav-item ${tab === "feed" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("feed")}
      >
        <BookOpen size={16} />
        <span>Feed</span>
        {feedCount > 0 && <span className="nav-count">{feedCount}</span>}
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "mine" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("mine")}
      >
        <User size={16} />
        <span>My Posts</span>
        {myCount > 0 && <span className="nav-count">{myCount}</span>}
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "starred" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("starred")}
      >
        <Star size={16} />
        <span>Starred</span>
        {starredCount > 0 && <span className="nav-count">{starredCount}</span>}
      </button>

      <div className="nav-group-label">Protocol &amp; Node</div>

      <button
        type="button"
        className={`nav-item ${tab === "relays" ? "is-active" : ""}`}
        onClick={() => onSelectTab("relays")}
      >
        <Radio size={16} />
        <span>Relays</span>
        <span className="nav-count">{enabledRelays}</span>
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "identity" ? "is-active" : ""}`}
        onClick={() => onSelectTab("identity")}
      >
        <KeyRound size={16} />
        <span>Identities</span>
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "settings" ? "is-active" : ""}`}
        onClick={() => onSelectTab("settings")}
      >
        <Settings size={16} />
        <span>Settings</span>
      </button>
    </nav>

    <div className="sidebar-footer">
      {identity.pubkey && (
        <div className="sidebar-profile-card">
          <div className="sidebar-profile-top">
            <Identicon pubkey={identity.pubkey} size={26} />
            <div className="sidebar-profile-meta">
              <span className="sidebar-profile-name">
                {identity.label || "Active Profile"}
              </span>
              <span className="sidebar-profile-key" title={identity.pubkey}>
                {shortHex(identity.pubkey, 6, 4)} ·{" "}
                {identity.unlocked ? "unlocked" : "locked"}
              </span>
            </div>
          </div>

          {identity.profiles.length > 1 && (
            <select
              className="sidebar-profile-select"
              aria-label="Switch signing profile"
              value={identity.pubkey}
              onChange={(e) => onSwitchProfile(e.target.value)}
            >
              {identity.profiles.map((p) => (
                <option key={p.pubkey} value={p.pubkey}>
                  {p.label} ({p.unlocked ? "open" : "locked"}) ·{" "}
                  {shortHex(p.pubkey, 5, 4)}
                </option>
              ))}
            </select>
          )}
        </div>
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
            <Shield size={13} /> Tor Fail-Closed
          </>
        ) : (
          <>
            <ShieldOff size={13} /> Direct Mode
          </>
        )}
      </div>
    </div>
  </aside>
);
