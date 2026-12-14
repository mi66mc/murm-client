import React from "react";
import {
  FileText,
  KeyRound,
  PenSquare,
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
        <div className="brand-sub">Local-first v1</div>
      </div>
    </div>

    <button
      type="button"
      className="btn btn-primary btn-compose"
      onClick={onNewPublication}
    >
      <PenSquare size={17} />
      <span>New Publication</span>
    </button>

    <nav className="nav-list">
      <button
        type="button"
        className={`nav-item ${tab === "feed" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("feed")}
      >
        <FileText size={18} />
        <span>Feed</span>
        {feedCount > 0 && <span className="nav-count">{feedCount}</span>}
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "mine" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("mine")}
      >
        <User size={18} />
        <span>My Posts</span>
        {myCount > 0 && <span className="nav-count">{myCount}</span>}
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "starred" ? "is-active" : ""}`}
        onClick={() => onNavigateSection("starred")}
      >
        <Star size={18} />
        <span>Starred</span>
        {starredCount > 0 && <span className="nav-count">{starredCount}</span>}
      </button>

      <div className="nav-divider" />

      <button
        type="button"
        className={`nav-item ${tab === "relays" ? "is-active" : ""}`}
        onClick={() => onSelectTab("relays")}
      >
        <Radio size={18} />
        <span>Relays</span>
        <span className="nav-count">{enabledRelays}</span>
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "identity" ? "is-active" : ""}`}
        onClick={() => onSelectTab("identity")}
      >
        <KeyRound size={18} />
        <span>Identities &amp; .murm</span>
      </button>

      <button
        type="button"
        className={`nav-item ${tab === "settings" ? "is-active" : ""}`}
        onClick={() => onSelectTab("settings")}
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
            onChange={(e) => onSwitchProfile(e.target.value)}
          >
            {identity.profiles.map((p) => (
              <option key={p.pubkey} value={p.pubkey}>
                {p.label} ({p.unlocked ? "open" : "locked"}) ·{" "}
                {shortHex(p.pubkey, 6, 4)}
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
);
