import React from "react";
import {
  HardDrive,
  KeyRound,
  Lock,
  PenLine,
  Radio,
  Settings,
  Shield,
  ShieldOff,
} from "lucide-react";
import { shortHex } from "../api";
import type { ClientSettings, IdentityStatus } from "../types";
import type { PostsSection } from "./FeedView";
import { Identicon } from "./Identicon";
import { WindowControls } from "./WindowControls";

export type NavTab =
  | "feed"
  | "mine"
  | "starred"
  | "downloaded"
  | "relays"
  | "identity"
  | "settings";

interface TopNavProps {
  tab: NavTab;
  feedCount: number;
  myCount: number;
  starredCount: number;
  cachedCount: number;
  enabledRelays: number;
  identity: IdentityStatus;
  settings: ClientSettings;
  onNavigateSection: (s: PostsSection) => void;
  onSelectTab: (t: NavTab) => void;
  onNewPublication: () => void;
  onSwitchProfile: (pubkey: string) => void;
}

export const TopNav: React.FC<TopNavProps> = ({
  tab,
  feedCount,
  myCount,
  starredCount,
  cachedCount,
  enabledRelays,
  identity,
  settings,
  onNavigateSection,
  onSelectTab,
  onNewPublication,
  onSwitchProfile,
}) => (
  <header className="topnav" aria-label="Primary navigation" data-tauri-drag-region>
    <div className="topnav-left">
      <button
        type="button"
        className="topnav-brand"
        onClick={() => onNavigateSection("feed")}
        title="Murm — Local-first protocol client"
      >
        <span className="brand-mark">M</span>
        <span className="brand-title">Murm</span>
      </button>

      <nav className="topnav-tabs" aria-label="Main sections">
        <button
          type="button"
          className={`topnav-tab ${tab === "feed" ? "is-active" : ""}`}
          onClick={() => onNavigateSection("feed")}
        >
          <span>Feed</span>
          {feedCount > 0 && <span className="topnav-count">{feedCount}</span>}
        </button>

        <button
          type="button"
          className={`topnav-tab ${tab === "mine" ? "is-active" : ""}`}
          onClick={() => onNavigateSection("mine")}
        >
          <span>My Posts</span>
          {myCount > 0 && <span className="topnav-count">{myCount}</span>}
        </button>

        <button
          type="button"
          className={`topnav-tab ${tab === "starred" ? "is-active" : ""}`}
          onClick={() => onNavigateSection("starred")}
        >
          <span>Starred</span>
          {starredCount > 0 && <span className="topnav-count">{starredCount}</span>}
        </button>

        <button
          type="button"
          className={`topnav-tab ${tab === "downloaded" ? "is-active" : ""}`}
          onClick={() => onSelectTab("downloaded")}
        >
          <HardDrive size={13} />
          <span>Downloaded</span>
          {cachedCount > 0 && <span className="topnav-count">{cachedCount}</span>}
        </button>
      </nav>
    </div>

    <div className="topnav-drag-spacer" data-tauri-drag-region />

    <div className="topnav-right">
      <button
        type="button"
        className="btn btn-primary btn-sm"
        onClick={onNewPublication}
      >
        <PenLine size={14} />
        <span>Write</span>
      </button>

      <div className="topnav-icon-group">
        <button
          type="button"
          className={`topnav-icon-btn ${tab === "relays" ? "is-active" : ""}`}
          onClick={() => onSelectTab("relays")}
          title={`Relays (${enabledRelays} enabled)`}
        >
          <Radio size={15} />
          <span className="topnav-icon-label">Relays</span>
          <span className="topnav-mini-count">{enabledRelays}</span>
        </button>

        <button
          type="button"
          className={`topnav-icon-btn ${tab === "identity" ? "is-active" : ""}`}
          onClick={() => onSelectTab("identity")}
          title="Identities, Profiles & Delegations"
        >
          <KeyRound size={15} />
          <span className="topnav-icon-label">Identity</span>
        </button>

        <button
          type="button"
          className={`topnav-icon-btn ${tab === "settings" ? "is-active" : ""}`}
          onClick={() => onSelectTab("settings")}
          title="Privacy, Tor & Settings"
        >
          <Settings size={15} />
        </button>
      </div>

      <button
        type="button"
        className={`privacy-chip ${settings.tor_fail_closed ? "is-tor" : "is-direct"}`}
        onClick={() => onSelectTab("settings")}
        title={
          settings.tor_fail_closed
            ? `Tor Fail-Closed active via ${settings.socks5_proxy}`
            : "Direct Mode (click to configure Tor Fail-Closed)"
        }
      >
        {settings.tor_fail_closed ? <Shield size={12} /> : <ShieldOff size={12} />}
        <span>{settings.tor_fail_closed ? "Tor" : "Direct"}</span>
      </button>

      <button
        type="button"
        className={`topnav-icon-btn mobile-only ${tab === "settings" ? "is-active" : ""}`}
        onClick={() => onSelectTab("settings")}
        aria-label="Settings"
        title="Privacy, Tor & Settings"
      >
        <Settings size={15} />
      </button>

      {identity.pubkey ? (
        <div className="topnav-profile">
          <Identicon pubkey={identity.pubkey} size={22} />
          {!identity.unlocked && (
            <span
              className="topnav-profile-lock"
              title="Active profile is locked — open Identity to unlock"
            >
              <Lock size={12} />
            </span>
          )}
          {identity.profiles.length > 1 ? (
            <select
              className="topnav-profile-select"
              aria-label="Switch active signing profile"
              value={identity.pubkey}
              onChange={(e) => onSwitchProfile(e.target.value)}
            >
              {identity.profiles.map((p) => (
                <option key={p.pubkey} value={p.pubkey}>
                  {p.label} · {shortHex(p.pubkey, 4, 4)}
                </option>
              ))}
            </select>
          ) : (
            <button
              type="button"
              className="topnav-profile-btn"
              onClick={() => onSelectTab("identity")}
              title={`${identity.label} (${identity.pubkey})`}
            >
              {identity.label || shortHex(identity.pubkey, 4, 4)}
            </button>
          )}
        </div>
      ) : (
        <div className="topnav-profile">
          <button
            type="button"
            className="topnav-profile-btn is-empty"
            onClick={() => onSelectTab("identity")}
            title="Create or import an ML-DSA-65 signing profile"
          >
            No Profile
          </button>
        </div>
      )}

      <WindowControls />
    </div>
  </header>
);
