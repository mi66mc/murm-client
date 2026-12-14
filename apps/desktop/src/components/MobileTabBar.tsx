import React from "react";
import { FileText, KeyRound, PenSquare, Radio, Settings } from "lucide-react";
import type { PostsSection } from "./FeedView";
import type { NavTab } from "./Sidebar";

interface MobileTabBarProps {
  tab: NavTab;
  lastPostsSection: PostsSection;
  onNavigateSection: (s: PostsSection) => void;
  onSelectTab: (t: NavTab) => void;
  onNewPublication: () => void;
}

export const MobileTabBar: React.FC<MobileTabBarProps> = ({
  tab,
  lastPostsSection,
  onNavigateSection,
  onSelectTab,
  onNewPublication,
}) => {
  const isPostsTab = tab === "feed" || tab === "mine" || tab === "starred";

  return (
    <nav className="mobile-tabbar" aria-label="Mobile navigation">
      <button
        type="button"
        className={isPostsTab ? "is-active" : ""}
        onClick={() => onNavigateSection(lastPostsSection)}
      >
        <FileText size={20} />
        <span>Posts</span>
      </button>
      <button type="button" onClick={onNewPublication}>
        <PenSquare size={20} />
        <span>Write</span>
      </button>
      <button
        type="button"
        className={tab === "relays" ? "is-active" : ""}
        onClick={() => onSelectTab("relays")}
      >
        <Radio size={20} />
        <span>Relays</span>
      </button>
      <button
        type="button"
        className={tab === "identity" ? "is-active" : ""}
        onClick={() => onSelectTab("identity")}
      >
        <KeyRound size={20} />
        <span>Identity</span>
      </button>
      <button
        type="button"
        className={tab === "settings" ? "is-active" : ""}
        onClick={() => onSelectTab("settings")}
      >
        <Settings size={20} />
        <span>Settings</span>
      </button>
    </nav>
  );
};
