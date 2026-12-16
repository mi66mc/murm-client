import React from "react";
import { BookOpen, HardDrive, KeyRound, PenLine, Radio } from "lucide-react";
import type { PostsSection } from "./FeedView";
import type { NavTab } from "./TopNav";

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
        <BookOpen size={19} />
        <span>Feed</span>
      </button>
      <button
        type="button"
        className={tab === "downloaded" ? "is-active" : ""}
        onClick={() => onSelectTab("downloaded")}
      >
        <HardDrive size={19} />
        <span>Cache</span>
      </button>
      <button type="button" onClick={onNewPublication}>
        <PenLine size={19} />
        <span>Write</span>
      </button>
      <button
        type="button"
        className={tab === "relays" ? "is-active" : ""}
        onClick={() => onSelectTab("relays")}
      >
        <Radio size={19} />
        <span>Relays</span>
      </button>
      <button
        type="button"
        className={tab === "identity" || tab === "settings" ? "is-active" : ""}
        onClick={() => onSelectTab(tab === "identity" ? "settings" : "identity")}
      >
        <KeyRound size={19} />
        <span>Account</span>
      </button>
    </nav>
  );
};
