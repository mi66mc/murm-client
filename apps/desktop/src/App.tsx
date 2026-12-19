import React from "react";
import { isTauriRuntime } from "./api";
import { ComposerModal } from "./components/ComposerModal";
import { DownloadedView } from "./components/DownloadedView";
import { FeedView, pubItemKey } from "./components/FeedView";
import { IdentityView } from "./components/IdentityView";
import { MobileTabBar } from "./components/MobileTabBar";
import { RelaysView } from "./components/RelaysView";
import { SettingsView } from "./components/SettingsView";
import { TopNav } from "./components/TopNav";
import { useMurmApp } from "./hooks/useMurmApp";
import type { LocalDraft, Publication } from "./types";

export const App: React.FC = () => {
  const app = useMurmApp();

  const handleOpenNew = () => {
    app.setEditingPub(null);
    app.setEditingDraft(null);
    app.setComposerOpen(true);
  };

  const handleEditPub = (pub: Publication) => {
    if (!app.identity.unlocked) {
      app.setTab("identity");
      app.notify("Unlock your active signing profile first.", true);
      return;
    }
    app.setEditingDraft(null);
    app.setEditingPub(pub);
    app.setComposerOpen(true);
  };

  const handleEditDraft = (draft: LocalDraft) => {
    app.setEditingPub(null);
    app.setEditingDraft(draft);
    app.setComposerOpen(true);
  };

  const enabledRelays = app.relays.filter((r) => r.enabled).length;
  const activeItems =
    app.tab === "feed"
      ? app.relayQueryItems ?? app.feedItems
      : app.tab === "mine"
        ? app.myItems
        : app.starredItems;
  const activeLocalTotal =
    app.tab === "feed"
      ? app.feedTotal
      : app.tab === "mine"
        ? app.myTotal
        : app.starredTotal;
  const activeLocalHasMore =
    app.tab === "feed"
      ? app.feedHasMore
      : app.tab === "mine"
        ? app.myHasMore
        : app.starredHasMore;

  return (
    <div className="app-shell">
      <TopNav
        tab={app.tab}
        feedCount={app.feedTotal}
        myCount={app.myTotal + app.drafts.length}
        starredCount={app.starredKeys.length}
        cachedCount={app.cachedCount}
        enabledRelays={enabledRelays}
        identity={app.identity}
        settings={app.settings}
        onNavigateSection={app.navigateToSection}
        onSelectTab={(nextTab) => {
          app.setSelectedPubKey(null);
          app.setDirectReaderItem(null);
          app.setTab(nextTab);
        }}
        onNewPublication={handleOpenNew}
        onSwitchProfile={app.handleQuickSwitchProfile}
      />

      <main className="main-area">
        {!isTauriRuntime() && (
          <div className="banner banner-warn runtime-banner">
            Running outside Tauri WebView — launch via <code>npm run tauri dev</code>{" "}
            to enable SQLite, ML-DSA-65 signing, and Tor SOCKS5 networking.
          </div>
        )}

        {(app.tab === "feed" || app.tab === "mine" || app.tab === "starred") && (
          <FeedView
            section={app.tab}
            onSwitchSection={app.navigateToSection}
            items={activeItems}
            selectedKey={app.selectedPubKey}
            onSelect={app.setSelectedPubKey}
            activePubkey={app.identity.unlocked ? app.identity.pubkey : null}
            authorProfiles={app.authorProfiles}
            hasMultipleProfiles={app.identity.profiles.length > 1}
            showAllMyProfiles={app.showAllMyProfiles}
            onToggleAllMyProfiles={app.setShowAllMyProfiles}
            drafts={app.drafts}
            onEditDraft={handleEditDraft}
            onDeleteDraft={app.handleDeleteDraft}
            onExportMyPosts={app.handleExportMyPosts}
            starredSet={app.starredSet}
            onToggleStar={app.handleToggleStar}
            relays={app.relays}
            syncing={app.syncing}
            queryingRelays={app.queryingRelays}
            onFetchLatest10={app.handleFetchLatest10}
            onSync={app.handleSync}
            searchQuery={app.searchQuery}
            onSearchQuery={app.setSearchQuery}
            advancedOpen={app.advancedOpen}
            onToggleAdvanced={() => app.setAdvancedOpen((v) => !v)}
            advancedFilters={app.advancedFilters}
            onAdvancedFiltersChange={app.setAdvancedFilters}
            onApplyAdvancedFilters={app.handleApplyAdvancedFilters}
            onResetAdvancedFilters={app.handleResetAdvancedFilters}
            onFetchById={app.handleFetchById}
            isShowingRelayResults={app.relayQueryItems !== null}
            hasMoreRelayPages={Object.keys(app.relayQueryCursors).length > 0}
            onLoadMoreRelayResults={app.handleLoadMoreRelayResults}
            onClearRelayResults={() => {
              app.setRelayQueryItems(null);
              app.setRelayQueryCursors({});
              app.setActiveRelayQuerySpec(null);
            }}
            localTotalCount={activeLocalTotal}
            hasMoreLocalPages={activeLocalHasMore}
            loadingMoreLocal={app.loadingMoreLocal}
            onLoadMoreLocal={() =>
              app.handleLoadMoreLocal(
                app.tab === "mine" || app.tab === "starred" ? app.tab : "feed"
              )
            }
            directReaderItem={app.directReaderItem}
            onClearDirectReader={() => app.setDirectReaderItem(null)}
            outbox={app.outbox}
            onRetryOutbox={app.handleRetryOutbox}
            onNewPublication={handleOpenNew}
            onEdit={handleEditPub}
            onWithdraw={app.handleWithdraw}
            onNotify={app.notify}
          />
        )}

        {app.tab === "downloaded" && (
          <DownloadedView
            authorProfiles={app.authorProfiles}
            onOpenPublication={app.handleOpenCachedPublicationById}
            onRefreshAll={app.loadAll}
            onNotify={app.notify}
          />
        )}

        {app.tab === "relays" && (
          <RelaysView
            relays={app.relays}
            torFailClosed={app.settings.tor_fail_closed}
            canSign={app.identity.unlocked}
            syncing={app.syncing}
            onRefresh={app.loadAll}
            onSync={app.handleSync}
            onNotify={app.notify}
          />
        )}

        {app.tab === "identity" && (
          <IdentityView
            identity={app.identity}
            authorProfiles={app.authorProfiles}
            onRefresh={app.loadAll}
            onNotify={app.notify}
          />
        )}

        {app.tab === "settings" && (
          <SettingsView
            settings={app.settings}
            theme={app.theme}
            onThemeChange={app.setTheme}
            onSave={app.handleSaveSettings}
          />
        )}
      </main>

      <MobileTabBar
        tab={app.tab}
        lastPostsSection={app.lastPostsSection}
        onNavigateSection={app.navigateToSection}
        onSelectTab={(nextTab) => {
          app.setSelectedPubKey(null);
          app.setTab(nextTab);
        }}
        onNewPublication={handleOpenNew}
      />

      {app.composerOpen && (
        <ComposerModal
          initial={app.editingPub}
          initialDraft={app.editingDraft}
          canSign={app.identity.unlocked}
          defaultPowBits={app.settings.default_event_pow_bits}
          submitting={app.submitting}
          onClose={() => {
            if (!app.submitting) {
              app.setComposerOpen(false);
              app.setEditingPub(null);
              app.setEditingDraft(null);
            }
          }}
          onSaveDraft={app.handleSaveDraft}
          onSubmit={app.handlePublish}
        />
      )}

      {app.toast && (
        <div
          className={`toast ${app.toast.isError ? "is-error" : "is-ok"}`}
          role="status"
          aria-live="polite"
        >
          {app.toast.msg}
        </div>
      )}
    </div>
  );
};

export { pubItemKey };
