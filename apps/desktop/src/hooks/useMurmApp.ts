import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, isTauriRuntime, shortHex } from "../api";
import {
  type AdvancedFilterState,
  compileProtocolFilters,
  createDefaultAdvancedFilters,
} from "../components/filterUtils";
import { type PostsSection, pubItemKey, starKey } from "../components/FeedView";
import type { ThemeMode } from "../components/SettingsView";
import type { NavTab } from "../components/TopNav";
import type {
  AuthorProfile,
  ClientSettings,
  IdentityStatus,
  LocalDraft,
  OutboxItem,
  ProtocolFilter,
  Publication,
  PublishInput,
  QueryResultItem,
  RelayConfig,
  SaveDraftInput,
  StarredKey,
} from "../types";

const LOCAL_PAGE_SIZE = 25;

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

export function useMurmApp() {
  const [tab, setTab] = useState<NavTab>("feed");
  const [lastPostsSection, setLastPostsSection] = useState<PostsSection>("feed");
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem("murm-theme");
    return saved === "light" || saved === "dark" ? saved : "system";
  });

  const [identity, setIdentity] = useState<IdentityStatus>(EMPTY_IDENTITY);
  const identityRef = useRef<IdentityStatus>(EMPTY_IDENTITY);
  const didBootRef = useRef(false);
  const [settings, setSettings] = useState<ClientSettings>(DEFAULT_SETTINGS);
  const [relays, setRelays] = useState<RelayConfig[]>([]);

  const [feedItems, setFeedItems] = useState<QueryResultItem[]>([]);
  const [feedTotal, setFeedTotal] = useState(0);
  const [feedHasMore, setFeedHasMore] = useState(false);
  const [myItems, setMyItems] = useState<QueryResultItem[]>([]);
  const [myTotal, setMyTotal] = useState(0);
  const [myHasMore, setMyHasMore] = useState(false);
  const [starredItems, setStarredItems] = useState<QueryResultItem[]>([]);
  const [starredTotal, setStarredTotal] = useState(0);
  const [starredHasMore, setStarredHasMore] = useState(false);
  const [loadingMoreLocal, setLoadingMoreLocal] = useState(false);
  const [directReaderItem, setDirectReaderItem] = useState<QueryResultItem | null>(null);
  const [starredKeys, setStarredKeys] = useState<StarredKey[]>([]);
  const [drafts, setDrafts] = useState<LocalDraft[]>([]);
  const [outbox, setOutbox] = useState<OutboxItem[]>([]);
  const [cachedCount, setCachedCount] = useState(0);
  const [authorProfiles, setAuthorProfiles] = useState<Record<string, AuthorProfile>>({});

  const [searchQuery, setSearchQuery] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [showAllMyProfiles, setShowAllMyProfiles] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advancedFilters, setAdvancedFilters] = useState<AdvancedFilterState>(
    createDefaultAdvancedFilters
  );
  const [appliedLocalFilters, setAppliedLocalFilters] = useState<ProtocolFilter[]>([]);
  const [appliedLocalView, setAppliedLocalView] = useState<"current" | "raw">("current");
  const [appliedLocalLimit, setAppliedLocalLimit] = useState<number | undefined>(undefined);

  const [relayQueryItems, setRelayQueryItems] = useState<QueryResultItem[] | null>(null);
  const [relayQueryCursors, setRelayQueryCursors] = useState<Record<number, string>>({});
  const [activeRelayQuerySpec, setActiveRelayQuerySpec] = useState<{
    filters: ProtocolFilter[];
    limit: number;
    view: "current" | "raw";
    relayId: number | null;
  } | null>(null);

  const [selectedPubKey, setSelectedPubKey] = useState<string | null>(null);
  const [composerOpen, setComposerOpen] = useState(false);
  const [editingPub, setEditingPub] = useState<Publication | null>(null);
  const [editingDraft, setEditingDraft] = useState<LocalDraft | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [queryingRelays, setQueryingRelays] = useState(false);
  const [toast, setToast] = useState<{ msg: string; isError: boolean } | null>(null);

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

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(searchQuery.trim()), 180);
    return () => window.clearTimeout(t);
  }, [searchQuery]);

  const starredSet = useMemo(() => {
    const s = new Set<string>();
    for (const k of starredKeys) {
      s.add(starKey(k.signer, k.publication));
    }
    return s;
  }, [starredKeys]);

  const loadCollections = useCallback(
    async (idSnapshot?: IdentityStatus) => {
      if (!isTauriRuntime()) return;
      const activeId = idSnapshot ?? identityRef.current;
      const feedFilters: ProtocolFilter[] =
        appliedLocalFilters.length > 0
          ? appliedLocalFilters
          : [{ kinds: [1], header: [{ path: "/status", op: "eq", value: "published" }] }];

      const mySigners = showAllMyProfiles
        ? activeId.profiles.map((p) => p.pubkey)
        : activeId.pubkey
          ? [activeId.pubkey]
          : [];

      const feedPageLimit = appliedLocalLimit ?? LOCAL_PAGE_SIZE;
      const searchParam = debouncedSearch || undefined;
      const [feedPage, myPage, starredPage, starsList, draftList, queued, cacheStats] =
        await Promise.all([
          api.queryLocalPublicationsPage({
            filters: feedFilters,
            view: appliedLocalView,
            limit: feedPageLimit,
            offset: 0,
            search_text: searchParam,
          }),
          mySigners.length > 0
            ? api.queryLocalPublicationsPage({
                filters: [{ kinds: [1], signers: mySigners }],
                view: "current",
                limit: LOCAL_PAGE_SIZE,
                offset: 0,
                search_text: searchParam,
              })
            : Promise.resolve({ items: [], total: 0, has_more: false }),
          api.queryLocalPublicationsPage({
            filters: [],
            view: "current",
            starred_by_profile: "__active__",
            limit: LOCAL_PAGE_SIZE,
            offset: 0,
            search_text: searchParam,
          }),
          api.listStarredKeys(),
          api.listDrafts(),
          api.listOutbox(),
          api.getCacheStats(),
        ]);

      // Fetch kind:0 author profiles strictly for visible authors + local profiles
      // (avoiding sending the entire SQLite profile table over IPC).
      const visibleSigners = new Set<string>();
      for (const p of activeId.profiles) {
        visibleSigners.add(p.pubkey);
      }
      for (const list of [feedPage.items, myPage.items, starredPage.items]) {
        for (const it of list) {
          visibleSigners.add(it.current.logical_author || it.current.signer);
        }
      }
      const profilesMap =
        visibleSigners.size > 0
          ? await api.getAuthorProfilesFor(Array.from(visibleSigners))
          : {};

      setFeedItems(feedPage.items);
      setFeedTotal(feedPage.total);
      setFeedHasMore(feedPage.has_more);
      setMyItems(myPage.items);
      setMyTotal(myPage.total);
      setMyHasMore(myPage.has_more);
      setStarredItems(starredPage.items);
      setStarredTotal(starredPage.total);
      setStarredHasMore(starredPage.has_more);
      setStarredKeys(starsList);
      setDrafts(draftList);
      setOutbox(queued);
      setAuthorProfiles((prev) => ({ ...prev, ...profilesMap }));
      setCachedCount(cacheStats.total_events);
    },
    [appliedLocalFilters, appliedLocalView, appliedLocalLimit, showAllMyProfiles, debouncedSearch]
  );

  const loadAll = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const [idStatus, cfg, relayList] = await Promise.all([
        api.getIdentityStatus(),
        api.getSettings(),
        api.listRelays(),
      ]);
      identityRef.current = idStatus;
      setIdentity(idStatus);
      setSettings(cfg);
      setRelays(relayList);
      await loadCollections(idStatus);
    } catch (err) {
      notify(String(err), true);
    }
  }, [loadCollections, notify]);

  // Initial load once on mount (never re-triggered by setIdentity) + run auto-cleanup schedule
  useEffect(() => {
    if (didBootRef.current) return;
    didBootRef.current = true;
    (async () => {
      if (isTauriRuntime()) {
        try {
          const cleanup = await api.runCleanupSchedule(false);
          if (cleanup.deleted_count > 0) {
            notify(`Auto-cleanup removed ${cleanup.deleted_count} expired cached item(s).`);
          }
        } catch {
          // ignore if DB not initialized yet
        }
      }
      await loadAll();
    })();
  }, [loadAll, notify]);

  // Periodic background auto-cleanup check every 30 minutes while app remains open
  useEffect(() => {
    if (!isTauriRuntime()) return;
    const interval = window.setInterval(async () => {
      try {
        const cleanup = await api.runCleanupSchedule(false);
        if (cleanup.deleted_count > 0) {
          await loadCollections();
          notify(`Auto-cleanup removed ${cleanup.deleted_count} expired cached item(s).`);
        }
      } catch {
        // silent background check
      }
    }, 30 * 60 * 1000);
    return () => window.clearInterval(interval);
  }, [loadCollections, notify]);

  // Reload collections only when local filter/view/scope controls change after initial boot
  const filterEffectReadyRef = useRef(false);
  useEffect(() => {
    if (!filterEffectReadyRef.current) {
      filterEffectReadyRef.current = true;
      return;
    }
    loadCollections().catch((err) => notify(String(err), true));
  }, [loadCollections, notify]);

  const navigateToSection = (section: PostsSection) => {
    setLastPostsSection(section);
    setTab(section);
    setSelectedPubKey(null);
    setDirectReaderItem(null);
  };

  const handleLoadMoreLocal = async (section: PostsSection) => {
    if (!isTauriRuntime() || loadingMoreLocal) return;
    setLoadingMoreLocal(true);
    try {
      const activeId = identityRef.current;
      const searchParam = debouncedSearch || undefined;
      if (section === "feed") {
        const feedFilters: ProtocolFilter[] =
          appliedLocalFilters.length > 0
            ? appliedLocalFilters
            : [{ kinds: [1], header: [{ path: "/status", op: "eq", value: "published" }] }];
        const page = await api.queryLocalPublicationsPage({
          filters: feedFilters,
          view: appliedLocalView,
          limit: appliedLocalLimit ?? LOCAL_PAGE_SIZE,
          offset: feedItems.length,
          search_text: searchParam,
        });
        setFeedItems((prev) => [...prev, ...page.items]);
        setFeedTotal(page.total);
        setFeedHasMore(page.has_more);
        const signers = Array.from(
          new Set(page.items.map((it) => it.current.logical_author || it.current.signer))
        );
        if (signers.length > 0) {
          const extraProfiles = await api.getAuthorProfilesFor(signers);
          setAuthorProfiles((prev) => ({ ...prev, ...extraProfiles }));
        }
      } else if (section === "mine") {
        const mySigners = showAllMyProfiles
          ? activeId.profiles.map((p) => p.pubkey)
          : activeId.pubkey
            ? [activeId.pubkey]
            : [];
        if (mySigners.length === 0) return;
        const page = await api.queryLocalPublicationsPage({
          filters: [{ kinds: [1], signers: mySigners }],
          view: "current",
          limit: LOCAL_PAGE_SIZE,
          offset: myItems.length,
          search_text: searchParam,
        });
        setMyItems((prev) => [...prev, ...page.items]);
        setMyTotal(page.total);
        setMyHasMore(page.has_more);
      } else if (section === "starred") {
        const page = await api.queryLocalPublicationsPage({
          filters: [],
          view: "current",
          starred_by_profile: "__active__",
          limit: LOCAL_PAGE_SIZE,
          offset: starredItems.length,
          search_text: searchParam,
        });
        setStarredItems((prev) => [...prev, ...page.items]);
        setStarredTotal(page.total);
        setStarredHasMore(page.has_more);
        const signers = Array.from(
          new Set(page.items.map((it) => it.current.logical_author || it.current.signer))
        );
        if (signers.length > 0) {
          const extraProfiles = await api.getAuthorProfilesFor(signers);
          setAuthorProfiles((prev) => ({ ...prev, ...extraProfiles }));
        }
      }
    } catch (err) {
      notify(String(err), true);
    } finally {
      setLoadingMoreLocal(false);
    }
  };

  const handleOpenCachedPublicationById = async (eventId: string) => {
    try {
      const found = await api.getLocalPublicationById(eventId);
      if (!found) {
        notify("Cached publication not found (it may have been removed).", true);
        return;
      }
      setDirectReaderItem(found);
      setTab("feed");
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleToggleStar = async (signer: string, publication: string) => {
    try {
      const nowStarred = await api.toggleStar(signer, publication);
      await loadCollections();
      notify(nowStarred ? "Added to local favorites." : "Removed from local favorites.");
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleFetchLatest10 = async () => {
    if (!isTauriRuntime()) return;
    setQueryingRelays(true);
    try {
      const filters: ProtocolFilter[] = [
        { kinds: [1], header: [{ path: "/status", op: "eq", value: "published" }] },
      ];
      const resp = await api.queryRelays({
        filters,
        limit: 10,
        view: "current",
        relay_id: null,
      });
      setRelayQueryItems(resp.items);
      setRelayQueryCursors(resp.next_cursors);
      setActiveRelayQuerySpec({ filters, limit: 10, view: "current", relayId: null });
      const relaySigners = Array.from(
        new Set(resp.items.map((it) => it.current.logical_author || it.current.signer))
      );
      if (relaySigners.length > 0) {
        const extra = await api.getAuthorProfilesFor(relaySigners);
        setAuthorProfiles((prev) => ({ ...prev, ...extra }));
      }
      await loadCollections();

      const failures = resp.reports.filter((r) => !r.ok);
      const totalNew = resp.reports.reduce((a, r) => a + r.newly_cached, 0);
      if (failures.length > 0 && resp.items.length === 0) {
        notify(`Relay query failed: ${failures[0].error}`, true);
      } else {
        notify(`Fetched ${resp.items.length} latest publication(s) (${totalNew} new cached).`);
      }
    } catch (err) {
      notify(String(err), true);
    } finally {
      setQueryingRelays(false);
    }
  };

  const handleApplyAdvancedFilters = async (state: AdvancedFilterState) => {
    const compiled = compileProtocolFilters(state.groups, true);
    if (state.source === "local") {
      setRelayQueryItems(null);
      setRelayQueryCursors({});
      setActiveRelayQuerySpec(null);
      setAppliedLocalFilters(compiled);
      setAppliedLocalView(state.view);
      setAppliedLocalLimit(state.limit);
      notify("Local protocol filters applied.");
      return;
    }

    setQueryingRelays(true);
    try {
      const queryFilters: ProtocolFilter[] = compiled.length > 0 ? compiled : [{ kinds: [1] }];
      const resp = await api.queryRelays({
        filters: queryFilters,
        limit: state.limit,
        view: state.view,
        relay_id: state.relayId,
      });
      setRelayQueryItems(resp.items);
      setRelayQueryCursors(resp.next_cursors);
      setActiveRelayQuerySpec({
        filters: queryFilters,
        limit: state.limit,
        view: state.view,
        relayId: state.relayId,
      });
      const relaySigners = Array.from(
        new Set(resp.items.map((it) => it.current.logical_author || it.current.signer))
      );
      if (relaySigners.length > 0) {
        const extra = await api.getAuthorProfilesFor(relaySigners);
        setAuthorProfiles((prev) => ({ ...prev, ...extra }));
      }
      await loadCollections();

      const failures = resp.reports.filter((r) => !r.ok);
      if (failures.length > 0 && resp.items.length === 0) {
        notify(`Relay query failed: ${failures[0].error}`, true);
      } else {
        notify(`Relay query returned ${resp.items.length} event(s) (${state.view} view).`);
      }
    } catch (err) {
      notify(String(err), true);
    } finally {
      setQueryingRelays(false);
    }
  };

  const handleLoadMoreRelayResults = async () => {
    if (!activeRelayQuerySpec || Object.keys(relayQueryCursors).length === 0) return;
    setQueryingRelays(true);
    try {
      const resp = await api.queryRelays({
        filters: activeRelayQuerySpec.filters,
        limit: activeRelayQuerySpec.limit,
        view: activeRelayQuerySpec.view,
        relay_id: activeRelayQuerySpec.relayId,
        cursors: relayQueryCursors,
      });
      setRelayQueryItems((prev) => {
        const merged = [...(prev ?? [])];
        const existing = new Set(merged.map(pubItemKey));
        for (const item of resp.items) {
          const k = pubItemKey(item);
          if (!existing.has(k)) {
            merged.push(item);
            existing.add(k);
          }
        }
        return merged;
      });
      setRelayQueryCursors(resp.next_cursors);
      const relaySigners = Array.from(
        new Set(resp.items.map((it) => it.current.logical_author || it.current.signer))
      );
      if (relaySigners.length > 0) {
        const extra = await api.getAuthorProfilesFor(relaySigners);
        setAuthorProfiles((prev) => ({ ...prev, ...extra }));
      }
      await loadCollections();
      notify(`Loaded ${resp.items.length} more result(s).`);
    } catch (err) {
      notify(String(err), true);
    } finally {
      setQueryingRelays(false);
    }
  };

  const handleResetAdvancedFilters = () => {
    setAdvancedFilters(createDefaultAdvancedFilters());
    setAppliedLocalFilters([]);
    setAppliedLocalView("current");
    setAppliedLocalLimit(undefined);
    setRelayQueryItems(null);
    setRelayQueryCursors({});
    setActiveRelayQuerySpec(null);
  };

  const handleFetchById = async (eventId: string, relayId: number | null) => {
    const res = await api.fetchEventById(eventId, relayId);
    await loadCollections();
    const fetchedItem: QueryResultItem = {
      current: res.publication,
      revision_count: 1,
      has_conflict: false,
      conflicting_event_ids: [],
      is_raw_view: true,
    };
    setRelayQueryItems([fetchedItem]);
    setRelayQueryCursors({});
    setSelectedPubKey(pubItemKey(fetchedItem));
    notify(
      res.from_cache
        ? `Loaded ${shortHex(eventId, 8, 6)} from local cache (${res.source_relay}).`
        : `Fetched & verified ${shortHex(eventId, 8, 6)} from ${res.source_relay}.`
    );
  };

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
          notify(`Synced ${totalNew} new events (${failures.length} relay error: ${failures[0].error})`, true);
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

  const handleSaveDraft = async (input: SaveDraftInput) => {
    await api.saveDraft(input);
    await loadCollections();
    notify("Draft saved locally (unsigned).");
  };

  const handleDeleteDraft = async (id: number) => {
    if (!window.confirm("Delete this unsigned local draft?")) return;
    try {
      await api.deleteDraft(id);
      await loadCollections();
      notify("Draft deleted.");
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handleExportMyPosts = async () => {
    try {
      const ndjson = await api.exportMyPostsBundle();
      if (!ndjson.trim()) {
        notify("No signed posts by active profile to export.", true);
        return;
      }
      const blob = new Blob([ndjson], { type: "application/x-murm-bundle+ndjson" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `murm-${identity.label || "profile"}-${Date.now()}.murm`;
      a.click();
      URL.revokeObjectURL(url);
      notify("Exported active profile's signed posts to .murm bundle.");
    } catch (err) {
      notify(String(err), true);
    }
  };

  const handlePublish = async (input: PublishInput) => {
    setSubmitting(true);
    try {
      const result = await api.publishPublication(input);
      setComposerOpen(false);
      setEditingPub(null);
      setEditingDraft(null);
      setRelayQueryItems(null);
      await loadCollections();
      if (identity.pubkey) {
        setSelectedPubKey(`${identity.pubkey}:${input.publication}`);
      }
      setTab("mine");
      setLastPostsSection("mine");
      if (result.queued_offline) {
        notify(`Signed r${result.revision} locally and queued in offline outbox.`);
      } else {
        const okCount = result.deliveries.filter((d) => d.ok).length;
        notify(`Published r${result.revision} (acknowledged by ${okCount}/${result.deliveries.length} relay(s)).`);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleWithdraw = async (publication: string) => {
    if (!window.confirm(`Publish a withdrawn revision for "${publication}"? Earlier revisions remain verifiable in history.`)) {
      return;
    }
    try {
      const result = await api.withdrawPublication(publication, false);
      if (directReaderItem?.current.publication === publication) {
        const refreshed = await api.getLocalPublicationById(result.event_id);
        setDirectReaderItem(refreshed);
      }
      await loadCollections();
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
      await loadCollections();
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
      identityRef.current = updated;
      setIdentity(updated);
      await loadCollections(updated);
      notify(`Active profile: ${updated.label ?? shortHex(pubkey, 6, 4)}`);
    } catch (err) {
      notify(String(err), true);
    }
  };

  return {
    tab,
    setTab,
    lastPostsSection,
    theme,
    setTheme,
    identity,
    settings,
    relays,
    feedItems,
    feedTotal,
    feedHasMore,
    myItems,
    myTotal,
    myHasMore,
    starredItems,
    starredTotal,
    starredHasMore,
    loadingMoreLocal,
    directReaderItem,
    setDirectReaderItem,
    starredKeys,
    starredSet,
    drafts,
    outbox,
    cachedCount,
    authorProfiles,
    searchQuery,
    setSearchQuery,
    showAllMyProfiles,
    setShowAllMyProfiles,
    advancedOpen,
    setAdvancedOpen,
    advancedFilters,
    setAdvancedFilters,
    relayQueryItems,
    setRelayQueryItems,
    relayQueryCursors,
    setRelayQueryCursors,
    setActiveRelayQuerySpec,
    selectedPubKey,
    setSelectedPubKey,
    composerOpen,
    setComposerOpen,
    editingPub,
    setEditingPub,
    editingDraft,
    setEditingDraft,
    submitting,
    syncing,
    queryingRelays,
    toast,
    notify,
    loadAll,
    navigateToSection,
    handleLoadMoreLocal,
    handleOpenCachedPublicationById,
    handleToggleStar,
    handleFetchLatest10,
    handleApplyAdvancedFilters,
    handleLoadMoreRelayResults,
    handleResetAdvancedFilters,
    handleFetchById,
    handleSync,
    handleSaveDraft,
    handleDeleteDraft,
    handleExportMyPosts,
    handlePublish,
    handleWithdraw,
    handleRetryOutbox,
    handleSaveSettings,
    handleQuickSwitchProfile,
  };
}
