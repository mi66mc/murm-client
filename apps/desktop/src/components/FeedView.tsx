import React from "react";
import {
  AlertTriangle,
  RefreshCw,
  Search,
  Send,
  FileText,
  Filter as FilterIcon,
} from "lucide-react";
import { formatUnixTime, shortHex } from "../api";
import type { CurrentPublication, OutboxItem, Publication } from "../types";
import { ArticleReader } from "./ArticleReader";

interface FeedViewProps {
  items: CurrentPublication[];
  selectedKey: string | null;
  onSelect: (key: string | null) => void;
  activePubkey: string | null;
  syncing: boolean;
  onSync: () => void;
  searchQuery: string;
  onSearchQuery: (q: string) => void;
  topicFilter: string;
  onTopicFilter: (t: string) => void;
  includeWithdrawn: boolean;
  onToggleWithdrawn: (v: boolean) => void;
  outbox: OutboxItem[];
  onRetryOutbox: () => void;
  onNewPublication: () => void;
  onEdit: (pub: Publication) => void;
  onWithdraw: (publication: string) => void;
}

export function pubItemKey(item: CurrentPublication): string {
  return `${item.current.signer}:${item.current.publication}`;
}

export const FeedView: React.FC<FeedViewProps> = ({
  items,
  selectedKey,
  onSelect,
  activePubkey,
  syncing,
  onSync,
  searchQuery,
  onSearchQuery,
  topicFilter,
  onTopicFilter,
  includeWithdrawn,
  onToggleWithdrawn,
  outbox,
  onRetryOutbox,
  onNewPublication,
  onEdit,
  onWithdraw,
}) => {
  const filtered = React.useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const p = item.current;
      return (
        p.publication.toLowerCase().includes(q) ||
        (p.title ?? "").toLowerCase().includes(q) ||
        (p.summary ?? "").toLowerCase().includes(q) ||
        p.signer.toLowerCase().includes(q) ||
        p.topics.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [items, searchQuery]);

  const selectedItem =
    filtered.find((it) => pubItemKey(it) === selectedKey) ??
    items.find((it) => pubItemKey(it) === selectedKey) ??
    null;

  return (
    <div className={`feed-layout ${selectedItem ? "has-selection" : ""}`}>
      <section className="feed-list-pane" aria-label="Publications list">
        <div className="pane-header">
          <div>
            <h2>Publications</h2>
            <p className="muted-sm">Local verified view: current</p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onSync}
            disabled={syncing}
            title="Sync all enabled relays"
          >
            <RefreshCw size={16} className={syncing ? "spin" : ""} />
            <span>{syncing ? "Syncing…" : "Sync"}</span>
          </button>
        </div>

        {outbox.length > 0 && (
          <div className="outbox-strip">
            <div>
              <strong>{outbox.length} queued offline</strong>
              <span>Not yet acknowledged by a relay</span>
            </div>
            <button type="button" className="btn btn-sm" onClick={onRetryOutbox}>
              <Send size={13} /> Retry
            </button>
          </div>
        )}

        <div className="feed-filters">
          <div className="input-with-icon">
            <Search size={15} />
            <input
              type="search"
              placeholder="Filter local cache…"
              value={searchQuery}
              onChange={(e) => onSearchQuery(e.target.value)}
            />
          </div>
          <div className="filter-row">
            <div className="input-with-icon input-compact">
              <FilterIcon size={14} />
              <input
                type="text"
                placeholder="Topic…"
                value={topicFilter}
                onChange={(e) => onTopicFilter(e.target.value)}
              />
            </div>
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={includeWithdrawn}
                onChange={(e) => onToggleWithdrawn(e.target.checked)}
              />
              <span>Withdrawn</span>
            </label>
          </div>
        </div>

        <div className="feed-cards">
          {filtered.length === 0 ? (
            <div className="empty-state">
              <FileText size={32} />
              <h3>No publications cached yet</h3>
              <p>
                Write a signed article locally, sync from a relay, or import a{" "}
                <code>.murm</code> offline bundle.
              </p>
              <button
                type="button"
                className="btn btn-primary"
                onClick={onNewPublication}
              >
                Write first publication
              </button>
            </div>
          ) : (
            filtered.map((item) => {
              const key = pubItemKey(item);
              const p = item.current;
              const isSelected = key === selectedKey;
              return (
                <button
                  key={key}
                  type="button"
                  className={`pub-card ${isSelected ? "is-selected" : ""} ${
                    p.status === "withdrawn" ? "is-withdrawn" : ""
                  }`}
                  onClick={() => onSelect(key)}
                >
                  <div className="pub-card-top">
                    <span className="pub-card-title">
                      {p.title || p.publication}
                    </span>
                    <span className="rev-badge">r{p.revision}</span>
                  </div>
                  {p.summary ? (
                    <p className="pub-card-excerpt">{p.summary}</p>
                  ) : p.content ? (
                    <p className="pub-card-excerpt">
                      {p.content.slice(0, 120).replace(/\s+/g, " ")}
                    </p>
                  ) : (
                    <p className="pub-card-excerpt muted">Withdrawn revision</p>
                  )}
                  <div className="pub-card-meta">
                    <code>{shortHex(p.signer, 6, 4)}</code>
                    <span>{formatUnixTime(p.created_at)}</span>
                    {item.has_conflict && (
                      <span className="conflict-tag" title="Revision conflict">
                        <AlertTriangle size={12} /> conflict
                      </span>
                    )}
                  </div>
                  {p.topics.length > 0 && (
                    <div className="topic-row compact">
                      {p.topics.slice(0, 4).map((t) => (
                        <span key={t} className="topic-chip">
                          #{t}
                        </span>
                      ))}
                    </div>
                  )}
                </button>
              );
            })
          )}
        </div>
      </section>

      <section className="feed-reader-pane" aria-label="Article reader">
        {selectedItem ? (
          <ArticleReader
            item={selectedItem}
            activePubkey={activePubkey}
            onBack={() => onSelect(null)}
            onEdit={onEdit}
            onWithdraw={onWithdraw}
          />
        ) : (
          <div className="reader-placeholder">
            <FileText size={38} />
            <h3>Select a publication to read</h3>
            <p>
              All articles are verified locally via MIP-01/MIP-02 Ed25519 signatures and
              rendered without external network requests.
            </p>
          </div>
        )}
      </section>
    </div>
  );
};
