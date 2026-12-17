import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  Code2,
  Copy,
  Edit3,
  History,
  Star,
  Trash2,
  Check,
  ExternalLink,
} from "lucide-react";
import { api, formatUnixTime, isSafeHttpUrl, shortHex } from "../api";
import { SafeMarkdown } from "../markdown";
import type { AuthorProfile, Publication, QueryResultItem } from "../types";
import { CommentsSection } from "./CommentsSection";
import { Identicon } from "./Identicon";

interface ArticleReaderProps {
  item: QueryResultItem;
  activePubkey: string | null;
  authorProfiles: Record<string, AuthorProfile>;
  isStarred: boolean;
  onToggleStar: (signer: string, publication: string) => void;
  onBack?: () => void;
  onEdit: (pub: Publication) => void;
  onWithdraw: (publication: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const ArticleReader: React.FC<ArticleReaderProps> = ({
  item,
  activePubkey,
  authorProfiles,
  isStarred,
  onToggleStar,
  onBack,
  onEdit,
  onWithdraw,
  onNotify,
}) => {
  const [revisions, setRevisions] = useState<Publication[]>([]);
  const [selectedId, setSelectedId] = useState<string>(item.current.event_id);
  const [showRaw, setShowRaw] = useState(false);
  const [copiedId, setCopiedId] = useState(false);
  const [copiedAuthor, setCopiedAuthor] = useState(false);
  const [highlightedRef, setHighlightedRef] = useState<string | null>(null);

  useEffect(() => {
    if (!onBack) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const tag = (document.activeElement?.tagName ?? "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      e.preventDefault();
      onBack();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onBack]);

  useEffect(() => {
    setSelectedId(item.current.event_id);
    setShowRaw(false);
    setHighlightedRef(null);
    let cancelled = false;
    api
      .listPublicationRevisions(item.current.signer, item.current.publication)
      .then((revs) => {
        if (!cancelled) setRevisions(revs);
      })
      .catch(() => {
        if (!cancelled) setRevisions([item.current]);
      });
    return () => {
      cancelled = true;
    };
  }, [item.current.event_id, item.current.signer, item.current.publication]);

  const activePub =
    revisions.find((r) => r.event_id === selectedId) ?? item.current;
  const latestPub = revisions[0] ?? item.current;
  const authorKey = activePub.logical_author || activePub.signer;
  const authorProfile = authorProfiles[authorKey];
  const isOwner =
    activePubkey !== null &&
    (activePubkey === authorKey || activePubkey === activePub.signer);
  const isViewingHistorical = activePub.event_id !== latestPub.event_id;

  const handleCopyEventId = () => {
    navigator.clipboard?.writeText(activePub.event_id);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 1600);
  };

  const handleCopyAuthor = () => {
    navigator.clipboard?.writeText(authorKey);
    setCopiedAuthor(true);
    setTimeout(() => setCopiedAuthor(false), 1600);
  };

  const handleJumpToRef = (refId: string) => {
    setHighlightedRef(refId);
    const el = document.getElementById(`ref-${refId}`);
    el?.scrollIntoView({ behavior: "smooth", block: "center" });
    setTimeout(() => setHighlightedRef(null), 2500);
  };

  return (
    <article className="reader-shell">
      <div className="reader-topbar">
        <div className="reader-topbar-left">
          {onBack && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onBack}
            >
              <ArrowLeft size={16} /> Back
            </button>
          )}
          <span className="mono-chip" title={activePub.publication}>
            {activePub.publication}
          </span>
          <span
            className={`status-pill ${
              activePub.status === "withdrawn" ? "is-warn" : "is-ok"
            }`}
          >
            r{activePub.revision} · {activePub.status}
          </span>
        </div>

        <div className="reader-topbar-actions">
          <button
            type="button"
            className={`btn btn-ghost star-btn ${isStarred ? "is-starred" : ""}`}
            onClick={() => onToggleStar(activePub.signer, activePub.publication)}
            title={
              isStarred
                ? "Remove from local favorites"
                : "Star locally for active profile (never sent to relays)"
            }
          >
            <Star size={16} fill={isStarred ? "currentColor" : "none"} />
            <span className="hide-xs">{isStarred ? "Starred" : "Star"}</span>
          </button>

          {revisions.length > 1 && (
            <label className="rev-select-wrap" title="Switch revision">
              <History size={15} />
              <select
                value={activePub.event_id}
                onChange={(e) => setSelectedId(e.target.value)}
              >
                {revisions.map((rev) => (
                  <option key={rev.event_id} value={rev.event_id}>
                    r{rev.revision} ({rev.status}) · {shortHex(rev.event_id, 6, 4)}
                    {rev.event_id === latestPub.event_id ? " ★ current" : ""}
                  </option>
                ))}
              </select>
            </label>
          )}

          <button
            type="button"
            className={`btn btn-ghost ${showRaw ? "is-active" : ""}`}
            onClick={() => setShowRaw((v) => !v)}
            title="Toggle raw CommonMark source"
          >
            {showRaw ? <BookOpen size={16} /> : <Code2 size={16} />}
            <span className="hide-xs">{showRaw ? "Rendered" : "Source"}</span>
          </button>

          {isOwner && (
            <>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onEdit(latestPub)}
              >
                <Edit3 size={16} />
                <span>{latestPub.status === "withdrawn" ? "Restore" : "Revise"}</span>
              </button>
              {latestPub.status === "published" && (
                <button
                  type="button"
                  className="btn btn-danger-ghost"
                  onClick={() => onWithdraw(latestPub.publication)}
                  title="Publish a withdrawn revision (MIP-04)"
                >
                  <Trash2 size={16} />
                </button>
              )}
            </>
          )}
        </div>
      </div>

      <div className="reader-scroll">
        <div className="reader-content">
          {item.has_conflict && (
            <div className="banner banner-warn">
              <AlertTriangle size={18} />
              <div>
                <strong>Concurrent revision conflict (r{item.current.revision})</strong>
                <p>
                  {item.conflicting_event_ids.length} verified revisions share this
                  revision number. Showing deterministic MIP-04 tie-break winner (highest
                  event ID).
                </p>
              </div>
            </div>
          )}

          {isViewingHistorical && (
            <div className="banner banner-info">
              <History size={16} />
              <span>
                Viewing historical revision <strong>r{activePub.revision}</strong>.{" "}
                <button
                  type="button"
                  className="btn-inline"
                  onClick={() => setSelectedId(latestPub.event_id)}
                >
                  Return to current (r{latestPub.revision})
                </button>
              </span>
            </div>
          )}

          <header className="article-header">
            <h1>{activePub.title || activePub.publication}</h1>
            {activePub.summary && <p className="article-summary">{activePub.summary}</p>}

            <div className="article-byline">
              <div className="article-author-block">
                <Identicon pubkey={authorKey} size={34} />
                <div className="article-author-lines">
                  <div className="article-author-name">
                    <span>
                      {authorProfile?.display_name ||
                        (authorProfile?.name ? `@${authorProfile.name}` : shortHex(authorKey, 10, 6))}
                    </span>
                    {authorProfile?.display_name && authorProfile?.name && (
                      <span className="muted-sm">@{authorProfile.name}</span>
                    )}
                    {isOwner && <em className="you-tag">you</em>}
                    {activePub.delegation_id && (
                      <span
                        className="status-pill is-ok"
                        title={`Signed by delegated device ${activePub.signer}`}
                      >
                        delegated
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="article-author-key-btn"
                    onClick={handleCopyAuthor}
                    title={`Copy full author public key: ${authorKey}`}
                  >
                    <span>{shortHex(authorKey, 12, 8)}</span>
                    {copiedAuthor ? <Check size={11} /> : <Copy size={11} />}
                  </button>
                </div>
              </div>
              <span className="muted-sm">{formatUnixTime(activePub.created_at)}</span>
            </div>

            <div className="protocol-meta-bar">
              <span className="protocol-meta-item">
                <strong>slug</strong>
                <code>{activePub.publication}</code>
              </span>
              <span className="protocol-meta-item">
                <strong>rev</strong>
                <code>r{activePub.revision}</code>
              </span>
              {activePub.language && (
                <span className="protocol-meta-item">
                  <strong>lang</strong>
                  <code>{activePub.language}</code>
                </span>
              )}
              <button
                type="button"
                className="btn-inline mono-inline"
                onClick={handleCopyEventId}
                title={`Copy full MIP-02 event ID: ${activePub.event_id}`}
              >
                {copiedId ? <Check size={12} /> : <Copy size={12} />}
                event {shortHex(activePub.event_id, 8, 6)}
              </button>
            </div>

            {activePub.topics.length > 0 && (
              <div className="topic-row">
                {activePub.topics.map((t) => (
                  <span key={t} className="topic-chip">
                    #{t}
                  </span>
                ))}
              </div>
            )}
          </header>

          {activePub.status === "withdrawn" ? (
            <div className="withdrawn-card">
              <h3>Publication Withdrawn</h3>
              <p>
                Revision <strong>r{activePub.revision}</strong> marks this publication as
                withdrawn (<code>content: null</code>). Earlier signed revisions remain
                cryptographically verifiable in history if retained locally.
              </p>
            </div>
          ) : showRaw ? (
            <pre className="raw-source-box">{activePub.content ?? ""}</pre>
          ) : (
            <SafeMarkdown
              source={activePub.content ?? ""}
              references={activePub.references}
              onSelectReference={handleJumpToRef}
            />
          )}

          {activePub.references.length > 0 && (
            <section className="references-section">
              <h3>References ({activePub.references.length})</h3>
              <ol className="ref-list">
                {activePub.references.map((r) => (
                  <li
                    key={r.id}
                    id={`ref-${r.id}`}
                    className={`ref-card ${highlightedRef === r.id ? "is-highlight" : ""}`}
                  >
                    <div className="ref-head">
                      <code className="ref-id">[@{r.id}]</code>
                      <strong>{r.title}</strong>
                    </div>
                    <div className="ref-meta">
                      {r.authors && r.authors.length > 0 && (
                        <span>{r.authors.join(", ")}</span>
                      )}
                      {r.published && <span>({r.published})</span>}
                      {r.note && <span className="muted">{r.note}</span>}
                    </div>
                    {r.url && isSafeHttpUrl(r.url) && (
                      <a
                        href={r.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ref-url"
                      >
                        <ExternalLink size={13} /> {r.url}
                      </a>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          )}
          <CommentsSection
            rootEventId={activePub.event_id}
            activePubkey={activePubkey}
            authorProfiles={authorProfiles}
            onNotify={onNotify}
          />
        </div>
      </div>
    </article>
  );
};
