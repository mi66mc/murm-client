import React from "react";
import { AlertTriangle, Star } from "lucide-react";
import { formatUnixTime, shortHex } from "../api";
import type { AuthorProfile, QueryResultItem } from "../types";
import { Identicon } from "./Identicon";

interface FeedListItemProps {
  item: QueryResultItem;
  authorProfiles: Record<string, AuthorProfile>;
  isSelected: boolean;
  isStarred: boolean;
  isQueued: boolean;
  onSelect: () => void;
  onToggleStar: () => void;
}

export const FeedListItem: React.FC<FeedListItemProps> = ({
  item,
  authorProfiles,
  isSelected,
  isStarred,
  isQueued,
  onSelect,
  onToggleStar,
}) => {
  const p = item.current;
  const authorKey = p.logical_author || p.signer;
  const profile = authorProfiles[authorKey];

  return (
    <div
      className={`pub-card ${isSelected ? "is-selected" : ""} ${
        p.status === "withdrawn" ? "is-withdrawn" : ""
      }`}
      role="button"
      tabIndex={0}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect();
        }
      }}
    >
      <div className="pub-card-author-row">
        <div className="pub-card-author-left">
          <Identicon pubkey={authorKey} size={18} />
          {profile?.display_name && (
            <span className="author-display-name">{profile.display_name}</span>
          )}
          {profile?.name && <span className="pub-card-handle">@{profile.name}</span>}
          <code className="pub-card-key" title={authorKey}>
            {shortHex(authorKey, 5, 4)}
          </code>
        </div>

        <div className="pub-card-top-right">
          <span className="pub-card-date">{formatUnixTime(p.created_at)}</span>
          <button
            type="button"
            className={`card-star-btn ${isStarred ? "is-starred" : ""}`}
            title={isStarred ? "Unstar" : "Star locally"}
            aria-label={isStarred ? "Unstar publication" : "Star publication"}
            onClick={(e) => {
              e.stopPropagation();
              onToggleStar();
            }}
          >
            <Star size={14} fill={isStarred ? "currentColor" : "none"} />
          </button>
        </div>
      </div>

      <div className="pub-card-title">{p.title || p.publication}</div>

      {p.summary ? (
        <p className="pub-card-excerpt">{p.summary}</p>
      ) : p.content ? (
        <p className="pub-card-excerpt">
          {p.content.slice(0, 140).replace(/\s+/g, " ")}
        </p>
      ) : (
        <p className="pub-card-excerpt muted">Withdrawn revision (content: null)</p>
      )}

      <div className="pub-card-proto-row">
        <span className="rev-badge">
          r{p.revision}
          {item.is_raw_view ? " raw" : ""}
        </span>
        <code className="pub-slug-code" title={p.publication}>
          {p.publication}
        </code>
        {p.delegation_id && (
          <span className="status-pill is-ok" title={`Delegated via ${p.delegation_id}`}>
            delegated
          </span>
        )}
        {p.status === "withdrawn" && (
          <span className="status-pill is-warn">withdrawn</span>
        )}
        {isQueued && <span className="status-pill is-warn">queued</span>}
        {item.has_conflict && (
          <span className="conflict-tag" title="Revision conflict">
            <AlertTriangle size={11} /> conflict
          </span>
        )}
        {p.topics.slice(0, 3).map((t) => (
          <span key={t} className="topic-chip">
            #{t}
          </span>
        ))}
      </div>
    </div>
  );
};
