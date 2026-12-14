import React from "react";
import { AlertTriangle, Star } from "lucide-react";
import { formatUnixTime, shortHex } from "../api";
import type { QueryResultItem } from "../types";

interface FeedListItemProps {
  item: QueryResultItem;
  isSelected: boolean;
  isStarred: boolean;
  isQueued: boolean;
  onSelect: () => void;
  onToggleStar: () => void;
}

export const FeedListItem: React.FC<FeedListItemProps> = ({
  item,
  isSelected,
  isStarred,
  isQueued,
  onSelect,
  onToggleStar,
}) => {
  const p = item.current;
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
      <div className="pub-card-top">
        <span className="pub-card-title">{p.title || p.publication}</span>
        <div className="pub-card-top-right">
          <span className="rev-badge">
            r{p.revision}
            {item.is_raw_view ? " raw" : ""}
          </span>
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
            <Star size={15} fill={isStarred ? "currentColor" : "none"} />
          </button>
        </div>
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
        {p.status === "withdrawn" && (
          <span className="status-pill is-warn">withdrawn</span>
        )}
        {isQueued && <span className="status-pill is-warn">queued</span>}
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
    </div>
  );
};
