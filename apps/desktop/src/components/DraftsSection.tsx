import React from "react";
import { Edit3, FileEdit, Trash2 } from "lucide-react";
import { formatUnixTime } from "../api";
import type { LocalDraft } from "../types";

interface DraftsSectionProps {
  drafts: LocalDraft[];
  onEditDraft: (draft: LocalDraft) => void;
  onDeleteDraft: (id: number) => void;
}

export const DraftsSection: React.FC<DraftsSectionProps> = ({
  drafts,
  onEditDraft,
  onDeleteDraft,
}) => {
  if (drafts.length === 0) return null;

  return (
    <div className="drafts-section">
      <div className="sublist-label">
        <FileEdit size={13} /> Unsigned Drafts ({drafts.length})
      </div>
      {drafts.map((d) => (
        <div key={d.id ?? d.publication} className="draft-card">
          <div className="draft-card-main">
            <strong>{d.title || d.publication || "(untitled draft)"}</strong>
            <span className="muted-sm">
              <code>{d.publication}</code> · edited {formatUnixTime(d.updated_at)}
            </span>
          </div>
          <div className="draft-card-actions">
            <button
              type="button"
              className="btn btn-sm btn-secondary"
              onClick={() => onEditDraft(d)}
            >
              <Edit3 size={13} /> Continue
            </button>
            {d.id !== null && (
              <button
                type="button"
                className="btn btn-icon btn-danger-ghost"
                onClick={() => onDeleteDraft(d.id!)}
                title="Delete draft"
              >
                <Trash2 size={14} />
              </button>
            )}
          </div>
        </div>
      ))}
    </div>
  );
};
