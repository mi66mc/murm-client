import React, { useState } from "react";
import { BookOpen, Edit3, Plus, Send, Trash2, WifiOff, X } from "lucide-react";
import { SafeMarkdown } from "../markdown";
import type { Publication, PublicationReference, PublishInput } from "../types";

interface ComposerModalProps {
  initial?: Publication | null;
  defaultPowBits: number;
  submitting: boolean;
  onClose: () => void;
  onSubmit: (input: PublishInput) => Promise<void>;
}

function slugify(title: string): string {
  return title
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9._~-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

export const ComposerModal: React.FC<ComposerModalProps> = ({
  initial,
  defaultPowBits,
  submitting,
  onClose,
  onSubmit,
}) => {
  const isRevision = Boolean(initial);
  const [slug, setSlug] = useState(initial?.publication ?? "");
  const [slugTouched, setSlugTouched] = useState(isRevision);
  const [title, setTitle] = useState(initial?.title ?? "");
  const [summary, setSummary] = useState(initial?.summary ?? "");
  const [topicsRaw, setTopicsRaw] = useState((initial?.topics ?? []).join(", "));
  const [language, setLanguage] = useState(initial?.language ?? "");
  const [content, setContent] = useState(initial?.content ?? "");
  const [references, setReferences] = useState<PublicationReference[]>(
    initial?.references ?? []
  );
  const [powBits, setPowBits] = useState<number>(defaultPowBits);
  const [previewMode, setPreviewMode] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleTitleChange = (val: string) => {
    setTitle(val);
    if (!slugTouched) {
      setSlug(slugify(val));
    }
  };

  const addReference = () => {
    setReferences((prev) => [
      ...prev,
      { id: `ref${prev.length + 1}`, title: "", url: "", published: "" },
    ]);
  };

  const updateRef = (
    idx: number,
    patch: Partial<PublicationReference>
  ) => {
    setReferences((prev) =>
      prev.map((r, i) => (i === idx ? { ...r, ...patch } : r))
    );
  };

  const removeRef = (idx: number) => {
    setReferences((prev) => prev.filter((_, i) => i !== idx));
  };

  const submitForm = async (offlineOnly: boolean) => {
    setError(null);
    const cleanSlug = slug.trim();
    if (!cleanSlug) {
      setError("Publication slug is required (e.g. my-first-article).");
      return;
    }
    if (!content.trim()) {
      setError("Markdown content cannot be empty.");
      return;
    }

    const topics = topicsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const cleanRefs: PublicationReference[] = references
      .filter((r) => r.id.trim() || r.title.trim())
      .map((r) => ({
        id: r.id.trim(),
        title: r.title.trim(),
        published: r.published?.trim() || undefined,
        url: r.url?.trim() || undefined,
        note: r.note?.trim() || undefined,
      }));

    try {
      await onSubmit({
        publication: cleanSlug,
        title: title.trim() || undefined,
        summary: summary.trim() || undefined,
        topics,
        language: language.trim() || undefined,
        references: cleanRefs,
        content,
        pow_bits: powBits > 0 ? powBits : undefined,
        offline_only: offlineOnly,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Compose publication">
      <div className="modal-sheet composer-sheet">
        <div className="modal-header">
          <div>
            <h2>
              {isRevision
                ? `Revise "${initial?.publication}" (next r${(initial?.revision ?? 0) + 1})`
                : "New Publication"}
            </h2>
            <p className="muted-sm">
              MIP-04 CommonMark · Signed locally with Ed25519
            </p>
          </div>
          <div className="modal-header-actions">
            <button
              type="button"
              className={`btn btn-ghost ${previewMode ? "is-active" : ""}`}
              onClick={() => setPreviewMode((v) => !v)}
            >
              {previewMode ? <Edit3 size={16} /> : <BookOpen size={16} />}
              <span>{previewMode ? "Edit" : "Preview"}</span>
            </button>
            <button
              type="button"
              className="btn btn-icon"
              onClick={onClose}
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
        </div>

        <div className="modal-body">
          {error && <div className="banner banner-error">{error}</div>}

          <div className="form-grid-2">
            <label className="field">
              <span>Title</span>
              <input
                type="text"
                value={title}
                onChange={(e) => handleTitleChange(e.target.value)}
                placeholder="Network blocking overview"
              />
            </label>
            <label className="field">
              <span>Stable Slug (header.publication)</span>
              <input
                type="text"
                value={slug}
                disabled={isRevision}
                onChange={(e) => {
                  setSlugTouched(true);
                  setSlug(e.target.value);
                }}
                placeholder="network-blocking-overview"
              />
            </label>
          </div>

          <label className="field">
            <span>Summary (optional)</span>
            <input
              type="text"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Short abstract shown in feed cards"
            />
          </label>

          <div className="form-grid-3">
            <label className="field">
              <span>Topics (comma-separated)</span>
              <input
                type="text"
                value={topicsRaw}
                onChange={(e) => setTopicsRaw(e.target.value)}
                placeholder="privacy, tor, notes"
              />
            </label>
            <label className="field">
              <span>Language (BCP 47)</span>
              <input
                type="text"
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                placeholder="pt-BR or en"
              />
            </label>
            <label className="field">
              <span>Event PoW Bits (0 = off)</span>
              <input
                type="number"
                min={0}
                max={24}
                value={powBits}
                onChange={(e) => setPowBits(Number(e.target.value) || 0)}
              />
            </label>
          </div>

          {previewMode ? (
            <div className="composer-preview">
              <SafeMarkdown source={content} references={references} />
            </div>
          ) : (
            <label className="field">
              <span>Content (CommonMark + GFM tables + [@id] citations)</span>
              <textarea
                className="md-editor-area"
                rows={12}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Write your article in CommonMark...&#10;&#10;Cite entries in header.references using [@ref1]."
              />
            </label>
          )}

          <div className="refs-editor">
            <div className="refs-editor-head">
              <strong>Structured References (header.references)</strong>
              <button
                type="button"
                className="btn btn-sm"
                onClick={addReference}
              >
                <Plus size={14} /> Add reference
              </button>
            </div>
            {references.map((r, idx) => (
              <div key={idx} className="ref-edit-row">
                <input
                  type="text"
                  placeholder="id (e.g. rfc9505)"
                  value={r.id}
                  onChange={(e) => updateRef(idx, { id: e.target.value })}
                />
                <input
                  type="text"
                  placeholder="Title (required)"
                  value={r.title}
                  onChange={(e) => updateRef(idx, { title: e.target.value })}
                />
                <input
                  type="text"
                  placeholder="https://... (optional)"
                  value={r.url ?? ""}
                  onChange={(e) => updateRef(idx, { url: e.target.value })}
                />
                <button
                  type="button"
                  className="btn btn-icon btn-danger-ghost"
                  onClick={() => removeRef(idx)}
                  aria-label="Remove reference"
                >
                  <Trash2 size={15} />
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={submitting}
            onClick={() => submitForm(true)}
          >
            <WifiOff size={16} />
            <span>Save Offline</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={submitting}
            onClick={() => submitForm(false)}
          >
            <Send size={16} />
            <span>{submitting ? "Signing & Publishing…" : "Sign & Publish"}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
