import React, { useState } from "react";
import { BookOpen, Edit3, Plus, Save, Send, Trash2, WifiOff, X } from "lucide-react";
import { SafeMarkdown } from "../markdown";
import type {
  LocalDraft,
  Publication,
  PublicationReference,
  PublishInput,
  SaveDraftInput,
} from "../types";

interface ComposerModalProps {
  initial?: Publication | null;
  initialDraft?: LocalDraft | null;
  canSign: boolean;
  defaultPowBits: number;
  submitting: boolean;
  onClose: () => void;
  onSaveDraft: (input: SaveDraftInput) => Promise<void>;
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
  initialDraft,
  canSign,
  defaultPowBits,
  submitting,
  onClose,
  onSaveDraft,
  onSubmit,
}) => {
  const isRevision = Boolean(initial);
  const [draftId, setDraftId] = useState<number | null>(initialDraft?.id ?? null);
  const [slug, setSlug] = useState(
    initialDraft?.publication ?? initial?.publication ?? ""
  );
  const [slugTouched, setSlugTouched] = useState(
    isRevision || Boolean(initialDraft?.publication)
  );
  const [title, setTitle] = useState(initialDraft?.title ?? initial?.title ?? "");
  const [summary, setSummary] = useState(
    initialDraft?.summary ?? initial?.summary ?? ""
  );
  const [topicsRaw, setTopicsRaw] = useState(
    (initialDraft?.topics ?? initial?.topics ?? []).join(", ")
  );
  const [language, setLanguage] = useState(
    initialDraft?.language ?? initial?.language ?? ""
  );
  const [content, setContent] = useState(
    initialDraft?.content ?? initial?.content ?? ""
  );
  const [references, setReferences] = useState<PublicationReference[]>(
    initialDraft?.references ?? initial?.references ?? []
  );
  const [powBits, setPowBits] = useState<number>(
    initialDraft?.pow_bits ?? defaultPowBits
  );
  const [previewMode, setPreviewMode] = useState(false);
  const [savingDraft, setSavingDraft] = useState(false);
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

  const updateRef = (idx: number, patch: Partial<PublicationReference>) => {
    setReferences((prev) =>
      prev.map((r, i) => (i === idx ? { ...r, ...patch } : r))
    );
  };

  const removeRef = (idx: number) => {
    setReferences((prev) => prev.filter((_, i) => i !== idx));
  };

  const parseTopicsAndRefs = () => {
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
    return { topics, cleanRefs };
  };

  const handleSaveDraftClick = async () => {
    setError(null);
    if (!slug.trim() && !title.trim() && !content.trim()) {
      setError("Add a title, slug, or content before saving a draft.");
      return;
    }
    const { topics, cleanRefs } = parseTopicsAndRefs();
    setSavingDraft(true);
    try {
      await onSaveDraft({
        id: draftId,
        publication: slug.trim() || slugify(title.trim()) || "untitled-draft",
        title: title.trim() || undefined,
        summary: summary.trim() || undefined,
        topics,
        language: language.trim() || undefined,
        references: cleanRefs,
        content,
        pow_bits: powBits,
      });
      setDraftId(draftId);
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSavingDraft(false);
    }
  };

  const submitForm = async (offlineOnly: boolean) => {
    setError(null);
    if (!canSign) {
      setError(
        "Active signing profile is locked or not configured. Save as Draft, or unlock your profile in Identities."
      );
      return;
    }
    const cleanSlug = slug.trim();
    if (!cleanSlug) {
      setError("Publication slug is required (e.g. my-first-article).");
      return;
    }
    if (!content.trim()) {
      setError("Markdown content cannot be empty.");
      return;
    }

    const { topics, cleanRefs } = parseTopicsAndRefs();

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
        draft_id: draftId ?? undefined,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Compose publication"
    >
      <div className="modal-sheet composer-sheet">
        <div className="modal-header">
          <div>
            <h2>
              {isRevision
                ? `Revise "${initial?.publication}" (next r${(initial?.revision ?? 0) + 1})`
                : initialDraft
                  ? `Edit Draft — ${initialDraft.title || initialDraft.publication}`
                  : "New Publication"}
            </h2>
            <p className="muted-sm">
              MIP-04 CommonMark · Save unsigned draft locally or sign with Ed25519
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
              <span>Title (header.title)</span>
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
            <span>Summary (header.summary, optional)</span>
            <input
              type="text"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="Short abstract shown in feed cards"
            />
          </label>

          <div className="form-grid-3">
            <label className="field">
              <span>Topics (header.topics, comma-separated)</span>
              <input
                type="text"
                value={topicsRaw}
                onChange={(e) => setTopicsRaw(e.target.value)}
                placeholder="privacy, tor, notes"
              />
            </label>
            <label className="field">
              <span>Language (header.language, BCP 47)</span>
              <input
                type="text"
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                placeholder="pt-BR or en"
              />
            </label>
            <label className="field">
              <span>Event PoW Bits (header.pow, 0 = off)</span>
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

        <div className="modal-footer composer-footer">
          <button
            type="button"
            className="btn btn-ghost"
            disabled={submitting || savingDraft}
            onClick={handleSaveDraftClick}
            title="Save locally without signing (appears in My Posts → Drafts)"
          >
            <Save size={16} />
            <span>{savingDraft ? "Saving…" : "Save Draft"}</span>
          </button>

          <div className="composer-footer-right">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={submitting || savingDraft || !canSign}
              onClick={() => submitForm(true)}
              title="Sign with Ed25519 and queue in local offline outbox"
            >
              <WifiOff size={16} />
              <span>Save Offline</span>
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={submitting || savingDraft || !canSign}
              onClick={() => submitForm(false)}
            >
              <Send size={16} />
              <span>{submitting ? "Signing & Publishing…" : "Sign & Publish"}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
