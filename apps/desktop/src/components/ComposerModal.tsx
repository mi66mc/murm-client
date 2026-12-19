import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  BookOpen,
  Edit3,
  ExternalLink,
  Plus,
  Save,
  Send,
  SlidersHorizontal,
  Trash2,
  WifiOff,
  X,
} from "lucide-react";
import { isSafeHttpUrl } from "../api";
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

type ComposerMode = "write" | "preview" | "protocol";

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
  const nextRevision = (initial?.revision ?? 0) + 1;
  const [draftId] = useState<number | null>(initialDraft?.id ?? null);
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
  const [mode, setMode] = useState<ComposerMode>("write");
  const [savingDraft, setSavingDraft] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const initialTitle = initialDraft?.title ?? initial?.title ?? "";
  const initialSummary = initialDraft?.summary ?? initial?.summary ?? "";
  const initialSlug = initialDraft?.publication ?? initial?.publication ?? "";
  const initialContent = initialDraft?.content ?? initial?.content ?? "";
  const isDirty =
    title !== initialTitle ||
    summary !== initialSummary ||
    slug !== initialSlug ||
    content !== initialContent;

  const requestClose = useCallback(() => {
    if (submitting || savingDraft) return;
    if (isDirty && !window.confirm("Discard unsaved changes to this publication?")) {
      return;
    }
    onClose();
  }, [submitting, savingDraft, isDirty, onClose]);

  const wordCount = useMemo(() => {
    const trimmed = content.trim();
    return trimmed ? trimmed.split(/\s+/).length : 0;
  }, [content]);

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
      setError("Publication slug (header.publication) is required.");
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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        requestClose();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        if (!submitting && !savingDraft) {
          handleSaveDraftClick();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [requestClose, submitting, savingDraft, title, slug, summary, topicsRaw, language, content, references, powBits]);

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Compose publication"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) requestClose();
      }}
    >
      <div className="composer-sheet">
        <div className="composer-topbar">
          <div className="composer-topbar-left">
            <span className="composer-topbar-title">
              {isRevision
                ? `Revising ${initial?.publication}`
                : initialDraft
                  ? "Draft"
                  : "New Publication"}
            </span>
            <span className="rev-badge">kind: 1 · r{nextRevision}</span>
          </div>

          <div className="composer-mode-pills">
            <button
              type="button"
              className={mode === "write" ? "is-active" : ""}
              onClick={() => setMode("write")}
            >
              <Edit3 size={13} /> Write
            </button>
            <button
              type="button"
              className={mode === "preview" ? "is-active" : ""}
              onClick={() => setMode("preview")}
            >
              <BookOpen size={13} /> Preview
            </button>
            <button
              type="button"
              className={`mobile-proto-tab ${mode === "protocol" ? "is-active" : ""}`}
              onClick={() => setMode("protocol")}
            >
              <SlidersHorizontal size={13} /> Protocol
            </button>
          </div>

          <button
            type="button"
            className="btn btn-icon"
            onClick={requestClose}
            aria-label="Close"
            title="Close (Esc)"
          >
            <X size={18} />
          </button>
        </div>

        <div
          className={`composer-workspace ${
            mode === "protocol" ? "mobile-show-inspector" : "mobile-show-canvas"
          }`}
        >
          <div className="composer-canvas">
            <div className="composer-canvas-inner">
              {error && <div className="banner banner-error">{error}</div>}

              {mode === "preview" ? (
                <div className="composer-preview-pane">
                  <header className="article-header">
                    <h1>{title || slug || "Untitled publication"}</h1>
                    {summary && <p className="article-summary">{summary}</p>}
                  </header>
                  <SafeMarkdown
                    source={content}
                    references={references}
                    onSelectReference={(refId) => {
                      document
                        .getElementById(`preview-ref-${refId}`)
                        ?.scrollIntoView({ behavior: "smooth", block: "center" });
                    }}
                  />
                  {references.filter((r) => r.id.trim() || r.title.trim()).length > 0 && (
                    <section className="references-section">
                      <h3>
                        References (
                        {references.filter((r) => r.id.trim() || r.title.trim()).length})
                      </h3>
                      <ol className="ref-list">
                        {references
                          .filter((r) => r.id.trim() || r.title.trim())
                          .map((r, idx) => (
                            <li
                              key={`${r.id}-${idx}`}
                              id={`preview-ref-${r.id.trim()}`}
                              className="ref-card"
                            >
                              <div className="ref-head">
                                <code className="ref-id">[@{r.id.trim()}]</code>
                                <strong>{r.title.trim() || "(untitled reference)"}</strong>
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
                </div>
              ) : (
                <>
                  <input
                    type="text"
                    className="composer-title-input"
                    value={title}
                    onChange={(e) => handleTitleChange(e.target.value)}
                    placeholder="Article title…"
                    autoFocus
                  />
                  <input
                    type="text"
                    className="composer-summary-input"
                    value={summary}
                    onChange={(e) => setSummary(e.target.value)}
                    placeholder="Optional subtitle or short abstract (header.summary)…"
                  />
                  <textarea
                    className="composer-body-textarea"
                    value={content}
                    onChange={(e) => setContent(e.target.value)}
                    placeholder="Write in CommonMark…&#10;&#10;Supports GFM tables, fenced code blocks, math ($...$), and [@id] citations linked to header.references."
                  />
                </>
              )}
            </div>
          </div>

          <aside className="composer-inspector" aria-label="MIP-04 Protocol Header">
            <div className="inspector-section">
              <div className="inspector-heading">
                <span>MIP-04 Envelope</span>
                <code>kind: 1</code>
              </div>
              <div className="inspector-kv">
                <span>Target revision</span>
                <code>r{nextRevision} · published</code>
              </div>
              <div className="inspector-kv">
                <span>Signing key</span>
                <code>{canSign ? "unlocked" : "locked (draft only)"}</code>
              </div>
            </div>

            <div className="inspector-section">
              <div className="inspector-heading">
                <span>Header Fields</span>
              </div>
              <label className="field">
                <span>header.publication (stable slug)</span>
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
              <label className="field">
                <span>header.topics (comma-separated)</span>
                <input
                  type="text"
                  value={topicsRaw}
                  onChange={(e) => setTopicsRaw(e.target.value)}
                  placeholder="privacy, tor, notes"
                />
              </label>
              <div className="form-grid-2">
                <label className="field">
                  <span>header.language</span>
                  <input
                    type="text"
                    value={language}
                    onChange={(e) => setLanguage(e.target.value)}
                    placeholder="pt-BR / en"
                  />
                </label>
                <label className="field">
                  <span>header.pow (bits)</span>
                  <input
                    type="number"
                    min={0}
                    max={24}
                    value={powBits}
                    onChange={(e) => setPowBits(Number(e.target.value) || 0)}
                  />
                </label>
              </div>
            </div>

            <div className="inspector-section">
              <div className="inspector-heading">
                <span>header.references ({references.length})</span>
                <button
                  type="button"
                  className="btn-inline"
                  onClick={addReference}
                >
                  <Plus size={12} /> Add
                </button>
              </div>
              {references.length === 0 ? (
                <p className="muted-sm">
                  Add bibliographic entries to cite inline with <code>[@id]</code>.
                </p>
              ) : (
                references.map((r, idx) => (
                  <div key={idx} className="inspector-ref-card">
                    <div className="inspector-ref-top">
                      <input
                        type="text"
                        placeholder="id (e.g. rfc9505)"
                        value={r.id}
                        onChange={(e) => updateRef(idx, { id: e.target.value })}
                      />
                      <button
                        type="button"
                        className="btn btn-icon btn-danger-ghost"
                        onClick={() => removeRef(idx)}
                        aria-label="Remove reference"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                    <input
                      type="text"
                      placeholder="Reference title (required)"
                      value={r.title}
                      onChange={(e) => updateRef(idx, { title: e.target.value })}
                    />
                    <input
                      type="text"
                      placeholder="https://… (optional)"
                      value={r.url ?? ""}
                      onChange={(e) => updateRef(idx, { url: e.target.value })}
                    />
                  </div>
                ))
              )}
            </div>
          </aside>
        </div>

        <div className="composer-footer">
          <div className="composer-footer-left">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={submitting || savingDraft}
              onClick={handleSaveDraftClick}
              title="Save locally without signing (appears in My Posts → Drafts)"
            >
              <Save size={14} />
              <span>{savingDraft ? "Saving…" : "Save Draft"}</span>
            </button>
            <span className="word-counter">
              {wordCount} {wordCount === 1 ? "word" : "words"} · {content.length} chars
            </span>
          </div>

          <div className="composer-footer-right">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={submitting || savingDraft || !canSign}
              onClick={() => submitForm(true)}
              title="Sign with ML-DSA-65 and queue in local offline outbox"
            >
              <WifiOff size={14} />
              <span>Save Offline</span>
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={submitting || savingDraft || !canSign}
              onClick={() => submitForm(false)}
            >
              <Send size={14} />
              <span>{submitting ? "Signing…" : "Sign & Publish"}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
