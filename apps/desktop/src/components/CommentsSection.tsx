import React, { useCallback, useEffect, useState } from "react";
import { CornerDownRight, MessageSquare, RefreshCw, Send, Trash2, X } from "lucide-react";
import { api, formatUnixTime, shortHex } from "../api";
import { SafeMarkdown } from "../markdown";
import type { AuthorProfile, Comment } from "../types";
import { Identicon } from "./Identicon";

interface CommentsSectionProps {
  rootEventId: string;
  activePubkey: string | null;
  authorProfiles: Record<string, AuthorProfile>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const CommentsSection: React.FC<CommentsSectionProps> = ({
  rootEventId,
  activePubkey,
  authorProfiles,
  onNotify,
}) => {
  const [comments, setComments] = useState<Comment[]>([]);
  const [extraProfiles, setExtraProfiles] = useState<Record<string, AuthorProfile>>({});
  const [visibleCount, setVisibleCount] = useState(25);
  const [loading, setLoading] = useState(false);
  const [posting, setPosting] = useState(false);
  const [body, setBody] = useState("");
  const [replyTarget, setReplyTarget] = useState<Comment | null>(null);

  const hydrateCommenterProfiles = useCallback(async (list: Comment[]) => {
    const signers = Array.from(new Set(list.map((c) => c.logical_author)));
    if (signers.length === 0) return;
    try {
      const map = await api.getAuthorProfilesFor(signers);
      setExtraProfiles((prev) => ({ ...prev, ...map }));
    } catch {
      // ignore if unavailable
    }
  }, []);

  const loadLocal = useCallback(async () => {
    try {
      const list = await api.listComments(rootEventId, false);
      setComments(list);
      await hydrateCommenterProfiles(list);
    } catch {
      setComments([]);
    }
  }, [rootEventId, hydrateCommenterProfiles]);

  useEffect(() => {
    setReplyTarget(null);
    setBody("");
    setVisibleCount(25);
    loadLocal();
  }, [loadLocal]);

  const handleFetchFromRelays = async () => {
    setLoading(true);
    try {
      const res = await api.fetchCommentsFromRelays(rootEventId);
      setComments(res.comments);
      await hydrateCommenterProfiles(res.comments);
      if (res.errors.length > 0 && res.fetched === 0) {
        onNotify(`Comment fetch error: ${res.errors[0]}`, true);
      } else {
        onNotify(
          `Fetched ${res.fetched} comment(s) from relays (${res.newly_cached} new).`
        );
      }
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activePubkey) {
      onNotify("Unlock a signing profile in Identity before posting a comment.", true);
      return;
    }
    if (!body.trim()) return;
    setPosting(true);
    try {
      const res = await api.publishComment({
        reply_to: replyTarget ? replyTarget.event_id : rootEventId,
        root: rootEventId,
        content: body.trim(),
        offline_only: false,
      });
      setBody("");
      setReplyTarget(null);
      await loadLocal();
      onNotify(
        res.queued_offline
          ? `Signed comment r${res.revision} (queued offline).`
          : `Published comment r${res.revision}.`
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setPosting(false);
    }
  };

  const handleWithdraw = async (c: Comment) => {
    if (!window.confirm("Publish a withdrawn revision for this comment?")) return;
    try {
      await api.withdrawComment(c.comment, c.reply_to, c.root ?? rootEventId, false);
      await loadLocal();
      onNotify("Comment withdrawn.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const commentById = new Map(comments.map((c) => [c.event_id, c]));

  return (
    <section className="comments-section">
      <div className="pane-header compact">
        <h3>
          <MessageSquare size={16} /> Comments ({comments.length})
        </h3>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={loading}
          onClick={handleFetchFromRelays}
        >
          <RefreshCw size={13} className={loading ? "spin" : ""} />
          <span>{loading ? "Fetching…" : "Fetch Comments"}</span>
        </button>
      </div>

      <form className="comment-composer" onSubmit={handleSubmit}>
        {replyTarget && (
          <div className="reply-target-bar">
            <span>
              <CornerDownRight size={13} /> Replying to{" "}
              <code>{shortHex(replyTarget.logical_author, 6, 4)}</code> (
              <code>{shortHex(replyTarget.event_id, 6, 4)}</code>)
            </span>
            <button
              type="button"
              className="btn-inline"
              onClick={() => setReplyTarget(null)}
            >
              <X size={13} /> Cancel
            </button>
          </div>
        )}
        <textarea
          rows={3}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          placeholder={
            activePubkey
              ? "Write a signed MIP-11 kind:2 comment (CommonMark supported)…"
              : "Unlock a signing profile in Identity to post comments"
          }
          disabled={!activePubkey || posting}
        />
        <div className="form-actions">
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={!activePubkey || posting || !body.trim()}
          >
            <Send size={13} /> {posting ? "Signing…" : "Post Comment"}
          </button>
        </div>
      </form>

      {comments.length === 0 ? (
        <p className="muted-sm">
          No cached comments for this revision yet. Click <strong>Fetch Comments</strong>{" "}
          to query enabled relays for <code>kind: 2</code> replies.
        </p>
      ) : (
        <div className="comment-list">
          {comments.slice(0, visibleCount).map((c) => {
            const prof = extraProfiles[c.logical_author] ?? authorProfiles[c.logical_author];
            const isNested = c.reply_to !== rootEventId && commentById.has(c.reply_to);
            const isMine =
              activePubkey !== null &&
              (activePubkey === c.logical_author || activePubkey === c.signer);
            return (
              <div
                key={`${c.logical_author}:${c.comment}`}
                className={`comment-card ${isNested ? "is-nested" : ""}`}
              >
                <div className="comment-meta">
                  <div className="comment-author">
                    <Identicon pubkey={c.logical_author} size={20} />
                    {prof?.display_name && <strong>{prof.display_name}</strong>}
                    {prof?.name && <span className="muted-sm">@{prof.name}</span>}
                    <code title={c.logical_author}>
                      {shortHex(c.logical_author, 8, 6)}
                    </code>
                    <span>· {formatUnixTime(c.created_at)}</span>
                    {c.revision > 1 && <span className="rev-badge">r{c.revision}</span>}
                  </div>
                  <div className="comment-actions">
                    <button
                      type="button"
                      className="btn-inline"
                      onClick={() => setReplyTarget(c)}
                    >
                      <CornerDownRight size={12} /> Reply
                    </button>
                    {isMine && (
                      <button
                        type="button"
                        className="btn-inline danger-link"
                        onClick={() => handleWithdraw(c)}
                        title="Withdraw comment"
                      >
                        <Trash2 size={12} />
                      </button>
                    )}
                  </div>
                </div>
                <div className="comment-body">
                  <SafeMarkdown source={c.content ?? ""} references={[]} />
                </div>
              </div>
            );
          })}
          {comments.length > visibleCount && (
            <button
              type="button"
              className="btn btn-secondary btn-sm self-start"
              onClick={() => setVisibleCount((v) => v + 25)}
            >
              Show more comments ({visibleCount} / {comments.length})
            </button>
          )}
        </div>
      )}
    </section>
  );
};
