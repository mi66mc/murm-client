import React, { useEffect, useState } from "react";
import { Plus, Save, Trash2, User } from "lucide-react";
import { api } from "../api";
import type { AuthorProfile, IdentityStatus, ProfileLink } from "../types";

interface PublicProfileCardProps {
  identity: IdentityStatus;
  profile: AuthorProfile | null;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const PublicProfileCard: React.FC<PublicProfileCardProps> = ({
  identity,
  profile,
  onRefresh,
  onNotify,
}) => {
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [about, setAbout] = useState("");
  const [website, setWebsite] = useState("");
  const [links, setLinks] = useState<ProfileLink[]>([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setName(profile?.name ?? "");
    setDisplayName(profile?.display_name ?? "");
    setAbout(profile?.about ?? "");
    setWebsite(profile?.website ?? "");
    setLinks(profile?.links ?? []);
  }, [profile, identity.pubkey]);

  if (!identity.pubkey) return null;

  const handleSave = async (e: React.FormEvent, offlineOnly = false) => {
    e.preventDefault();
    if (!identity.unlocked) {
      onNotify("Unlock your active signing profile first.", true);
      return;
    }
    setSaving(true);
    try {
      const cleanLinks = links
        .map((l) => ({ label: l.label.trim(), url: l.url.trim() }))
        .filter((l) => l.label && l.url);
      const res = await api.publishProfile({
        name: name.trim() || undefined,
        display_name: displayName.trim() || undefined,
        about: about.trim() || undefined,
        website: website.trim() || undefined,
        links: cleanLinks,
        offline_only: offlineOnly,
      });
      await onRefresh();
      onNotify(
        res.queued_offline
          ? `Signed kind:0 profile r${res.revision} (queued offline).`
          : `Published kind:0 profile r${res.revision}.`
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setSaving(false);
    }
  };

  const handleWithdraw = async () => {
    if (!window.confirm("Withdraw your public kind:0 profile metadata?")) return;
    setSaving(true);
    try {
      const res = await api.withdrawProfile(false);
      await onRefresh();
      onNotify(`Published profile withdrawal r${res.revision}.`);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className="card form-card" onSubmit={(e) => handleSave(e, false)}>
      <div className="pane-header compact">
        <div>
          <h3>
            <User size={16} /> Public Author Profile (MIP-11 <code>kind: 0</code>)
          </h3>
          <p className="muted-sm">
            Self-asserted display metadata published under your signing key. Names are not
            globally unique — readers always verify your public key alongside your name.
          </p>
        </div>
        {profile && (
          <span className="status-pill is-ok">r{profile.revision} published</span>
        )}
      </div>

      <div className="form-grid-2">
        <label className="field">
          <span>Display Name (max 100 chars)</span>
          <input
            type="text"
            maxLength={100}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Ana Silva"
          />
        </label>
        <label className="field">
          <span>Short Handle / @name (max 64 chars)</span>
          <input
            type="text"
            maxLength={64}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="ana"
          />
        </label>
      </div>

      <label className="field">
        <span>About / Bio (max 1000 chars)</span>
        <textarea
          rows={2}
          maxLength={1000}
          value={about}
          onChange={(e) => setAbout(e.target.value)}
          placeholder="Independent researcher & writer."
        />
      </label>

      <label className="field">
        <span>Website URL (never auto-loaded)</span>
        <input
          type="url"
          maxLength={512}
          value={website}
          onChange={(e) => setWebsite(e.target.value)}
          placeholder="https://example.org"
        />
      </label>

      <div className="field">
        <div className="pane-header compact">
          <span>External Links ({links.length}/20)</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            disabled={links.length >= 20}
            onClick={() => setLinks((prev) => [...prev, { label: "", url: "" }])}
          >
            <Plus size={13} /> Add Link
          </button>
        </div>
        {links.map((link, idx) => (
          <div key={idx} className="inline-row">
            <input
              type="text"
              placeholder="Label"
              maxLength={64}
              value={link.label}
              onChange={(e) =>
                setLinks((prev) =>
                  prev.map((item, i) =>
                    i === idx ? { ...item, label: e.target.value } : item
                  )
                )
              }
            />
            <input
              type="url"
              placeholder="https://..."
              maxLength={512}
              value={link.url}
              onChange={(e) =>
                setLinks((prev) =>
                  prev.map((item, i) =>
                    i === idx ? { ...item, url: e.target.value } : item
                  )
                )
              }
            />
            <button
              type="button"
              className="btn btn-icon btn-danger-ghost"
              onClick={() => setLinks((prev) => prev.filter((_, i) => i !== idx))}
              title="Remove link"
            >
              <Trash2 size={14} />
            </button>
          </div>
        ))}
      </div>

      <div className="form-actions">
        <button
          type="submit"
          className="btn btn-primary"
          disabled={saving || !identity.unlocked}
        >
          <Save size={15} /> {saving ? "Publishing…" : "Publish Profile"}
        </button>
        {profile && (
          <button
            type="button"
            className="btn btn-danger-ghost"
            disabled={saving || !identity.unlocked}
            onClick={handleWithdraw}
          >
            <Trash2 size={15} /> Withdraw Profile
          </button>
        )}
      </div>
    </form>
  );
};
