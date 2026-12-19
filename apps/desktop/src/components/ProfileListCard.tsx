import React, { useState } from "react";
import { Edit2, Lock, Trash2, Users } from "lucide-react";
import { api, shortHex } from "../api";
import type { ProfileStatus } from "../types";
import { Identicon } from "./Identicon";

interface ProfileListCardProps {
  profiles: ProfileStatus[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const ProfileListCard: React.FC<ProfileListCardProps> = ({
  profiles,
  onRefresh,
  onNotify,
}) => {
  const [renamingPubkey, setRenamingPubkey] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");

  if (profiles.length === 0) return null;

  const handleSwitch = async (pubkey: string) => {
    try {
      await api.switchProfile(pubkey);
      await onRefresh();
      onNotify("Switched active signing profile.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleCommitRename = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renamingPubkey || !renameDraft.trim()) return;
    try {
      await api.renameProfile(renamingPubkey, renameDraft.trim());
      setRenamingPubkey(null);
      setRenameDraft("");
      await onRefresh();
      onNotify("Profile renamed.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleDelete = async (p: ProfileStatus) => {
    if (
      !window.confirm(
        `Delete profile "${p.label}" (${shortHex(p.pubkey, 8, 6)}) from this device? Make sure you backed up its Private ML-DSA-65 Seed first — this cannot be undone.`
      )
    ) {
      return;
    }
    try {
      await api.deleteProfile(p.pubkey);
      await onRefresh();
      onNotify(`Deleted profile "${p.label}".`);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  return (
    <div className="card">
      <h3>
        <Users size={17} /> Saved Profiles ({profiles.length})
      </h3>
      <div className="stack-list">
        {profiles.map((p) => (
          <div
            key={p.pubkey}
            className={`profile-row ${p.is_active ? "is-active" : ""}`}
          >
            <div className="profile-row-left">
              <Identicon pubkey={p.pubkey} size={28} />
              <div className="profile-row-main">
                {renamingPubkey === p.pubkey ? (
                  <form className="inline-form compact" onSubmit={handleCommitRename}>
                    <input
                      type="text"
                      value={renameDraft}
                      onChange={(e) => setRenameDraft(e.target.value)}
                      autoFocus
                    />
                    <button type="submit" className="btn btn-sm btn-primary">
                      Save
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => setRenamingPubkey(null)}
                    >
                      Cancel
                    </button>
                  </form>
                ) : (
                  <div className="relay-title-row">
                    <strong>{p.label}</strong>
                    {p.is_active && <span className="status-pill is-ok">Active</span>}
                    <span className="transport-badge">
                      {p.encrypted ? (
                        <>
                          <Lock size={11} /> Encrypted
                        </>
                      ) : (
                        "Plain"
                      )}
                    </span>
                    {p.encrypted && (
                      <span className={`status-pill ${p.unlocked ? "is-ok" : "is-warn"}`}>
                        {p.unlocked ? "Unlocked" : "Locked"}
                      </span>
                    )}
                  </div>
                )}
                <code className="relay-url" title={p.pubkey}>
                  Public Key: {shortHex(p.pubkey, 14, 10)}
                </code>
              </div>
            </div>

            <div className="relay-card-actions">
              {!p.is_active && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => handleSwitch(p.pubkey)}
                >
                  Use Profile
                </button>
              )}
              <button
                type="button"
                className="btn btn-icon"
                title="Rename profile"
                onClick={() => {
                  setRenamingPubkey(p.pubkey);
                  setRenameDraft(p.label);
                }}
              >
                <Edit2 size={15} />
              </button>
              <button
                type="button"
                className="btn btn-icon btn-danger-ghost"
                title="Delete profile from this device"
                onClick={() => handleDelete(p)}
              >
                <Trash2 size={15} />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
