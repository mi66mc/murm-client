import React, { useEffect, useRef, useState } from "react";
import {
  Check,
  Copy,
  Download,
  Edit2,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  Trash2,
  Unlock,
  Upload,
  Users,
} from "lucide-react";
import { api, shortHex } from "../api";
import type { BundleImportSummary, IdentityStatus, ProfileStatus } from "../types";

interface IdentityViewProps {
  identity: IdentityStatus;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const IdentityView: React.FC<IdentityViewProps> = ({
  identity,
  onRefresh,
  onNotify,
}) => {
  const [newLabel, setNewLabel] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [importSeed, setImportSeed] = useState("");
  const [importPassphrase, setImportPassphrase] = useState("");
  const [unlockPass, setUnlockPass] = useState("");

  const [revealedSeed, setRevealedSeed] = useState<string | null>(null);
  const [copiedPub, setCopiedPub] = useState(false);
  const [copiedSeed, setCopiedSeed] = useState(false);

  const [renamingPubkey, setRenamingPubkey] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");

  const [bundleReport, setBundleReport] = useState<BundleImportSummary | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Hide any revealed private seed whenever the active profile changes.
  useEffect(() => {
    setRevealedSeed(null);
    setUnlockPass("");
  }, [identity.pubkey]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const fallbackLabel = `profile-${identity.profiles.length + 1}`;
      await api.generateIdentity(
        newLabel.trim() || fallbackLabel,
        newPassphrase || undefined
      );
      setNewLabel("");
      setNewPassphrase("");
      setRevealedSeed(null);
      await onRefresh();
      onNotify("Created and activated new Ed25519 profile.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importSeed.trim()) return;
    try {
      await api.importIdentity(
        importSeed.trim(),
        importLabel.trim() || `imported-${identity.profiles.length + 1}`,
        importPassphrase || undefined
      );
      setImportSeed("");
      setImportLabel("");
      setImportPassphrase("");
      setRevealedSeed(null);
      await onRefresh();
      onNotify("Imported and activated Ed25519 profile.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleSwitch = async (pubkey: string) => {
    try {
      await api.switchProfile(pubkey);
      await onRefresh();
      onNotify("Switched active signing profile.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identity.pubkey) return;
    try {
      await api.unlockIdentity(unlockPass, identity.pubkey);
      setUnlockPass("");
      await onRefresh();
      onNotify("Profile unlocked.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleLock = async (pubkey?: string) => {
    try {
      await api.lockIdentity(pubkey);
      setRevealedSeed(null);
      await onRefresh();
      onNotify("Profile locked in memory.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleStartRename = (p: ProfileStatus) => {
    setRenamingPubkey(p.pubkey);
    setRenameDraft(p.label);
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
        `Delete profile "${p.label}" (${shortHex(p.pubkey, 8, 6)}) from this device? Make sure you backed up its Private Ed25519 Seed first — this cannot be undone.`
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

  const handleRevealSeed = async () => {
    if (revealedSeed) {
      setRevealedSeed(null);
      return;
    }
    try {
      const seed = await api.exportIdentitySeed(identity.pubkey ?? undefined);
      setRevealedSeed(seed);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleExportBundle = async () => {
    try {
      const ndjson = await api.exportBundleString();
      const blob = new Blob([ndjson], {
        type: "application/x-murm-bundle+ndjson",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `murm-export-${Date.now()}.murm`;
      a.click();
      URL.revokeObjectURL(url);
      onNotify("Exported verified events to .murm bundle.");
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleImportBundleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const summary = await api.importBundleString(text);
      setBundleReport(summary);
      await onRefresh();
      onNotify(`Imported ${summary.imported_new} new verified events from .murm bundle.`);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      e.target.value = "";
    }
  };

  return (
    <div className="single-pane">
      <div className="pane-header">
        <div>
          <h2>Identities &amp; Offline Bundles</h2>
          <p className="muted-sm">
            Manage multiple Ed25519 signing profiles locally (MIP-08) and exchange{" "}
            <code>.murm</code> bundles offline (MIP-06)
          </p>
        </div>
      </div>

      {/* Active Profile Details with Explicit Public vs Private Key Distinction */}
      <div className="card">
        <div className="pane-header compact">
          <h3>
            <KeyRound size={17} /> Active Signing Profile
            {identity.label && (
              <span className="mono-chip">{identity.label}</span>
            )}
          </h3>
          <span
            className={`status-pill ${
              identity.unlocked ? "is-ok" : identity.has_keystore ? "is-warn" : ""
            }`}
          >
            {identity.unlocked
              ? "Unlocked"
              : identity.has_keystore
                ? "Locked"
                : "Not configured"}
          </span>
        </div>

        {identity.pubkey ? (
          <div className="identity-box">
            <div className="muted-sm">
              Storage:{" "}
              <strong>
                {identity.encrypted
                  ? "Encrypted on disk (Argon2id + XChaCha20-Poly1305)"
                  : "Unencrypted local dev keystore"}
              </strong>
            </div>

            {/* PUBLIC KEY BOX */}
            <div className="key-section key-section-public">
              <div className="key-section-head">
                <span className="key-badge is-public">
                  <Globe size={13} /> PUBLIC KEY (Signer ID)
                </span>
                <span className="key-hint">
                  Safe to share — identifies your publications on relays
                </span>
              </div>
              <div className="pubkey-row">
                <code>{identity.pubkey}</code>
                <button
                  type="button"
                  className="btn btn-sm btn-secondary"
                  onClick={() => {
                    navigator.clipboard?.writeText(identity.pubkey!);
                    setCopiedPub(true);
                    setTimeout(() => setCopiedPub(false), 1500);
                  }}
                >
                  {copiedPub ? <Check size={14} /> : <Copy size={14} />}
                  <span>{copiedPub ? "Copied" : "Copy Public Key"}</span>
                </button>
              </div>
            </div>

            {/* PRIVATE KEY / SEED BOX */}
            <div className="key-section key-section-private">
              <div className="key-section-head">
                <span className="key-badge is-private">
                  <ShieldAlert size={13} /> PRIVATE KEY (Ed25519 Secret Seed)
                </span>
                <span className="key-hint">
                  Keep strictly secret &amp; offline — grants full signing control
                </span>
              </div>

              {identity.unlocked ? (
                <>
                  <div className="form-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-ghost"
                      onClick={handleRevealSeed}
                    >
                      {revealedSeed ? <EyeOff size={14} /> : <Eye size={14} />}
                      <span>
                        {revealedSeed
                          ? "Hide Private Key"
                          : "Reveal Private Key (Backup Seed)"}
                      </span>
                    </button>
                    {identity.encrypted && (
                      <button
                        type="button"
                        className="btn btn-sm btn-secondary"
                        onClick={() => handleLock(identity.pubkey ?? undefined)}
                      >
                        <Lock size={14} /> Lock Profile
                      </button>
                    )}
                  </div>

                  {revealedSeed && (
                    <div className="private-seed-reveal">
                      <p className="muted-sm">
                        Anyone with this 64-character hex seed can publish, revise, or
                        withdraw articles as <strong>{identity.label}</strong>. Never
                        share or screenshot it for real identities.
                      </p>
                      <div className="pubkey-row is-secret">
                        <code>{revealedSeed}</code>
                        <button
                          type="button"
                          className="btn btn-sm btn-secondary"
                          onClick={() => {
                            navigator.clipboard?.writeText(revealedSeed);
                            setCopiedSeed(true);
                            setTimeout(() => setCopiedSeed(false), 1500);
                          }}
                        >
                          {copiedSeed ? <Check size={14} /> : <Copy size={14} />}
                          <span>{copiedSeed ? "Copied" : "Copy Private Key"}</span>
                        </button>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <form className="inline-form" onSubmit={handleUnlock}>
                  <input
                    type="password"
                    required
                    placeholder="Enter passphrase to unlock this profile's private key…"
                    value={unlockPass}
                    onChange={(e) => setUnlockPass(e.target.value)}
                  />
                  <button type="submit" className="btn btn-primary">
                    <Unlock size={15} /> Unlock
                  </button>
                </form>
              )}
            </div>
          </div>
        ) : (
          <p className="muted-sm">
            No signing profile configured yet. Create a new Ed25519 profile below or
            import an existing private seed.
          </p>
        )}
      </div>

      {/* Multi-Profile Switcher List */}
      {identity.profiles.length > 0 && (
        <div className="card">
          <h3>
            <Users size={17} /> Saved Profiles ({identity.profiles.length})
          </h3>
          <div className="stack-list">
            {identity.profiles.map((p) => (
              <div
                key={p.pubkey}
                className={`profile-row ${p.is_active ? "is-active" : ""}`}
              >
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
                      {p.is_active && (
                        <span className="status-pill is-ok">Active</span>
                      )}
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
                        <span
                          className={`status-pill ${p.unlocked ? "is-ok" : "is-warn"}`}
                        >
                          {p.unlocked ? "Unlocked" : "Locked"}
                        </span>
                      )}
                    </div>
                  )}
                  <code className="relay-url" title={p.pubkey}>
                    Public Key: {shortHex(p.pubkey, 14, 10)}
                  </code>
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
                    onClick={() => handleStartRename(p)}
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
      )}

      {/* Add / Import Additional Profiles */}
      <div className="form-grid-2">
        <form className="card form-card" onSubmit={handleGenerate}>
          <h3>
            <Plus size={16} /> Create New Profile
          </h3>
          <label className="field">
            <span>Profile Label</span>
            <input
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder={`e.g. personal, pen-name, work`}
            />
          </label>
          <label className="field">
            <span>Encryption Passphrase (recommended)</span>
            <input
              type="password"
              value={newPassphrase}
              onChange={(e) => setNewPassphrase(e.target.value)}
              placeholder="Leave blank for unencrypted local dev profile"
            />
          </label>
          <button type="submit" className="btn btn-primary">
            <KeyRound size={15} /> Create &amp; Switch Profile
          </button>
        </form>

        <form className="card form-card" onSubmit={handleImport}>
          <h3>
            <Upload size={16} /> Import Existing Profile
          </h3>
          <label className="field">
            <span>Profile Label</span>
            <input
              type="text"
              value={importLabel}
              onChange={(e) => setImportLabel(e.target.value)}
              placeholder="e.g. backup-identity"
            />
          </label>
          <label className="field">
            <span>Private Ed25519 Seed (64 hex chars)</span>
            <input
              type="password"
              value={importSeed}
              onChange={(e) => setImportSeed(e.target.value)}
              placeholder="64 lowercase hex characters"
            />
          </label>
          <label className="field">
            <span>Encryption Passphrase (optional)</span>
            <input
              type="password"
              value={importPassphrase}
              onChange={(e) => setImportPassphrase(e.target.value)}
              placeholder="Encrypt stored private key on disk"
            />
          </label>
          <button type="submit" className="btn btn-secondary">
            <Upload size={15} /> Import Profile
          </button>
        </form>
      </div>

      {/* Offline Bundles */}
      <div className="card">
        <h3>Offline .murm Bundles (MIP-06)</h3>
        <p className="muted-sm">
          Export your locally verified events into a portable NDJSON{" "}
          <code>.murm</code> file for USB, Bluetooth, or sneaker-net transfer, or import
          and cryptographically verify events received offline.
        </p>
        <div className="form-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={handleExportBundle}
          >
            <Download size={15} /> Export .murm Bundle
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload size={15} /> Import .murm Bundle
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".murm,.ndjson,.jsonl,text/plain"
            style={{ display: "none" }}
            onChange={handleImportBundleFile}
          />
        </div>

        {bundleReport && (
          <div className="banner banner-info" style={{ marginTop: 12 }}>
            <div>
              <strong>
                Imported {bundleReport.imported_new} new events (
                {bundleReport.valid_count} valid, {bundleReport.duplicate_count}{" "}
                duplicates, {bundleReport.error_count} rejected lines)
              </strong>
              {bundleReport.errors.length > 0 && (
                <ul className="compact-list">
                  {bundleReport.errors.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
