import React, { useRef, useState } from "react";
import { Download, KeyRound, Plus, Upload } from "lucide-react";
import { api } from "../api";
import type { AuthorProfile, BundleImportSummary, IdentityStatus } from "../types";
import { ActiveProfileCard } from "./ActiveProfileCard";
import { DelegationCard } from "./DelegationCard";
import { ProfileListCard } from "./ProfileListCard";
import { PublicProfileCard } from "./PublicProfileCard";

interface IdentityViewProps {
  identity: IdentityStatus;
  authorProfiles: Record<string, AuthorProfile>;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const IdentityView: React.FC<IdentityViewProps> = ({
  identity,
  authorProfiles,
  onRefresh,
  onNotify,
}) => {
  const [newLabel, setNewLabel] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [importSeed, setImportSeed] = useState("");
  const [importPassphrase, setImportPassphrase] = useState("");
  const [bundleReport, setBundleReport] = useState<BundleImportSummary | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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
      await onRefresh();
      onNotify("Imported and activated Ed25519 profile.");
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

      <ActiveProfileCard
        identity={identity}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

      <PublicProfileCard
        identity={identity}
        profile={identity.pubkey ? authorProfiles[identity.pubkey] ?? null : null}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

      <DelegationCard
        identity={identity}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

      <ProfileListCard
        profiles={identity.profiles}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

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
              placeholder="e.g. personal, pen-name, work"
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
