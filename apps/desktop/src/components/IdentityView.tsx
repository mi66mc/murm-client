import React, { useRef, useState } from "react";
import {
  Download,
  KeyRound,
  Package,
  Plus,
  ShieldCheck,
  Upload,
  User,
  Users,
} from "lucide-react";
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

type IdentitySubTab = "active" | "profiles" | "delegations" | "bundles";

export const IdentityView: React.FC<IdentityViewProps> = ({
  identity,
  authorProfiles,
  onRefresh,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<IdentitySubTab>(() =>
    identity.has_keystore ? "active" : "profiles"
  );
  const [newLabel, setNewLabel] = useState("");
  const [newPassphrase, setNewPassphrase] = useState("");
  const [creating, setCreating] = useState(false);
  const [importLabel, setImportLabel] = useState("");
  const [importSeed, setImportSeed] = useState("");
  const [importPassphrase, setImportPassphrase] = useState("");
  const [importing, setImporting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [bundleReport, setBundleReport] = useState<BundleImportSummary | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const newLabelInputRef = useRef<HTMLInputElement | null>(null);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setCreating(true);
    try {
      const fallbackLabel = `profile-${identity.profiles.length + 1}`;
      await api.generateIdentity(
        newLabel.trim() || fallbackLabel,
        newPassphrase || undefined
      );
      setNewLabel("");
      setNewPassphrase("");
      await onRefresh();
      setSubTab("active");
      onNotify("Created and activated new ML-DSA-65 profile.");
    } catch (err) {
      const msg = String(err);
      setFormError(msg);
      onNotify(msg, true);
    } finally {
      setCreating(false);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importSeed.trim()) {
      setFormError("Paste a 64-character hex private seed to import.");
      return;
    }
    setFormError(null);
    setImporting(true);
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
      setSubTab("active");
      onNotify("Imported and activated ML-DSA-65 profile.");
    } catch (err) {
      const msg = String(err);
      setFormError(msg);
      onNotify(msg, true);
    } finally {
      setImporting(false);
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

  const goCreateProfile = () => {
    setSubTab("profiles");
    setTimeout(() => newLabelInputRef.current?.focus(), 40);
  };

  return (
    <div className="single-pane">
      <div className="pane-header">
        <div>
          <h2>Identities</h2>
          <p className="muted-sm">
            Local ML-DSA-65 (FIPS 204) key custody (MIP-08), public profiles (MIP-11), delegations
            (MIP-10) &amp; offline <code>.murm</code> bundles (MIP-06)
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary btn-sm"
          onClick={goCreateProfile}
        >
          <Plus size={14} /> New / Import Profile
        </button>
      </div>

      <div className="subtabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "active"}
          className={`subtab-btn ${subTab === "active" ? "is-active" : ""}`}
          onClick={() => setSubTab("active")}
        >
          <User size={14} /> Active &amp; Profile
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "profiles"}
          className={`subtab-btn ${subTab === "profiles" ? "is-active" : ""}`}
          onClick={() => setSubTab("profiles")}
        >
          <Users size={14} /> All Profiles
          <span className="subtab-count">{identity.profiles.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "delegations"}
          className={`subtab-btn ${subTab === "delegations" ? "is-active" : ""}`}
          onClick={() => setSubTab("delegations")}
        >
          <ShieldCheck size={14} /> Delegations
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "bundles"}
          className={`subtab-btn ${subTab === "bundles" ? "is-active" : ""}`}
          onClick={() => setSubTab("bundles")}
        >
          <Package size={14} /> Offline .murm
        </button>
      </div>

      {subTab === "active" && (
        <>
          <ActiveProfileCard
            identity={identity}
            onRefresh={onRefresh}
            onGoCreateProfile={goCreateProfile}
            onNotify={onNotify}
          />
          <PublicProfileCard
            identity={identity}
            profile={identity.pubkey ? authorProfiles[identity.pubkey] ?? null : null}
            onRefresh={onRefresh}
            onNotify={onNotify}
          />
        </>
      )}

      {subTab === "profiles" && (
        <>
          {formError && <div className="banner banner-error">{formError}</div>}
          <div className="form-grid-2">
            <form className="card form-card" onSubmit={handleGenerate}>
              <h3>
                <Plus size={15} /> Create New Profile
              </h3>
              <label className="field">
                <span>Profile Label</span>
                <input
                  ref={newLabelInputRef}
                  type="text"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="e.g. personal, pen-name, work"
                />
              </label>
              <label className="field">
                <span>Encryption Passphrase (optional)</span>
                <input
                  type="password"
                  value={newPassphrase}
                  onChange={(e) => setNewPassphrase(e.target.value)}
                  placeholder="Leave blank for unencrypted local dev profile"
                />
              </label>
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={creating || importing}
              >
                <KeyRound size={14} />{" "}
                {creating ? "Generating key…" : "Create & Switch Profile"}
              </button>
            </form>

            <form className="card form-card" onSubmit={handleImport}>
              <h3>
                <Upload size={15} /> Import Existing Profile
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
                <span>Private ML-DSA-65 Seed (64 hex chars / 32 bytes)</span>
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
              <button
                type="submit"
                className="btn btn-secondary btn-sm"
                disabled={creating || importing}
              >
                <Upload size={14} /> {importing ? "Importing…" : "Import Profile"}
              </button>
            </form>
          </div>

          <ProfileListCard
            profiles={identity.profiles}
            onRefresh={onRefresh}
            onNotify={onNotify}
          />
        </>
      )}

      {subTab === "delegations" && (
        <DelegationCard
          identity={identity}
          onRefresh={onRefresh}
          onGoCreateProfile={goCreateProfile}
          onNotify={onNotify}
        />
      )}

      {subTab === "bundles" && (
        <div className="card">
          <h3>
            <Package size={16} /> Offline .murm Bundles (MIP-06)
          </h3>
          <p className="muted-sm">
            Export your locally verified events into a portable NDJSON{" "}
            <code>.murm</code> file for USB, Bluetooth, or sneaker-net transfer, or import
            and cryptographically verify events received offline.
          </p>
          <div className="form-actions mt-14">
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
            <div className="banner banner-info mt-14">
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
      )}
    </div>
  );
};
