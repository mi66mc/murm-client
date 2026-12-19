import React, { useEffect, useState } from "react";
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Lock,
  ShieldAlert,
  Unlock,
} from "lucide-react";
import { api } from "../api";
import type { IdentityStatus } from "../types";
import { Identicon } from "./Identicon";

interface ActiveProfileCardProps {
  identity: IdentityStatus;
  onRefresh: () => Promise<void>;
  onGoCreateProfile?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export const ActiveProfileCard: React.FC<ActiveProfileCardProps> = ({
  identity,
  onRefresh,
  onGoCreateProfile,
  onNotify,
}) => {
  const [unlockPass, setUnlockPass] = useState("");
  const [revealedSeed, setRevealedSeed] = useState<string | null>(null);
  const [copiedPub, setCopiedPub] = useState(false);
  const [copiedSeed, setCopiedSeed] = useState(false);

  useEffect(() => {
    setRevealedSeed(null);
    setUnlockPass("");
  }, [identity.pubkey]);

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

  const handleLock = async () => {
    try {
      await api.lockIdentity(identity.pubkey ?? undefined);
      setRevealedSeed(null);
      await onRefresh();
      onNotify("Profile locked in memory.");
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

  return (
    <div className="card">
      <div className="pane-header compact">
        <h3>
          {identity.pubkey ? (
            <Identicon pubkey={identity.pubkey} size={26} />
          ) : (
            <KeyRound size={17} />
          )}{" "}
          Active Signing Profile
          {identity.label && <span className="mono-chip">{identity.label}</span>}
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

          <div className="key-section key-section-public">
            <div className="key-section-head">
              <span className="key-badge is-public">
                <Globe size={13} /> SIGNER FINGERPRINT (ML-DSA-65 ID)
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

          <div className="key-section key-section-private">
            <div className="key-section-head">
              <span className="key-badge is-private">
                <ShieldAlert size={13} /> PRIVATE SEED (ML-DSA-65 Secret Seed)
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
                      onClick={handleLock}
                    >
                      <Lock size={14} /> Lock Profile
                    </button>
                  )}
                </div>

                {revealedSeed && (
                  <div className="private-seed-reveal">
                    <p className="muted-sm">
                      Anyone with this 64-character hex seed can publish, revise, or
                      withdraw articles as <strong>{identity.label}</strong>. Never share
                      or screenshot it for real identities.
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
        <div className="empty-state">
          <KeyRound size={28} />
          <h3>No signing profile configured</h3>
          <p>
            Create a new local ML-DSA-65 (FIPS 204) signing profile or import an existing 64-char hex
            private seed to publish articles, comments, and profile metadata.
          </p>
          {onGoCreateProfile && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={onGoCreateProfile}
            >
              Create or Import Profile
            </button>
          )}
        </div>
      )}
    </div>
  );
};
