import React, { useCallback, useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck, UserPlus, Ban } from "lucide-react";
import { api, formatUnixTime, shortHex } from "../api";
import type { DelegationsOverview, IdentityStatus } from "../types";

interface DelegationCardProps {
  identity: IdentityStatus;
  onRefresh: () => Promise<void>;
  onGoCreateProfile?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const DELEGATABLE_KINDS = [
  { kind: 0, label: "kind 0 (profile)" },
  { kind: 1, label: "kind 1 (publication)" },
  { kind: 2, label: "kind 2 (comment)" },
  { kind: 5, label: "kind 5 (relay list)" },
];

export const DelegationCard: React.FC<DelegationCardProps> = ({
  identity,
  onRefresh,
  onGoCreateProfile,
  onNotify,
}) => {
  const [overview, setOverview] = useState<DelegationsOverview | null>(null);
  const [delegatePubkey, setDelegatePubkey] = useState("");
  const [allowedKinds, setAllowedKinds] = useState<number[]>([0, 1, 2, 5]);
  const [canWithdraw, setCanWithdraw] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadState = useCallback(async () => {
    if (!identity.pubkey) {
      setOverview(null);
      return;
    }
    try {
      const data = await api.listDelegationsState();
      setOverview(data);
    } catch {
      setOverview(null);
    }
  }, [identity.pubkey]);

  useEffect(() => {
    loadState();
  }, [loadState]);

  if (!identity.pubkey) {
    return (
      <div className="card empty-state">
        <ShieldCheck size={28} />
        <h3>No active signing profile</h3>
        <p>
          Create or unlock a master ML-DSA-65 profile first to issue MIP-10 device
          delegations (<code>kind: 6</code>) or revocations (<code>kind: 7</code>).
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
    );
  }

  const toggleKind = (k: number) => {
    setAllowedKinds((prev) =>
      prev.includes(k) ? prev.filter((x) => x !== k) : [...prev, k].sort((a, b) => a - b)
    );
  };

  const handleGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identity.unlocked) {
      onNotify("Unlock your master signing profile first.", true);
      return;
    }
    if (allowedKinds.length === 0) {
      onNotify("Select at least one allowed kind.", true);
      return;
    }
    setBusy(true);
    try {
      const res = await api.publishDelegation({
        delegate: delegatePubkey.trim(),
        allowed_kinds: allowedKinds,
        can_withdraw: canWithdraw,
        offline_only: false,
      });
      setDelegatePubkey("");
      await loadState();
      await onRefresh();
      onNotify(
        res.queued_offline
          ? `Signed kind:6 delegation ${shortHex(res.event_id, 8, 6)} (queued offline).`
          : `Published kind:6 delegation ${shortHex(res.event_id, 8, 6)}.`
      );
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (delegationId: string, delegatePk: string, revokeDevice: boolean) => {
    const label = revokeDevice
      ? `permanently revoke device key ${shortHex(delegatePk, 8, 6)} and all its grants`
      : `revoke delegation grant ${shortHex(delegationId, 8, 6)}`;
    if (!window.confirm(`Sign a MIP-10 kind:7 revocation to ${label}?`)) return;
    setBusy(true);
    try {
      await api.publishRevocation({
        revoked_delegation: delegationId,
        revoked_delegate: revokeDevice ? delegatePk : undefined,
        offline_only: false,
      });
      await loadState();
      await onRefresh();
      onNotify("Signed MIP-10 kind:7 revocation (revoked device revisions immediately invalidated).");
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const revokedSet = new Set(overview?.revoked_grant_ids ?? []);

  return (
    <div className="card form-card">
      <div className="pane-header compact">
        <div>
          <h3>
            <ShieldCheck size={16} /> Key Delegation &amp; Revocation (MIP-10{" "}
            <code>kind: 6 / 7</code>)
          </h3>
          <p className="muted-sm">
            Authorize a separate device key to publish under this master identity, or revoke
            a compromised device with revocation-safe precedence (kinds 4, 6, 7 can never be
            delegated).
          </p>
        </div>
      </div>

      <form onSubmit={handleGrant} className="delegation-form">
        <label className="field">
          <span>Device Signer Fingerprint (64 lowercase hex chars)</span>
          <input
            type="text"
            required
            value={delegatePubkey}
            onChange={(e) => setDelegatePubkey(e.target.value)}
            placeholder="64-char ML-DSA-65 signer fingerprint of secondary device"
          />
        </label>

        <div className="delegation-kinds-row">
          {DELEGATABLE_KINDS.map((item) => (
            <label key={item.kind} className="checkbox-inline">
              <input
                type="checkbox"
                checked={allowedKinds.includes(item.kind)}
                onChange={() => toggleKind(item.kind)}
              />
              <span>{item.label}</span>
            </label>
          ))}
        </div>

        <label className="checkbox-inline">
          <input
            type="checkbox"
            checked={canWithdraw}
            onChange={(e) => setCanWithdraw(e.target.checked)}
          />
          <span>
            Allow device to publish <code>status: "withdrawn"</code> revisions
          </span>
        </label>

        <div className="form-actions">
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={busy || !identity.unlocked}
          >
            <UserPlus size={14} /> Grant Delegation (kind: 6)
          </button>
        </div>
      </form>

      {overview && overview.issued_grants.length > 0 && (
        <div className="delegation-list">
          <div className="sublist-label">
            Issued Delegations ({overview.issued_grants.length})
          </div>
          {overview.issued_grants.map((g) => {
            const isRevoked = revokedSet.has(g.delegation_id);
            return (
              <div key={g.delegation_id} className="delegation-item">
                <div>
                  <div className="relay-title-row">
                    <code>{shortHex(g.delegate, 10, 8)}</code>
                    <span className={`status-pill ${isRevoked ? "is-warn" : "is-ok"}`}>
                      {isRevoked ? "revoked" : "active"}
                    </span>
                  </div>
                  <div className="muted-sm">
                    Grant <code>{shortHex(g.delegation_id, 8, 6)}</code> · kinds [
                    {g.allowed_kinds.join(", ")}] ·{" "}
                    {g.can_withdraw ? "can withdraw" : "no withdraw"} ·{" "}
                    {formatUnixTime(g.created_at)}
                  </div>
                </div>
                {!isRevoked && identity.unlocked && (
                  <div className="header-btn-group">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busy}
                      onClick={() => handleRevoke(g.delegation_id, g.delegate, false)}
                    >
                      <Ban size={13} /> Revoke Grant
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger-ghost btn-sm"
                      disabled={busy}
                      onClick={() => handleRevoke(g.delegation_id, g.delegate, true)}
                      title="Permanently revoke this device key across all grants"
                    >
                      <ShieldAlert size={13} /> Revoke Device
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {overview && overview.received_grants.length > 0 && (
        <div className="delegation-list">
          <div className="sublist-label">
            Active Delegations Granted to This Key ({overview.received_grants.length})
          </div>
          {overview.received_grants.map((g) => (
            <div key={g.delegation_id} className="delegation-item">
              <div>
                <div className="relay-title-row">
                  <span>Master:</span>
                  <code>{shortHex(g.master, 10, 8)}</code>
                  <span className="status-pill is-ok">authorized</span>
                </div>
                <div className="muted-sm">
                  Grant ID: <code>{g.delegation_id}</code> · kinds [
                  {g.allowed_kinds.join(", ")}]
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
