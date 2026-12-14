import type { HeaderCondition, ProtocolFilter, QueryViewMode } from "../types";

export type FilterSource = "local" | "relays";

export interface FilterGroupDraft {
  signersRaw: string;
  sinceIso: string;
  untilIso: string;
  publication: string;
  revisionRaw: string;
  status: "" | "published" | "withdrawn";
  topicsRaw: string;
  language: string;
}

export interface AdvancedFilterState {
  source: FilterSource;
  relayId: number | null;
  view: QueryViewMode;
  limit: number;
  groups: FilterGroupDraft[];
}

export function createEmptyFilterGroup(): FilterGroupDraft {
  return {
    signersRaw: "",
    sinceIso: "",
    untilIso: "",
    publication: "",
    revisionRaw: "",
    status: "",
    topicsRaw: "",
    language: "",
  };
}

export function createDefaultAdvancedFilters(): AdvancedFilterState {
  return {
    source: "local",
    relayId: null,
    view: "current",
    limit: 10,
    groups: [createEmptyFilterGroup()],
  };
}

export function countActiveFilterFields(state: AdvancedFilterState): number {
  let count = 0;
  if (state.source === "relays") count++;
  if (state.view === "raw") count++;
  for (const g of state.groups) {
    if (g.signersRaw.trim()) count++;
    if (g.sinceIso) count++;
    if (g.untilIso) count++;
    if (g.publication.trim()) count++;
    if (g.revisionRaw.trim()) count++;
    if (g.status) count++;
    if (g.topicsRaw.trim()) count++;
    if (g.language.trim()) count++;
  }
  if (state.groups.length > 1) count++;
  return count;
}

/**
 * Compiles UI filter groups into exact MIP-03 / MIP-04 ProtocolFilter[].
 * Throws a user-facing validation error on invalid hex signers, revision, or since >= until.
 */
export function compileProtocolFilters(
  groups: FilterGroupDraft[],
  includeExplicitKind = true
): ProtocolFilter[] {
  const compiled: ProtocolFilter[] = [];

  for (let idx = 0; idx < groups.length; idx++) {
    const g = groups[idx];
    const filter: ProtocolFilter = {};
    let hasCondition = false;

    const signers = g.signersRaw
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (signers.length > 0) {
      for (const s of signers) {
        if (!/^[0-9a-f]{64}$/.test(s)) {
          throw new Error(
            `Group ${idx + 1}: signer "${s.slice(0, 16)}…" must be 64 lowercase hex characters.`
          );
        }
      }
      filter.signers = signers;
      hasCondition = true;
    }

    let sinceSec: number | undefined;
    let untilSec: number | undefined;
    if (g.sinceIso) {
      const ms = Date.parse(g.sinceIso);
      if (Number.isNaN(ms)) {
        throw new Error(`Group ${idx + 1}: invalid 'since' timestamp.`);
      }
      sinceSec = Math.floor(ms / 1000);
      filter.since = sinceSec;
      hasCondition = true;
    }
    if (g.untilIso) {
      const ms = Date.parse(g.untilIso);
      if (Number.isNaN(ms)) {
        throw new Error(`Group ${idx + 1}: invalid 'until' timestamp.`);
      }
      untilSec = Math.floor(ms / 1000);
      filter.until = untilSec;
      hasCondition = true;
    }
    if (sinceSec !== undefined && untilSec !== undefined && sinceSec >= untilSec) {
      throw new Error(
        `Group ${idx + 1}: 'since' must be strictly earlier than 'until' (MIP-03).`
      );
    }

    const header: HeaderCondition[] = [];
    if (g.publication.trim()) {
      header.push({ path: "/publication", op: "eq", value: g.publication.trim() });
    }
    if (g.revisionRaw.trim()) {
      const rev = Number(g.revisionRaw.trim());
      if (!Number.isInteger(rev) || rev < 1) {
        throw new Error(`Group ${idx + 1}: revision must be a positive integer.`);
      }
      header.push({ path: "/revision", op: "eq", value: rev });
    }
    if (g.status) {
      header.push({ path: "/status", op: "eq", value: g.status });
    }
    const topics = g.topicsRaw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    for (const topic of topics) {
      header.push({ path: "/topics", op: "contains", value: topic });
    }
    if (g.language.trim()) {
      header.push({ path: "/language", op: "eq", value: g.language.trim() });
    }

    if (header.length > 0) {
      filter.header = header;
      hasCondition = true;
    }

    if (hasCondition || groups.length > 1) {
      if (includeExplicitKind || header.length > 0) {
        filter.kinds = [1];
      }
      compiled.push(filter);
    }
  }

  return compiled;
}
