// Pure UI & console state helpers for MLCA PWA client (zero browser persistence).

import type {
  CatalogListResult,
  RegisteredTool,
  RegisteredWorkspace,
  SessionSummary,
} from "./protocol";

export function getManageableWorkspaces(catalog: CatalogListResult | null): RegisteredWorkspace[] {
  if (!catalog) {
    return [];
  }
  return catalog.workspaces.filter((w) =>
    (catalog.workspaceRoles[w.workspaceId] ?? []).includes("manage")
  );
}

export function filterToolsForWorkspace(
  tools: RegisteredTool[],
  workspaceId: string
): RegisteredTool[] {
  if (!workspaceId) {
    return [];
  }
  return tools.filter((t) => t.compatibleWorkspaces.includes(workspaceId));
}

export function canManageSession(
  catalog: CatalogListResult | null,
  session: SessionSummary | undefined
): boolean {
  if (!catalog || !session) {
    return false;
  }
  return (catalog.workspaceRoles[session.workspaceId] ?? []).includes("manage");
}

export function canSubmitCreateSession(
  workspaceId: string,
  toolId: string,
  exitNodeActive: boolean,
  exitNodeConfirmed: boolean
): boolean {
  if (!workspaceId || !toolId) {
    return false;
  }
  if (exitNodeActive && !exitNodeConfirmed) {
    return false;
  }
  return true;
}

export function computePinchedFontSize(
  startFontSize: number,
  startDistance: number,
  currentDistance: number,
  minSize = 9,
  maxSize = 24
): number {
  if (startDistance <= 0 || currentDistance <= 0) {
    return Math.min(maxSize, Math.max(minSize, Math.round(startFontSize)));
  }
  const scaled = Math.round(startFontSize * (currentDistance / startDistance));
  return Math.min(maxSize, Math.max(minSize, scaled));
}

/**
 * Prevents a fast `SCREEN_SNAPSHOT -> FLOW_ACK -> write_lease_changed(writerReady=true)`
 * sequence from being overwritten back to `false` when the `session.acquire_write` RPC
 * promise resolves after the snapshot was already rendered and unlocked.
 */
export function shouldPreserveWriterReady(
  currentLease: SessionSummary["writeLease"],
  resLeaseEpoch: number,
  renderedWireSeq: bigint | undefined,
  syncWireSeq: number
): boolean {
  if (!currentLease.youAreWriter || !currentLease.writerReady) {
    return false;
  }
  if (currentLease.leaseEpoch !== resLeaseEpoch) {
    return false;
  }
  return renderedWireSeq !== undefined && renderedWireSeq >= BigInt(syncWireSeq);
}

const RECONNECT_BACKOFF_MS = [1500, 3000, 6000, 12000, 20000];

/** Bounded exponential backoff for transient disconnects (returns `null` once max attempts exhausted). */
export function computeReconnectDelayMs(attempt: number): number | null {
  if (attempt < 0 || attempt >= RECONNECT_BACKOFF_MS.length) {
    return null;
  }
  return RECONNECT_BACKOFF_MS[attempt];
}

/** Counts background (non-active) sessions currently flagged with non-authoritative `maybe_waiting_input`. */
export function countBackgroundAttentionSessions(
  sessions: SessionSummary[],
  activeSessionId: number | null
): number {
  let count = 0;
  for (const s of sessions) {
    if (s.sessionId !== activeSessionId && s.attentionHint === "maybe_waiting_input") {
      count += 1;
    }
  }
  return count;
}

/** Stable signature for `<select id="session-select">` to prevent DOM thrashing on high-rate stdout. */
export function sessionSwitcherSignature(
  sessions: SessionSummary[],
  activeSessionId: number | null
): string {
  return (
    String(activeSessionId ?? "") +
    "|" +
    sessions
      .map((s) => `${s.sessionId}:${s.title}:${s.workspaceId}:${s.attentionHint}:${s.state}`)
      .join(",")
  );
}
