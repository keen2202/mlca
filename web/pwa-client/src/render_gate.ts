// Per-session & per-screenGen render confirmation gate for the single xterm.js viewport.
// Ensures 0x04 FLOW_ACK is ONLY sent after the active session's frame/snapshot is actually
// painted in xterm.js, and keeps local input locked until both server writerReady AND the
// session's current screenGen have been confirmed rendered.

import type { SessionSummary } from "./protocol";

export interface RenderedSessionPosition {
  wireSeq: bigint;
  ptyOffset: bigint;
  screenGen: bigint;
}

export class RenderGate {
  private activeSessionId: number | null = null;
  private viewToken = 0;
  private rendered = new Map<number, RenderedSessionPosition>();

  getActiveSessionId(): number | null {
    return this.activeSessionId;
  }

  /**
   * Switches the active session displayed in the single xterm.js viewport.
   * Invalidates any pending async render callbacks and clears stale rendered positions
   * when switching to a different session so a fresh snapshot is required upon return.
   */
  activateSession(sessionId: number | null): boolean {
    const changed = this.activeSessionId !== sessionId;
    if (changed) {
      if (this.activeSessionId !== null) {
        this.rendered.delete(this.activeSessionId);
      }
      if (sessionId !== null) {
        this.rendered.delete(sessionId);
      }
      this.viewToken += 1;
      this.activeSessionId = sessionId;
    }
    return changed;
  }

  /** Clears all rendered session state (e.g., terminal memory wipe, logout, 4401/4403). */
  clearAll(): void {
    this.rendered.clear();
    this.viewToken += 1;
  }

  /**
   * Invalidates in-flight render callbacks on a transient disconnect without discarding
   * the active session's already-painted viewport position (used for delta resume check).
   */
  onTransientDisconnect(): void {
    this.viewToken += 1;
  }

  getLastRenderedPosition(sessionId: number): { ptyOffset?: number; screenGen?: number } {
    const pos = this.rendered.get(sessionId);
    if (!pos) {
      return {};
    }
    return {
      ptyOffset: Number(pos.ptyOffset),
      screenGen: Number(pos.screenGen),
    };
  }

  getRenderedScreenGen(sessionId: number): bigint | undefined {
    return this.rendered.get(sessionId)?.screenGen;
  }

  getRenderedWireSeq(sessionId: number): bigint | undefined {
    return this.rendered.get(sessionId)?.wireSeq;
  }

  /**
   * Starts a guarded render attempt for `sessionId`.
   * Returns `null` if `sessionId` is NOT the currently active session or the terminal is unmounted,
   * preventing non-active snapshots/frames from ever being acknowledged via `FLOW_ACK`.
   */
  beginRender(
    sessionId: number,
    isTerminalMounted: boolean
  ): ((wireSeq: bigint, ptyOffset: bigint, screenGen: bigint) => boolean) | null {
    if (!isTerminalMounted || this.activeSessionId !== sessionId) {
      return null;
    }
    const capturedToken = this.viewToken;
    const capturedSession = sessionId;

    return (wireSeq: bigint, ptyOffset: bigint, screenGen: bigint): boolean => {
      if (this.activeSessionId !== capturedSession || this.viewToken !== capturedToken) {
        return false;
      }
      const prev = this.rendered.get(capturedSession);
      const nextWireSeq = prev && prev.wireSeq > wireSeq ? prev.wireSeq : wireSeq;
      const nextPtyOffset = prev && prev.ptyOffset > ptyOffset ? prev.ptyOffset : ptyOffset;
      const nextScreenGen = prev && prev.screenGen > screenGen ? prev.screenGen : screenGen;
      this.rendered.set(capturedSession, {
        wireSeq: nextWireSeq,
        ptyOffset: nextPtyOffset,
        screenGen: nextScreenGen,
      });
      return true;
    };
  }

  /**
   * Authoritative local input gate: requires WS connected, session active & alive,
   * write lease held & server-ready, AND this session's current `screenGen` actually rendered.
   */
  canInputForSession(wsConnected: boolean, session: SessionSummary | undefined): boolean {
    if (!wsConnected || !session || session.state === "exited") {
      return false;
    }
    if (this.activeSessionId !== session.sessionId) {
      return false;
    }
    if (!session.writeLease.youAreWriter || !session.writeLease.writerReady) {
      return false;
    }
    const pos = this.rendered.get(session.sessionId);
    return pos !== undefined && pos.screenGen >= BigInt(session.screenGen);
  }
}
