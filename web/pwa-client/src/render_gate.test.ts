import { describe, expect, it } from "vitest";
import type { SessionSummary } from "./protocol";
import { RenderGate } from "./render_gate";

function makeSession(overrides: Partial<SessionSummary> = {}): SessionSummary {
  return {
    sessionId: 1,
    workspaceId: "ws-main",
    toolId: "codex-wsl",
    title: "Codex",
    cols: 80,
    rows: 24,
    screenGen: 1,
    createdAtUnixMs: 1,
    state: "active",
    exitCode: null,
    attentionHint: "none",
    writeLease: {
      leaseEpoch: 1,
      hasActiveWriter: true,
      youAreWriter: true,
      writerReady: true,
      youCanAcquire: true,
    },
    ...overrides,
  };
}

describe("RenderGate per-session and screenGen confirmation barrier", () => {
  it("refuses to confirm non-active session snapshots or unmounted terminal", () => {
    const gate = new RenderGate();
    gate.activateSession(1);

    // Unmounted terminal MUST NOT confirm render
    expect(gate.beginRender(1, false)).toBeNull();
    // Non-active session #2 MUST NOT confirm render (so FLOW_ACK is never sent for #2!)
    expect(gate.beginRender(2, true)).toBeNull();
    expect(gate.getRenderedScreenGen(2)).toBeUndefined();
    expect(gate.getLastRenderedPosition(2)).toEqual({});
  });

  it("cancels in-flight render confirmation if active session switches before xterm callback fires", () => {
    const gate = new RenderGate();
    gate.activateSession(1);

    const completeSession1 = gate.beginRender(1, true);
    expect(completeSession1).not.toBeNull();

    // User switches to session #2 BEFORE xterm.js finishes rendering session #1's snapshot
    gate.activateSession(2);

    // Late xterm callback for session #1 MUST return false (no FLOW_ACK!)
    expect(completeSession1!(9200n, 1024n, 4n)).toBe(false);
    expect(gate.getRenderedScreenGen(1)).toBeUndefined();
  });

  it("keeps input locked until both server writerReady and rendered screenGen match", () => {
    const gate = new RenderGate();
    gate.activateSession(1);

    const sessGen2 = makeSession({ sessionId: 1, screenGen: 2 });

    // Even if server summary claims writerReady=true, input stays locked until screenGen 2 is rendered
    expect(gate.canInputForSession(true, sessGen2)).toBe(false);

    // Rendering stale screenGen 1 still keeps input locked for screenGen 2
    const complete1 = gate.beginRender(1, true)!;
    expect(complete1(100n, 50n, 1n)).toBe(true);
    expect(gate.canInputForSession(true, sessGen2)).toBe(false);

    // Rendering screenGen 2 unlocks input when writerReady is true
    const complete2 = gate.beginRender(1, true)!;
    expect(complete2(220n, 120n, 2n)).toBe(true);
    expect(gate.getRenderedWireSeq(1)).toBe(220n);
    expect(gate.canInputForSession(true, sessGen2)).toBe(true);

    // Server bumping screenGen to 3 (resize or clear-screen) immediately re-locks local input
    const sessGen3 = makeSession({ sessionId: 1, screenGen: 3 });
    expect(gate.canInputForSession(true, sessGen3)).toBe(false);

    // Switching away and returning clears stale viewport position so a fresh snapshot is required
    gate.activateSession(2);
    gate.activateSession(1);
    expect(gate.getLastRenderedPosition(1)).toEqual({});
    expect(gate.getRenderedWireSeq(1)).toBeUndefined();
    expect(gate.canInputForSession(true, sessGen2)).toBe(false);
  });
});
