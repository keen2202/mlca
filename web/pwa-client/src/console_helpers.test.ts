import { describe, expect, it } from "vitest";
import {
  canManageSession,
  canShowWindowClick,
  canShowWindowClipboard,
  canSubmitCreateSession,
  canWriteWorkspace,
  computeNormalizedWindowCoords,
  computePinchedFontSize,
  computeReconnectDelayMs,
  countBackgroundAttentionSessions,
  filterToolsForWorkspace,
  formatPluginOutput,
  getManageableWorkspaces,
  sessionSwitcherSignature,
  shouldPreserveWriterReady,
} from "./console_helpers";
import type { CatalogListResult, SessionSummary, WindowGrantSummary } from "./protocol";

const sampleCatalog: CatalogListResult = {
  workspaces: [
    {
      workspaceId: "ws-wsl",
      displayName: "WSL Repo",
      environmentLabel: "wsl2:Ubuntu-24.04 (user: dev)",
    },
    {
      workspaceId: "ws-linux",
      displayName: "Linux Repo",
      environmentLabel: "local",
    },
  ],
  tools: [
    {
      toolId: "codex-wsl",
      displayName: "Codex WSL",
      family: "codex",
      compatibleWorkspaces: ["ws-wsl"],
    },
    {
      toolId: "claude-linux",
      displayName: "Claude Code",
      family: "claude-code",
      compatibleWorkspaces: ["ws-linux"],
    },
    {
      toolId: "agy-all",
      displayName: "Antigravity",
      family: "antigravity",
      compatibleWorkspaces: ["ws-wsl", "ws-linux"],
    },
  ],
  workspaceRoles: {
    "ws-wsl": ["view", "write", "manage"],
    "ws-linux": ["view"],
  },
  sessionExpiresAtMs: 999999,
};

function sampleSession(workspaceId: string): SessionSummary {
  return {
    sessionId: 1,
    workspaceId,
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
      hasActiveWriter: false,
      youAreWriter: false,
      writerReady: false,
      youCanAcquire: true,
    },
  };
}

describe("Console helpers (workspace/tool filtering, exit node gate, pinch zoom)", () => {
  it("filters manageable workspaces and workspace-compatible tools strictly", () => {
    const manageable = getManageableWorkspaces(sampleCatalog);
    expect(manageable.map((w) => w.workspaceId)).toEqual(["ws-wsl"]);

    expect(filterToolsForWorkspace(sampleCatalog.tools, "ws-wsl").map((t) => t.toolId)).toEqual([
      "codex-wsl",
      "agy-all",
    ]);
    expect(filterToolsForWorkspace(sampleCatalog.tools, "ws-linux").map((t) => t.toolId)).toEqual([
      "claude-linux",
      "agy-all",
    ]);
    expect(filterToolsForWorkspace(sampleCatalog.tools, "ws-unknown")).toEqual([]);
  });

  it("checks per-workspace manage permission for session close", () => {
    expect(canManageSession(sampleCatalog, sampleSession("ws-wsl"))).toBe(true);
    expect(canManageSession(sampleCatalog, sampleSession("ws-linux"))).toBe(false);
    expect(canManageSession(null, sampleSession("ws-wsl"))).toBe(false);
  });

  it("requires explicit user confirmation when Tailscale Exit Node is active", () => {
    expect(canSubmitCreateSession("ws-wsl", "codex-wsl", false, false)).toBe(true);
    expect(canSubmitCreateSession("ws-wsl", "codex-wsl", true, false)).toBe(false);
    expect(canSubmitCreateSession("ws-wsl", "codex-wsl", true, true)).toBe(true);
    expect(canSubmitCreateSession("", "codex-wsl", false, false)).toBe(false);
    expect(canSubmitCreateSession("ws-wsl", "", false, false)).toBe(false);
  });

  it("clamps two-finger pinch-to-zoom font sizes safely", () => {
    expect(computePinchedFontSize(13, 100, 150)).toBe(20);
    expect(computePinchedFontSize(13, 100, 500)).toBe(24);
    expect(computePinchedFontSize(13, 100, 10)).toBe(9);
    expect(computePinchedFontSize(13, 0, 100)).toBe(13);
  });

  it("preserves writerReady only when fast snapshot for matching epoch already rendered", () => {
    const readyLease = {
      leaseEpoch: 5,
      hasActiveWriter: true,
      youAreWriter: true,
      writerReady: true,
      youCanAcquire: true,
    };
    // Fast snapshot already rendered >= syncWireSeq for same epoch -> preserve true!
    expect(shouldPreserveWriterReady(readyLease, 5, 9200n, 9200)).toBe(true);
    expect(shouldPreserveWriterReady(readyLease, 5, 9500n, 9200)).toBe(true);
    // Snapshot NOT yet rendered -> stay locked (false)
    expect(shouldPreserveWriterReady(readyLease, 5, 8000n, 9200)).toBe(false);
    expect(shouldPreserveWriterReady(readyLease, 5, undefined, 9200)).toBe(false);
    // Different epoch -> stay locked (false)
    expect(shouldPreserveWriterReady(readyLease, 6, 9500n, 9200)).toBe(false);
    // Server has not unlocked yet -> stay locked (false)
    expect(
      shouldPreserveWriterReady({ ...readyLease, writerReady: false }, 5, 9500n, 9200)
    ).toBe(false);
  });

  it("computes bounded reconnect backoff and background attention counts", () => {
    expect(computeReconnectDelayMs(0)).toBe(1500);
    expect(computeReconnectDelayMs(4)).toBe(20000);
    expect(computeReconnectDelayMs(5)).toBeNull();
    expect(computeReconnectDelayMs(-1)).toBeNull();

    const s1 = { ...sampleSession("ws-wsl"), sessionId: 1, attentionHint: "maybe_waiting_input" as const };
    const s2 = { ...sampleSession("ws-wsl"), sessionId: 2, attentionHint: "maybe_waiting_input" as const };
    const s3 = { ...sampleSession("ws-linux"), sessionId: 3, attentionHint: "none" as const };
    expect(countBackgroundAttentionSessions([s1, s2, s3], 1)).toBe(1);
    expect(countBackgroundAttentionSessions([s1, s2, s3], 3)).toBe(2);

    const sigA = sessionSwitcherSignature([s1, s2], 1);
    const sigB = sessionSwitcherSignature([s1, s2], 1);
    const sigC = sessionSwitcherSignature([s1, { ...s2, attentionHint: "none" }], 1);
    expect(sigA).toBe(sigB);
    expect(sigA).not.toBe(sigC);
  });

  it("enforces Gate-2B staged clipboard/click visibility and normalizes window coordinates", () => {
    const baseGrant: WindowGrantSummary = {
      workspaceId: "ws-wsl",
      windowId: "hwnd-0x1",
      windowTitle: "DSH",
      width: 2560,
      height: 1440,
      allowClipboard: false,
      allowClick: false,
    };
    expect(canWriteWorkspace(sampleCatalog, "ws-wsl")).toBe(true);
    expect(canWriteWorkspace(sampleCatalog, "ws-linux")).toBe(false);

    // Step 1: read-only grant hides both clipboard and click even for write device
    expect(canShowWindowClipboard(sampleCatalog, baseGrant)).toBe(false);
    expect(canShowWindowClick(sampleCatalog, baseGrant)).toBe(false);

    // Step 2 & 3 granted locally: visible ONLY for write workspace, NEVER for view-only workspace!
    expect(
      canShowWindowClipboard(sampleCatalog, { ...baseGrant, allowClipboard: true })
    ).toBe(true);
    expect(
      canShowWindowClipboard(sampleCatalog, {
        ...baseGrant,
        workspaceId: "ws-linux",
        allowClipboard: true,
      })
    ).toBe(false);
    expect(canShowWindowClick(sampleCatalog, { ...baseGrant, allowClick: true })).toBe(true);
    expect(
      canShowWindowClick(sampleCatalog, { ...baseGrant, workspaceId: "ws-linux", allowClick: true })
    ).toBe(false);

    // Relative coordinates clamp strictly within [0.0, 1.0]
    expect(
      computeNormalizedWindowCoords(150, 75, { left: 100, top: 50, width: 200, height: 100 })
    ).toEqual({ relX: 0.25, relY: 0.25 });
    expect(
      computeNormalizedWindowCoords(999, -50, { left: 100, top: 50, width: 200, height: 100 })
    ).toEqual({ relX: 1, relY: 0 });
    expect(
      computeNormalizedWindowCoords(10, 10, { left: 0, top: 0, width: 0, height: 100 })
    ).toBeNull();

    // JSON plugin output pretty-formats safely; invalid JSON falls back verbatim
    expect(formatPluginOutput('{"ok":true}', "application/json")).toContain('\n  "ok": true\n');
    expect(formatPluginOutput("plain text", "text/plain")).toBe("plain text");
  });
});
