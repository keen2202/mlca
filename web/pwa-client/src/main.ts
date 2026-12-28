import "@xterm/xterm/css/xterm.css";
import "./styles.css";

import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { MlcaClient } from "./client";
import {
  canManageSession,
  canSubmitCreateSession,
  computePinchedFontSize,
  computeReconnectDelayMs,
  countBackgroundAttentionSessions,
  filterToolsForWorkspace,
  getManageableWorkspaces,
  sessionSwitcherSignature,
  shouldPreserveWriterReady,
} from "./console_helpers";
import {
  CatalogListResult,
  InputAckStatus,
  InputMode,
  SessionSummary,
  TranscriptEntry,
  WS_CLOSE_DEVICE_REVOKED,
  WS_CLOSE_SESSION_EXPIRED,
} from "./protocol";
import { RenderGate } from "./render_gate";
import {
  AuthHttpError,
  AuthStatus,
  fetchAuthStatus,
  loginDevice,
  logoutSession,
  pairDevice,
  reassertSession,
} from "./webauthn";

// ZERO persistent browser storage (`localStorage` / `sessionStorage` / `IndexedDB`) is ever accessed.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

interface AppState {
  auth: AuthStatus | null;
  pairCodePrefill: string;
  authError: string | null;
  authBusy: boolean;
  catalog: CatalogListResult | null;
  sessions: SessionSummary[];
  activeSessionId: number | null;
  sessionExpiresAtMs: number | null;
  expiringSoonSecs: number | null;
  unknownBannerMsg: string | null;
  statusToast: string | null;
  wsConnected: boolean;
  fontSize: number;
  draftText: string;
  inFlightDraftInputId: number | null;
  showCreateModal: boolean;
  showTranscriptModal: boolean;
  transcriptWorkspaceId: string;
  transcriptEntries: TranscriptEntry[];
  transcriptPath: string;
  transcriptContent: string;
  transcriptNextOffset: number;
  transcriptEof: boolean;
  transcriptBusy: boolean;
  privacyHidden: boolean;
}

const state: AppState = {
  auth: null,
  pairCodePrefill: "",
  authError: null,
  authBusy: false,
  catalog: null,
  sessions: [],
  activeSessionId: null,
  sessionExpiresAtMs: null,
  expiringSoonSecs: null,
  unknownBannerMsg: null,
  statusToast: null,
  wsConnected: false,
  fontSize: 13,
  draftText: "",
  inFlightDraftInputId: null,
  showCreateModal: false,
  showTranscriptModal: false,
  transcriptWorkspaceId: "",
  transcriptEntries: [],
  transcriptPath: "",
  transcriptContent: "",
  transcriptNextOffset: 0,
  transcriptEof: true,
  transcriptBusy: false,
  privacyHidden: false,
};

let term: Terminal | null = null;
let fitAddon: FitAddon | null = null;
let consoleMounted = false;
let windowResizeHandler: (() => void) | null = null;
let visualViewportHandler: (() => void) | null = null;
let bgClearTimer: number | null = null;
let reconnectTimer: number | null = null;
let reconnectAttempts = 0;
let bgIdleDisconnected = false;
let countdownTimer: number | null = null;
const renderGate = new RenderGate();

// Cached banner signatures so high-throughput stdout NEVER thrashes DOM buttons or `<select>` menus.
let lastSyncBannerSig = "";
let lastUnknownSig = "";
let lastExpiringSig = "";
let lastToastSig = "";
let lastSwitcherSig = "";

function resetBannerSignatures(): void {
  lastSyncBannerSig = "";
  lastUnknownSig = "";
  lastExpiringSig = "";
  lastToastSig = "";
  lastSwitcherSig = "";
}

function cancelReconnectTimer(): void {
  if (reconnectTimer !== null) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function transitionToUnauthenticated(reasonMsg: string): void {
  cancelReconnectTimer();
  reconnectAttempts = 0;
  bgIdleDisconnected = false;
  client.disconnect(true);
  clearTerminalMemory();
  disposeXterm();
  state.auth = state.auth ? { ...state.auth, authenticated: false } : null;
  state.sessions = [];
  state.activeSessionId = null;
  renderGate.activateSession(null);
  state.catalog = null;
  state.expiringSoonSecs = null;
  state.showCreateModal = false;
  state.authError = reasonMsg;
  render();
}

function scheduleTransientReconnect(): void {
  cancelReconnectTimer();
  if (!state.auth?.authenticated || document.hidden || bgIdleDisconnected) {
    return;
  }
  const delayMs = computeReconnectDelayMs(reconnectAttempts);
  if (delayMs === null) {
    state.statusToast =
      "自动重连次数已达上限，请检查 Tailnet 网络后点击顶部[重连]恢复最新终端画面";
    updateConsoleBanners();
    return;
  }
  const attemptNo = reconnectAttempts + 1;
  reconnectAttempts += 1;
  state.statusToast = `连接已断开，将在 ${(delayMs / 1000).toFixed(1)}s 后自动重连（第 ${attemptNo} 次；托管会话仍在宿主机运行，未确认输入绝不自动补发）`;
  updateConsoleBanners();

  reconnectTimer = window.setTimeout(() => {
    reconnectTimer = null;
    if (!state.auth?.authenticated || document.hidden || state.wsConnected) {
      return;
    }
    void client.connect().catch((err) => {
      if (err instanceof AuthHttpError && (err.status === 401 || err.status === 403)) {
        transitionToUnauthenticated("登录票据已失效或设备已被撤销，请重新完成 WebAuthn 登录。");
        return;
      }
      scheduleTransientReconnect();
    });
  }, delayMs);
}

function activeSession(): SessionSummary | undefined {
  return state.sessions.find((s) => s.sessionId === state.activeSessionId);
}

function canInputNow(): boolean {
  return renderGate.canInputForSession(state.wsConnected, activeSession());
}

function disposeXterm(): void {
  if (windowResizeHandler) {
    window.removeEventListener("resize", windowResizeHandler);
    windowResizeHandler = null;
  }
  if (visualViewportHandler && window.visualViewport) {
    window.visualViewport.removeEventListener("resize", visualViewportHandler);
    visualViewportHandler = null;
  }
  document.documentElement.style.removeProperty("--app-height");
  if (term) {
    try {
      term.clear();
      term.reset();
      term.dispose();
    } catch {
      // ignore disposal errors
    }
    term = null;
  }
  fitAddon = null;
  consoleMounted = false;
  resetBannerSignatures();
}

const client = new MlcaClient({
  onConnected: () => {
    cancelReconnectTimer();
    reconnectAttempts = 0;
    bgIdleDisconnected = false;
    state.wsConnected = true;
    state.statusToast = null;
    updateConsoleBanners();
    void bootstrapWorkspaceData();
  },
  onDisconnected: ({ code, permanent }) => {
    state.wsConnected = false;
    state.inFlightDraftInputId = null;
    if (code === WS_CLOSE_DEVICE_REVOKED) {
      transitionToUnauthenticated(
        "设备已被宿主机撤销（4401），已断开连接。请通过宿主机 mlca pair 重新配对。"
      );
      return;
    }
    if (code === WS_CLOSE_SESSION_EXPIRED) {
      transitionToUnauthenticated("登录票据已到期（4403），请重新完成 WebAuthn 登录。");
      return;
    }
    renderGate.onTransientDisconnect();
    if (!permanent) {
      scheduleTransientReconnect();
    }
  },
  onPtyStdout: (sessionId, payload, wireSeq, ptyOffset, screenGen, onRendered) => {
    const completeRender = renderGate.beginRender(sessionId, term !== null);
    if (!completeRender || !term) {
      // NEVER send FLOW_ACK for frames that were not actually rendered for the active session!
      return;
    }
    term.write(payload, () => {
      const prevReady = canInputNow();
      if (!completeRender(wireSeq, ptyOffset, screenGen)) {
        return;
      }
      onRendered();
      if (canInputNow() !== prevReady) {
        updateConsoleBanners();
      }
    });
  },
  onScreenSnapshot: (sessionId, payload, wireSeq, ptyOffset, screenGen, cols, rows, onRendered) => {
    const completeRender = renderGate.beginRender(sessionId, term !== null);
    if (!completeRender || !term) {
      // NEVER confirm or ACK a non-active or unmounted snapshot!
      return;
    }
    term.resize(cols, rows);
    term.reset();
    // STRICT SNAPSHOT RENDER BARRIER (`docs/03 §1.2`):
    // Only invoke onRendered() -> send 0x04 FLOW_ACK AFTER xterm.js finishes painting the snapshot
    // for this still-active session and screen version!
    term.write(payload, () => {
      if (!completeRender(wireSeq, ptyOffset, screenGen)) {
        return;
      }
      onRendered();
      updateConsoleBanners();
    });
  },
  onSessionUpdated: (updated) => {
    const idx = state.sessions.findIndex((s) => s.sessionId === updated.sessionId);
    if (idx >= 0) {
      state.sessions[idx] = updated;
    } else {
      state.sessions.push(updated);
      state.sessions.sort((a, b) => a.sessionId - b.sessionId);
    }
    updateConsoleBanners();
  },
  onSessionDetached: ({ sessionId, reason }) => {
    state.sessions = state.sessions.filter((s) => s.sessionId !== sessionId);
    if (state.activeSessionId === sessionId) {
      clearTerminalMemory();
      state.activeSessionId = null;
      renderGate.activateSession(null);
      state.statusToast =
        reason === "workspace_permission_revoked"
          ? "当前工作区授权已被宿主机移除，会话已退订并清空前端缓冲"
          : `会话 #${sessionId} 已退订`;
    }
    updateConsoleBanners();
  },
  onSessionClosed: ({ sessionId }) => {
    state.sessions = state.sessions.filter((s) => s.sessionId !== sessionId);
    if (state.activeSessionId === sessionId) {
      clearTerminalMemory();
      state.activeSessionId = null;
      renderGate.activateSession(null);
      state.statusToast = `托管会话 #${sessionId} 已关闭并清零内存缓冲`;
    }
    updateConsoleBanners();
  },
  onCatalogUpdated: (catalog) => {
    state.catalog = catalog;
    state.sessionExpiresAtMs = catalog.sessionExpiresAtMs;
    const allowedWs = new Set(catalog.workspaces.map((w) => w.workspaceId));
    state.sessions = state.sessions.filter((s) => allowedWs.has(s.workspaceId));
    if (
      state.activeSessionId !== null &&
      !state.sessions.some((s) => s.sessionId === state.activeSessionId)
    ) {
      clearTerminalMemory();
      state.activeSessionId = null;
      renderGate.activateSession(null);
    }
    if (state.showCreateModal) {
      renderModalSlot();
    }
    updateConsoleBanners();
  },
  onWriteLeaseChanged: (ev) => {
    const s = state.sessions.find((item) => item.sessionId === ev.sessionId);
    if (s) {
      s.writeLease = {
        ...s.writeLease,
        leaseEpoch: ev.leaseEpoch,
        youAreWriter: ev.youAreWriter,
        writerReady: ev.writerReady,
        hasActiveWriter: ev.hasActiveWriter,
      };
    }
    updateConsoleBanners();
  },
  onAuthExpiringSoon: (expiresInSecs) => {
    state.expiringSoonSecs = expiresInSecs;
    updateConsoleBanners();
  },
  onAuthSessionUpdated: (sessionExpiresAtMs) => {
    state.sessionExpiresAtMs = sessionExpiresAtMs;
    if (sessionExpiresAtMs - Date.now() > 300_000) {
      state.expiringSoonSecs = null;
    }
    updateConsoleBanners();
  },
  onProtocolError: (message) => {
    state.statusToast = message;
    updateConsoleBanners();
  },
  onInputAck: (_sessionId, clientInputId, status) => {
    const isDraftAck = state.inFlightDraftInputId === clientInputId;
    if (isDraftAck) {
      state.inFlightDraftInputId = null;
    }
    if (status === InputAckStatus.Delivered) {
      if (isDraftAck) {
        state.draftText = "";
        const textarea = document.getElementById("draft-textarea") as HTMLTextAreaElement | null;
        if (textarea) textarea.value = "";
      }
    } else if (status === InputAckStatus.AmbiguousPartial) {
      // NEVER clear draft and NEVER auto-resend (`docs/03 §1.3`).
    } else if (status === InputAckStatus.RejectedSyncPending) {
      state.statusToast = "画面快照尚未同步完成，输入已安全拦截（0 字节入 PTY）";
    } else if (status === InputAckStatus.RejectedNotWriter) {
      state.statusToast = "当前未持有单写者锁，输入未发送";
    } else if (status === InputAckStatus.RejectedViewOnly) {
      state.statusToast = "当前设备对该工作区仅有只读权限";
    } else if (status === InputAckStatus.RejectedRateLimited) {
      state.statusToast = "输入速率受限，请稍后手动重试";
    } else if (status === InputAckStatus.RejectedSessionDead) {
      state.statusToast = "托管会话已退出，输入未发送";
    }
    updateConsoleBanners();
  },
  onUnknownInputTriggered: (reason) => {
    state.unknownBannerMsg = `上一条输入是否已完整提交未知，请先核对最新终端画面再决定是否手动处置（${reason}）`;
    updateConsoleBanners();
  },
});

function clearTerminalMemory(): void {
  renderGate.clearAll();
  client.clearLastPosition();
  if (term) {
    term.clear();
    term.reset();
  }
  state.draftText = "";
  state.inFlightDraftInputId = null;
  state.showTranscriptModal = false;
  state.transcriptEntries = [];
  state.transcriptPath = "";
  state.transcriptContent = "";
  state.transcriptNextOffset = 0;
  state.transcriptEof = true;
  const textarea = document.getElementById("draft-textarea") as HTMLTextAreaElement | null;
  if (textarea) textarea.value = "";
}

async function bootstrapWorkspaceData(): Promise<void> {
  try {
    const [catalog, sessList] = await Promise.all([client.catalogList(), client.sessionList()]);
    state.catalog = catalog;
    state.sessions = sessList.sessions;
    state.sessionExpiresAtMs = catalog.sessionExpiresAtMs;
    if (
      state.activeSessionId !== null &&
      !state.sessions.some((s) => s.sessionId === state.activeSessionId)
    ) {
      state.activeSessionId = null;
      renderGate.activateSession(null);
    }
    if (state.activeSessionId === null && state.sessions.length > 0) {
      state.activeSessionId = state.sessions[0].sessionId;
    }
    render();
    if (state.activeSessionId !== null) {
      await attachSession(state.activeSessionId);
    }
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

async function attachSession(sessionId: number): Promise<void> {
  const prevId = renderGate.getActiveSessionId();
  const switched = renderGate.activateSession(sessionId);
  state.activeSessionId = sessionId;
  if (switched) {
    if (prevId !== null && prevId !== sessionId) {
      client.clearLastPosition(prevId);
      if (client.isConnected) {
        void client.sessionDetach(prevId).catch(() => {});
      }
    }
    client.clearLastPosition(sessionId);
    if (term) {
      term.clear();
      term.reset();
    }
  }
  updateConsoleBanners();
  const pos = renderGate.getLastRenderedPosition(sessionId);
  const cols = term?.cols ?? 88;
  const rows = term?.rows ?? 30;
  try {
    const res = await client.sessionAttach(sessionId, {
      lastSeenPtyOffset: pos.ptyOffset,
      lastSeenScreenGen: pos.screenGen,
      viewCols: cols,
      viewRows: rows,
    });
    const idx = state.sessions.findIndex((s) => s.sessionId === res.session.sessionId);
    if (idx >= 0) state.sessions[idx] = res.session;
    else state.sessions.push(res.session);
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

async function handleCloseActiveSession(): Promise<void> {
  const s = activeSession();
  if (!s || !canManageSession(state.catalog, s)) return;
  const confirmed = window.confirm(
    `确定关闭托管会话 #${s.sessionId} (${s.title}) 吗？\n这将终止宿主机上该会话的托管进程组并清零内存缓冲。`
  );
  if (!confirmed) return;

  try {
    await client.sessionClose(s.sessionId);
    state.sessions = state.sessions.filter((item) => item.sessionId !== s.sessionId);
    clearTerminalMemory();
    if (state.sessions.length > 0) {
      const nextId = state.sessions[0].sessionId;
      state.activeSessionId = nextId;
      updateConsoleBanners();
      await attachSession(nextId);
    } else {
      state.activeSessionId = null;
      renderGate.activateSession(null);
      updateConsoleBanners();
    }
    state.statusToast = `已关闭托管会话 #${s.sessionId}`;
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = `关闭会话失败: ${err instanceof Error ? err.message : String(err)}`;
    updateConsoleBanners();
  }
}

async function handleAcquireWrite(): Promise<void> {
  const s = activeSession();
  if (!s || !term) return;
  if (fitAddon) fitAddon.fit();
  try {
    const res = await client.sessionAcquireWrite(s.sessionId, term.cols, term.rows);
    const keepReady = shouldPreserveWriterReady(
      s.writeLease,
      res.leaseEpoch,
      renderGate.getRenderedWireSeq(s.sessionId),
      res.syncWireSeq
    );
    s.writeLease = {
      ...s.writeLease,
      leaseEpoch: res.leaseEpoch,
      hasActiveWriter: true,
      youAreWriter: true,
      // Stay locked in SyncPending unless the server already sent snapshot -> FLOW_ACK -> Ready!
      writerReady: keepReady,
    };
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

async function handleReleaseWrite(): Promise<void> {
  const s = activeSession();
  if (!s) return;
  try {
    await client.sessionReleaseWrite(s.sessionId);
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

function sendRawBytes(raw: string): void {
  const s = activeSession();
  if (!s || !canInputNow()) return;
  try {
    client.sendStdin(
      s.sessionId,
      s.writeLease.leaseEpoch,
      InputMode.RawBytes,
      textEncoder.encode(raw),
      "terminal"
    );
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

function sendDraftText(): void {
  const s = activeSession();
  if (!s || !canInputNow() || state.inFlightDraftInputId !== null) return;
  const text = state.draftText;
  if (!text) return;
  try {
    const mode = text.includes("\n") ? InputMode.BracketedPaste : InputMode.RawBytes;
    state.inFlightDraftInputId = client.sendStdin(
      s.sessionId,
      s.writeLease.leaseEpoch,
      mode,
      textEncoder.encode(text),
      "draft"
    );
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = err instanceof Error ? err.message : String(err);
    updateConsoleBanners();
  }
}

function sendDraftEnter(): void {
  const s = activeSession();
  if (!s || !canInputNow() || state.inFlightDraftInputId !== null) return;
  sendRawBytes("\r");
}

function syncTerminalResizeIfWriter(): void {
  if (!term) return;
  const s = activeSession();
  if (!s || !state.wsConnected || s.state === "exited" || !s.writeLease.youAreWriter) {
    return;
  }
  const cols = term.cols;
  const rows = term.rows;
  if (cols === s.cols && rows === s.rows) {
    return;
  }
  void client
    .sessionResize(s.sessionId, s.writeLease.leaseEpoch, cols, rows)
    .then((res) => {
      s.cols = res.cols;
      s.rows = res.rows;
      s.screenGen = res.screenGen;
      if (res.writerState === "sync_pending") {
        const renderedGen = renderGate.getRenderedScreenGen(s.sessionId);
        if (renderedGen === undefined || renderedGen < BigInt(res.screenGen)) {
          s.writeLease.writerReady = false;
        }
      }
      updateConsoleBanners();
    })
    .catch(() => {});
}

function fitTerminalForCurrentMode(syncResize: boolean): void {
  if (!term) return;
  const s = activeSession();
  // Read-only observers MUST preserve the server session's exact `(cols, rows)` so cursor
  // positioning escape sequences never wrap/corrupt when resizing the local browser window.
  if (s && s.state !== "exited" && !s.writeLease.youAreWriter) {
    if (term.cols !== s.cols || term.rows !== s.rows) {
      term.resize(s.cols, s.rows);
    }
    return;
  }
  fitAddon?.fit();
  if (syncResize) {
    syncTerminalResizeIfWriter();
  }
}

function applyFontSize(nextSize: number, syncResize = true): void {
  const clamped = Math.min(24, Math.max(9, Math.round(nextSize)));
  if (clamped === state.fontSize) return;
  state.fontSize = clamped;
  if (term) {
    term.options.fontSize = state.fontSize;
    fitTerminalForCurrentMode(syncResize);
  }
}

function wirePinchToZoom(container: HTMLElement): void {
  let pinchStartDist = 0;
  let pinchStartFont = state.fontSize;
  let pinching = false;

  const touchDistance = (t0: Touch, t1: Touch): number =>
    Math.hypot(t0.clientX - t1.clientX, t0.clientY - t1.clientY);

  container.addEventListener(
    "touchstart",
    (ev) => {
      if (ev.touches.length === 2) {
        pinchStartDist = touchDistance(ev.touches[0], ev.touches[1]);
        pinchStartFont = state.fontSize;
        pinching = true;
      }
    },
    { passive: true }
  );

  container.addEventListener(
    "touchmove",
    (ev) => {
      if (!pinching || ev.touches.length !== 2) return;
      const dist = touchDistance(ev.touches[0], ev.touches[1]);
      const next = computePinchedFontSize(pinchStartFont, pinchStartDist, dist);
      applyFontSize(next, false);
    },
    { passive: true }
  );

  const finishPinch = () => {
    if (pinching) {
      pinching = false;
      fitTerminalForCurrentMode(true);
    }
  };
  container.addEventListener("touchend", finishPinch, { passive: true });
  container.addEventListener("touchcancel", finishPinch, { passive: true });
}

function mountXtermOnce(): void {
  const container = document.getElementById("terminal-container");
  if (!container) return;
  if (term) {
    if (term.element && !container.contains(term.element)) {
      container.appendChild(term.element);
    }
    fitAddon?.fit();
    return;
  }

  term = new Terminal({
    fontSize: state.fontSize,
    scrollback: 2000,
    cursorBlink: true,
    convertEol: false,
    theme: {
      background: "#000000",
      foreground: "#e6edf3",
    },
  });
  fitAddon = new FitAddon();
  term.loadAddon(fitAddon);
  term.open(container);
  fitAddon.fit();

  term.onData((data) => {
    // Only send keystrokes when holding single-writer lock AND snapshot barrier is Ready!
    if (!canInputNow()) return;
    sendRawBytes(data);
  });

  wirePinchToZoom(container);

  windowResizeHandler = () => {
    if (!fitAddon || !term) return;
    fitTerminalForCurrentMode(true);
  };
  window.addEventListener("resize", windowResizeHandler);

  if (window.visualViewport) {
    visualViewportHandler = () => {
      if (!window.visualViewport) return;
      document.documentElement.style.setProperty(
        "--app-height",
        `${Math.round(window.visualViewport.height)}px`
      );
      fitTerminalForCurrentMode(true);
    };
    window.visualViewport.addEventListener("resize", visualViewportHandler);
  }
}

function formatRemaining(ms: number | null): string {
  if (!ms) return "--:--";
  const diffSecs = Math.max(0, Math.floor((ms - Date.now()) / 1000));
  const h = Math.floor(diffSecs / 3600);
  const m = Math.floor((diffSecs % 3600) / 60);
  const s = diffSecs % 60;
  return h > 0 ? `${h}h ${m}m` : `${m}m ${s}s`;
}

function updateConsoleBanners(): void {
  if (!state.auth?.authenticated || !consoleMounted) return;
  const s = activeSession();
  const ready = canInputNow();

  const hostBadge = document.getElementById("host-badge");
  if (hostBadge) {
    hostBadge.textContent = state.auth.tailnetFqdn;
  }

  const newSessBtn = document.getElementById("btn-new-session") as HTMLButtonElement | null;
  if (newSessBtn) {
    const canCreate = getManageableWorkspaces(state.catalog).length > 0 && state.wsConnected;
    newSessBtn.style.display = canCreate ? "inline-block" : "none";
  }

  const closeSessBtn = document.getElementById("btn-close-session") as HTMLButtonElement | null;
  if (closeSessBtn) {
    const canClose = state.wsConnected && canManageSession(state.catalog, s);
    closeSessBtn.style.display = canClose ? "inline-block" : "none";
  }

  const transcriptBtn = document.getElementById("btn-transcript-viewer") as HTMLButtonElement | null;
  if (transcriptBtn) {
    const showTr =
      state.wsConnected &&
      Boolean(state.catalog?.readonlyTranscriptEnabled) &&
      (state.catalog?.workspaces.length ?? 0) > 0;
    transcriptBtn.style.display = showTr ? "inline-block" : "none";
  }

  const dshOriginBtn = document.getElementById("btn-dsh-origin") as HTMLButtonElement | null;
  if (dshOriginBtn) {
    const hasDsh = state.wsConnected && Boolean(state.catalog?.dshWebOrigin);
    dshOriginBtn.style.display = hasDsh ? "inline-block" : "none";
  }

  const reconnectBtn = document.getElementById("btn-reconnect") as HTMLButtonElement | null;
  if (reconnectBtn) {
    reconnectBtn.style.display = state.wsConnected ? "none" : "inline-block";
  }

  const exitBanner = document.getElementById("exit-node-banner");
  if (exitBanner) {
    if (state.catalog?.exitNodeWarning?.active) {
      exitBanner.style.display = "flex";
      exitBanner.textContent = `⚠ ${state.catalog.exitNodeWarning.message}`;
    } else {
      exitBanner.style.display = "none";
    }
  }

  const syncBanner = document.getElementById("sync-lock-banner");
  if (syncBanner) {
    const syncSig = !s
      ? "none"
      : s.state === "exited"
        ? `exited:${s.sessionId}:${s.exitCode ?? ""}`
        : s.writeLease.youAreWriter && !ready
          ? `writer-sync:${s.sessionId}`
          : s.writeLease.youAreWriter && ready
            ? `writer-ready:${s.sessionId}`
            : `observer:${s.sessionId}:${s.writeLease.hasActiveWriter}:${s.writeLease.youCanAcquire}`;
    if (syncSig !== lastSyncBannerSig) {
      lastSyncBannerSig = syncSig;
      if (!s) {
        syncBanner.innerHTML = `<span>暂无托管会话（拥有 manage 权限可新建预登记会话）</span>`;
      } else if (s.state === "exited") {
        syncBanner.innerHTML = `<span>会话 #${s.sessionId} 已退出 (exitCode=${s.exitCode ?? "?"})</span>`;
      } else if (s.writeLease.youAreWriter && !ready) {
        syncBanner.innerHTML = `<span class="pill writer-sync">画面快照同步中（只读锁定）… 等待渲染确认</span>`;
      } else if (s.writeLease.youAreWriter && ready) {
        syncBanner.innerHTML = `
          <span class="pill writer-ready">已持有单写者锁 · 快照渲染完成（已开放手动输入）</span>
          <button id="btn-release-write">释放写锁</button>
        `;
        document.getElementById("btn-release-write")?.addEventListener("click", () => {
          void handleReleaseWrite();
        });
      } else {
        const acquireBtn = s.writeLease.youCanAcquire
          ? `<button class="primary" id="btn-acquire-write">接管输入权</button>`
          : `<span class="pill">仅 view 只读权限</span>`;
        syncBanner.innerHTML = `
          <span>只读观察模式${s.writeLease.hasActiveWriter ? "（另一端正持有写锁）" : ""}</span>
          ${acquireBtn}
        `;
        document.getElementById("btn-acquire-write")?.addEventListener("click", () => {
          void handleAcquireWrite();
        });
      }
    }
  }

  const unknownEl = document.getElementById("unknown-banner");
  if (unknownEl) {
    const unknownSig = state.unknownBannerMsg ?? "";
    if (unknownSig !== lastUnknownSig) {
      lastUnknownSig = unknownSig;
      if (state.unknownBannerMsg) {
        unknownEl.style.display = "flex";
        unknownEl.innerHTML = `
          <span>⚠ ${escapeHtml(state.unknownBannerMsg)}</span>
          <button id="btn-dismiss-unknown">我已核对画面</button>
        `;
        document.getElementById("btn-dismiss-unknown")?.addEventListener("click", () => {
          state.unknownBannerMsg = null;
          updateConsoleBanners();
        });
      } else {
        unknownEl.style.display = "none";
      }
    }
  }

  const expiringEl = document.getElementById("expiring-banner");
  if (expiringEl) {
    const expiringSig = state.expiringSoonSecs !== null ? String(state.expiringSoonSecs) : "";
    if (expiringSig !== lastExpiringSig) {
      lastExpiringSig = expiringSig;
      if (state.expiringSoonSecs !== null) {
        expiringEl.style.display = "flex";
        expiringEl.innerHTML = `
          <span>登录票据即将到期（约 ${state.expiringSoonSecs}s），请重新断言以保持连接</span>
          <button class="primary" id="btn-reassert-banner">WebAuthn 续期</button>
        `;
        document.getElementById("btn-reassert-banner")?.addEventListener("click", () => {
          void handleReassert();
        });
      } else {
        expiringEl.style.display = "none";
      }
    }
  }

  const toastEl = document.getElementById("toast-banner");
  if (toastEl) {
    const toastSig = state.statusToast ?? "";
    if (toastSig !== lastToastSig) {
      lastToastSig = toastSig;
      if (state.statusToast) {
        toastEl.style.display = "flex";
        toastEl.innerHTML = `<span>${escapeHtml(state.statusToast)}</span><button id="btn-clear-toast">关闭</button>`;
        document.getElementById("btn-clear-toast")?.addEventListener("click", () => {
          state.statusToast = null;
          updateConsoleBanners();
        });
      } else {
        toastEl.style.display = "none";
      }
    }
  }

  const switcher = document.getElementById("session-select") as HTMLSelectElement | null;
  if (switcher) {
    const swSig = sessionSwitcherSignature(state.sessions, state.activeSessionId);
    if (swSig !== lastSwitcherSig) {
      lastSwitcherSig = swSig;
      switcher.innerHTML =
        state.sessions.length === 0
          ? `<option value="">-- 无会话 --</option>`
          : state.sessions
              .map((sess) => {
                const hint = sess.attentionHint === "maybe_waiting_input" ? " [可能待查看]" : "";
                const sel = sess.sessionId === state.activeSessionId ? "selected" : "";
                return `<option value="${sess.sessionId}" ${sel}>#${sess.sessionId} ${escapeHtml(sess.title)} (${escapeHtml(sess.workspaceId)})${hint}</option>`;
              })
              .join("");
    }
  }

  const attentionBadge = document.getElementById("attention-pill");
  if (attentionBadge) {
    const activeNeedsAttention = s && s.attentionHint === "maybe_waiting_input";
    const bgAttentionCount = countBackgroundAttentionSessions(state.sessions, state.activeSessionId);
    if (activeNeedsAttention) {
      attentionBadge.style.display = "inline-block";
      attentionBadge.textContent =
        bgAttentionCount > 0 ? `可能待查看 (+${bgAttentionCount})` : "可能待查看";
    } else if (bgAttentionCount > 0) {
      attentionBadge.style.display = "inline-block";
      attentionBadge.textContent = `另有 ${bgAttentionCount} 个会话可能待查看`;
    } else {
      attentionBadge.style.display = "none";
    }
  }

  // Enable/disable physical-equivalent auxiliary key bar & draft drawer strictly by render-confirmed ready state!
  const draftBusy = state.inFlightDraftInputId !== null;
  document.querySelectorAll<HTMLButtonElement>("[data-key-seq]").forEach((btn) => {
    btn.disabled = !ready;
  });
  const draftInput = document.getElementById("draft-textarea") as HTMLTextAreaElement | null;
  const draftSend = document.getElementById("btn-send-draft") as HTMLButtonElement | null;
  const draftEnter = document.getElementById("btn-send-enter") as HTMLButtonElement | null;
  if (draftInput) draftInput.disabled = !ready || draftBusy;
  if (draftSend) draftSend.disabled = !ready || draftBusy || state.draftText.length === 0;
  if (draftEnter) draftEnter.disabled = !ready || draftBusy;
}

async function handleReassert(): Promise<void> {
  try {
    const res = await reassertSession();
    state.sessionExpiresAtMs = res.sessionExpiresAtMs;
    state.expiringSoonSecs = null;
    state.statusToast = "WebAuthn 续期成功";
    updateConsoleBanners();
  } catch (err) {
    state.statusToast = `续期失败: ${err instanceof Error ? err.message : String(err)}`;
    updateConsoleBanners();
  }
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderAuthShell(): void {
  disposeXterm();
  const app = document.getElementById("app")!;
  // Surface A Bootstrap Shell: ZERO workspace names, paths, or session details!
  app.innerHTML = `
    <div class="auth-shell">
      <h1>MLCA 私网控制台</h1>
      <p>宿主机：<strong>${escapeHtml(state.auth?.tailnetFqdn ?? window.location.hostname)}</strong><br/>
      仅限 Tailnet 可信 HTTPS + 标准 WebAuthn 访问，不保存终端正文至浏览器存储。</p>

      <div class="form-group">
        <button class="primary" id="btn-login" ${state.authBusy ? "disabled" : ""}>
          已配对设备 · WebAuthn 登录
        </button>
      </div>

      <hr style="border-color: var(--border); margin: 18px 0;" />

      <div class="form-group">
        <label for="pair-code-input">首次配对码（宿主机运行 <code>mlca pair</code> 获取，60 秒有效）</label>
        <input type="text" id="pair-code-input" autocomplete="off" spellcheck="false"
          placeholder="输入一次性配对码" value="${escapeHtml(state.pairCodePrefill)}" />
        <button class="ok" id="btn-pair" ${state.authBusy ? "disabled" : ""}>
          绑定本设备 Passkey / WebAuthn
        </button>
      </div>

      ${state.authError ? `<div class="error-text">${escapeHtml(state.authError)}</div>` : ""}
    </div>
  `;

  document.getElementById("btn-login")?.addEventListener("click", async () => {
    state.authBusy = true;
    state.authError = null;
    render();
    try {
      const res = await loginDevice();
      state.auth = {
        ...(state.auth ?? { tailnetFqdn: window.location.hostname, browserIdleClearSecs: 120 }),
        authenticated: true,
        deviceId: res.deviceId,
        label: res.label,
        sessionExpiresAtMs: res.sessionExpiresAtMs,
      };
      state.sessionExpiresAtMs = res.sessionExpiresAtMs;
      state.authBusy = false;
      render();
      await client.connect();
    } catch (err) {
      state.authBusy = false;
      state.authError = err instanceof Error ? err.message : String(err);
      render();
    }
  });

  document.getElementById("btn-pair")?.addEventListener("click", async () => {
    const input = document.getElementById("pair-code-input") as HTMLInputElement | null;
    const code = input?.value ?? "";
    if (!code.trim()) {
      state.authError = "请先输入宿主机 mlca pair 生成的一次性配对码";
      render();
      return;
    }
    state.authBusy = true;
    state.authError = null;
    render();
    try {
      const res = await pairDevice(code);
      state.pairCodePrefill = "";
      state.auth = {
        ...(state.auth ?? { tailnetFqdn: window.location.hostname, browserIdleClearSecs: 120 }),
        authenticated: true,
        deviceId: res.deviceId,
        label: res.label,
        sessionExpiresAtMs: res.sessionExpiresAtMs,
      };
      state.sessionExpiresAtMs = res.sessionExpiresAtMs;
      state.authBusy = false;
      render();
      await client.connect();
    } catch (err) {
      state.authBusy = false;
      state.authError = err instanceof Error ? err.message : String(err);
      render();
    }
  });
}

function ensureConsoleMounted(): void {
  if (consoleMounted) {
    return;
  }
  const app = document.getElementById("app")!;
  app.innerHTML = `
    <div class="console-root">
      <div class="header-bar">
        <span class="host-badge" id="host-badge">${escapeHtml(state.auth?.tailnetFqdn ?? window.location.hostname)}</span>
        <select id="session-select" aria-label="会话切换器"></select>
        <span id="attention-pill" class="pill attention" style="display:none;">可能待查看</span>
        <button id="btn-new-session" style="display:none;">+ 新建会话</button>
        <button class="danger" id="btn-close-session" style="display:none;">关闭会话</button>
        <button id="btn-transcript-viewer" style="display:none;" title="只读会话日志适配器 (无 PTY 回写权限)">只读日志</button>
        <button id="btn-dsh-origin" style="display:none;" title="在新独立 Web Origin 标签页打开官方 DSH Web (不代替 DSH 桌面端会话)">DSH Web ↗</button>
        <button id="btn-font-dec" title="缩小字号">A-</button>
        <button id="btn-font-inc" title="放大字号">A+</button>
        <span style="margin-left:auto;color:var(--muted);" id="ttl-label">票据: ${formatRemaining(state.sessionExpiresAtMs)}</span>
        <button id="btn-reassert">续期</button>
        <button class="primary" id="btn-reconnect" style="display:none;">重连</button>
        <button class="danger" id="btn-logout">注销</button>
      </div>

      <div id="exit-node-banner" class="banner warn" style="display:none;"></div>
      <div id="expiring-banner" class="banner warn" style="display:none;"></div>
      <div id="unknown-banner" class="banner unknown" style="display:none;"></div>
      <div id="toast-banner" class="banner sync" style="display:none;"></div>
      <div id="sync-lock-banner" class="banner sync"></div>

      <div class="terminal-wrap">
        <div id="terminal-container"></div>
      </div>

      <!-- 仅提供物理等价按键，严禁任何“允许/拒绝/始终允许”审批按钮 (docs/01 §3, docs/04 §2) -->
      <div class="key-toolbar">
        <button data-key-seq="esc">Esc</button>
        <button data-key-seq="tab">Tab</button>
        <button data-key-seq="shift-tab">Shift+Tab</button>
        <button data-key-seq="up">↑</button>
        <button data-key-seq="down">↓</button>
        <button data-key-seq="left">←</button>
        <button data-key-seq="right">→</button>
        <button data-key-seq="ctrl-c">Ctrl+C</button>
        <button data-key-seq="enter">Enter</button>
      </div>

      <div class="draft-drawer">
        <textarea id="draft-textarea" placeholder="多行手动输入草稿（先点击「发送文本」并核对最新画面，再手动点击「发送回车」提交；未确认不自动补发）">${escapeHtml(state.draftText)}</textarea>
        <button class="primary" id="btn-send-draft">发送文本</button>
        <button id="btn-send-enter">发送回车</button>
      </div>
    </div>

    <div id="modal-slot"></div>
    <div id="privacy-slot"></div>
  `;

  consoleMounted = true;
  mountXtermOnce();

  // Wire static console controls ONCE (never destroyed across state updates!)
  const switcher = document.getElementById("session-select") as HTMLSelectElement | null;
  switcher?.addEventListener("change", () => {
    const id = Number(switcher.value);
    if (Number.isFinite(id) && id > 0) {
      void attachSession(id);
    }
  });

  document.getElementById("btn-new-session")?.addEventListener("click", () => {
    void openCreateSessionModal();
  });

  document.getElementById("btn-close-session")?.addEventListener("click", () => {
    void handleCloseActiveSession();
  });

  document.getElementById("btn-transcript-viewer")?.addEventListener("click", () => {
    void openTranscriptModal();
  });

  document.getElementById("btn-dsh-origin")?.addEventListener("click", () => {
    const originUrl = state.catalog?.dshWebOrigin;
    if (originUrl && originUrl.startsWith("https://")) {
      window.open(originUrl, "_blank", "noopener,noreferrer");
    }
  });

  document.getElementById("btn-font-dec")?.addEventListener("click", () => {
    applyFontSize(state.fontSize - 1, true);
  });

  document.getElementById("btn-font-inc")?.addEventListener("click", () => {
    applyFontSize(state.fontSize + 1, true);
  });

  document.getElementById("btn-reassert")?.addEventListener("click", () => {
    void handleReassert();
  });

  document.getElementById("btn-reconnect")?.addEventListener("click", () => {
    cancelReconnectTimer();
    reconnectAttempts = 0;
    bgIdleDisconnected = false;
    void client.connect().catch((err) => {
      if (err instanceof AuthHttpError && (err.status === 401 || err.status === 403)) {
        transitionToUnauthenticated("登录票据已失效或设备已被撤销，请重新完成 WebAuthn 登录。");
        return;
      }
      state.statusToast = err instanceof Error ? err.message : String(err);
      updateConsoleBanners();
    });
  });

  document.getElementById("btn-logout")?.addEventListener("click", async () => {
    cancelReconnectTimer();
    reconnectAttempts = 0;
    bgIdleDisconnected = false;
    client.disconnect(true);
    clearTerminalMemory();
    disposeXterm();
    await logoutSession().catch(() => {});
    state.auth = state.auth ? { ...state.auth, authenticated: false } : null;
    state.sessions = [];
    state.activeSessionId = null;
    renderGate.activateSession(null);
    state.catalog = null;
    state.expiringSoonSecs = null;
    state.showCreateModal = false;
    render();
  });

  // Physical-equivalent key bar mapping
  const keyMap: Record<string, string> = {
    esc: "\x1b",
    tab: "\t",
    "shift-tab": "\x1b[Z",
    up: "\x1b[A",
    down: "\x1b[B",
    left: "\x1b[D",
    right: "\x1b[C",
    "ctrl-c": "\x03",
    enter: "\r",
  };
  document.querySelectorAll<HTMLButtonElement>("[data-key-seq]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const seq = keyMap[btn.dataset.keySeq ?? ""];
      if (seq) sendRawBytes(seq);
    });
  });

  const draftArea = document.getElementById("draft-textarea") as HTMLTextAreaElement | null;
  draftArea?.addEventListener("input", () => {
    state.draftText = draftArea.value;
    const draftSend = document.getElementById("btn-send-draft") as HTMLButtonElement | null;
    if (draftSend) {
      draftSend.disabled =
        !canInputNow() || state.inFlightDraftInputId !== null || state.draftText.length === 0;
    }
  });
  document.getElementById("btn-send-draft")?.addEventListener("click", () => sendDraftText());
  document.getElementById("btn-send-enter")?.addEventListener("click", () => sendDraftEnter());
}

async function openCreateSessionModal(): Promise<void> {
  // Refresh catalog (including real-time Tailscale Exit Node status per `docs/02 §6`) before creating!
  if (client.isConnected) {
    try {
      const freshCatalog = await client.catalogList();
      state.catalog = freshCatalog;
      state.sessionExpiresAtMs = freshCatalog.sessionExpiresAtMs;
    } catch {
      // Keep existing catalog if refresh transiently fails
    }
  }
  state.showCreateModal = true;
  renderModalSlot();
  updateConsoleBanners();
}

async function openTranscriptModal(): Promise<void> {
  const workspaces = state.catalog?.workspaces ?? [];
  if (!client.isConnected || !state.catalog?.readonlyTranscriptEnabled || workspaces.length === 0) {
    return;
  }
  state.showCreateModal = false;
  state.showTranscriptModal = true;
  state.transcriptWorkspaceId =
    activeSession()?.workspaceId ?? state.transcriptWorkspaceId ?? workspaces[0].workspaceId;
  if (!workspaces.some((w) => w.workspaceId === state.transcriptWorkspaceId)) {
    state.transcriptWorkspaceId = workspaces[0].workspaceId;
  }
  state.transcriptEntries = [];
  state.transcriptPath = "";
  state.transcriptContent = "";
  state.transcriptNextOffset = 0;
  state.transcriptEof = true;
  renderModalSlot();
  await loadTranscriptList(state.transcriptWorkspaceId);
}

async function loadTranscriptList(workspaceId: string): Promise<void> {
  state.transcriptBusy = true;
  state.transcriptWorkspaceId = workspaceId;
  state.transcriptEntries = [];
  state.transcriptPath = "";
  state.transcriptContent = "";
  state.transcriptNextOffset = 0;
  state.transcriptEof = true;
  renderModalSlot();
  try {
    const res = await client.transcriptList(workspaceId);
    state.transcriptEntries = res.entries;
    state.transcriptBusy = false;
    if (res.entries.length > 0) {
      await loadTranscriptSlice(res.entries[0].relativePath, 0, true);
      return;
    }
  } catch (err) {
    state.transcriptBusy = false;
    state.transcriptContent = `读取只读日志目录失败: ${err instanceof Error ? err.message : String(err)}`;
  }
  renderModalSlot();
}

async function loadTranscriptSlice(
  relativePath: string,
  byteOffset: number,
  reset: boolean
): Promise<void> {
  if (!state.transcriptWorkspaceId || !relativePath) return;
  state.transcriptBusy = true;
  state.transcriptPath = relativePath;
  if (reset) {
    state.transcriptContent = "";
    state.transcriptNextOffset = 0;
  }
  renderModalSlot();
  try {
    const { meta, payload } = await client.transcriptRead(
      state.transcriptWorkspaceId,
      relativePath,
      byteOffset,
      65536
    );
    const chunkText = textDecoder.decode(payload);
    state.transcriptContent = reset ? chunkText : state.transcriptContent + chunkText;
    state.transcriptNextOffset = meta.byteOffset + meta.byteLen;
    state.transcriptEof = meta.eof;
  } catch (err) {
    state.transcriptContent = `读取被拒绝或失败: ${err instanceof Error ? err.message : String(err)}`;
    state.transcriptEof = true;
  } finally {
    state.transcriptBusy = false;
    renderModalSlot();
  }
}

function renderTranscriptModal(slot: HTMLElement): void {
  const workspaces = state.catalog?.workspaces ?? [];
  const wsOpts = workspaces
    .map((w) => {
      const sel = w.workspaceId === state.transcriptWorkspaceId ? "selected" : "";
      return `<option value="${escapeHtml(w.workspaceId)}" ${sel}>${escapeHtml(w.displayName)}</option>`;
    })
    .join("");
  const fileOpts =
    state.transcriptEntries.length === 0
      ? `<option value="">（无可见只读日志文件）</option>`
      : state.transcriptEntries
          .map((e) => {
            const sel = e.relativePath === state.transcriptPath ? "selected" : "";
            return `<option value="${escapeHtml(e.relativePath)}" ${sel}>${escapeHtml(e.relativePath)} (${e.sizeBytes} B)</option>`;
          })
          .join("");

  slot.innerHTML = `
    <div class="modal-backdrop">
      <div class="modal-card wide">
        <h2 style="font-size:16px;margin:0 0 8px 0;">内置只读会话日志查看器（0x20 单向帧）</h2>
        <p style="font-size:12px;color:var(--muted);margin:0 0 12px 0;">
          仅使用目标工作区 <code>view</code> 权限只读观察文件切片，无任何 PTY 回写句柄且不落盘浏览器缓存；如需输入指令请关闭此面板返回单写者终端。
        </p>
        <div class="readonly-controls">
          <select id="tr-ws-select" aria-label="只读日志工作区">${wsOpts}</select>
          <select id="tr-file-select" aria-label="只读日志文件">${fileOpts}</select>
        </div>
        <pre class="readonly-pre">${escapeHtml(state.transcriptContent || (state.transcriptBusy ? "正在读取只读日志…" : "（空）"))}</pre>
        <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:12px;">
          ${
            !state.transcriptEof && state.transcriptPath
              ? `<button id="btn-tr-more" ${state.transcriptBusy ? "disabled" : ""}>继续加载</button>`
              : ""
          }
          <button class="primary" id="btn-tr-close">关闭只读视图</button>
        </div>
      </div>
    </div>
  `;

  const wsSel = document.getElementById("tr-ws-select") as HTMLSelectElement | null;
  wsSel?.addEventListener("change", () => {
    void loadTranscriptList(wsSel.value);
  });

  const fileSel = document.getElementById("tr-file-select") as HTMLSelectElement | null;
  fileSel?.addEventListener("change", () => {
    if (fileSel.value) {
      void loadTranscriptSlice(fileSel.value, 0, true);
    }
  });

  document.getElementById("btn-tr-more")?.addEventListener("click", () => {
    void loadTranscriptSlice(state.transcriptPath, state.transcriptNextOffset, false);
  });

  document.getElementById("btn-tr-close")?.addEventListener("click", () => {
    state.showTranscriptModal = false;
    state.transcriptContent = "";
    renderModalSlot();
  });
}

function renderModalSlot(): void {
  const slot = document.getElementById("modal-slot");
  if (!slot) return;
  if (state.showTranscriptModal) {
    renderTranscriptModal(slot);
    return;
  }
  if (!state.showCreateModal) {
    slot.innerHTML = "";
    return;
  }

  const manageableWorkspaces = getManageableWorkspaces(state.catalog);
  if (manageableWorkspaces.length === 0) {
    state.showCreateModal = false;
    slot.innerHTML = "";
    return;
  }

  const defaultWsId = manageableWorkspaces[0].workspaceId;
  const exitActive = Boolean(state.catalog?.exitNodeWarning?.active);

  const wsOpts = manageableWorkspaces
    .map(
      (w) =>
        `<option value="${escapeHtml(w.workspaceId)}">${escapeHtml(w.displayName)} — ${escapeHtml(w.environmentLabel)}</option>`
    )
    .join("");
  const buildToolOptions = (wsId: string): string => {
    const tools = filterToolsForWorkspace(state.catalog?.tools ?? [], wsId);
    if (tools.length === 0) {
      return `<option value="">（该工作区无预登记可用工具）</option>`;
    }
    return tools
      .map(
        (t) =>
          `<option value="${escapeHtml(t.toolId)}">${escapeHtml(t.displayName)} (${escapeHtml(t.family)})</option>`
      )
      .join("");
  };

  slot.innerHTML = `
    <div class="modal-backdrop" id="create-modal">
      <div class="modal-card">
        <h3 style="margin-top:0;">新建预登记托管会话</h3>
        <p style="font-size:12px;color:var(--muted);">仅允许选择宿主机 config.toml 预先登记的工作区与工具（WSL2 将自动预检非 root UID）。</p>
        <div class="form-group">
          <label for="create-ws">工作区</label>
          <select id="create-ws">${wsOpts}</select>
        </div>
        <div class="form-group">
          <label for="create-tool">工具</label>
          <select id="create-tool">${buildToolOptions(defaultWsId)}</select>
        </div>
        ${
          exitActive
            ? `<div class="exit-node-confirm">
                <div>⚠ ${escapeHtml(state.catalog?.exitNodeWarning?.message ?? "宿主机已开启 Tailscale Exit Node")}</div>
                <label class="checkbox-row">
                  <input type="checkbox" id="confirm-exit-node" />
                  <span>我已知晓全局 Exit Node 会改变 AI 工具公网出口 IP，确认启动</span>
                </label>
              </div>`
            : ""
        }
        <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:16px;">
          <button id="btn-cancel-create">取消</button>
          <button class="primary" id="btn-confirm-create">启动托管会话</button>
        </div>
      </div>
    </div>
  `;

  const wsSelect = document.getElementById("create-ws") as HTMLSelectElement | null;
  const toolSelect = document.getElementById("create-tool") as HTMLSelectElement | null;
  const exitCheckbox = document.getElementById("confirm-exit-node") as HTMLInputElement | null;
  const confirmBtn = document.getElementById("btn-confirm-create") as HTMLButtonElement | null;

  const syncConfirmEnabled = () => {
    if (!confirmBtn) return;
    const wsId = wsSelect?.value ?? "";
    const toolId = toolSelect?.value ?? "";
    confirmBtn.disabled = !canSubmitCreateSession(
      wsId,
      toolId,
      exitActive,
      Boolean(exitCheckbox?.checked)
    );
  };

  wsSelect?.addEventListener("change", () => {
    if (toolSelect) {
      toolSelect.innerHTML = buildToolOptions(wsSelect.value);
    }
    syncConfirmEnabled();
  });
  toolSelect?.addEventListener("change", syncConfirmEnabled);
  exitCheckbox?.addEventListener("change", syncConfirmEnabled);
  syncConfirmEnabled();

  document.getElementById("btn-cancel-create")?.addEventListener("click", () => {
    state.showCreateModal = false;
    renderModalSlot();
  });

  confirmBtn?.addEventListener("click", async () => {
    const wsId = wsSelect?.value ?? "";
    const toolId = toolSelect?.value ?? "";
    if (!canSubmitCreateSession(wsId, toolId, exitActive, Boolean(exitCheckbox?.checked))) {
      return;
    }
    confirmBtn.disabled = true;
    try {
      const cols = term?.cols ?? 100;
      const rows = term?.rows ?? 30;
      const res = await client.sessionCreate(wsId, toolId, cols, rows);
      state.showCreateModal = false;
      renderModalSlot();
      state.sessions.push(res.session);
      state.activeSessionId = res.session.sessionId;
      updateConsoleBanners();
      await attachSession(res.session.sessionId);
    } catch (err) {
      state.showCreateModal = false;
      renderModalSlot();
      state.statusToast = `创建会话被拒绝: ${err instanceof Error ? err.message : String(err)}`;
      updateConsoleBanners();
    }
  });
}

function renderPrivacySlot(): void {
  const slot = document.getElementById("privacy-slot");
  if (!slot) return;
  slot.innerHTML = state.privacyHidden
    ? `<div class="privacy-curtain">MLCA 后台隐私遮罩中</div>`
    : "";
}

function render(): void {
  if (!state.auth?.authenticated) {
    renderAuthShell();
    return;
  }
  ensureConsoleMounted();
  renderModalSlot();
  renderPrivacySlot();
  updateConsoleBanners();
}

// Privacy curtain + background idle auto-disconnect & xterm buffer wipe (`docs/02 §5`)
document.addEventListener("visibilitychange", () => {
  if (!state.auth?.authenticated) return;
  if (document.hidden) {
    cancelReconnectTimer();
    state.privacyHidden = true;
    renderPrivacySlot();

    const idleSecs = state.auth.browserIdleClearSecs || 120;
    if (bgClearTimer !== null) window.clearTimeout(bgClearTimer);
    bgClearTimer = window.setTimeout(() => {
      bgIdleDisconnected = true;
      client.disconnect(true);
      clearTerminalMemory();
      state.wsConnected = false;
      state.statusToast = `切后台超过 ${idleSecs}s，已自动断连并清空终端内存缓冲`;
      updateConsoleBanners();
    }, idleSecs * 1000);
  } else {
    state.privacyHidden = false;
    renderPrivacySlot();
    if (bgClearTimer !== null) {
      window.clearTimeout(bgClearTimer);
      bgClearTimer = null;
    }
    if (!state.wsConnected && !bgIdleDisconnected) {
      reconnectAttempts = 0;
      scheduleTransientReconnect();
    } else {
      updateConsoleBanners();
    }
  }
});

async function boot(): Promise<void> {
  // Extract optional one-time pairing code from URL query and immediately strip it from browser history.
  const params = new URLSearchParams(window.location.search);
  const pairCode = params.get("pair");
  if (pairCode) {
    state.pairCodePrefill = pairCode;
    window.history.replaceState({}, "", "/");
  }

  countdownTimer = window.setInterval(() => {
    const ttlEl = document.getElementById("ttl-label");
    if (ttlEl && state.sessionExpiresAtMs) {
      ttlEl.textContent = `票据: ${formatRemaining(state.sessionExpiresAtMs)}`;
    }
  }, 1000);
  void countdownTimer;

  try {
    state.auth = await fetchAuthStatus();
    state.sessionExpiresAtMs = state.auth.sessionExpiresAtMs ?? null;
    render();
    if (state.auth.authenticated) {
      await client.connect();
    }
  } catch (err) {
    state.authError = err instanceof Error ? err.message : String(err);
    render();
  }
}

void boot();
