// Stateful MLCA WebSocket client implementing:
// - Single-use `ws_ticket` subprotocol handshake (`mlca.v1, ticket.<ws_ticket>`)
// - Snapshot render completion barrier (`SyncPending` locked until xterm render callback sends `FLOW_ACK`)
// - Zero-auto-resend unknown-submission tracker (`AmbiguousPartial` or disconnect preserves draft)

import {
  AcquireWriteResult,
  CatalogListResult,
  decodeFrame,
  encodeControlRpc,
  encodeFlowAck,
  encodeHeartbeat,
  encodePtyStdin,
  FrameType,
  InputAckStatus,
  InputAckStatusValue,
  InputModeValue,
  MAX_DISPLAY_PAYLOAD_BYTES,
  PluginListResult,
  PluginRunResult,
  ResizeResult,
  SessionSummary,
  TranscriptListResult,
  TranscriptReadResult,
  WindowCaptureResult,
  WindowClickButton,
  WindowStatusResult,
  WS_CLOSE_DEVICE_REVOKED,
  WS_CLOSE_PROTOCOL_VIOLATION,
  WS_CLOSE_SESSION_EXPIRED,
  WS_SUBPROTOCOL,
} from "./protocol";
import { fetchWsTicket } from "./webauthn";
import { decompressZstdBounded } from "./zstd";

export interface PendingInputEntry {
  clientInputId: number;
  sessionId: number;
  source: "terminal" | "draft";
}

export interface MlcaClientCallbacks {
  onConnected: () => void;
  onDisconnected: (info: { code: number; reason: string; permanent: boolean }) => void;
  onPtyStdout: (
    sessionId: number,
    payload: Uint8Array,
    wireSeq: bigint,
    ptyOffset: bigint,
    screenGen: bigint,
    onRendered: () => void
  ) => void;
  onScreenSnapshot: (
    sessionId: number,
    payload: Uint8Array,
    wireSeq: bigint,
    ptyOffset: bigint,
    screenGen: bigint,
    cols: number,
    rows: number,
    onRendered: () => void
  ) => void;
  onSessionUpdated: (session: SessionSummary) => void;
  onSessionDetached: (params: { sessionId: number; reason: string }) => void;
  onSessionClosed: (params: { sessionId: number; workspaceId: string }) => void;
  onCatalogUpdated: (catalog: CatalogListResult) => void;
  onWriteLeaseChanged: (params: {
    sessionId: number;
    leaseEpoch: number;
    youAreWriter: boolean;
    writerReady: boolean;
    hasActiveWriter: boolean;
  }) => void;
  onAuthExpiringSoon: (expiresInSecs: number) => void;
  onAuthSessionUpdated: (sessionExpiresAtMs: number) => void;
  onProtocolError?: (message: string) => void;
  onInputAck: (
    sessionId: number,
    clientInputId: number,
    status: InputAckStatusValue,
    entry?: PendingInputEntry
  ) => void;
  onUnknownInputTriggered: (reason: string) => void;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

export class MlcaClient {
  private ws: WebSocket | null = null;
  private rpcSeq = 1;
  private inputSeq = 1;
  private pendingRpcs = new Map<number, PendingRpc>();
  private pendingInputs = new Map<number, PendingInputEntry>();
  private pingTimer: number | null = null;

  // Per-session stream position for reconnect attach
  private lastPtyOffset = new Map<number, bigint>();
  private lastScreenGen = new Map<number, bigint>();
  // Required wire_seq barrier during `SyncPending` takeover
  private requiredSyncWireSeq = new Map<number, bigint>();
  // Correlated `0x20 PLUGIN_READONLY` payloads keyed by `streamId` (zero PTY write capability)
  private readonlyBuffers = new Map<number, Uint8Array>();
  private readonlyWaiters = new Map<number, (payload: Uint8Array) => void>();

  constructor(private readonly callbacks: MlcaClientCallbacks) {}

  get isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  getLastPosition(sessionId: number): { ptyOffset?: number; screenGen?: number } {
    const off = this.lastPtyOffset.get(sessionId);
    const gen = this.lastScreenGen.get(sessionId);
    return {
      ptyOffset: off !== undefined ? Number(off) : undefined,
      screenGen: gen !== undefined ? Number(gen) : undefined,
    };
  }

  clearLastPosition(sessionId?: number): void {
    if (sessionId === undefined) {
      this.lastPtyOffset.clear();
      this.lastScreenGen.clear();
      this.requiredSyncWireSeq.clear();
      this.readonlyBuffers.clear();
      this.readonlyWaiters.clear();
    } else {
      this.lastPtyOffset.delete(sessionId);
      this.lastScreenGen.delete(sessionId);
      this.requiredSyncWireSeq.delete(sessionId);
    }
  }

  async connect(): Promise<void> {
    this.disconnect(true);
    const { wsTicket } = await fetchWsTicket();
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/v1/ws`;

    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(url, [WS_SUBPROTOCOL, `ticket.${wsTicket}`]);
      ws.binaryType = "arraybuffer";
      this.ws = ws;

      let opened = false;
      ws.onopen = () => {
        opened = true;
        this.startHeartbeat();
        this.callbacks.onConnected();
        resolve();
      };

      ws.onerror = () => {
        if (!opened) {
          reject(new Error("WebSocket 握手失败（票据可能无效或已过期）"));
        }
      };

      ws.onmessage = (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) {
          return;
        }
        this.handleBinaryMessage(ev.data);
      };

      ws.onclose = (ev) => {
        this.stopHeartbeat();
        if (this.ws === ws) {
          this.ws = null;
        }
        for (const [, pending] of this.pendingRpcs) {
          pending.reject(new Error(`连接已关闭 (${ev.code})`));
        }
        this.pendingRpcs.clear();

        // CRITICAL INVARIANT (`docs/03 §1.3`):
        // If any input frame was in-flight without receiving INPUT_ACK when connection dropped,
        // NEVER auto-resend! Immediately flag "unknown" so user verifies terminal screen first.
        if (this.pendingInputs.size > 0) {
          this.pendingInputs.clear();
          this.callbacks.onUnknownInputTriggered(
            "网络断开时尚有未收到回执的输入；请先核对最新终端画面再决定是否手动重发"
          );
        }

        const permanent =
          ev.code === WS_CLOSE_DEVICE_REVOKED || ev.code === WS_CLOSE_SESSION_EXPIRED;
        this.callbacks.onDisconnected({
          code: ev.code,
          reason: ev.reason || "",
          permanent,
        });
      };
    });
  }

  disconnect(silent = false): void {
    this.stopHeartbeat();
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      if (silent) {
        ws.onclose = null;
        ws.onerror = null;
        ws.onmessage = null;
      }
      try {
        ws.close(1000, "client_disconnect");
      } catch {
        // ignore
      }
    }
    this.pendingRpcs.clear();
    this.pendingInputs.clear();
    this.readonlyBuffers.clear();
    this.readonlyWaiters.clear();
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.pingTimer = window.setInterval(() => {
      if (this.isConnected) {
        this.sendRaw(encodeHeartbeat(FrameType.Ping, BigInt(Date.now())));
      }
    }, 20_000);
  }

  private stopHeartbeat(): void {
    if (this.pingTimer !== null) {
      window.clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private sendRaw(bytes: Uint8Array): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("WebSocket 未连接");
    }
    this.ws.send(bytes);
  }

  private callRpc<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    if (!this.isConnected) {
      return Promise.reject(new Error("WebSocket 未连接"));
    }
    const id = this.rpcSeq++;
    const req = { jsonrpc: "2.0", id, method, params };
    return new Promise<T>((resolve, reject) => {
      this.pendingRpcs.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      try {
        this.sendRaw(encodeControlRpc(req));
      } catch (err) {
        this.pendingRpcs.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  catalogList(): Promise<CatalogListResult> {
    return this.callRpc<CatalogListResult>("catalog.list");
  }

  sessionList(): Promise<{ sessions: SessionSummary[] }> {
    return this.callRpc<{ sessions: SessionSummary[] }>("session.list");
  }

  sessionCreate(
    workspaceId: string,
    toolId: string,
    cols: number,
    rows: number
  ): Promise<{ session: SessionSummary }> {
    return this.callRpc("session.create", { workspaceId, toolId, cols, rows });
  }

  sessionAttach(
    sessionId: number,
    opts?: {
      lastSeenPtyOffset?: number;
      lastSeenScreenGen?: number;
      viewCols?: number;
      viewRows?: number;
      acceptZstd?: boolean;
    }
  ): Promise<{ session: SessionSummary; mode: "snapshot" | "delta" }> {
    return this.callRpc("session.attach", {
      sessionId,
      acceptZstd: true,
      ...(opts ?? {}),
    });
  }

  sessionDetach(sessionId: number): Promise<{ ok: boolean }> {
    return this.callRpc("session.detach", { sessionId });
  }

  async sessionAcquireWrite(
    sessionId: number,
    cols: number,
    rows: number,
    acceptZstd = true
  ): Promise<AcquireWriteResult> {
    const res = await this.callRpc<AcquireWriteResult>("session.acquire_write", {
      sessionId,
      cols,
      rows,
      acceptZstd,
    });
    this.requiredSyncWireSeq.set(sessionId, BigInt(res.syncWireSeq));
    return res;
  }

  sessionReleaseWrite(sessionId: number): Promise<{ ok: boolean }> {
    this.requiredSyncWireSeq.delete(sessionId);
    return this.callRpc("session.release_write", { sessionId });
  }

  async sessionResize(
    sessionId: number,
    leaseEpoch: number,
    cols: number,
    rows: number
  ): Promise<ResizeResult> {
    const res = await this.callRpc<ResizeResult>("session.resize", {
      sessionId,
      leaseEpoch,
      cols,
      rows,
      pixelW: 0,
      pixelH: 0,
    });
    if (res.writerState === "sync_pending" && res.syncWireSeq !== undefined) {
      this.requiredSyncWireSeq.set(sessionId, BigInt(res.syncWireSeq));
    }
    return res;
  }

  sessionClose(sessionId: number): Promise<{ ok: boolean }> {
    return this.callRpc("session.close", { sessionId });
  }

  private async awaitReadonlyPayload(streamId: number, timeoutLabel: string): Promise<Uint8Array> {
    const buffered = this.readonlyBuffers.get(streamId);
    if (buffered !== undefined) {
      this.readonlyBuffers.delete(streamId);
      return buffered;
    }
    return await new Promise<Uint8Array>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.readonlyWaiters.delete(streamId);
        reject(new Error(timeoutLabel));
      }, 5000);
      this.readonlyWaiters.set(streamId, (bytes) => {
        window.clearTimeout(timer);
        resolve(bytes);
      });
    });
  }

  transcriptList(workspaceId: string): Promise<TranscriptListResult> {
    return this.callRpc<TranscriptListResult>("transcript.list", { workspaceId });
  }

  async transcriptRead(
    workspaceId: string,
    relativePath: string,
    byteOffset = 0,
    maxBytes = 65536
  ): Promise<{ meta: TranscriptReadResult; payload: Uint8Array }> {
    const meta = await this.callRpc<TranscriptReadResult>("transcript.read", {
      workspaceId,
      relativePath,
      byteOffset,
      maxBytes,
    });
    const payload = await this.awaitReadonlyPayload(meta.streamId, "等待 0x20 只读日志数据帧超时");
    return { meta, payload };
  }

  windowStatus(workspaceId: string): Promise<WindowStatusResult> {
    return this.callRpc<WindowStatusResult>("window.status", { workspaceId });
  }

  async windowCapture(
    workspaceId: string
  ): Promise<{ meta: WindowCaptureResult; payload: Uint8Array }> {
    const meta = await this.callRpc<WindowCaptureResult>("window.capture", { workspaceId });
    const payload = await this.awaitReadonlyPayload(meta.streamId, "等待 0x20 单窗口预览帧超时");
    return { meta, payload };
  }

  windowClipboard(workspaceId: string, text: string): Promise<{ ok: boolean }> {
    return this.callRpc<{ ok: boolean }>("window.clipboard", { workspaceId, text });
  }

  windowClick(
    workspaceId: string,
    relX: number,
    relY: number,
    button: WindowClickButton = "left"
  ): Promise<{ ok: boolean }> {
    return this.callRpc<{ ok: boolean }>("window.click", {
      workspaceId,
      relX,
      relY,
      button,
    });
  }

  pluginList(workspaceId: string): Promise<PluginListResult> {
    return this.callRpc<PluginListResult>("plugin.list", { workspaceId });
  }

  async pluginRun(
    workspaceId: string,
    pluginId: string,
    action?: string,
    input: unknown = {}
  ): Promise<{ meta: PluginRunResult; payload: Uint8Array }> {
    const meta = await this.callRpc<PluginRunResult>("plugin.run", {
      workspaceId,
      pluginId,
      ...(action ? { action } : {}),
      input,
    });
    const payload = await this.awaitReadonlyPayload(meta.streamId, "等待 0x20 沙箱插件输出帧超时");
    return { meta, payload };
  }

  sendStdin(
    sessionId: number,
    leaseEpoch: number,
    mode: InputModeValue,
    payload: Uint8Array,
    source: "terminal" | "draft"
  ): number {
    const clientInputId = this.inputSeq++;
    this.pendingInputs.set(clientInputId, { clientInputId, sessionId, source });
    this.sendRaw(encodePtyStdin(sessionId, BigInt(leaseEpoch), clientInputId, mode, payload));
    return clientInputId;
  }

  sendFlowAck(sessionId: number, ackedWireBytes: bigint): void {
    if (!this.isConnected) {
      return;
    }
    this.sendRaw(encodeFlowAck(sessionId, ackedWireBytes));
    const req = this.requiredSyncWireSeq.get(sessionId);
    if (req !== undefined && ackedWireBytes >= req) {
      this.requiredSyncWireSeq.delete(sessionId);
    }
  }

  private confirmRendered(
    sessionId: number,
    wireSeq: bigint,
    ptyOffset: bigint,
    screenGen: bigint
  ): void {
    const prevOff = this.lastPtyOffset.get(sessionId);
    if (prevOff === undefined || ptyOffset >= prevOff) {
      this.lastPtyOffset.set(sessionId, ptyOffset);
    }
    const prevGen = this.lastScreenGen.get(sessionId);
    if (prevGen === undefined || screenGen >= prevGen) {
      this.lastScreenGen.set(sessionId, screenGen);
    }
    this.sendFlowAck(sessionId, wireSeq);
  }

  private handleBinaryMessage(buffer: ArrayBuffer): void {
    const frame = decodeFrame(buffer);
    switch (frame.type) {
      case FrameType.PtyStdout: {
        // Update rendered position & send FLOW_ACK ONLY after xterm.js actually renders this session!
        this.callbacks.onPtyStdout(
          frame.sessionId,
          frame.payload,
          frame.wireSeq,
          frame.ptyOffset,
          frame.screenGen,
          () => this.confirmRendered(frame.sessionId, frame.wireSeq, frame.ptyOffset, frame.screenGen)
        );
        break;
      }
      case FrameType.ScreenSnapshot: {
        let renderPayload = frame.payload;
        if (frame.zstdCompressed) {
          try {
            renderPayload = decompressZstdBounded(
              frame.payload,
              MAX_DISPLAY_PAYLOAD_BYTES
            );
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            this.callbacks.onProtocolError?.(`Zstd 快照解压失败: ${msg}`);
            this.ws?.close(WS_CLOSE_PROTOCOL_VIOLATION, "invalid_zstd_snapshot");
            break;
          }
        }
        // Update rendered position & send FLOW_ACK ONLY inside xterm.js render completion callback
        // for the currently active session (`docs/03 §1.2`)!
        this.callbacks.onScreenSnapshot(
          frame.sessionId,
          renderPayload,
          frame.wireSeq,
          frame.ptyOffset,
          frame.screenGen,
          frame.cols,
          frame.rows,
          () => this.confirmRendered(frame.sessionId, frame.wireSeq, frame.ptyOffset, frame.screenGen)
        );
        break;
      }
      case FrameType.InputAck: {
        const entry = this.pendingInputs.get(frame.clientInputId);
        this.pendingInputs.delete(frame.clientInputId);
        if (frame.status === InputAckStatus.AmbiguousPartial) {
          this.callbacks.onUnknownInputTriggered(
            "底层 PTY 写入中途被打断（AmbiguousPartial），严禁自动补发；请核对最新画面"
          );
        }
        this.callbacks.onInputAck(frame.sessionId, frame.clientInputId, frame.status, entry);
        break;
      }
      case FrameType.ControlRpc: {
        this.handleControlRpc(frame.json);
        break;
      }
      case FrameType.PluginReadonly: {
        const waiter = this.readonlyWaiters.get(frame.streamId);
        if (waiter) {
          this.readonlyWaiters.delete(frame.streamId);
          waiter(frame.payload);
        } else {
          if (this.readonlyBuffers.size >= 16) {
            const oldestKey = this.readonlyBuffers.keys().next().value;
            if (oldestKey !== undefined) {
              this.readonlyBuffers.delete(oldestKey);
            }
          }
          this.readonlyBuffers.set(frame.streamId, frame.payload);
        }
        break;
      }
      case FrameType.Ping: {
        this.sendRaw(encodeHeartbeat(FrameType.Pong, frame.timestampMs));
        break;
      }
      case FrameType.Pong: {
        break;
      }
    }
  }

  private handleControlRpc(rawJson: string): void {
    const msg = JSON.parse(rawJson) as {
      id?: number;
      method?: string;
      params?: Record<string, unknown>;
      result?: unknown;
      error?: { code: number; message: string; data?: { errorCode?: string } };
    };

    if (typeof msg.id === "number") {
      const pending = this.pendingRpcs.get(msg.id);
      if (!pending) return;
      this.pendingRpcs.delete(msg.id);
      if (msg.error) {
        const tag = msg.error.data?.errorCode ? `[${msg.error.data.errorCode}] ` : "";
        pending.reject(new Error(`${tag}${msg.error.message}`));
      } else {
        pending.resolve(msg.result);
      }
      return;
    }

    if (msg.method === "session.updated" && msg.params?.session) {
      this.callbacks.onSessionUpdated(msg.params.session as SessionSummary);
    } else if (msg.method === "session.detached" && msg.params) {
      this.callbacks.onSessionDetached({
        sessionId: Number(msg.params.sessionId ?? 0),
        reason: String(msg.params.reason ?? ""),
      });
    } else if (msg.method === "session.closed" && msg.params) {
      this.callbacks.onSessionClosed({
        sessionId: Number(msg.params.sessionId ?? 0),
        workspaceId: String(msg.params.workspaceId ?? ""),
      });
    } else if (msg.method === "catalog.updated" && msg.params) {
      this.callbacks.onCatalogUpdated(msg.params as unknown as CatalogListResult);
    } else if (msg.method === "session.write_lease_changed" && msg.params) {
      this.callbacks.onWriteLeaseChanged(
        msg.params as {
          sessionId: number;
          leaseEpoch: number;
          youAreWriter: boolean;
          writerReady: boolean;
          hasActiveWriter: boolean;
        }
      );
    } else if (msg.method === "auth.expiring_soon" && msg.params) {
      this.callbacks.onAuthExpiringSoon(Number(msg.params.expiresInSecs ?? 0));
    } else if (msg.method === "auth.session_updated" && msg.params) {
      const exp = Number(msg.params.sessionExpiresAtMs ?? 0);
      if (exp > 0) {
        this.callbacks.onAuthSessionUpdated(exp);
      }
    }
  }
}
