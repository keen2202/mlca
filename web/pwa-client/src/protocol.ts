// MLCA Wire Protocol v1 — exact Big-Endian binary codec (`docs/03-wire-protocol-spec.md §2.2`)

export const WS_SUBPROTOCOL = "mlca.v1";
export const WS_CLOSE_DEVICE_REVOKED = 4401;
export const WS_CLOSE_SESSION_EXPIRED = 4403;
export const WS_CLOSE_PROTOCOL_VIOLATION = 4408;
export const MAX_DISPLAY_PAYLOAD_BYTES = 8 * 1024 * 1024;

export const FrameType = {
  PtyStdout: 0x01,
  PtyStdin: 0x02,
  ScreenSnapshot: 0x03,
  FlowAck: 0x04,
  InputAck: 0x05,
  ControlRpc: 0x10,
  PluginReadonly: 0x20,
  Ping: 0xfe,
  Pong: 0xff,
} as const;

export const InputMode = {
  RawBytes: 0x00,
  BracketedPaste: 0x01,
} as const;
export type InputModeValue = (typeof InputMode)[keyof typeof InputMode];

export const InputAckStatus = {
  Delivered: 0x00,
  RejectedViewOnly: 0x01,
  RejectedNotWriter: 0x02,
  RejectedSessionDead: 0x03,
  RejectedRateLimited: 0x04,
  RejectedSyncPending: 0x05,
  AmbiguousPartial: 0x06,
} as const;
export type InputAckStatusValue = (typeof InputAckStatus)[keyof typeof InputAckStatus];

export interface RegisteredWorkspace {
  workspaceId: string;
  displayName: string;
  environmentLabel: string;
}

export interface RegisteredTool {
  toolId: string;
  displayName: string;
  family: "codex" | "claude-code" | "antigravity" | "dsh" | "custom";
  compatibleWorkspaces: string[];
}

export interface ExitNodeWarning {
  active: boolean;
  message: string;
}

export interface CatalogListResult {
  workspaces: RegisteredWorkspace[];
  tools: RegisteredTool[];
  workspaceRoles: Record<string, Array<"view" | "write" | "manage">>;
  sessionExpiresAtMs: number;
  exitNodeWarning?: ExitNodeWarning;
  readonlyTranscriptEnabled?: boolean;
  singleWindowPreviewEnabled?: boolean;
  /** Stage 3 Gate-2A separate Web Origin URL for DSH official Web (`https://<fqdn>:<dsh_port>`). */
  dshWebOrigin?: string;
  /** Stage 3 Gate-3 kernel-sandboxed external plugins enabled on this host. */
  externalPluginsEnabled?: boolean;
}

export interface WindowGrantSummary {
  workspaceId: string;
  windowId: string;
  windowTitle: string;
  width: number;
  height: number;
  allowClipboard: boolean;
  allowClick: boolean;
}

export interface WindowStatusResult {
  activeGrant: WindowGrantSummary | null;
}

export interface WindowCaptureResult {
  streamId: number;
  windowId: string;
  width: number;
  height: number;
  mimeType: string;
  byteLen: number;
}

export type WindowClickButton = "left" | "right" | "middle";

export interface PluginSummary {
  pluginId: string;
  displayName: string;
  version: string;
  hasView: boolean;
  timeoutSecs: number;
  maxOutputBytes: number;
  allowedWorkspaces: string[];
}

export interface PluginListResult {
  workspaceId: string;
  plugins: PluginSummary[];
}

export interface PluginRunResult {
  streamId: number;
  pluginId: string;
  exitCode: number | null;
  contentType: string;
  byteLen: number;
  truncated: boolean;
}

export interface TranscriptEntry {
  relativePath: string;
  sizeBytes: number;
  modifiedUnixMs: number;
}

export interface TranscriptListResult {
  workspaceId: string;
  entries: TranscriptEntry[];
}

export interface TranscriptReadResult {
  streamId: number;
  relativePath: string;
  byteOffset: number;
  byteLen: number;
  totalSizeBytes: number;
  eof: boolean;
}

export interface SessionSummary {
  sessionId: number;
  workspaceId: string;
  toolId: string;
  title: string;
  cols: number;
  rows: number;
  screenGen: number;
  createdAtUnixMs: number;
  state: "starting" | "active" | "quiet" | "exited";
  exitCode: number | null;
  attentionHint: "none" | "maybe_waiting_input";
  writeLease: {
    leaseEpoch: number;
    hasActiveWriter: boolean;
    youAreWriter: boolean;
    writerReady: boolean;
    youCanAcquire: boolean;
  };
}

export interface AcquireWriteResult {
  leaseEpoch: number;
  writerState: "sync_pending" | "ready";
  syncWireSeq: number;
}

export interface ResizeResult {
  cols: number;
  rows: number;
  screenGen: number;
  writerState: "sync_pending" | "ready";
  syncWireSeq?: number;
}

export type DecodedFrame =
  | {
      type: typeof FrameType.PtyStdout;
      sessionId: number;
      wireSeq: bigint;
      ptyOffset: bigint;
      screenGen: bigint;
      payload: Uint8Array;
    }
  | {
      type: typeof FrameType.ScreenSnapshot;
      sessionId: number;
      wireSeq: bigint;
      ptyOffset: bigint;
      screenGen: bigint;
      cols: number;
      rows: number;
      zstdCompressed: boolean;
      altScreen: boolean;
      payload: Uint8Array;
    }
  | {
      type: typeof FrameType.InputAck;
      sessionId: number;
      clientInputId: number;
      status: InputAckStatusValue;
    }
  | {
      type: typeof FrameType.ControlRpc;
      json: string;
    }
  | {
      type: typeof FrameType.PluginReadonly;
      streamId: number;
      byteOffset: bigint;
      eof: boolean;
      payload: Uint8Array;
    }
  | {
      type: typeof FrameType.Ping;
      timestampMs: bigint;
    }
  | {
      type: typeof FrameType.Pong;
      timestampMs: bigint;
    };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function encodePtyStdin(
  sessionId: number,
  leaseEpoch: bigint,
  clientInputId: number,
  inputMode: InputModeValue,
  payload: Uint8Array
): Uint8Array {
  const buf = new Uint8Array(18 + payload.length);
  const view = new DataView(buf.buffer);
  view.setUint8(0, FrameType.PtyStdin);
  view.setUint32(1, sessionId, false);
  view.setBigUint64(5, leaseEpoch, false);
  view.setUint32(13, clientInputId, false);
  view.setUint8(17, inputMode);
  buf.set(payload, 18);
  return buf;
}

export function encodeFlowAck(sessionId: number, ackedWireBytes: bigint): Uint8Array {
  const buf = new Uint8Array(13);
  const view = new DataView(buf.buffer);
  view.setUint8(0, FrameType.FlowAck);
  view.setUint32(1, sessionId, false);
  view.setBigUint64(5, ackedWireBytes, false);
  return buf;
}

export function encodeControlRpc(obj: unknown): Uint8Array {
  const encoded = textEncoder.encode(JSON.stringify(obj));
  const buf = new Uint8Array(1 + encoded.length);
  buf[0] = FrameType.ControlRpc;
  buf.set(encoded, 1);
  return buf;
}

export function encodeHeartbeat(
  type: typeof FrameType.Ping | typeof FrameType.Pong,
  timestampMs: bigint
): Uint8Array {
  const buf = new Uint8Array(9);
  const view = new DataView(buf.buffer);
  view.setUint8(0, type);
  view.setBigUint64(1, timestampMs, false);
  return buf;
}

export function decodeFrame(raw: ArrayBuffer | Uint8Array): DecodedFrame {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.length === 0) {
    throw new Error("empty wire frame");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const frameType = view.getUint8(0);

  switch (frameType) {
    case FrameType.PtyStdout: {
      if (bytes.length < 29) {
        throw new Error(`PTY_STDOUT too short: ${bytes.length}`);
      }
      return {
        type: FrameType.PtyStdout,
        sessionId: view.getUint32(1, false),
        wireSeq: view.getBigUint64(5, false),
        ptyOffset: view.getBigUint64(13, false),
        screenGen: view.getBigUint64(21, false),
        payload: bytes.subarray(29),
      };
    }
    case FrameType.ScreenSnapshot: {
      if (bytes.length < 34) {
        throw new Error(`SCREEN_SNAPSHOT too short: ${bytes.length}`);
      }
      const flags = view.getUint8(33);
      return {
        type: FrameType.ScreenSnapshot,
        sessionId: view.getUint32(1, false),
        wireSeq: view.getBigUint64(5, false),
        ptyOffset: view.getBigUint64(13, false),
        screenGen: view.getBigUint64(21, false),
        cols: view.getUint16(29, false),
        rows: view.getUint16(31, false),
        zstdCompressed: (flags & 0x01) !== 0,
        altScreen: (flags & 0x02) !== 0,
        payload: bytes.subarray(34),
      };
    }
    case FrameType.InputAck: {
      if (bytes.length !== 10) {
        throw new Error(`INPUT_ACK invalid length: ${bytes.length}`);
      }
      return {
        type: FrameType.InputAck,
        sessionId: view.getUint32(1, false),
        clientInputId: view.getUint32(5, false),
        status: view.getUint8(9) as InputAckStatusValue,
      };
    }
    case FrameType.ControlRpc: {
      return {
        type: FrameType.ControlRpc,
        json: textDecoder.decode(bytes.subarray(1)),
      };
    }
    case FrameType.PluginReadonly: {
      if (bytes.length < 14) {
        throw new Error(`PLUGIN_READONLY too short: ${bytes.length}`);
      }
      const flags = view.getUint8(13);
      if ((flags & ~0x01) !== 0) {
        throw new Error(`PLUGIN_READONLY invalid flags: 0x${flags.toString(16)}`);
      }
      return {
        type: FrameType.PluginReadonly,
        streamId: view.getUint32(1, false),
        byteOffset: view.getBigUint64(5, false),
        eof: (flags & 0x01) !== 0,
        payload: bytes.subarray(14),
      };
    }
    case FrameType.Ping: {
      if (bytes.length !== 9) {
        throw new Error(`PING invalid length: ${bytes.length}`);
      }
      return {
        type: FrameType.Ping,
        timestampMs: view.getBigUint64(1, false),
      };
    }
    case FrameType.Pong: {
      if (bytes.length !== 9) {
        throw new Error(`PONG invalid length: ${bytes.length}`);
      }
      return {
        type: FrameType.Pong,
        timestampMs: view.getBigUint64(1, false),
      };
    }
    default:
      throw new Error(`unsupported server frame type: 0x${frameType.toString(16)}`);
  }
}
