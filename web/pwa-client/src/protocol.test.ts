import { describe, expect, it } from "vitest";
import {
  decodeFrame,
  encodeControlRpc,
  encodeFlowAck,
  encodeHeartbeat,
  encodePtyStdin,
  FrameType,
  InputAckStatus,
  InputMode,
} from "./protocol";

describe("MLCA Wire Protocol v1 TypeScript Codec", () => {
  it("encodes 0x02 PTY_STDIN with exact 18-byte Big-Endian header", () => {
    const payload = new TextEncoder().encode("ls\r");
    const frame = encodePtyStdin(42, 7n, 99, InputMode.BracketedPaste, payload);
    expect(frame.length).toBe(18 + 3);
    const view = new DataView(frame.buffer);
    expect(view.getUint8(0)).toBe(0x02);
    expect(view.getUint32(1, false)).toBe(42);
    expect(view.getBigUint64(5, false)).toBe(7n);
    expect(view.getUint32(13, false)).toBe(99);
    expect(view.getUint8(17)).toBe(0x01);
    expect(new TextDecoder().decode(frame.subarray(18))).toBe("ls\r");
  });

  it("encodes 0x04 FLOW_ACK with exact 13-byte layout", () => {
    const frame = encodeFlowAck(1, 9200n);
    expect(frame.length).toBe(13);
    const view = new DataView(frame.buffer);
    expect(view.getUint8(0)).toBe(0x04);
    expect(view.getUint32(1, false)).toBe(1);
    expect(view.getBigUint64(5, false)).toBe(9200n);
  });

  it("decodes 0x03 SCREEN_SNAPSHOT with exact 34-byte header and flags", () => {
    const payload = new TextEncoder().encode("\x1bcREADY");
    const raw = new Uint8Array(34 + payload.length);
    const view = new DataView(raw.buffer);
    view.setUint8(0, 0x03);
    view.setUint32(1, 3, false);
    view.setBigUint64(5, 9200n, false);
    view.setBigUint64(13, 123456n, false);
    view.setBigUint64(21, 5n, false);
    view.setUint16(29, 88, false);
    view.setUint16(31, 34, false);
    view.setUint8(33, 0x02); // altScreen = true, zstd = false
    raw.set(payload, 34);

    const decoded = decodeFrame(raw);
    expect(decoded.type).toBe(FrameType.ScreenSnapshot);
    if (decoded.type === FrameType.ScreenSnapshot) {
      expect(decoded.sessionId).toBe(3);
      expect(decoded.wireSeq).toBe(9200n);
      expect(decoded.ptyOffset).toBe(123456n);
      expect(decoded.screenGen).toBe(5n);
      expect(decoded.cols).toBe(88);
      expect(decoded.rows).toBe(34);
      expect(decoded.zstdCompressed).toBe(false);
      expect(decoded.altScreen).toBe(true);
      expect(new TextDecoder().decode(decoded.payload)).toBe("\x1bcREADY");
    }
  });

  it("decodes 0x05 INPUT_ACK including RejectedSyncPending and AmbiguousPartial", () => {
    for (const status of [
      InputAckStatus.Delivered,
      InputAckStatus.RejectedSyncPending,
      InputAckStatus.AmbiguousPartial,
    ]) {
      const raw = new Uint8Array(10);
      const view = new DataView(raw.buffer);
      view.setUint8(0, 0x05);
      view.setUint32(1, 9, false);
      view.setUint32(5, 77, false);
      view.setUint8(9, status);
      const decoded = decodeFrame(raw);
      expect(decoded).toEqual({
        type: FrameType.InputAck,
        sessionId: 9,
        clientInputId: 77,
        status,
      });
    }
  });

  it("roundtrips 0x10 CONTROL_RPC and 0xFE/0xFF heartbeats", () => {
    const rpcBytes = encodeControlRpc({ jsonrpc: "2.0", id: 1, method: "session.list" });
    const decodedRpc = decodeFrame(rpcBytes);
    expect(decodedRpc.type).toBe(FrameType.ControlRpc);
    if (decodedRpc.type === FrameType.ControlRpc) {
      expect(JSON.parse(decodedRpc.json).method).toBe("session.list");
    }

    const ping = encodeHeartbeat(FrameType.Ping, 1796659200123n);
    expect(ping.length).toBe(9);
    expect(decodeFrame(ping)).toEqual({
      type: FrameType.Ping,
      timestampMs: 1796659200123n,
    });
  });

  it("decodes 0x20 PLUGIN_READONLY unidirectional 14-byte header and payload", () => {
    const payload = new TextEncoder().encode("{\"turn\":1}\n");
    const raw = new Uint8Array(14 + payload.length);
    const view = new DataView(raw.buffer);
    view.setUint8(0, 0x20);
    view.setUint32(1, 7, false);
    view.setBigUint64(5, 4096n, false);
    view.setUint8(13, 0x01); // EOF = true
    raw.set(payload, 14);

    const decoded = decodeFrame(raw);
    expect(decoded.type).toBe(FrameType.PluginReadonly);
    if (decoded.type === FrameType.PluginReadonly) {
      expect(decoded.streamId).toBe(7);
      expect(decoded.byteOffset).toBe(4096n);
      expect(decoded.eof).toBe(true);
      expect(new TextDecoder().decode(decoded.payload)).toBe("{\"turn\":1}\n");
    }
  });
});
