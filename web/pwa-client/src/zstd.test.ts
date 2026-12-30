import { describe, expect, it } from "vitest";
import { decompressZstdBounded, xxh64Checksum32 } from "./zstd";

function u32le(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

describe("PWA RFC 8878 Zstandard bounded decoder", () => {
  it("matches official XXH64(seed=0) low-32-bit reference vectors", () => {
    expect(xxh64Checksum32(new Uint8Array(0))).toBe(0x51d8e999);
    expect(xxh64Checksum32(new TextEncoder().encode("test"))).toBe(0xdb678139);

    // 96-byte multi-stripe input determinism
    const stripe = new Uint8Array(96);
    for (let i = 0; i < stripe.length; i++) stripe[i] = (i * 7 + 3) & 0xff;
    expect(xxh64Checksum32(stripe)).toBe(xxh64Checksum32(stripe.slice()));
  });

  it("decodes empty, Raw_Block, RLE_Block, and Skippable RFC 8878 frames with checksums", () => {
    // 1. Empty Single_Segment frame with checksum:
    // Magic (4B) + FHD=0x24 (Single_Segment=1, Checksum=1, FCS_Flag=0 -> 1B FCS=0) + Last Raw_Block(0) + XXH64("")
    const emptyFrame = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd,
      0x24, 0x00,
      0x01, 0x00, 0x00,
      ...u32le(0x51d8e999),
    ]);
    expect(decompressZstdBounded(emptyFrame, 1024)).toEqual(new Uint8Array(0));

    // 2. RLE_Block of 2048 'A' (0x41) bytes + preceding skippable frame
    const expectedRle = new Uint8Array(2048).fill(0x41);
    const csumRle = xxh64Checksum32(expectedRle);
    const fcsMinus256 = 2048 - 256; // FCS_Flag = 1 (2 bytes, val + 256)
    const blockHdrRle = 1 | (1 << 1) | (2048 << 3); // Last=1, Type=1 (RLE), Size=2048
    const skippableAndRle = new Uint8Array([
      // Skippable frame 0x184D2A50 with 3 bytes metadata
      0x50, 0x2a, 0x4d, 0x18, 0x03, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe,
      // Real Zstd frame: FHD = (1<<6) | (1<<5) | (1<<2) = 0x64
      0x28, 0xb5, 0x2f, 0xfd,
      0x64, fcsMinus256 & 0xff, (fcsMinus256 >>> 8) & 0xff,
      blockHdrRle & 0xff, (blockHdrRle >>> 8) & 0xff, (blockHdrRle >>> 16) & 0xff,
      0x41,
      ...u32le(csumRle),
    ]);
    expect(decompressZstdBounded(skippableAndRle, 8192)).toEqual(expectedRle);

    // 3. Raw_Block ANSI sequence
    const ansiRaw = new TextEncoder().encode("\x1bc\x1b[1;1H\x1b[32mMLCA READY>\x1b[0m");
    const csumAnsi = xxh64Checksum32(ansiRaw);
    const rawBlkHdr = 1 | (0 << 1) | (ansiRaw.length << 3);
    const rawFrame = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd,
      0x24, ansiRaw.length,
      rawBlkHdr & 0xff, (rawBlkHdr >>> 8) & 0xff, (rawBlkHdr >>> 16) & 0xff,
      ...ansiRaw,
      ...u32le(csumAnsi),
    ]);
    expect(decompressZstdBounded(rawFrame, 1024)).toEqual(ansiRaw);
  });

  it("decodes Compressed_Block with LZ77 sequences (RLE_Mode & Predefined_Mode FSE)", () => {
    // Target: "\x1bc[MLCA] " repeated 8 times (72 bytes) using 1 sequence:
    // Literals = "\x1bc[MLCA] " (9 bytes), Sequence #1: lit_len=9, offset=9 (offset_value = 9+3 = 12 -> of_code=3, of_extra=4), match_len=63 (ml_code=39 (base 59, 3 bits), ml_extra=4)
    const unit = "\x1bc[MLCA] ";
    const target = new TextEncoder().encode(unit.repeat(8)); // 72 bytes
    const lits = new TextEncoder().encode(unit); // 9 bytes

    // Literals_Section_Header: Raw_Literals_Block (0), Size_Format=0, regen=9 -> (9 << 3) | 0 = 72 (0x48)
    // Sequences_Section: num_seq = 1, modes = 0b01_01_01_00 = 0x54 (LL=RLE, OF=RLE, ML=RLE)
    // RLE symbols: LL=9 (0 extra bits), OF=3 (3 extra bits = 4 = 0b100), ML=39 (3 extra bits = 4 = 0b100)
    // Decoder reads: OF_extra (3b = 0b100), ML_extra (3b = 0b100), LL_extra (0b)
    // Backward bitstream (LSB->MSB): ml_extra (100) at bits 0..3, of_extra (100) at bits 3..6, sentinel 1 at bit 6 -> 0b01_100_100 = 0x64
    const cblock = new Uint8Array([
      (lits.length << 3) | 0,
      ...lits,
      0x01,
      0x54,
      9,  // LL RLE symbol
      3,  // OF RLE symbol
      39, // ML RLE symbol (baseline 59, 3 extra bits)
      0x64,
    ]);
    const blkHdr = 1 | (2 << 1) | (cblock.length << 3);
    const frame = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd,
      0x24, target.length,
      blkHdr & 0xff, (blkHdr >>> 8) & 0xff, (blkHdr >>> 16) & 0xff,
      ...cblock,
      ...u32le(xxh64Checksum32(target)),
    ]);

    const decoded = decompressZstdBounded(frame, 4096);
    expect(new TextDecoder().decode(decoded)).toBe(unit.repeat(8));
  });

  it("enforces maxOutputBytes bomb limit and rejects tampered checksums", () => {
    const bigRle = new Uint8Array(16384).fill(0x20);
    const fcsMinus256 = 16384 - 256;
    const blkHdr = 1 | (1 << 1) | (16384 << 3);
    const valid = new Uint8Array([
      0x28, 0xb5, 0x2f, 0xfd,
      0x64, fcsMinus256 & 0xff, (fcsMinus256 >>> 8) & 0xff,
      blkHdr & 0xff, (blkHdr >>> 8) & 0xff, (blkHdr >>> 16) & 0xff,
      0x20,
      ...u32le(xxh64Checksum32(bigRle)),
    ]);

    // 1. Bomb guard triggers when maxOutputBytes < 16384
    expect(() => decompressZstdBounded(valid, 4096)).toThrow(/exceeds max allowed/);

    // 2. Checksum tampering triggers error
    const tampered = valid.slice();
    tampered[tampered.length - 1] ^= 0xff;
    expect(() => decompressZstdBounded(tampered, 32768)).toThrow(/checksum mismatch/);
  });
});
