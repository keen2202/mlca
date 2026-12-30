// Pure-TypeScript, zero-dependency RFC 8878 Zstandard (Zstd) bounded decoder
// for `0x03 SCREEN_SNAPSHOT` frames (`docs/03-wire-protocol-spec.md §2.2 (3)`).

export const ZSTD_MAGIC_NUMBER = 0xfd2fb528;
const ZSTD_SKIPPABLE_MAGIC_MIN = 0x184d2a50;
const ZSTD_SKIPPABLE_MAGIC_MAX = 0x184d2a5f;
const ZSTD_MAX_BLOCK_SIZE = 128 * 1024;
const MAX_ALLOWED_WINDOW_BYTES = 16 * 1024 * 1024;

const PRIME64_1 = 0x9e3779b185ebca87n;
const PRIME64_2 = 0xc2b2ae3d27d4eb4fn;
const PRIME64_3 = 0x165667b19e3779f9n;
const PRIME64_4 = 0x85ebca77c2b2ae63n;
const PRIME64_5 = 0x27d4eb2f165667c5n;
const MASK64 = 0xffffffffffffffffn;

function rotl64(x: bigint, r: bigint): bigint {
  const v = x & MASK64;
  return ((v << r) | (v >> (64n - r))) & MASK64;
}

function xxh64Round(acc: bigint, input: bigint): bigint {
  const sum = (acc + ((input * PRIME64_2) & MASK64)) & MASK64;
  return (rotl64(sum, 31n) * PRIME64_1) & MASK64;
}

function xxh64MergeRound(acc: bigint, val: bigint): bigint {
  const v = xxh64Round(0n, val);
  const x = acc ^ v;
  return (((x * PRIME64_1) & MASK64) + PRIME64_4) & MASK64;
}

function readU64LE(buf: Uint8Array, off: number): bigint {
  let res = 0n;
  for (let i = 0; i < 8; i++) {
    res |= BigInt(buf[off + i]) << BigInt(i * 8);
  }
  return res;
}

function readU32LE(buf: Uint8Array, off: number): number {
  return (
    (buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)) >>>
    0
  );
}

/** Computes low 32 bits of `XXH64(input, seed = 0)` per RFC 8878 §3.1.1.1. */
export function xxh64Checksum32(input: Uint8Array): number {
  const len = input.length;
  let p = 0;
  let h64: bigint;

  if (len >= 32) {
    let v1 = (PRIME64_1 + PRIME64_2) & MASK64;
    let v2 = PRIME64_2;
    let v3 = 0n;
    let v4 = (0n - PRIME64_1) & MASK64;
    while (p + 32 <= len) {
      v1 = xxh64Round(v1, readU64LE(input, p));
      v2 = xxh64Round(v2, readU64LE(input, p + 8));
      v3 = xxh64Round(v3, readU64LE(input, p + 16));
      v4 = xxh64Round(v4, readU64LE(input, p + 24));
      p += 32;
    }
    h64 =
      (rotl64(v1, 1n) +
        rotl64(v2, 7n) +
        rotl64(v3, 12n) +
        rotl64(v4, 18n)) &
      MASK64;
    h64 = xxh64MergeRound(h64, v1);
    h64 = xxh64MergeRound(h64, v2);
    h64 = xxh64MergeRound(h64, v3);
    h64 = xxh64MergeRound(h64, v4);
  } else {
    h64 = PRIME64_5;
  }

  h64 = (h64 + BigInt(len)) & MASK64;

  while (p + 8 <= len) {
    const k1 = xxh64Round(0n, readU64LE(input, p));
    h64 ^= k1;
    h64 = (((rotl64(h64, 27n) * PRIME64_1) & MASK64) + PRIME64_4) & MASK64;
    p += 8;
  }

  if (p + 4 <= len) {
    const k1 = (BigInt(readU32LE(input, p)) * PRIME64_1) & MASK64;
    h64 ^= k1;
    h64 = (((rotl64(h64, 23n) * PRIME64_2) & MASK64) + PRIME64_3) & MASK64;
    p += 4;
  }

  while (p < len) {
    const k1 = (BigInt(input[p]) * PRIME64_5) & MASK64;
    h64 ^= k1;
    h64 = (rotl64(h64, 11n) * PRIME64_1) & MASK64;
    p += 1;
  }

  h64 ^= h64 >> 33n;
  h64 = (h64 * PRIME64_2) & MASK64;
  h64 ^= h64 >> 29n;
  h64 = (h64 * PRIME64_3) & MASK64;
  h64 ^= h64 >> 32n;

  return Number(h64 & 0xffffffffn) >>> 0;
}

const LL_BITS = [
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6,
  7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const LL_BASELINES = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28,
  32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const ML_BITS = [
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13,
  14, 15, 16,
];
const ML_BASELINES = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
  24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59,
  67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
];

const LL_DEFAULT_NORM = [
  4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3,
  2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
];
const ML_DEFAULT_NORM = [
  1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1,
  -1, -1, -1,
];
const OF_DEFAULT_NORM = [
  1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1,
  -1, -1, -1, -1,
];

interface FseEntry {
  symbol: number;
  nbBits: number;
  newStateBase: number;
}

interface FseTable {
  accuracyLog: number;
  entries: FseEntry[];
}

function highestBitIndex(v: number): number {
  return 31 - Math.clz32(v);
}

function buildFseRleTable(symbol: number): FseTable {
  return {
    accuracyLog: 0,
    entries: [{ symbol, nbBits: 0, newStateBase: 0 }],
  };
}

function buildFseTableFromNormalized(
  accuracyLog: number,
  norm: number[],
  maxSymbolLimit: number
): FseTable {
  if (
    accuracyLog < 5 ||
    accuracyLog > 9 ||
    norm.length === 0 ||
    norm.length > maxSymbolLimit + 1
  ) {
    throw new Error("Invalid FSE table parameters");
  }
  const tableSize = 1 << accuracyLog;
  const tableMask = tableSize - 1;
  const step = (tableSize >> 1) + (tableSize >> 3) + 3;

  const symbols = new Uint8Array(tableSize);
  const symbolNext = new Uint16Array(norm.length);
  let highThreshold = tableSize;
  let sum = 0;

  for (let s = 0; s < norm.length; s++) {
    const cnt = norm[s];
    if (cnt === -1) {
      if (highThreshold === 0) throw new Error("FSE low-prob overflow");
      highThreshold -= 1;
      symbols[highThreshold] = s;
      symbolNext[s] = 1;
      sum += 1;
    } else if (cnt > 0) {
      symbolNext[s] = cnt;
      sum += cnt;
    } else if (cnt < -1) {
      throw new Error("Invalid FSE count");
    }
  }
  if (sum !== tableSize) {
    throw new Error("FSE normalized sum mismatch");
  }

  let pos = 0;
  for (let s = 0; s < norm.length; s++) {
    const cnt = norm[s];
    if (cnt > 0) {
      for (let i = 0; i < cnt; i++) {
        symbols[pos] = s;
        pos = (pos + step) & tableMask;
        while (pos >= highThreshold) {
          pos = (pos + step) & tableMask;
        }
      }
    }
  }
  if (pos !== 0) {
    throw new Error("FSE symbol spread misalignment");
  }

  const entries: FseEntry[] = new Array(tableSize);
  for (let i = 0; i < tableSize; i++) {
    const sym = symbols[i];
    const nextVal = symbolNext[sym];
    symbolNext[sym] += 1;
    const highBit = highestBitIndex(nextVal);
    const nbBits = accuracyLog - highBit;
    const newStateBase = (nextVal << nbBits) - tableSize;
    entries[i] = { symbol: sym, nbBits, newStateBase };
  }
  return { accuracyLog, entries };
}

class BackwardBitReader {
  bitsRemaining: number;

  constructor(private readonly data: Uint8Array) {
    if (data.length === 0) {
      throw new Error("Empty backward bitstream");
    }
    const last = data[data.length - 1];
    if (last === 0) {
      throw new Error("Zero sentinel byte in backward bitstream");
    }
    const sentinelPos = highestBitIndex(last);
    this.bitsRemaining = (data.length - 1) * 8 + sentinelPos;
  }

  readBits(width: number): number {
    if (width === 0) return 0;
    if (width > 32 || width > this.bitsRemaining) {
      throw new Error("Backward bitstream underflow");
    }
    const startBit = this.bitsRemaining - width;
    this.bitsRemaining = startBit;
    const byteIdx = Math.floor(startBit / 8);
    const bitOffset = startBit % 8;

    let acc = 0n;
    for (let i = 0; i < 5; i++) {
      if (byteIdx + i < this.data.length) {
        acc |= BigInt(this.data[byteIdx + i]) << BigInt(i * 8);
      }
    }
    const mask = width === 32 ? 0xffffffffn : (1n << BigInt(width)) - 1n;
    return Number((acc >> BigInt(bitOffset)) & mask) >>> 0;
  }
}

class ForwardBitReader {
  bitPos = 0;
  constructor(private readonly data: Uint8Array) {}

  peekBits(width: number): number {
    if (width === 0) return 0;
    const byteIdx = Math.floor(this.bitPos / 8);
    const bitOff = this.bitPos % 8;
    let acc = 0n;
    for (let i = 0; i < 5; i++) {
      if (byteIdx + i < this.data.length) {
        acc |= BigInt(this.data[byteIdx + i]) << BigInt(i * 8);
      }
    }
    const mask = width >= 32 ? 0xffffffffn : (1n << BigInt(width)) - 1n;
    return Number((acc >> BigInt(bitOff)) & mask) >>> 0;
  }

  consumeBits(width: number): void {
    if (this.bitPos + width > this.data.length * 8) {
      throw new Error("FSE header bitstream overflow");
    }
    this.bitPos += width;
  }

  bytesConsumed(): number {
    return Math.ceil(this.bitPos / 8);
  }
}

function readFseCompressedTable(
  src: Uint8Array,
  maxSymbolLimit: number,
  maxAccuracyLog: number
): [FseTable, number] {
  if (src.length === 0) throw new Error("Truncated FSE header");
  const br = new ForwardBitReader(src);
  const accuracyLog = br.peekBits(4) + 5;
  br.consumeBits(4);
  if (accuracyLog > maxAccuracyLog) {
    throw new Error("FSE accuracyLog exceeds maximum");
  }
  const tableSize = 1 << accuracyLog;
  let remaining = tableSize + 1;
  let threshold = tableSize;
  let nbBits = accuracyLog + 1;
  const norm: number[] = [];
  let prevZero = false;

  while (remaining > 1 && norm.length <= maxSymbolLimit) {
    if (prevZero) {
      while (true) {
        const rep = br.peekBits(2);
        br.consumeBits(2);
        for (let i = 0; i < rep; i++) {
          norm.push(0);
          if (norm.length > maxSymbolLimit + 1) {
            throw new Error("FSE zero-repeat symbol overflow");
          }
        }
        if (rep < 3) break;
      }
      if (norm.length > maxSymbolLimit) break;
    }

    const maxVal = 2 * threshold - 1 - remaining;
    const peek = br.peekBits(nbBits);
    const lowMask = threshold - 1;
    let count: number;
    if ((peek & lowMask) < maxVal) {
      br.consumeBits(nbBits - 1);
      count = peek & lowMask;
    } else {
      br.consumeBits(nbBits);
      count = peek >= threshold ? peek - maxVal : peek;
    }

    const prob = count - 1;
    if (prob === -1) {
      remaining -= 1;
    } else if (prob > 0) {
      remaining -= prob;
    } else if (prob < -1) {
      throw new Error("Invalid FSE probability");
    }
    norm.push(prob);
    prevZero = prob === 0;

    while (remaining < threshold && nbBits > 1) {
      nbBits -= 1;
      threshold >>= 1;
    }
  }

  if (remaining !== 1) {
    throw new Error("FSE table sum mismatch");
  }
  return [
    buildFseTableFromNormalized(accuracyLog, norm, maxSymbolLimit),
    br.bytesConsumed(),
  ];
}

interface HuffmanTable {
  maxBits: number;
  symbols: Uint8Array;
  numBits: Uint8Array;
}

function buildHuffmanFromWeights(weights: number[]): HuffmanTable {
  if (weights.length === 0 || weights.length > 256) {
    throw new Error("Invalid Huffman weights");
  }
  let weightSum = 0;
  for (const w of weights) {
    if (w > 11) throw new Error("Huffman weight > 11");
    if (w > 0) weightSum += 1 << (w - 1);
  }
  if (weightSum === 0) throw new Error("Zero Huffman weights");
  const maxBits = highestBitIndex(weightSum) + 1;
  if (maxBits > 11) throw new Error("Huffman maxBits > 11");
  const totalPower = 1 << maxBits;
  const leftOver = totalPower - weightSum;
  if (leftOver <= 0 || (leftOver & (leftOver - 1)) !== 0) {
    throw new Error("Invalid Huffman leftover");
  }
  const lastWeight = Math.imul(1, highestBitIndex(leftOver) + 1);
  const allWeights = [...weights, lastWeight];
  if (allWeights.length > 256) throw new Error("Huffman > 256 symbols");

  const tableLen = 1 << maxBits;
  const symbols = new Uint8Array(tableLen);
  const numBits = new Uint8Array(tableLen);
  let nextCode = 0;
  for (let w = 1; w <= maxBits; w++) {
    const nb = maxBits + 1 - w;
    const span = 1 << (w - 1);
    for (let sym = 0; sym < allWeights.length; sym++) {
      if (allWeights[sym] === w) {
        if (nextCode + span > tableLen) throw new Error("Huffman table overflow");
        symbols.fill(sym, nextCode, nextCode + span);
        numBits.fill(nb, nextCode, nextCode + span);
        nextCode += span;
      }
    }
  }
  if (nextCode !== tableLen) throw new Error("Incomplete Huffman table");
  return { maxBits, symbols, numBits };
}

function parseHuffmanTree(src: Uint8Array): [HuffmanTable, number] {
  if (src.length === 0) throw new Error("Truncated Huffman tree");
  const hdr = src[0];
  if (hdr >= 128) {
    const numSyms = hdr - 127;
    const needed = Math.ceil(numSyms / 2);
    if (src.length < 1 + needed) throw new Error("Truncated direct Huffman weights");
    const weights: number[] = [];
    for (let i = 0; i < numSyms; i++) {
      const b = src[1 + Math.floor(i / 2)];
      weights.push(i % 2 === 0 ? b >> 4 : b & 0x0f);
    }
    return [buildHuffmanFromWeights(weights), 1 + needed];
  }

  const compSize = hdr;
  if (compSize === 0 || src.length < 1 + compSize) {
    throw new Error("Truncated FSE Huffman tree");
  }
  const sub = src.subarray(1, 1 + compSize);
  const [fse, fseHdrLen] = readFseCompressedTable(sub, 12, 6);
  if (fseHdrLen >= sub.length) throw new Error("Missing Huffman FSE stream");
  const br = new BackwardBitReader(sub.subarray(fseHdrLen));
  let st1 = br.readBits(fse.accuracyLog);
  let st2 = br.readBits(fse.accuracyLog);
  const weights: number[] = [];
  while (true) {
    const e1 = fse.entries[st1];
    weights.push(e1.symbol);
    if (weights.length > 255) throw new Error("Too many Huffman weights");
    if (e1.nbBits > br.bitsRemaining) {
      weights.push(fse.entries[st2].symbol);
      break;
    }
    st1 = e1.newStateBase + br.readBits(e1.nbBits);

    const e2 = fse.entries[st2];
    weights.push(e2.symbol);
    if (weights.length > 255) throw new Error("Too many Huffman weights");
    if (e2.nbBits > br.bitsRemaining) {
      weights.push(fse.entries[st1].symbol);
      break;
    }
    st2 = e2.newStateBase + br.readBits(e2.nbBits);
  }
  return [buildHuffmanFromWeights(weights), 1 + compSize];
}

function decodeHuffmanSingleStream(
  huff: HuffmanTable,
  stream: Uint8Array,
  dst: Uint8Array,
  dstOffset: number,
  expectedLen: number
): void {
  const br = new BackwardBitReader(stream);
  let written = 0;
  while (br.bitsRemaining > 0) {
    const avail = Math.min(br.bitsRemaining, huff.maxBits);
    const shift = huff.maxBits - avail;
    const rawBits = br.readBits(avail);
    const idx = rawBits << shift;
    const sym = huff.symbols[idx];
    const nb = huff.numBits[idx];
    if (nb > avail) throw new Error("Truncated Huffman symbol");
    br.bitsRemaining += avail - nb;
    if (written >= expectedLen) throw new Error("Huffman literal overflow");
    dst[dstOffset + written] = sym;
    written += 1;
  }
  if (written !== expectedLen) throw new Error("Huffman literal length mismatch");
}

class GrowableBuffer {
  buf: Uint8Array;
  len = 0;

  constructor(initialCap: number, private readonly maxBytes: number) {
    this.buf = new Uint8Array(Math.min(Math.max(initialCap, 256), maxBytes));
  }

  private ensure(extra: number): void {
    const needed = this.len + extra;
    if (needed > this.maxBytes) {
      throw new Error(
        `Zstd decompressed size (${needed}) exceeds max allowed (${this.maxBytes})`
      );
    }
    if (needed <= this.buf.length) return;
    let nextCap = Math.max(this.buf.length * 2, needed);
    if (nextCap > this.maxBytes) nextCap = this.maxBytes;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.len), 0);
    this.buf = next;
  }

  appendBytes(slice: Uint8Array): void {
    this.ensure(slice.length);
    this.buf.set(slice, this.len);
    this.len += slice.length;
  }

  appendRepeated(byte: number, count: number): void {
    this.ensure(count);
    this.buf.fill(byte, this.len, this.len + count);
    this.len += count;
  }

  copyBackref(offset: number, matchLen: number): void {
    this.ensure(matchLen);
    const srcStart = this.len - offset;
    if (offset >= matchLen) {
      this.buf.copyWithin(this.len, srcStart, srcStart + matchLen);
      this.len += matchLen;
    } else {
      for (let i = 0; i < matchLen; i++) {
        this.buf[this.len + i] = this.buf[srcStart + i];
      }
      this.len += matchLen;
    }
  }

  finish(): Uint8Array {
    return this.buf.subarray(0, this.len);
  }
}

function updateRepeatOffsets(
  rep: [number, number, number],
  litLen: number,
  offsetValue: number
): number {
  if (offsetValue <= 0) throw new Error("Zero Zstd offset_value");
  if (offsetValue > 3) {
    const off = offsetValue - 3;
    rep[2] = rep[1];
    rep[1] = rep[0];
    rep[0] = off;
    return off;
  }
  if (litLen > 0) {
    if (offsetValue === 1) return rep[0];
    if (offsetValue === 2) {
      const off = rep[1];
      rep[1] = rep[0];
      rep[0] = off;
      return off;
    }
    const off = rep[2];
    rep[2] = rep[1];
    rep[1] = rep[0];
    rep[0] = off;
    return off;
  }
  if (offsetValue === 1) {
    const off = rep[1];
    rep[1] = rep[0];
    rep[0] = off;
    return off;
  }
  if (offsetValue === 2) {
    const off = rep[2];
    rep[2] = rep[1];
    rep[1] = rep[0];
    rep[0] = off;
    return off;
  }
  if (rep[0] <= 1) throw new Error("Invalid repeat_offset_1 - 1 == 0");
  const off = rep[0] - 1;
  rep[2] = rep[1];
  rep[1] = rep[0];
  rep[0] = off;
  return off;
}

interface FrameState {
  llPredef: FseTable;
  ofPredef: FseTable;
  mlPredef: FseTable;
  prevLl: FseTable | null;
  prevOf: FseTable | null;
  prevMl: FseTable | null;
  prevHuff: HuffmanTable | null;
}

const LL_PREDEF = buildFseTableFromNormalized(6, LL_DEFAULT_NORM, 35);
const OF_PREDEF = buildFseTableFromNormalized(5, OF_DEFAULT_NORM, 28);
const ML_PREDEF = buildFseTableFromNormalized(6, ML_DEFAULT_NORM, 52);

function decodeLiterals(
  cblock: Uint8Array,
  state: FrameState
): [Uint8Array, number] {
  const b0 = cblock[0];
  const litType = b0 & 0x03;
  const sizeFmt = (b0 >> 2) & 0x03;

  if (litType === 0 || litType === 1) {
    let regenSize: number;
    let hdrLen: number;
    if (sizeFmt === 0 || sizeFmt === 2) {
      regenSize = b0 >> 3;
      hdrLen = 1;
    } else if (sizeFmt === 1) {
      if (cblock.length < 2) throw new Error("Truncated 2-byte literal header");
      regenSize = (b0 >> 4) | (cblock[1] << 4);
      hdrLen = 2;
    } else {
      if (cblock.length < 3) throw new Error("Truncated 3-byte literal header");
      regenSize = (b0 >> 4) | (cblock[1] << 4) | (cblock[2] << 12);
      hdrLen = 3;
    }
    if (regenSize > ZSTD_MAX_BLOCK_SIZE) {
      throw new Error("Literals > 128 KiB");
    }
    if (litType === 0) {
      if (cblock.length < hdrLen + regenSize) {
        throw new Error("Truncated Raw_Literals_Block");
      }
      return [cblock.subarray(hdrLen, hdrLen + regenSize), hdrLen + regenSize];
    }
    if (cblock.length < hdrLen + 1) {
      throw new Error("Truncated RLE_Literals_Block");
    }
    const out = new Uint8Array(regenSize);
    out.fill(cblock[hdrLen]);
    return [out, hdrLen + 1];
  }

  let numStreams: number;
  let regenSize: number;
  let compSize: number;
  let hdrLen: number;
  if (sizeFmt === 0 || sizeFmt === 1) {
    if (cblock.length < 3) throw new Error("Truncated Huffman literal header");
    const h = cblock[0] | (cblock[1] << 8) | (cblock[2] << 16);
    numStreams = sizeFmt === 0 ? 1 : 4;
    regenSize = (h >> 4) & 0x3ff;
    compSize = h >> 14;
    hdrLen = 3;
  } else if (sizeFmt === 2) {
    if (cblock.length < 4) throw new Error("Truncated 4-byte Huffman header");
    const h = readU32LE(cblock, 0);
    numStreams = 4;
    regenSize = (h >>> 4) & 0x3fff;
    compSize = h >>> 18;
    hdrLen = 4;
  } else {
    if (cblock.length < 5) throw new Error("Truncated 5-byte Huffman header");
    const lo = readU32LE(cblock, 0);
    const hi = cblock[4];
    numStreams = 4;
    regenSize = ((lo >>> 4) | ((hi & 0x3f) << 28)) & 0x3ffff;
    compSize = (lo >>> 22) | (hi << 10);
    hdrLen = 5;
  }

  if (regenSize > ZSTD_MAX_BLOCK_SIZE || cblock.length < hdrLen + compSize) {
    throw new Error("Invalid or truncated Huffman literals");
  }
  const litBody = cblock.subarray(hdrLen, hdrLen + compSize);
  let bodyOff = 0;
  let huff: HuffmanTable;
  if (litType === 2) {
    const [parsed, treeLen] = parseHuffmanTree(litBody);
    bodyOff += treeLen;
    state.prevHuff = parsed;
    huff = parsed;
  } else {
    if (!state.prevHuff) {
      throw new Error("Treeless literals without prior Huffman tree");
    }
    huff = state.prevHuff;
  }

  const out = new Uint8Array(regenSize);
  if (numStreams === 1) {
    decodeHuffmanSingleStream(huff, litBody.subarray(bodyOff), out, 0, regenSize);
  } else {
    if (litBody.length < bodyOff + 6) {
      throw new Error("Truncated 4-stream Huffman jump table");
    }
    const s1 = litBody[bodyOff] | (litBody[bodyOff + 1] << 8);
    const s2 = litBody[bodyOff + 2] | (litBody[bodyOff + 3] << 8);
    const s3 = litBody[bodyOff + 4] | (litBody[bodyOff + 5] << 8);
    bodyOff += 6;
    if (bodyOff + s1 + s2 + s3 > litBody.length) {
      throw new Error("Invalid 4-stream Huffman jump table");
    }
    const chunkRegen = Math.floor((regenSize + 3) / 4);
    decodeHuffmanSingleStream(
      huff,
      litBody.subarray(bodyOff, bodyOff + s1),
      out,
      0,
      chunkRegen
    );
    decodeHuffmanSingleStream(
      huff,
      litBody.subarray(bodyOff + s1, bodyOff + s1 + s2),
      out,
      chunkRegen,
      chunkRegen
    );
    decodeHuffmanSingleStream(
      huff,
      litBody.subarray(bodyOff + s1 + s2, bodyOff + s1 + s2 + s3),
      out,
      chunkRegen * 2,
      chunkRegen
    );
    decodeHuffmanSingleStream(
      huff,
      litBody.subarray(bodyOff + s1 + s2 + s3),
      out,
      chunkRegen * 3,
      regenSize - chunkRegen * 3
    );
  }
  return [out, hdrLen + compSize];
}

function resolveSeqTable(
  mode: number,
  cblock: Uint8Array,
  idxRef: { idx: number },
  maxSymbol: number,
  maxAccLog: number,
  predef: FseTable,
  prevSlot: FseTable | null
): [FseTable, FseTable] {
  if (mode === 0) {
    return [predef, predef];
  }
  if (mode === 1) {
    if (idxRef.idx >= cblock.length) throw new Error("Truncated RLE sequence header");
    const sym = cblock[idxRef.idx++];
    if (sym > maxSymbol) throw new Error("RLE sequence symbol out of bounds");
    const t = buildFseRleTable(sym);
    return [t, t];
  }
  if (mode === 2) {
    const [t, used] = readFseCompressedTable(
      cblock.subarray(idxRef.idx),
      maxSymbol,
      maxAccLog
    );
    idxRef.idx += used;
    return [t, t];
  }
  if (!prevSlot) {
    throw new Error("Repeat_Mode without previous FSE table");
  }
  return [prevSlot, prevSlot];
}

/**
 * Decompresses an RFC 8878 Zstandard frame strictly bounded by `maxOutputBytes` (default `8 MiB`).
 */
export function decompressZstdBounded(
  input: Uint8Array,
  maxOutputBytes = 8 * 1024 * 1024
): Uint8Array {
  if (input.length < 4) {
    throw new Error("Truncated Zstd input");
  }

  let pos = 0;
  let sawZstdFrame = false;
  const out = new GrowableBuffer(4096, maxOutputBytes);

  while (pos < input.length) {
    if (pos + 4 > input.length) throw new Error("Truncated Zstd magic");
    const magic = readU32LE(input, pos);
    pos += 4;

    if (magic >= ZSTD_SKIPPABLE_MAGIC_MIN && magic <= ZSTD_SKIPPABLE_MAGIC_MAX) {
      if (pos + 4 > input.length) throw new Error("Truncated skippable frame");
      const skipLen = readU32LE(input, pos);
      pos += 4;
      if (pos + skipLen > input.length) throw new Error("Truncated skippable payload");
      pos += skipLen;
      continue;
    }

    if (magic !== ZSTD_MAGIC_NUMBER) {
      throw new Error(`Invalid Zstd magic: 0x${magic.toString(16)}`);
    }
    sawZstdFrame = true;

    if (pos >= input.length) throw new Error("Truncated Zstd frame header");
    const fhd = input[pos++];
    if ((fhd & 0x08) !== 0) {
      throw new Error("Reserved Zstd frame header bit 3 must be zero");
    }

    const fcsFlag = (fhd >> 6) & 0x03;
    const singleSegment = (fhd & 0x20) !== 0;
    const hasChecksum = (fhd & 0x04) !== 0;
    const dictIdFlag = fhd & 0x03;

    let windowSize = 0;
    if (!singleSegment) {
      if (pos >= input.length) throw new Error("Truncated Window_Descriptor");
      const wd = input[pos++];
      const exponent = wd >> 3;
      const mantissa = wd & 0x07;
      const windowLog = 10 + exponent;
      if (windowLog > 24) {
        throw new Error("Zstd window size exceeds 16 MiB bound");
      }
      const windowBase = 1 << windowLog;
      const windowAdd = (windowBase >> 3) * mantissa;
      windowSize = windowBase + windowAdd;
      if (windowSize > MAX_ALLOWED_WINDOW_BYTES) {
        throw new Error("Zstd window size exceeds 16 MiB bound");
      }
    }

    const dictLen = dictIdFlag === 0 ? 0 : dictIdFlag === 1 ? 1 : dictIdFlag === 2 ? 2 : 4;
    if (pos + dictLen > input.length) throw new Error("Truncated Dictionary_ID");
    let dictId = 0;
    for (let i = 0; i < dictLen; i++) {
      dictId |= input[pos + i] << (i * 8);
    }
    pos += dictLen;
    if (dictId !== 0) {
      throw new Error("External Zstd dictionaries are not permitted");
    }

    let fcsOpt: number | null = null;
    if (fcsFlag === 0) {
      if (singleSegment) {
        if (pos >= input.length) throw new Error("Truncated 1-byte FCS");
        fcsOpt = input[pos++];
      }
    } else if (fcsFlag === 1) {
      if (pos + 2 > input.length) throw new Error("Truncated 2-byte FCS");
      fcsOpt = (input[pos] | (input[pos + 1] << 8)) + 256;
      pos += 2;
    } else if (fcsFlag === 2) {
      if (pos + 4 > input.length) throw new Error("Truncated 4-byte FCS");
      fcsOpt = readU32LE(input, pos);
      pos += 4;
    } else {
      if (pos + 8 > input.length) throw new Error("Truncated 8-byte FCS");
      const v64 = readU64LE(input, pos);
      pos += 8;
      if (v64 > BigInt(maxOutputBytes)) {
        throw new Error(
          `Zstd Frame_Content_Size (${v64.toString()}) exceeds max allowed (${maxOutputBytes})`
        );
      }
      fcsOpt = Number(v64);
    }

    if (fcsOpt !== null && out.len + fcsOpt > maxOutputBytes) {
      throw new Error(
        `Zstd Frame_Content_Size (${out.len + fcsOpt}) exceeds max allowed (${maxOutputBytes})`
      );
    }

    const effWindow = singleSegment ? (fcsOpt ?? 0) : windowSize;
    const frameStartOut = out.len;
    const rep: [number, number, number] = [1, 4, 8];
    const state: FrameState = {
      llPredef: LL_PREDEF,
      ofPredef: OF_PREDEF,
      mlPredef: ML_PREDEF,
      prevLl: null,
      prevOf: null,
      prevMl: null,
      prevHuff: null,
    };

    while (true) {
      if (pos + 3 > input.length) throw new Error("Truncated Zstd block header");
      const bh = input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16);
      pos += 3;
      const isLast = (bh & 1) !== 0;
      const blockType = (bh >> 1) & 0x03;
      const blockSize = bh >> 3;

      if (blockType === 0) {
        if (blockSize > ZSTD_MAX_BLOCK_SIZE || pos + blockSize > input.length) {
          throw new Error("Invalid or truncated Raw_Block");
        }
        out.appendBytes(input.subarray(pos, pos + blockSize));
        pos += blockSize;
      } else if (blockType === 1) {
        if (blockSize > ZSTD_MAX_BLOCK_SIZE || pos >= input.length) {
          throw new Error("Invalid or truncated RLE_Block");
        }
        out.appendRepeated(input[pos++], blockSize);
      } else if (blockType === 2) {
        if (blockSize > ZSTD_MAX_BLOCK_SIZE || pos + blockSize > input.length) {
          throw new Error("Invalid or truncated Compressed_Block");
        }
        const cblock = input.subarray(pos, pos + blockSize);
        pos += blockSize;
        decodeCompressedBlock(cblock, out, frameStartOut, effWindow, rep, state);
      } else {
        throw new Error("Reserved Zstd Block_Type == 3");
      }

      if (isLast) break;
    }

    const frameOutLen = out.len - frameStartOut;
    if (fcsOpt !== null && frameOutLen !== fcsOpt) {
      throw new Error(
        `Zstd decompressed length (${frameOutLen}) != Frame_Content_Size (${fcsOpt})`
      );
    }

    if (hasChecksum) {
      if (pos + 4 > input.length) throw new Error("Truncated Zstd Content_Checksum");
      const expected = readU32LE(input, pos);
      pos += 4;
      const actual = xxh64Checksum32(out.buf.subarray(frameStartOut, out.len));
      if (actual !== expected) {
        throw new Error(
          `Zstd XXH64 checksum mismatch (expected 0x${expected.toString(16)}, got 0x${actual.toString(16)})`
        );
      }
    }
  }

  if (!sawZstdFrame) {
    throw new Error("No Zstd frame found in payload");
  }
  return out.finish();
}

function decodeCompressedBlock(
  cblock: Uint8Array,
  out: GrowableBuffer,
  frameStartOut: number,
  windowLimit: number,
  rep: [number, number, number],
  state: FrameState
): void {
  if (cblock.length === 0) throw new Error("Empty Compressed_Block");
  const blockOutStart = out.len;

  const [literals, afterLitIdx] = decodeLiterals(cblock, state);
  const idxRef = { idx: afterLitIdx };
  if (idxRef.idx >= cblock.length) throw new Error("Truncated Sequences_Section");

  const b0 = cblock[idxRef.idx++];
  if (b0 === 0) {
    if (idxRef.idx !== cblock.length) {
      throw new Error("Trailing bytes after 0-sequence header");
    }
    out.appendBytes(literals);
    return;
  }

  let numSeq: number;
  if (b0 < 128) {
    numSeq = b0;
  } else if (b0 < 255) {
    if (idxRef.idx >= cblock.length) throw new Error("Truncated 2-byte sequence count");
    numSeq = ((b0 - 128) << 8) + cblock[idxRef.idx++];
  } else {
    if (idxRef.idx + 2 > cblock.length) throw new Error("Truncated 3-byte sequence count");
    numSeq = cblock[idxRef.idx] + (cblock[idxRef.idx + 1] << 8) + 0x7f00;
    idxRef.idx += 2;
  }

  if (idxRef.idx >= cblock.length) throw new Error("Truncated Symbol_Compression_Modes");
  const modes = cblock[idxRef.idx++];
  if ((modes & 0x03) !== 0) {
    throw new Error("Reserved sequence compression mode bits");
  }

  let llTable: FseTable;
  [llTable, state.prevLl] = resolveSeqTable(
    (modes >> 6) & 0x03,
    cblock,
    idxRef,
    35,
    9,
    state.llPredef,
    state.prevLl
  );
  let ofTable: FseTable;
  [ofTable, state.prevOf] = resolveSeqTable(
    (modes >> 4) & 0x03,
    cblock,
    idxRef,
    31,
    8,
    state.ofPredef,
    state.prevOf
  );
  let mlTable: FseTable;
  [mlTable, state.prevMl] = resolveSeqTable(
    (modes >> 2) & 0x03,
    cblock,
    idxRef,
    52,
    9,
    state.mlPredef,
    state.prevMl
  );

  if (idxRef.idx >= cblock.length) throw new Error("Empty sequence bitstream");
  const br = new BackwardBitReader(cblock.subarray(idxRef.idx));

  let llState = br.readBits(llTable.accuracyLog);
  let ofState = br.readBits(ofTable.accuracyLog);
  let mlState = br.readBits(mlTable.accuracyLog);
  let litCursor = 0;

  for (let i = 0; i < numSeq; i++) {
    const llEntry = llTable.entries[llState];
    const ofEntry = ofTable.entries[ofState];
    const mlEntry = mlTable.entries[mlState];

    const ofCode = ofEntry.symbol;
    const mlCode = mlEntry.symbol;
    const llCode = llEntry.symbol;
    if (
      ofCode > 31 ||
      mlCode >= ML_BASELINES.length ||
      llCode >= LL_BASELINES.length
    ) {
      throw new Error("Sequence code out of range");
    }

    const ofExtra = br.readBits(ofCode);
    const offsetValue = ((1 << ofCode) >>> 0) + ofExtra;
    const mlExtra = br.readBits(ML_BITS[mlCode]);
    const matchLen = ML_BASELINES[mlCode] + mlExtra;
    const llExtra = br.readBits(LL_BITS[llCode]);
    const litLen = LL_BASELINES[llCode] + llExtra;

    if (i + 1 < numSeq) {
      llState = llEntry.newStateBase + br.readBits(llEntry.nbBits);
      mlState = mlEntry.newStateBase + br.readBits(mlEntry.nbBits);
      ofState = ofEntry.newStateBase + br.readBits(ofEntry.nbBits);
    }

    if (litCursor + litLen > literals.length) {
      throw new Error("Sequence literals exceed literal buffer");
    }
    if (out.len - blockOutStart + litLen + matchLen > ZSTD_MAX_BLOCK_SIZE) {
      throw new Error("Compressed block decompressed > 128 KiB");
    }

    if (litLen > 0) {
      out.appendBytes(literals.subarray(litCursor, litCursor + litLen));
      litCursor += litLen;
    }

    const actualOffset = updateRepeatOffsets(rep, litLen, offsetValue);
    const producedInFrame = out.len - frameStartOut;
    if (
      actualOffset <= 0 ||
      actualOffset > producedInFrame ||
      (windowLimit > 0 && actualOffset > windowLimit)
    ) {
      throw new Error("Match offset out of frame/window bounds");
    }

    out.copyBackref(actualOffset, matchLen);
  }

  if (br.bitsRemaining !== 0) {
    throw new Error("Unconsumed bits in sequence bitstream");
  }

  const remLits = literals.length - litCursor;
  if (remLits > 0) {
    if (out.len - blockOutStart + remLits > ZSTD_MAX_BLOCK_SIZE) {
      throw new Error("Compressed block > 128 KiB");
    }
    out.appendBytes(literals.subarray(litCursor));
  }
}
