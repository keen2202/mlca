#![forbid(unsafe_code)]

//! Pure-Rust, zero-external-dependency **RFC 8878 Zstandard (Zstd)** frame encoder and bounded
//! decoder for `0x03 SCREEN_SNAPSHOT` payloads (`docs/03-wire-protocol-spec.md §2.2 (3)`).
//!
//! Security & Protocol Guarantees:
//! - Emits 100% standard RFC 8878 Zstandard frames (`Magic_Number = 0xFD2FB528`, `Single_Segment`
//!   or windowed frame header, `Raw` / `RLE` / `Compressed` blocks using RFC 8878 Predefined FSE
//!   sequence tables, and 32-bit `XXH64(seed=0)` `Content_Checksum`).
//! - Enforces a strict `max_output_bytes` ceiling (`MAX_DISPLAY_PAYLOAD_BYTES = 8 MiB`) both when
//!   inspecting `Frame_Content_Size` and while emitting literal/match bytes, preventing OOM
//!   decompression bombs.

use thiserror::Error;

/// RFC 8878 §3.1.1 Zstandard frame magic (`0xFD2FB528` LE).
pub const ZSTD_MAGIC_NUMBER: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

/// RFC 8878 §3.1.1.2 maximum uncompressed size of a single Zstd block (`128 KiB`).
const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

/// Minimum raw terminal snapshot byte size before attempting Zstd compression.
pub const MIN_ZSTD_SNAPSHOT_BYTES: usize = 512;

/// Maximum window size accepted by the bounded snapshot decoder (`16 MiB`).
const MAX_ALLOWED_WINDOW_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZstdError {
    #[error("truncated Zstd input")]
    UnexpectedEof,
    #[error("invalid Zstd magic number")]
    InvalidMagic,
    #[error("invalid or unsupported Zstd frame header: {0}")]
    InvalidFrameHeader(&'static str),
    #[error("Zstd external dictionary frames are not permitted on wire snapshots")]
    UnsupportedDictionary,
    #[error("Zstd decompressed size ({requested} bytes) exceeds limit ({max_allowed} bytes)")]
    OutputLimitExceeded {
        requested: u64,
        max_allowed: usize,
    },
    #[error("corrupt Zstd block or sequence stream: {0}")]
    CorruptBlock(&'static str),
    #[error("Zstd XXH64 content checksum mismatch (expected 0x{expected:08x}, got 0x{actual:08x})")]
    ChecksumMismatch { expected: u32, actual: u32 },
}

/// Attempts Zstd compression when `raw.len() >= MIN_ZSTD_SNAPSHOT_BYTES` and returns
/// `Some(compressed)` strictly when `compressed.len() < raw.len()`.
pub fn try_compress_snapshot_beneficial(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < MIN_ZSTD_SNAPSHOT_BYTES {
        return None;
    }
    let compressed = compress_zstd(raw);
    if compressed.len() < raw.len() {
        Some(compressed)
    } else {
        None
    }
}

// ============================================================================
// XXH64 Content Checksum (RFC 8878 §3.1.1.1 — low 32 bits of XXH64(data, 0))
// ============================================================================

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(PRIME64_1)
}

#[inline]
fn xxh64_merge_round(mut acc: u64, val: u64) -> u64 {
    let v = xxh64_round(0, val);
    acc ^= v;
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

/// Computes `XXH64(input, seed = 0)` and returns its lower 32 bits as required by RFC 8878.
pub fn xxh64_checksum32(input: &[u8]) -> u32 {
    let len = input.len();
    let mut p = 0usize;
    let mut h64 = if len >= 32 {
        let mut v1 = PRIME64_1.wrapping_add(PRIME64_2);
        let mut v2 = PRIME64_2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(PRIME64_1);
        while p + 32 <= len {
            v1 = xxh64_round(v1, u64::from_le_bytes(input[p..p + 8].try_into().unwrap()));
            v2 = xxh64_round(
                v2,
                u64::from_le_bytes(input[p + 8..p + 16].try_into().unwrap()),
            );
            v3 = xxh64_round(
                v3,
                u64::from_le_bytes(input[p + 16..p + 24].try_into().unwrap()),
            );
            v4 = xxh64_round(
                v4,
                u64::from_le_bytes(input[p + 24..p + 32].try_into().unwrap()),
            );
            p += 32;
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh64_merge_round(h, v1);
        h = xxh64_merge_round(h, v2);
        h = xxh64_merge_round(h, v3);
        h = xxh64_merge_round(h, v4);
        h
    } else {
        PRIME64_5
    };

    h64 = h64.wrapping_add(len as u64);

    while p + 8 <= len {
        let k1 = xxh64_round(0, u64::from_le_bytes(input[p..p + 8].try_into().unwrap()));
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
        p += 8;
    }

    if p + 4 <= len {
        let k1 = (u32::from_le_bytes(input[p..p + 4].try_into().unwrap()) as u64)
            .wrapping_mul(PRIME64_1);
        h64 ^= k1;
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(PRIME64_2)
            .wrapping_add(PRIME64_3);
        p += 4;
    }

    while p < len {
        let k1 = (input[p] as u64).wrapping_mul(PRIME64_5);
        h64 ^= k1;
        h64 = h64.rotate_left(11).wrapping_mul(PRIME64_1);
        p += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(PRIME64_3);
    h64 ^= h64 >> 32;

    (h64 & 0xFFFF_FFFF) as u32
}

// ============================================================================
// RFC 8878 Predefined FSE Tables & Sequence Code Tables (§3.1.1.3.2 & §4.1.1)
// ============================================================================

const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

const LL_BASELINES: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const ML_BASELINES: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];

const LL_DEFAULT_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const LL_DEFAULT_ACCURACY_LOG: u8 = 6;

const ML_DEFAULT_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const ML_DEFAULT_ACCURACY_LOG: u8 = 6;

const OF_DEFAULT_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT_ACCURACY_LOG: u8 = 5;

#[derive(Debug, Clone, Copy)]
struct FseDecodeEntry {
    symbol: u8,
    nb_bits: u8,
    new_state_base: u16,
}

#[derive(Debug, Clone)]
struct FseDecodeTable {
    accuracy_log: u8,
    entries: Vec<FseDecodeEntry>,
}

impl FseDecodeTable {
    fn rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseDecodeEntry {
                symbol,
                nb_bits: 0,
                new_state_base: 0,
            }],
        }
    }

    fn from_normalized(accuracy_log: u8, norm: &[i16], max_symbol_limit: usize) -> Result<Self, ZstdError> {
        if !(5..=9).contains(&accuracy_log) || norm.is_empty() || norm.len() > max_symbol_limit + 1 {
            return Err(ZstdError::CorruptBlock("invalid FSE accuracy log or symbol count"));
        }
        let table_size = 1usize << accuracy_log;
        let table_mask = table_size - 1;
        let step = (table_size >> 1) + (table_size >> 3) + 3;

        let mut symbols = vec![0u8; table_size];
        let mut occupied = vec![false; table_size];
        let mut symbol_next = vec![0u16; norm.len()];
        let mut high_threshold = table_size;
        let mut sum = 0usize;

        for (s, &cnt) in norm.iter().enumerate() {
            if cnt == -1 {
                if high_threshold == 0 {
                    return Err(ZstdError::CorruptBlock("FSE low-prob overflow"));
                }
                high_threshold -= 1;
                symbols[high_threshold] = s as u8;
                occupied[high_threshold] = true;
                symbol_next[s] = 1;
                sum += 1;
            } else if cnt > 0 {
                symbol_next[s] = cnt as u16;
                sum += cnt as usize;
            } else if cnt < -1 {
                return Err(ZstdError::CorruptBlock("invalid FSE count"));
            }
        }
        if sum != table_size {
            return Err(ZstdError::CorruptBlock("FSE normalized sum != table_size"));
        }

        let mut pos = 0usize;
        for (s, &cnt) in norm.iter().enumerate() {
            if cnt > 0 {
                for _ in 0..cnt {
                    symbols[pos] = s as u8;
                    occupied[pos] = true;
                    pos = (pos + step) & table_mask;
                    while pos >= high_threshold {
                        pos = (pos + step) & table_mask;
                    }
                }
            }
        }
        if pos != 0 {
            return Err(ZstdError::CorruptBlock("FSE symbol spread misalignment"));
        }

        let mut entries = Vec::with_capacity(table_size);
        for &sym in &symbols {
            if !occupied.iter().all(|&b| b) {
                return Err(ZstdError::CorruptBlock("unfilled FSE table slot"));
            }
            let next_val = symbol_next[sym as usize] as usize;
            symbol_next[sym as usize] += 1;
            let high_bit = (usize::BITS - 1 - next_val.leading_zeros()) as u8;
            let nb_bits = accuracy_log - high_bit;
            let new_state_base = ((next_val << nb_bits) - table_size) as u16;
            entries.push(FseDecodeEntry {
                symbol: sym,
                nb_bits,
                new_state_base,
            });
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    /// Finds the unique `(prev_state, state_bits, nb_bits)` that transitions to `target_next_state`
    /// while emitting `symbol` (used by reverse FSE sequence encoding).
    fn find_predecessor(&self, symbol: u8, target_next_state: u16) -> Option<(u16, u32, u8)> {
        for (st, entry) in self.entries.iter().enumerate() {
            if entry.symbol == symbol {
                let span = 1u16 << entry.nb_bits;
                if target_next_state >= entry.new_state_base
                    && target_next_state < entry.new_state_base + span
                {
                    let bits = (target_next_state - entry.new_state_base) as u32;
                    return Some((st as u16, bits, entry.nb_bits));
                }
            }
        }
        None
    }

    fn first_state_for_symbol(&self, symbol: u8) -> Option<u16> {
        self.entries
            .iter()
            .position(|e| e.symbol == symbol)
            .map(|idx| idx as u16)
    }
}

// ============================================================================
// Pure-Rust RFC 8878 Zstandard Encoder (`compress_zstd`)
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct RawSequence {
    lit_len: u32,
    /// Zstd `Offset_Value` (`> 3` means `actual_offset + 3`; `1..=3` are repeat-offset codes).
    offset_value: u32,
    match_len: u32,
}

#[derive(Default)]
struct ForwardBitWriter {
    bytes: Vec<u8>,
    bit_buf: u64,
    bit_count: u8,
}

impl ForwardBitWriter {
    fn push_bits(&mut self, val: u32, width: u8) {
        if width == 0 {
            return;
        }
        let masked = (val as u64) & ((1u64 << width) - 1);
        self.bit_buf |= masked << self.bit_count;
        self.bit_count += width;
        while self.bit_count >= 8 {
            self.bytes.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn finish_with_sentinel(mut self) -> Vec<u8> {
        self.push_bits(1, 1);
        if self.bit_count > 0 {
            self.bytes.push((self.bit_buf & 0xFF) as u8);
        }
        self.bytes
    }
}

fn ll_code_and_extra(lit_len: u32) -> (u8, u32, u8) {
    if lit_len <= 15 {
        return (lit_len as u8, 0, 0);
    }
    for code in (16..36).rev() {
        let base = LL_BASELINES[code];
        if lit_len >= base {
            let bits = LL_BITS[code];
            let max_span = 1u32 << bits;
            if lit_len - base < max_span {
                return (code as u8, lit_len - base, bits);
            }
        }
    }
    unreachable!("lit_len <= 128 KiB always fits LL code <= 35")
}

fn ml_code_and_extra(match_len: u32) -> (u8, u32, u8) {
    if match_len <= 34 {
        return ((match_len - 3) as u8, 0, 0);
    }
    for code in (32..53).rev() {
        let base = ML_BASELINES[code];
        if match_len >= base {
            let bits = ML_BITS[code];
            let max_span = 1u32 << bits;
            if match_len - base < max_span {
                return (code as u8, match_len - base, bits);
            }
        }
    }
    unreachable!("match_len <= 128 KiB always fits ML code <= 52")
}

fn of_code_and_extra(offset_value: u32) -> (u8, u32, u8) {
    debug_assert!(offset_value >= 1);
    let code = (u32::BITS - 1 - offset_value.leading_zeros()) as u8;
    let extra = offset_value - (1u32 << code);
    (code, extra, code)
}

#[inline]
fn hash4(b: &[u8]) -> usize {
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    ((v.wrapping_mul(0x9E37_79B1)) >> 18) as usize // 14-bit table (16384 slots)
}

/// Compresses `input` into a valid RFC 8878 Zstandard frame with XXH64 32-bit content checksum.
pub fn compress_zstd(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(65536) + 24);

    // 1. Magic_Number (`0xFD2FB528` LE)
    out.extend_from_slice(&ZSTD_MAGIC_NUMBER.to_le_bytes());

    // 2. Frame_Header (`Single_Segment_Flag = 1`, `Content_Checksum_Flag = 1`)
    let len = input.len();
    let fcs_flag: u8 = if len <= 255 {
        0 // 1-byte FCS when Single_Segment_Flag == 1
    } else if len <= 65535 + 256 {
        1 // 2-byte FCS (stored as len - 256)
    } else {
        2 // 4-byte FCS
    };
    let fhd: u8 = (fcs_flag << 6) | (1 << 5) | (1 << 2);
    out.push(fhd);
    match fcs_flag {
        0 => out.push(len as u8),
        1 => out.extend_from_slice(&((len - 256) as u16).to_le_bytes()),
        _ => out.extend_from_slice(&(len as u32).to_le_bytes()),
    }

    if input.is_empty() {
        // Single empty Last_Block Raw_Block (3 bytes: Last_Block=1, Block_Type=0, Block_Size=0)
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        out.extend_from_slice(&xxh64_checksum32(input).to_le_bytes());
        return out;
    }

    let ll_table =
        FseDecodeTable::from_normalized(LL_DEFAULT_ACCURACY_LOG, &LL_DEFAULT_NORM, 35).unwrap();
    let of_table =
        FseDecodeTable::from_normalized(OF_DEFAULT_ACCURACY_LOG, &OF_DEFAULT_NORM, 28).unwrap();
    let ml_table =
        FseDecodeTable::from_normalized(ML_DEFAULT_ACCURACY_LOG, &ML_DEFAULT_NORM, 52).unwrap();

    // Maintain repeat offsets across blocks within the frame (`docs: RFC 8878 §3.1.1.5`).
    let mut rep = [1u32, 4u32, 8u32];
    let mut offset = 0usize;

    while offset < len {
        let block_end = (offset + ZSTD_MAX_BLOCK_SIZE).min(len);
        let block = &input[offset..block_end];
        let is_last = block_end == len;
        let last_bit: u32 = if is_last { 1 } else { 0 };

        // Fast check: pure single-byte RLE_Block (`Block_Type = 1`).
        let first = block[0];
        if block.len() >= 4 && block.iter().all(|&b| b == first) {
            let hdr: u32 = last_bit | (1 << 1) | ((block.len() as u32) << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.push(first);
            offset = block_end;
            continue;
        }

        // Attempt `Compressed_Block` (`Block_Type = 2`) over the cumulative frame history
        // (`input[..block_end]`, with matches starting inside `offset..block_end` and offsets
        // capped at `2^28 - 4` so `of_code <= 28`, the max symbol in `OF_DEFAULT_NORM`).
        let mut trial_rep = rep;
        if let Some(comp_payload) = encode_compressed_block(
            input,
            offset,
            block_end,
            &mut trial_rep,
            &ll_table,
            &of_table,
            &ml_table,
        ) {
            if comp_payload.len() < block.len() {
                rep = trial_rep;
                let hdr: u32 = last_bit | (2 << 1) | ((comp_payload.len() as u32) << 3);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.extend_from_slice(&comp_payload);
                offset = block_end;
                continue;
            }
        }

        // Fallback: `Raw_Block` (`Block_Type = 0`, does NOT alter `rep` offsets).
        let hdr: u32 = last_bit | ((block.len() as u32) << 3);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(block);
        offset = block_end;
    }

    // 4. Content_Checksum (`XXH64(input, 0)` low 32 bits LE)
    out.extend_from_slice(&xxh64_checksum32(input).to_le_bytes());
    out
}

fn encode_compressed_block(
    full_input: &[u8],
    block_start: usize,
    block_end: usize,
    rep: &mut [u32; 3],
    ll_table: &FseDecodeTable,
    of_table: &FseDecodeTable,
    ml_table: &FseDecodeTable,
) -> Option<Vec<u8>> {
    let block_len = block_end - block_start;
    if block_len < 16 {
        return None;
    }

    let mut hash_head = vec![usize::MAX; 16384];
    let mut prev_chain = vec![usize::MAX; block_len];

    // Seed hash table with up to 32 KiB of immediate history before `block_start`.
    let hist_start = block_start.saturating_sub(32 * 1024);
    let mut seed_pos = hist_start;
    while seed_pos + 4 <= block_start {
        let h = hash4(&full_input[seed_pos..seed_pos + 4]);
        hash_head[h] = seed_pos;
        seed_pos += 1;
    }

    let mut literals = Vec::with_capacity(block_len / 2);
    let mut sequences: Vec<RawSequence> = Vec::new();
    let mut anchor = block_start;
    let mut ip = block_start;
    let match_limit = block_end.saturating_sub(4);

    // Cap offset so `of_code <= 28` (max symbol in Zstd Predefined OF FSE table).
    const MAX_PREDEFINED_OFFSET: usize = (1usize << 28) - 4;

    while ip <= match_limit {
        let lit_len = ip - anchor;
        let mut best_len = 0usize;
        let mut best_offset_value = 0u32;

        // 1. Check Repeat Offsets first (1-bit / 2-bit codes in FSE, super cheap!).
        if lit_len > 0 {
            for (rep_idx, &r_off) in rep.iter().enumerate() {
                let r = r_off as usize;
                if r <= ip && full_input[ip - r..ip - r + 4] == full_input[ip..ip + 4] {
                    let mut mlen = 4usize;
                    while ip + mlen < block_end && full_input[ip - r + mlen] == full_input[ip + mlen]
                    {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_offset_value = (rep_idx as u32) + 1;
                    }
                }
            }
        }

        // 2. Hash-chain search up to 24 steps for longer match.
        let h = hash4(&full_input[ip..ip + 4]);
        let mut cand = hash_head[h];
        prev_chain[ip - block_start] = cand;
        hash_head[h] = ip;

        let mut steps = 0usize;
        while cand != usize::MAX && steps < 24 {
            let dist = ip - cand;
            if dist == 0 || dist > MAX_PREDEFINED_OFFSET {
                break;
            }
            if full_input[cand..cand + 4] == full_input[ip..ip + 4] {
                let mut mlen = 4usize;
                while ip + mlen < block_end && full_input[cand + mlen] == full_input[ip + mlen] {
                    mlen += 1;
                }
                if mlen > best_len + 1 || (best_len == 0 && mlen >= 4) {
                    best_len = mlen;
                    best_offset_value = (dist as u32) + 3;
                }
            }
            if cand >= block_start {
                cand = prev_chain[cand - block_start];
            } else {
                break;
            }
            steps += 1;
        }

        if best_len >= 4 {
            literals.extend_from_slice(&full_input[anchor..ip]);
            let ll_u32 = lit_len as u32;
            update_repeat_offsets(rep, ll_u32, best_offset_value).ok()?;
            sequences.push(RawSequence {
                lit_len: ll_u32,
                offset_value: best_offset_value,
                match_len: best_len as u32,
            });

            // Advance `ip` across the match and populate hash entries for skipped positions.
            let next_ip = ip + best_len;
            let mut fill = ip + 1;
            let fill_end = next_ip.min(match_limit);
            while fill <= fill_end {
                let fh = hash4(&full_input[fill..fill + 4]);
                prev_chain[fill - block_start] = hash_head[fh];
                hash_head[fh] = fill;
                fill += 1;
            }
            ip = next_ip;
            anchor = ip;
        } else {
            ip += 1;
        }
    }

    if sequences.is_empty() {
        return None;
    }

    // Append trailing literals after last match.
    if anchor < block_end {
        literals.extend_from_slice(&full_input[anchor..block_end]);
    }

    let mut payload = Vec::with_capacity(literals.len() + sequences.len() * 4 + 16);

    // 1. Encode `Literals_Section` (`RLE_Literals_Block` if uniform, else `Raw_Literals_Block`).
    encode_literals_section(&literals, &mut payload);

    // 2. Encode `Sequences_Section_Header` (`Number_of_Sequences` + `Predefined_Mode = 0x00`).
    let num_seq = sequences.len();
    if num_seq < 128 {
        payload.push(num_seq as u8);
    } else if num_seq < 0x7F00 {
        payload.push((((num_seq >> 8) + 0x80) & 0xFF) as u8);
        payload.push((num_seq & 0xFF) as u8);
    } else if num_seq <= 0x17EFF {
        payload.push(255);
        let rem = num_seq - 0x7F00;
        payload.push((rem & 0xFF) as u8);
        payload.push(((rem >> 8) & 0xFF) as u8);
    } else {
        return None;
    }

    // `Symbol_Compression_Modes = 0x00`: LL=Predefined(0), OF=Predefined(0), ML=Predefined(0).
    payload.push(0x00);

    // 3. Reverse-encode sequences into a backward bitstream (`RFC 8878 §3.1.1.3.2`).
    let mut bw = ForwardBitWriter::default();

    let last = &sequences[num_seq - 1];
    let (last_ll_sym, last_ll_ext, last_ll_bits) = ll_code_and_extra(last.lit_len);
    let (last_of_sym, last_of_ext, last_of_bits) = of_code_and_extra(last.offset_value);
    let (last_ml_sym, last_ml_ext, last_ml_bits) = ml_code_and_extra(last.match_len);

    if last_of_sym > 28 {
        return None;
    }

    let mut ll_state = ll_table.first_state_for_symbol(last_ll_sym)?;
    let mut of_state = of_table.first_state_for_symbol(last_of_sym)?;
    let mut ml_state = ml_table.first_state_for_symbol(last_ml_sym)?;

    // Last sequence has NO state-update bits; push its extra bits in reverse of decoder read order
    // (decoder reads OF_extra, ML_extra, LL_extra -> encoder pushes LL_extra, ML_extra, OF_extra).
    bw.push_bits(last_ll_ext, last_ll_bits);
    bw.push_bits(last_ml_ext, last_ml_bits);
    bw.push_bits(last_of_ext, last_of_bits);

    for seq in sequences[..num_seq - 1].iter().rev() {
        let (ll_sym, ll_ext, ll_bits) = ll_code_and_extra(seq.lit_len);
        let (of_sym, of_ext, of_bits) = of_code_and_extra(seq.offset_value);
        let (ml_sym, ml_ext, ml_bits) = ml_code_and_extra(seq.match_len);
        if of_sym > 28 {
            return None;
        }

        // Decoder after extra bits reads state updates in order: LL, ML, OF.
        // Reverse encoder pushes: OF_state_bits, ML_state_bits, LL_state_bits.
        let (prev_of, of_st_bits, of_st_nb) = of_table.find_predecessor(of_sym, of_state)?;
        let (prev_ml, ml_st_bits, ml_st_nb) = ml_table.find_predecessor(ml_sym, ml_state)?;
        let (prev_ll, ll_st_bits, ll_st_nb) = ll_table.find_predecessor(ll_sym, ll_state)?;

        bw.push_bits(of_st_bits, of_st_nb);
        bw.push_bits(ml_st_bits, ml_st_nb);
        bw.push_bits(ll_st_bits, ll_st_nb);

        of_state = prev_of;
        ml_state = prev_ml;
        ll_state = prev_ll;

        // Push extra bits in reverse of decoder order: LL_extra, ML_extra, OF_extra.
        bw.push_bits(ll_ext, ll_bits);
        bw.push_bits(ml_ext, ml_bits);
        bw.push_bits(of_ext, of_bits);
    }

    // Decoder reads initial states in order: LL_State, OF_State, ML_State.
    // Reverse encoder pushes: ML_State, OF_State, LL_State, then sentinel `1`.
    bw.push_bits(ml_state as u32, ml_table.accuracy_log);
    bw.push_bits(of_state as u32, of_table.accuracy_log);
    bw.push_bits(ll_state as u32, ll_table.accuracy_log);

    payload.extend_from_slice(&bw.finish_with_sentinel());
    Some(payload)
}

fn encode_literals_section(literals: &[u8], out: &mut Vec<u8>) {
    let regen = literals.len();
    let is_rle = regen >= 4 && literals.iter().all(|&b| b == literals[0]);
    let block_type: u8 = if is_rle { 1 } else { 0 };

    if regen < 32 {
        // 1-byte header (`Size_Format = 0b00`, `Regenerated_Size` in bits `7..3`)
        out.push(block_type | ((regen as u8) << 3));
    } else if regen < 4096 {
        // 2-byte header (`Size_Format = 0b01`, 12-bit `Regenerated_Size`)
        let h: u16 = (block_type as u16) | (1 << 2) | ((regen as u16) << 4);
        out.extend_from_slice(&h.to_le_bytes());
    } else {
        // 3-byte header (`Size_Format = 0b11`, 20-bit `Regenerated_Size`)
        let h: u32 = (block_type as u32) | (3 << 2) | ((regen as u32) << 4);
        out.extend_from_slice(&h.to_le_bytes()[..3]);
    }

    if is_rle {
        out.push(literals[0]);
    } else {
        out.extend_from_slice(literals);
    }
}

// ============================================================================
// Pure-Rust RFC 8878 Bounded Zstandard Decoder (`decompress_zstd_bounded`)
// ============================================================================

struct BackwardBitReader<'a> {
    data: &'a [u8],
    /// Total remaining unread bits (`0` means exact end of stream).
    bits_remaining: usize,
}

impl<'a> BackwardBitReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, ZstdError> {
        if data.is_empty() {
            return Err(ZstdError::CorruptBlock("empty backward bitstream"));
        }
        let last = data[data.len() - 1];
        if last == 0 {
            return Err(ZstdError::CorruptBlock("zero padding byte at end of bitstream"));
        }
        let sentinel_pos = 7 - (last.leading_zeros() as usize); // 0..=7
        let bits_remaining = (data.len() - 1) * 8 + sentinel_pos;
        Ok(Self {
            data,
            bits_remaining,
        })
    }

    fn read_bits(&mut self, width: u8) -> Result<u32, ZstdError> {
        if width == 0 {
            return Ok(0);
        }
        if width > 32 {
            return Err(ZstdError::CorruptBlock("bit read > 32 bits"));
        }
        let w = width as usize;
        // Note: in FSE/Huffman tables RFC 8878 allows zero-padded reads only where specified,
        // while in Zstd sequence decoding exact remaining bits must cover every read!
        if w > self.bits_remaining {
            return Err(ZstdError::CorruptBlock("backward bitstream underflow"));
        }
        let start_bit = self.bits_remaining - w;
        self.bits_remaining = start_bit;

        let byte_idx = start_bit / 8;
        let bit_offset = start_bit % 8;

        let mut acc = 0u64;
        for i in 0..5 {
            if byte_idx + i < self.data.len() {
                acc |= (self.data[byte_idx + i] as u64) << (i * 8);
            }
        }
        let mask = if w == 32 {
            u32::MAX as u64
        } else {
            (1u64 << w) - 1
        };
        Ok(((acc >> bit_offset) & mask) as u32)
    }

    fn is_finished(&self) -> bool {
        self.bits_remaining == 0
    }
}

struct ForwardBitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> ForwardBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn peek_bits(&self, width: usize) -> u32 {
        if width == 0 {
            return 0;
        }
        let byte_idx = self.bit_pos / 8;
        let bit_off = self.bit_pos % 8;
        let mut acc = 0u64;
        for i in 0..5 {
            if byte_idx + i < self.data.len() {
                acc |= (self.data[byte_idx + i] as u64) << (i * 8);
            }
        }
        let mask = if width >= 32 {
            u32::MAX as u64
        } else {
            (1u64 << width) - 1
        };
        ((acc >> bit_off) & mask) as u32
    }

    fn consume_bits(&mut self, width: usize) -> Result<(), ZstdError> {
        if self.bit_pos + width > self.data.len() * 8 {
            return Err(ZstdError::CorruptBlock("FSE header bitstream overflow"));
        }
        self.bit_pos += width;
        Ok(())
    }

    fn bytes_consumed(&self) -> usize {
        (self.bit_pos + 7) / 8
    }
}

/// Parses an RFC 8878 §4.1.1 FSE table description from `src` and returns `(table, bytes_read)`.
fn read_fse_compressed_table(
    src: &[u8],
    max_symbol_limit: usize,
    max_accuracy_log: u8,
) -> Result<(FseDecodeTable, usize), ZstdError> {
    if src.is_empty() {
        return Err(ZstdError::UnexpectedEof);
    }
    let mut br = ForwardBitReader::new(src);
    let accuracy_log = (br.peek_bits(4) as u8) + 5;
    br.consume_bits(4)?;
    if accuracy_log > max_accuracy_log {
        return Err(ZstdError::CorruptBlock("FSE accuracy log exceeds symbol table max"));
    }

    let table_size = 1i32 << accuracy_log;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = (accuracy_log as usize) + 1;
    let mut norm: Vec<i16> = Vec::with_capacity(max_symbol_limit + 1);
    let mut prev_zero = false;

    while remaining > 1 && norm.len() <= max_symbol_limit {
        if prev_zero {
            loop {
                let rep = br.peek_bits(2);
                br.consume_bits(2)?;
                for _ in 0..rep {
                    norm.push(0);
                    if norm.len() > max_symbol_limit + 1 {
                        return Err(ZstdError::CorruptBlock("FSE zero-repeat symbol overflow"));
                    }
                }
                if rep < 3 {
                    break;
                }
            }
            if norm.len() > max_symbol_limit {
                break;
            }
        }

        let max_val = (2 * threshold - 1) - remaining;
        let peek = br.peek_bits(nb_bits) as i32;
        let low_mask = threshold - 1;
        let count = if (peek & low_mask) < max_val {
            br.consume_bits(nb_bits - 1)?;
            peek & low_mask
        } else {
            br.consume_bits(nb_bits)?;
            if peek >= threshold {
                peek - max_val
            } else {
                peek
            }
        };

        let prob = count - 1;
        if prob == -1 {
            remaining -= 1;
        } else if prob > 0 {
            remaining -= prob;
        } else if prob < -1 {
            return Err(ZstdError::CorruptBlock("invalid FSE decoded probability"));
        }
        norm.push(prob as i16);
        prev_zero = prob == 0;

        while remaining < threshold && nb_bits > 1 {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }

    if remaining != 1 {
        return Err(ZstdError::CorruptBlock("FSE probabilities did not sum to table_size"));
    }
    let consumed = br.bytes_consumed();
    let table = FseDecodeTable::from_normalized(accuracy_log, &norm, max_symbol_limit)?;
    Ok((table, consumed))
}

#[derive(Debug, Clone)]
struct HuffmanTable {
    max_bits: u8,
    /// Indexed by `max_bits`-wide peeked MSB-first code: `(symbol, num_bits)`.
    entries: Vec<(u8, u8)>,
}

impl HuffmanTable {
    fn from_weights(weights: &[u8]) -> Result<Self, ZstdError> {
        if weights.is_empty() || weights.len() > 256 {
            return Err(ZstdError::CorruptBlock("invalid Huffman weight count"));
        }
        let mut weight_sum = 0u32;
        let mut max_w = 0u8;
        for &w in weights {
            if w > 11 {
                return Err(ZstdError::CorruptBlock("Huffman weight > 11"));
            }
            if w > 0 {
                weight_sum += 1u32 << (w - 1);
                if w > max_w {
                    max_w = w;
                }
            }
        }
        if weight_sum == 0 {
            return Err(ZstdError::CorruptBlock("empty Huffman weights"));
        }
        let max_bits = (u32::BITS - weight_sum.leading_zeros()) as u8;
        if max_bits > 11 {
            return Err(ZstdError::CorruptBlock("Huffman max_bits > 11"));
        }
        let total_power = 1u32 << max_bits;
        let left_over = total_power
            .checked_sub(weight_sum)
            .ok_or(ZstdError::CorruptBlock("Huffman weight sum overflow"))?;
        if left_over == 0 || (left_over & (left_over - 1)) != 0 {
            return Err(ZstdError::CorruptBlock("Huffman leftover not power of two"));
        }
        let last_weight = (left_over.trailing_zeros() as u8) + 1;
        if last_weight > max_w {
            max_w = last_weight;
        }
        let _ = max_w;

        let mut all_weights = Vec::with_capacity(weights.len() + 1);
        all_weights.extend_from_slice(weights);
        all_weights.push(last_weight);
        if all_weights.len() > 256 {
            return Err(ZstdError::CorruptBlock("Huffman > 256 symbols"));
        }

        let mut rank_count = [0usize; 12];
        for &w in &all_weights {
            rank_count[w as usize] += 1;
        }

        let table_len = 1usize << max_bits;
        let mut entries = vec![(0u8, 0u8); table_len];
        let mut next_code = 0usize;
        for w in 1..=(max_bits as usize) {
            let count = rank_count[w];
            if count == 0 {
                continue;
            }
            let num_bits = max_bits + 1 - (w as u8);
            let span = 1usize << (w - 1);
            for (sym, &sw) in all_weights.iter().enumerate() {
                if sw as usize == w {
                    if next_code + span > table_len {
                        return Err(ZstdError::CorruptBlock("Huffman table overflow"));
                    }
                    for slot in &mut entries[next_code..next_code + span] {
                        *slot = (sym as u8, num_bits);
                    }
                    next_code += span;
                }
            }
        }
        if next_code != table_len {
            return Err(ZstdError::CorruptBlock("incomplete Huffman table"));
        }

        Ok(Self { max_bits, entries })
    }

    fn parse_tree(src: &[u8]) -> Result<(Self, usize), ZstdError> {
        if src.is_empty() {
            return Err(ZstdError::UnexpectedEof);
        }
        let hdr = src[0];
        if hdr >= 128 {
            // Direct 4-bit weights (`Number_of_Symbols = hdr - 127`)
            let num_syms = (hdr as usize) - 127;
            let needed = (num_syms + 1) / 2;
            if src.len() < 1 + needed {
                return Err(ZstdError::UnexpectedEof);
            }
            let mut weights = Vec::with_capacity(num_syms);
            for i in 0..num_syms {
                let byte = src[1 + i / 2];
                let w = if i % 2 == 0 { byte >> 4 } else { byte & 0x0F };
                weights.push(w);
            }
            let table = Self::from_weights(&weights)?;
            Ok((table, 1 + needed))
        } else {
            // FSE-compressed Huffman weights (`Compressed_Size = hdr` bytes)
            let comp_size = hdr as usize;
            if comp_size == 0 || src.len() < 1 + comp_size {
                return Err(ZstdError::UnexpectedEof);
            }
            let sub = &src[1..1 + comp_size];
            let (fse, fse_hdr_len) = read_fse_compressed_table(sub, 12, 6)?;
            if fse_hdr_len >= sub.len() {
                return Err(ZstdError::CorruptBlock("missing Huffman FSE weight stream"));
            }
            let mut br = BackwardBitReader::new(&sub[fse_hdr_len..])?;
            let mut st1 = br.read_bits(fse.accuracy_log)? as usize;
            let mut st2 = br.read_bits(fse.accuracy_log)? as usize;
            let mut weights = Vec::with_capacity(255);
            loop {
                let e1 = fse.entries[st1];
                weights.push(e1.symbol);
                if weights.len() > 255 {
                    return Err(ZstdError::CorruptBlock("too many Huffman weights"));
                }
                if (e1.nb_bits as usize) > br.bits_remaining {
                    weights.push(fse.entries[st2].symbol);
                    break;
                }
                st1 = (e1.new_state_base as usize) + (br.read_bits(e1.nb_bits)? as usize);

                let e2 = fse.entries[st2];
                weights.push(e2.symbol);
                if weights.len() > 255 {
                    return Err(ZstdError::CorruptBlock("too many Huffman weights"));
                }
                if (e2.nb_bits as usize) > br.bits_remaining {
                    weights.push(fse.entries[st1].symbol);
                    break;
                }
                st2 = (e2.new_state_base as usize) + (br.read_bits(e2.nb_bits)? as usize);
            }
            let table = Self::from_weights(&weights)?;
            Ok((table, 1 + comp_size))
        }
    }

    fn decode_single_stream(
        &self,
        stream: &[u8],
        out: &mut Vec<u8>,
        expected_len: usize,
    ) -> Result<(), ZstdError> {
        let start_len = out.len();
        let mut br = BackwardBitReader::new(stream)?;
        while br.bits_remaining > 0 {
            let avail = br.bits_remaining.min(self.max_bits as usize) as u8;
            let shift = self.max_bits - avail;
            let raw_bits = br.read_bits(avail)?;
            let idx = (raw_bits << shift) as usize;
            let (sym, nb) = self.entries[idx];
            if nb > avail {
                return Err(ZstdError::CorruptBlock("truncated Huffman symbol"));
            }
            // Refund unused low bits back onto backward bit cursor!
            br.bits_remaining += (avail - nb) as usize;
            out.push(sym);
            if out.len() - start_len > expected_len {
                return Err(ZstdError::CorruptBlock("Huffman literal stream overflow"));
            }
        }
        if out.len() - start_len != expected_len {
            return Err(ZstdError::CorruptBlock("Huffman literal size mismatch"));
        }
        Ok(())
    }
}

fn update_repeat_offsets(
    rep: &mut [u32; 3],
    lit_len: u32,
    offset_value: u32,
) -> Result<usize, ZstdError> {
    if offset_value == 0 {
        return Err(ZstdError::CorruptBlock("zero offset_value"));
    }
    let actual_offset: u32 = if offset_value > 3 {
        let off = offset_value - 3;
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = off;
        off
    } else if lit_len > 0 {
        match offset_value {
            1 => rep[0],
            2 => {
                let off = rep[1];
                rep[1] = rep[0];
                rep[0] = off;
                off
            }
            _ => {
                let off = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = off;
                off
            }
        }
    } else {
        match offset_value {
            1 => {
                let off = rep[1];
                rep[1] = rep[0];
                rep[0] = off;
                off
            }
            2 => {
                let off = rep[2];
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = off;
                off
            }
            _ => {
                if rep[0] <= 1 {
                    return Err(ZstdError::CorruptBlock("invalid repeat_offset_1 - 1 == 0"));
                }
                let off = rep[0] - 1;
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = off;
                off
            }
        }
    };
    Ok(actual_offset as usize)
}

struct FrameTables {
    ll_predef: FseDecodeTable,
    of_predef: FseDecodeTable,
    ml_predef: FseDecodeTable,
    prev_ll: Option<FseDecodeTable>,
    prev_of: Option<FseDecodeTable>,
    prev_ml: Option<FseDecodeTable>,
    prev_huff: Option<HuffmanTable>,
}

impl FrameTables {
    fn new() -> Self {
        Self {
            ll_predef: FseDecodeTable::from_normalized(
                LL_DEFAULT_ACCURACY_LOG,
                &LL_DEFAULT_NORM,
                35,
            )
            .unwrap(),
            of_predef: FseDecodeTable::from_normalized(
                OF_DEFAULT_ACCURACY_LOG,
                &OF_DEFAULT_NORM,
                28,
            )
            .unwrap(),
            ml_predef: FseDecodeTable::from_normalized(
                ML_DEFAULT_ACCURACY_LOG,
                &ML_DEFAULT_NORM,
                52,
            )
            .unwrap(),
            prev_ll: None,
            prev_of: None,
            prev_ml: None,
            prev_huff: None,
        }
    }
}

/// Decompresses a Zstandard frame (or concatenated frames) strictly bounded by `max_output_bytes`.
pub fn decompress_zstd_bounded(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, ZstdError> {
    if input.len() < 4 {
        return Err(ZstdError::UnexpectedEof);
    }

    let mut pos = 0usize;
    let mut total_out: Vec<u8> = Vec::new();
    let mut saw_zstd_frame = false;

    while pos < input.len() {
        if pos + 4 > input.len() {
            return Err(ZstdError::UnexpectedEof);
        }
        let magic = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
        pos += 4;

        if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic) {
            if pos + 4 > input.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            let skip_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos.saturating_add(skip_len) > input.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            pos += skip_len;
            continue;
        }

        if magic != ZSTD_MAGIC_NUMBER {
            return Err(ZstdError::InvalidMagic);
        }
        saw_zstd_frame = true;

        if pos >= input.len() {
            return Err(ZstdError::UnexpectedEof);
        }
        let fhd = input[pos];
        pos += 1;

        if (fhd & 0x08) != 0 {
            return Err(ZstdError::InvalidFrameHeader("reserved bit 3 must be zero"));
        }

        let fcs_flag = (fhd >> 6) & 0x03;
        let single_segment = (fhd & 0x20) != 0;
        let has_checksum = (fhd & 0x04) != 0;
        let dict_id_flag = fhd & 0x03;

        let window_size: u64 = if !single_segment {
            if pos >= input.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            let wd = input[pos];
            pos += 1;
            let exponent = (wd >> 3) as u32;
            let mantissa = (wd & 0x07) as u64;
            let window_log = 10 + exponent;
            let window_base = 1u64 << window_log;
            let window_add = (window_base / 8) * mantissa;
            window_base + window_add
        } else {
            0
        };

        let dict_field_len = match dict_id_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if pos + dict_field_len > input.len() {
            return Err(ZstdError::UnexpectedEof);
        }
        let dict_id: u32 = match dict_field_len {
            0 => 0,
            1 => input[pos] as u32,
            2 => u16::from_le_bytes(input[pos..pos + 2].try_into().unwrap()) as u32,
            _ => u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()),
        };
        pos += dict_field_len;
        if dict_id != 0 {
            return Err(ZstdError::UnsupportedDictionary);
        }

        let fcs_opt: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                if pos + 1 > input.len() {
                    return Err(ZstdError::UnexpectedEof);
                }
                let v = input[pos] as u64;
                pos += 1;
                Some(v)
            }
            (1, _) => {
                if pos + 2 > input.len() {
                    return Err(ZstdError::UnexpectedEof);
                }
                let v = u16::from_le_bytes(input[pos..pos + 2].try_into().unwrap()) as u64 + 256;
                pos += 2;
                Some(v)
            }
            (2, _) => {
                if pos + 4 > input.len() {
                    return Err(ZstdError::UnexpectedEof);
                }
                let v = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as u64;
                pos += 4;
                Some(v)
            }
            _ => {
                if pos + 8 > input.len() {
                    return Err(ZstdError::UnexpectedEof);
                }
                let v = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
                pos += 8;
                Some(v)
            }
        };

        if let Some(fcs) = fcs_opt {
            if fcs > (max_output_bytes as u64)
                || (total_out.len() as u64).saturating_add(fcs) > (max_output_bytes as u64)
            {
                return Err(ZstdError::OutputLimitExceeded {
                    requested: (total_out.len() as u64).saturating_add(fcs),
                    max_allowed: max_output_bytes,
                });
            }
        }

        let eff_window = if single_segment {
            fcs_opt.unwrap_or(0)
        } else {
            window_size
        };
        if !single_segment && eff_window > (MAX_ALLOWED_WINDOW_BYTES as u64) {
            return Err(ZstdError::InvalidFrameHeader("window size exceeds 16 MiB bound"));
        }
        let max_block_size = (eff_window.min(ZSTD_MAX_BLOCK_SIZE as u64) as usize).max(
            if single_segment {
                (fcs_opt.unwrap_or(0) as usize).min(ZSTD_MAX_BLOCK_SIZE)
            } else {
                ZSTD_MAX_BLOCK_SIZE
            },
        );

        let frame_start_out = total_out.len();
        if let Some(fcs) = fcs_opt {
            total_out.reserve((fcs as usize).min(65536));
        }

        let mut rep = [1u32, 4u32, 8u32];
        let mut tables = FrameTables::new();

        loop {
            if pos + 3 > input.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            let bh = (input[pos] as u32)
                | ((input[pos + 1] as u32) << 8)
                | ((input[pos + 2] as u32) << 16);
            pos += 3;

            let is_last = (bh & 1) != 0;
            let block_type = (bh >> 1) & 0x03;
            let block_size = (bh >> 3) as usize;

            match block_type {
                0 => {
                    // Raw_Block
                    if block_size > ZSTD_MAX_BLOCK_SIZE {
                        return Err(ZstdError::CorruptBlock("Raw_Block > 128 KiB"));
                    }
                    if pos + block_size > input.len() {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    if total_out.len().saturating_add(block_size) > max_output_bytes {
                        return Err(ZstdError::OutputLimitExceeded {
                            requested: (total_out.len() as u64) + (block_size as u64),
                            max_allowed: max_output_bytes,
                        });
                    }
                    total_out.extend_from_slice(&input[pos..pos + block_size]);
                    pos += block_size;
                }
                1 => {
                    // RLE_Block
                    if block_size > ZSTD_MAX_BLOCK_SIZE {
                        return Err(ZstdError::CorruptBlock("RLE_Block > 128 KiB"));
                    }
                    if pos >= input.len() {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    let byte = input[pos];
                    pos += 1;
                    if total_out.len().saturating_add(block_size) > max_output_bytes {
                        return Err(ZstdError::OutputLimitExceeded {
                            requested: (total_out.len() as u64) + (block_size as u64),
                            max_allowed: max_output_bytes,
                        });
                    }
                    total_out.resize(total_out.len() + block_size, byte);
                }
                2 => {
                    // Compressed_Block
                    if block_size > ZSTD_MAX_BLOCK_SIZE || pos + block_size > input.len() {
                        if pos + block_size > input.len() {
                            return Err(ZstdError::UnexpectedEof);
                        }
                        return Err(ZstdError::CorruptBlock("Compressed_Block > 128 KiB"));
                    }
                    let cblock = &input[pos..pos + block_size];
                    pos += block_size;
                    decode_compressed_block(
                        cblock,
                        &mut total_out,
                        frame_start_out,
                        eff_window as usize,
                        max_block_size,
                        max_output_bytes,
                        &mut rep,
                        &mut tables,
                    )?;
                }
                _ => return Err(ZstdError::CorruptBlock("reserved Block_Type == 3")),
            }

            if is_last {
                break;
            }
        }

        let frame_out_len = total_out.len() - frame_start_out;
        if let Some(fcs) = fcs_opt {
            if (frame_out_len as u64) != fcs {
                return Err(ZstdError::CorruptBlock(
                    "decompressed frame length != Frame_Content_Size",
                ));
            }
        }

        if has_checksum {
            if pos + 4 > input.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            let expected = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let actual = xxh64_checksum32(&total_out[frame_start_out..]);
            if actual != expected {
                return Err(ZstdError::ChecksumMismatch { expected, actual });
            }
        }
    }

    if !saw_zstd_frame {
        return Err(ZstdError::InvalidMagic);
    }

    Ok(total_out)
}

#[allow(clippy::too_many_arguments)]
fn decode_compressed_block(
    cblock: &[u8],
    out: &mut Vec<u8>,
    frame_start_out: usize,
    window_limit: usize,
    max_block_size: usize,
    max_output_bytes: usize,
    rep: &mut [u32; 3],
    tables: &mut FrameTables,
) -> Result<(), ZstdError> {
    if cblock.is_empty() {
        return Err(ZstdError::UnexpectedEof);
    }

    // 1. Decode `Literals_Section` (`RFC 8878 §3.1.1.3.1`).
    let (literals, mut idx) = decode_literals_section(cblock, tables)?;
    if literals.len() > ZSTD_MAX_BLOCK_SIZE {
        return Err(ZstdError::CorruptBlock("Literals > 128 KiB"));
    }

    // 2. Decode `Sequences_Section_Header` (`RFC 8878 §3.1.1.3.2.1`).
    if idx >= cblock.len() {
        return Err(ZstdError::UnexpectedEof);
    }
    let b0 = cblock[idx] as usize;
    idx += 1;

    let block_out_start = out.len();

    if b0 == 0 {
        if idx != cblock.len() {
            return Err(ZstdError::CorruptBlock("trailing bytes after 0-sequence header"));
        }
        if out.len().saturating_add(literals.len()) > max_output_bytes {
            return Err(ZstdError::OutputLimitExceeded {
                requested: (out.len() as u64) + (literals.len() as u64),
                max_allowed: max_output_bytes,
            });
        }
        out.extend_from_slice(&literals);
        return Ok(());
    }

    let num_seq = if b0 < 128 {
        b0
    } else if b0 < 255 {
        if idx >= cblock.len() {
            return Err(ZstdError::UnexpectedEof);
        }
        let b1 = cblock[idx] as usize;
        idx += 1;
        ((b0 - 128) << 8) + b1
    } else {
        if idx + 2 > cblock.len() {
            return Err(ZstdError::UnexpectedEof);
        }
        let v = (cblock[idx] as usize) + ((cblock[idx + 1] as usize) << 8) + 0x7F00;
        idx += 2;
        v
    };

    if idx >= cblock.len() {
        return Err(ZstdError::UnexpectedEof);
    }
    let modes = cblock[idx];
    idx += 1;
    if (modes & 0x03) != 0 {
        return Err(ZstdError::CorruptBlock("reserved sequence compression mode bits"));
    }

    let ll_mode = (modes >> 6) & 0x03;
    let of_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;

    let ll_table = resolve_seq_table(
        ll_mode,
        cblock,
        &mut idx,
        35,
        9,
        &tables.ll_predef,
        &mut tables.prev_ll,
    )?;
    let of_table = resolve_seq_table(
        of_mode,
        cblock,
        &mut idx,
        31,
        8,
        &tables.of_predef,
        &mut tables.prev_of,
    )?;
    let ml_table = resolve_seq_table(
        ml_mode,
        cblock,
        &mut idx,
        52,
        9,
        &tables.ml_predef,
        &mut tables.prev_ml,
    )?;

    if idx >= cblock.len() {
        return Err(ZstdError::UnexpectedEof);
    }
    let mut br = BackwardBitReader::new(&cblock[idx..])?;

    let mut ll_state = br.read_bits(ll_table.accuracy_log)? as usize;
    let mut of_state = br.read_bits(of_table.accuracy_log)? as usize;
    let mut ml_state = br.read_bits(ml_table.accuracy_log)? as usize;

    let mut lit_cursor = 0usize;

    for seq_idx in 0..num_seq {
        let ll_entry = ll_table.entries[ll_state];
        let of_entry = of_table.entries[of_state];
        let ml_entry = ml_table.entries[ml_state];

        let of_code = of_entry.symbol;
        let ml_code = ml_entry.symbol as usize;
        let ll_code = ll_entry.symbol as usize;

        if of_code > 31 || ml_code >= ML_BASELINES.len() || ll_code >= LL_BASELINES.len() {
            return Err(ZstdError::CorruptBlock("sequence symbol code out of bounds"));
        }

        // Read extra bits in exact RFC 8878 §3.1.1.3.2 order: OF, ML, LL.
        let of_extra = br.read_bits(of_code)?;
        let offset_value = (1u32 << of_code) + of_extra;

        let ml_extra = br.read_bits(ML_BITS[ml_code])?;
        let match_len = (ML_BASELINES[ml_code] + ml_extra) as usize;

        let ll_extra = br.read_bits(LL_BITS[ll_code])?;
        let lit_len = (LL_BASELINES[ll_code] + ll_extra) as usize;

        if seq_idx + 1 < num_seq {
            // Update states in exact RFC 8878 §3.1.1.3.2 order: LL, ML, OF.
            ll_state =
                (ll_entry.new_state_base as usize) + (br.read_bits(ll_entry.nb_bits)? as usize);
            ml_state =
                (ml_entry.new_state_base as usize) + (br.read_bits(ml_entry.nb_bits)? as usize);
            of_state =
                (of_entry.new_state_base as usize) + (br.read_bits(of_entry.nb_bits)? as usize);
        }

        if lit_cursor + lit_len > literals.len() {
            return Err(ZstdError::CorruptBlock("sequence literals exceed literal buffer"));
        }

        let added = lit_len.saturating_add(match_len);
        if out.len().saturating_add(added) > max_output_bytes {
            return Err(ZstdError::OutputLimitExceeded {
                requested: (out.len() as u64) + (added as u64),
                max_allowed: max_output_bytes,
            });
        }
        if (out.len() - block_out_start).saturating_add(added) > ZSTD_MAX_BLOCK_SIZE.max(max_block_size)
        {
            return Err(ZstdError::CorruptBlock("compressed block decompressed > 128 KiB"));
        }

        if lit_len > 0 {
            out.extend_from_slice(&literals[lit_cursor..lit_cursor + lit_len]);
            lit_cursor += lit_len;
        }

        let actual_offset = update_repeat_offsets(rep, lit_len as u32, offset_value)?;
        let produced_in_frame = out.len() - frame_start_out;
        if actual_offset == 0
            || actual_offset > produced_in_frame
            || (window_limit > 0 && actual_offset > window_limit)
        {
            return Err(ZstdError::CorruptBlock("match offset out of frame/window bounds"));
        }

        // Copy `match_len` bytes (supporting overlapping RLE-style `actual_offset < match_len`!).
        let copy_src_start = out.len() - actual_offset;
        if actual_offset >= match_len {
            out.extend_from_within(copy_src_start..copy_src_start + match_len);
        } else {
            for i in 0..match_len {
                let b = out[copy_src_start + i];
                out.push(b);
            }
        }
    }

    if !br.is_finished() {
        return Err(ZstdError::CorruptBlock("unconsumed bits in sequence bitstream"));
    }

    // Copy remaining trailing literals.
    let rem_lits = literals.len() - lit_cursor;
    if rem_lits > 0 {
        if out.len().saturating_add(rem_lits) > max_output_bytes {
            return Err(ZstdError::OutputLimitExceeded {
                requested: (out.len() as u64) + (rem_lits as u64),
                max_allowed: max_output_bytes,
            });
        }
        if (out.len() - block_out_start).saturating_add(rem_lits) > ZSTD_MAX_BLOCK_SIZE {
            return Err(ZstdError::CorruptBlock("compressed block > 128 KiB"));
        }
        out.extend_from_slice(&literals[lit_cursor..]);
    }

    Ok(())
}

fn resolve_seq_table(
    mode: u8,
    cblock: &[u8],
    idx: &mut usize,
    max_symbol: usize,
    max_acc_log: u8,
    predef: &FseDecodeTable,
    prev_slot: &mut Option<FseDecodeTable>,
) -> Result<FseDecodeTable, ZstdError> {
    match mode {
        0 => {
            let t = predef.clone();
            *prev_slot = Some(t.clone());
            Ok(t)
        }
        1 => {
            if *idx >= cblock.len() {
                return Err(ZstdError::UnexpectedEof);
            }
            let sym = cblock[*idx];
            *idx += 1;
            if (sym as usize) > max_symbol {
                return Err(ZstdError::CorruptBlock("RLE sequence symbol out of range"));
            }
            let t = FseDecodeTable::rle(sym);
            *prev_slot = Some(t.clone());
            Ok(t)
        }
        2 => {
            let (t, used) = read_fse_compressed_table(&cblock[*idx..], max_symbol, max_acc_log)?;
            *idx += used;
            *prev_slot = Some(t.clone());
            Ok(t)
        }
        3 => prev_slot
            .clone()
            .ok_or(ZstdError::CorruptBlock("Repeat_Mode without previous FSE table")),
        _ => unreachable!(),
    }
}

fn decode_literals_section(
    cblock: &[u8],
    tables: &mut FrameTables,
) -> Result<(Vec<u8>, usize), ZstdError> {
    let b0 = cblock[0];
    let lit_type = b0 & 0x03;
    let size_fmt = (b0 >> 2) & 0x03;

    match lit_type {
        0 | 1 => {
            // Raw_Literals_Block (0) or RLE_Literals_Block (1)
            let (regen_size, hdr_len) = match size_fmt {
                0 | 2 => ((b0 >> 3) as usize, 1usize),
                1 => {
                    if cblock.len() < 2 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    (((b0 >> 4) as usize) | ((cblock[1] as usize) << 4), 2usize)
                }
                _ => {
                    if cblock.len() < 3 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    (
                        ((b0 >> 4) as usize)
                            | ((cblock[1] as usize) << 4)
                            | ((cblock[2] as usize) << 12),
                        3usize,
                    )
                }
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err(ZstdError::CorruptBlock("Literals > 128 KiB"));
            }
            if lit_type == 0 {
                if cblock.len() < hdr_len + regen_size {
                    return Err(ZstdError::UnexpectedEof);
                }
                Ok((
                    cblock[hdr_len..hdr_len + regen_size].to_vec(),
                    hdr_len + regen_size,
                ))
            } else {
                if cblock.len() < hdr_len + 1 {
                    return Err(ZstdError::UnexpectedEof);
                }
                Ok((vec![cblock[hdr_len]; regen_size], hdr_len + 1))
            }
        }
        2 | 3 => {
            // Compressed_Literals_Block (2) or Treeless_Literals_Block (3)
            let (num_streams, regen_size, comp_size, hdr_len) = match size_fmt {
                0 => {
                    if cblock.len() < 3 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    let h = (cblock[0] as usize)
                        | ((cblock[1] as usize) << 8)
                        | ((cblock[2] as usize) << 16);
                    (1usize, (h >> 4) & 0x3FF, h >> 14, 3usize)
                }
                1 => {
                    if cblock.len() < 3 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    let h = (cblock[0] as usize)
                        | ((cblock[1] as usize) << 8)
                        | ((cblock[2] as usize) << 16);
                    (4usize, (h >> 4) & 0x3FF, h >> 14, 3usize)
                }
                2 => {
                    if cblock.len() < 4 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    let h = u32::from_le_bytes(cblock[0..4].try_into().unwrap()) as usize;
                    (4usize, (h >> 4) & 0x3FFF, h >> 18, 4usize)
                }
                _ => {
                    if cblock.len() < 5 {
                        return Err(ZstdError::UnexpectedEof);
                    }
                    let h = (u32::from_le_bytes(cblock[0..4].try_into().unwrap()) as usize)
                        | ((cblock[4] as usize) << 32);
                    (4usize, (h >> 4) & 0x3FFFF, h >> 22, 5usize)
                }
            };

            if regen_size > ZSTD_MAX_BLOCK_SIZE || cblock.len() < hdr_len + comp_size {
                if cblock.len() < hdr_len + comp_size {
                    return Err(ZstdError::UnexpectedEof);
                }
                return Err(ZstdError::CorruptBlock("Huffman literals > 128 KiB"));
            }

            let lit_body = &cblock[hdr_len..hdr_len + comp_size];
            let mut body_off = 0usize;
            let huff = if lit_type == 2 {
                let (t, tree_len) = HuffmanTable::parse_tree(lit_body)?;
                body_off += tree_len;
                tables.prev_huff = Some(t.clone());
                t
            } else {
                tables
                    .prev_huff
                    .clone()
                    .ok_or(ZstdError::CorruptBlock("Treeless literals without prior Huffman tree"))?
            };

            let mut out = Vec::with_capacity(regen_size);
            if num_streams == 1 {
                huff.decode_single_stream(&lit_body[body_off..], &mut out, regen_size)?;
            } else {
                if lit_body.len() < body_off + 6 {
                    return Err(ZstdError::UnexpectedEof);
                }
                let s1 = u16::from_le_bytes(
                    lit_body[body_off..body_off + 2].try_into().unwrap(),
                ) as usize;
                let s2 = u16::from_le_bytes(
                    lit_body[body_off + 2..body_off + 4].try_into().unwrap(),
                ) as usize;
                let s3 = u16::from_le_bytes(
                    lit_body[body_off + 4..body_off + 6].try_into().unwrap(),
                ) as usize;
                body_off += 6;
                if body_off
                    .saturating_add(s1)
                    .saturating_add(s2)
                    .saturating_add(s3)
                    > lit_body.len()
                {
                    return Err(ZstdError::CorruptBlock("invalid 4-stream Huffman jump table"));
                }
                let chunk_regen = (regen_size + 3) / 4;
                let ranges = [
                    (body_off, s1, chunk_regen),
                    (body_off + s1, s2, chunk_regen),
                    (body_off + s1 + s2, s3, chunk_regen),
                    (
                        body_off + s1 + s2 + s3,
                        lit_body.len() - (body_off + s1 + s2 + s3),
                        regen_size.saturating_sub(chunk_regen * 3),
                    ),
                ];
                for (st_off, st_len, exp) in ranges {
                    huff.decode_single_stream(&lit_body[st_off..st_off + st_len], &mut out, exp)?;
                }
            }
            Ok((out, hdr_len + comp_size))
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh64_matches_known_reference_vectors() {
        // Empty string seed=0 XXH64 = 0xEF46DB3751D8E999 -> low32 = 0x51D8E999
        assert_eq!(xxh64_checksum32(b""), 0x51D8_E999);
        // "test" seed=0 XXH64 = 0x4FDCCA5DDB678139 -> low32 = 0xDB678139
        assert_eq!(xxh64_checksum32(b"test"), 0xDB67_8139);
        // 64-byte multi-stripe vector
        let buf: Vec<u8> = (0..64u8).collect();
        let c1 = xxh64_checksum32(&buf);
        let c2 = xxh64_checksum32(&buf);
        assert_eq!(c1, c2);
        assert_ne!(c1, 0);
    }

    #[test]
    fn zstd_roundtrip_empty_rle_raw_ansi_snapshot_and_multiblock() {
        // 1. Empty payload
        let c_empty = compress_zstd(b"");
        assert_eq!(decompress_zstd_bounded(&c_empty, 1024).unwrap(), b"");

        // 2. Pure RLE block
        let rle = vec![b' '; 8192];
        let c_rle = compress_zstd(&rle);
        assert!(c_rle.len() < 32, "expected tiny RLE frame, got {}", c_rle.len());
        assert_eq!(decompress_zstd_bounded(&c_rle, 16384).unwrap(), rle);

        // 3. Realistic ANSI vt100 terminal snapshot (styled rows, cursor escapes, spaces)
        let mut snap = Vec::new();
        snap.extend_from_slice(b"\x1bc\x1b[?1049h");
        for row in 1..=40 {
            snap.extend_from_slice(
                format!(
                    "\x1b[{row};1H\x1b[38;5;39m[MLCA Session #1]\x1b[0m  status: Ready | row={row:02} | {:60}",
                    ""
                )
                .as_bytes(),
            );
        }
        let c_snap = try_compress_snapshot_beneficial(&snap).expect("ANSI snapshot must compress");
        assert!(
            c_snap.len() * 2 < snap.len(),
            "expected >2x compression on ANSI snapshot: raw={} vs zstd={}",
            snap.len(),
            c_snap.len()
        );
        let decoded = decompress_zstd_bounded(&c_snap, 1024 * 1024).unwrap();
        assert_eq!(decoded, snap);

        // 4. Multi-block (> 128 KiB) mixed terminal output + incompressible noise
        let mut big = Vec::with_capacity(300 * 1024);
        for i in 0..5000u32 {
            big.extend_from_slice(
                format!("\x1b[32mbuild[{i:04}]\x1b[0m Compiling crate_{} v0.1.0 (/workspace/mlca)\r\n", i % 17)
                    .as_bytes(),
            );
        }
        assert!(big.len() > 2 * ZSTD_MAX_BLOCK_SIZE);
        let c_big = compress_zstd(&big);
        assert!(c_big.len() < big.len() / 3);
        assert_eq!(
            decompress_zstd_bounded(&c_big, 8 * 1024 * 1024).unwrap(),
            big
        );
    }

    #[test]
    fn rejects_decompression_bomb_and_corrupted_checksum() {
        let bomb = vec![b'A'; 64 * 1024];
        let mut compressed = compress_zstd(&bomb);

        // 1. Bomb guard rejects before allocating > max_output_bytes (`4096`).
        assert!(matches!(
            decompress_zstd_bounded(&compressed, 4096),
            Err(ZstdError::OutputLimitExceeded { .. })
        ));

        // 2. Flip 1 bit in the trailing XXH64 checksum -> MUST fail integrity check!
        let last = compressed.len() - 1;
        compressed[last] ^= 0x01;
        assert!(matches!(
            decompress_zstd_bounded(&compressed, 128 * 1024),
            Err(ZstdError::ChecksumMismatch { .. })
        ));
    }
}
