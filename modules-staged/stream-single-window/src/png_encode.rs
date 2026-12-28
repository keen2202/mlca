#![forbid(unsafe_code)]

//! Zero-dependency pure-Rust PNG encoder and proportional box downscaler for Gate-2B single-window previews.
//!
//! Produces standard 8-bit RGB (`color_type = 2`) PNG images compressed with PNG Sub scanline filtering
//! and RFC 1950/1951 zlib + Fixed-Huffman LZ77 DEFLATE so desktop UI windows compress cleanly within
//! `max_frame_bytes` while remaining 100% browser-compatible (Safari / Chrome / Firefox).

pub const DEFAULT_PREVIEW_MAX_EDGE: u32 = 1280;
const MIN_PREVIEW_MAX_EDGE: u32 = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbImage {
    pub width: u32,
    pub height: u32,
    /// Packed `R, G, B` bytes in top-to-bottom row-major order (`width * height * 3` bytes).
    pub rgb: Vec<u8>,
}

impl RgbImage {
    pub fn new(width: u32, height: u32, rgb: Vec<u8>) -> Result<Self, String> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(3))
            .ok_or_else(|| "image dimensions overflow".to_owned())?;
        if width == 0 || height == 0 {
            return Err("image dimensions must be > 0".into());
        }
        if rgb.len() != expected {
            return Err(format!(
                "RGB buffer length mismatch: expected {expected}, got {}",
                rgb.len()
            ));
        }
        Ok(Self { width, height, rgb })
    }
}

/// Proportionally downscales an RGB image using box-area averaging so its longest edge is `<= max_edge`.
pub fn downscale_proportional(img: &RgbImage, max_edge: u32) -> RgbImage {
    let max_edge = max_edge.max(1);
    let longest = img.width.max(img.height);
    if longest <= max_edge {
        return img.clone();
    }

    let scale = (max_edge as f64) / (longest as f64);
    let dst_w = ((img.width as f64) * scale).round().max(1.0) as u32;
    let dst_h = ((img.height as f64) * scale).round().max(1.0) as u32;

    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 3];
    let src_w = img.width as usize;
    let src_h = img.height as usize;

    for dy in 0..(dst_h as usize) {
        let sy0 = (dy * src_h) / (dst_h as usize);
        let sy1 = (((dy + 1) * src_h) / (dst_h as usize)).max(sy0 + 1).min(src_h);
        for dx in 0..(dst_w as usize) {
            let sx0 = (dx * src_w) / (dst_w as usize);
            let sx1 = (((dx + 1) * src_w) / (dst_w as usize)).max(sx0 + 1).min(src_w);

            let mut r_sum: u64 = 0;
            let mut g_sum: u64 = 0;
            let mut b_sum: u64 = 0;
            let mut count: u64 = 0;
            for sy in sy0..sy1 {
                let row_off = sy * src_w * 3;
                for sx in sx0..sx1 {
                    let idx = row_off + sx * 3;
                    r_sum += img.rgb[idx] as u64;
                    g_sum += img.rgb[idx + 1] as u64;
                    b_sum += img.rgb[idx + 2] as u64;
                    count += 1;
                }
            }
            let out_idx = (dy * (dst_w as usize) + dx) * 3;
            out[out_idx] = (r_sum / count) as u8;
            out[out_idx + 1] = (g_sum / count) as u8;
            out[out_idx + 2] = (b_sum / count) as u8;
        }
    }

    RgbImage {
        width: dst_w,
        height: dst_h,
        rgb: out,
    }
}

/// Encodes `img` to PNG (`image/png`), automatically downscaling from `max_edge` step-by-step
/// until the encoded byte size fits within `max_bytes`.
/// Returns `(encoded_width, encoded_height, png_bytes)`.
pub fn encode_png_within_budget(
    img: &RgbImage,
    max_edge: u32,
    max_bytes: usize,
) -> Result<(u32, u32, Vec<u8>), String> {
    let mut edge = max_edge.max(MIN_PREVIEW_MAX_EDGE);
    loop {
        let candidate = downscale_proportional(img, edge);
        let encoded = encode_png_rgb(&candidate);
        if encoded.len() <= max_bytes {
            return Ok((candidate.width, candidate.height, encoded));
        }
        if edge <= MIN_PREVIEW_MAX_EDGE || candidate.width.max(candidate.height) <= MIN_PREVIEW_MAX_EDGE
        {
            return Err(format!(
                "PNG frame ({} bytes at {}x{}) still exceeds max_frame_bytes ({max_bytes})",
                encoded.len(),
                candidate.width,
                candidate.height
            ));
        }
        let next_edge = ((edge as u64 * 3) / 4) as u32;
        edge = next_edge.max(MIN_PREVIEW_MAX_EDGE).min(edge.saturating_sub(1));
    }
}

/// Encodes an 8-bit RGB image into a valid standard PNG (`image/png`) byte vector.
pub fn encode_png_rgb(img: &RgbImage) -> Vec<u8> {
    let row_bytes = (img.width as usize) * 3;
    let mut filtered = Vec::with_capacity((row_bytes + 1) * (img.height as usize));

    // Apply PNG Sub filter (type 1): strong compression for flat UI panels & code editors.
    for y in 0..(img.height as usize) {
        filtered.push(1u8);
        let row = &img.rgb[y * row_bytes..(y + 1) * row_bytes];
        for i in 0..row_bytes {
            let left = if i >= 3 { row[i - 3] } else { 0 };
            filtered.push(row[i].wrapping_sub(left));
        }
    }

    let compressed = zlib_compress_fixed_huffman(&filtered);

    let mut png = Vec::with_capacity(64 + compressed.len());
    // Standard 8-byte PNG signature
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    // IHDR chunk
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&img.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&img.height.to_be_bytes());
    ihdr[8] = 8; // bit depth = 8
    ihdr[9] = 2; // color type = Truecolor RGB
    ihdr[10] = 0; // compression = deflate
    ihdr[11] = 0; // filter = adaptive
    ihdr[12] = 0; // interlace = none
    write_png_chunk(&mut png, b"IHDR", &ihdr);

    // IDAT chunk
    write_png_chunk(&mut png, b"IDAT", &compressed);

    // IEND chunk
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_two_slices(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_two_slices(a: &[u8], b: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitWriter {
    buf: Vec<u8>,
    bit_buf: u64,
    bit_count: u32,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Writes `nbits` LSB-first (used for DEFLATE block headers & length/distance extra bits).
    #[inline]
    fn write_bits_lsb(&mut self, value: u32, nbits: u32) {
        self.bit_buf |= (value as u64) << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.buf.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    /// Writes `nbits` MSB-first (used for DEFLATE Huffman codes per RFC 1951 §3.1.1).
    #[inline]
    fn write_bits_msb(&mut self, value: u32, nbits: u32) {
        let mut rev = 0u32;
        for i in 0..nbits {
            if ((value >> (nbits - 1 - i)) & 1) != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits_lsb(rev, nbits);
    }

    fn finish_byte_aligned(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.buf.push((self.bit_buf & 0xFF) as u8);
        }
        self.buf
    }
}

#[inline]
fn write_fixed_litlen(bw: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => bw.write_bits_msb(0x30 + (sym as u32), 8),
        144..=255 => bw.write_bits_msb(0x190 + ((sym - 144) as u32), 9),
        256..=279 => bw.write_bits_msb((sym - 256) as u32, 7),
        280..=287 => bw.write_bits_msb(0xC0 + ((sym - 280) as u32), 8),
        _ => unreachable!("invalid DEFLATE litlen symbol"),
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

#[inline]
fn write_match(bw: &mut BitWriter, length: usize, distance: usize) {
    debug_assert!((3..=258).contains(&length));
    debug_assert!((1..=32768).contains(&distance));

    let len_u16 = length as u16;
    let mut len_idx = 0usize;
    if len_u16 == 258 {
        len_idx = 28;
    } else {
        while len_idx + 1 < 28 && LEN_BASE[len_idx + 1] <= len_u16 {
            len_idx += 1;
        }
    }
    write_fixed_litlen(bw, 257 + (len_idx as u16));
    let l_extra = LEN_EXTRA[len_idx];
    if l_extra > 0 {
        bw.write_bits_lsb((len_u16 - LEN_BASE[len_idx]) as u32, l_extra);
    }

    let dist_u16 = distance as u16;
    let mut dist_idx = 0usize;
    while dist_idx + 1 < 30 && DIST_BASE[dist_idx + 1] <= dist_u16 {
        dist_idx += 1;
    }
    bw.write_bits_msb(dist_idx as u32, 5);
    let d_extra = DIST_EXTRA[dist_idx];
    if d_extra > 0 {
        bw.write_bits_lsb((dist_u16 - DIST_BASE[dist_idx]) as u32, d_extra);
    }
}

/// Fast RFC 1950 zlib stream with RFC 1951 Fixed-Huffman LZ77 DEFLATE compression.
fn zlib_compress_fixed_huffman(input: &[u8]) -> Vec<u8> {
    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const MAX_WINDOW: usize = 32768;
    const MAX_MATCH: usize = 258;

    let mut bw = BitWriter::with_capacity(input.len() / 3 + 32);
    // Zlib header: CMF=0x78 (DEFLATE 32K), FLG=0x01 (FCHECK valid, no FDICT)
    bw.buf.push(0x78);
    bw.buf.push(0x01);

    // Single final fixed-Huffman DEFLATE block: BFINAL=1, BTYPE=01
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);

    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut pos = 0usize;
    let n = input.len();

    let hash3 = |slice: &[u8], i: usize| -> usize {
        let v = (slice[i] as u32) | ((slice[i + 1] as u32) << 8) | ((slice[i + 2] as u32) << 16);
        ((v.wrapping_mul(0x1E35_A7BD)) >> (32 - HASH_BITS)) as usize
    };

    while pos < n {
        if pos + 3 <= n {
            let h = hash3(input, pos);
            let prev = head[h];
            head[h] = pos as u32;

            if prev != u32::MAX {
                let prev_idx = prev as usize;
                let dist = pos - prev_idx;
                if (1..=MAX_WINDOW).contains(&dist)
                    && input[prev_idx] == input[pos]
                    && input[prev_idx + 1] == input[pos + 1]
                    && input[prev_idx + 2] == input[pos + 2]
                {
                    let max_len = (n - pos).min(MAX_MATCH);
                    let mut mlen = 3usize;
                    while mlen < max_len && input[prev_idx + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    write_match(&mut bw, mlen, dist);
                    // Insert skipped positions sparingly for speed while maintaining high ratio
                    let end = pos + mlen;
                    let mut k = pos + 1;
                    while k < end && k + 3 <= n {
                        let kh = hash3(input, k);
                        head[kh] = k as u32;
                        k += 1;
                    }
                    pos = end;
                    continue;
                }
            }
        }
        write_fixed_litlen(&mut bw, input[pos] as u16);
        pos += 1;
    }

    // End-of-block symbol 256
    write_fixed_litlen(&mut bw, 256);

    let mut out = bw.finish_byte_aligned();
    out.extend_from_slice(&adler32(input).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_png_and_downscales_4k_into_frame_budget() {
        // Synthetic 3840x2160 4K desktop screenshot with horizontal UI bars & gradient text area
        let w = 3840u32;
        let h = 2160u32;
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..(h as usize) {
            for x in 0..(w as usize) {
                let idx = (y * (w as usize) + x) * 3;
                if y < 60 {
                    rgb[idx] = 22;
                    rgb[idx + 1] = 27;
                    rgb[idx + 2] = 34;
                } else {
                    rgb[idx] = ((x / 16) % 256) as u8;
                    rgb[idx + 1] = ((y / 16) % 256) as u8;
                    rgb[idx + 2] = 48;
                }
            }
        }
        let img = RgbImage::new(w, h, rgb).unwrap();

        let (ew, eh, png) =
            encode_png_within_budget(&img, DEFAULT_PREVIEW_MAX_EDGE, 512 * 1024).unwrap();
        assert!(ew <= DEFAULT_PREVIEW_MAX_EDGE);
        assert!(eh <= DEFAULT_PREVIEW_MAX_EDGE);
        assert_eq!(ew, 1280);
        assert_eq!(eh, 720);
        assert!(png.len() <= 512 * 1024);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), ew);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), eh);
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }

    #[cfg(unix)]
    #[test]
    fn encoded_png_round_trips_losslessly_through_python_zlib() {
        // Build a small high-entropy + repetitive RGB image and verify exact pixel recovery via stdlib zlib.
        let w = 37u32;
        let h = 23u32;
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                if y < 10 {
                    rgb.extend_from_slice(&[13, 17, 23]);
                } else {
                    rgb.push(((x * 17 + y * 31) % 256) as u8);
                    rgb.push(((x * 7 + y * 53) % 256) as u8);
                    rgb.push(((x * 29 + y * 11) % 256) as u8);
                }
            }
        }
        let img = RgbImage::new(w, h, rgb.clone()).unwrap();
        let png = encode_png_rgb(&img);

        let py_script = r#"
import struct, sys, zlib
data = sys.stdin.buffer.read()
assert data[:8] == b'\x89PNG\r\n\x1a\n', 'bad sig'
pos = 8
idat = bytearray()
w = h = 0
while pos < len(data):
    ln, ctype = struct.unpack('>I4s', data[pos:pos+8])
    chunk = data[pos+8:pos+8+ln]
    crc, = struct.unpack('>I', data[pos+8+ln:pos+12+ln])
    assert (zlib.crc32(ctype + chunk) & 0xffffffff) == crc, f'bad crc {ctype}'
    if ctype == b'IHDR':
        w, h, bd, ct, comp, flt, inter = struct.unpack('>IIBBBBB', chunk)
        assert (bd, ct, comp, flt, inter) == (8, 2, 0, 0, 0)
    elif ctype == b'IDAT':
        idat.extend(chunk)
    pos += 12 + ln
raw = zlib.decompress(bytes(idat))
row_len = w * 3
out = bytearray()
for y in range(h):
    off = y * (row_len + 1)
    assert raw[off] == 1
    row = bytearray(raw[off+1:off+1+row_len])
    for i in range(3, row_len):
        row[i] = (row[i] + row[i-3]) & 0xff
    out.extend(row)
sys.stdout.buffer.write(out)
"#;
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("python3 available in linux test env");
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&png).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "python PNG decode failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, rgb);
    }
}
