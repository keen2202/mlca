use zeroize::Zeroize;

/// Fixed-capacity in-memory circular terminal output buffer (`docs/02 §5`).
/// Automatically zeroes every byte of memory on `Drop` (session close or daemon shutdown).
pub struct ZeroizingRingBuffer {
    buf: Vec<u8>,
    capacity: usize,
    start: usize,
    len: usize,
    base_offset: u64,
    end_offset: u64,
}

impl std::fmt::Debug for ZeroizingRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroizingRingBuffer")
            .field("capacity", &self.capacity)
            .field("len", &self.len)
            .field("base_offset", &self.base_offset)
            .field("end_offset", &self.end_offset)
            .finish()
    }
}

impl Drop for ZeroizingRingBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.start = 0;
        self.len = 0;
    }
}

impl ZeroizingRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: vec![0u8; cap],
            capacity: cap,
            start: 0,
            len: 0,
            base_offset: 0,
            end_offset: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }

    /// Appends raw PTY output bytes, overwriting the oldest bytes if capacity is exceeded.
    /// Returns the new global `pty_offset` (`end_offset`).
    pub fn push(&mut self, data: &[u8]) -> u64 {
        if data.is_empty() {
            return self.end_offset;
        }
        self.end_offset = self.end_offset.saturating_add(data.len() as u64);

        if data.len() >= self.capacity {
            let tail = &data[data.len() - self.capacity..];
            self.buf.copy_from_slice(tail);
            self.start = 0;
            self.len = self.capacity;
            self.base_offset = self.end_offset - self.capacity as u64;
            return self.end_offset;
        }

        let free = self.capacity - self.len;
        if data.len() > free {
            let evict = data.len() - free;
            self.start = (self.start + evict) % self.capacity;
            self.len -= evict;
            self.base_offset = self.base_offset.saturating_add(evict as u64);
        }

        let write_pos = (self.start + self.len) % self.capacity;
        let first_part = (self.capacity - write_pos).min(data.len());
        self.buf[write_pos..write_pos + first_part].copy_from_slice(&data[..first_part]);
        if first_part < data.len() {
            let rem = data.len() - first_part;
            self.buf[..rem].copy_from_slice(&data[first_part..]);
        }
        self.len += data.len();
        self.end_offset
    }

    /// Returns bytes in `[from_offset..self.end_offset)` if still completely retained in memory.
    /// Returns `None` if `from_offset` was evicted (`< base_offset`) or out of bounds (`> end_offset`).
    pub fn slice_from(&self, from_offset: u64) -> Option<Vec<u8>> {
        if from_offset < self.base_offset || from_offset > self.end_offset {
            return None;
        }
        let skip = (from_offset - self.base_offset) as usize;
        let count = (self.end_offset - from_offset) as usize;
        if count == 0 {
            return Some(Vec::new());
        }
        let read_start = (self.start + skip) % self.capacity;
        let mut out = Vec::with_capacity(count);
        let first_part = (self.capacity - read_start).min(count);
        out.extend_from_slice(&self.buf[read_start..read_start + first_part]);
        if first_part < count {
            out.extend_from_slice(&self.buf[..count - first_part]);
        }
        Some(out)
    }

    /// Explicitly wipe buffer contents immediately.
    pub fn clear_and_zeroize(&mut self) {
        self.buf.zeroize();
        self.start = 0;
        self.len = 0;
        self.base_offset = self.end_offset;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_wraparound_and_slice_from() {
        let mut rb = ZeroizingRingBuffer::new(8);
        assert_eq!(rb.push(b"abcd"), 4);
        assert_eq!(rb.slice_from(0).unwrap(), b"abcd");
        assert_eq!(rb.slice_from(2).unwrap(), b"cd");
        assert_eq!(rb.slice_from(4).unwrap(), b"");

        assert_eq!(rb.push(b"efghij"), 10);
        assert_eq!(rb.base_offset(), 2);
        assert_eq!(rb.end_offset(), 10);
        assert!(rb.slice_from(0).is_none());
        assert!(rb.slice_from(1).is_none());
        assert_eq!(rb.slice_from(2).unwrap(), b"cdefghij");
        assert_eq!(rb.slice_from(6).unwrap(), b"ghij");

        // Larger than capacity push
        assert_eq!(rb.push(b"0123456789ABCDEF"), 26);
        assert_eq!(rb.base_offset(), 18);
        assert_eq!(rb.slice_from(18).unwrap(), b"89ABCDEF");
    }
}
