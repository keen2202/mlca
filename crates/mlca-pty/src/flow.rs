use mlca_protocol::{
    SnapshotFlags, WireFrame, FLOW_HIGH_WATERMARK_BYTES, FLOW_LOW_WATERMARK_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    Streaming,
    Coalescing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowAckAction {
    None,
    /// `in_flight` dropped to `<= LOW_WATERMARK (64 KiB)` while coalescing:
    /// immediately export & send a fresh `0x03 SCREEN_SNAPSHOT` and exit `Coalescing`.
    ExitCoalescingWithSnapshot,
}

/// Per-(Connection, Session) deadlock-free flow controller (`docs/03 §1.4`).
///
/// Counts ONLY bytes actually sent over the wire (`0x01` + `0x03` payloads) in `sent_wire_bytes`.
/// Skipped PTY output while in `Coalescing` NEVER increments `sent_wire_bytes`.
#[derive(Debug, Clone)]
pub struct ConnectionFlowControl {
    session_id: u32,
    sent_wire_bytes: u64,
    acked_wire_bytes: u64,
    state: FlowState,
    /// Tracks whether at least one live PTY stdout chunk was actually dropped while in `Coalescing`.
    /// Prevents an infinite snapshot loop if a single snapshot payload exceeds `HIGH_WATERMARK`
    /// or if no PTY output was skipped before `in_flight` drained below `LOW_WATERMARK`.
    skipped_while_coalescing: bool,
}

impl ConnectionFlowControl {
    pub fn new(session_id: u32) -> Self {
        Self {
            session_id,
            sent_wire_bytes: 0,
            acked_wire_bytes: 0,
            state: FlowState::Streaming,
            skipped_while_coalescing: false,
        }
    }

    pub fn state(&self) -> FlowState {
        self.state
    }

    pub fn sent_wire_bytes(&self) -> u64 {
        self.sent_wire_bytes
    }

    pub fn acked_wire_bytes(&self) -> u64 {
        self.acked_wire_bytes
    }

    pub fn in_flight(&self) -> u64 {
        self.sent_wire_bytes.saturating_sub(self.acked_wire_bytes)
    }

    /// Process a live PTY stdout chunk.
    /// - In `Streaming`: emits `0x01 PTY_STDOUT`, advances `sent_wire_bytes`, and enters `Coalescing` if `in_flight > 256 KiB`.
    /// - In `Coalescing`: drops live delta without touching `sent_wire_bytes` and marks skipped output!
    pub fn on_pty_stdout(
        &mut self,
        payload: &[u8],
        pty_offset: u64,
        screen_gen: u64,
    ) -> Option<WireFrame> {
        if payload.is_empty() {
            return None;
        }
        if self.state == FlowState::Coalescing {
            self.skipped_while_coalescing = true;
            return None;
        }
        self.sent_wire_bytes = self.sent_wire_bytes.saturating_add(payload.len() as u64);
        let wire_seq = self.sent_wire_bytes;
        if self.in_flight() > FLOW_HIGH_WATERMARK_BYTES {
            self.state = FlowState::Coalescing;
        }
        Some(WireFrame::PtyStdout {
            session_id: self.session_id,
            wire_seq,
            pty_offset,
            screen_gen,
            payload: payload.to_vec(),
        })
    }

    /// Emits a `0x03 SCREEN_SNAPSHOT` (on attach, acquire_write barrier, or exiting Coalescing),
    /// advancing `sent_wire_bytes` by `payload.len()` and returning `(wire_seq, frame)`.
    pub fn emit_snapshot(
        &mut self,
        payload: Vec<u8>,
        pty_offset: u64,
        screen_gen: u64,
        cols: u16,
        rows: u16,
        flags: SnapshotFlags,
    ) -> (u64, WireFrame) {
        // Ensure every snapshot advances wire_seq by at least 1 byte if payload were ever empty
        // (real vt100 snapshots always start with `\x1bc` so payload.len() >= 2).
        self.sent_wire_bytes = self.sent_wire_bytes.saturating_add(payload.len() as u64);
        let wire_seq = self.sent_wire_bytes;
        self.skipped_while_coalescing = false;
        if self.in_flight() > FLOW_HIGH_WATERMARK_BYTES {
            self.state = FlowState::Coalescing;
        } else {
            self.state = FlowState::Streaming;
        }
        let frame = WireFrame::ScreenSnapshot {
            session_id: self.session_id,
            wire_seq,
            pty_offset,
            screen_gen,
            cols,
            rows,
            flags,
            payload,
        };
        (wire_seq, frame)
    }

    /// Processes an incoming `0x04 FLOW_ACK` frame from the client.
    pub fn on_flow_ack(&mut self, acked_wire_bytes: u64) -> FlowAckAction {
        // Clamp client ACK to `sent_wire_bytes` so a buggy/malicious peer cannot credit unsent bytes.
        let clamped = acked_wire_bytes.min(self.sent_wire_bytes);
        if clamped > self.acked_wire_bytes {
            self.acked_wire_bytes = clamped;
        }
        if self.state == FlowState::Coalescing && self.in_flight() <= FLOW_LOW_WATERMARK_BYTES {
            if self.skipped_while_coalescing {
                FlowAckAction::ExitCoalescingWithSnapshot
            } else {
                // No live bytes were dropped while over high watermark (e.g., a single large snapshot);
                // resume Streaming cleanly without emitting a redundant snapshot loop.
                self.state = FlowState::Streaming;
                FlowAckAction::None
            }
        } else {
            FlowAckAction::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalescing_skips_bytes_without_deadlocking_window() {
        let mut fc = ConnectionFlowControl::new(1);
        let chunk = vec![b'A'; 100 * 1024]; // 100 KiB

        // 100 KiB -> Streaming
        assert!(fc.on_pty_stdout(&chunk, 100 * 1024, 1).is_some());
        assert_eq!(fc.state(), FlowState::Streaming);
        // 200 KiB -> Streaming
        assert!(fc.on_pty_stdout(&chunk, 200 * 1024, 1).is_some());
        assert_eq!(fc.state(), FlowState::Streaming);
        // 300 KiB > 256 KiB -> emitted, transitions to Coalescing
        assert!(fc.on_pty_stdout(&chunk, 300 * 1024, 1).is_some());
        assert_eq!(fc.state(), FlowState::Coalescing);
        let frozen_wire_seq = fc.sent_wire_bytes();
        assert_eq!(frozen_wire_seq, 300 * 1024);

        // Simulate 20 MiB of high-throughput PTY output while Coalescing:
        // NONE of it is sent AND sent_wire_bytes MUST remain frozen!
        for i in 1..=200u64 {
            assert!(fc
                .on_pty_stdout(&chunk, (300 + i * 100) * 1024, 1)
                .is_none());
        }
        assert_eq!(fc.sent_wire_bytes(), frozen_wire_seq);

        // Partial ACK leaving 100 KiB in flight (> 64 KiB) keeps Coalescing.
        assert_eq!(fc.on_flow_ack(200 * 1024), FlowAckAction::None);
        assert_eq!(fc.state(), FlowState::Coalescing);

        // ACK reaching 240 KiB (in_flight = 60 KiB <= 64 KiB) triggers ExitCoalescingWithSnapshot!
        assert_eq!(
            fc.on_flow_ack(240 * 1024),
            FlowAckAction::ExitCoalescingWithSnapshot
        );

        let (snap_seq, frame) = fc.emit_snapshot(
            b"\x1bcLATEST".to_vec(),
            20_300 * 1024,
            1,
            80,
            24,
            SnapshotFlags::default(),
        );
        assert_eq!(snap_seq, frozen_wire_seq + 8);
        assert_eq!(fc.state(), FlowState::Streaming);
        assert!(matches!(frame, WireFrame::ScreenSnapshot { .. }));
    }

    #[test]
    fn large_snapshot_exceeding_high_watermark_does_not_loop_infinitely() {
        let mut fc = ConnectionFlowControl::new(1);
        let huge_snap = vec![b'S'; 300 * 1024]; // 300 KiB > 256 KiB high watermark

        // 1. Emitting a >256 KiB snapshot places flow in Coalescing (to shield from burst stdout),
        //    but if NO live stdout was skipped while it was in flight, ACKing it MUST return to
        //    Streaming with FlowAckAction::None (ZERO infinite snapshot loop!).
        let (seq1, _) = fc.emit_snapshot(
            huge_snap.clone(),
            300 * 1024,
            2,
            160,
            50,
            SnapshotFlags::default(),
        );
        assert_eq!(fc.state(), FlowState::Coalescing);
        assert_eq!(fc.on_flow_ack(seq1), FlowAckAction::None);
        assert_eq!(fc.state(), FlowState::Streaming);

        // 2. If live stdout WAS skipped while a >256 KiB snapshot was in flight, ACKing it MUST
        //    trigger ExitCoalescingWithSnapshot so the skipped changes are reconciled!
        let (seq2, _) = fc.emit_snapshot(
            huge_snap,
            600 * 1024,
            3,
            160,
            50,
            SnapshotFlags::default(),
        );
        assert_eq!(fc.state(), FlowState::Coalescing);
        assert!(fc.on_pty_stdout(b"skipped_while_busy", 600 * 1024 + 18, 3).is_none());
        assert_eq!(
            fc.on_flow_ack(seq2),
            FlowAckAction::ExitCoalescingWithSnapshot
        );
    }
}
