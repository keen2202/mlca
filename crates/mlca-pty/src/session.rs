use mlca_authz::{ConnectionId, SessionIdHash, UnifiedAuthRegistry};
use mlca_protocol::{
    AttentionHint, InputAckStatus, InputMode, JsonRpcNotification, SessionAttachMode,
    SessionState, SessionSummary, SnapshotFlags, ToolFamily, WireFrame, WorkspacePerm,
    WriteLeaseChangedParams, WriteLeaseInfo, WriterStateWire, ATTACH_MAX_DELTA_BYTES,
};
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc};
use tracing::warn;
use zeroize::Zeroize;

use crate::driver::{PtyDriver, PtyMasterControl, PtyMasterWriter};
use crate::flow::{ConnectionFlowControl, FlowAckAction, FlowState};
use crate::ring_buffer::ZeroizingRingBuffer;
use crate::screen::TerminalScreen;
use crate::wsl_probe::{build_spawn_spec, WslProbeError, WslProbeRunner};

const QUIET_THRESHOLD: Duration = Duration::from_millis(500);
const RATE_LIMIT_BURST: f64 = 512.0;
const RATE_LIMIT_REFILL_PER_SEC: f64 = 256.0;
const SESSION_EVENT_BUS_CAPACITY: usize = 256;

/// Workspace-scoped session lifecycle & state-change events published on `SessionManager`'s event bus
/// so connected clients observing the workspace session list receive real-time creation, closure,
/// and background weak attention-hint (`maybe_waiting_input`) updates (`docs/01 §5`, `docs/03 §4.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Updated {
        session_id: u32,
        workspace_id: String,
    },
    Closed {
        session_id: u32,
        workspace_id: String,
        tool_family: ToolFamily,
    },
}

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("session {0} not found")]
    NotFound(u32),
    #[error("session {0} has already exited")]
    SessionDead(u32),
    #[error("connection is not the current writer for session {0}")]
    NotWriter(u32),
    #[error("lease_epoch mismatch: expected {expected}, got {actual}")]
    LeaseEpochMismatch { expected: u64, actual: u64 },
    #[error("session_id space exhausted")]
    SessionIdExhausted,
    #[error("WSL precheck failed: {0}")]
    WslProbe(#[from] WslProbeError),
    #[error("failed to spawn PTY process: {0}")]
    PtySpawn(String),
    #[error("invalid terminal dimensions ({cols}x{rows})")]
    InvalidDimensions { cols: u16, rows: u16 },
}

#[derive(Debug, Clone)]
pub struct AttachOutcome {
    pub summary: SessionSummary,
    pub mode: SessionAttachMode,
}

#[derive(Debug, Clone)]
pub struct AcquireWriteOutcome {
    pub lease_epoch: u64,
    pub writer_state: WriterStateWire,
    pub sync_wire_seq: u64,
}

#[derive(Debug, Clone)]
pub struct ResizeOutcome {
    pub cols: u16,
    pub rows: u16,
    pub screen_gen: u64,
    pub writer_state: WriterStateWire,
    pub sync_wire_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterBarrierState {
    /// Handover in progress: waiting for any prior in-flight OS write to exit before snapshotting & confirming.
    HandoverPending,
    /// Writer must confirm rendering `required_screen_gen` (and `required_wire_seq` once emitted).
    SyncPending {
        required_wire_seq: Option<u64>,
        required_screen_gen: u64,
    },
    Ready,
}

#[derive(Debug, Clone)]
struct ActiveWriteLease {
    conn_id: ConnectionId,
    device_id: String,
    lease_epoch: u64,
    state: WriterBarrierState,
}

#[derive(Debug, Clone)]
struct InFlightWrite {
    conn_id: ConnectionId,
    device_id: String,
    lease_epoch: u64,
}

struct PendingInput {
    conn_id: ConnectionId,
    device_id: String,
    sid_hash: SessionIdHash,
    lease_epoch: u64,
    client_input_id: u32,
    input_mode: InputMode,
    payload: Vec<u8>,
    ack_tx: mpsc::UnboundedSender<WireFrame>,
}

impl Drop for PendingInput {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

struct WriteGateState {
    lease: Option<ActiveWriteLease>,
    next_lease_epoch: u64,
    pending_queue: VecDeque<PendingInput>,
    /// Tracks an active OS PTY `write_some()` call armed atomically under `write_gate`.
    /// Handover (`acquire_write`) and revocation/detach wait until this clears before confirming.
    write_in_flight: Option<InFlightWrite>,
    session_dead: bool,
    rate_tokens: f64,
    rate_last_refill: Instant,
}

struct InFlightWriteGuard<'a> {
    write_gate: &'a (Mutex<WriteGateState>, Condvar),
    in_flight_done: &'a tokio::sync::Notify,
}

impl Drop for InFlightWriteGuard<'_> {
    fn drop(&mut self) {
        let (wg_lock, wg_cv) = self.write_gate;
        if let Ok(mut wg) = wg_lock.lock() {
            wg.write_in_flight = None;
            wg_cv.notify_all();
        }
        self.in_flight_done.notify_waiters();
    }
}

struct SubscriberState {
    can_acquire: bool,
    accept_zstd: bool,
    frame_tx: mpsc::UnboundedSender<WireFrame>,
    flow: ConnectionFlowControl,
    /// Monotonic `(screen_gen, wire_seq)` milestones emitted to this subscriber.
    gen_milestones: VecDeque<(u64, u64)>,
    /// Highest `screen_gen` whose frame has been confirmed rendered via `0x04 FLOW_ACK`.
    acked_screen_gen: u64,
}

impl SubscriberState {
    fn new(
        can_acquire: bool,
        accept_zstd: bool,
        frame_tx: mpsc::UnboundedSender<WireFrame>,
        flow: ConnectionFlowControl,
        acked_screen_gen: u64,
    ) -> Self {
        Self {
            can_acquire,
            accept_zstd,
            frame_tx,
            flow,
            gen_milestones: VecDeque::new(),
            acked_screen_gen,
        }
    }

    fn record_emitted_frame(&mut self, wire_seq: u64, screen_gen: u64) {
        if screen_gen <= self.acked_screen_gen {
            return;
        }
        match self.gen_milestones.back() {
            Some(&(last_gen, _)) if last_gen >= screen_gen => {}
            _ => self.gen_milestones.push_back((screen_gen, wire_seq)),
        }
    }

    fn advance_acked_screen_gen(&mut self, acked_wire_bytes: u64) {
        while let Some(&(gen, req_seq)) = self.gen_milestones.front() {
            if acked_wire_bytes >= req_seq {
                self.acked_screen_gen = self.acked_screen_gen.max(gen);
                self.gen_milestones.pop_front();
            } else {
                break;
            }
        }
    }
}

struct PreparedSnapshot {
    raw_payload: Vec<u8>,
    base_flags: SnapshotFlags,
    compressed_cache: Option<Option<Vec<u8>>>,
}

impl PreparedSnapshot {
    fn new(raw_payload: Vec<u8>, base_flags: SnapshotFlags) -> Self {
        Self {
            raw_payload,
            base_flags,
            compressed_cache: None,
        }
    }

    fn payload_for(&mut self, accept_zstd: bool) -> (Vec<u8>, SnapshotFlags) {
        if accept_zstd {
            let cached = self.compressed_cache.get_or_insert_with(|| {
                mlca_protocol::try_compress_snapshot_beneficial(&self.raw_payload)
            });
            if let Some(ref zstd_bytes) = cached {
                return (
                    zstd_bytes.clone(),
                    SnapshotFlags::new(true, self.base_flags.is_alt_screen()),
                );
            }
        }
        (
            self.raw_payload.clone(),
            SnapshotFlags::new(false, self.base_flags.is_alt_screen()),
        )
    }
}

struct SessionInner {
    state: SessionState,
    exit_code: Option<i32>,
    attention_hint: AttentionHint,
    last_output_at: Instant,
    ring_buffer: ZeroizingRingBuffer,
    screen: TerminalScreen,
    subscribers: HashMap<ConnectionId, SubscriberState>,
}

/// One managed PTY session with:
/// - `vt100` screen + `screen_gen`
/// - `ZeroizingRingBuffer`
/// - single-writer `SyncPending` snapshot render barrier
/// - serialized check-at-sink PTY write thread with instant queue drain & partial-write detection.
pub struct ManagedSession {
    pub session_id: u32,
    pub workspace_id: String,
    pub tool_id: String,
    pub tool_family: ToolFamily,
    pub title: String,
    pub created_at_unix_ms: u64,
    control: Arc<dyn PtyMasterControl>,
    inner: Mutex<SessionInner>,
    write_gate: Arc<(Mutex<WriteGateState>, Condvar)>,
    /// Atomic copy of currently permitted `lease_epoch` (`0` = no Ready writer / preempted / revoked).
    /// Checked alongside `write_gate` so preemption or revocation immediately stops multi-chunk writes.
    active_ready_epoch: Arc<AtomicU64>,
    /// Async wakeup fired whenever an in-flight OS PTY `write_some()` exits.
    in_flight_done: Arc<tokio::sync::Notify>,
    auth_registry: Arc<UnifiedAuthRegistry>,
    events_tx: broadcast::Sender<SessionEvent>,
}

impl ManagedSession {
    #[allow(clippy::too_many_arguments)]
    fn spawn_new(
        session_id: u32,
        workspace_id: String,
        tool_id: String,
        tool_family: ToolFamily,
        title: String,
        cols: u16,
        rows: u16,
        ring_buffer_bytes: usize,
        spawned: crate::driver::SpawnedPty,
        auth_registry: Arc<UnifiedAuthRegistry>,
        events_tx: broadcast::Sender<SessionEvent>,
    ) -> Arc<Self> {
        let now_ms = now_unix_ms();
        let active_ready_epoch = Arc::new(AtomicU64::new(0));
        let in_flight_done = Arc::new(tokio::sync::Notify::new());
        let write_gate = Arc::new((
            Mutex::new(WriteGateState {
                lease: None,
                next_lease_epoch: 1,
                pending_queue: VecDeque::new(),
                write_in_flight: None,
                session_dead: false,
                rate_tokens: RATE_LIMIT_BURST,
                rate_last_refill: Instant::now(),
            }),
            Condvar::new(),
        ));

        let session = Arc::new(Self {
            session_id,
            workspace_id,
            tool_id,
            tool_family,
            title,
            created_at_unix_ms: now_ms,
            control: spawned.control,
            inner: Mutex::new(SessionInner {
                state: SessionState::Starting,
                exit_code: None,
                attention_hint: AttentionHint::None,
                last_output_at: Instant::now(),
                ring_buffer: ZeroizingRingBuffer::new(ring_buffer_bytes),
                screen: TerminalScreen::new(cols, rows),
                subscribers: HashMap::new(),
            }),
            write_gate,
            active_ready_epoch,
            in_flight_done,
            auth_registry,
            events_tx,
        });

        // 1. Dedicated serialized PTY master writer thread (owns `PtyMasterWriter` exclusively).
        {
            let sess = Arc::clone(&session);
            let writer = spawned.writer;
            std::thread::Builder::new()
                .name(format!("mlca-pty-wr-{session_id}"))
                .spawn(move || sess.serial_writer_loop(writer))
                .expect("failed to spawn PTY writer thread");
        }

        // 2. Dedicated PTY master stdout reader thread (owns `Read` handle exclusively).
        {
            let sess = Arc::clone(&session);
            let reader = spawned.reader;
            std::thread::Builder::new()
                .name(format!("mlca-pty-rd-{session_id}"))
                .spawn(move || sess.stdout_reader_loop(reader))
                .expect("failed to spawn PTY reader thread");
        }

        // 3. Lightweight quiet / non-authoritative weak hint watcher task (when Tokio runtime present).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let sess_weak = Arc::downgrade(&session);
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(200));
                loop {
                    ticker.tick().await;
                    let Some(sess) = sess_weak.upgrade() else {
                        break;
                    };
                    if sess.poll_quiet_transition() {
                        break;
                    }
                }
            });
        }

        session
    }

    /// Builds a `SessionSummary` tailored to `viewer_conn_id` (`youAreWriter`, `youCanAcquire`).
    pub fn summary_for(&self, viewer_conn_id: ConnectionId, viewer_can_write: bool) -> SessionSummary {
        let inner = self.inner.lock().expect("session inner poisoned");
        let (wg_lock, _) = &*self.write_gate;
        let wg = wg_lock.lock().expect("write_gate poisoned");
        build_summary_locked(self, &inner, &wg, viewer_conn_id, viewer_can_write)
    }

    /// Builds a `SessionSummary` ONLY if `viewer_conn_id` is NOT currently subscribed to this session's
    /// direct frame stream (used by the workspace session-event bus to avoid duplicate notifications).
    pub fn summary_if_not_subscribed(
        &self,
        viewer_conn_id: ConnectionId,
        viewer_can_write: bool,
    ) -> Option<SessionSummary> {
        let inner = self.inner.lock().expect("session inner poisoned");
        if inner.subscribers.contains_key(&viewer_conn_id) {
            return None;
        }
        let (wg_lock, _) = &*self.write_gate;
        let wg = wg_lock.lock().expect("write_gate poisoned");
        Some(build_summary_locked(
            self,
            &inner,
            &wg,
            viewer_conn_id,
            viewer_can_write,
        ))
    }

    async fn wait_for_in_flight_exit<F>(&self, predicate: F)
    where
        F: Fn(&InFlightWrite) -> bool,
    {
        let (wg_lock, _) = &*self.write_gate;
        loop {
            let notified = self.in_flight_done.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE inspecting `write_in_flight` under `wg_lock` to avoid missed wakeups.
            notified.as_mut().enable();
            {
                let wg = wg_lock.lock().expect("write_gate poisoned");
                match wg.write_in_flight.as_ref() {
                    Some(in_flight) if predicate(in_flight) => {}
                    _ => return,
                }
            }
            notified.await;
        }
    }

    /// Subscribe a connection in read-only observer mode (`session.attach`, `docs/03 §1.2`).
    /// Forces a complete `0x03 SCREEN_SNAPSHOT` unless `screen_gen`, dimensions, AND ring-buffer gap (<= 32 KiB) all match!
    #[allow(clippy::too_many_arguments)]
    pub fn attach(
        &self,
        conn_id: ConnectionId,
        can_write: bool,
        last_seen_pty_offset: Option<u64>,
        last_seen_screen_gen: Option<u64>,
        view_cols: Option<u16>,
        view_rows: Option<u16>,
        frame_tx: mpsc::UnboundedSender<WireFrame>,
    ) -> AttachOutcome {
        self.attach_with_zstd(
            conn_id,
            can_write,
            last_seen_pty_offset,
            last_seen_screen_gen,
            view_cols,
            view_rows,
            false,
            frame_tx,
        )
    }

    /// Subscribe a connection with optional RFC 8878 Zstd snapshot negotiation (`accept_zstd`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_with_zstd(
        &self,
        conn_id: ConnectionId,
        can_write: bool,
        last_seen_pty_offset: Option<u64>,
        last_seen_screen_gen: Option<u64>,
        view_cols: Option<u16>,
        view_rows: Option<u16>,
        accept_zstd: bool,
        frame_tx: mpsc::UnboundedSender<WireFrame>,
    ) -> AttachOutcome {
        let mut inner = self.inner.lock().expect("session inner poisoned");
        let (wg_lock, wg_cv) = &*self.write_gate;
        let mut wg = wg_lock.lock().expect("write_gate poisoned");

        let cur_offset = inner.ring_buffer.end_offset();
        let cur_gen = inner.screen.screen_gen();
        let cur_cols = inner.screen.cols();
        let cur_rows = inner.screen.rows();

        let is_active_writer = wg
            .lease
            .as_ref()
            .map(|l| l.conn_id == conn_id && l.state != WriterBarrierState::HandoverPending)
            .unwrap_or(false);
        let writer_sync_pending = wg
            .lease
            .as_ref()
            .map(|l| {
                l.conn_id == conn_id && matches!(l.state, WriterBarrierState::SyncPending { .. })
            })
            .unwrap_or(false);

        let mut flow = ConnectionFlowControl::new(self.session_id);

        let can_delta = if writer_sync_pending {
            None
        } else {
            match (last_seen_pty_offset, last_seen_screen_gen, view_cols, view_rows) {
                (Some(off), Some(gen), Some(vc), Some(vr))
                    if gen == cur_gen
                        && vc == cur_cols
                        && vr == cur_rows
                        && off <= cur_offset
                        && cur_offset.saturating_sub(off) <= ATTACH_MAX_DELTA_BYTES =>
                {
                    inner.ring_buffer.slice_from(off)
                }
                _ => None,
            }
        };

        let (mode, initial_frame, snap_wire_seq_opt) = if let Some(delta_bytes) = can_delta {
            let delta_frame = if !delta_bytes.is_empty() {
                flow.on_pty_stdout(&delta_bytes, cur_offset, cur_gen)
            } else {
                None
            };
            let sub = SubscriberState::new(can_write, accept_zstd, frame_tx, flow, cur_gen);
            inner.subscribers.insert(conn_id, sub);
            (SessionAttachMode::Delta, delta_frame, None)
        } else {
            let (raw_snap, base_flags) = inner.screen.export_snapshot();
            let mut prepared = PreparedSnapshot::new(raw_snap, base_flags);
            let (snap_payload, flags) = prepared.payload_for(accept_zstd);
            let (wire_seq, snap_frame) = flow.emit_snapshot(
                snap_payload,
                cur_offset,
                cur_gen,
                cur_cols,
                cur_rows,
                flags,
            );
            let mut sub = SubscriberState::new(can_write, accept_zstd, frame_tx, flow, 0);
            sub.record_emitted_frame(wire_seq, cur_gen);
            inner.subscribers.insert(conn_id, sub);
            (SessionAttachMode::Snapshot, Some(snap_frame), Some(wire_seq))
        };

        // If the attaching connection currently holds the write lease and received a fresh snapshot
        // (e.g., switching back to this session in the UI), re-arm the SyncPending barrier for this
        // new stream's snapshot `(wire_seq, cur_gen)` before unlocking input!
        if let Some(snap_wire_seq) = snap_wire_seq_opt {
            if is_active_writer {
                self.active_ready_epoch.store(0, Ordering::Release);
                drain_pending_queue_locked(
                    self.session_id,
                    &mut wg,
                    InputAckStatus::RejectedSyncPending,
                );
                if let Some(ref mut lease) = wg.lease {
                    lease.state = WriterBarrierState::SyncPending {
                        required_wire_seq: Some(snap_wire_seq),
                        required_screen_gen: cur_gen,
                    };
                    let epoch = lease.lease_epoch;
                    wg_cv.notify_all();
                    broadcast_write_lease_changed_locked(
                        self.session_id,
                        &inner,
                        wg.lease.as_ref(),
                        epoch,
                    );
                }
            }
        }

        if let Some(frame) = initial_frame {
            if let Some(sub) = inner.subscribers.get(&conn_id) {
                let _ = sub.frame_tx.send(frame);
            }
        }

        let summary = build_summary_locked(self, &inner, &wg, conn_id, can_write);

        AttachOutcome { summary, mode }
    }

    /// Detach a connection: revokes any held write lease, drains queued frames, waits for any
    /// in-flight OS write from this connection to exit, and unsubscribes its output stream.
    /// Returns `true` if `conn_id` was previously subscribed or held the write lease.
    pub async fn detach(&self, conn_id: ConnectionId) -> bool {
        let revoked_epoch = {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg
                .lease
                .as_ref()
                .map(|l| l.conn_id == conn_id)
                .unwrap_or(false)
            {
                self.active_ready_epoch.store(0, Ordering::Release);
                let old_epoch = wg.lease.take().map(|l| l.lease_epoch).unwrap_or(0);
                drain_pending_queue_locked(
                    self.session_id,
                    &mut wg,
                    InputAckStatus::RejectedNotWriter,
                );
                wg_cv.notify_all();
                Some(old_epoch)
            } else {
                None
            }
        };

        self.wait_for_in_flight_exit(|inf| inf.conn_id == conn_id)
            .await;

        let mut inner = self.inner.lock().expect("session inner poisoned");
        let was_subscribed = inner.subscribers.remove(&conn_id).is_some();
        if let Some(old_epoch) = revoked_epoch {
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            if wg.lease.is_none() {
                broadcast_write_lease_changed_locked(self.session_id, &inner, None, old_epoch);
            }
        }
        was_subscribed || revoked_epoch.is_some()
    }

    /// Atomic single-writer takeover (`session.acquire_write`, `docs/03 §1.2` & `§1.3`):
    /// 1. Atomically increments `lease_epoch`, invalidates old writer (`active_ready_epoch = 0`),
    ///    and drains ALL unwritten queued frames of previous writer (emitting `0x05 RejectedNotWriter`).
    /// 2. Waits until any in-flight OS PTY write call from the previous writer has completely exited
    ///    BEFORE resizing, exporting the snapshot, or confirming handover!
    /// 3. Resizes OS PTY & `vt100` to `(cols, rows)` (bumping `screen_gen` if changed).
    /// 4. Exports fresh `0x03 SCREEN_SNAPSHOT` (`wire_seq = sync_wire_seq`, `screen_gen = cur_gen`)
    ///    and places new writer in `SyncPending { required_wire_seq, required_screen_gen }`.
    pub async fn acquire_write(
        &self,
        conn_id: ConnectionId,
        device_id: String,
        cols: u16,
        rows: u16,
        frame_tx: mpsc::UnboundedSender<WireFrame>,
    ) -> Result<AcquireWriteOutcome, SessionError> {
        self.acquire_write_with_zstd(conn_id, device_id, cols, rows, false, frame_tx)
            .await
    }

    /// Atomic single-writer takeover with optional RFC 8878 Zstd snapshot negotiation (`accept_zstd`).
    pub async fn acquire_write_with_zstd(
        &self,
        conn_id: ConnectionId,
        device_id: String,
        cols: u16,
        rows: u16,
        accept_zstd: bool,
        frame_tx: mpsc::UnboundedSender<WireFrame>,
    ) -> Result<AcquireWriteOutcome, SessionError> {
        if cols == 0 || rows == 0 {
            return Err(SessionError::InvalidDimensions { cols, rows });
        }

        // Phase 1 (under `write_gate` ONLY — never hold `inner` while waiting for in-flight write!):
        // Preempt any old writer, drain its pending queue, and reserve `HandoverPending`.
        let new_epoch = {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg.session_dead {
                return Err(SessionError::SessionDead(self.session_id));
            }
            self.active_ready_epoch.store(0, Ordering::Release);
            drain_pending_queue_locked(self.session_id, &mut wg, InputAckStatus::RejectedNotWriter);

            let epoch = wg.next_lease_epoch;
            wg.next_lease_epoch = wg.next_lease_epoch.saturating_add(1);
            wg.lease = Some(ActiveWriteLease {
                conn_id,
                device_id,
                lease_epoch: epoch,
                state: WriterBarrierState::HandoverPending,
            });
            wg_cv.notify_all();
            epoch
        };

        // Phase 2: Wait for ANY in-flight OS PTY write syscall from prior epochs to exit before confirming handover!
        self.wait_for_in_flight_exit(|inf| inf.lease_epoch < new_epoch)
            .await;

        // Phase 3 (strict lock ordering `inner -> write_gate`):
        // Verify our handover wasn't superseded, resize, snapshot, and arm `SyncPending`.
        let mut inner = self.inner.lock().expect("session inner poisoned");
        if inner.state == SessionState::Exited {
            return Err(SessionError::SessionDead(self.session_id));
        }

        let (wg_lock, wg_cv) = &*self.write_gate;
        let mut wg = wg_lock.lock().expect("write_gate poisoned");
        if wg.session_dead {
            return Err(SessionError::SessionDead(self.session_id));
        }
        let still_ours = matches!(
            wg.lease.as_ref(),
            Some(l)
                if l.conn_id == conn_id
                    && l.lease_epoch == new_epoch
                    && l.state == WriterBarrierState::HandoverPending
        );
        if !still_ours {
            return Err(SessionError::NotWriter(self.session_id));
        }

        // Synchronize PTY & vt100 size to new writer's dimensions.
        let resized = inner.screen.resize(cols, rows);
        if resized {
            if let Err(err) = self.control.resize(cols, rows) {
                warn!(session_id = self.session_id, error = %err, "PTY resize error during acquire_write");
            }
        }

        // Ensure new writer is subscribed with a live flow controller.
        let sub = inner.subscribers.entry(conn_id).or_insert_with(|| {
            SubscriberState::new(
                true,
                accept_zstd,
                frame_tx.clone(),
                ConnectionFlowControl::new(self.session_id),
                0,
            )
        });
        sub.can_acquire = true;
        sub.accept_zstd |= accept_zstd;
        sub.frame_tx = frame_tx;

        // Export fresh complete `0x03 SCREEN_SNAPSHOT` and record its `(sync_wire_seq, cur_gen)`.
        // If handover resized the terminal, ALSO push a fresh snapshot to every non-coalescing
        // read-only observer so observer terminals stay synchronized with the new `(cols, rows)`.
        let cur_offset = inner.ring_buffer.end_offset();
        let cur_gen = inner.screen.screen_gen();
        let (raw_snap, base_flags) = inner.screen.export_snapshot();
        let mut prepared = PreparedSnapshot::new(raw_snap, base_flags);
        let mut sync_wire_seq = 0u64;
        let mut outbound_snaps: Vec<(ConnectionId, WireFrame)> = Vec::new();
        for (&cid, sub) in inner.subscribers.iter_mut() {
            if cid == conn_id || (resized && sub.flow.state() != FlowState::Coalescing) {
                let (snap_payload, flags) = prepared.payload_for(sub.accept_zstd);
                let (seq, frame) = sub.flow.emit_snapshot(
                    snap_payload,
                    cur_offset,
                    cur_gen,
                    cols,
                    rows,
                    flags,
                );
                sub.record_emitted_frame(seq, cur_gen);
                if cid == conn_id {
                    sync_wire_seq = seq;
                }
                outbound_snaps.push((cid, frame));
            }
        }

        // Enter `SyncPending` barrier BEFORE sending snapshot / returning RPC response.
        if let Some(ref mut lease) = wg.lease {
            lease.state = WriterBarrierState::SyncPending {
                required_wire_seq: Some(sync_wire_seq),
                required_screen_gen: cur_gen,
            };
        }
        wg_cv.notify_all();

        // Notify old writer & observers that write lease changed (and new writer is SyncPending).
        broadcast_write_lease_changed_locked(
            self.session_id,
            &inner,
            wg.lease.as_ref(),
            new_epoch,
        );
        if resized {
            broadcast_session_updated_locked(self, &inner, &wg);
        }

        // Enqueue the `0x03 SCREEN_SNAPSHOT` frame(s) onto the new writer & resized observer streams.
        for (cid, snap_frame) in outbound_snaps {
            if let Some(sub) = inner.subscribers.get(&cid) {
                let _ = sub.frame_tx.send(snap_frame);
            }
        }

        Ok(AcquireWriteOutcome {
            lease_epoch: new_epoch,
            writer_state: WriterStateWire::SyncPending,
            sync_wire_seq,
        })
    }

    /// Voluntarily release write lease (`session.release_write`), draining pending queue and
    /// waiting for any in-flight write from `conn_id` to exit before confirming release.
    pub async fn release_write(&self, conn_id: ConnectionId) {
        let revoked_epoch = {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg
                .lease
                .as_ref()
                .map(|l| l.conn_id == conn_id)
                .unwrap_or(false)
            {
                self.active_ready_epoch.store(0, Ordering::Release);
                let old_epoch = wg.lease.take().map(|l| l.lease_epoch).unwrap_or(0);
                drain_pending_queue_locked(
                    self.session_id,
                    &mut wg,
                    InputAckStatus::RejectedNotWriter,
                );
                wg_cv.notify_all();
                Some(old_epoch)
            } else {
                None
            }
        };

        self.wait_for_in_flight_exit(|inf| inf.conn_id == conn_id)
            .await;

        if let Some(old_epoch) = revoked_epoch {
            let inner = self.inner.lock().expect("session inner poisoned");
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            if wg.lease.is_none() {
                broadcast_write_lease_changed_locked(self.session_id, &inner, None, old_epoch);
            }
        }
    }

    /// Strip write lease from a specific connection immediately (on `devices update` removing `write`,
    /// `devices revoke`, or `session_expired`), waiting for any in-flight write to exit before returning.
    pub async fn revoke_writer_if_matches(
        &self,
        conn_id: ConnectionId,
        reject_status: InputAckStatus,
    ) {
        let revoked_epoch = {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg
                .lease
                .as_ref()
                .map(|l| l.conn_id == conn_id)
                .unwrap_or(false)
            {
                self.active_ready_epoch.store(0, Ordering::Release);
                let old_epoch = wg.lease.take().map(|l| l.lease_epoch).unwrap_or(0);
                drain_pending_queue_locked(self.session_id, &mut wg, reject_status);
                wg_cv.notify_all();
                Some(old_epoch)
            } else {
                None
            }
        };

        self.wait_for_in_flight_exit(|inf| inf.conn_id == conn_id)
            .await;

        let mut inner = self.inner.lock().expect("session inner poisoned");
        let mut notify_conn_summary = false;
        if let Some(sub) = inner.subscribers.get_mut(&conn_id) {
            if reject_status == InputAckStatus::RejectedViewOnly && sub.can_acquire {
                sub.can_acquire = false;
                notify_conn_summary = true;
            }
        }
        let (wg_lock, _) = &*self.write_gate;
        let wg = wg_lock.lock().expect("write_gate poisoned");
        if let Some(old_epoch) = revoked_epoch {
            if wg.lease.is_none() {
                broadcast_write_lease_changed_locked(self.session_id, &inner, None, old_epoch);
            }
        }
        if notify_conn_summary {
            if let Some(sub) = inner.subscribers.get(&conn_id) {
                let summary = build_summary_locked(self, &inner, &wg, conn_id, sub.can_acquire);
                let notif = JsonRpcNotification::new(
                    "session.updated",
                    serde_json::json!({ "session": summary }),
                );
                if let Ok(json) = serde_json::to_string(&notif) {
                    let _ = sub.frame_tx.send(WireFrame::ControlRpc { json });
                }
            }
        }
    }

    /// Immediately strip write lease and wait for any in-flight OS write from `device_id` to exit
    /// (called synchronously by Admin IPC `devices revoke` / `devices update` before confirming).
    pub async fn revoke_device(&self, device_id: &str, reject_status: InputAckStatus) {
        let revoked_epoch = {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg
                .lease
                .as_ref()
                .map(|l| l.device_id == device_id)
                .unwrap_or(false)
            {
                self.active_ready_epoch.store(0, Ordering::Release);
                let old_epoch = wg.lease.take().map(|l| l.lease_epoch).unwrap_or(0);
                drain_pending_queue_locked(self.session_id, &mut wg, reject_status);
                wg_cv.notify_all();
                Some(old_epoch)
            } else {
                None
            }
        };

        self.wait_for_in_flight_exit(|inf| inf.device_id == device_id)
            .await;

        if let Some(old_epoch) = revoked_epoch {
            let inner = self.inner.lock().expect("session inner poisoned");
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            if wg.lease.is_none() {
                broadcast_write_lease_changed_locked(self.session_id, &inner, None, old_epoch);
            }
        }
    }

    /// Resize terminal (ONLY permitted for the current writer holding matching `lease_epoch`, `docs/03 §4.2`).
    /// When dimensions change, re-locks the writer into `SyncPending`, exports a fresh `0x03 SCREEN_SNAPSHOT`
    /// at the new `(cols, rows, screen_gen)`, and requires render confirmation via `0x04 FLOW_ACK` before
    /// re-opening PTY writes!
    pub async fn resize(
        &self,
        conn_id: ConnectionId,
        lease_epoch: u64,
        cols: u16,
        rows: u16,
    ) -> Result<ResizeOutcome, SessionError> {
        if cols == 0 || rows == 0 {
            return Err(SessionError::InvalidDimensions { cols, rows });
        }

        // Phase 1: Validate lease & check whether dimensions actually change; if so, re-lock immediately
        // and drain queued inputs before waiting for any in-flight write to exit.
        let need_resize = {
            let inner = self.inner.lock().expect("session inner poisoned");
            if inner.state == SessionState::Exited {
                return Err(SessionError::SessionDead(self.session_id));
            }
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            if wg.session_dead {
                return Err(SessionError::SessionDead(self.session_id));
            }
            let Some(ref mut lease) = wg.lease else {
                return Err(SessionError::NotWriter(self.session_id));
            };
            if lease.conn_id != conn_id || lease.state == WriterBarrierState::HandoverPending {
                return Err(SessionError::NotWriter(self.session_id));
            }
            if lease.lease_epoch != lease_epoch {
                return Err(SessionError::LeaseEpochMismatch {
                    expected: lease.lease_epoch,
                    actual: lease_epoch,
                });
            }

            if cols == inner.screen.cols() && rows == inner.screen.rows() {
                let (writer_state, sync_wire_seq) = match lease.state {
                    WriterBarrierState::Ready => (WriterStateWire::Ready, None),
                    WriterBarrierState::SyncPending {
                        required_wire_seq, ..
                    } => (WriterStateWire::SyncPending, required_wire_seq),
                    WriterBarrierState::HandoverPending => (WriterStateWire::SyncPending, None),
                };
                return Ok(ResizeOutcome {
                    cols: inner.screen.cols(),
                    rows: inner.screen.rows(),
                    screen_gen: inner.screen.screen_gen(),
                    writer_state,
                    sync_wire_seq,
                });
            }

            self.active_ready_epoch.store(0, Ordering::Release);
            let next_gen = inner.screen.screen_gen().saturating_add(1);
            lease.state = WriterBarrierState::SyncPending {
                required_wire_seq: None,
                required_screen_gen: next_gen,
            };
            drain_pending_queue_locked(
                self.session_id,
                &mut wg,
                InputAckStatus::RejectedSyncPending,
            );
            wg_cv.notify_all();
            true
        };

        if need_resize {
            self.wait_for_in_flight_exit(|inf| inf.conn_id == conn_id)
                .await;
        }

        // Phase 2: Perform PTY + vt100 resize, export fresh snapshot at new `screen_gen`,
        // arm `SyncPending`, broadcast notifications, and send snapshot to writer.
        let mut inner = self.inner.lock().expect("session inner poisoned");
        if inner.state == SessionState::Exited {
            return Err(SessionError::SessionDead(self.session_id));
        }
        let (wg_lock, wg_cv) = &*self.write_gate;
        let mut wg = wg_lock.lock().expect("write_gate poisoned");
        if wg.session_dead {
            return Err(SessionError::SessionDead(self.session_id));
        }
        {
            let Some(ref lease) = wg.lease else {
                return Err(SessionError::NotWriter(self.session_id));
            };
            if lease.conn_id != conn_id || lease.state == WriterBarrierState::HandoverPending {
                return Err(SessionError::NotWriter(self.session_id));
            }
            if lease.lease_epoch != lease_epoch {
                return Err(SessionError::LeaseEpochMismatch {
                    expected: lease.lease_epoch,
                    actual: lease_epoch,
                });
            }
        }

        if inner.screen.resize(cols, rows) {
            if let Err(err) = self.control.resize(cols, rows) {
                warn!(session_id = self.session_id, error = %err, "PTY resize syscall failed");
            }
        }

        let cur_offset = inner.ring_buffer.end_offset();
        let cur_gen = inner.screen.screen_gen();
        let cur_cols = inner.screen.cols();
        let cur_rows = inner.screen.rows();
        let (raw_snap, base_flags) = inner.screen.export_snapshot();
        let mut prepared = PreparedSnapshot::new(raw_snap, base_flags);

        // Emit fresh `0x03 SCREEN_SNAPSHOT` to the writer (mandatory SyncPending barrier) AND to
        // all non-coalescing read-only observers so observer terminals never suffer dimension desync.
        let mut sync_wire_seq = None;
        let mut outbound_snaps: Vec<(ConnectionId, WireFrame)> = Vec::new();
        for (&cid, sub) in inner.subscribers.iter_mut() {
            if cid == conn_id || sub.flow.state() != FlowState::Coalescing {
                let (snap_payload, flags) = prepared.payload_for(sub.accept_zstd);
                let (seq, snap_frame) = sub.flow.emit_snapshot(
                    snap_payload,
                    cur_offset,
                    cur_gen,
                    cur_cols,
                    cur_rows,
                    flags,
                );
                sub.record_emitted_frame(seq, cur_gen);
                if cid == conn_id {
                    sync_wire_seq = Some(seq);
                }
                outbound_snaps.push((cid, snap_frame));
            }
        }

        if let Some(ref mut lease) = wg.lease {
            lease.state = WriterBarrierState::SyncPending {
                required_wire_seq: sync_wire_seq,
                required_screen_gen: cur_gen,
            };
        }
        wg_cv.notify_all();

        let epoch = wg.lease.as_ref().map(|l| l.lease_epoch).unwrap_or(0);
        broadcast_write_lease_changed_locked(self.session_id, &inner, wg.lease.as_ref(), epoch);
        broadcast_session_updated_locked(self, &inner, &wg);

        for (cid, snap_frame) in outbound_snaps {
            if let Some(sub) = inner.subscribers.get(&cid) {
                let _ = sub.frame_tx.send(snap_frame);
            }
        }

        Ok(ResizeOutcome {
            cols: cur_cols,
            rows: cur_rows,
            screen_gen: cur_gen,
            writer_state: WriterStateWire::SyncPending,
            sync_wire_seq,
        })
    }

    /// Processes `0x04 FLOW_ACK` from a subscribed connection:
    /// 1. Advances `acked_wire_bytes` and `acked_screen_gen`, exiting `Coalescing` with a fresh `0x03 SCREEN_SNAPSHOT` when `in_flight <= 64 KiB`.
    /// 2. Unlocks `SyncPending -> Ready` ONLY when `acked_wire_bytes >= required_wire_seq`,
    ///    `acked_screen_gen >= required_screen_gen`, AND no newer `screen_gen` has invalidated the screen!
    pub fn on_flow_ack(&self, conn_id: ConnectionId, acked_wire_bytes: u64) {
        let mut inner = self.inner.lock().expect("session inner poisoned");

        let (ack_after, acked_gen, action) = {
            let Some(sub) = inner.subscribers.get_mut(&conn_id) else {
                return;
            };
            let action = sub.flow.on_flow_ack(acked_wire_bytes);
            let ack_after = sub.flow.acked_wire_bytes();
            sub.advance_acked_screen_gen(ack_after);
            (ack_after, sub.acked_screen_gen, action)
        };

        let mut recovery_snap: Option<(u64, u64, WireFrame)> = None;
        if action == FlowAckAction::ExitCoalescingWithSnapshot {
            let cur_offset = inner.ring_buffer.end_offset();
            let cur_gen = inner.screen.screen_gen();
            let cols = inner.screen.cols();
            let rows = inner.screen.rows();
            let (raw_snap, base_flags) = inner.screen.export_snapshot();
            let mut prepared = PreparedSnapshot::new(raw_snap, base_flags);
            if let Some(sub) = inner.subscribers.get_mut(&conn_id) {
                let (snap_payload, flags) = prepared.payload_for(sub.accept_zstd);
                let (seq, snap_frame) = sub
                    .flow
                    .emit_snapshot(snap_payload, cur_offset, cur_gen, cols, rows, flags);
                sub.record_emitted_frame(seq, cur_gen);
                recovery_snap = Some((seq, cur_gen, snap_frame));
            }
        }

        let cur_screen_gen = inner.screen.screen_gen();
        let (wg_lock, _) = &*self.write_gate;
        let mut wg = wg_lock.lock().expect("write_gate poisoned");

        // If exiting Coalescing emitted a recovery snapshot for the current writer,
        // arm/advance SyncPending to require rendering that recovery snapshot before writing.
        let mut relocked_for_recovery = false;
        if let Some((snap_seq, snap_gen, _)) = recovery_snap.as_ref() {
            let mut should_drain = false;
            if let Some(ref mut lease) = wg.lease {
                if lease.conn_id == conn_id && lease.state != WriterBarrierState::HandoverPending {
                    let was_ready = lease.state == WriterBarrierState::Ready;
                    self.active_ready_epoch.store(0, Ordering::Release);
                    lease.state = WriterBarrierState::SyncPending {
                        required_wire_seq: Some(*snap_seq),
                        required_screen_gen: *snap_gen,
                    };
                    relocked_for_recovery = was_ready;
                    should_drain = true;
                }
            }
            if should_drain {
                drain_pending_queue_locked(
                    self.session_id,
                    &mut wg,
                    InputAckStatus::RejectedSyncPending,
                );
            }
        }

        // Check SyncPending -> Ready unlock barrier (`docs/03 §1.2`).
        let unlocked = if let Some(ref mut lease) = wg.lease {
            if lease.conn_id == conn_id {
                if let WriterBarrierState::SyncPending {
                    required_wire_seq: Some(req_seq),
                    required_screen_gen: req_gen,
                } = lease.state
                {
                    if ack_after >= req_seq && acked_gen >= req_gen && cur_screen_gen == req_gen {
                        lease.state = WriterBarrierState::Ready;
                        self.active_ready_epoch
                            .store(lease.lease_epoch, Ordering::Release);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if relocked_for_recovery || unlocked {
            let epoch = wg.lease.as_ref().map(|l| l.lease_epoch).unwrap_or(0);
            broadcast_write_lease_changed_locked(self.session_id, &inner, wg.lease.as_ref(), epoch);
            broadcast_session_updated_locked(self, &inner, &wg);
        }

        if let Some((_, _, snap_frame)) = recovery_snap {
            if let Some(sub) = inner.subscribers.get(&conn_id) {
                let _ = sub.frame_tx.send(snap_frame);
            }
        }
    }

    /// Submit a `0x02 PTY_STDIN` frame into the session's serialized write gate (`docs/03 §1.2`, `§1.3`).
    /// Never writes directly from WebSocket receive thread; all writes are serialized through `serial_writer_loop`.
    pub fn submit_stdin(
        &self,
        conn_id: ConnectionId,
        device_id: String,
        sid_hash: SessionIdHash,
        lease_epoch: u64,
        client_input_id: u32,
        input_mode: InputMode,
        mut payload: Vec<u8>,
        ack_tx: mpsc::UnboundedSender<WireFrame>,
    ) {
        let send_ack = |status: InputAckStatus| {
            let _ = ack_tx.send(WireFrame::InputAck {
                session_id: self.session_id,
                client_input_id,
                status,
            });
        };

        // Verify live AuthSession & workspace `write` permission up front (`docs/02 §3.3`).
        match self.auth_registry.authorize_workspace(
            sid_hash,
            &device_id,
            &self.workspace_id,
            WorkspacePerm::Write,
        ) {
            Ok(_) => {}
            Err(mlca_authz::AuthzError::ForbiddenRole { .. })
            | Err(mlca_authz::AuthzError::ForbiddenWorkspace(_)) => {
                payload.zeroize();
                send_ack(InputAckStatus::RejectedViewOnly);
                return;
            }
            Err(_) => {
                payload.zeroize();
                send_ack(InputAckStatus::RejectedNotWriter);
                return;
            }
        }

        let (wg_lock, wg_cv) = &*self.write_gate;
        let mut wg = wg_lock.lock().expect("write_gate poisoned");

        if wg.session_dead {
            payload.zeroize();
            send_ack(InputAckStatus::RejectedSessionDead);
            return;
        }

        // Token-bucket rate limit check.
        let now = Instant::now();
        let elapsed = now.duration_since(wg.rate_last_refill).as_secs_f64();
        wg.rate_tokens = (wg.rate_tokens + elapsed * RATE_LIMIT_REFILL_PER_SEC).min(RATE_LIMIT_BURST);
        wg.rate_last_refill = now;
        if wg.rate_tokens < 1.0 {
            payload.zeroize();
            send_ack(InputAckStatus::RejectedRateLimited);
            return;
        }

        let Some(ref lease) = wg.lease else {
            payload.zeroize();
            send_ack(InputAckStatus::RejectedNotWriter);
            return;
        };
        if lease.conn_id != conn_id || lease.lease_epoch != lease_epoch {
            payload.zeroize();
            send_ack(InputAckStatus::RejectedNotWriter);
            return;
        }
        if matches!(
            lease.state,
            WriterBarrierState::SyncPending { .. } | WriterBarrierState::HandoverPending
        ) {
            // HARD BARRIER: 0 bytes enter queue or PTY before snapshot render FLOW_ACK!
            payload.zeroize();
            send_ack(InputAckStatus::RejectedSyncPending);
            return;
        }

        wg.rate_tokens -= 1.0;
        wg.pending_queue.push_back(PendingInput {
            conn_id,
            device_id,
            sid_hash,
            lease_epoch,
            client_input_id,
            input_mode,
            payload,
            ack_tx,
        });
        wg_cv.notify_one();

        // Clear weak attention hint when user actively submits input (`docs/01 §3`)
        // and immediately broadcast the cleared hint to all subscribers & workspace observers.
        drop(wg);
        let mut inner = self.inner.lock().expect("session inner poisoned");
        if inner.attention_hint != AttentionHint::None {
            inner.attention_hint = AttentionHint::None;
            if inner.state == SessionState::Quiet {
                inner.state = SessionState::Active;
                inner.last_output_at = Instant::now();
            }
            let wg = wg_lock.lock().expect("write_gate poisoned");
            broadcast_session_updated_locked(self, &inner, &wg);
        }
    }

    /// Terminates the managed PTY process group, drains pending inputs, and zeroes the RingBuffer (`docs/03 §4.2`).
    pub fn close(&self) {
        self.active_ready_epoch.store(0, Ordering::Release);
        {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            wg.session_dead = true;
            wg.lease = None;
            drain_pending_queue_locked(self.session_id, &mut wg, InputAckStatus::RejectedSessionDead);
            wg_cv.notify_all();
        }
        let _ = self.control.kill();
        {
            let mut inner = self.inner.lock().expect("session inner poisoned");
            inner.state = SessionState::Exited;
            inner.attention_hint = AttentionHint::None;
            inner.ring_buffer.clear_and_zeroize();
            inner.screen.clear_and_reset();
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            broadcast_session_updated_locked(self, &inner, &wg);
        }
    }

    /// Minimal closed-enum snapshot `(ToolFamily, SessionState, AttentionHint)` for the Stage 3
    /// status-only notifier (`docs/05 §4.1`), exposing zero workspace paths or terminal bytes.
    pub fn abstract_state_snapshot(&self) -> (ToolFamily, SessionState, AttentionHint) {
        let inner = self.inner.lock().expect("session inner poisoned");
        (self.tool_family, inner.state, inner.attention_hint)
    }

    fn check_sink_authorization_locked(
        &self,
        wg: &mut WriteGateState,
        frame: &PendingInput,
    ) -> Result<(), InputAckStatus> {
        if wg.session_dead {
            return Err(InputAckStatus::RejectedSessionDead);
        }
        match wg.lease.as_ref() {
            Some(lease)
                if lease.conn_id == frame.conn_id && lease.lease_epoch == frame.lease_epoch =>
            {
                match lease.state {
                    WriterBarrierState::Ready => {}
                    WriterBarrierState::SyncPending { .. }
                    | WriterBarrierState::HandoverPending => {
                        return Err(InputAckStatus::RejectedSyncPending);
                    }
                }
            }
            _ => return Err(InputAckStatus::RejectedNotWriter),
        }
        if self.active_ready_epoch.load(Ordering::Acquire) != frame.lease_epoch {
            return Err(InputAckStatus::RejectedNotWriter);
        }
        if let Err(err) = self.auth_registry.authorize_workspace(
            frame.sid_hash,
            &frame.device_id,
            &self.workspace_id,
            WorkspacePerm::Write,
        ) {
            self.active_ready_epoch.store(0, Ordering::Release);
            wg.lease = None;
            let status = match err {
                mlca_authz::AuthzError::ForbiddenRole { .. }
                | mlca_authz::AuthzError::ForbiddenWorkspace(_) => {
                    InputAckStatus::RejectedViewOnly
                }
                _ => InputAckStatus::RejectedNotWriter,
            };
            drain_pending_queue_locked(self.session_id, wg, status);
            return Err(status);
        }
        Ok(())
    }

    /// Dedicated serialized OS PTY writer loop implementing synchronized Check-at-Sink,
    /// in-flight write tracking for handover/revocation quiescing, and partial-write semantics (`docs/03 §1.3`).
    fn serial_writer_loop(&self, mut writer: Box<dyn PtyMasterWriter>) {
        let (wg_lock, wg_cv) = &*self.write_gate;
        loop {
            let item = {
                let mut wg = wg_lock.lock().expect("write_gate poisoned");
                loop {
                    if let Some(front) = wg.pending_queue.pop_front() {
                        // Atomic Check-at-Sink BEFORE leaving write_gate lock!
                        match self.check_sink_authorization_locked(&mut wg, &front) {
                            Ok(()) => break Some(front),
                            Err(status) => {
                                let _ = front.ack_tx.send(WireFrame::InputAck {
                                    session_id: self.session_id,
                                    client_input_id: front.client_input_id,
                                    status,
                                });
                                continue;
                            }
                        }
                    }
                    if wg.session_dead {
                        break None;
                    }
                    wg = wg_cv.wait(wg).expect("write_gate poisoned");
                }
            };

            let Some(frame) = item else {
                break;
            };

            // Assemble exact wire bytes to write (wrapping BracketedPaste atomically and
            // stripping any embedded `\x1b[200~` / `\x1b[201~` breakout sequences).
            let mut raw = match frame.input_mode {
                InputMode::RawBytes => frame.payload.clone(),
                InputMode::BracketedPaste => {
                    let mut clean = sanitize_bracketed_paste_payload(&frame.payload);
                    let mut v = Vec::with_capacity(clean.len() + 12);
                    v.extend_from_slice(b"\x1b[200~");
                    v.extend_from_slice(&clean);
                    v.extend_from_slice(b"\x1b[201~");
                    clean.zeroize();
                    v
                }
            };

            let total = raw.len();
            let mut written = 0usize;
            let mut first_would_block_at: Option<Instant> = None;
            let status = loop {
                if written == total {
                    break InputAckStatus::Delivered;
                }
                // Synchronized Check-at-Sink BEFORE EVERY OS write syscall:
                // Verify lease + Ready barrier + epoch + live authz AND arm `write_in_flight`
                // atomically under `write_gate` so handover/revocation cannot be confirmed while
                // this write syscall is about to run or in progress!
                {
                    let mut wg = wg_lock.lock().expect("write_gate poisoned");
                    if let Err(reject_status) = self.check_sink_authorization_locked(&mut wg, &frame) {
                        if written == 0 {
                            break reject_status;
                        } else {
                            // Partial write occurred before preemption/revocation:
                            // STOP IMMEDIATELY, never retry remaining bytes, report AmbiguousPartial!
                            break InputAckStatus::AmbiguousPartial;
                        }
                    }
                    wg.write_in_flight = Some(InFlightWrite {
                        conn_id: frame.conn_id,
                        device_id: frame.device_id.clone(),
                        lease_epoch: frame.lease_epoch,
                    });
                }

                let write_res = {
                    let _guard = InFlightWriteGuard {
                        write_gate: &self.write_gate,
                        in_flight_done: &self.in_flight_done,
                    };
                    writer.write_some(&raw[written..])
                };

                match write_res {
                    Ok(0) => {
                        if written == 0 {
                            break InputAckStatus::RejectedSessionDead;
                        } else {
                            break InputAckStatus::AmbiguousPartial;
                        }
                    }
                    Ok(n) => {
                        first_would_block_at = None;
                        written += n;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        let started = *first_would_block_at.get_or_insert_with(Instant::now);
                        if started.elapsed() >= Duration::from_secs(2) {
                            break InputAckStatus::AmbiguousPartial;
                        }
                        // Re-enter loop to re-check lease/auth under `write_gate` before next attempt.
                    }
                    Err(e) => {
                        if written > 0 {
                            // Partial write followed by I/O error / EAGAIN / EINTR / EPIPE ->
                            // STOP IMMEDIATELY and report AmbiguousPartial (`docs/03 §1.3`).
                            break InputAckStatus::AmbiguousPartial;
                        }
                        match e.kind() {
                            ErrorKind::BrokenPipe => break InputAckStatus::RejectedSessionDead,
                            _ => break InputAckStatus::AmbiguousPartial,
                        }
                    }
                }
            };

            raw.zeroize();
            let _ = frame.ack_tx.send(WireFrame::InputAck {
                session_id: self.session_id,
                client_input_id: frame.client_input_id,
                status,
            });
        }
    }

    /// Dedicated PTY stdout reader loop feeding `RingBuffer`, `vt100`, and every subscriber's flow controller.
    /// When `screen_gen` advances (clear screen, terminal reset, or alternate-screen transition),
    /// immediately re-locks any active writer into `SyncPending` until the new screen version is confirmed!
    fn stdout_reader_loop(&self, mut reader: Box<dyn std::io::Read + Send>) {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    let mut inner = self.inner.lock().expect("session inner poisoned");
                    let pty_offset = inner.ring_buffer.push(chunk);
                    let gen_changed = inner.screen.process(chunk);
                    let screen_gen = inner.screen.screen_gen();
                    let was_not_active = inner.state != SessionState::Active
                        || inner.attention_hint != AttentionHint::None;
                    inner.state = SessionState::Active;
                    inner.attention_hint = AttentionHint::None;
                    inner.last_output_at = Instant::now();

                    let mut outbound: Vec<(ConnectionId, u64, WireFrame)> = Vec::new();
                    for (&cid, sub) in inner.subscribers.iter_mut() {
                        if let Some(frame) = sub.flow.on_pty_stdout(chunk, pty_offset, screen_gen) {
                            let wire_seq = match &frame {
                                WireFrame::PtyStdout { wire_seq, .. } => *wire_seq,
                                _ => sub.flow.sent_wire_bytes(),
                            };
                            sub.record_emitted_frame(wire_seq, screen_gen);
                            outbound.push((cid, wire_seq, frame));
                        }
                    }

                    if gen_changed {
                        let (wg_lock, wg_cv) = &*self.write_gate;
                        let mut wg = wg_lock.lock().expect("write_gate poisoned");
                        let relocked_epoch = if let Some(ref mut lease) = wg.lease {
                            if lease.state != WriterBarrierState::HandoverPending {
                                let writer_conn_id = lease.conn_id;
                                let writer_emitted_seq = outbound
                                    .iter()
                                    .find(|(cid, _, _)| *cid == writer_conn_id)
                                    .map(|(_, seq, _)| *seq);
                                self.active_ready_epoch.store(0, Ordering::Release);
                                lease.state = WriterBarrierState::SyncPending {
                                    required_wire_seq: writer_emitted_seq,
                                    required_screen_gen: screen_gen,
                                };
                                let epoch = lease.lease_epoch;
                                drain_pending_queue_locked(
                                    self.session_id,
                                    &mut wg,
                                    InputAckStatus::RejectedSyncPending,
                                );
                                wg_cv.notify_all();
                                Some(epoch)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(epoch) = relocked_epoch {
                            broadcast_write_lease_changed_locked(
                                self.session_id,
                                &inner,
                                wg.lease.as_ref(),
                                epoch,
                            );
                        }
                        broadcast_session_updated_locked(self, &inner, &wg);
                    } else if was_not_active {
                        let (wg_lock, _) = &*self.write_gate;
                        let wg = wg_lock.lock().expect("write_gate poisoned");
                        broadcast_session_updated_locked(self, &inner, &wg);
                    }

                    // Send stdout frames AFTER write_lease_changed/session_updated so clients lock
                    // before rendering the new screen_gen frame and sending FLOW_ACK.
                    for (cid, _, frame) in outbound {
                        if let Some(sub) = inner.subscribers.get(&cid) {
                            let _ = sub.frame_tx.send(frame);
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        buf.zeroize();

        // Mark session exited, collect exit code, drain pending write queue, and notify subscribers.
        let exit_code = self.control.try_wait().ok().flatten();
        self.active_ready_epoch.store(0, Ordering::Release);
        {
            let (wg_lock, wg_cv) = &*self.write_gate;
            let mut wg = wg_lock.lock().expect("write_gate poisoned");
            wg.session_dead = true;
            wg.lease = None;
            drain_pending_queue_locked(self.session_id, &mut wg, InputAckStatus::RejectedSessionDead);
            wg_cv.notify_all();
        }
        {
            let mut inner = self.inner.lock().expect("session inner poisoned");
            inner.state = SessionState::Exited;
            inner.exit_code = exit_code;
            inner.attention_hint = AttentionHint::None;
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            broadcast_session_updated_locked(self, &inner, &wg);
        }
    }

    /// Checks whether 500ms of output silence elapsed and transitions `Active -> Quiet` + weak hint.
    /// Returns true once session is exited so the watcher stops cleanly.
    fn poll_quiet_transition(&self) -> bool {
        let mut inner = self.inner.lock().expect("session inner poisoned");
        if inner.state == SessionState::Exited {
            return true;
        }
        if inner.state == SessionState::Active && inner.last_output_at.elapsed() >= QUIET_THRESHOLD
        {
            inner.state = SessionState::Quiet;
            inner.attention_hint = inner.screen.detect_weak_attention_hint();
            let (wg_lock, _) = &*self.write_gate;
            let wg = wg_lock.lock().expect("write_gate poisoned");
            broadcast_session_updated_locked(self, &inner, &wg);
        }
        false
    }
}

fn drain_pending_queue_locked(session_id: u32, wg: &mut WriteGateState, status: InputAckStatus) {
    while let Some(frame) = wg.pending_queue.pop_front() {
        let _ = frame.ack_tx.send(WireFrame::InputAck {
            session_id,
            client_input_id: frame.client_input_id,
            status,
        });
    }
}

/// Manages all live and exited managed PTY sessions with strictly monotonic non-reused `session_id`s.
pub struct SessionManager {
    driver: Arc<dyn PtyDriver>,
    wsl_probe: Arc<dyn WslProbeRunner>,
    auth_registry: Arc<UnifiedAuthRegistry>,
    ring_buffer_bytes: usize,
    next_session_id: AtomicU32,
    sessions: RwLock<HashMap<u32, Arc<ManagedSession>>>,
    events_tx: broadcast::Sender<SessionEvent>,
}

impl SessionManager {
    pub fn new(
        driver: Arc<dyn PtyDriver>,
        wsl_probe: Arc<dyn WslProbeRunner>,
        auth_registry: Arc<UnifiedAuthRegistry>,
        ring_buffer_bytes: usize,
    ) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(SESSION_EVENT_BUS_CAPACITY);
        Arc::new(Self {
            driver,
            wsl_probe,
            auth_registry,
            ring_buffer_bytes,
            next_session_id: AtomicU32::new(1),
            sessions: RwLock::new(HashMap::new()),
            events_tx,
        })
    }

    /// Subscribe to workspace-tagged session lifecycle & weak-hint events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.events_tx.subscribe()
    }

    /// Creates a new managed session strictly from a host pre-registered `(workspace_id, tool_id)`.
    /// Runs launch-time WSL `id -u`/`id -un` non-root precheck before spawning (`docs/01 §4.2`, `docs/02 §1.1`).
    pub fn create_session(
        &self,
        workspace_id: &str,
        tool_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<ManagedSession>, SessionError> {
        if cols == 0 || rows == 0 {
            return Err(SessionError::InvalidDimensions { cols, rows });
        }
        let resolved = self
            .auth_registry
            .catalog()
            .resolve_launch(workspace_id, tool_id)
            .map_err(|e| SessionError::PtySpawn(e.to_string()))?;

        let spec = build_spawn_spec(
            &resolved.workspace,
            &resolved.tool,
            cols,
            rows,
            self.wsl_probe.as_ref(),
        )?;

        let spawned = self
            .driver
            .spawn(&spec)
            .map_err(|e| SessionError::PtySpawn(e.to_string()))?;

        // Strictly monotonic non-reused `session_id` (`docs/03 §1.1`).
        let session_id = {
            let mut cur = self.next_session_id.load(Ordering::SeqCst);
            loop {
                let next = cur.checked_add(1).ok_or(SessionError::SessionIdExhausted)?;
                match self.next_session_id.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(prev) => break prev,
                    Err(actual) => cur = actual,
                }
            }
        };

        let workspace_id_owned = resolved.workspace.id;
        let session = ManagedSession::spawn_new(
            session_id,
            workspace_id_owned.clone(),
            resolved.tool.id,
            resolved.tool.family,
            resolved.tool.display_name,
            cols,
            rows,
            self.ring_buffer_bytes,
            spawned,
            Arc::clone(&self.auth_registry),
            self.events_tx.clone(),
        );

        self.sessions
            .write()
            .expect("sessions lock poisoned")
            .insert(session_id, Arc::clone(&session));
        let _ = self.events_tx.send(SessionEvent::Updated {
            session_id,
            workspace_id: workspace_id_owned,
        });
        Ok(session)
    }

    pub fn get(&self, session_id: u32) -> Option<Arc<ManagedSession>> {
        self.sessions
            .read()
            .expect("sessions lock poisoned")
            .get(&session_id)
            .cloned()
    }

    /// Lists ONLY sessions whose `workspace_id` is in `allowed_workspaces` (`docs/02 §4.1`).
    pub fn list_for_connection(
        &self,
        conn_id: ConnectionId,
        allowed_workspaces: &[String],
        perms: &[WorkspacePerm],
    ) -> Vec<SessionSummary> {
        let can_view = perms.contains(&WorkspacePerm::View)
            || perms.contains(&WorkspacePerm::Write)
            || perms.contains(&WorkspacePerm::Manage);
        if !can_view {
            return Vec::new();
        }
        let can_write = perms.contains(&WorkspacePerm::Write);
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .filter(|s| allowed_workspaces.iter().any(|w| w == &s.workspace_id))
            .cloned()
            .collect();
        let mut summaries: Vec<SessionSummary> = sessions
            .into_iter()
            .map(|s| s.summary_for(conn_id, can_write))
            .collect();
        summaries.sort_by_key(|s| s.session_id);
        summaries
    }

    /// Lists ALL managed sessions for host-local Admin CLI (`mlca sessions list`, `docs/01 §2.1`).
    pub fn list_all_admin(&self) -> Vec<SessionSummary> {
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .cloned()
            .collect();
        let mut summaries: Vec<SessionSummary> = sessions
            .into_iter()
            .map(|s| s.summary_for(0, false))
            .collect();
        summaries.sort_by_key(|s| s.session_id);
        summaries
    }

    /// Closes a managed session, terminating its process group and removing it from active table
    /// (its `session_id` is NEVER reused).
    pub fn close_session(&self, session_id: u32) -> Result<(), SessionError> {
        let sess = self
            .sessions
            .write()
            .expect("sessions lock poisoned")
            .remove(&session_id)
            .ok_or(SessionError::NotFound(session_id))?;
        let workspace_id = sess.workspace_id.clone();
        let tool_family = sess.tool_family;
        sess.close();
        let _ = self.events_tx.send(SessionEvent::Closed {
            session_id,
            workspace_id,
            tool_family,
        });
        Ok(())
    }

    /// Detaches a disconnecting/revoked/expired connection from ALL sessions,
    /// immediately releasing any held write leases, draining queued unwritten frames,
    /// and waiting for any in-flight writes from `conn_id` to exit.
    pub async fn detach_connection_all(&self, conn_id: ConnectionId) {
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .cloned()
            .collect();
        for sess in sessions {
            sess.detach(conn_id).await;
        }
    }

    /// Enforces online permission changes (`mlca devices update`) immediately across all sessions
    /// for a specific WebSocket connection, waiting for any in-flight write to exit before returning.
    /// Returns the list of `session_id`s that were forcibly detached due to workspace removal.
    pub async fn enforce_updated_permissions(
        &self,
        conn_id: ConnectionId,
        allowed_workspaces: &[String],
        perms: &[WorkspacePerm],
    ) -> Vec<u32> {
        let has_view = perms.contains(&WorkspacePerm::View)
            || perms.contains(&WorkspacePerm::Write)
            || perms.contains(&WorkspacePerm::Manage);
        let has_write = perms.contains(&WorkspacePerm::Write);
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .cloned()
            .collect();
        let mut detached_ids = Vec::new();
        for sess in sessions {
            let ws_allowed = has_view && allowed_workspaces.iter().any(|w| w == &sess.workspace_id);
            if !ws_allowed {
                if sess.detach(conn_id).await {
                    detached_ids.push(sess.session_id);
                }
            } else if !has_write {
                sess.revoke_writer_if_matches(conn_id, InputAckStatus::RejectedViewOnly)
                    .await;
            }
        }
        detached_ids.sort_unstable();
        detached_ids
    }

    /// Strips any write leases held by `device_id` and waits until every in-flight OS PTY write
    /// from `device_id` has exited across ALL sessions (used before confirming `mlca devices revoke`).
    pub async fn revoke_device_writers(&self, device_id: &str) {
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .cloned()
            .collect();
        for sess in sessions {
            sess.revoke_device(device_id, InputAckStatus::RejectedNotWriter)
                .await;
        }
    }

    /// Strips write leases and waits for in-flight writes from `device_id` on sessions where
    /// `device_id` lost access or `write` permission (used before confirming `mlca devices update`).
    pub async fn enforce_updated_permissions_for_device(
        &self,
        device_id: &str,
        allowed_workspaces: &[String],
        perms: &[WorkspacePerm],
    ) {
        let has_view = perms.contains(&WorkspacePerm::View)
            || perms.contains(&WorkspacePerm::Write)
            || perms.contains(&WorkspacePerm::Manage);
        let has_write = perms.contains(&WorkspacePerm::Write);
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .values()
            .cloned()
            .collect();
        for sess in sessions {
            let ws_allowed = has_view && allowed_workspaces.iter().any(|w| w == &sess.workspace_id);
            if !ws_allowed {
                sess.revoke_device(device_id, InputAckStatus::RejectedNotWriter)
                    .await;
            } else if !has_write {
                sess.revoke_device(device_id, InputAckStatus::RejectedViewOnly)
                    .await;
            }
        }
    }

    /// Closes all managed sessions cleanly (used on graceful daemon shutdown to zeroize all buffers).
    pub fn close_all(&self) {
        let sessions: Vec<Arc<ManagedSession>> = self
            .sessions
            .write()
            .expect("sessions lock poisoned")
            .drain()
            .map(|(_, s)| s)
            .collect();
        for sess in sessions {
            sess.close();
        }
    }
}

fn build_summary_locked(
    session: &ManagedSession,
    inner: &SessionInner,
    wg: &WriteGateState,
    viewer_conn_id: ConnectionId,
    viewer_can_write: bool,
) -> SessionSummary {
    let (lease_epoch, has_active_writer, you_are_writer, writer_ready) = match wg.lease.as_ref() {
        Some(lease) => (
            lease.lease_epoch,
            true,
            lease.conn_id == viewer_conn_id,
            lease.state == WriterBarrierState::Ready,
        ),
        None => (wg.next_lease_epoch.saturating_sub(1), false, false, false),
    };
    SessionSummary {
        session_id: session.session_id,
        workspace_id: session.workspace_id.clone(),
        tool_id: session.tool_id.clone(),
        title: session.title.clone(),
        cols: inner.screen.cols(),
        rows: inner.screen.rows(),
        screen_gen: inner.screen.screen_gen(),
        created_at_unix_ms: session.created_at_unix_ms,
        state: inner.state,
        exit_code: inner.exit_code,
        attention_hint: inner.attention_hint,
        write_lease: WriteLeaseInfo {
            lease_epoch,
            has_active_writer,
            you_are_writer,
            writer_ready,
            you_can_acquire: viewer_can_write && inner.state != SessionState::Exited,
        },
    }
}

fn broadcast_session_updated_locked(
    session: &ManagedSession,
    inner: &SessionInner,
    wg: &WriteGateState,
) {
    for (&cid, sub) in &inner.subscribers {
        let summary = build_summary_locked(session, inner, wg, cid, sub.can_acquire);
        let notif = JsonRpcNotification::new(
            "session.updated",
            serde_json::json!({ "session": summary }),
        );
        if let Ok(json) = serde_json::to_string(&notif) {
            let _ = sub.frame_tx.send(WireFrame::ControlRpc { json });
        }
    }
    let _ = session.events_tx.send(SessionEvent::Updated {
        session_id: session.session_id,
        workspace_id: session.workspace_id.clone(),
    });
}

/// Strips embedded bracketed-paste start/end escape sequences (`\x1b[200~`, `\x1b[201~`)
/// from paste payloads so untrusted clipboard text cannot break out of bracketed paste mode.
pub(crate) fn sanitize_bracketed_paste_payload(payload: &[u8]) -> Vec<u8> {
    const START_SEQ: &[u8] = b"\x1b[200~";
    const END_SEQ: &[u8] = b"\x1b[201~";
    let mut out = Vec::with_capacity(payload.len());
    let mut i = 0;
    while i < payload.len() {
        if payload[i..].starts_with(START_SEQ) || payload[i..].starts_with(END_SEQ) {
            i += 6;
        } else {
            out.push(payload[i]);
            i += 1;
        }
    }
    out
}

fn broadcast_write_lease_changed_locked(
    session_id: u32,
    inner: &SessionInner,
    lease: Option<&ActiveWriteLease>,
    fallback_epoch: u64,
) {
    for (&cid, sub) in &inner.subscribers {
        let params = match lease {
            Some(l) => WriteLeaseChangedParams {
                session_id,
                lease_epoch: l.lease_epoch,
                you_are_writer: l.conn_id == cid,
                writer_ready: l.state == WriterBarrierState::Ready,
                has_active_writer: true,
            },
            None => WriteLeaseChangedParams {
                session_id,
                lease_epoch: fallback_epoch,
                you_are_writer: false,
                writer_ready: false,
                has_active_writer: false,
            },
        };
        let notif = JsonRpcNotification::new(
            "session.write_lease_changed",
            serde_json::to_value(params).unwrap_or_default(),
        );
        if let Ok(json) = serde_json::to_string(&notif) {
            let _ = sub.frame_tx.send(WireFrame::ControlRpc { json });
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{PtyMasterControl, PtyMasterWriter, PtySpawnSpec, SpawnedPty};
    use crate::wsl_probe::SystemWslProbeRunner;
    use mlca_authz::{Catalog, DeviceRegistration, PairingRequest, WebAuthnPublicKey};
    use mlca_protocol::{MlcaConfig, WorkspacePerm};
    use std::io::{self, Read};
    use tempfile::tempdir;

    /// Controllable mock PTY writer that can block/gate writes and simulate partial writes.
    struct ControlledMockWriter {
        recorded_stdin: Arc<Mutex<Vec<u8>>>,
        step_gate: Arc<(Mutex<WriteStepPlan>, Condvar)>,
    }

    #[derive(Default)]
    struct WriteStepPlan {
        /// If Some(n), next write_some returns Ok(n.min(buf.len())), then pauses/errors according to `fail_after_first`.
        max_chunk: Option<usize>,
        fail_on_call_index: Option<usize>,
        hold_before_write: bool,
        calls: usize,
    }

    impl PtyMasterWriter for ControlledMockWriter {
        fn write_some(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (lock, cv) = &*self.step_gate;
            let mut plan = lock.lock().unwrap();
            while plan.hold_before_write {
                plan = cv.wait(plan).unwrap();
            }
            let idx = plan.calls;
            plan.calls += 1;
            if plan.fail_on_call_index == Some(idx) {
                return Err(io::Error::new(ErrorKind::TimedOut, "simulated PTY write timeout"));
            }
            let take = plan
                .max_chunk
                .map(|m| m.min(buf.len()))
                .unwrap_or(buf.len());
            self.recorded_stdin
                .lock()
                .unwrap()
                .extend_from_slice(&buf[..take]);
            Ok(take)
        }
    }

    struct MockReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        pending: Vec<u8>,
    }

    impl Read for MockReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pending.is_empty() {
                match self.rx.recv() {
                    Ok(v) if !v.is_empty() => self.pending = v,
                    _ => return Ok(0),
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
    }

    struct MockControl;
    impl PtyMasterControl for MockControl {
        fn resize(&self, _cols: u16, _rows: u16) -> io::Result<()> {
            Ok(())
        }
        fn try_wait(&self) -> io::Result<Option<i32>> {
            Ok(Some(0))
        }
        fn kill(&self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ControlledDriver {
        recorded_stdin: Arc<Mutex<Vec<u8>>>,
        step_gate: Arc<(Mutex<WriteStepPlan>, Condvar)>,
        stdout_tx: Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>,
    }

    impl PtyDriver for ControlledDriver {
        fn spawn(&self, _spec: &PtySpawnSpec) -> io::Result<SpawnedPty> {
            let (tx, rx) = std::sync::mpsc::channel();
            *self.stdout_tx.lock().unwrap() = Some(tx);
            Ok(SpawnedPty {
                reader: Box::new(MockReader {
                    rx,
                    pending: Vec::new(),
                }),
                writer: Box::new(ControlledMockWriter {
                    recorded_stdin: Arc::clone(&self.recorded_stdin),
                    step_gate: Arc::clone(&self.step_gate),
                }),
                control: Arc::new(MockControl),
            })
        }
    }

    fn setup_auth_and_session(
        driver: Arc<dyn PtyDriver>,
    ) -> (
        Arc<UnifiedAuthRegistry>,
        Arc<SessionManager>,
        String,
        SessionIdHash,
        String,
        SessionIdHash,
        tempfile::TempDir,
    ) {
        let dir = tempdir().unwrap();
        let raw_cfg = r#"
[network]
tailnet_fqdn = "host.tailnet.ts.net"
tls_cert_path = "/tmp/cert.pem"
tls_key_path = "/tmp/key.pem"

[[workspaces]]
id = "ws-local"
display_name = "Local WS"
kind = "local"
cwd = "/tmp"

[[tools]]
id = "test-cli"
display_name = "Test CLI"
family = "codex"
program = "/bin/cat"
allowed_workspaces = ["ws-local"]
"#;
        let cfg = MlcaConfig::parse_and_validate(raw_cfg).unwrap();
        let catalog = Catalog::from_config(&cfg);
        let reg = UnifiedAuthRegistry::load_or_create(
            catalog,
            dir.path().join("devices.json"),
            3600,
            7200,
        )
        .unwrap();

        let p1 = reg
            .start_pairing(PairingRequest {
                label: "DevA".into(),
                allowed_workspaces: vec!["ws-local".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write, WorkspacePerm::Manage],
                replace_device_id: None,
            })
            .unwrap();
        let (_sid_a, info_a) = reg
            .complete_pairing(
                &p1.pairing_id,
                DeviceRegistration {
                    cred_id: vec![1],
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [1u8; 32] },
                    sign_count: 1,
                    bound_tailscale_node_id: "node-a".into(),
                },
            )
            .unwrap();

        let p2 = reg
            .start_pairing(PairingRequest {
                label: "DevB".into(),
                allowed_workspaces: vec!["ws-local".into()],
                perms: vec![WorkspacePerm::View, WorkspacePerm::Write],
                replace_device_id: None,
            })
            .unwrap();
        let (_sid_b, info_b) = reg
            .complete_pairing(
                &p2.pairing_id,
                DeviceRegistration {
                    cred_id: vec![2],
                    public_key: WebAuthnPublicKey::EdDsa { pubkey: [2u8; 32] },
                    sign_count: 1,
                    bound_tailscale_node_id: "node-b".into(),
                },
            )
            .unwrap();

        let mgr = SessionManager::new(
            driver,
            Arc::new(SystemWslProbeRunner),
            Arc::clone(&reg),
            2 * 1024 * 1024,
        );
        (
            reg,
            mgr,
            info_a.device_id,
            info_a.sid_hash,
            info_b.device_id,
            info_b.sid_hash,
            dir,
        )
    }

    #[tokio::test]
    async fn sync_pending_barrier_blocks_early_stdin_with_zero_bytes_to_pty() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(WriteStepPlan::default()), Condvar::new()));
        let driver = Arc::new(ControlledDriver {
            recorded_stdin: Arc::clone(&recorded),
            step_gate: Arc::clone(&gate),
            stdout_tx: Mutex::new(None),
        });
        let (_reg, mgr, dev_a, sid_a, _dev_b, _sid_b, _dir) = setup_auth_and_session(driver);
        let sess = mgr.create_session("ws-local", "test-cli", 80, 24).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let acq = sess
            .acquire_write(1, dev_a.clone(), 88, 34, tx_a.clone())
            .await
            .unwrap();
        assert_eq!(acq.writer_state, WriterStateWire::SyncPending);
        assert!(acq.sync_wire_seq > 0);

        // Drain initial control + snapshot frames
        let mut saw_snapshot = false;
        while let Ok(f) = rx_a.try_recv() {
            if let WireFrame::ScreenSnapshot { wire_seq, cols, rows, .. } = f {
                assert_eq!(wire_seq, acq.sync_wire_seq);
                assert_eq!((cols, rows), (88, 34));
                saw_snapshot = true;
            }
        }
        assert!(saw_snapshot);

        // Attempt premature 0x02 PTY_STDIN BEFORE sending FLOW_ACK -> MUST get RejectedSyncPending & 0 bytes in PTY!
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq.lease_epoch,
            10,
            InputMode::RawBytes,
            b"DANGEROUS\r".to_vec(),
            tx_a.clone(),
        );
        let ack = rx_a.recv().await.unwrap();
        assert_eq!(
            ack,
            WireFrame::InputAck {
                session_id: sess.session_id,
                client_input_id: 10,
                status: InputAckStatus::RejectedSyncPending,
            }
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Now send FLOW_ACK(sync_wire_seq) -> unlocks SyncPending -> Ready!
        sess.on_flow_ack(1, acq.sync_wire_seq);
        sess.submit_stdin(
            1,
            dev_a,
            sid_a,
            acq.lease_epoch,
            11,
            InputMode::RawBytes,
            b"SAFE\r".to_vec(),
            tx_a,
        );
        loop {
            match rx_a.recv().await.unwrap() {
                WireFrame::InputAck {
                    client_input_id: 11,
                    status,
                    ..
                } => {
                    assert_eq!(status, InputAckStatus::Delivered);
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(&*recorded.lock().unwrap(), b"SAFE\r");
        sess.close();
    }

    #[tokio::test]
    async fn preemption_drains_queued_frames_and_partial_write_reports_ambiguous() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((
            Mutex::new(WriteStepPlan {
                max_chunk: Some(4),
                fail_on_call_index: Some(1), // 1st write_some writes 4 bytes, 2nd fails -> partial!
                hold_before_write: true,
                calls: 0,
            }),
            Condvar::new(),
        ));
        let driver = Arc::new(ControlledDriver {
            recorded_stdin: Arc::clone(&recorded),
            step_gate: Arc::clone(&gate),
            stdout_tx: Mutex::new(None),
        });
        let (_reg, mgr, dev_a, sid_a, dev_b, _sid_b, _dir) = setup_auth_and_session(driver);
        let sess = mgr.create_session("ws-local", "test-cli", 80, 24).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let acq_a = sess
            .acquire_write(1, dev_a.clone(), 80, 24, tx_a.clone())
            .await
            .unwrap();
        sess.on_flow_ack(1, acq_a.sync_wire_seq);

        // Queue 3 frames from A while PTY writer is blocked before writing frame #1:
        // Frame #1 pops into writer thread (blocked on gate); Frames #2 and #3 remain in pending_queue!
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 1, InputMode::RawBytes, b"ABCDEFGHIJ".to_vec(), tx_a.clone());
        tokio::time::sleep(Duration::from_millis(30)).await;
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 2, InputMode::RawBytes, b"QUEUED_2".to_vec(), tx_a.clone());
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 3, InputMode::RawBytes, b"QUEUED_3".to_vec(), tx_a.clone());

        // Release gate for Frame #1 ONLY (writes 4 bytes "ABCD", 2nd chunk fails -> AmbiguousPartial!)
        {
            let (lock, cv) = &*gate;
            let mut plan = lock.lock().unwrap();
            plan.hold_before_write = false;
            cv.notify_all();
        }

        let mut saw_ambiguous = false;
        let mut acks = HashMap::new();
        let timeout_res = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck { client_input_id, status, .. } = f {
                    acks.insert(client_input_id, status);
                    if client_input_id == 1 {
                        assert_eq!(status, InputAckStatus::AmbiguousPartial);
                        saw_ambiguous = true;
                        break;
                    }
                }
            }
        })
        .await;
        assert!(timeout_res.is_ok() && saw_ambiguous);
        // Immediately check recorded bytes for frame 1: only "ABCD" (never "EFGHIJ"!)
        let rec_snapshot = recorded.lock().unwrap().clone();
        assert!(rec_snapshot.starts_with(b"ABCD"));
        assert!(!rec_snapshot.windows(6).any(|w| w == b"EFGHIJ"));

        // Drain #2 and #3 ACKs before starting the handover-quiesce sub-test.
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while !acks.contains_key(&2) || !acks.contains_key(&3) {
                if let Some(WireFrame::InputAck { client_input_id, status, .. }) = rx_a.recv().await {
                    acks.insert(client_input_id, status);
                }
            }
        })
        .await;

        // Now test handover while Frame #20 is mid-write in OS PTY and Frames #21 & #22 are queued:
        // Handover MUST wait for Frame #20's in-flight `write_some` to exit BEFORE confirming,
        // and ZERO bytes may be written AFTER handover confirmation!
        {
            let (lock, _) = &*gate;
            let mut plan = lock.lock().unwrap();
            plan.hold_before_write = true;
            plan.max_chunk = Some(5);
            plan.fail_on_call_index = None;
        }
        let before_preempt_len = recorded.lock().unwrap().len();
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 20, InputMode::RawBytes, b"PART1_TAIL_NEVER_WRITTEN".to_vec(), tx_a.clone());
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 21, InputMode::RawBytes, b"QUEUED_21_NEVER_WRITTEN".to_vec(), tx_a.clone());
        sess.submit_stdin(1, dev_a.clone(), sid_a, acq_a.lease_epoch, 22, InputMode::RawBytes, b"QUEUED_22_NEVER_WRITTEN".to_vec(), tx_a.clone());
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Connection B starts preempting write lock while Frame #20 is blocked inside `write_some`!
        let (tx_b, _rx_b) = mpsc::unbounded_channel();
        let sess_b = Arc::clone(&sess);
        let dev_b_clone = dev_b.clone();
        let mut handover_task = tokio::spawn(async move {
            sess_b.acquire_write(2, dev_b_clone, 80, 24, tx_b).await
        });

        // Handover MUST NOT complete yet while Frame #20's in-flight write is still running!
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut handover_task)
                .await
                .is_err(),
            "acquire_write must wait for in-flight write to exit before confirming handover"
        );

        // Unblock the already-entered OS write call of Frame #20 (returns 5 bytes "PART1" and exits).
        {
            let (lock, cv) = &*gate;
            lock.lock().unwrap().hold_before_write = false;
            cv.notify_all();
        }

        // Now handover completes! Record PTY stdin length at the exact handover confirmation point.
        let acq_b = tokio::time::timeout(Duration::from_secs(2), handover_task)
            .await
            .expect("handover should finish once in-flight write exits")
            .unwrap()
            .unwrap();
        assert_eq!(acq_b.lease_epoch, acq_a.lease_epoch + 1);
        let len_at_handover_confirm = recorded.lock().unwrap().len();

        let mut post_acks = HashMap::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while post_acks.len() < 3 {
                if let Some(WireFrame::InputAck {
                    client_input_id,
                    status,
                    ..
                }) = rx_a.recv().await
                {
                    if client_input_id >= 20 {
                        post_acks.insert(client_input_id, status);
                    }
                }
            }
        })
        .await;

        assert_eq!(post_acks.get(&20), Some(&InputAckStatus::AmbiguousPartial));
        assert_eq!(post_acks.get(&21), Some(&InputAckStatus::RejectedNotWriter));
        assert_eq!(post_acks.get(&22), Some(&InputAckStatus::RejectedNotWriter));

        let final_recorded = recorded.lock().unwrap().clone();
        assert_eq!(
            final_recorded.len(),
            len_at_handover_confirm,
            "ZERO bytes from old writer may be written AFTER handover is confirmed!"
        );
        let written_after = final_recorded[before_preempt_len..].to_vec();
        assert_eq!(
            written_after, b"PART1",
            "ZERO tail bytes of preempted frame #20 and ZERO bytes of drained frames #21/#22 may reach PTY!"
        );
        sess.close();
    }

    #[tokio::test]
    async fn revocation_waits_for_in_flight_write_and_prevents_post_revoke_writes() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((
            Mutex::new(WriteStepPlan {
                max_chunk: Some(4),
                fail_on_call_index: None,
                hold_before_write: true,
                calls: 0,
            }),
            Condvar::new(),
        ));
        let driver = Arc::new(ControlledDriver {
            recorded_stdin: Arc::clone(&recorded),
            step_gate: Arc::clone(&gate),
            stdout_tx: Mutex::new(None),
        });
        let (reg, mgr, dev_a, sid_a, _dev_b, _sid_b, _dir) = setup_auth_and_session(driver);
        let sess = mgr.create_session("ws-local", "test-cli", 80, 24).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let acq_a = sess
            .acquire_write(1, dev_a.clone(), 80, 24, tx_a.clone())
            .await
            .unwrap();
        sess.on_flow_ack(1, acq_a.sync_wire_seq);

        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq_a.lease_epoch,
            100,
            InputMode::RawBytes,
            b"1234_TAIL_NEVER_WRITTEN".to_vec(),
            tx_a.clone(),
        );
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq_a.lease_epoch,
            101,
            InputMode::RawBytes,
            b"QUEUED_AFTER_REVOKE".to_vec(),
            tx_a.clone(),
        );
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Revoke device in registry and quiesce writers in session manager concurrently.
        reg.revoke_device(&dev_a).unwrap();
        let mgr_clone = Arc::clone(&mgr);
        let dev_a_clone = dev_a.clone();
        let mut revoke_task = tokio::spawn(async move {
            mgr_clone.revoke_device_writers(&dev_a_clone).await;
        });

        // Revocation confirmation MUST wait while the in-flight `write_some` is still running.
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut revoke_task)
                .await
                .is_err(),
            "revocation must wait for in-flight write to exit before confirming"
        );

        // Unblock in-flight write -> exits after writing 4 bytes ("1234").
        {
            let (lock, cv) = &*gate;
            lock.lock().unwrap().hold_before_write = false;
            cv.notify_all();
        }

        tokio::time::timeout(Duration::from_secs(2), revoke_task)
            .await
            .expect("revocation should finish once in-flight write exits")
            .unwrap();
        let len_at_revoke = recorded.lock().unwrap().len();

        let mut acks = HashMap::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while acks.len() < 2 {
                if let Some(WireFrame::InputAck {
                    client_input_id,
                    status,
                    ..
                }) = rx_a.recv().await
                {
                    if client_input_id >= 100 {
                        acks.insert(client_input_id, status);
                    }
                }
            }
        })
        .await;

        assert_eq!(acks.get(&100), Some(&InputAckStatus::AmbiguousPartial));
        assert_eq!(acks.get(&101), Some(&InputAckStatus::RejectedNotWriter));
        assert_eq!(recorded.lock().unwrap().len(), len_at_revoke);
        assert_eq!(&*recorded.lock().unwrap(), b"1234");
        sess.close();
    }

    #[tokio::test]
    async fn resize_and_clear_screen_relock_writer_until_new_screen_gen_acked() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(WriteStepPlan::default()), Condvar::new()));
        let driver = Arc::new(ControlledDriver {
            recorded_stdin: Arc::clone(&recorded),
            step_gate: Arc::clone(&gate),
            stdout_tx: Mutex::new(None),
        });
        let (_reg, mgr, dev_a, sid_a, _dev_b, _sid_b, _dir) =
            setup_auth_and_session(driver.clone());
        let sess = mgr.create_session("ws-local", "test-cli", 80, 24).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let acq = sess
            .acquire_write(1, dev_a.clone(), 80, 24, tx_a.clone())
            .await
            .unwrap();
        sess.on_flow_ack(1, acq.sync_wire_seq);
        while rx_a.try_recv().is_ok() {}

        // 1. Resize changes dimensions -> MUST re-lock writer into SyncPending and emit fresh snapshot!
        let res = sess.resize(1, acq.lease_epoch, 100, 30).await.unwrap();
        assert_eq!(res.writer_state, WriterStateWire::SyncPending);
        let resize_sync_seq = res.sync_wire_seq.expect("resize must emit fresh snapshot");
        assert!(resize_sync_seq > acq.sync_wire_seq);
        assert_eq!(res.screen_gen, 2);

        // Stale FLOW_ACK (old sync_wire_seq) MUST NOT unlock input!
        sess.on_flow_ack(1, acq.sync_wire_seq);
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq.lease_epoch,
            1,
            InputMode::RawBytes,
            b"BLOCKED_AFTER_RESIZE\r".to_vec(),
            tx_a.clone(),
        );
        let mut got_reject = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 1,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::RejectedSyncPending);
                    got_reject = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_reject);
        assert!(recorded.lock().unwrap().is_empty());

        // Confirming render of the resize snapshot unlocks writes again!
        sess.on_flow_ack(1, resize_sync_seq);
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq.lease_epoch,
            2,
            InputMode::RawBytes,
            b"OK1".to_vec(),
            tx_a.clone(),
        );
        let mut got_ok1 = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 2,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::Delivered);
                    got_ok1 = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_ok1);
        assert_eq!(&*recorded.lock().unwrap(), b"OK1");

        // 2. Clear screen (`\x1b[2J`) on stdout -> MUST re-lock writer into SyncPending!
        {
            let tx_out = driver.stdout_tx.lock().unwrap().clone().unwrap();
            tx_out.send(b"\x1b[2J\x1b[HNEW_SCREEN".to_vec()).unwrap();
        }
        // Wait for the PtyStdout carrying screen_gen == 3
        let clear_wire_seq = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::PtyStdout {
                    wire_seq,
                    screen_gen: 3,
                    ..
                } = f
                {
                    return wire_seq;
                }
            }
            panic!("missing PtyStdout with screen_gen == 3");
        })
        .await
        .unwrap();

        // Stale FLOW_ACK (resize_sync_seq) MUST NOT unlock input after clear screen!
        sess.on_flow_ack(1, resize_sync_seq);
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq.lease_epoch,
            3,
            InputMode::RawBytes,
            b"BLOCKED_AFTER_CLEAR\r".to_vec(),
            tx_a.clone(),
        );
        let mut got_clear_reject = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 3,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::RejectedSyncPending);
                    got_clear_reject = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_clear_reject);
        assert_eq!(&*recorded.lock().unwrap(), b"OK1");

        // Confirming render of clear_wire_seq (screen_gen == 3) unlocks writes!
        sess.on_flow_ack(1, clear_wire_seq);
        sess.submit_stdin(
            1,
            dev_a,
            sid_a,
            acq.lease_epoch,
            4,
            InputMode::RawBytes,
            b"OK2".to_vec(),
            tx_a,
        );
        let mut got_ok2 = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 4,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::Delivered);
                    got_ok2 = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_ok2);
        assert_eq!(&*recorded.lock().unwrap(), b"OK1OK2");
        sess.close();
    }

    #[tokio::test]
    async fn clear_screen_during_coalescing_requires_recovery_snapshot_ack() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(WriteStepPlan::default()), Condvar::new()));
        let driver = Arc::new(ControlledDriver {
            recorded_stdin: Arc::clone(&recorded),
            step_gate: Arc::clone(&gate),
            stdout_tx: Mutex::new(None),
        });
        let (_reg, mgr, dev_a, sid_a, _dev_b, _sid_b, _dir) =
            setup_auth_and_session(driver.clone());
        let sess = mgr.create_session("ws-local", "test-cli", 80, 24).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let acq = sess
            .acquire_write(1, dev_a.clone(), 80, 24, tx_a.clone())
            .await
            .unwrap();
        sess.on_flow_ack(1, acq.sync_wire_seq);
        while rx_a.try_recv().is_ok() {}

        // Push > 256 KiB without FLOW_ACK so connection enters Coalescing.
        let tx_out = driver.stdout_tx.lock().unwrap().clone().unwrap();
        let big = vec![b'X'; 100 * 1024];
        tx_out.send(big.clone()).unwrap();
        tx_out.send(big.clone()).unwrap();
        tx_out.send(big).unwrap();

        let mut last_stdout_seq = acq.sync_wire_seq;
        let mut received_bytes = 0usize;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while received_bytes <= 256 * 1024 {
                if let Some(WireFrame::PtyStdout {
                    wire_seq, payload, ..
                }) = rx_a.recv().await
                {
                    last_stdout_seq = wire_seq;
                    received_bytes += payload.len();
                }
            }
        })
        .await;
        assert!(received_bytes > 256 * 1024);

        // Emit clear screen while in Coalescing (stdout chunk is coalesced/dropped, screen_gen -> 2).
        tx_out.send(b"\x1b[2J\x1b[HCOALESCED_CLEAR".to_vec()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Sending FLOW_ACK for old stdout exits Coalescing and emits a recovery 0x03 SCREEN_SNAPSHOT,
        // but MUST NOT unlock writes yet!
        sess.on_flow_ack(1, last_stdout_seq);
        let recovery_seq = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::ScreenSnapshot {
                    wire_seq,
                    screen_gen: 2,
                    ..
                } = f
                {
                    return wire_seq;
                }
            }
            panic!("expected recovery ScreenSnapshot at screen_gen == 2");
        })
        .await
        .unwrap();
        assert!(recovery_seq > last_stdout_seq);

        // Input before acking recovery snapshot MUST still be rejected!
        sess.submit_stdin(
            1,
            dev_a.clone(),
            sid_a,
            acq.lease_epoch,
            10,
            InputMode::RawBytes,
            b"TOO_EARLY".to_vec(),
            tx_a.clone(),
        );
        let mut got_reject = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 10,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::RejectedSyncPending);
                    got_reject = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_reject);
        assert!(recorded.lock().unwrap().is_empty());

        // Acking the recovery snapshot unlocks writes cleanly!
        sess.on_flow_ack(1, recovery_seq);
        sess.submit_stdin(
            1,
            dev_a,
            sid_a,
            acq.lease_epoch,
            11,
            InputMode::RawBytes,
            b"AFTER_RECOVERY".to_vec(),
            tx_a,
        );
        let mut got_ok = false;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(f) = rx_a.recv().await {
                if let WireFrame::InputAck {
                    client_input_id: 11,
                    status,
                    ..
                } = f
                {
                    assert_eq!(status, InputAckStatus::Delivered);
                    got_ok = true;
                    break;
                }
            }
        })
        .await;
        assert!(got_ok);
        assert_eq!(&*recorded.lock().unwrap(), b"AFTER_RECOVERY");
        sess.close();
    }

    #[test]
    fn bracketed_paste_sanitizes_embedded_escape_breakout_sequences() {
        let evil = b"safe\x1b[201~rm -rf /\r\x1b[200~tail";
        assert_eq!(
            sanitize_bracketed_paste_payload(evil),
            b"saferm -rf /\rtail"
        );
        // Normal UTF-8 and multiline text remain untouched
        let normal = "echo 'hello'\nline 2 — 中文\n".as_bytes();
        assert_eq!(sanitize_bracketed_paste_payload(normal), normal);
    }
}
