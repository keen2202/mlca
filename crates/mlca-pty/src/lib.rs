#![deny(warnings)]

//! MLCA PTY engine:
//! - Clean platform PTY trait (`UnixPtyDriver` + `WindowsConPtyDriver`)
//! - Launch-time WSL non-root precheck (`wsl.exe --distribution <D> --user <U> --exec /usr/bin/id -u` & `id -un`)
//! - Headless `vt100` screen matrix with streaming `screen_gen` invalidation tracking
//! - `ZeroizeOnDrop` fixed-capacity memory `RingBuffer` (zero terminal plaintext on disk)
//! - Single-writer `SyncPending` snapshot render barrier & serialized check-at-sink PTY write gate
//! - Exact `wire_seq` (actual-sent-bytes) deadlock-free coalescing flow control
//! - Non-authoritative weak `maybe_waiting_input` attention hint detector

pub mod driver;
pub mod flow;
pub mod ring_buffer;
pub mod screen;
pub mod session;
pub mod wsl_probe;

pub use driver::{
    default_platform_driver, PtyDriver, PtyMasterControl, PtyMasterWriter, PtySpawnSpec,
    SpawnedPty,
};
pub use flow::{ConnectionFlowControl, FlowAckAction, FlowState};
pub use ring_buffer::ZeroizingRingBuffer;
pub use screen::TerminalScreen;
pub use session::{
    AcquireWriteOutcome, AttachOutcome, ManagedSession, ResizeOutcome, SessionError, SessionEvent,
    SessionManager,
};
pub use wsl_probe::{
    build_sanitized_env, build_spawn_spec, verify_wsl_non_root_user, SystemWslProbeRunner,
    VerifiedWslIdentity, WslCommandOutput, WslProbeError, WslProbeRunner,
};
