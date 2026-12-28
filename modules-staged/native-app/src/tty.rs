//! Cross-Platform Interactive Raw-TTY Terminal Relay & No-Echo Passphrase Prompt.
//!
//! - Uses Unix `termios` (`TIOCGWINSZ` + `SIGWINCH`) and Windows Console VT raw mode with an
//!   RAII `Drop` guard so the local terminal is ALWAYS restored cleanly on detach, Ctrl+], 4401/4403, or error.
//! - Only transmits `0x04 FLOW_ACK` AFTER writing & flushing display bytes to local stdout.
//! - Uses `Ctrl+]` (`0x1d`) as local command prefix:
//!   - `Ctrl+] w` : toggle single-writer lease (acquire/release)
//!   - `Ctrl+] r` : force full screen snapshot refresh
//!   - `Ctrl+] u` : inspect / clear unknown-input warning banner
//!   - `Ctrl+] d` : cleanly detach and restore local terminal
//!   - `Ctrl+] ?` : show local shortcut overlay
//!   - `Ctrl+] ]` : forward literal `0x1d` byte to remote PTY

use mlca_protocol::InputMode;
use std::io::{self, Read, Write};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::session_client::{DisconnectReason, NativeClientEvent, NativeSessionClient};

pub const ESCAPE_PREFIX_BYTE: u8 = 0x1d; // Ctrl+]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTtyCommand {
    ToggleWriteLease,
    RefreshSnapshot,
    ClearUnknownWarning,
    Detach,
    ShowHelp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeAction {
    ForwardBytes(Vec<u8>),
    Command(LocalTtyCommand),
}

/// Stateful parser splitting raw local stdin bytes into forwarded PTY bytes and `Ctrl+]` local commands.
#[derive(Debug, Default)]
pub struct TtyEscapeParser {
    armed: bool,
}

impl TtyEscapeParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<EscapeAction> {
        let mut actions = Vec::new();
        let mut forward_buf = Vec::new();

        for &b in bytes {
            if self.armed {
                self.armed = false;
                let cmd = match b {
                    b'w' | b'W' => Some(LocalTtyCommand::ToggleWriteLease),
                    b'r' | b'R' => Some(LocalTtyCommand::RefreshSnapshot),
                    b'u' | b'U' => Some(LocalTtyCommand::ClearUnknownWarning),
                    b'd' | b'D' | 0x04 => Some(LocalTtyCommand::Detach),
                    b'?' | b'h' | b'H' => Some(LocalTtyCommand::ShowHelp),
                    b']' | ESCAPE_PREFIX_BYTE => {
                        forward_buf.push(ESCAPE_PREFIX_BYTE);
                        None
                    }
                    other => {
                        forward_buf.push(other);
                        None
                    }
                };
                if let Some(c) = cmd {
                    if !forward_buf.is_empty() {
                        actions.push(EscapeAction::ForwardBytes(std::mem::take(&mut forward_buf)));
                    }
                    actions.push(EscapeAction::Command(c));
                }
            } else if b == ESCAPE_PREFIX_BYTE {
                self.armed = true;
            } else {
                forward_buf.push(b);
            }
        }

        if !forward_buf.is_empty() {
            actions.push(EscapeAction::ForwardBytes(forward_buf));
        }
        actions
    }
}

/// Detects current local terminal `(cols, rows)` with safe `(100, 30)` fallback.
pub fn current_terminal_size() -> (u16, u16) {
    #[cfg(unix)]
    {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: querying stdout window size via TIOCGWINSZ ioctl.
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col >= 20 && ws.ws_row >= 5 {
            return (ws.ws_col, ws.ws_row);
        }
        (100, 30)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
        };
        // SAFETY: querying Windows console buffer dimensions.
        unsafe {
            let h = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(h, &mut info) != 0 {
                let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(20) as u16;
                let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(5) as u16;
                return (cols, rows);
            }
        }
        (100, 30)
    }
    #[cfg(not(any(unix, windows)))]
    {
        (100, 30)
    }
}

/// RAII raw terminal guard unconditionally restoring original TTY settings on drop.
pub struct RawTtyGuard {
    #[cfg(unix)]
    orig_termios: Option<libc::termios>,
    #[cfg(windows)]
    orig_in_mode: Option<(windows_sys::Win32::Foundation::HANDLE, u32)>,
    #[cfg(windows)]
    orig_out_mode: Option<(windows_sys::Win32::Foundation::HANDLE, u32)>,
}

impl RawTtyGuard {
    pub fn enter() -> io::Result<Self> {
        #[cfg(unix)]
        {
            // SAFETY: checking if stdin is a TTY and configuring raw mode via termios.
            unsafe {
                if libc::isatty(libc::STDIN_FILENO) == 0 {
                    return Ok(Self { orig_termios: None });
                }
                let mut orig: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut raw = orig;
                libc::cfmakeraw(&mut raw);
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self {
                    orig_termios: Some(orig),
                })
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::{
                GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT,
                ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
                ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            };
            // SAFETY: configuring Windows console handles for VT raw mode.
            unsafe {
                let h_in = GetStdHandle(STD_INPUT_HANDLE);
                let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut in_mode = 0u32;
                let mut out_mode = 0u32;
                let orig_in_mode = if GetConsoleMode(h_in, &mut in_mode) != 0 {
                    let raw_in = (in_mode
                        & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT))
                        | ENABLE_VIRTUAL_TERMINAL_INPUT;
                    let _ = SetConsoleMode(h_in, raw_in);
                    Some((h_in, in_mode))
                } else {
                    None
                };
                let orig_out_mode = if GetConsoleMode(h_out, &mut out_mode) != 0 {
                    let _ = SetConsoleMode(h_out, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                    Some((h_out, out_mode))
                } else {
                    None
                };
                Ok(Self {
                    orig_in_mode,
                    orig_out_mode,
                })
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {})
        }
    }
}

impl Drop for RawTtyGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(orig) = self.orig_termios {
            // SAFETY: restoring previously saved termios state on drop.
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::SetConsoleMode;
            // SAFETY: restoring saved Windows console modes on drop.
            unsafe {
                if let Some((h, mode)) = self.orig_in_mode {
                    let _ = SetConsoleMode(h, mode);
                }
                if let Some((h, mode)) = self.orig_out_mode {
                    let _ = SetConsoleMode(h, mode);
                }
            }
        }
    }
}

/// Prompts for a vault passphrase with terminal echo disabled, returning `Zeroizing<String>`.
pub fn prompt_passphrase_no_echo(prompt: &str) -> io::Result<Zeroizing<String>> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();

    #[cfg(unix)]
    let _echo_guard = {
        struct EchoRestore(Option<libc::termios>);
        impl Drop for EchoRestore {
            fn drop(&mut self) {
                if let Some(orig) = self.0 {
                    // SAFETY: restoring terminal echo flag.
                    unsafe {
                        let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
                    }
                }
            }
        }
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) != 0 {
                let mut orig: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) == 0 {
                    let mut no_echo = orig;
                    no_echo.c_lflag &= !libc::ECHO;
                    let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &no_echo);
                    EchoRestore(Some(orig))
                } else {
                    EchoRestore(None)
                }
            } else {
                EchoRestore(None)
            }
        }
    };

    #[cfg(windows)]
    let _echo_guard = {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        struct WinEchoRestore(Option<(windows_sys::Win32::Foundation::HANDLE, u32)>);
        impl Drop for WinEchoRestore {
            fn drop(&mut self) {
                if let Some((h, mode)) = self.0 {
                    unsafe {
                        let _ = SetConsoleMode(h, mode);
                    }
                }
            }
        }
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) != 0 {
                let _ = SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
                WinEchoRestore(Some((h, mode)))
            } else {
                WinEchoRestore(None)
            }
        }
    };

    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    eprintln!();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Runs an interactive full-screen raw-TTY attach loop against `session_id`.
pub async fn run_interactive_attach(
    client: &NativeSessionClient,
    events: &mut mpsc::UnboundedReceiver<NativeClientEvent>,
    session_id: u32,
    request_write_on_start: bool,
) -> anyhow::Result<DisconnectReason> {
    let (mut cols, mut rows) = current_terminal_size();
    let _attach = client
        .session_attach(session_id, Some(cols), Some(rows))
        .await?;

    if request_write_on_start {
        let _ = client.session_acquire_write(session_id, cols, rows).await?;
    }

    let _raw_guard = RawTtyGuard::enter()?;
    write_status_banner(&format!(
        "Attached to {}:{} session #{session_id} ({}) — press Ctrl+] then ? for shortcuts, w to toggle write lock, d to detach",
        client.profile().fqdn,
        client.profile().port,
        if request_write_on_start { "syncing write lock..." } else { "read-only" }
    ));

    // Spawn blocking stdin reader feeding local raw bytes into an async channel.
    let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdin_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    #[cfg(unix)]
    let mut sigwinch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();
    #[cfg(not(unix))]
    let mut resize_poll = tokio::time::interval(std::time::Duration::from_millis(500));

    let mut escape = TtyEscapeParser::new();
    let mut stdout = io::stdout();

    let exit_reason = loop {
        tokio::select! {
            Some(ev) = events.recv() => {
                match ev {
                    NativeClientEvent::DisplayBytes {
                        session_id: sid,
                        wire_seq,
                        pty_offset,
                        screen_gen,
                        is_snapshot,
                        payload,
                        ..
                    } if sid == session_id => {
                        if is_snapshot {
                            let _ = stdout.write_all(b"\x1b[2J\x1b[H");
                        }
                        if stdout.write_all(&payload).is_ok() && stdout.flush().is_ok() {
                            // Strictly confirm FLOW_ACK ONLY AFTER bytes are flushed to local terminal!
                            client.confirm_rendered(sid, wire_seq, pty_offset, screen_gen);
                        }
                    }
                    NativeClientEvent::UnknownInputRaised(warn) => {
                        write_status_banner(&format!(
                            "WARNING [UNKNOWN INPUT]: {} (ids={:?}, {}B). Inspect screen before manual retry; 0 automatic resends.",
                            warn.reason, warn.unacked_input_ids, warn.total_bytes
                        ));
                    }
                    NativeClientEvent::WriteLeaseChanged(wl) if wl.session_id == session_id => {
                        if wl.you_are_writer && wl.writer_ready {
                            write_status_banner(&format!(
                                "Write lease READY (epoch={}) — keyboard input unlocked.",
                                wl.lease_epoch
                            ));
                        } else if wl.you_are_writer {
                            write_status_banner("SyncPending — waiting for latest snapshot render ACK...");
                        } else {
                            write_status_banner("Switched to READ-ONLY mode (Ctrl+] w to acquire write lease).");
                        }
                    }
                    NativeClientEvent::AuthExpiringSoon { expires_in_secs } => {
                        write_status_banner(&format!(
                            "Native session expiring in {expires_in_secs}s; keystore renewal triggered."
                        ));
                    }
                    NativeClientEvent::SessionDetached { session_id: sid, reason } if sid == session_id => {
                        write_status_banner(&format!("Detached by server: {reason}"));
                        break DisconnectReason::CleanClose;
                    }
                    NativeClientEvent::SessionClosed { session_id: sid, .. } if sid == session_id => {
                        write_status_banner("Managed session closed on host.");
                        break DisconnectReason::CleanClose;
                    }
                    NativeClientEvent::Disconnected(reason) => {
                        match &reason {
                            DisconnectReason::DeviceRevoked => {
                                write_status_banner("DISCONNECTED (4401): device revoked on host. Auto-reconnect disabled.");
                            }
                            DisconnectReason::SessionExpired => {
                                write_status_banner("DISCONNECTED (4403): native session expired. Re-login required.");
                            }
                            other => {
                                write_status_banner(&format!("DISCONNECTED: {other:?}"));
                            }
                        }
                        break reason;
                    }
                    _ => {}
                }
            }

            Some(raw_in) = stdin_rx.recv() => {
                for act in escape.feed(&raw_in) {
                    match act {
                        EscapeAction::ForwardBytes(bytes) => {
                            if let Err(err) = client.send_input(session_id, InputMode::RawBytes, bytes) {
                                write_status_banner(&format!("Input blocked: {err} (press Ctrl+] w to acquire write lease)"));
                            }
                        }
                        EscapeAction::Command(LocalTtyCommand::Detach) => {
                            let _ = client.session_detach(session_id).await;
                            write_status_banner("Detached cleanly.");
                            return Ok(DisconnectReason::CleanClose);
                        }
                        EscapeAction::Command(LocalTtyCommand::ToggleWriteLease) => {
                            let is_writer = client
                                .session_summary(session_id)
                                .map(|s| s.write_lease.you_are_writer)
                                .unwrap_or(false);
                            if is_writer {
                                if let Err(err) = client.session_release_write(session_id).await {
                                    write_status_banner(&format!("Release write failed: {err}"));
                                }
                            } else {
                                let (c, r) = current_terminal_size();
                                cols = c;
                                rows = r;
                                if let Err(err) = client.session_acquire_write(session_id, cols, rows).await {
                                    write_status_banner(&format!("Acquire write failed: {err}"));
                                }
                            }
                        }
                        EscapeAction::Command(LocalTtyCommand::RefreshSnapshot) => {
                            let (c, r) = current_terminal_size();
                            cols = c;
                            rows = r;
                            if let Err(err) = client.session_attach(session_id, Some(cols), Some(rows)).await {
                                write_status_banner(&format!("Refresh failed: {err}"));
                            }
                        }
                        EscapeAction::Command(LocalTtyCommand::ClearUnknownWarning) => {
                            if let Some(w) = client.unknown_input_warning() {
                                client.clear_unknown_input_warning();
                                write_status_banner(&format!(
                                    "Cleared unknown-input warning for ids={:?}.",
                                    w.unacked_input_ids
                                ));
                            } else {
                                write_status_banner("No active unknown-input warning.");
                            }
                        }
                        EscapeAction::Command(LocalTtyCommand::ShowHelp) => {
                            write_status_banner("Ctrl+] shortcuts: [w] toggle write lease | [r] refresh snapshot | [u] clear unknown-input alert | [d] detach | []] send literal Ctrl+]");
                        }
                    }
                }
            }

            _ = async {
                #[cfg(unix)]
                match sigwinch.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
                #[cfg(not(unix))]
                {
                    resize_poll.tick().await;
                }
            } => {
                let (new_cols, new_rows) = current_terminal_size();
                if new_cols != cols || new_rows != rows {
                    cols = new_cols;
                    rows = new_rows;
                    if let Some(sess) = client.session_summary(session_id) {
                        if sess.write_lease.you_are_writer {
                            let _ = client
                                .session_resize(session_id, sess.write_lease.lease_epoch, cols, rows)
                                .await;
                        }
                    }
                }
            }
        }
    };

    Ok(exit_reason)
}

fn write_status_banner(msg: &str) {
    let mut stderr = io::stderr();
    let _ = write!(stderr, "\r\n\x1b[7m[MLCA-NATIVE] {msg}\x1b[0m\r\n");
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tty_escape_parser_splits_local_commands_and_literal_prefix() {
        let mut p = TtyEscapeParser::new();
        assert_eq!(
            p.feed(b"abc"),
            vec![EscapeAction::ForwardBytes(b"abc".to_vec())]
        );
        assert_eq!(
            p.feed(&[b'x', ESCAPE_PREFIX_BYTE, b'w', b'y']),
            vec![
                EscapeAction::ForwardBytes(b"x".to_vec()),
                EscapeAction::Command(LocalTtyCommand::ToggleWriteLease),
                EscapeAction::ForwardBytes(b"y".to_vec()),
            ]
        );
        // Literal Ctrl+] via Ctrl+] ]
        assert_eq!(
            p.feed(&[ESCAPE_PREFIX_BYTE, b']']),
            vec![EscapeAction::ForwardBytes(vec![ESCAPE_PREFIX_BYTE])]
        );
        // Split across two reads
        assert!(p.feed(&[ESCAPE_PREFIX_BYTE]).is_empty());
        assert_eq!(
            p.feed(b"d"),
            vec![EscapeAction::Command(LocalTtyCommand::Detach)]
        );
    }
}
