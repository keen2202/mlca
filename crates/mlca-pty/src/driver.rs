use std::io::{self, Read};
use std::sync::Arc;

/// Shell-free process spawn specification passed to a `PtyDriver`.
#[derive(Debug, Clone)]
pub struct PtySpawnSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub env: Vec<(String, String)>,
}

/// Low-level OS PTY master write sink.
/// Owned exclusively by the session's single serialized writer thread (`docs/03 §1.3`).
pub trait PtyMasterWriter: Send + 'static {
    /// Writes up to `buf.len()` bytes into the OS PTY master handle.
    /// May legitimately perform a partial write (`0 < n < buf.len()`).
    fn write_some(&mut self, buf: &[u8]) -> io::Result<usize>;
}

/// Low-level OS PTY control handle (resize, exit code polling, forced termination).
pub trait PtyMasterControl: Send + Sync + 'static {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
    fn try_wait(&self) -> io::Result<Option<i32>>;
    fn kill(&self) -> io::Result<()>;
}

/// Bundle of independent reader, serial writer, and control handles for one spawned PTY process.
pub struct SpawnedPty {
    pub reader: Box<dyn Read + Send + 'static>,
    pub writer: Box<dyn PtyMasterWriter>,
    pub control: Arc<dyn PtyMasterControl>,
}

/// Clean platform-independent PTY driver trait:
/// - Production on Windows 11 uses `WindowsConPtyDriver` (Win32 ConPTY hosting `wsl.exe` directly).
/// - Production/CI on Unix/Linux/WSL uses `UnixPtyDriver` (`openpty` + `setsid` + `TIOCSCTTY`).
/// - Acceptance tests can also inject deterministic controllable drivers to simulate partial writes.
pub trait PtyDriver: Send + Sync + 'static {
    fn spawn(&self, spec: &PtySpawnSpec) -> io::Result<SpawnedPty>;
}

/// Returns the native OS PTY driver for the current compilation target.
pub fn default_platform_driver() -> Arc<dyn PtyDriver> {
    #[cfg(unix)]
    {
        Arc::new(UnixPtyDriver)
    }
    #[cfg(windows)]
    {
        Arc::new(WindowsConPtyDriver)
    }
}

// ============================================================================
// Unix PTY Implementation (`openpty` + `CommandExt::pre_exec`)
// ============================================================================

#[cfg(unix)]
mod unix_pty {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    pub struct UnixPtyDriver;

    struct UnixPtyWriter {
        file: File,
    }

    impl PtyMasterWriter for UnixPtyWriter {
        fn write_some(&mut self, buf: &[u8]) -> io::Result<usize> {
            // Poll in short slices without setting O_NONBLOCK on the shared PTY open file description,
            // so a full kernel PTY input buffer cannot block handover or revocation indefinitely.
            let mut pfd = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: `pfd` points to a valid single `pollfd` struct with an open fd owned by `self`.
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "pty master write buffer full",
                ));
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "pty master poll interrupted",
                    ));
                }
                return Err(err);
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLOUT) == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "pty master closed",
                ));
            }
            let chunk = &buf[..buf.len().min(4096)];
            self.file.write(chunk)
        }
    }

    struct UnixPtyControl {
        master_fd: OwnedFd,
        child: Mutex<Child>,
        child_pid: libc::pid_t,
    }

    impl PtyMasterControl for UnixPtyControl {
        fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
            let ws = libc::winsize {
                ws_row: rows.max(1),
                ws_col: cols.max(1),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: master_fd is a valid open PTY master owned by `self` and `ws` is properly initialized.
            let rc = unsafe { libc::ioctl(self.master_fd.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn try_wait(&self) -> io::Result<Option<i32>> {
            let mut child = self.child.lock().expect("child mutex poisoned");
            match child.try_wait()? {
                Some(status) => {
                    use std::os::unix::process::ExitStatusExt;
                    let code = status
                        .code()
                        .or_else(|| status.signal().map(|s| 128 + s))
                        .unwrap_or(-1);
                    Ok(Some(code))
                }
                None => Ok(None),
            }
        }

        fn kill(&self) -> io::Result<()> {
            // Terminate the entire child process group created by `setsid()` first.
            if self.child_pid > 0 {
                // SAFETY: sending SIGTERM/SIGKILL to our own child's session process group.
                unsafe {
                    libc::kill(-self.child_pid, libc::SIGTERM);
                    libc::kill(-self.child_pid, libc::SIGKILL);
                }
            }
            let mut child = self.child.lock().expect("child mutex poisoned");
            let _ = child.kill();
            let _ = child.wait();
            Ok(())
        }
    }

    fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: duplicating an open file descriptor with CLOEXEC.
        let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if new_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `new_fd` is a newly created valid fd exclusively owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
    }

    impl PtyDriver for UnixPtyDriver {
        fn spawn(&self, spec: &PtySpawnSpec) -> io::Result<SpawnedPty> {
            let mut master_raw: RawFd = -1;
            let mut slave_raw: RawFd = -1;
            let mut ws = libc::winsize {
                ws_row: spec.rows.max(1),
                ws_col: spec.cols.max(1),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };

            // SAFETY: `openpty` writes two valid file descriptors when returning 0.
            let rc = unsafe {
                libc::openpty(
                    &mut master_raw,
                    &mut slave_raw,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut ws,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }

            // Set CLOEXEC on master immediately so unrelated children never inherit it.
            // SAFETY: master_raw & slave_raw are valid fds returned by openpty.
            let (master_fd, slave_fd) = unsafe {
                libc::fcntl(master_raw, libc::F_SETFD, libc::FD_CLOEXEC);
                (
                    OwnedFd::from_raw_fd(master_raw),
                    OwnedFd::from_raw_fd(slave_raw),
                )
            };

            let read_fd = dup_cloexec(master_fd.as_raw_fd())?;
            let write_fd = dup_cloexec(master_fd.as_raw_fd())?;

            let mut cmd = Command::new(&spec.program);
            cmd.args(&spec.args);
            cmd.env_clear();
            for (k, v) in &spec.env {
                cmd.env(k, v);
            }
            if let Some(ref cwd) = spec.cwd {
                cmd.current_dir(cwd);
            }

            let slave_for_child = slave_fd.as_raw_fd();
            // SAFETY: `pre_exec` performs only async-signal-safe syscalls (`setsid`, `ioctl`, `dup2`, `close`).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::ioctl(slave_for_child, libc::TIOCSCTTY as _, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::dup2(slave_for_child, libc::STDIN_FILENO) == -1
                        || libc::dup2(slave_for_child, libc::STDOUT_FILENO) == -1
                        || libc::dup2(slave_for_child, libc::STDERR_FILENO) == -1
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if slave_for_child > 2 {
                        libc::close(slave_for_child);
                    }
                    Ok(())
                });
            }

            let child = cmd.spawn()?;
            let child_pid = child.id() as libc::pid_t;
            // Close parent's copy of slave fd so EOF propagates cleanly when child exits.
            drop(slave_fd);

            let reader_file = File::from(read_fd);
            let writer_file = File::from(write_fd);

            Ok(SpawnedPty {
                reader: Box::new(reader_file),
                writer: Box::new(UnixPtyWriter { file: writer_file }),
                control: Arc::new(UnixPtyControl {
                    master_fd,
                    child: Mutex::new(child),
                    child_pid,
                }),
            })
        }
    }
}

#[cfg(unix)]
pub use unix_pty::UnixPtyDriver;

// ============================================================================
// Windows ConPTY Implementation (`CreatePseudoConsole` + `CreateProcessW`)
// ============================================================================

#[cfg(windows)]
mod windows_conpty {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE,
    };
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
        STARTUPINFOEXW,
    };

    #[derive(Debug, Default)]
    pub struct WindowsConPtyDriver;

    struct OwnedHandle(HANDLE);
    // SAFETY: Win32 pipe/process handles can be safely moved across threads when synchronized.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle is exclusively owned by `self`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct WinPipeReader {
        handle: OwnedHandle,
    }

    impl Read for WinPipeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut bytes_read: u32 = 0;
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: valid pipe handle and writable buffer slice.
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // ERROR_BROKEN_PIPE (109) signals clean EOF on Windows pipes.
                if err.raw_os_error() == Some(109) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(bytes_read as usize)
        }
    }

    struct WinPipeWriter {
        handle: OwnedHandle,
    }

    impl PtyMasterWriter for WinPipeWriter {
        fn write_some(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut written: u32 = 0;
            // Write in bounded 4 KiB slices (matching UnixPtyWriter) so write-lock preemption
            // or device revocation can abort large pastes between chunks cleanly (`docs/03 §1.3`).
            let to_write = buf.len().min(4096) as u32;
            // SAFETY: valid pipe handle and readable buffer slice.
            let ok = unsafe {
                WriteFile(
                    self.handle.0,
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }
    }

    struct WinConPtyControl {
        hpc: Mutex<Option<HPCON>>,
        process: OwnedHandle,
        /// Optional Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so `session.close`
        /// terminates the entire Windows child process tree (`docs/03 §4.2`).
        job: Mutex<Option<OwnedHandle>>,
    }

    // SAFETY: `HPCON` is guarded by a `Mutex` and `OwnedHandle` is `Send + Sync`.
    unsafe impl Send for WinConPtyControl {}
    unsafe impl Sync for WinConPtyControl {}

    impl Drop for WinConPtyControl {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.hpc.lock() {
                if let Some(hpc) = guard.take() {
                    // SAFETY: closes the ConPTY pseudo console exactly once.
                    unsafe {
                        ClosePseudoConsole(hpc);
                    }
                }
            }
        }
    }

    impl PtyMasterControl for WinConPtyControl {
        fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
            let guard = self.hpc.lock().expect("conpty mutex poisoned");
            let Some(hpc) = *guard else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "pseudo console closed",
                ));
            };
            let size = COORD {
                X: cols.max(1) as i16,
                Y: rows.max(1) as i16,
            };
            // SAFETY: `hpc` is valid while held under mutex.
            let hr = unsafe { ResizePseudoConsole(hpc, size) };
            if hr != 0 {
                return Err(io::Error::from_raw_os_error(hr));
            }
            Ok(())
        }

        fn try_wait(&self) -> io::Result<Option<i32>> {
            let mut code: u32 = 0;
            // SAFETY: valid process handle.
            let ok = unsafe { GetExitCodeProcess(self.process.0, &mut code) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if code == STILL_ACTIVE as u32 {
                Ok(None)
            } else {
                Ok(Some(code as i32))
            }
        }

        fn kill(&self) -> io::Result<()> {
            // Terminate the entire Windows Job Object process tree first, then fallback to
            // TerminateProcess + ClosePseudoConsole (`docs/03 §4.2`).
            if let Ok(mut job_guard) = self.job.lock() {
                if let Some(job) = job_guard.take() {
                    // SAFETY: terminating our own managed Job Object.
                    unsafe {
                        TerminateJobObject(job.0, 1);
                    }
                    drop(job);
                }
            }
            // SAFETY: terminating our own managed child process and closing ConPTY.
            unsafe {
                TerminateProcess(self.process.0, 1);
            }
            if let Ok(mut guard) = self.hpc.lock() {
                if let Some(hpc) = guard.take() {
                    unsafe {
                        ClosePseudoConsole(hpc);
                    }
                }
            }
            Ok(())
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Standard Windows `CommandLineToArgvW`-compatible argument quoting (never invokes `cmd.exe`).
    fn build_windows_command_line(program: &str, args: &[String]) -> Vec<u16> {
        let mut cmd = String::new();
        push_quoted_win_arg(&mut cmd, program);
        for arg in args {
            cmd.push(' ');
            push_quoted_win_arg(&mut cmd, arg);
        }
        to_wide_nul(&cmd)
    }

    fn push_quoted_win_arg(out: &mut String, arg: &str) {
        let needs_quotes =
            arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
        if !needs_quotes {
            out.push_str(arg);
            return;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }

    fn build_unicode_env_block(env: &[(String, String)]) -> Vec<u16> {
        let mut block: Vec<u16> = Vec::new();
        for (k, v) in env {
            let entry = format!("{k}={v}");
            block.extend(OsStr::new(&entry).encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    impl PtyDriver for WindowsConPtyDriver {
        fn spawn(&self, spec: &PtySpawnSpec) -> io::Result<SpawnedPty> {
            let mut in_read: HANDLE = null_mut();
            let mut in_write: HANDLE = null_mut();
            let mut out_read: HANDLE = null_mut();
            let mut out_write: HANDLE = null_mut();

            // SAFETY: creating two anonymous pipes for ConPTY I/O.
            unsafe {
                if CreatePipe(&mut in_read, &mut in_write, null(), 0) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if CreatePipe(&mut out_read, &mut out_write, null(), 0) == 0 {
                    CloseHandle(in_read);
                    CloseHandle(in_write);
                    return Err(io::Error::last_os_error());
                }
            }

            let in_read_owned = OwnedHandle(in_read);
            let in_write_owned = OwnedHandle(in_write);
            let out_read_owned = OwnedHandle(out_read);
            let out_write_owned = OwnedHandle(out_write);

            let size = COORD {
                X: spec.cols.max(1) as i16,
                Y: spec.rows.max(1) as i16,
            };
            let mut hpc: HPCON = 0;
            // SAFETY: creating ConPTY bound to our pipe endpoints.
            let hr = unsafe { CreatePseudoConsole(size, in_read_owned.0, out_write_owned.0, 0, &mut hpc) };
            if hr != 0 {
                return Err(io::Error::from_raw_os_error(hr));
            }

            // ConPTY duplicates the pipe endpoints internally; drop parent's inner ends so EOF works cleanly.
            drop(in_read_owned);
            drop(out_write_owned);

            let mut attr_size: usize = 0;
            // SAFETY: querying attribute list size for 1 attribute.
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
            }
            let mut attr_buf = vec![0u8; attr_size.max(64)];
            let attr_list = attr_buf.as_mut_ptr() as *mut _;
            // SAFETY: initializing attribute list buffer of queried size and attaching HPCON.
            unsafe {
                if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                    ClosePseudoConsole(hpc);
                    return Err(io::Error::last_os_error());
                }
                if UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpc as *const _,
                    std::mem::size_of::<HPCON>(),
                    null_mut(),
                    null_mut(),
                ) == 0
                {
                    DeleteProcThreadAttributeList(attr_list);
                    ClosePseudoConsole(hpc);
                    return Err(io::Error::last_os_error());
                }
            }

            let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.lpAttributeList = attr_list;

            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let mut cmdline = build_windows_command_line(&spec.program, &spec.args);
            let cwd_wide = spec.cwd.as_deref().map(to_wide_nul);
            let env_block = build_unicode_env_block(&spec.env);

            // Create a Job Object configured with KILL_ON_JOB_CLOSE so closing the session or
            // exiting mlca-daemon cleanly terminates the entire managed Windows process tree.
            let job_handle = create_kill_on_close_job();

            // SAFETY: spawning child process directly attached to ConPTY without invoking cmd.exe.
            // Created suspended so it can be assigned to the Job Object before spawning grandchildren.
            let created = unsafe {
                CreateProcessW(
                    null(),
                    cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                    env_block.as_ptr() as *const _,
                    cwd_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                    &si.StartupInfo,
                    &mut pi,
                )
            };

            // SAFETY: release attribute list memory immediately after CreateProcessW.
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
            }

            if created == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    ClosePseudoConsole(hpc);
                }
                return Err(err);
            }

            let attached_job = if let Some(job) = job_handle {
                // SAFETY: assigning newly created suspended child process to our Job Object.
                let assigned = unsafe { AssignProcessToJobObject(job.0, pi.hProcess) };
                if assigned != 0 {
                    Some(job)
                } else {
                    None
                }
            } else {
                None
            };

            // Resume primary thread and close unused thread handle; keep process + job handles.
            unsafe {
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);
            }

            Ok(SpawnedPty {
                reader: Box::new(WinPipeReader {
                    handle: out_read_owned,
                }),
                writer: Box::new(WinPipeWriter {
                    handle: in_write_owned,
                }),
                control: Arc::new(WinConPtyControl {
                    hpc: Mutex::new(Some(hpc)),
                    process: OwnedHandle(pi.hProcess),
                    job: Mutex::new(attached_job),
                }),
            })
        }
    }

    fn create_kill_on_close_job() -> Option<OwnedHandle> {
        // SAFETY: creating an anonymous Job Object and configuring KILL_ON_JOB_CLOSE.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return None;
            }
            let owned = OwnedHandle(job);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                owned.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                return None;
            }
            Some(owned)
        }
    }
}

#[cfg(windows)]
pub use windows_conpty::WindowsConPtyDriver;
