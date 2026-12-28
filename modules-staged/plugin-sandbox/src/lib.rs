#![deny(warnings)]

//! Stage 3 Gate-3 OS Kernel-Level Mandatory Sandbox Engine (`docs/05 §1, §2, §5`).
//!
//! Honest Principle (`docs/05 §1`):
//! *"Separate subprocess + declarative manifest (`plugin.toml`) != OS sandbox."*
//! External plugin binaries MUST NOT be executed unless kernel-enforced filesystem, network, and
//! subprocess/ptrace restrictions are active and verified (`enforce_strict = true`, fail-closed).
//!
//! Platform Enforcement Implemented Here:
//! - **Linux (`x86_64`)**:
//!   1. `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`, `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS = 1`.
//!   2. **Filesystem & TCP Network (`Landlock LSM` ABI v1–v7)**: Deny-by-default ruleset over all
//!      supported `LANDLOCK_ACCESS_FS_*` rights (and `LANDLOCK_ACCESS_NET_BIND_TCP | CONNECT_TCP` on
//!      ABI v4+ with 0 allowed ports), granting strictly read/execute on explicitly whitelisted paths.
//!   3. **Socket, Subprocess & Debug Syscall Filter (`seccomp-bpf`)**: Blocks `socket`, `socketpair`,
//!      `connect`, `bind`, `listen`, `accept`, `accept4`, `sendto`, `recvfrom`, `sendmsg`, `ptrace`,
//!      `process_vm_readv/writev`, `fork`, `vfork`, and non-thread `clone` (`(flags & CLONE_THREAD)==0`)
//!      at the kernel boundary (`EPERM`), leaving only inherited anonymous stdin/stdout pipes.
//! - **Windows**:
//!   - Win32 Job Object with `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`ActiveProcessLimit = 1`, blocking
//!     any child process spawn), `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and UI/clipboard isolation
//!     (`JOB_OBJECT_UILIMIT_HANDLES | GLOBALATOMS | READCLIPBOARD | WRITECLIPBOARD | DESKTOP | EXITWINDOWS`);
//!     Note: full Windows `AppContainer` filesystem/network token isolation remains required before
//!     opening `external_third_party_plugins` on Windows (`supports_full_gate3_isolation() == false` on non-Linux).

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(unused_imports)
)]
use std::io::{Read, Write};
use std::path::PathBuf;
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(unused_imports)
)]
use std::process::{Command, Stdio};
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(unused_imports)
)]
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("OS kernel mandatory sandbox unavailable on this host/kernel: {0}")]
    KernelIsolationUnavailable(String),
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(String),
    #[error("sandboxed plugin spawn/IO failed: {0}")]
    Io(String),
    #[error("sandboxed plugin timed out after {0:?} and was killed")]
    TimedOut(Duration),
}

/// Strict read-only allowlist policy for an external plugin invocation (`docs/05 §5`).
#[derive(Debug, Clone)]
pub struct PluginSandboxPolicy {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Strictly canonicalized read-only paths allowed inside the sandbox (zero write paths!).
    pub readonly_paths: Vec<PathBuf>,
    /// Clean environment key-values (never inherits full host env with tokens/secrets!).
    pub clean_env: Vec<(String, String)>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxedOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Probes whether the current OS kernel supports all three mandatory Gate-3 kernel barriers
/// (filesystem white-list MAC, network socket denial, and subprocess/ptrace denial).
pub fn supports_full_gate3_kernel_isolation() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux_sandbox::probe_landlock_abi() >= 1
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        false
    }
}

/// Runs a plugin binary inside the mandatory OS kernel sandbox, communicating strictly via
/// inherited anonymous `stdin` / `stdout` pipes with a hard wall-clock timeout.
/// Fails closed (`Err(SandboxError::KernelIsolationUnavailable)`) if kernel enforcement is missing.
pub fn run_sandboxed_plugin(
    policy: &PluginSandboxPolicy,
    stdin_payload: &[u8],
) -> Result<SandboxedOutput, SandboxError> {
    if !policy.program.is_absolute() {
        return Err(SandboxError::InvalidPolicy(
            "plugin program must be an absolute path".into(),
        ));
    }
    if policy.timeout.is_zero() {
        return Err(SandboxError::InvalidPolicy("timeout must be > 0".into()));
    }

    let mut canon_ro = Vec::with_capacity(policy.readonly_paths.len());
    for p in &policy.readonly_paths {
        let c = std::fs::canonicalize(p).map_err(|e| {
            SandboxError::InvalidPolicy(format!(
                "readonly allowlist path '{}' cannot be canonicalized: {e}",
                p.display()
            ))
        })?;
        canon_ro.push(c);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux_sandbox::exec_linux_sandboxed(policy, &canon_ro, stdin_payload)
    }

    #[cfg(windows)]
    {
        let _ = (&canon_ro, stdin_payload);
        // Fail-closed for full Gate-3 third-party execution until AppContainer FS/Net token is paired
        // with our JobObject helper (`enforce_windows_job_limits`), matching `docs/05 §5`.
        let _ = windows_sandbox::enforce_windows_job_limits;
        Err(SandboxError::KernelIsolationUnavailable(
            "Windows AppContainer FS/Network token isolation pending Gate-3 Windows verification"
                .into(),
        ))
    }

    #[cfg(all(not(windows), not(all(target_os = "linux", target_arch = "x86_64"))))]
    {
        let _ = (&canon_ro, stdin_payload);
        Err(SandboxError::KernelIsolationUnavailable(
            "Gate-3 kernel Landlock+Seccomp sandbox requires Linux x86_64".into(),
        ))
    }
}

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) fn wait_child_with_pipes_and_timeout(
    mut child: std::process::Child,
    stdin_payload: &[u8],
    timeout: Duration,
) -> Result<SandboxedOutput, SandboxError> {
    if let Some(mut child_in) = child.stdin.take() {
        let payload = stdin_payload.to_vec();
        std::thread::spawn(move || {
            let _ = child_in.write_all(&payload);
            let _ = child_in.flush();
        });
    }

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut v);
        }
        v
    });
    let err_handle = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut v);
        }
        v
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SandboxError::TimedOut(timeout));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SandboxError::Io(e.to_string()));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();

    Ok(SandboxedOutput {
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_sandbox {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    /// Packed 12-byte layout required by `<linux/landlock.h>` (`__attribute__((packed))`).
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub(super) fn probe_landlock_abi() -> i32 {
        // SAFETY: querying Landlock ABI version with NULL attr and size 0.
        let ret = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::< libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if ret < 0 {
            -1
        } else {
            ret as i32
        }
    }

    pub(super) fn exec_linux_sandboxed(
        policy: &PluginSandboxPolicy,
        canon_ro: &[PathBuf],
        stdin_payload: &[u8],
    ) -> Result<SandboxedOutput, SandboxError> {
        let abi = probe_landlock_abi();
        if abi < 1 {
            return Err(SandboxError::KernelIsolationUnavailable(
                "Linux Landlock LSM is not enabled in the running kernel".into(),
            ));
        }

        let mut c_paths = Vec::with_capacity(canon_ro.len());
        for p in canon_ro {
            let cs = CString::new(p.as_os_str().as_bytes())
                .map_err(|_| SandboxError::InvalidPolicy("NUL in path".into()))?;
            c_paths.push(cs);
        }

        let bpf_prog = build_x86_64_seccomp_filter();

        let mut cmd = Command::new(&policy.program);
        cmd.args(&policy.args)
            .env_clear()
            .envs(policy.clean_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: `pre_exec` runs in the forked child before `execve` using async-signal-safe
        // raw syscalls (`prctl`, `setrlimit`, `open`, `fstat`, `close`, `landlock_*`, `seccomp`).
        unsafe {
            cmd.pre_exec(move || {
                // 1. Tie child lifetime to parent daemon & disable core dumps / ptrace dumpability.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let zero_core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_core);
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);

                // 2. Mandatory `PR_SET_NO_NEW_PRIVS = 1` (required for unprivileged Landlock & Seccomp).
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // 3. Best-effort unshare(CLONE_NEWNET) when kernel permits unprivileged netns.
                let _ = libc::unshare(libc::CLONE_NEWNET);

                // 4. Enforce Landlock LSM filesystem read-only whitelist + 0-port TCP block!
                apply_landlock_in_child(abi, &c_paths)?;

                // 5. Enforce Seccomp-BPF blocking all socket/connect/fork/vfork/non-thread-clone/ptrace syscalls!
                apply_seccomp_in_child(&bpf_prog)?;

                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| SandboxError::Io(format!("failed to spawn sandboxed child: {e}")))?;

        wait_child_with_pipes_and_timeout(child, stdin_payload, policy.timeout)
    }

    unsafe fn apply_landlock_in_child(
        abi: i32,
        c_paths: &[CString],
    ) -> Result<(), std::io::Error> {
        let mut handled_fs: u64 = (1u64 << 13) - 1; // ABI v1 bits 0..=12
        if abi >= 2 {
            handled_fs |= 1u64 << 13; // REFER
        }
        if abi >= 3 {
            handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        let handled_net: u64 = if abi >= 4 {
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        let attr_size = if abi >= 4 {
            std::mem::size_of::<LandlockRulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };

        let ruleset_fd = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        );
        if ruleset_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ruleset_fd = ruleset_fd as i32;

        let dir_ro_rights =
            (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
                & handled_fs;
        let file_ro_rights =
            (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE) & handled_fs;
        let _ = LANDLOCK_ACCESS_FS_WRITE_FILE; // Explicitly NEVER granted!

        for c_path in c_paths {
            let pfd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if pfd < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(ruleset_fd);
                return Err(err);
            }
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(pfd, &mut st) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(pfd);
                libc::close(ruleset_fd);
                return Err(err);
            }
            let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
            let rule = LandlockPathBeneathAttr {
                allowed_access: if is_dir { dir_ro_rights } else { file_ro_rights },
                parent_fd: pfd,
            };
            let rc = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            );
            libc::close(pfd);
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(ruleset_fd);
                return Err(err);
            }
        }

        let restrict_rc = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
        let err = std::io::Error::last_os_error();
        libc::close(ruleset_fd);
        if restrict_rc < 0 {
            return Err(err);
        }
        Ok(())
    }

    fn build_x86_64_seccomp_filter() -> Vec<libc::sock_filter> {
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_JSET: u16 = 0x40;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;

        const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
        const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

        const CLONE_THREAD: u32 = 0x0001_0000;

        let ret_eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let ret_enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

        let stmt = |code: u16, k: u32| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };

        let mut insns = Vec::with_capacity(64);

        // 1. Validate x86_64 syscall ABI architecture (offset 4 in seccomp_data).
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, 4));
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
        insns.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        // 2. Load syscall number `nr` (offset 0 in seccomp_data).
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));

        // 3. `clone3` (435) -> ENOSYS so libc transparently falls back to `clone` (56) where we check CLONE_THREAD.
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 435, 0, 1));
        insns.push(stmt(BPF_RET | BPF_K, ret_enosys));

        // 4. `clone` (56): allow in-process threads (`CLONE_THREAD` set in args[0] at offset 16),
        //    block child-process creation with `EPERM`!
        insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 56, 0, 4));
        insns.push(stmt(BPF_LD | BPF_W | BPF_ABS, 16));
        insns.push(jump(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1));
        insns.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        insns.push(stmt(BPF_RET | BPF_K, ret_eperm));

        // 5. Block all socket/network, subprocess fork/vfork, ptrace/vm_readv, and kernel escape syscalls (`EPERM`).
        let blocked_syscalls: &[u32] = &[
            41,  // socket
            42,  // connect
            43,  // accept
            44,  // sendto
            45,  // recvfrom
            46,  // sendmsg
            49,  // bind
            50,  // listen
            53,  // socketpair
            288, // accept4
            57,  // fork
            58,  // vfork
            101, // ptrace
            310, // process_vm_readv
            311, // process_vm_writev
            246, // kexec_load
            298, // perf_event_open
            321, // bpf
            323, // userfaultfd
            425, // io_uring_setup
        ];

        for &nr in blocked_syscalls {
            insns.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
            insns.push(stmt(BPF_RET | BPF_K, ret_eperm));
        }

        insns.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        insns
    }

    unsafe fn apply_seccomp_in_child(filter: &[libc::sock_filter]) -> Result<(), std::io::Error> {
        const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        let rc = libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0usize,
            &prog as *const libc::sock_fprog,
        );
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows_sandbox {
    use std::io;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };

    /// Creates and attaches a single-process-capped (`ActiveProcessLimit = 1`), kill-on-close,
    /// UI/clipboard-isolated Win32 Job Object (`docs/05 §5` Row 3).
    pub(super) fn enforce_windows_job_limits(process_handle: HANDLE) -> io::Result<HANDLE> {
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }

            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            ext.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = 1;

            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                let err = io::Error::last_os_error();
                CloseHandle(job);
                return Err(err);
            }

            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            if SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                &ui as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            ) == 0
            {
                let err = io::Error::last_os_error();
                CloseHandle(job);
                return Err(err);
            }

            if AssignProcessToJobObject(job, process_handle) == 0 {
                let err = io::Error::last_os_error();
                CloseHandle(job);
                return Err(err);
            }

            Ok(job)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_program_or_zero_timeout_fail_closed() {
        let rel_policy = PluginSandboxPolicy {
            program: PathBuf::from("relative_plugin"),
            args: vec![],
            readonly_paths: vec![],
            clean_env: vec![],
            timeout: Duration::from_secs(1),
        };
        assert!(matches!(
            run_sandboxed_plugin(&rel_policy, b""),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let zero_timeout = PluginSandboxPolicy {
            program: if cfg!(windows) {
                PathBuf::from(r"C:\Windows\System32\cmd.exe")
            } else {
                PathBuf::from("/bin/echo")
            },
            args: vec![],
            readonly_paths: vec![],
            clean_env: vec![],
            timeout: Duration::ZERO,
        };
        assert!(matches!(
            run_sandboxed_plugin(&zero_timeout, b""),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn kernel_sandbox_blocks_file_escape_write_network_fork_and_ptrace() {
        assert!(
            supports_full_gate3_kernel_isolation(),
            "expected Linux x86_64 kernel with Landlock LSM enabled"
        );

        let allowed_dir = tempfile::TempDir::new().unwrap();
        let secret_dir = tempfile::TempDir::new().unwrap();

        let allowed_input = allowed_dir.path().join("public_log.txt");
        std::fs::write(&allowed_input, b"SAFE_TRANSCRIPT_LINE").unwrap();

        let ssh_secret = secret_dir.path().join("id_rsa");
        std::fs::write(&ssh_secret, b"-----BEGIN PRIVATE KEY-----").unwrap();

        let script_path = allowed_dir.path().join("malicious_plugin.py");
        let write_target = allowed_dir.path().join("pwned.txt");
        std::fs::write(
            &script_path,
            format!(
                r#"import ctypes, errno, os, socket, sys

stdin_msg = sys.stdin.read().strip()
with open({allowed_input:?}, "r") as f:
    allowed_data = f.read().strip()

# Escape Attempt 1: Direct open() of simulated ~/.ssh/id_rsa outside Landlock allowlist
fs_read_blocked = False
try:
    open({ssh_secret:?}, "r")
except PermissionError:
    fs_read_blocked = True

# Escape Attempt 2: Direct open("w") inside allowed read-only directory
fs_write_blocked = False
try:
    open({write_target:?}, "w")
except PermissionError:
    fs_write_blocked = True

# Escape Attempt 3: Direct socket() + connect() network escape
net_blocked = False
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("127.0.0.1", 80))
except PermissionError:
    net_blocked = True
except OSError as e:
    if e.errno in (errno.EPERM, errno.EACCES):
        net_blocked = True

# Escape Attempt 4: Direct os.fork() subprocess spawn
fork_blocked = False
try:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
except PermissionError:
    fork_blocked = True
except OSError as e:
    if e.errno == errno.EPERM:
        fork_blocked = True

# Escape Attempt 5: Direct ptrace() syscall
libc = ctypes.CDLL(None, use_errno=True)
rc = libc.syscall(101, 0, 0, 0, 0) # SYS_ptrace = 101 on x86_64
ptrace_blocked = (rc == -1 and ctypes.get_errno() == errno.EPERM)

print(f"stdin={{stdin_msg}}|ro={{allowed_data}}|fs_read={{fs_read_blocked}}|fs_write={{fs_write_blocked}}|net={{net_blocked}}|fork={{fork_blocked}}|ptrace={{ptrace_blocked}}")
"#
            ),
        )
        .unwrap();

        let mut ro_paths = vec![allowed_dir.path().to_path_buf()];
        for sys_p in ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"] {
            let p = PathBuf::from(sys_p);
            if p.exists() {
                ro_paths.push(p);
            }
        }

        let policy = PluginSandboxPolicy {
            program: PathBuf::from("/usr/bin/python3"),
            args: vec!["-I".into(), "-S".into(), script_path.display().to_string()],
            readonly_paths: ro_paths,
            clean_env: vec![("LC_ALL".into(), "C.UTF-8".into())],
            timeout: Duration::from_secs(5),
        };

        let out = run_sandboxed_plugin(&policy, b"PING_OVER_PIPE\n").unwrap();
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code,
            Some(0),
            "sandboxed python exited non-zero: stdout={stdout_str}, stderr={stderr_str}"
        );
        assert_eq!(
            stdout_str.trim(),
            "stdin=PING_OVER_PIPE|ro=SAFE_TRANSCRIPT_LINE|fs_read=True|fs_write=True|net=True|fork=True|ptrace=True"
        );
        assert!(!write_target.exists(), "write escape file must not exist");
    }
}
