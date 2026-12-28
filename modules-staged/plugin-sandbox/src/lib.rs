#![deny(warnings)]

//! Stage 3 Gate-3 OS Kernel-Level Mandatory Sandbox Engine & External Plugin Host (`docs/05 §1, §2, §5`).
//!
//! Honest Principle (`docs/05 §1`):
//! *"Separate subprocess + declarative manifest (`plugin.toml`) != OS sandbox."*
//! External plugin binaries MUST NOT be executed unless kernel-enforced filesystem, network, and
//! subprocess/ptrace restrictions are active and verified (fail-closed).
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
//! - **Windows (`x86_64` / `aarch64`)**:
//!   1. **Zero-Capability `AppContainer` (`CreateAppContainerProfile` + `SECURITY_CAPABILITIES`)**:
//!      Spawns child process inside a 0-capability AppContainer SID via
//!      `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (stripping all internet/private-network and
//!      user-profile filesystem capabilities at the Windows kernel token layer), paired with
//!      `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (strictly inheriting only anonymous stdin/stdout/stderr pipes).
//!   2. **Scoped Read-Only ACLs**: Temporarily grants strictly `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`
//!      to the AppContainer SID ONLY on explicitly whitelisted canonical read-only paths and revokes on Drop.
//!   3. **Win32 Job Object**: `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` (blocks child process spawning),
//!      `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and full UI/clipboard isolation.
//! - **macOS**:
//!   - `macos_sandbox` Seatbelt interface reserved and strictly fail-closed until verified on real macOS hardware.

pub mod host;
pub mod manifest;

pub use host::{
    audit_plugins_for_doctor, ExternalPluginHost, PluginHostError, PluginInvocationChunk,
    PLUGIN_VIEW_HTTP_CSP, PLUGIN_VIEW_META_CSP,
};
pub use manifest::{
    compute_file_sha256_hex, is_denylisted_secret_path, load_and_validate_manifest,
    verify_file_sha256, LoadedManifest, ManifestError, PluginManifest,
};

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
    #[cfg(windows)]
    {
        windows_sandbox::probe_windows_appcontainer_available()
    }
    #[cfg(target_os = "macos")]
    {
        macos_sandbox::supports_seatbelt_gate3()
    }
    #[cfg(all(
        not(windows),
        not(target_os = "macos"),
        not(all(target_os = "linux", target_arch = "x86_64"))
    ))]
    {
        false
    }
}

/// Human-readable status description of Gate-3 kernel sandbox readiness for `mlca doctor`.
pub fn describe_gate3_kernel_sandbox() -> (bool, String) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let abi = linux_sandbox::probe_landlock_abi();
        if abi >= 1 {
            (
                true,
                format!("Linux Landlock LSM (ABI v{abi}) + Seccomp-BPF kernel isolation ready"),
            )
        } else {
            (
                false,
                "Linux Landlock LSM unavailable in running kernel (fail-closed)".into(),
            )
        }
    }
    #[cfg(windows)]
    {
        if windows_sandbox::probe_windows_appcontainer_available() {
            (
                true,
                "Windows 0-capability AppContainer + Win32 JobObject (ACTIVE_PROCESS=1) kernel isolation ready".into(),
            )
        } else {
            (
                false,
                "Windows AppContainer profile or JobObject probe failed (fail-closed)".into(),
            )
        }
    }
    #[cfg(target_os = "macos")]
    {
        macos_sandbox::describe_seatbelt_gate3()
    }
    #[cfg(all(
        not(windows),
        not(target_os = "macos"),
        not(all(target_os = "linux", target_arch = "x86_64"))
    ))]
    {
        (
            false,
            "Gate-3 OS kernel isolation is not supported on this platform/architecture (fail-closed)".into(),
        )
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
        windows_sandbox::exec_windows_sandboxed(policy, &canon_ro, stdin_payload)
    }

    #[cfg(target_os = "macos")]
    {
        macos_sandbox::exec_macos_sandboxed(policy, &canon_ro, stdin_payload)
    }

    #[cfg(all(
        not(windows),
        not(target_os = "macos"),
        not(all(target_os = "linux", target_arch = "x86_64"))
    ))]
    {
        let _ = (&canon_ro, stdin_payload);
        Err(SandboxError::KernelIsolationUnavailable(
            "Gate-3 kernel sandbox is not supported on this host architecture".into(),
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
                std::ptr::null::<libc::c_void>(),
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

#[cfg(target_os = "macos")]
mod macos_sandbox {
    use super::*;

    /// macOS Seatbelt (`sandbox_init` / `sandbox-exec`) interface reservation.
    /// Fails closed until real macOS escape verification suite is executed on Apple hardware.
    pub(super) fn supports_seatbelt_gate3() -> bool {
        false
    }

    pub(super) fn describe_seatbelt_gate3() -> (bool, String) {
        (
            false,
            "macOS Seatbelt Gate-3 sandbox interface reserved (fail-closed pending macOS hardware escape verification)".into(),
        )
    }

    pub(super) fn exec_macos_sandboxed(
        _policy: &PluginSandboxPolicy,
        _canon_ro: &[PathBuf],
        _stdin_payload: &[u8],
    ) -> Result<SandboxedOutput, SandboxError> {
        Err(SandboxError::KernelIsolationUnavailable(
            "macOS Seatbelt Gate-3 sandbox is interface-reserved and fails closed".into(),
        ))
    }
}

#[cfg(windows)]
mod windows_sandbox {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::ffi::{c_void, OsStr};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
        GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::{
        FreeSid, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    };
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
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    const HRESULT_ERROR_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;

    struct OwnedSid(PSID);
    impl Drop for OwnedSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeSid(self.0);
                }
            }
        }
    }

    struct OwnedHandle(HANDLE);
    impl OwnedHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
        fn take(mut self) -> HANDLE {
            let h = self.0;
            self.0 = null_mut();
            h
        }
    }
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct SendHandle(HANDLE);
    impl SendHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }
    // SAFETY: Win32 anonymous pipe handles are kernel objects safe to transfer to a worker thread.
    unsafe impl Send for SendHandle {}
    impl Drop for SendHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII guard revoking temporary AppContainer read-only ACEs as soon as the sandbox run finishes.
    struct ScopedReadonlyAclGuard {
        sid: PSID,
        paths: Vec<Vec<u16>>,
    }

    impl ScopedReadonlyAclGuard {
        fn grant_all(sid: PSID, paths: &[PathBuf]) -> Result<Self, SandboxError> {
            let mut granted: Vec<Vec<u16>> = Vec::with_capacity(paths.len());
            for p in paths {
                let clean = strip_verbatim_prefix(p);
                let wide = to_wide_null(&clean);
                if let Err(err) = modify_path_dacl_for_sid(&wide, sid, GRANT_ACCESS) {
                    // Roll back any already-granted ACEs cleanly.
                    for prev in granted.into_iter().rev() {
                        let _ = modify_path_dacl_for_sid(&prev, sid, REVOKE_ACCESS);
                    }
                    return Err(SandboxError::Io(format!(
                        "failed to grant AppContainer read-only ACL on '{}': {err}",
                        p.display()
                    )));
                }
                granted.push(wide);
            }
            Ok(Self {
                sid,
                paths: granted,
            })
        }
    }

    impl Drop for ScopedReadonlyAclGuard {
        fn drop(&mut self) {
            for wide in self.paths.iter().rev() {
                let _ = modify_path_dacl_for_sid(wide, self.sid, REVOKE_ACCESS);
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn strip_verbatim_prefix(p: &Path) -> String {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            s.into_owned()
        }
    }

    fn acquire_appcontainer_sid(profile_name: &str) -> io::Result<OwnedSid> {
        let name_w = to_wide_null(profile_name);
        let disp_w = to_wide_null("MLCA Gate-3 Sandboxed Plugin");
        let desc_w = to_wide_null("Zero-capability AppContainer sandbox for MLCA external plugin");
        let mut sid: PSID = null_mut();
        // SAFETY: creating a 0-capability AppContainer profile (`pCapabilities = NULL`, `dwCapabilityCount = 0`).
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                disp_w.as_ptr(),
                desc_w.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == 0 && !sid.is_null() {
            return Ok(OwnedSid(sid));
        }
        if hr == HRESULT_ERROR_ALREADY_EXISTS {
            let hr2 = unsafe {
                DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid)
            };
            if hr2 == 0 && !sid.is_null() {
                return Ok(OwnedSid(sid));
            }
            return Err(io::Error::from_raw_os_error(hr2));
        }
        Err(io::Error::from_raw_os_error(hr))
    }

    /// Probes whether Windows AppContainer profile creation/derivation and JobObject creation work.
    pub(super) fn probe_windows_appcontainer_available() -> bool {
        let probe_name = "mlca.gate3.probe";
        let Ok(_sid) = acquire_appcontainer_sid(probe_name) else {
            return false;
        };
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return false;
        }
        unsafe {
            CloseHandle(job);
            let name_w = to_wide_null(probe_name);
            let _ = DeleteAppContainerProfile(name_w.as_ptr());
        }
        true
    }

    fn modify_path_dacl_for_sid(
        path_wide: &[u16],
        sid: PSID,
        access_mode: i32,
    ) -> io::Result<()> {
        let mut old_dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }

        // Strictly read/execute ONLY — NEVER FILE_GENERIC_WRITE or DELETE!
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            grfAccessMode: access_mode,
            grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid as *mut u16,
            },
        };

        let mut new_dacl: *mut ACL = null_mut();
        let rc2 = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
        if rc2 != 0 {
            if !sd.is_null() {
                unsafe {
                    LocalFree(sd);
                }
            }
            return Err(io::Error::from_raw_os_error(rc2 as i32));
        }

        let rc3 = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };
        unsafe {
            if !new_dacl.is_null() {
                LocalFree(new_dacl as *mut c_void);
            }
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        if rc3 != 0 {
            return Err(io::Error::from_raw_os_error(rc3 as i32));
        }
        Ok(())
    }

    fn create_pipe_pair(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let mut r: HANDLE = null_mut();
        let mut w: HANDLE = null_mut();
        if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let read_h = OwnedHandle(r);
        let write_h = OwnedHandle(w);
        // Mark the parent-side end non-inheritable so only exact child stdio ends cross into AppContainer.
        let parent_end = if child_reads {
            write_h.raw()
        } else {
            read_h.raw()
        };
        if unsafe { SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((read_h, write_h))
    }

    fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            return arg.to_owned();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.push_str(&"\\".repeat(backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    fn build_clean_unicode_env_block(clean_env: &[(String, String)]) -> Vec<u16> {
        let mut entries: Vec<(String, String)> = clean_env.to_vec();
        if !entries
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("SYSTEMROOT"))
        {
            if let Ok(sr) = std::env::var("SYSTEMROOT") {
                entries.push(("SYSTEMROOT".into(), sr));
            }
        }
        let mut block = Vec::new();
        for (k, v) in entries {
            block.extend(OsStr::new(&format!("{k}={v}")).encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    fn read_all_win_pipe(h: HANDLE) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let mut n: u32 = 0;
            let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut n, null_mut()) };
            if ok == 0 || n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        out
    }

    fn write_all_win_pipe(h: HANDLE, mut data: &[u8]) {
        while !data.is_empty() {
            let chunk = data.len().min(64 * 1024) as u32;
            let mut written: u32 = 0;
            let ok = unsafe { WriteFile(h, data.as_ptr(), chunk, &mut written, null_mut()) };
            if ok == 0 || written == 0 {
                break;
            }
            data = &data[written as usize..];
        }
    }

    pub(super) fn exec_windows_sandboxed(
        policy: &PluginSandboxPolicy,
        canon_ro: &[PathBuf],
        stdin_payload: &[u8],
    ) -> Result<SandboxedOutput, SandboxError> {
        let prog_canon = std::fs::canonicalize(&policy.program)
            .map_err(|e| SandboxError::InvalidPolicy(format!("program canonicalize failed: {e}")))?;

        let mut digest = Sha256::new();
        digest.update(prog_canon.to_string_lossy().as_bytes());
        let hash = digest.finalize();
        let hex_prefix: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
        let profile_name = format!("mlca.gate3.{hex_prefix}");

        let sid = acquire_appcontainer_sid(&profile_name).map_err(|e| {
            SandboxError::KernelIsolationUnavailable(format!(
                "AppContainer profile creation failed: {e}"
            ))
        })?;

        // Grant temporary read/execute ACLs ONLY on explicitly allowlisted paths + program binary.
        let mut acl_paths = canon_ro.to_vec();
        if !acl_paths.iter().any(|p| p == &prog_canon) {
            acl_paths.push(prog_canon.clone());
        }
        let _acl_guard = ScopedReadonlyAclGuard::grant_all(sid.0, &acl_paths)?;

        let (stdin_r, stdin_w) =
            create_pipe_pair(true).map_err(|e| SandboxError::Io(e.to_string()))?;
        let (stdout_r, stdout_w) =
            create_pipe_pair(false).map_err(|e| SandboxError::Io(e.to_string()))?;
        let (stderr_r, stderr_w) =
            create_pipe_pair(false).map_err(|e| SandboxError::Io(e.to_string()))?;

        let mut sec_caps = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let mut inherit_handles = [stdin_r.raw(), stdout_w.raw(), stderr_w.raw()];

        let mut attr_list_size: usize = 0;
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut attr_list_size);
        }
        if attr_list_size == 0 {
            return Err(SandboxError::Io(
                "InitializeProcThreadAttributeList size probe failed".into(),
            ));
        }
        let mut attr_buf = vec![0u8; attr_list_size];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if unsafe { InitializeProcThreadAttributeList(attr_list, 2, 0, &mut attr_list_size) } == 0 {
            return Err(SandboxError::Io(format!(
                "InitializeProcThreadAttributeList failed: {}",
                io::Error::last_os_error()
            )));
        }

        struct AttrListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
        impl Drop for AttrListGuard {
            fn drop(&mut self) {
                unsafe {
                    DeleteProcThreadAttributeList(self.0);
                }
            }
        }
        let _attr_guard = AttrListGuard(attr_list);

        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                &mut sec_caps as *mut SECURITY_CAPABILITIES as *const c_void,
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(SandboxError::KernelIsolationUnavailable(format!(
                "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
                io::Error::last_os_error()
            )));
        }

        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherit_handles.as_mut_ptr() as *const c_void,
                std::mem::size_of_val(&inherit_handles),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(SandboxError::Io(format!(
                "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
                io::Error::last_os_error()
            )));
        }

        let prog_clean = strip_verbatim_prefix(&prog_canon);
        let mut cmdline_parts = vec![quote_windows_arg(&prog_clean)];
        for a in &policy.args {
            cmdline_parts.push(quote_windows_arg(a));
        }
        let mut cmdline_w = to_wide_null(&cmdline_parts.join(" "));
        let app_w = to_wide_null(&prog_clean);
        let env_block = build_clean_unicode_env_block(&policy.clean_env);

        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_r.raw();
        si.StartupInfo.hStdOutput = stdout_w.raw();
        si.StartupInfo.hStdError = stderr_w.raw();
        si.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr() as *const c_void,
                null(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        if created == 0 {
            return Err(SandboxError::Io(format!(
                "CreateProcessW(AppContainer) failed: {}",
                io::Error::last_os_error()
            )));
        }

        let proc_h = OwnedHandle(pi.hProcess);
        let thread_h = OwnedHandle(pi.hThread);
        // Close child-side pipe ends in parent immediately so EOF propagates cleanly.
        drop(stdin_r);
        drop(stdout_w);
        drop(stderr_w);

        // Attach single-process-capped (`ACTIVE_PROCESS=1`), kill-on-close, UI-isolated JobObject BEFORE resuming!
        let job_h = match enforce_windows_job_limits(proc_h.raw()) {
            Ok(j) => OwnedHandle(j),
            Err(err) => {
                unsafe {
                    let _ = TerminateProcess(proc_h.raw(), 1);
                }
                return Err(SandboxError::KernelIsolationUnavailable(format!(
                    "JobObject assignment failed: {err}"
                )));
            }
        };

        if unsafe { ResumeThread(thread_h.raw()) } == u32::MAX {
            unsafe {
                let _ = TerminateProcess(proc_h.raw(), 1);
            }
            return Err(SandboxError::Io("ResumeThread failed".into()));
        }

        let in_h = SendHandle(stdin_w.take());
        let payload = stdin_payload.to_vec();
        let in_thread = std::thread::spawn(move || {
            write_all_win_pipe(in_h.raw(), &payload);
            drop(in_h);
        });

        let out_h = SendHandle(stdout_r.take());
        let out_thread = std::thread::spawn(move || {
            let h = out_h;
            read_all_win_pipe(h.raw())
        });

        let err_h = SendHandle(stderr_r.take());
        let err_thread = std::thread::spawn(move || {
            let h = err_h;
            read_all_win_pipe(h.raw())
        });

        let timeout_ms = policy.timeout.as_millis().min(u32::MAX as u128) as u32;
        let wait_rc = unsafe { WaitForSingleObject(proc_h.raw(), timeout_ms) };
        if wait_rc != WAIT_OBJECT_0 {
            unsafe {
                let _ = TerminateProcess(proc_h.raw(), 1);
            }
            drop(job_h);
            let _ = in_thread.join();
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(SandboxError::TimedOut(policy.timeout));
        }

        let mut exit_code: u32 = 1;
        unsafe {
            let _ = GetExitCodeProcess(proc_h.raw(), &mut exit_code);
        }
        drop(job_h);
        let _ = in_thread.join();
        let stdout = out_thread.join().unwrap_or_default();
        let stderr = err_thread.join().unwrap_or_default();

        Ok(SandboxedOutput {
            exit_code: Some(exit_code as i32),
            stdout,
            stderr,
        })
    }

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

    /// Real Windows AppContainer + JobObject escape verification suite (`docs/05 §5`).
    /// Cross-compiled via `cargo test --target x86_64-pc-windows-gnu --no-run` and executed on Windows hosts.
    #[cfg(windows)]
    #[test]
    fn windows_appcontainer_blocks_file_escape_write_network_and_child_spawn() {
        assert!(
            supports_full_gate3_kernel_isolation(),
            "expected Windows AppContainer + JobObject isolation to be available"
        );

        let allowed_dir = tempfile::TempDir::new().unwrap();
        let secret_dir = tempfile::TempDir::new().unwrap();
        let allowed_file = allowed_dir.path().join("public.txt");
        let secret_file = secret_dir.path().join("secret.key");
        let write_target = allowed_dir.path().join("pwned.txt");
        std::fs::write(&allowed_file, b"ALLOWED_WIN_CONTENT").unwrap();
        std::fs::write(&secret_file, b"TOP_SECRET_WIN_KEY").unwrap();

        let ps_path = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        if !ps_path.exists() {
            return;
        }
        let script = format!(
            concat!(
                "$ro = (Get-Content -Raw '{}').Trim(); ",
                "$fsReadBlocked = $false; try {{ Get-Content '{}' -ErrorAction Stop | Out-Null }} catch {{ $fsReadBlocked = $true }}; ",
                "$fsWriteBlocked = $false; try {{ Set-Content '{}' 'bad' -ErrorAction Stop }} catch {{ $fsWriteBlocked = $true }}; ",
                "$netBlocked = $false; try {{ $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 80) }} catch {{ $netBlocked = $true }}; ",
                "$spawnBlocked = $false; try {{ Start-Process 'cmd.exe' '/c echo hi' -Wait -ErrorAction Stop }} catch {{ $spawnBlocked = $true }}; ",
                "Write-Output \"ro=$ro|fs_read=$fsReadBlocked|fs_write=$fsWriteBlocked|net=$netBlocked|spawn=$spawnBlocked\""
            ),
            allowed_file.display(),
            secret_file.display(),
            write_target.display()
        );

        let policy = PluginSandboxPolicy {
            program: ps_path,
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                script,
            ],
            readonly_paths: vec![allowed_dir.path().to_path_buf()],
            clean_env: vec![],
            timeout: Duration::from_secs(10),
        };
        let out = run_sandboxed_plugin(&policy, b"").unwrap();
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout_str.trim(),
            "ro=ALLOWED_WIN_CONTENT|fs_read=True|fs_write=True|net=True|spawn=True"
        );
        assert!(!write_target.exists(), "write escape file must not exist");
    }
}
