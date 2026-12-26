use mlca_protocol::PRIVILEGED_EXIT_CODE;
use thiserror::Error;
#[cfg(unix)]
use tracing::warn;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrivilegeError {
    #[error(
        "refusing to start mlca-daemon with elevated root/Administrator privileges (exit code {PRIVILEGED_EXIT_CODE})"
    )]
    PrivilegedExecution,
}

impl PrivilegeError {
    pub fn exit_code(&self) -> i32 {
        PRIVILEGED_EXIT_CODE
    }
}

/// Pure testable gate used by startup & automated privilege-rejection tests.
pub fn enforce_unprivileged_with(is_privileged: bool) -> Result<(), PrivilegeError> {
    if is_privileged {
        Err(PrivilegeError::PrivilegedExecution)
    } else {
        Ok(())
    }
}

/// Checks whether the current OS process is running as `root` (Unix) or an elevated
/// Administrator token (Windows) (`docs/02 §1.1`).
pub fn enforce_unprivileged_execution() -> Result<(), PrivilegeError> {
    enforce_unprivileged_with(is_current_process_privileged())
}

#[cfg(unix)]
pub fn is_current_process_privileged() -> bool {
    // SAFETY: `geteuid()` is always safe to call on Unix.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_current_process_privileged() -> bool {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, FreeSid, GetTokenInformation,
        TokenElevation, SECURITY_NT_AUTHORITY, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x0000_0020; // 32
    const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x0000_0220; // 544 -> S-1-5-32-544

    // 1. Check TokenElevation (UAC elevated token)
    let mut token: HANDLE = null_mut();
    // SAFETY: querying current process token with TOKEN_QUERY.
    let elevated = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 {
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        } else {
            // Fail closed if process token cannot be inspected!
            true
        }
    };
    if elevated {
        return true;
    }

    // 2. Check active Administrators group membership (`S-1-5-32-544`)
    let nt_authority = SECURITY_NT_AUTHORITY;
    let mut admin_sid = null_mut();
    // SAFETY: allocating built-in Administrators SID and checking current effective token.
    let is_admin = unsafe {
        if AllocateAndInitializeSid(
            &nt_authority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut admin_sid,
        ) != 0
        {
            let mut is_member: i32 = 0;
            let ok = CheckTokenMembership(null_mut(), admin_sid, &mut is_member);
            FreeSid(admin_sid);
            ok != 0 && is_member != 0
        } else {
            false
        }
    };

    is_admin
}

/// Applies MLCA daemon zero-trace process hardening (`docs/02 §5`):
/// - Unix: `setrlimit(RLIMIT_CORE, {0, 0})` to suppress core dumps.
/// - Linux: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` to disable core dumps & ptrace dumps.
pub fn harden_process_memory() {
    #[cfg(unix)]
    {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setting RLIMIT_CORE to zero for the current process.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } != 0 {
            warn!("failed to set RLIMIT_CORE = 0");
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: disabling PR_SET_DUMPABLE for the current process.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            warn!("failed to set PR_SET_DUMPABLE = 0");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_privileged_execution_with_exit_code_77() {
        let err = enforce_unprivileged_with(true).unwrap_err();
        assert_eq!(err.exit_code(), 77);
        assert!(enforce_unprivileged_with(false).is_ok());
    }
}
