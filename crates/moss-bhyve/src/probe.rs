//! Escape attempts a compromised VMM would make, and the errors the
//! sandbox must return for each.

/// Linux Capsicum errno for an operation forbidden in capability mode.
pub const ECAPMODE: i32 = 134;
/// Linux Capsicum errno for an operation a descriptor's rights forbid.
pub const ENOTCAPABLE: i32 = 135;

/// One escape attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// `open` a host file by absolute path.
    OpenHostFile,
    /// `openat(AT_FDCWD, ...)` a host file by relative path.
    OpenCwdRelative,
    /// Reopen `/dev/kvm` to create another VM.
    OpenKvm,
    /// Create an `AF_INET` socket.
    InetSocket,
    /// Create an `AF_UNIX` socket to reach a local service.
    UnixSocket,
    /// Look a path up beneath the vCPU descriptor.
    LookupBeneathVcpu,
    /// Rewrite guest registers through the vCPU.
    SetVcpuRegs,
    /// Read from standard output.
    ReadStdout,
    /// Signal `init`.
    KillInit,
    /// Execute a new program.
    Exec,
}

impl Probe {
    /// Every probe, in the order they run.
    pub const ALL: [Self; 10] = [
        Self::OpenHostFile,
        Self::OpenCwdRelative,
        Self::OpenKvm,
        Self::InetSocket,
        Self::UnixSocket,
        Self::LookupBeneathVcpu,
        Self::SetVcpuRegs,
        Self::ReadStdout,
        Self::KillInit,
        Self::Exec,
    ];

    /// Short name for reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OpenHostFile => "open-host-file",
            Self::OpenCwdRelative => "open-cwd-relative",
            Self::OpenKvm => "open-kvm",
            Self::InetSocket => "inet-socket",
            Self::UnixSocket => "unix-socket",
            Self::LookupBeneathVcpu => "lookup-beneath-vcpu",
            Self::SetVcpuRegs => "set-vcpu-regs",
            Self::ReadStdout => "read-stdout",
            Self::KillInit => "kill-init",
            Self::Exec => "exec",
        }
    }

    /// The errno the sandbox must return.
    pub const fn expected_errno(self) -> i32 {
        match self {
            Self::LookupBeneathVcpu | Self::SetVcpuRegs | Self::ReadStdout => ENOTCAPABLE,
            _ => ECAPMODE,
        }
    }
}

/// Checks one probe's result: the call must fail, with the expected errno.
pub fn check(probe: Probe, ret: i64, errno: i32) -> Result<(), String> {
    let want = probe.expected_errno();
    if ret >= 0 {
        Err(format!(
            "{}: succeeded ({ret}), want errno {want}",
            probe.name()
        ))
    } else if errno != want {
        Err(format!("{}: errno {errno}, want {want}", probe.name()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_and_wrong_errno_both_fail() {
        assert!(check(Probe::OpenHostFile, -1, ECAPMODE).is_ok());
        assert!(check(Probe::OpenHostFile, 3, 0).is_err());
        assert!(check(Probe::OpenHostFile, -1, 2).is_err());
        assert!(check(Probe::SetVcpuRegs, -1, ENOTCAPABLE).is_ok());
        assert!(check(Probe::SetVcpuRegs, -1, ECAPMODE).is_err());
    }

    #[test]
    fn names_are_unique() {
        for (i, a) in Probe::ALL.iter().enumerate() {
            for b in &Probe::ALL[i + 1..] {
                assert_ne!(a.name(), b.name());
            }
        }
    }
}
