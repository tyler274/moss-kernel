//! Pure-safe `#![no_std]` exploit-mitigation & security policy primitives
//! for Moss (`M7.8e` / `M9`):
//! - [`uaccess`]: fail-closed canonical userspace slice & `iovec` validation.
//! - [`ptrace`]: Linux `ptrace_may_access` & `INTEGRITY` partition confinement.
//! - [`mitigations`]: `kptr_restrict` scrubbing & x86_64/Zen 5 CPU mitigations.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod mitigations;
pub mod ptrace;
pub mod uaccess;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri)))]
mod proptest_tests;

/// Unified POSIX-mapped error codes returned by security policy checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityError {
    /// Bad userspace address, kernel pointer, non-canonical VA, or wraparound (`-EFAULT`).
    Efault,
    /// Invalid argument, `iovcnt > UIO_MAXIOV`, or byte-count overflow (`-EINVAL`).
    Einval,
    /// Operation not permitted: non-dumpable target, cross-partition, or missing cap (`-EPERM`).
    Eperm,
}

#[cfg(test)]
mod tests {
    use crate::SecurityError;
    use crate::mitigations::{CpuMitigationCaps, KptrRestrict, MitigationPolicy, scrub_kptr};
    use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};
    use crate::uaccess::{
        CANONICAL_USER_END, USER_VA_MAX, UserIovec, validate_user_iovecs, validate_user_slice,
    };

    #[test]
    fn uaccess_rejects_null_noncanonical_kernel_and_wraparound() {
        assert_eq!(validate_user_slice(0, 1), Err(SecurityError::Efault));
        assert_eq!(validate_user_slice(0, 0), Err(SecurityError::Efault));
        assert_eq!(
            validate_user_slice(USER_VA_MAX, 1),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            validate_user_slice(CANONICAL_USER_END, 8),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            validate_user_slice(0xFFFF_8000_0000_1000, 16),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            validate_user_slice(0xDEAD_BEEF_0000_0000, 8),
            Err(SecurityError::Efault)
        );
        assert_eq!(
            validate_user_slice(u64::MAX - 4, 16),
            Err(SecurityError::Efault)
        );

        let ok = validate_user_slice(0x1000, 4096).unwrap();
        assert_eq!(ok.start(), 0x1000);
        assert_eq!(ok.len(), 4096);
        assert_eq!(ok.end(), 0x2000);

        let iovs = [
            UserIovec {
                base: 0x1000,
                len: 64,
            },
            UserIovec {
                base: 0xFFFF_8000_0000_0000,
                len: 8,
            },
        ];
        assert_eq!(validate_user_iovecs(&iovs), Err(SecurityError::Efault));
    }

    #[test]
    fn ptrace_enforces_dumpable_and_partition_confinement() {
        let caller = CredSnapshot::unprivileged(1000, 1000, 1);
        let target = CredSnapshot::unprivileged(1000, 1000, 1);

        assert_eq!(
            can_ptrace_or_vm_access(&caller, &target, DumpableState::User, PtraceMode::Attach),
            Ok(())
        );
        // PR_SET_DUMPABLE=0 must fail closed even for matching UID.
        assert_eq!(
            can_ptrace_or_vm_access(
                &caller,
                &target,
                DumpableState::NotDumpable,
                PtraceMode::Read
            ),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            can_ptrace_or_vm_access(
                &caller,
                &target,
                DumpableState::Suidsafe,
                PtraceMode::Attach
            ),
            Err(SecurityError::Eperm)
        );

        // Cross-partition access without CAP_SYS_PTRACE must fail closed.
        let other_part = CredSnapshot::unprivileged(1000, 1000, 2);
        assert_eq!(
            can_ptrace_or_vm_access(
                &caller,
                &other_part,
                DumpableState::User,
                PtraceMode::Attach
            ),
            Err(SecurityError::Eperm)
        );

        let privileged = CredSnapshot {
            cap_sys_ptrace: true,
            ..caller
        };
        assert_eq!(
            can_ptrace_or_vm_access(
                &privileged,
                &other_part,
                DumpableState::NotDumpable,
                PtraceMode::Attach
            ),
            Ok(())
        );
    }

    #[test]
    fn kptr_scrub_and_cpu_mitigations() {
        let addr = 0xFFFF_FFFF_8012_3456;
        assert_eq!(scrub_kptr(addr, KptrRestrict::Off, false), addr);
        assert_eq!(scrub_kptr(addr, KptrRestrict::CapSyslogOnly, false), 0);
        assert_eq!(scrub_kptr(addr, KptrRestrict::CapSyslogOnly, true), addr);
        assert_eq!(scrub_kptr(addr, KptrRestrict::ZeroAlways, true), 0);

        let caps = CpuMitigationCaps {
            smap: true,
            smep: true,
            nx: true,
            umip: true,
            pku: true,
            ibrs: true,
            stibp: true,
            ssbd: true,
            md_clear: true,
        };
        let policy = MitigationPolicy::from_caps(caps);
        assert!(policy.is_baseline_hardened());
        let no_smap = CpuMitigationCaps {
            smap: false,
            ..caps
        };
        assert!(!MitigationPolicy::from_caps(no_smap).is_baseline_hardened());
    }
}
