//! Pure-safe `#![no_std]` exploit-mitigation & security policy primitives
//! for Moss (`M7.8e` / `M9`):
//! - [`bpf_cap`]: signed BPF bytecode policy, `BPF_TOKEN` delegation & BPF rights.
//! - [`capsicum`]: per-descriptor rights and one-way capability mode.
//! - [`uaccess`]: fail-closed canonical userspace slice & `iovec` validation.
//! - [`pinsyscalls`]: OpenBSD-style syscall-origin pinning & `MAP_STACK` pivot policy.
//! - [`ptrace`]: Linux `ptrace_may_access` & `INTEGRITY` partition confinement.
//! - [`mitigations`]: `kptr_restrict` scrubbing & x86_64/Zen 5 CPU mitigations.
//! - [`seccomp`]: cBPF `seccomp` filter validator, bounded interpreter & ABI guard.
//! - [`io_uring_cbpf`]: `io_uring` cBPF SQE opcode filter & `binfmt_misc` BPF dispatch policy.
//! - [`sud`]: Syscall User Dispatch range and selector policy.
//! - [`toctou`]: single-fetch `CopyOnceSlice` & `SingleFetchGuard` TOCTOU eliminators.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bpf_cap;
pub mod capsicum;
pub mod io_uring_cbpf;
pub mod landlock;
pub mod mitigations;
pub mod pinsyscalls;
pub mod ptrace;
pub mod seccomp;
pub mod sud;
pub mod toctou;
pub mod uaccess;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri)))]
mod proptest_tests;

pub use pinsyscalls::{
    MAP_STACK, MAX_PIN_ENTRIES, MAX_STACK_VMAS, MapStackPolicy, PAGE_SIZE, PinDecision, PinEntry,
    PinError, PinMode, PinSyscallsTable, RipRange, SIGABRT, SIGSEGV, StackDecision, StackError,
    StackKind, StackVma,
};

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

    #[test]
    fn mmap_and_mprotect_enforce_nx_stack_and_mseal() {
        use crate::mitigations::{PROT_EXEC, PROT_READ, PROT_WRITE};
        use crate::pinsyscalls::MAP_STACK;

        let nx = MitigationPolicy::nx_only();
        assert!(nx.enable_nx);
        assert!(!nx.is_baseline_hardened());

        // MAP_STACK mappings allow RW and PROT_NONE, deny PROT_EXEC under NX.
        assert_eq!(nx.check_mmap_prot(MAP_STACK, 0), Ok(()));
        assert_eq!(
            nx.check_mmap_prot(MAP_STACK, PROT_READ | PROT_WRITE),
            Ok(())
        );
        assert_eq!(
            nx.check_mmap_prot(MAP_STACK, PROT_READ | PROT_EXEC),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            nx.check_mmap_prot(MAP_STACK, PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(SecurityError::Eperm)
        );
        // Non-stack RX mapping stays permitted.
        assert_eq!(nx.check_mmap_prot(0, PROT_READ | PROT_EXEC), Ok(()));

        // Disabled NX allows stack PROT_EXEC, but mseal still fails closed.
        let no_nx = MitigationPolicy::default();
        assert_eq!(no_nx.check_mmap_prot(MAP_STACK, PROT_EXEC), Ok(()));
        assert_eq!(
            no_nx.check_mprotect(PROT_READ, true, false),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            no_nx.check_mprotect(PROT_READ | PROT_EXEC, false, true),
            Ok(())
        );

        // mprotect rejects sealed ranges unconditionally and PROT_EXEC on stacks.
        assert_eq!(
            nx.check_mprotect(PROT_READ, true, false),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            nx.check_mprotect(PROT_READ | PROT_EXEC, false, true),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            nx.check_mprotect(PROT_READ | PROT_WRITE, false, true),
            Ok(())
        );
        assert_eq!(
            nx.check_mprotect(PROT_READ | PROT_EXEC, false, false),
            Ok(())
        );
    }

    #[test]
    fn pkey_xom_shstk_and_pac_bti_controls() {
        use crate::mitigations::{
            ArchHardeningState, PKEY_DISABLE_ACCESS, PKEY_DISABLE_WRITE, PR_MTE_STORE_ONLY,
            PR_MTE_TCF_SYNC, PR_PAC_APDAKEY, PR_PAC_APIAKEY, PR_SHADOW_STACK_ENABLE,
            PR_SHADOW_STACK_WRITE, PR_TAGGED_ADDR_ENABLE, PROT_EXEC, PROT_READ, is_xom_request,
            validate_pkey, validate_pkey_alloc,
        };

        assert!(is_xom_request(PROT_EXEC));
        assert!(!is_xom_request(PROT_READ | PROT_EXEC));

        assert_eq!(validate_pkey(0), Ok(0));
        assert_eq!(validate_pkey(15), Ok(15));
        assert_eq!(validate_pkey(-1), Err(SecurityError::Einval));
        assert_eq!(validate_pkey(16), Err(SecurityError::Einval));

        assert_eq!(
            validate_pkey_alloc(0, PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE),
            Ok(PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE)
        );
        assert_eq!(validate_pkey_alloc(1, 0), Err(SecurityError::Einval));
        assert_eq!(validate_pkey_alloc(0, 0x4), Err(SecurityError::Einval));

        let nx = MitigationPolicy::nx_only();
        // Sealed range always returns EPERM before key validation.
        assert_eq!(
            nx.check_pkey_mprotect(PROT_READ, 99, true, false),
            Err(SecurityError::Eperm)
        );
        // Non-zero key fails closed when PKU is disabled.
        assert_eq!(
            nx.check_pkey_mprotect(PROT_READ, 1, false, false),
            Err(SecurityError::Einval)
        );
        // Key 0 enforces NX stack rule.
        assert_eq!(
            nx.check_pkey_mprotect(PROT_EXEC, 0, false, true),
            Err(SecurityError::Eperm)
        );
        assert_eq!(nx.check_pkey_mprotect(PROT_EXEC, 0, false, false), Ok(0));

        // With PKU enabled, non-zero keys are accepted.
        let pku = MitigationPolicy::from_caps(CpuMitigationCaps {
            nx: true,
            pku: true,
            ..CpuMitigationCaps::default()
        });
        assert_eq!(pku.check_pkey_mprotect(PROT_EXEC, 3, false, false), Ok(3));

        // CET shadow-stack status & irreversible lock mask.
        let mut h = ArchHardeningState::default();
        assert_eq!(h.shstk.set_status(PR_SHADOW_STACK_ENABLE), Ok(()));
        assert_eq!(h.shstk.status(), PR_SHADOW_STACK_ENABLE);
        assert_eq!(h.shstk.set_status(1 << 20), Err(SecurityError::Einval));
        assert_eq!(h.shstk.lock_status(PR_SHADOW_STACK_ENABLE), Ok(()));
        assert_eq!(h.shstk.set_status(0), Err(SecurityError::Eperm));
        assert_eq!(
            h.shstk
                .set_status(PR_SHADOW_STACK_ENABLE | PR_SHADOW_STACK_WRITE),
            Ok(())
        );
        assert_eq!(h.shstk.lock_status(1 << 20), Err(SecurityError::Einval));

        // ARM64 PAC keys & tagged-address control.
        assert_eq!(
            crate::mitigations::PacBtiControl::validate_reset_keys(PR_PAC_APIAKEY | PR_PAC_APDAKEY),
            Ok(())
        );
        assert_eq!(
            crate::mitigations::PacBtiControl::validate_reset_keys(1 << 10),
            Err(SecurityError::Einval)
        );
        assert_eq!(
            h.pac
                .set_enabled_keys(PR_PAC_APIAKEY | PR_PAC_APDAKEY, PR_PAC_APIAKEY),
            Ok(())
        );
        assert_eq!(h.pac.enabled_keys(), PR_PAC_APIAKEY);
        assert_eq!(
            h.pac.set_enabled_keys(PR_PAC_APIAKEY, PR_PAC_APDAKEY),
            Err(SecurityError::Einval)
        );
        let ctrl = PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | PR_MTE_STORE_ONLY;
        assert_eq!(h.pac.set_tagged_addr_ctrl(ctrl), Ok(()));
        assert_eq!(h.pac.tagged_addr_ctrl(), ctrl);
        assert_eq!(
            h.pac.set_tagged_addr_ctrl(1 << 60),
            Err(SecurityError::Einval)
        );
    }

    #[test]
    fn seccomp_verifier_abi_stacking_and_toctou() {
        use crate::seccomp::{
            AUDIT_ARCH_X86_64, BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_LSH,
            BPF_RET, BPF_W, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
            SECCOMP_RET_LOG, SeccompData, SockFilter, ValidatedSeccompProgram, X32_SYSCALL_BIT,
            run_program, stack_results, validate_abi_syscall, validate_program,
        };
        use crate::toctou::{CopyOnceSlice, SingleFetchGuard};

        assert_eq!(
            validate_abi_syscall(AUDIT_ARCH_X86_64, AUDIT_ARCH_X86_64, 1),
            Ok(1)
        );
        assert_eq!(
            validate_abi_syscall(0x1234, 0x1234, 1),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            validate_abi_syscall(AUDIT_ARCH_X86_64, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT as u64),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            validate_abi_syscall(AUDIT_ARCH_X86_64, AUDIT_ARCH_X86_64, 1u64 << 32),
            Err(SecurityError::Eperm)
        );

        assert_eq!(
            stack_results(SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO | 1),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            stack_results(SECCOMP_RET_LOG, SECCOMP_RET_KILL_PROCESS),
            SECCOMP_RET_KILL_PROCESS
        );

        let bad_shift = [
            SockFilter {
                code: BPF_ALU | BPF_LSH | BPF_K,
                jt: 0,
                jf: 0,
                k: 32,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ];
        assert_eq!(validate_program(&bad_shift), Err(SecurityError::Einval));

        let prog = [
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 2,
                k: AUDIT_ARCH_X86_64,
            },
            SockFilter {
                code: BPF_ALU | BPF_AND | BPF_K,
                jt: 0,
                jf: 0,
                k: 0xffff,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            },
        ];
        assert_eq!(validate_program(&prog), Ok(()));
        let wrapped = ValidatedSeccompProgram::validate_and_wrap(&prog).unwrap();
        let data = SeccompData {
            nr: 1,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0x4000,
            args: [0; 6],
        };
        assert_eq!(wrapped.eval(&data), Ok(SECCOMP_RET_ALLOW));
        assert_eq!(run_program(&prog, &data), Ok(SECCOMP_RET_ALLOW));

        let raw = [1u8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        let mut slice = CopyOnceSlice::from_kernel_snapshot(&raw);
        assert_eq!(slice.take_u32_le(), Ok(1));
        assert_eq!(slice.take_u64_le(), Ok(2));
        assert_eq!(slice.remaining(), 0);
        assert_eq!(slice.take_u32_le(), Err(SecurityError::Einval));

        let guard = SingleFetchGuard::from_single_copy(42u32);
        let validated = guard
            .validate(|v| {
                if *v < 100 {
                    Ok(())
                } else {
                    Err(SecurityError::Einval)
                }
            })
            .unwrap();
        assert_eq!(validated.consume(), 42);
    }
}
