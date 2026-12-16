//! Linux `seccomp(2)` classic BPF (`cBPF`) syscall filtering backed by
//! `libkernel_security::seccomp` (`#![forbid(unsafe_code)]`, Verus + Kani verified).

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use libkernel::{
    error::{KernelError, Result},
    memory::address::{TUA, UA},
    proc::caps::CapabilitiesFlags,
};
pub use libkernel_security::seccomp::{
    BPF_MAXINSNS, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF, SeccompData as LibSeccompData, SockFilter,
    ValidatedSeccompProgram, stack_results, validate_abi_syscall, validate_program,
};
use libkernel_security::toctou::SingleFetchGuard;

use crate::{
    memory::uaccess::{UserCopyable, copy_from_user, copy_from_user_slice},
    sched::syscall_ctx::ProcessCtx,
};

pub const SECCOMP_MODE_DISABLED: u8 = 0;
pub const SECCOMP_MODE_STRICT: u8 = 1;
pub const SECCOMP_MODE_FILTER: u8 = 2;

const SECCOMP_SET_MODE_STRICT: usize = 0;
const SECCOMP_SET_MODE_FILTER: usize = 1;
const SECCOMP_GET_ACTION_AVAIL: usize = 2;

const SECCOMP_FILTER_FLAG_TSYNC: usize = 1 << 0;
const SECCOMP_FILTER_FLAG_SPEC_ALLOW: usize = 1 << 2;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: usize = 1 << 3;

const MAX_INSNS_PER_PATH: usize = 32_768;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: u32 = libkernel_security::seccomp::AUDIT_ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: u32 = libkernel_security::seccomp::AUDIT_ARCH_AARCH64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFprog {
    pub len: u16,
    pub _pad: [u16; 3],
    pub filter: TUA<SockFilter>,
}

unsafe impl UserCopyable for SockFprog {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompVerdict {
    Allow,
    Errno(u32),
    Trap,
    KillThread,
    KillProcess,
}

#[derive(Clone, Copy)]
pub struct SeccompData {
    pub raw_nr: u64,
    pub arch: u32,
    pub ip: u64,
    pub args: [u64; 6],
}

fn is_strict_allowed_syscall(nr: i32) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        matches!(nr, 0 | 1 | 15 | 60 | 231)
    }
    #[cfg(target_arch = "aarch64")]
    {
        matches!(nr, 63 | 64 | 93 | 94 | 139)
    }
}

/// Evaluates any seccomp mode/filters active on the current task using
/// `libkernel_security::seccomp` (`validate_abi_syscall`, `ValidatedSeccompProgram`,
/// and monotone `stack_results`).
pub fn evaluate(ctx: &ProcessCtx, data: SeccompData) -> SeccompVerdict {
    let task = ctx.shared();
    let mode = task.seccomp_mode.load(Ordering::Acquire);
    if mode == SECCOMP_MODE_DISABLED {
        return SeccompVerdict::Allow;
    }

    // Reject x32 ABI confusion (`__X32_SYSCALL_BIT`), upper-32-bit nr aliasing, and
    // cross-architecture AUDIT_ARCH spoofing before executing any seccomp policy.
    let Ok(validated_nr) = validate_abi_syscall(EXPECTED_AUDIT_ARCH, data.arch, data.raw_nr) else {
        return SeccompVerdict::Errno(1);
    };

    match mode {
        SECCOMP_MODE_STRICT => {
            if is_strict_allowed_syscall(validated_nr as i32) {
                SeccompVerdict::Allow
            } else {
                SeccompVerdict::KillThread
            }
        }
        SECCOMP_MODE_FILTER => {
            let filters = task.seccomp_filters.lock_save_irq().clone();
            let sec_data = LibSeccompData {
                nr: validated_nr as i32,
                arch: data.arch,
                instruction_pointer: data.ip,
                args: data.args,
            };
            let mut winning = SECCOMP_RET_ALLOW;
            for filter in &filters {
                let res = ValidatedSeccompProgram::validate_and_wrap(filter)
                    .and_then(|prog| prog.eval(&sec_data))
                    .unwrap_or(SECCOMP_RET_KILL_PROCESS);
                winning = stack_results(winning, res);
            }
            match winning & SECCOMP_RET_ACTION_FULL {
                SECCOMP_RET_ALLOW
                | SECCOMP_RET_LOG
                | SECCOMP_RET_TRACE
                | SECCOMP_RET_USER_NOTIF => SeccompVerdict::Allow,
                SECCOMP_RET_ERRNO => SeccompVerdict::Errno(winning & SECCOMP_RET_DATA),
                SECCOMP_RET_TRAP => SeccompVerdict::Trap,
                SECCOMP_RET_KILL_PROCESS => SeccompVerdict::KillProcess,
                _ => SeccompVerdict::KillThread,
            }
        }
        _ => SeccompVerdict::KillProcess,
    }
}

pub fn enable_strict_mode(ctx: &ProcessCtx) -> Result<()> {
    let task = ctx.shared();
    let cur = task.seccomp_mode.load(Ordering::Acquire);
    if cur != SECCOMP_MODE_DISABLED && cur != SECCOMP_MODE_STRICT {
        return Err(KernelError::InvalidValue);
    }
    task.seccomp_mode
        .store(SECCOMP_MODE_STRICT, Ordering::Release);
    Ok(())
}

pub async fn install_filter_from_user(ctx: &ProcessCtx, prog_ptr: TUA<SockFprog>) -> Result<()> {
    if prog_ptr.is_null() {
        return Err(KernelError::Fault);
    }

    let task = ctx.shared();
    let has_privs = {
        let nnp = task.no_new_privs.load(Ordering::Acquire);
        let cap_admin = task
            .creds
            .lock_save_irq()
            .caps()
            .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
        nnp || cap_admin
    };
    if !has_privs {
        return Err(KernelError::NotPermitted);
    }

    let mode = task.seccomp_mode.load(Ordering::Acquire);
    if mode == SECCOMP_MODE_STRICT {
        return Err(KernelError::InvalidValue);
    }

    let prog = SingleFetchGuard::from_single_copy(copy_from_user(prog_ptr).await?)
        .validate(|p| {
            let count = p.len as usize;
            if count == 0 || count > BPF_MAXINSNS || p.filter.is_null() {
                Err(libkernel_security::SecurityError::Einval)
            } else {
                Ok(())
            }
        })
        .map_err(|_| KernelError::InvalidValue)?
        .consume();
    let count = prog.len as usize;

    let byte_len = count * core::mem::size_of::<SockFilter>();
    let mut raw = alloc::vec![0u8; byte_len];
    copy_from_user_slice(UA::from_value(prog.filter.value()), &mut raw).await?;

    let mut insns = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<{ core::mem::size_of::<SockFilter>() }>().0 {
        insns.push(SockFilter {
            code: u16::from_ne_bytes([chunk[0], chunk[1]]),
            jt: chunk[2],
            jf: chunk[3],
            k: u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
        });
    }

    validate_program(&insns).map_err(|_| KernelError::InvalidValue)?;

    let mut filters = task.seccomp_filters.lock_save_irq();
    let total_insns: usize = filters.iter().map(|f| f.len()).sum::<usize>() + insns.len();
    if total_insns > MAX_INSNS_PER_PATH {
        return Err(KernelError::NoMemory);
    }
    filters.push(Arc::new(insns));
    task.seccomp_mode
        .store(SECCOMP_MODE_FILTER, Ordering::Release);
    Ok(())
}

pub async fn sys_seccomp(
    ctx: &ProcessCtx,
    operation: usize,
    flags: usize,
    args: usize,
) -> Result<usize> {
    match operation {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args != 0 {
                return Err(KernelError::InvalidValue);
            }
            enable_strict_mode(ctx)?;
            Ok(0)
        }
        SECCOMP_SET_MODE_FILTER => {
            if (flags & !(SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_SPEC_ALLOW)) != 0
                || (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0
            {
                return Err(KernelError::InvalidValue);
            }
            install_filter_from_user(ctx, TUA::from_value(args)).await?;
            Ok(0)
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 || args == 0 {
                return Err(KernelError::InvalidValue);
            }
            let action = copy_from_user(TUA::<u32>::from_value(args)).await?;
            match action {
                SECCOMP_RET_KILL_PROCESS
                | SECCOMP_RET_KILL_THREAD
                | SECCOMP_RET_TRAP
                | SECCOMP_RET_ERRNO
                | SECCOMP_RET_TRACE
                | SECCOMP_RET_LOG
                | SECCOMP_RET_ALLOW => Ok(0),
                _ => Err(KernelError::NotSupported),
            }
        }
        _ => Err(KernelError::InvalidValue),
    }
}
