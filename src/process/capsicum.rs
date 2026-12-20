//! Capsicum capability mode and per-descriptor rights.
//!
//! The policy lives in [`libkernel_security::capsicum`]; this module maps it
//! onto processes and descriptors and exposes it through `prctl`:
//!
//! - `PR_MOSS_CAP_ENTER`: enter capability mode. One-way, inherited by
//!   children.
//! - `PR_MOSS_CAP_GETMODE`: 1 if the caller is in capability mode, else 0.
//! - `PR_MOSS_CAP_RIGHTS_LIMIT(fd, rights)`: narrow the rights of `fd`.
//! - `PR_MOSS_CAP_IOCTLS_LIMIT(fd, cmds, ncmds)`: narrow the `ioctl`
//!   allow-list of `fd`.
//! - `PR_MOSS_CAP_RIGHTS_GET(fd)`: the rights of `fd` as a bitmask.

use core::sync::atomic::Ordering;

use crate::{
    memory::uaccess::copy_from_user_slice, process::fd_table::Fd,
    process::thread_group::ThreadGroup, sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
};
use libkernel_security::{
    bpf_cap::{BpfAuthDecision, BpfAuthDenyReason, BpfAuthRequest, BpfCapRights, effective_rights},
    capsicum::{CapError, CapMode, IoctlList, MAX_IOCTLS, Rights},
};

// Re-exported Capsicum BPF right constants and helpers consumed by the
// parallel BPF syscall/token track (DAB-466).
/// Capsicum BPF right bit: load verified BPF programs.
#[allow(dead_code)]
pub const CAP_BPF_LOAD: u64 = BpfCapRights::CAP_BPF_LOAD.bits();
/// Capsicum BPF right bit: read BPF map entries.
#[allow(dead_code)]
pub const CAP_BPF_MAP_READ: u64 = BpfCapRights::CAP_BPF_MAP_READ.bits();
/// Capsicum BPF right bit: write or delete BPF map entries.
#[allow(dead_code)]
pub const CAP_BPF_MAP_WRITE: u64 = BpfCapRights::CAP_BPF_MAP_WRITE.bits();
/// Capsicum BPF right bit: attach to tracing hooks.
#[allow(dead_code)]
pub const CAP_BPF_ATTACH_TRACE: u64 = BpfCapRights::CAP_BPF_ATTACH_TRACE.bits();
/// Capsicum BPF right bit: attach to networking hooks.
#[allow(dead_code)]
pub const CAP_BPF_ATTACH_NET: u64 = BpfCapRights::CAP_BPF_ATTACH_NET.bits();
/// Capsicum BPF right bit: attach to scheduler hooks.
#[allow(dead_code)]
pub const CAP_BPF_ATTACH_SCHED: u64 = BpfCapRights::CAP_BPF_ATTACH_SCHED.bits();
/// Capsicum BPF right bit: delegate a narrowed `BPF_TOKEN`.
#[allow(dead_code)]
pub const CAP_BPF_TOKEN_DELEGATE: u64 = BpfCapRights::CAP_BPF_TOKEN_DELEGATE.bits();
/// Capsicum BPF right bit: create new BPF maps or sparse arenas.
#[allow(dead_code)]
pub const CAP_BPF_MAP_CREATE: u64 = BpfCapRights::CAP_BPF_MAP_CREATE.bits();
/// Mask of all defined Capsicum BPF rights bits.
#[allow(dead_code)]
pub const CAP_BPF_ALL: u64 = BpfCapRights::ALL.bits();
/// Default capability-mode ceiling for scoped BPF descriptors.
#[allow(dead_code)]
pub const CAP_BPF_MODE_DEFAULT_CEILING: u64 = BpfCapRights::CAP_MODE_DEFAULT_CEILING.bits();

/// Parses raw Capsicum BPF right bits, rejecting undefined bits with `EINVAL`.
#[allow(dead_code)]
pub fn bpf_rights_from_bits(bits: u64) -> Result<BpfCapRights> {
    BpfCapRights::from_bits(bits).ok_or(KernelError::InvalidValue)
}

/// Projects Capsicum BPF rights onto generic descriptor [`Rights`].
#[allow(dead_code)]
pub fn bpf_rights_to_fd_rights(bpf: BpfCapRights) -> Rights {
    let mut rights = Rights::NONE;
    if bpf.contains(BpfCapRights::CAP_BPF_MAP_READ) {
        rights = rights.union(Rights::READ);
    }
    if bpf.contains(BpfCapRights::CAP_BPF_MAP_WRITE) {
        rights = rights.union(Rights::WRITE);
    }
    if bpf.contains(BpfCapRights::CAP_BPF_LOAD)
        || bpf.contains(BpfCapRights::CAP_BPF_ATTACH_TRACE)
        || bpf.contains(BpfCapRights::CAP_BPF_ATTACH_NET)
        || bpf.contains(BpfCapRights::CAP_BPF_ATTACH_SCHED)
        || bpf.contains(BpfCapRights::CAP_BPF_TOKEN_DELEGATE)
        || bpf.contains(BpfCapRights::CAP_BPF_MAP_CREATE)
    {
        rights = rights.union(Rights::IOCTL);
    }
    rights
}

/// Maps a [`BpfAuthDenyReason`] to the kernel errno returned to userspace.
#[allow(dead_code)]
pub fn bpf_deny_errno(reason: BpfAuthDenyReason) -> KernelError {
    match reason {
        BpfAuthDenyReason::SignatureRejected(_) => KernelError::NotPermitted,
        BpfAuthDenyReason::CapModeDenied => KernelError::CapMode,
        BpfAuthDenyReason::TokenCmdDenied
        | BpfAuthDenyReason::TokenProgDenied
        | BpfAuthDenyReason::TokenMapDenied
        | BpfAuthDenyReason::TokenAttachDenied
        | BpfAuthDenyReason::MissingCapRights(_) => KernelError::NotCapable,
    }
}

/// Evaluates effective Capsicum BPF rights for `process`, returning `ECAPMODE`
/// or `ENOTCAPABLE` fail-closed when `required` is not covered.
#[allow(dead_code)]
pub fn check_bpf_rights(
    process: &ThreadGroup,
    token_rights: BpfCapRights,
    fd_bpf_rights: BpfCapRights,
    cap_mode_ceiling: BpfCapRights,
    required: BpfCapRights,
) -> Result<BpfCapRights> {
    let cap_mode = mode(process);
    let ceiling = if cap_mode.is_on() {
        cap_mode_ceiling
    } else {
        BpfCapRights::ALL
    };
    let effective = effective_rights(token_rights, fd_bpf_rights, ceiling);
    if cap_mode.is_on() && cap_mode_ceiling == BpfCapRights::NONE {
        return Err(KernelError::CapMode);
    }
    if !effective.contains(required) {
        return Err(KernelError::NotCapable);
    }
    Ok(effective)
}

/// Runs combined signature, `BPF_TOKEN`, and Capsicum BPF authorization using
/// the live capability mode of `process`.
#[allow(dead_code)]
pub fn authorize_bpf_for_process(
    process: &ThreadGroup,
    req: &BpfAuthRequest<'_>,
) -> Result<BpfCapRights> {
    let mut scoped = *req;
    scoped.cap_mode = mode(process);
    match libkernel_security::bpf_cap::authorize_bpf(&scoped) {
        BpfAuthDecision::Allow { effective, .. } => Ok(effective),
        BpfAuthDecision::Deny { reason, .. } => Err(bpf_deny_errno(reason)),
    }
}

/// Maps a model error to the kernel error the syscall returns.
pub fn errno(err: CapError) -> KernelError {
    match err {
        CapError::NotCapable => KernelError::NotCapable,
        CapError::CapMode => KernelError::CapMode,
        CapError::TooMany => KernelError::InvalidValue,
    }
}

/// The capability mode of `process`.
pub fn mode(process: &ThreadGroup) -> CapMode {
    if process.cap_mode.load(Ordering::Acquire) {
        CapMode::On
    } else {
        CapMode::Off
    }
}

/// Fails with `ECAPMODE` if `process` is in capability mode. Used by
/// operations that name objects globally.
pub fn check_global(process: &ThreadGroup) -> Result<()> {
    mode(process).check_global().map_err(errno)
}

pub fn cap_enter(ctx: &ProcessCtx) -> Result<usize> {
    ctx.shared().process.cap_mode.store(true, Ordering::Release);
    Ok(0)
}

pub fn cap_getmode(ctx: &ProcessCtx) -> Result<usize> {
    Ok(mode(&ctx.shared().process).is_on() as usize)
}

pub fn cap_rights_limit(ctx: &ProcessCtx, fd: u64, rights: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let rights = Rights::from_bits(rights).ok_or(KernelError::InvalidValue)?;
    ctx.shared()
        .fd_table
        .lock_save_irq()
        .rights_mut(fd)?
        .limit(rights)
        .map_err(errno)?;
    Ok(0)
}

pub async fn cap_ioctls_limit(ctx: &ProcessCtx, fd: u64, cmds: u64, ncmds: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let n = usize::try_from(ncmds).map_err(|_| KernelError::InvalidValue)?;
    if n > MAX_IOCTLS {
        return Err(KernelError::InvalidValue);
    }
    let mut bytes = [0u8; MAX_IOCTLS * 4];
    if n > 0 {
        copy_from_user_slice(UA::from_value(cmds as usize), &mut bytes[..n * 4]).await?;
    }
    let mut buf = [0u32; MAX_IOCTLS];
    for (cmd, chunk) in buf.iter_mut().zip(bytes[..n * 4].as_chunks::<4>().0) {
        *cmd = u32::from_ne_bytes(*chunk);
    }
    let list = IoctlList::new(&buf[..n]).map_err(errno)?;
    ctx.shared()
        .fd_table
        .lock_save_irq()
        .rights_mut(fd)?
        .limit_ioctls(list)
        .map_err(errno)?;
    Ok(0)
}

pub fn cap_rights_get(ctx: &ProcessCtx, fd: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let rights = ctx.shared().fd_table.lock_save_irq().rights(fd)?;
    Ok(rights.rights().bits() as usize)
}
