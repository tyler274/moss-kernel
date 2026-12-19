use crate::memory::uaccess::copy_to_user_slice;
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::Comm;
use crate::sched::syscall_ctx::ProcessCtx;
use bitflags::Flags;
use core::ffi::c_char;
use libkernel::error::{KernelError, Result};
use libkernel::memory::address::TUA;
use libkernel::proc::caps::CapabilitiesFlags;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use libkernel_security::sud::{PR_SET_SYSCALL_USER_DISPATCH, SudConfig};

const PR_SET_PDEATHSIG: i32 = 1;
const PR_GET_PDEATHSIG: i32 = 2;
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
const PR_CAPBSET_READ: i32 = 23;
const PR_CAPBSET_DROP: i32 = 24;
const PR_SET_NAME: i32 = 15;
const PR_GET_NAME: i32 = 16;
const PR_GET_SECUREBITS: i32 = 27;
const PR_GET_SECCOMP: i32 = 21;
const PR_SET_SECCOMP: i32 = 22;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
const PR_CAP_AMBIENT: i32 = 47;
const PR_MOSS_SET_FAULT_POLICY: i32 = 0x4d4f_5353;
const PR_MOSS_GET_FAULT_POLICY: i32 = 0x4d4f_5354;
const PR_MOSS_SET_CHECKPOINT: i32 = 0x4d4f_5355;
const PR_MOSS_SET_PARTITION_QOS: i32 = 0x4d4f_5356;
const PR_MOSS_PARTITION_ACL: i32 = 0x4d4f_5357;
const PR_MOSS_SET_CBS_BUDGET: i32 = 0x4d4f_5358;
const PR_MOSS_SET_CACHE_EXCLUSIVE: i32 = 0x4d4f_5359;
const PR_MOSS_CAP_ENTER: i32 = 0x4d4f_5360;
const PR_MOSS_CAP_GETMODE: i32 = 0x4d4f_5361;
const PR_MOSS_CAP_RIGHTS_LIMIT: i32 = 0x4d4f_5362;
const PR_MOSS_CAP_IOCTLS_LIMIT: i32 = 0x4d4f_5363;
const PR_MOSS_CAP_RIGHTS_GET: i32 = 0x4d4f_5364;
const PR_MOSS_SET_MEMGUARD: i32 = 0x4d4f_5365;

#[derive(Debug)]
enum AmbientCapOp {
    IsSet = 1,
    Raise = 2,
    Lower = 3,
    ClearAll = 4,
}

impl TryFrom<u64> for AmbientCapOp {
    type Error = KernelError;

    fn try_from(value: u64) -> Result<Self> {
        match value {
            1 => Ok(AmbientCapOp::IsSet),
            2 => Ok(AmbientCapOp::Raise),
            3 => Ok(AmbientCapOp::Lower),
            4 => Ok(AmbientCapOp::ClearAll),
            _ => Err(KernelError::InvalidValue),
        }
    }
}

fn pr_read_capbset(ctx: &ProcessCtx, what: usize) -> Result<usize> {
    let what = CapabilitiesFlags::from_bits(1u64 << what).ok_or(KernelError::InvalidValue)?;
    let task = ctx.shared();
    let creds = task.creds.lock_save_irq();
    Ok(creds.caps.bounding().contains(what) as _)
}

async fn pr_drop_capbset(ctx: &ProcessCtx, what: usize) -> Result<usize> {
    let what = CapabilitiesFlags::from_bits(1u64 << what).ok_or(KernelError::InvalidValue)?;
    let task = ctx.shared();
    let mut creds = task.creds.lock_save_irq();
    creds.caps.bounding_mut().remove(what);
    Ok(0)
}

async fn pr_get_name(ctx: &ProcessCtx, str: TUA<c_char>) -> Result<usize> {
    let task = ctx.shared();
    let comm = task.comm.lock_save_irq().0;
    copy_to_user_slice(&comm, str.to_untyped()).await?;
    Ok(0)
}

async fn pr_set_name(ctx: &ProcessCtx, str: TUA<c_char>) -> Result<usize> {
    let task = ctx.shared();
    let mut buf: [u8; 64] = [0; 64];
    let name = UserCStr::from_ptr(str).copy_from_user(&mut buf).await?;
    *task.comm.lock_save_irq() = Comm::new(name);
    Ok(0)
}

async fn pr_cap_ambient(ctx: &ProcessCtx, op: u64, arg1: u64) -> Result<usize> {
    let op = AmbientCapOp::try_from(op)?;
    let task = ctx.shared();
    match op {
        AmbientCapOp::ClearAll => {
            let mut creds = task.creds.lock_save_irq();
            creds.caps.ambient_mut().clear();
            Ok(0)
        }
        AmbientCapOp::IsSet => {
            let what =
                CapabilitiesFlags::from_bits(1u64 << arg1).ok_or(KernelError::InvalidValue)?;
            let creds = task.creds.lock_save_irq();
            let is_set = creds.caps.ambient().contains(what);
            Ok(is_set as _)
        }
        AmbientCapOp::Lower => {
            let what =
                CapabilitiesFlags::from_bits(1u64 << arg1).ok_or(KernelError::InvalidValue)?;
            let mut creds = task.creds.lock_save_irq();
            creds.caps.ambient_mut().remove(what);
            Ok(0)
        }
        AmbientCapOp::Raise => {
            let what =
                CapabilitiesFlags::from_bits(1u64 << arg1).ok_or(KernelError::InvalidValue)?;
            let mut creds = task.creds.lock_save_irq();
            if !creds.caps.inheritable().contains(what) {
                return Err(KernelError::NotPermitted);
            }
            if !creds.caps.bounding().contains(what) {
                return Err(KernelError::NotPermitted);
            }
            creds.caps.ambient_mut().insert(what);
            Ok(0)
        }
    }
}

pub async fn sys_prctl(
    ctx: &mut ProcessCtx,
    op: i32,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<usize> {
    match op {
        PR_SET_PDEATHSIG => {
            if arg1 > 64 {
                return Err(KernelError::InvalidValue);
            }
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            let zero: i32 = 0;
            copy_to_user_slice(
                &zero.to_ne_bytes(),
                TUA::<i32>::from_value(arg1 as usize).to_untyped(),
            )
            .await?;
            Ok(0)
        }
        PR_GET_DUMPABLE => Ok(ctx
            .shared()
            .dumpable
            .load(core::sync::atomic::Ordering::Acquire) as usize),
        PR_SET_DUMPABLE => {
            if arg1 > 1 {
                return Err(KernelError::InvalidValue);
            }
            let state = libkernel_security::ptrace::DumpableState::from_raw(arg1 as u32)
                .ok_or(KernelError::InvalidValue)?;
            ctx.shared()
                .dumpable
                .store(state as u8, core::sync::atomic::Ordering::Release);
            Ok(0)
        }
        PR_SET_NAME => pr_set_name(ctx, TUA::from_value(arg1 as usize)).await,
        PR_GET_NAME => pr_get_name(ctx, TUA::from_value(arg1 as usize)).await,
        PR_CAPBSET_READ => pr_read_capbset(ctx, arg1 as usize),
        PR_CAPBSET_DROP => pr_drop_capbset(ctx, arg1 as usize).await,
        PR_GET_SECUREBITS => Ok(0),
        PR_GET_SECCOMP => Ok(ctx
            .shared()
            .seccomp_mode
            .load(core::sync::atomic::Ordering::Acquire) as usize),
        PR_SET_SECCOMP => {
            if arg1 == 1 {
                crate::process::seccomp::enable_strict_mode(ctx)?;
                Ok(0)
            } else if arg1 == 2 {
                crate::process::seccomp::install_filter_from_user(ctx, TUA::from_value(arg2 as _))
                    .await?;
                Ok(0)
            } else {
                Err(KernelError::InvalidValue)
            }
        }
        PR_SET_NO_NEW_PRIVS => {
            if arg1 != 1 || arg2 != 0 {
                return Err(KernelError::InvalidValue);
            }
            ctx.shared()
                .no_new_privs
                .store(true, core::sync::atomic::Ordering::Release);
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => Ok(ctx
            .shared()
            .no_new_privs
            .load(core::sync::atomic::Ordering::Acquire)
            as usize),
        PR_CAP_AMBIENT => pr_cap_ambient(ctx, arg1, arg2).await,
        PR_MOSS_SET_FAULT_POLICY => {
            let policy = u32::try_from(arg1).map_err(|_| KernelError::InvalidValue)?;
            #[allow(clippy::clone_on_copy)]
            let snapshot = ctx.task().ctx.user().clone();
            crate::process::partition::configure_fault_policy(
                ctx.task(),
                snapshot,
                policy,
                arg2,
                arg3,
                arg4,
            )
        }
        PR_MOSS_GET_FAULT_POLICY => Ok(ctx.task().fault_recovery.lock_save_irq().policy as usize),
        PR_MOSS_SET_CHECKPOINT => {
            #[allow(clippy::clone_on_copy)]
            let snapshot = ctx.task().ctx.user().clone();
            crate::process::partition::arm_checkpoint(ctx.task(), snapshot, arg1, arg2)
        }
        PR_MOSS_SET_PARTITION_QOS => {
            let clos = u16::try_from(arg1).map_err(|_| KernelError::InvalidValue)?;
            let rmid = u16::try_from(arg2).map_err(|_| KernelError::InvalidValue)?;
            let cbm = u32::try_from(arg3).map_err(|_| KernelError::InvalidValue)?;
            let mba = u16::try_from(arg4).map_err(|_| KernelError::InvalidValue)?;
            crate::process::partition::configure_partition_qos(ctx.task(), clos, rmid, cbm, mba)
        }
        PR_MOSS_PARTITION_ACL => {
            let acl_op = u32::try_from(arg1).map_err(|_| KernelError::InvalidValue)?;
            let dst_part = u32::try_from(arg2).map_err(|_| KernelError::InvalidValue)?;
            crate::process::partition::partition_acl_op(ctx.task(), acl_op, dst_part)
        }
        PR_MOSS_SET_CBS_BUDGET => {
            crate::process::partition::configure_partition_cbs(ctx.task(), arg1, arg2)
        }
        PR_MOSS_SET_CACHE_EXCLUSIVE => match (arg1, arg2 | arg3 | arg4) {
            (0 | 1, 0) => {
                crate::process::partition::configure_cache_exclusive(ctx.task(), arg1 == 1)
            }
            _ => Err(KernelError::InvalidValue),
        },
        PR_MOSS_CAP_ENTER => crate::process::capsicum::cap_enter(ctx),
        PR_MOSS_CAP_GETMODE => crate::process::capsicum::cap_getmode(ctx),
        PR_MOSS_CAP_RIGHTS_LIMIT => crate::process::capsicum::cap_rights_limit(ctx, arg1, arg2),
        PR_MOSS_CAP_IOCTLS_LIMIT => {
            crate::process::capsicum::cap_ioctls_limit(ctx, arg1, arg2, arg3).await
        }
        PR_MOSS_CAP_RIGHTS_GET => crate::process::capsicum::cap_rights_get(ctx, arg1),
        PR_MOSS_SET_MEMGUARD => {
            {
                let creds = ctx.task().creds.lock_save_irq();
                creds
                    .caps()
                    .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
            }
            let core = usize::try_from(arg1).map_err(|_| KernelError::InvalidValue)?;
            crate::kernel::memguard::configure_core(core, arg2, arg3, arg4)
        }
        // riscv64 has no dispatch hook yet, so it still reports the option as
        // unsupported.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        PR_SET_SYSCALL_USER_DISPATCH => {
            let config = SudConfig::configure(arg1, arg2, arg3, arg4)
                .map_err(crate::memory::uaccess::map_sec_err)?;
            ctx.shared().set_sud(config);
            Ok(0)
        }
        _ => {
            log::debug!("Unsupported prctl op: {op}");
            Err(KernelError::InvalidValue)
        }
    }
}
