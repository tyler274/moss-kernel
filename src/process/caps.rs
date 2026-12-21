use crate::{
    memory::uaccess::{copy_from_user, copy_obj_array_from_user, copy_objs_to_user, copy_to_user},
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::TUA,
    pod::Pod,
    proc::caps::{Capabilities, CapabilitiesFlags},
};

use super::{Tid, find_task_by_tid, thread_group::pid::PidT};
use libkernel_caps::{
    CapVersion, LINUX_CAPABILITY_VERSION_3, decode_cap_version, is_self_cap_target, join_caps_u64,
    split_caps_u64,
};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, Pod)]
#[pod(crate = libkernel)]
pub struct CapUserHeader {
    version: u32,
    pid: PidT,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, Pod)]
#[pod(crate = libkernel)]
pub struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

impl CapUserData {
    fn from_caps(caps: Capabilities) -> [Self; 2] {
        let (eff_lo, eff_hi) = split_caps_u64(caps.effective().bits());
        let (prm_lo, prm_hi) = split_caps_u64(caps.permitted().bits());
        let (inh_lo, inh_hi) = split_caps_u64(caps.inheritable().bits());
        [
            Self {
                effective: eff_lo,
                permitted: prm_lo,
                inheritable: inh_lo,
            },
            Self {
                effective: eff_hi,
                permitted: prm_hi,
                inheritable: inh_hi,
            },
        ]
    }
}

crate::impl_user_copyable_pod!(CapUserHeader, CapUserData);

pub async fn sys_capget(
    ctx: &ProcessCtx,
    hdrp: TUA<CapUserHeader>,
    datap: TUA<CapUserData>,
) -> Result<usize> {
    let mut header = copy_from_user(hdrp).await?;

    let task = if is_self_cap_target(header.pid) {
        ctx.shared().clone()
    } else {
        find_task_by_tid(Tid::from_pid_t(header.pid))
            .map(|x| (*x).clone())
            .ok_or(KernelError::NoProcess)?
    };
    match decode_cap_version(header.version) {
        Some(CapVersion::V1) => {
            let caps = task.creds.lock_save_irq().caps();
            let caps = CapUserData::from_caps(caps);
            copy_to_user(datap, caps[0]).await?;
        }
        Some(CapVersion::V3) => {
            let caps = task.creds.lock_save_irq().caps();
            let caps = CapUserData::from_caps(caps);
            copy_objs_to_user(&caps, datap).await?;
        }
        None => {
            header.version = LINUX_CAPABILITY_VERSION_3;
            copy_to_user(hdrp, header).await?;
            return Err(KernelError::InvalidValue);
        }
    }
    Ok(0)
}

pub async fn sys_capset(
    ctx: &ProcessCtx,
    hdrp: TUA<CapUserHeader>,
    datap: TUA<CapUserData>,
) -> Result<usize> {
    let mut header = copy_from_user(hdrp).await?;

    let caller_caps = ctx.shared().creds.lock_save_irq().caps();
    let task = if is_self_cap_target(header.pid) {
        ctx.shared().clone()
    } else {
        caller_caps.check_capable(CapabilitiesFlags::CAP_SETPCAP)?;
        find_task_by_tid(Tid::from_pid_t(header.pid))
            .map(|x| (*x).clone())
            .ok_or(KernelError::NoProcess)?
    };

    let (effective, permitted, inheritable) = match decode_cap_version(header.version) {
        Some(CapVersion::V1) => {
            let datap = copy_from_user(datap).await?;
            let effective = CapabilitiesFlags::from_bits_retain(datap.effective as _);
            let permitted = CapabilitiesFlags::from_bits_retain(datap.permitted as _);
            let inheritable = CapabilitiesFlags::from_bits_retain(datap.inheritable as _);

            (effective, permitted, inheritable)
        }
        Some(CapVersion::V3) => {
            let datap: [CapUserData; 2] = copy_obj_array_from_user(datap, 2)
                .await?
                .try_into()
                .map_err(|_| KernelError::InvalidValue)?;
            let effective = CapabilitiesFlags::from_bits_retain(join_caps_u64(
                datap[0].effective,
                datap[1].effective,
            ));
            let permitted = CapabilitiesFlags::from_bits_retain(join_caps_u64(
                datap[0].permitted,
                datap[1].permitted,
            ));
            let inheritable = CapabilitiesFlags::from_bits_retain(join_caps_u64(
                datap[0].inheritable,
                datap[1].inheritable,
            ));

            (effective, permitted, inheritable)
        }
        None => {
            header.version = LINUX_CAPABILITY_VERSION_3;
            copy_to_user(hdrp, header).await?;
            return Err(KernelError::InvalidValue);
        }
    };

    let mut creds = task.creds.lock_save_irq();
    creds
        .caps
        .set_public(caller_caps, effective, permitted, inheritable)?;

    Ok(0)
}
