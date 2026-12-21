//! Pure-safe binary DRM `syncobj` support (`DRM_IOCTL_SYNCOBJ_*`, Linux `v7.4` UAPI).
//!
//! Provides the core Vulkan/DXVK/vkd3d-proton binary fence synchronization primitives:
//! `CREATE`, `DESTROY`, `WAIT` (`WAIT_ALL`, `WAIT_FOR_SUBMIT`, immediate/non-blocking or
//! `CondVar`-backed wait), `RESET`, and `SIGNAL` with zero `unsafe` and explicit wire
//! encode/decode over `copy_{from,to}_user_slice`.
//!
//! Note: waits with `timeout_nsec > 0` currently block on the `CondVar` until signaled
//! or destroyed (monotonic deadline timer cancellation is a follow-up).

use alloc::collections::BTreeMap;
use alloc::vec;
use core::mem::size_of;

use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
    sync::condvar::WakeupType,
};

use crate::{
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sync::CondVar,
};

/// `DRM_IOCTL_SYNCOBJ_CREATE = DRM_IOWR(0xBF, struct drm_syncobj_create)` (8 bytes).
pub const DRM_IOCTL_SYNCOBJ_CREATE: usize = 0xC008_64BF;
/// `DRM_IOCTL_SYNCOBJ_DESTROY = DRM_IOWR(0xC0, struct drm_syncobj_destroy)` (8 bytes).
pub const DRM_IOCTL_SYNCOBJ_DESTROY: usize = 0xC008_64C0;
/// `DRM_IOCTL_SYNCOBJ_WAIT = DRM_IOWR(0xC3, struct drm_syncobj_wait)` (40 bytes).
pub const DRM_IOCTL_SYNCOBJ_WAIT: usize = 0xC028_64C3;
/// `DRM_IOCTL_SYNCOBJ_RESET = DRM_IOWR(0xC4, struct drm_syncobj_array)` (16 bytes).
pub const DRM_IOCTL_SYNCOBJ_RESET: usize = 0xC010_64C4;
/// `DRM_IOCTL_SYNCOBJ_SIGNAL = DRM_IOWR(0xC5, struct drm_syncobj_array)` (16 bytes).
pub const DRM_IOCTL_SYNCOBJ_SIGNAL: usize = 0xC010_64C5;

/// `DRM_SYNCOBJ_CREATE_SIGNALED` flag.
pub const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL` flag.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT` flag.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;

/// `DRM_CAP_SYNCOBJ` capability value (`0x13`).
pub const DRM_CAP_SYNCOBJ: u64 = 0x13;

const MAX_SYNCOBJS_PER_FD: usize = 1024;
const MAX_WAIT_HANDLES: u32 = 128;

const CREATE_LEN: usize = 8;
const DESTROY_LEN: usize = 8;
const ARRAY_LEN: usize = 16;
const WAIT_LEN: usize = 40;

fn read_u32_ne(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_ne(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_i64_ne(buf: &[u8], off: usize) -> i64 {
    i64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_u32_ne(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_ne_bytes());
}

/// Per-DRM-fd binary syncobj table guarded by a `CondVar`.
pub struct SyncobjTable {
    inner: CondVar<SyncobjInner>,
}

struct SyncobjInner {
    next_handle: u32,
    objs: BTreeMap<u32, bool>,
}

impl SyncobjTable {
    /// Construct an empty per-fd [`SyncobjTable`].
    pub fn new() -> Self {
        Self {
            inner: CondVar::new(SyncobjInner {
                next_handle: 1,
                objs: BTreeMap::new(),
            }),
        }
    }

    fn create(&self, signaled: bool) -> Result<u32> {
        let mut out = Err(KernelError::NoMemory);
        self.inner.update(|st| {
            if st.objs.len() >= MAX_SYNCOBJS_PER_FD {
                return WakeupType::None;
            }
            let handle = st.next_handle;
            st.next_handle = st.next_handle.wrapping_add(1).max(1);
            st.objs.insert(handle, signaled);
            out = Ok(handle);
            WakeupType::None
        });
        out
    }

    fn destroy(&self, handle: u32) -> Result<()> {
        let mut found = false;
        self.inner.update(|st| {
            found = st.objs.remove(&handle).is_some();
            WakeupType::All
        });
        if found {
            Ok(())
        } else {
            Err(KernelError::InvalidValue)
        }
    }

    fn set_all(&self, handles: &[u32], signaled: bool) -> Result<()> {
        let mut err = None;
        self.inner.update(|st| {
            for &h in handles {
                if !st.objs.contains_key(&h) {
                    err = Some(KernelError::InvalidValue);
                    return WakeupType::None;
                }
            }
            for &h in handles {
                if let Some(slot) = st.objs.get_mut(&h) {
                    *slot = signaled;
                }
            }
            if signaled {
                WakeupType::All
            } else {
                WakeupType::None
            }
        });
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn check_ready(st: &SyncobjInner, handles: &[u32], wait_all: bool) -> Result<Option<u32>> {
        let mut first = None;
        let mut all_ready = true;
        for (idx, &h) in handles.iter().enumerate() {
            let Some(&sig) = st.objs.get(&h) else {
                return Err(KernelError::InvalidValue);
            };
            if sig {
                if first.is_none() {
                    first = Some(idx as u32);
                }
            } else {
                all_ready = false;
            }
        }
        if wait_all {
            if all_ready { Ok(Some(0)) } else { Ok(None) }
        } else {
            Ok(first)
        }
    }
}

/// Returns `true` when `request` is one of the supported binary `DRM_IOCTL_SYNCOBJ_*` codes.
pub const fn is_syncobj_ioctl(request: usize) -> bool {
    matches!(
        request,
        DRM_IOCTL_SYNCOBJ_CREATE
            | DRM_IOCTL_SYNCOBJ_DESTROY
            | DRM_IOCTL_SYNCOBJ_WAIT
            | DRM_IOCTL_SYNCOBJ_RESET
            | DRM_IOCTL_SYNCOBJ_SIGNAL
    )
}

async fn read_handles(ptr: u64, count: u32) -> Result<alloc::vec::Vec<u32>> {
    if count == 0 || count > MAX_WAIT_HANDLES {
        return Err(KernelError::InvalidValue);
    }
    let n = count as usize;
    let byte_len = n
        .checked_mul(size_of::<u32>())
        .ok_or(KernelError::InvalidValue)?;
    validate_user_buf(UA::from_value(ptr as usize), byte_len)?;
    let mut raw = vec![0u8; byte_len];
    copy_from_user_slice(UA::from_value(ptr as usize), &mut raw).await?;
    let mut out = alloc::vec::Vec::with_capacity(n);
    for &chunk in raw.as_chunks::<4>().0 {
        out.push(u32::from_ne_bytes(chunk));
    }
    Ok(out)
}

/// Dispatches one binary `DRM_IOCTL_SYNCOBJ_*` ioctl on `table`.
pub async fn handle_ioctl(table: &SyncobjTable, request: usize, argp: usize) -> Result<usize> {
    let ua = UA::from_value(argp);
    match request {
        DRM_IOCTL_SYNCOBJ_CREATE => {
            validate_user_buf(ua, CREATE_LEN)?;
            let mut buf = [0u8; CREATE_LEN];
            copy_from_user_slice(ua, &mut buf).await?;
            let flags = read_u32_ne(&buf, 4);
            if flags & !DRM_SYNCOBJ_CREATE_SIGNALED != 0 {
                return Err(KernelError::InvalidValue);
            }
            let handle = table.create((flags & DRM_SYNCOBJ_CREATE_SIGNALED) != 0)?;
            write_u32_ne(&mut buf, 0, handle);
            copy_to_user_slice(&buf, ua).await?;
            Ok(0)
        }
        DRM_IOCTL_SYNCOBJ_DESTROY => {
            validate_user_buf(ua, DESTROY_LEN)?;
            let mut buf = [0u8; DESTROY_LEN];
            copy_from_user_slice(ua, &mut buf).await?;
            let handle = read_u32_ne(&buf, 0);
            let pad = read_u32_ne(&buf, 4);
            if pad != 0 {
                return Err(KernelError::InvalidValue);
            }
            table.destroy(handle)?;
            Ok(0)
        }
        DRM_IOCTL_SYNCOBJ_RESET | DRM_IOCTL_SYNCOBJ_SIGNAL => {
            validate_user_buf(ua, ARRAY_LEN)?;
            let mut buf = [0u8; ARRAY_LEN];
            copy_from_user_slice(ua, &mut buf).await?;
            let handles_ptr = read_u64_ne(&buf, 0);
            let count_handles = read_u32_ne(&buf, 8);
            let pad = read_u32_ne(&buf, 12);
            if pad != 0 {
                return Err(KernelError::InvalidValue);
            }
            let handles = read_handles(handles_ptr, count_handles).await?;
            table.set_all(&handles, request == DRM_IOCTL_SYNCOBJ_SIGNAL)?;
            Ok(0)
        }
        DRM_IOCTL_SYNCOBJ_WAIT => {
            validate_user_buf(ua, WAIT_LEN)?;
            let mut buf = [0u8; WAIT_LEN];
            copy_from_user_slice(ua, &mut buf).await?;
            let handles_ptr = read_u64_ne(&buf, 0);
            let timeout_nsec = read_i64_ne(&buf, 8);
            let count_handles = read_u32_ne(&buf, 16);
            let flags = read_u32_ne(&buf, 20);
            let pad = read_u32_ne(&buf, 28);
            let allowed = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT;
            if pad != 0 || (flags & !allowed) != 0 {
                return Err(KernelError::InvalidValue);
            }
            let wait_all = (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL) != 0;
            let handles = read_handles(handles_ptr, count_handles).await?;
            let mut ready = Err(KernelError::TimedOut);
            table.inner.update(|st| {
                ready = match SyncobjTable::check_ready(st, &handles, wait_all) {
                    Ok(Some(idx)) => Ok(idx),
                    Ok(None) => Err(KernelError::TimedOut),
                    Err(e) => Err(e),
                };
                WakeupType::None
            });
            match ready {
                Ok(first_idx) => {
                    write_u32_ne(&mut buf, 24, first_idx);
                    copy_to_user_slice(&buf, ua).await?;
                    Ok(0)
                }
                Err(KernelError::TimedOut) if timeout_nsec > 0 => {
                    let awaited = table
                        .inner
                        .wait_until(
                            |st| match SyncobjTable::check_ready(st, &handles, wait_all) {
                                Ok(Some(idx)) => Some(Ok(idx)),
                                Ok(None) => None,
                                Err(e) => Some(Err(e)),
                            },
                        )
                        .await;
                    let first_idx = awaited?;
                    write_u32_ne(&mut buf, 24, first_idx);
                    copy_to_user_slice(&buf, ua).await?;
                    Ok(0)
                }
                Err(e) => Err(e),
            }
        }
        _ => Err(KernelError::InvalidValue),
    }
}
