//! Pure-safe `/dev/hidraw<N>` character device exposing raw USB HID reports (`M6.8c`).
//!
//! Uses a single dynamic major allocated via `dm._allocate_major()` so
//! `ReservedMajors` in `src/drivers/mod.rs` stays untouched. Each device minor
//! (`0..MAX_HIDRAW_DEVICES`) owns its own [`HidrawRing`] and immutable
//! `(vendor, product)` pair once claimed, preventing cross-device metadata overwrites.

use alloc::{boxed::Box, format, sync::Arc, vec, vec::Vec};
use core::pin::Pin;

use async_trait::async_trait;
use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    sync::condvar::WakeupType,
};
use libkernel_usb::{HIDRAW_BUS_USB, HIDRAW_IOC_GRAWINFO, HidrawRing, encode_hidraw_devinfo};

use crate::{
    drivers::{CharDriver, DM, OpenableDevice, fs::dev::devfs},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::copy_to_user_slice,
    sync::{CondVar, OnceLock, SpinLock},
};

const HIDRAW_RING_CAP: usize = 32;
const HIDRAW_MAX_REPORT_BYTES: usize = 64;
/// Maximum simultaneously registered `/dev/hidraw<N>` character device nodes.
pub const MAX_HIDRAW_DEVICES: usize = 16;

struct HidrawState {
    ring: HidrawRing<HIDRAW_RING_CAP, HIDRAW_MAX_REPORT_BYTES>,
    vendor: u16,
    product: u16,
    claimed: bool,
}

struct HidrawRegistry {
    major: u64,
    devices: Vec<Arc<CondVar<HidrawState>>>,
}

static HIDRAW_REGISTRY: OnceLock<SpinLock<Option<HidrawRegistry>>> = OnceLock::new();

fn registry_lock() -> &'static SpinLock<Option<HidrawRegistry>> {
    HIDRAW_REGISTRY.get_or_init(|| SpinLock::new(None))
}

fn new_hidraw_state(vendor: u16, product: u16, claimed: bool) -> Arc<CondVar<HidrawState>> {
    Arc::new(CondVar::new(HidrawState {
        ring: HidrawRing::new(),
        vendor,
        product,
        claimed,
    }))
}

/// Ensures the shared hidraw char driver and `/dev/hidraw0` node exist (idempotent).
///
/// Returns the allocated major number, or `None` if driver registration fails.
fn ensure_driver_initialized() -> Option<u64> {
    if let Some(ref reg) = *registry_lock().lock_save_irq() {
        return Some(reg.major);
    }

    let major = {
        let mut dm = DM.lock_save_irq();
        let maj = dm._allocate_major();
        if dm
            .register_char_driver(maj, Arc::new(HidrawCharDev))
            .is_err()
        {
            return None;
        }
        maj
    };

    {
        let mut guard = registry_lock().lock_save_irq();
        if let Some(ref reg) = *guard {
            return Some(reg.major);
        }
        let mut devices = Vec::with_capacity(MAX_HIDRAW_DEVICES);
        devices.push(new_hidraw_state(0, 0, false));
        *guard = Some(HidrawRegistry { major, devices });
    }

    let _ = devfs().mknod(
        "hidraw0".into(),
        CharDevDescriptor { major, minor: 0 },
        FilePermissions::from_bits_retain(0o660),
    );
    Some(major)
}

/// Ensures `/dev/hidraw0` is registered in `devfs` and `DM` (idempotent).
pub fn ensure_hidraw0() {
    let _ = ensure_driver_initialized();
}

/// Registers (or claims unclaimed minor `0`) a dedicated `/dev/hidraw<N>` node
/// with fixed `(vendor, product)` metadata for one enumerated USB HID device.
pub fn register_hidraw_device(vendor: u16, product: u16) -> Option<usize> {
    let major = ensure_driver_initialized()?;
    let (minor, need_mknod) = {
        let mut guard = registry_lock().lock_save_irq();
        let reg = guard.as_mut()?;

        if let Some(first) = reg.devices.first() {
            let mut claimed_zero = false;
            first.update(|st| {
                if !st.claimed {
                    st.vendor = vendor;
                    st.product = product;
                    st.claimed = true;
                    claimed_zero = true;
                }
                WakeupType::None
            });
            if claimed_zero {
                (0usize, false)
            } else if reg.devices.len() >= MAX_HIDRAW_DEVICES {
                return None;
            } else {
                let minor = reg.devices.len();
                reg.devices.push(new_hidraw_state(vendor, product, true));
                (minor, true)
            }
        } else {
            reg.devices.push(new_hidraw_state(vendor, product, true));
            (0usize, true)
        }
    };

    if need_mknod {
        let name = format!("hidraw{minor}");
        if devfs()
            .mknod(
                name,
                CharDevDescriptor {
                    major,
                    minor: minor as u64,
                },
                FilePermissions::from_bits_retain(0o660),
            )
            .is_err()
        {
            return None;
        }
    }
    Some(minor)
}

/// Appends one raw HID report to `/dev/hidraw<minor>` without mutating `(vendor, product)`.
pub fn push_raw_report_for(minor: usize, report: &[u8]) {
    if report.is_empty() {
        return;
    }
    let state = {
        let guard = registry_lock().lock_save_irq();
        guard
            .as_ref()
            .and_then(|reg| reg.devices.get(minor))
            .cloned()
    };
    if let Some(st_cv) = state {
        st_cv.update(|st| {
            let _ = st.ring.push(report);
            WakeupType::All
        });
    }
}

/// Appends one raw HID report from a USB Interrupt IN endpoint into `/dev/hidraw0`.
#[allow(dead_code)]
pub fn push_raw_report(vendor: u16, product: u16, report: &[u8]) {
    if report.is_empty() {
        return;
    }
    let _ = ensure_driver_initialized();
    let state = {
        let guard = registry_lock().lock_save_irq();
        guard.as_ref().and_then(|reg| reg.devices.first()).cloned()
    };
    if let Some(st_cv) = state {
        st_cv.update(|st| {
            if !st.claimed {
                st.vendor = vendor;
                st.product = product;
                st.claimed = true;
            }
            let _ = st.ring.push(report);
            WakeupType::All
        });
    }
}

struct HidrawFileOps {
    state: Arc<CondVar<HidrawState>>,
}

#[async_trait]
impl FileOps for HidrawFileOps {
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let max_len = count.min(HIDRAW_MAX_REPORT_BYTES);
        loop {
            let mut tmp = vec![0u8; max_len];
            let mut popped = None;
            self.state.update(|st| {
                popped = st.ring.pop(&mut tmp);
                WakeupType::None
            });
            if let Some(n) = popped {
                copy_to_user_slice(&tmp[..n], buf).await?;
                return Ok(n);
            }
            if ctx.flags.contains(OpenFlags::O_NONBLOCK) {
                return Err(KernelError::TryAgain);
            }
            self.poll_read_ready().await?;
        }
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let state = self.state.clone();
        Box::pin(async move {
            state
                .wait_until(|st| (!st.ring.is_empty()).then_some(()))
                .await;
            Ok(())
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if request == HIDRAW_IOC_GRAWINFO {
            let (vendor, product) = {
                let mut pair = (0u16, 0u16);
                self.state.update(|st| {
                    pair = (st.vendor, st.product);
                    WakeupType::None
                });
                pair
            };
            let info = encode_hidraw_devinfo(HIDRAW_BUS_USB, vendor, product);
            copy_to_user_slice(&info, UA::from_value(argp)).await?;
            return Ok(0);
        }
        Err(KernelError::NotATty)
    }
}

struct HidrawOpenable(Arc<CondVar<HidrawState>>);

impl OpenableDevice for HidrawOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(HidrawFileOps {
                state: self.0.clone(),
            }),
            flags,
        )))
    }
}

struct HidrawCharDev;

impl CharDriver for HidrawCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        let idx = usize::try_from(minor).ok()?;
        let guard = registry_lock().lock_save_irq();
        let dev = guard.as_ref()?.devices.get(idx)?.clone();
        Some(Arc::new(HidrawOpenable(dev)))
    }
}
