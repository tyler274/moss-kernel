//! Pure-safe `/dev/hidraw0` character device exposing raw USB HID reports (`M6.8c`).
//!
//! Uses `dm._allocate_major()` so `ReservedMajors` in `src/drivers/mod.rs` stays untouched.

use alloc::{boxed::Box, sync::Arc, vec};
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
    sync::{CondVar, OnceLock},
};

const HIDRAW_RING_CAP: usize = 32;
const HIDRAW_MAX_REPORT_BYTES: usize = 64;

struct HidrawState {
    ring: HidrawRing<HIDRAW_RING_CAP, HIDRAW_MAX_REPORT_BYTES>,
    vendor: u16,
    product: u16,
}

static HIDRAW0_STATE: OnceLock<Arc<CondVar<HidrawState>>> = OnceLock::new();
static HIDRAW0_REGISTERED: OnceLock<bool> = OnceLock::new();

fn hidraw0_state() -> &'static Arc<CondVar<HidrawState>> {
    HIDRAW0_STATE.get_or_init(|| {
        Arc::new(CondVar::new(HidrawState {
            ring: HidrawRing::new(),
            vendor: 0,
            product: 0,
        }))
    })
}

/// Ensures `/dev/hidraw0` is registered in `devfs` and `DM` (idempotent).
pub fn ensure_hidraw0() {
    HIDRAW0_REGISTERED.get_or_init(|| {
        let state = hidraw0_state().clone();
        let major = {
            let mut dm = DM.lock_save_irq();
            let maj = dm._allocate_major();
            if dm
                .register_char_driver(maj, Arc::new(HidrawCharDev { state }))
                .is_err()
            {
                return false;
            }
            maj
        };
        devfs()
            .mknod(
                "hidraw0".into(),
                CharDevDescriptor { major, minor: 0 },
                FilePermissions::from_bits_retain(0o660),
            )
            .is_ok()
    });
}

/// Appends one raw HID report from a USB Interrupt IN endpoint into `/dev/hidraw0`.
pub fn push_raw_report(vendor: u16, product: u16, report: &[u8]) {
    if report.is_empty() {
        return;
    }
    hidraw0_state().update(|st| {
        st.vendor = vendor;
        st.product = product;
        let _ = st.ring.push(report);
        WakeupType::All
    });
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

struct HidrawCharDev {
    state: Arc<CondVar<HidrawState>>,
}

impl CharDriver for HidrawCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(Arc::new(HidrawOpenable(self.state.clone())))
        } else {
            None
        }
    }
}
