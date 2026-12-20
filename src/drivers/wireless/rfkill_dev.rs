#![forbid(unsafe_code)]
#![allow(dead_code)]

//! `/dev/rfkill` character device backed by [`libkernel_wireless::rfkill`].
//!
//! Speaks the standard 8-byte Linux `struct rfkill_event` ABI (v0/v1). Reads
//! emit the initial `Add` snapshots for Wi-Fi (`idx = 0`) and Bluetooth
//! (`idx = 1`) followed by subsequent change events from a bounded ring.
//! Writes require `euid == 0` or `CAP_NET_ADMIN`, reject `Add`/`Del` or
//! malformed frames, and update only `soft` state (never clearing a hardware
//! kill switch).

use alloc::{boxed::Box, collections::VecDeque, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_wireless::{RFKILL_EVENT_SIZE_V1, RfkillError, RfkillEvent};
use log::info;

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs, wireless},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sched::current_work,
    sync::SpinLock,
};

/// Maximum queued `/dev/rfkill` transition events retained between reads.
const MAX_RFKILL_QUEUE_EVENTS: usize = 64;

static RFKILL_EVENT_QUEUE: SpinLock<VecDeque<RfkillEvent>> = SpinLock::new(VecDeque::new());
static RFKILL_CHARDEV_REGISTERED: AtomicBool = AtomicBool::new(false);

fn map_rfkill_error(err: RfkillError) -> KernelError {
    match err {
        RfkillError::BufferTooShort
        | RfkillError::InvalidType
        | RfkillError::InvalidOperation
        | RfkillError::InvalidFlag
        | RfkillError::UnknownIndex
        | RfkillError::UnsupportedWriteOp => KernelError::InvalidValue,
    }
}

fn require_net_admin() -> Result<()> {
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

/// Appends one transition event to the bounded `/dev/rfkill` event queue.
///
/// Must never be called while holding `wireless::RFKILL`.
pub fn record_rfkill_event(event: RfkillEvent) {
    let mut q = RFKILL_EVENT_QUEUE.lock_save_irq();
    if q.len() >= MAX_RFKILL_QUEUE_EVENTS {
        let _ = q.pop_front();
    }
    q.push_back(event);
}

/// Returns the current number of queued transition events.
pub fn queued_event_count() -> usize {
    RFKILL_EVENT_QUEUE.lock_save_irq().len()
}

struct RfkillFileOps {
    pending: VecDeque<RfkillEvent>,
}

impl RfkillFileOps {
    fn new() -> Self {
        let snap = wireless::rfkill_snapshot_events();
        let mut pending = VecDeque::with_capacity(2);
        pending.push_back(snap[0]);
        pending.push_back(snap[1]);
        Self { pending }
    }

    fn drain_global_events(&mut self) {
        let mut global = RFKILL_EVENT_QUEUE.lock_save_irq();
        while let Some(ev) = global.pop_front() {
            if self.pending.len() >= MAX_RFKILL_QUEUE_EVENTS + 2 {
                let _ = self.pending.pop_front();
            }
            self.pending.push_back(ev);
        }
    }
}

#[async_trait]
impl FileOps for RfkillFileOps {
    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        if count < RFKILL_EVENT_SIZE_V1 {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, count)?;
        self.drain_global_events();

        let max_events = count / RFKILL_EVENT_SIZE_V1;
        let mut out = Vec::with_capacity(max_events.min(self.pending.len()) * RFKILL_EVENT_SIZE_V1);
        for _ in 0..max_events {
            let Some(ev) = self.pending.pop_front() else {
                break;
            };
            out.extend_from_slice(&ev.encode());
        }
        if out.is_empty() {
            return Ok(0);
        }
        copy_to_user_slice(&out, buf).await?;
        Ok(out.len())
    }

    async fn writeat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        require_net_admin()?;
        if count < RFKILL_EVENT_SIZE_V1 {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, RFKILL_EVENT_SIZE_V1)?;
        let mut raw = [0u8; RFKILL_EVENT_SIZE_V1];
        copy_from_user_slice(buf, &mut raw).await?;
        let ev = RfkillEvent::decode(&raw).map_err(map_rfkill_error)?;
        wireless::apply_rfkill_write_event(&ev).map_err(map_rfkill_error)?;
        Ok(RFKILL_EVENT_SIZE_V1)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, _request: usize, _argp: usize) -> Result<usize> {
        Err(KernelError::NotATty)
    }
}

struct RfkillDevNode;

impl OpenableDevice for RfkillDevNode {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(RfkillFileOps::new()),
            flags,
        )))
    }
}

struct RfkillCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for RfkillCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.dev.clone())
        } else {
            None
        }
    }
}

/// Registers `/dev/rfkill` with a dynamically allocated major number.
///
/// Idempotent across repeated calls.
pub fn rfkill_chardev_init(dm: &mut DriverManager) -> Result<()> {
    if RFKILL_CHARDEV_REGISTERED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let major = dm._allocate_major();
    let res = dm
        .register_char_driver(
            major,
            Arc::new(RfkillCharDriver {
                dev: Arc::new(RfkillDevNode),
            }),
        )
        .and_then(|()| {
            devfs().mknod(
                "rfkill".to_string(),
                CharDevDescriptor { major, minor: 0 },
                FilePermissions::from_bits_retain(0o644),
            )
        });
    if res.is_err() {
        RFKILL_CHARDEV_REGISTERED.store(false, Ordering::Release);
        return res;
    }
    info!("rfkill: registered /dev/rfkill (major={major}, minor=0, blocked by default)");
    Ok(())
}
