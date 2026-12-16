//! Transport-agnostic VirtIO block device driver implementing Moss's `BlockDevice`.

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use libkernel::{
    error::{IoError, KernelError, Result},
    fs::BlockDevice,
    memory::PAGE_SIZE,
};
use log::info;
use virtio_drivers::device::blk::{BlkReq, BlkResp, SECTOR_SIZE, VirtIOBlk};

use super::StrictTransport;
use crate::{
    drivers::{DM, Driver, virtio_hal::VirtioHal},
    interrupts::{
        ClaimedInterrupt, InterruptConfig, InterruptDescriptor, InterruptHandler, TriggerMode,
        get_interrupt_root,
    },
    sync::SpinLock,
};

/// Logical block size exposed to Moss's `BlockBuffer` / `Ext4Filesystem` (`4 KiB`).
const BLOCK_SIZE: usize = PAGE_SIZE;
/// Number of 512-byte VirtIO sectors per 4 KiB logical block.
const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64;
/// Upper bound per VirtIO descriptor chain (`64 KiB` = 16 blocks = 128 sectors).
const MAX_CHUNK_BYTES: usize = 64 * 1024;

const _: () = {
    assert!(BLOCK_SIZE.is_multiple_of(SECTOR_SIZE));
    assert!(MAX_CHUNK_BYTES.is_multiple_of(BLOCK_SIZE));
};

struct BlkState {
    blk: VirtIOBlk<VirtioHal, StrictTransport>,
    /// Persistent heap-allocated request/response headers in `PAGE_OFFSET`
    /// so DMA physical addresses are always direct-mapped and page-contained.
    req: Box<BlkReq>,
    resp: Box<BlkResp>,
}

/// VirtIO block device backed by either `MmioTransport` or `PciTransport`.
///
/// Each request is submitted and completed atomically without suspending across
/// `.await`, guaranteeing cancellation safety and zero DMA use-after-free or
/// orphaned virtqueue tokens even when a faulting thread is terminated by
/// `exit_group` mid-I/O.
pub struct VirtioBlkDevice {
    state: SpinLock<BlkState>,
    num_blocks: u64,
    readonly: bool,
    irq_count: AtomicU64,
    _claimed_irq: Option<ClaimedInterrupt>,
}

// SAFETY: `BlkState` is serialized through `SpinLock` and only holds MMIO/PCI
// transport handles and DMA buffers in kernel direct-mapped memory.
unsafe impl Send for VirtioBlkDevice {}
unsafe impl Sync for VirtioBlkDevice {}

impl VirtioBlkDevice {
    /// Initializes a `VirtioBlkDevice`, optionally claiming an IOAPIC/GIC SPI IRQ.
    pub fn attach(
        transport: StrictTransport,
        irq: Option<usize>,
        label: &str,
    ) -> Result<Arc<Self>> {
        let blk = VirtIOBlk::<VirtioHal, _>::new(transport)
            .map_err(|_| KernelError::Other("virtio-blk init failed"))?;
        let capacity_sectors = blk.capacity();
        let num_blocks = capacity_sectors / SECTORS_PER_BLOCK;
        let readonly = blk.readonly();

        let make_state = |blk| {
            SpinLock::new(BlkState {
                blk,
                req: Box::new(BlkReq::default()),
                resp: Box::new(BlkResp::default()),
            })
        };

        let mut blk_slot = Some(blk);
        let mut effective_irq = irq;

        let device = if let Some(gsi) = irq
            && let Some(root_irq) = get_interrupt_root()
        {
            blk_slot.as_mut().unwrap().enable_interrupts();
            match root_irq.claim_interrupt(
                InterruptConfig {
                    descriptor: InterruptDescriptor::Spi(gsi),
                    trigger: TriggerMode::EdgeRising,
                },
                |claimed| Self {
                    state: make_state(blk_slot.take().unwrap()),
                    num_blocks,
                    readonly,
                    irq_count: AtomicU64::new(0),
                    _claimed_irq: Some(claimed),
                },
            ) {
                Ok(dev) => dev,
                Err(KernelError::InUse) => {
                    // Shared legacy PCI INTx line already claimed by another device;
                    // fall back cleanly to polled VirtIO completions until MSI-X is wired.
                    let mut blk = blk_slot.take().unwrap();
                    blk.disable_interrupts();
                    effective_irq = None;
                    Arc::new(Self {
                        state: make_state(blk),
                        num_blocks,
                        readonly,
                        irq_count: AtomicU64::new(0),
                        _claimed_irq: None,
                    })
                }
                Err(e) => return Err(e),
            }
        } else {
            let mut blk = blk_slot.take().unwrap();
            blk.disable_interrupts();
            Arc::new(Self {
                state: make_state(blk),
                num_blocks,
                readonly,
                irq_count: AtomicU64::new(0),
                _claimed_irq: None,
            })
        };

        DM.lock_save_irq().insert_driver(device.clone());

        info!(
            "virtio-blk online ({label}): {} sectors ({} MiB, {}x{}B blocks, {}, irq={:?})",
            capacity_sectors,
            (capacity_sectors * SECTOR_SIZE as u64) / (1024 * 1024),
            num_blocks,
            BLOCK_SIZE,
            if readonly { "ro" } else { "rw" },
            effective_irq,
        );

        Ok(device)
    }

    /// Number of completed device interrupts observed by this block device.
    #[allow(dead_code)]
    pub fn irq_count(&self) -> u64 {
        self.irq_count.load(Ordering::Relaxed)
    }

    fn read_blocks_sync(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        if !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(KernelError::InvalidValue);
        }
        let num_blocks = (buf.len() / BLOCK_SIZE) as u64;
        if block_id
            .checked_add(num_blocks)
            .is_none_or(|end| end > self.num_blocks)
        {
            return Err(IoError::OutOfBounds.into());
        }

        let mut cur_sector = block_id * SECTORS_PER_BLOCK;
        for chunk in buf.chunks_mut(MAX_CHUNK_BYTES) {
            let mut st = self.state.lock_save_irq();
            let BlkState { blk, req, resp } = &mut *st;
            // SAFETY: `req`, `chunk`, and `resp` remain live and exclusively
            // borrowed until `complete_read_blocks` returns before releasing `st`.
            let token = unsafe { blk.read_blocks_nb(cur_sector as usize, req, chunk, resp) }
                .map_err(|_| KernelError::Other("virtio-blk read submit failed"))?;
            while blk.peek_used() != Some(token) {
                core::hint::spin_loop();
            }
            // SAFETY: Same buffers passed to `read_blocks_nb`.
            unsafe { blk.complete_read_blocks(token, req, chunk, resp) }
                .map_err(|_| KernelError::Other("virtio-blk read completion failed"))?;

            cur_sector += (chunk.len() / SECTOR_SIZE) as u64;
        }

        Ok(())
    }

    fn write_blocks_sync(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        if self.readonly {
            return Err(KernelError::Other("read-only virtio-blk device"));
        }
        if !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(KernelError::InvalidValue);
        }
        let num_blocks = (buf.len() / BLOCK_SIZE) as u64;
        if block_id
            .checked_add(num_blocks)
            .is_none_or(|end| end > self.num_blocks)
        {
            return Err(IoError::OutOfBounds.into());
        }

        let mut cur_sector = block_id * SECTORS_PER_BLOCK;
        for chunk in buf.chunks(MAX_CHUNK_BYTES) {
            let mut st = self.state.lock_save_irq();
            let BlkState { blk, req, resp } = &mut *st;
            // SAFETY: `req`, `chunk`, and `resp` remain live and exclusively
            // borrowed until `complete_write_blocks` returns before releasing `st`.
            let token = unsafe { blk.write_blocks_nb(cur_sector as usize, req, chunk, resp) }
                .map_err(|_| KernelError::Other("virtio-blk write submit failed"))?;
            while blk.peek_used() != Some(token) {
                core::hint::spin_loop();
            }
            // SAFETY: Same buffers passed to `write_blocks_nb`.
            unsafe { blk.complete_write_blocks(token, req, chunk, resp) }
                .map_err(|_| KernelError::Other("virtio-blk write completion failed"))?;

            cur_sector += (chunk.len() / SECTOR_SIZE) as u64;
        }

        Ok(())
    }

    fn flush_sync(&self) -> Result<()> {
        if self.readonly {
            return Ok(());
        }
        self.state
            .lock_save_irq()
            .blk
            .flush()
            .map_err(|_| KernelError::Other("virtio-blk flush failed"))
    }
}

impl Driver for VirtioBlkDevice {
    fn name(&self) -> &'static str {
        "virtio-blk"
    }
}

impl InterruptHandler for VirtioBlkDevice {
    fn handle_irq(&self, _desc: InterruptDescriptor) {
        let status = self.state.lock_save_irq().blk.ack_interrupt();
        if !status.is_empty() {
            self.irq_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Owned `BlockDevice` handle backed by a shared `Arc<VirtioBlkDevice>`.
pub struct VirtioBlkHandle(pub Arc<VirtioBlkDevice>);

#[async_trait]
impl BlockDevice for VirtioBlkHandle {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_blocks_sync(block_id, buf)
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        self.0.write_blocks_sync(block_id, buf)
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.0.num_blocks * BLOCK_SIZE as u64)
    }

    async fn sync(&self) -> Result<()> {
        self.0.flush_sync()
    }
}
