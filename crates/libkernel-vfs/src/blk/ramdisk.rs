//! RAM-backed block device implementation.

use crate::BlockDevice;
use alloc::boxed::Box;
use async_trait::async_trait;
use libkernel_core::{
    CpuOps,
    error::{IoError, KernelError, Result},
};
use libkernel_memory::{PAGE_SIZE, address_space::MappedRegion};
use libkernel_sync::spinlock::SpinLockIrq;

/// A block device backed by a region of RAM.
pub struct RamdiskBlkDev<C: CpuOps> {
    region: SpinLockIrq<MappedRegion, C>,
    num_blocks: u64,
}

const BLOCK_SIZE: usize = PAGE_SIZE;

impl<C: CpuOps> RamdiskBlkDev<C> {
    /// Creates a new ramdisk over an exclusively owned, page-multiple mapped
    /// memory region.
    pub fn new(region: MappedRegion) -> Result<Self> {
        if !region.len().is_multiple_of(BLOCK_SIZE) {
            return Err(KernelError::InvalidValue);
        }

        let num_blocks = (region.len() / BLOCK_SIZE) as u64;

        Ok(Self {
            region: SpinLockIrq::new(region),
            num_blocks,
        })
    }

    fn checked_byte_range(&self, block_id: u64, len: usize) -> Result<core::ops::Range<usize>> {
        if !len.is_multiple_of(BLOCK_SIZE) {
            return Err(KernelError::InvalidValue);
        }
        let num_blocks = (len / BLOCK_SIZE) as u64;
        let end_block = block_id
            .checked_add(num_blocks)
            .ok_or(IoError::OutOfBounds)?;
        if end_block > self.num_blocks {
            return Err(IoError::OutOfBounds.into());
        }
        let start = usize::try_from(block_id)
            .ok()
            .and_then(|b| b.checked_mul(BLOCK_SIZE))
            .ok_or(IoError::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(IoError::OutOfBounds)?;
        Ok(start..end)
    }
}

#[async_trait]
impl<C: CpuOps> BlockDevice for RamdiskBlkDev<C> {
    /// Read one or more blocks starting at `block_id`.
    /// The `buf` length must be a multiple of `block_size`.
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let range = self.checked_byte_range(block_id, buf.len())?;
        let guard = self.region.lock_save_irq();
        let src = guard.as_slice().get(range).ok_or(IoError::OutOfBounds)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    /// Write one or more blocks starting at `block_id`.
    /// The `buf` length must be a multiple of `block_size`.
    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let range = self.checked_byte_range(block_id, buf.len())?;
        let mut guard = self.region.lock_save_irq();
        let dst = guard
            .as_slice_mut()
            .get_mut(range)
            .ok_or(IoError::OutOfBounds)?;
        dst.copy_from_slice(buf);
        Ok(())
    }

    /// The size of a single block in bytes.
    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.num_blocks * BLOCK_SIZE as u64)
    }

    /// Flushes any caches to the underlying device.
    async fn sync(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libkernel_core::test::MockCpuOps;

    #[tokio::test]
    async fn ramdisk_read_write_and_bounds() {
        let region = MappedRegion::from_zeroed_for_test(2 * BLOCK_SIZE);
        let dev = RamdiskBlkDev::<MockCpuOps>::new(region).expect("valid page multiple");
        assert_eq!(dev.block_size(), BLOCK_SIZE);
        assert_eq!(dev.size_bytes(), Some((2 * BLOCK_SIZE) as u64));

        let payload = alloc::vec![0xABu8; BLOCK_SIZE];
        dev.write(1, &payload).await.unwrap();

        let mut out = alloc::vec![0u8; BLOCK_SIZE];
        dev.read(1, &mut out).await.unwrap();
        assert_eq!(out, payload);

        // Unwritten block 0 stays zero.
        dev.read(0, &mut out).await.unwrap();
        assert!(out.iter().all(|&b| b == 0));

        // Out-of-bounds, overflow, and non-multiple lengths fail cleanly.
        assert!(dev.read(2, &mut out).await.is_err());
        assert!(dev.read(u64::MAX, &mut out).await.is_err());
        assert!(dev.write(0, &[1u8; 7]).await.is_err());
        dev.sync().await.unwrap();

        // Non-page-multiple region is rejected cleanly.
        let bad = MappedRegion::from_zeroed_for_test(BLOCK_SIZE + 1);
        assert!(RamdiskBlkDev::<MockCpuOps>::new(bad).is_err());
    }
}
