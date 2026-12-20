//! Block I/O buffer management.

use core::mem;

use crate::BlockDevice;
use libkernel_core::{
    error::{IoError, Result},
    pod::{self, Pod},
};

use alloc::{boxed::Box, vec, vec::Vec};

/// A buffer that provides byte-level access to an underlying BlockDevice.
///
/// This layer handles the logic of translating byte offsets and lengths into
/// block-based operations, including handling requests that span multiple
/// blocks or are not aligned to block boundaries.
///
/// TODO: Cache blocks.
pub struct BlockBuffer {
    dev: Box<dyn BlockDevice>,
    block_size: usize,
}

impl BlockBuffer {
    /// Creates a new `BlockBuffer` that wraps the given block device.
    pub fn new(dev: Box<dyn BlockDevice>) -> Self {
        let block_size = dev.block_size();

        Self { dev, block_size }
    }

    async fn read_blocks(&self, offset: u64, len: usize) -> Result<(Vec<u8>, usize)> {
        let block_size = self.block_size as u64;
        if block_size == 0 {
            return Err(IoError::OutOfBounds.into());
        }

        let end_offset = offset.checked_add(len as u64).ok_or(IoError::OutOfBounds)?;
        let start_block = offset / block_size;
        let end_block = (end_offset - 1) / block_size;
        let num_blocks = end_block - start_block + 1;
        let temp_len = usize::try_from(num_blocks)
            .ok()
            .and_then(|n| n.checked_mul(self.block_size))
            .ok_or(IoError::OutOfBounds)?;

        let mut temp_buf = vec![0u8; temp_len];
        self.dev.read(start_block, &mut temp_buf).await?;

        let start = (offset % block_size) as usize;
        Ok((temp_buf, start))
    }

    /// Reads a sequence of bytes starting at a specific offset.
    pub async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let len = buf.len();
        if len == 0 {
            return Ok(());
        }

        let (temp_buf, start) = self.read_blocks(offset, len).await?;
        let end = start + len;
        buf.copy_from_slice(&temp_buf[start..end]);

        Ok(())
    }

    /// Reads a `Pod` struct directly from the device at a given offset.
    pub async fn read_obj<T: Pod>(&self, offset: u64) -> Result<T> {
        let len = mem::size_of::<T>();
        if len == 0 {
            return Ok(pod::zeroed::<T>());
        }

        let (temp_buf, start) = self.read_blocks(offset, len).await?;
        let (value, _) =
            pod::read_from_prefix::<T>(&temp_buf[start..]).ok_or(IoError::OutOfBounds)?;
        Ok(value)
    }

    /// Writes a sequence of bytes starting at a specific offset.
    ///
    /// NOTE: This is a simple but potentially inefficient implementation that
    /// uses a read-modify-write approach for all writes.
    pub async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let len = buf.len();
        if len == 0 {
            return Ok(());
        }

        let block_size = self.block_size as u64;
        if block_size == 0 {
            return Err(IoError::OutOfBounds.into());
        }

        let end_offset = offset.checked_add(len as u64).ok_or(IoError::OutOfBounds)?;
        let start_block = offset / block_size;
        let end_block = (end_offset - 1) / block_size;
        let num_blocks_to_rw = end_block - start_block + 1;
        let temp_len = usize::try_from(num_blocks_to_rw)
            .ok()
            .and_then(|n| n.checked_mul(self.block_size))
            .ok_or(IoError::OutOfBounds)?;

        let mut temp_buf = vec![0u8; temp_len];

        // Read all affected blocks from the device into our temporary buffer.
        // This preserves the data in the blocks that we are not modifying.
        self.dev.read(start_block, &mut temp_buf).await?;

        // Copy the user's data into the correct position in our temporary
        // buffer.
        let start_in_temp_buf = (offset % block_size) as usize;
        let end_in_temp_buf = start_in_temp_buf + len;

        temp_buf[start_in_temp_buf..end_in_temp_buf].copy_from_slice(buf);

        // Write the entire modified buffer back to the device.
        self.dev.write(start_block, &temp_buf).await?;

        Ok(())
    }

    /// Forwards a sync call to the underlying device.
    pub async fn sync(&self) -> Result<()> {
        self.dev.sync().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct MemBlkDev {
        data: Arc<Mutex<Vec<u8>>>,
        block_size: usize,
    }

    #[async_trait]
    impl BlockDevice for MemBlkDev {
        async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
            let start = usize::try_from(block_id)
                .ok()
                .and_then(|b| b.checked_mul(self.block_size))
                .ok_or(IoError::OutOfBounds)?;
            let end = start.checked_add(buf.len()).ok_or(IoError::OutOfBounds)?;
            let data = self.data.lock().unwrap();
            let slice = data.get(start..end).ok_or(IoError::OutOfBounds)?;
            buf.copy_from_slice(slice);
            Ok(())
        }

        async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
            let start = usize::try_from(block_id)
                .ok()
                .and_then(|b| b.checked_mul(self.block_size))
                .ok_or(IoError::OutOfBounds)?;
            let end = start.checked_add(buf.len()).ok_or(IoError::OutOfBounds)?;
            let mut data = self.data.lock().unwrap();
            let slice = data.get_mut(start..end).ok_or(IoError::OutOfBounds)?;
            slice.copy_from_slice(buf);
            Ok(())
        }

        fn block_size(&self) -> usize {
            self.block_size
        }

        async fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
    #[pod(crate = libkernel_core)]
    struct TestHeader {
        magic: u32,
        seq: u16,
        flags: u16,
    }

    #[tokio::test]
    async fn read_obj_unaligned_and_cross_block() {
        let backing = Arc::new(Mutex::new(vec![0u8; 32]));
        let dev = MemBlkDev {
            data: backing.clone(),
            block_size: 8,
        };
        let bb = BlockBuffer::new(Box::new(dev));

        let hdr = TestHeader {
            magic: 0xDEAD_BEEF,
            seq: 0x1234,
            flags: 0x5678,
        };
        bb.write_at(5, pod::as_bytes(&hdr)).await.unwrap();

        let got: TestHeader = bb.read_obj(5).await.unwrap();
        assert_eq!(got, hdr);

        let mut raw = [0u8; 8];
        bb.read_at(5, &mut raw).await.unwrap();
        assert_eq!(&raw, pod::as_bytes(&hdr));

        // ZST and empty reads/writes succeed without touching blocks.
        let (): () = bb.read_obj(u64::MAX).await.unwrap();
        bb.read_at(u64::MAX, &mut []).await.unwrap();
        bb.write_at(u64::MAX, &[]).await.unwrap();

        // Out-of-bounds and offset overflow fail cleanly.
        assert!(bb.read_obj::<u64>(28).await.is_err());
        assert!(bb.read_obj::<u64>(u64::MAX - 2).await.is_err());
        assert!(bb.write_at(u64::MAX - 2, &[1, 2, 3, 4]).await.is_err());
    }
}
