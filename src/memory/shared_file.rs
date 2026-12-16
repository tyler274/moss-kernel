//! Shared file-backed memory mapping (`MAP_SHARED`) with beyond-EOF `SIGBUS`
//! detection and writeback for `msync(2)` / `munmap(2)`.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::any::Any;
use libkernel::{
    error::{IoError, Result},
    fs::{Inode, InodeId},
    memory::{PAGE_SIZE, page::PageFrame, proc_vm::vmarea::SharedAnonBacking},
};

use crate::{
    memory::{PAGE_ALLOC, page::ClaimedPage},
    sync::SpinLock,
};

static SHARED_FILE_BACKINGS: SpinLock<BTreeMap<InodeId, Weak<SharedFileBacking>>> =
    SpinLock::new(BTreeMap::new());

/// Looks up or creates the canonical `SharedFileBacking` for `inode`.
pub fn get_or_create_shared_file_backing(inode: Arc<dyn Inode>) -> Arc<SharedFileBacking> {
    let id = inode.id();
    let mut reg = SHARED_FILE_BACKINGS.lock_save_irq();
    reg.retain(|_, w| w.strong_count() > 0);
    if let Some(existing) = reg.get(&id).and_then(Weak::upgrade) {
        return existing;
    }
    let backing = Arc::new_cyclic(|me| SharedFileBacking {
        weak_self: me.clone(),
        inode,
        pages: SpinLock::new(BTreeMap::new()),
    });
    reg.insert(id, Arc::downgrade(&backing));
    backing
}

/// Canonical page cache backing for `MAP_SHARED` regular-file mappings.
pub struct SharedFileBacking {
    weak_self: Weak<Self>,
    inode: Arc<dyn Inode>,
    pages: SpinLock<BTreeMap<usize, ClaimedPage>>,
}

impl SharedFileBacking {
    /// Returns the owning filesystem ID for `MS_NOEXEC` enforcement.
    #[inline]
    pub fn fs_id(&self) -> u64 {
        self.inode.id().fs_id()
    }

    /// Returns an owned `Arc<Self>` handle to this backing.
    pub fn arc_self(&self) -> Arc<Self> {
        self.weak_self
            .upgrade()
            .expect("SharedFileBacking accessed while live must upgrade")
    }
    /// Ensures the page at `file_offset` (page-aligned) is loaded from the inode
    /// unless `file_offset` lies strictly beyond EOF, in which case `IoError::OutOfBounds`
    /// is returned so the fault handler raises `SIGBUS`.
    pub async fn ensure_page_and_claim(&self, file_offset: usize) -> Result<PageFrame> {
        let file_size = self.inode.getattr().await?.size;
        let eof_limit = file_size
            .div_ceil(PAGE_SIZE as u64)
            .saturating_mul(PAGE_SIZE as u64);
        if (file_offset as u64) >= eof_limit {
            return Err(IoError::OutOfBounds.into());
        }

        if let Some(frame) = self.try_claim_existing(file_offset) {
            return Ok(frame);
        }

        let mut loaded = ClaimedPage::alloc_zeroed()?;
        let valid_bytes = (file_size - file_offset as u64).min(PAGE_SIZE as u64) as usize;
        if valid_bytes > 0 {
            let mut done = 0usize;
            while done < valid_bytes {
                let n = self
                    .inode
                    .read_at(
                        (file_offset + done) as u64,
                        &mut loaded.as_slice_mut()[done..valid_bytes],
                    )
                    .await?;
                if n == 0 {
                    break;
                }
                done += n;
            }
        }

        let mut pages = self.pages.lock_save_irq();
        let entry = pages.entry(file_offset).or_insert(loaded);
        Ok(clone_page_frame(entry))
    }

    fn try_claim_existing(&self, file_offset: usize) -> Option<PageFrame> {
        let pages = self.pages.lock_save_irq();
        pages.get(&file_offset).map(clone_page_frame)
    }

    /// Writes back all cached pages whose file offset falls in `[start_off, start_off + len)`
    /// clamped to the current inode size.
    pub async fn sync_range(&self, start_off: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end_off = start_off.saturating_add(len);
        let file_size = self.inode.getattr().await?.size;

        let snapshot: Vec<(usize, Vec<u8>)> = {
            let pages = self.pages.lock_save_irq();
            pages
                .range(start_off..end_off)
                .filter_map(|(&off, page)| {
                    if (off as u64) >= file_size {
                        return None;
                    }
                    let valid = (file_size - off as u64).min(PAGE_SIZE as u64) as usize;
                    Some((off, page.as_slice()[..valid].to_vec()))
                })
                .collect()
        };

        for (off, bytes) in snapshot {
            let mut written = 0usize;
            while written < bytes.len() {
                let n = self
                    .inode
                    .write_at((off + written) as u64, &bytes[written..])
                    .await?;
                if n == 0 {
                    break;
                }
                written += n;
            }
        }
        Ok(())
    }
}

impl SharedAnonBacking for SharedFileBacking {
    fn claim_page(&self, offset: usize) -> Result<PageFrame> {
        // Synchronous path only used when the page is already cached; uncached
        // file pages go through `ensure_page_and_claim` via `FaultResolution::Deferred`.
        self.try_claim_existing(offset)
            .ok_or(libkernel::error::KernelError::TryAgain)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

fn clone_page_frame(page: &ClaimedPage) -> PageFrame {
    // SAFETY: Canonical frame is held alive under `self.pages` lock; cloning
    // increments its refcount and transfers one owned reference to caller.
    let allocation = unsafe {
        PAGE_ALLOC
            .get()
            .unwrap()
            .alloc_from_region(page.pa().to_pfn().as_phys_range())
    };
    let claimed = allocation.clone().leak();
    allocation.leak();
    claimed.start_address().to_pfn()
}
