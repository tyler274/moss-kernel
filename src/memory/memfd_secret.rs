//! `memfd_secret(2)` kernel facade (syscall `447`) backed by
//! [`libkernel::pkru::SecretPagePolicy`] (zero `unsafe`).
//!
//! Secret backing files are private-only, non-executable, barred from
//! `MAP_STACK`, non-swappable, forbidden from `userfaultfd(2)`, sealed against
//! `mprotect(2)` changes, and explicitly zeroized before release on `Drop`.

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use async_trait::async_trait;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::attr::{FileAttr, FilePermissions};
use libkernel::fs::{FileType, Inode, InodeId, OpenFlags};
use libkernel::memory::PAGE_SIZE;
use libkernel::memory::address::UA;
use libkernel::pkru::{SecretMappingError, SecretPagePolicy};

use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;

/// Anonymous file name identifying a `memfd_secret(2)` descriptor.
pub const MEMFD_SECRET_ANON_NAME: &str = "anon_inode:[memfd_secret]";
/// VMA name attached to private `memfd_secret(2)` mappings.
pub const MEMFD_SECRET_VMA_NAME: &str = "[anon:secret]";

const MEMFD_SECRET_FS_ID: u64 = 0x6d65_6d73_6563;
const SCRUB_CHUNK_SIZE: usize = 512;
static NEXT_SECRET_INO: AtomicU64 = AtomicU64::new(1);

/// Maps a [`SecretMappingError`] into the matching [`KernelError`].
pub fn map_secret_err(err: SecretMappingError) -> KernelError {
    match err {
        SecretMappingError::InvalidFlags | SecretMappingError::SizeLimitExceeded => {
            KernelError::InvalidValue
        }
        SecretMappingError::SharedMappingForbidden
        | SecretMappingError::ExecForbidden
        | SecretMappingError::StackMappingForbidden
        | SecretMappingError::SwapForbidden
        | SecretMappingError::UffdForbidden
        | SecretMappingError::Sealed => KernelError::NotPermitted,
    }
}

fn scrub_backing_range(backing: &SharedAnon, start: usize, end: usize) {
    if end <= start {
        return;
    }
    let zeros = [0u8; SCRUB_CHUNK_SIZE];
    let mut off = start;
    while off < end {
        let chunk = (end - off).min(SCRUB_CHUNK_SIZE);
        let _ = backing.write_at(off, &zeros[..chunk]);
        off += chunk;
    }
}

struct MemfdSecretInode {
    id: InodeId,
    backing: Arc<SharedAnon>,
    size: Arc<AtomicUsize>,
}

impl Drop for MemfdSecretInode {
    fn drop(&mut self) {
        // Scrub only when the last fd/VMA reference to the secret inode drops
        // so `close(fd)` after `mmap` does not wipe live private mappings.
        let size = self.size.swap(0, Ordering::AcqRel);
        scrub_backing_range(&self.backing, 0, size);
        self.backing.truncate(0);
    }
}

#[async_trait]
impl Inode for MemfdSecretInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let size = self.size.load(Ordering::Acquire);
        let offset = offset as usize;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = (size - offset).min(buf.len());
        self.backing.read_at(offset, &mut buf[..n]);
        Ok(n)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let size = self.size.load(Ordering::Acquire) as u64;
        Ok(FileAttr {
            id: self.id,
            size,
            block_size: PAGE_SIZE as u32,
            blocks: size.div_ceil(512),
            file_type: FileType::File,
            nlinks: 1,
            permissions: FilePermissions::S_IRUSR | FilePermissions::S_IWUSR,
            ..Default::default()
        })
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct MemfdSecret {
    backing: Arc<SharedAnon>,
    size: Arc<AtomicUsize>,
    _policy: SecretPagePolicy,
}

impl MemfdSecret {
    fn new(policy: SecretPagePolicy) -> (Self, Arc<dyn Inode>) {
        let backing = Arc::new(SharedAnon::new());
        let size = Arc::new(AtomicUsize::new(0));
        let ino = NEXT_SECRET_INO.fetch_add(1, Ordering::Relaxed);
        let inode: Arc<dyn Inode> = Arc::new(MemfdSecretInode {
            id: InodeId::from_fsid_and_inodeid(MEMFD_SECRET_FS_ID, ino),
            backing: backing.clone(),
            size: size.clone(),
        });
        (
            Self {
                backing,
                size,
                _policy: policy,
            },
            inode,
        )
    }

    fn scrub_range(&self, start: usize, end: usize) {
        scrub_backing_range(&self.backing, start, end);
    }
}

#[async_trait]
impl FileOps for MemfdSecret {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some(MEMFD_SECRET_ANON_NAME)
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        // Like Linux `memfd_secret(2)`, secret descriptors are mmap-only.
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn truncate(&mut self, _ctx: &FileCtx, new_size: usize) -> Result<()> {
        self._policy
            .validate_truncate(new_size)
            .map_err(map_secret_err)?;
        let cur_size = self.size.load(Ordering::Acquire);
        if new_size < cur_size {
            self.scrub_range(new_size, cur_size);
            self.backing.truncate(new_size);
        } else if new_size > cur_size {
            let gap = new_size - cur_size;
            let zeros = [0u8; SCRUB_CHUNK_SIZE];
            let mut off = cur_size;
            let mut rem = gap;
            while rem > 0 {
                let chunk = rem.min(SCRUB_CHUNK_SIZE);
                self.backing.write_at(off, &zeros[..chunk])?;
                off += chunk;
                rem -= chunk;
            }
        }
        self.size.store(new_size, Ordering::Release);
        Ok(())
    }
}

/// Handles `memfd_secret(2)` (Linux syscall `447` / `0x1bf` on x86_64 & aarch64).
pub fn sys_memfd_secret(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    let cloexec = SecretPagePolicy::validate_create_flags(flags).map_err(map_secret_err)?;
    let policy = SecretPagePolicy::sealed_non_swappable();
    let (secret, inode) = MemfdSecret::new(policy);
    let mut open_file = OpenFile::new(Box::new(secret), OpenFlags::O_RDWR);
    open_file.set_inode(inode);
    let fd_flags = if cloexec {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    Ok(ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(Arc::new(open_file), fd_flags)?
        .as_raw() as usize)
}
