//! Parser fuzz harnesses for libkernel (`M7.5a`).
//!
//! Each public function takes raw fuzzer bytes and must return normally for
//! every input: malformed images are expected to be rejected with an error,
//! never to panic, overflow, hang or allocate without bound. The `fuzz_targets/`
//! binaries wrap these in libFuzzer; `tests/replay.rs` replays the checked-in
//! corpora under plain `cargo test` so CI exercises the same code paths
//! without a sanitizer toolchain.
//!
//! Coverage notes: the seccomp cBPF validator lives in the kernel binary
//! (`src/process/seccomp.rs`), not in a `libkernel-*` crate, so it has no
//! target here.

use async_trait::async_trait;
use libkernel_core::error::Result;
use libkernel_vfs::{BlockDevice, FileType, Inode, blk::buffer::BlockBuffer};
use std::{cell::RefCell, future::Future, sync::Arc};

/// Largest image fed to a filesystem target; bigger inputs are truncated.
pub const MAX_IMAGE_BYTES: usize = 4 << 20;
/// Directory entries visited per directory.
const MAX_DIR_ENTRIES: usize = 24;
/// Total inodes visited per image.
const MAX_INODES: usize = 96;
/// Maximum directory depth walked.
const MAX_DEPTH: u8 = 4;

thread_local! {
    static RT: RefCell<tokio::runtime::Runtime> = RefCell::new(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio runtime"),
    );
}

fn block_on<F: Future>(fut: F) -> F::Output {
    RT.with(|rt| rt.borrow().block_on(fut))
}

/// Read-only in-memory block device. Reads past the end of the image return
/// zeroes, like a sparse disk.
struct MemDev(Vec<u8>);

#[async_trait]
impl BlockDevice for MemDev {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(block_id)
            .ok()
            .and_then(|b| b.checked_mul(512));
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = start
                .and_then(|s| s.checked_add(i))
                .and_then(|o| self.0.get(o).copied())
                .unwrap_or(0);
        }
        Ok(())
    }

    async fn write(&self, _block_id: u64, _buf: &[u8]) -> Result<()> {
        Err(libkernel_core::error::KernelError::NotSupported)
    }

    fn block_size(&self) -> usize {
        512
    }

    async fn sync(&self) -> Result<()> {
        Ok(())
    }
}

fn device(data: &[u8]) -> BlockBuffer {
    let len = data.len().min(MAX_IMAGE_BYTES);
    BlockBuffer::new(Box::new(MemDev(data[..len].to_vec())))
}

/// Walks the tree below `inode`, exercising `getattr`, `readdir`, `lookup`,
/// `read_at` and `readlink` with bounded work.
async fn walk(inode: Arc<dyn Inode>, depth: u8, budget: &mut usize) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;

    let Ok(attr) = inode.getattr().await else {
        return;
    };
    match attr.file_type {
        FileType::Directory if depth < MAX_DEPTH => {
            let Ok(mut stream) = inode.readdir(0).await else {
                return;
            };
            let mut names = Vec::new();
            while names.len() < MAX_DIR_ENTRIES {
                match stream.next_entry().await {
                    Ok(Some(d)) => names.push(d.name),
                    _ => break,
                }
            }
            for name in names {
                if name == "." || name == ".." {
                    continue;
                }
                if let Ok(child) = inode.lookup(&name).await {
                    Box::pin(walk(child, depth + 1, budget)).await;
                }
            }
        }
        FileType::File => {
            let mut buf = [0u8; 4096];
            let _ = inode.read_at(0, &mut buf).await;
            // Probe a far offset and an offset near the end of the file.
            let _ = inode.read_at(attr.size.saturating_sub(7), &mut buf).await;
            let _ = inode.read_at(u64::MAX - 4096, &mut buf).await;
        }
        FileType::Symlink => {
            let _ = inode.readlink().await;
        }
        _ => {}
    }
}

async fn mount_and_walk(root: Result<Arc<dyn Inode>>) {
    if let Ok(root) = root {
        let mut budget = MAX_INODES;
        walk(root, 0, &mut budget).await;
    }
}

/// Mounts `data` as SquashFS 4.0 and walks the tree.
pub fn squashfs_mount(data: &[u8]) {
    use libkernel_fs_squashfs::SquashFs;
    use libkernel_vfs::Filesystem;
    block_on(async {
        if let Ok(fs) = SquashFs::new(device(data), 1).await {
            let _ = fs.statfs().await;
            mount_and_walk(fs.root_inode().await).await;
        }
    });
}

/// Mounts `data` as FAT32 and walks the tree.
pub fn fat32_mount(data: &[u8]) {
    use libkernel_fs_fat32::Fat32Filesystem;
    use libkernel_vfs::Filesystem;
    block_on(async {
        if let Ok(fs) = Fat32Filesystem::new(device(data), 1).await {
            let _ = fs.statfs().await;
            mount_and_walk(fs.root_inode().await).await;
        }
    });
}

/// Mounts `data` as ext4 (read-only use) and walks the tree.
pub fn ext4_mount(data: &[u8]) {
    use libkernel_core::test::MockCpuOps;
    use libkernel_fs_ext4::Ext4Filesystem;
    use libkernel_vfs::Filesystem;
    block_on(async {
        if let Ok(fs) = Ext4Filesystem::<MockCpuOps>::new(device(data), 1).await {
            let _ = fs.statfs().await;
            mount_and_walk(fs.root_inode().await).await;
        }
    });
}

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn u8(&mut self) -> u8 {
        let (&b, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        b
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    fn u64(&mut self) -> u64 {
        u64::from(self.u32()) | (u64::from(self.u32()) << 32)
    }
}

/// Drives the PCI ECAM / BAR / MSI / NVMe-ring / DMA helpers with raw fields
/// and checks their documented invariants.
pub fn pci_ecam(data: &[u8]) {
    use libkernel_pci::*;
    let mut r = Bytes(data);

    let seg = EcamSegment {
        base_phys: r.u64(),
        segment: r.u16(),
        start_bus: r.u8(),
        end_bus: r.u8(),
    };
    let (bus, dev, func) = (r.u8(), r.u8(), r.u8());
    let bdf_segment = if r.u8() & 1 == 0 {
        seg.segment
    } else {
        r.u16()
    };
    let offset = r.u16();
    if let Some(bdf) = PciBdf::new(bdf_segment, bus, dev, func) {
        if let Some(addr) = seg.config_phys_addr(bdf, offset) {
            assert!(addr >= seg.base_phys);
            assert_eq!(offset % 4, 0);
            assert!(offset < 4096);
            assert!(bdf.bus >= seg.start_bus && bdf.bus <= seg.end_bus);
        }
    } else {
        assert!(dev >= 32 || func >= 8);
    }

    if let Some(PciBar::Memory { size, .. }) = decode_memory_bar(r.u32(), r.u32(), r.u32(), r.u32())
    {
        assert!(size.is_power_of_two());
    }

    let (apic, vector) = (r.u8(), r.u8());
    assert_eq!(
        encode_x86_msi_message(apic, vector).is_some(),
        (32..255).contains(&vector)
    );

    let depth = r.u16();
    if let Some(mut ring) = NvmeQueueRing::new(depth) {
        for _ in 0..(r.u8() as usize * 4) {
            if r.u8() & 1 == 0 {
                let (slot, cid) = ring.alloc_submission();
                assert!(slot < depth && cid != 0);
            } else {
                assert!(ring.advance_cq_head() < depth);
            }
        }
    } else {
        assert!(depth < 2 || !depth.is_power_of_two());
    }

    let (addr, len) = (r.u64(), r.u32() as usize);
    if let Some(pages) = dma_page_count(addr, len) {
        assert!(pages >= 1);
        assert!(pages as u128 * 4096 >= len as u128);
    }
}
