//! Live `/dev/zram0` compressed block/control character device backed by the
//! pure-safe `#![forbid(unsafe_code)]` [`libkernel_zswap`] crate.
//!
//! Exposes sector-aligned `read`/`write` over the compressed swap device plus
//! fixed-layout little-endian ioctls for:
//! - disksize and runtime slab memory-limit configuration,
//! - compression codec selection (`RleSame`, `Lz4`, `Zstd`-light),
//! - page read/write with explicit [`PageSensitivity`] refusal (`-EPERM` for
//!   `MemfdSecret`, `Vtl1Private`, `DmaPinned`, and `HardRtPartition`),
//! - `BLKDISCARD`-style sector discard pruning MGLRU tracking,
//! - bounded proactive [`ZswapShrinker`] + [`MglruReclaimer`] passes,
//! - cooperative ARC + `zswap` [`WatermarkCoordinator`] evaluation,
//! - anti-double-compression backing checks (`-EINVAL` for `BackingDeviceKind::Zram`),
//! - point-in-time [`ZramStatsSnapshot`] queries.
//!
//! All temporary kernel page staging buffers are scrubbed on drop via
//! [`libkernel_zswap::zeroize_bytes`]. This module contains zero `unsafe` blocks.

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_zswap::{
    AnonSwapMeta, CgroupId, PAGE_SIZE, PageSensitivity, SECTOR_SIZE, ZRAM_BACKING_CHECK_REQ_SIZE,
    ZRAM_CODEC_REQ_SIZE, ZRAM_DISCARD_REQ_SIZE, ZRAM_DISKSIZE_REQ_SIZE, ZRAM_IOC_CHECK_BACKING,
    ZRAM_IOC_DISCARD, ZRAM_IOC_EVAL_WATERMARK, ZRAM_IOC_GET_STATS, ZRAM_IOC_READ_PAGE,
    ZRAM_IOC_RESET, ZRAM_IOC_SET_CODEC, ZRAM_IOC_SET_DISKSIZE, ZRAM_IOC_SET_MEM_LIMIT,
    ZRAM_IOC_SHRINK, ZRAM_IOC_WRITE_PAGE, ZRAM_MEM_LIMIT_REQ_SIZE, ZRAM_PAGE_FLAG_MLOCKED,
    ZRAM_PAGE_REQ_HEADER_SIZE, ZRAM_PAGE_REQ_SIZE, ZRAM_SHRINK_REQ_SIZE, ZRAM_WATERMARK_REQ_SIZE,
    ZramCodecReq, ZramController, ZramDiscardReq, ZramDisksizeReq, ZramError, ZramMemLimitReq,
    ZramPageHeader, ZramShrinkReq, ZramWatermarkReq, ZswapError, zeroize_bytes,
};
use log::info;

use crate::{
    drivers::{
        CharDriver, DriverManager, OpenableDevice,
        fs::{
            dev::devfs,
            sys::{SysfsAttrOps, register_block_attr},
        },
        init::PlatformBus,
        timer::uptime,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sched::current_work,
    sync::SpinLock,
};

/// Upper bound on a single `read`/`write` transfer (1 MiB = 256 pages) to prevent
/// unbounded kernel staging allocations from userspace.
const MAX_IO_BYTES: usize = 256 * PAGE_SIZE;

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ZeroizeArray<const N: usize>([u8; N]);

impl<const N: usize> Drop for ZeroizeArray<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn zram_err(err: ZramError) -> KernelError {
    match err {
        ZramError::NonSwappable | ZramError::EncryptionRequired => KernelError::NotPermitted,
        ZramError::InvalidConfig
        | ZramError::InvalidSector
        | ZramError::BufferTooSmall
        | ZramError::DoubleCompressionDisallowed => KernelError::InvalidValue,
        ZramError::DeviceBusy => KernelError::InUse,
        ZramError::AuthenticationFailed | ZramError::CipherFailed | ZramError::BackingStoreIo => {
            KernelError::Fs(FsError::Io)
        }
        ZramError::BackingStoreUnavailable => KernelError::OpNotSupported,
        ZramError::BackingStoreFull => KernelError::NoSpace,
        ZramError::Zswap(ZswapError::OutOfMemory) => KernelError::NoMemory,
        ZramError::Zswap(_) => KernelError::InvalidValue,
    }
}

const fn is_read_only_ioctl(request: usize) -> bool {
    matches!(request, ZRAM_IOC_GET_STATS | ZRAM_IOC_READ_PAGE)
}

fn check_zram_privilege(request: usize) -> Result<()> {
    if is_read_only_ioctl(request) {
        return Ok(());
    }
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn current_monotonic_ms() -> u64 {
    uptime().as_millis() as u64
}

fn decode_u32_le(bytes: &[u8; ZRAM_BACKING_CHECK_REQ_SIZE]) -> u32 {
    u32::from_le_bytes(*bytes)
}

struct ZramShared {
    ctrl: SpinLock<ZramController>,
}

struct ZramFileOps {
    shared: Arc<ZramShared>,
}

#[async_trait]
impl FileOps for ZramFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if !offset.is_multiple_of(SECTOR_SIZE as u64) {
            return Err(KernelError::InvalidValue);
        }
        let disksize = self.shared.ctrl.lock_save_irq().disksize_bytes();
        if offset >= disksize {
            return Ok(0);
        }
        let remaining = disksize - offset;
        let max_len = (remaining.min(MAX_IO_BYTES as u64) as usize).min(count);
        let read_len = max_len - (max_len % SECTOR_SIZE);
        if read_len == 0 {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, read_len)?;
        let start_sector = offset / (SECTOR_SIZE as u64);
        let now_ms = current_monotonic_ms();
        let mut staging = ZeroizeVec(vec![0u8; read_len]);
        let n = self
            .shared
            .ctrl
            .lock_save_irq()
            .read_sectors(start_sector, &mut staging.0, now_ms)
            .map_err(zram_err)?;
        copy_to_user_slice(&staging.0[..n], buf).await?;
        Ok(n)
    }

    async fn writeat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if count > MAX_IO_BYTES
            || !offset.is_multiple_of(SECTOR_SIZE as u64)
            || !count.is_multiple_of(SECTOR_SIZE)
        {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, count)?;
        let mut staging = ZeroizeVec(vec![0u8; count]);
        copy_from_user_slice(buf, &mut staging.0).await?;
        let start_sector = offset / (SECTOR_SIZE as u64);
        let now_ms = current_monotonic_ms();
        self.shared
            .ctrl
            .lock_save_irq()
            .write_sectors(start_sector, &staging.0, PageSensitivity::Normal, now_ms)
            .map_err(zram_err)?;
        Ok(count)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        check_zram_privilege(request)?;
        match request {
            ZRAM_IOC_SET_DISKSIZE => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_DISKSIZE_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_DISKSIZE_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramDisksizeReq::decode(&raw).map_err(zram_err)?;
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .set_disksize_bytes(req.disksize_bytes)
                    .map_err(zram_err)?;
                Ok(0)
            }
            ZRAM_IOC_SET_CODEC => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_CODEC_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_CODEC_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramCodecReq::decode(&raw).map_err(zram_err)?;
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .set_codec(req)
                    .map_err(zram_err)?;
                Ok(0)
            }
            ZRAM_IOC_GET_STATS => {
                let snap = self.shared.ctrl.lock_save_irq().stats_snapshot();
                let encoded = snap.encode();
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, encoded.len())?;
                copy_to_user_slice(&encoded, ptr).await?;
                Ok(0)
            }
            ZRAM_IOC_RESET => {
                self.shared.ctrl.lock_save_irq().reset().map_err(zram_err)?;
                Ok(0)
            }
            ZRAM_IOC_WRITE_PAGE => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_PAGE_REQ_SIZE)?;
                let mut raw = ZeroizeVec(vec![0u8; ZRAM_PAGE_REQ_SIZE]);
                copy_from_user_slice(ptr, &mut raw.0).await?;
                let hdr = ZramPageHeader::decode(&raw.0[..ZRAM_PAGE_REQ_HEADER_SIZE])
                    .map_err(zram_err)?;
                let page = &raw.0[ZRAM_PAGE_REQ_HEADER_SIZE..ZRAM_PAGE_REQ_SIZE];
                let meta = AnonSwapMeta {
                    vma_name: None,
                    sensitivity: Some(hdr.sensitivity),
                    mlocked: (hdr.flags & ZRAM_PAGE_FLAG_MLOCKED) != 0,
                    is_hard_rt: false,
                    is_dma_pinned: false,
                    is_vtl1_private: false,
                };
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .swap_out_anon_page(CgroupId::ROOT, hdr.page_idx, page, meta, hdr.now_ms)
                    .map_err(zram_err)?;
                Ok(0)
            }
            ZRAM_IOC_READ_PAGE => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_PAGE_REQ_SIZE)?;
                let mut hdr_raw = [0u8; ZRAM_PAGE_REQ_HEADER_SIZE];
                copy_from_user_slice(ptr, &mut hdr_raw).await?;
                let hdr = ZramPageHeader::decode(&hdr_raw).map_err(zram_err)?;
                let mut page = ZeroizeArray([0u8; PAGE_SIZE]);
                let n = self
                    .shared
                    .ctrl
                    .lock_save_irq()
                    .swap_in_anon_page(hdr.page_idx, &mut page.0, hdr.now_ms)
                    .map_err(zram_err)?;
                let data_ptr = UA::from_value(
                    argp.checked_add(ZRAM_PAGE_REQ_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?,
                );
                validate_user_buf(data_ptr, n)?;
                copy_to_user_slice(&page.0[..n], data_ptr).await?;
                Ok(n)
            }
            ZRAM_IOC_DISCARD => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_DISCARD_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_DISCARD_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramDiscardReq::decode(&raw).map_err(zram_err)?;
                let now_ms = current_monotonic_ms();
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .discard_sectors(req.start_sector, req.sector_count, now_ms)
                    .map_err(zram_err)
            }
            ZRAM_IOC_SHRINK => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_SHRINK_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_SHRINK_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramShrinkReq::decode(&raw).map_err(zram_err)?;
                let res = self
                    .shared
                    .ctrl
                    .lock_save_irq()
                    .shrink(req)
                    .map_err(zram_err)?;
                let encoded = res.encode();
                validate_user_buf(ptr, encoded.len())?;
                copy_to_user_slice(&encoded, ptr).await?;
                Ok(0)
            }
            ZRAM_IOC_EVAL_WATERMARK => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_WATERMARK_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_WATERMARK_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramWatermarkReq::decode(&raw).map_err(zram_err)?;
                let res = self.shared.ctrl.lock_save_irq().eval_watermark(req);
                let encoded = res.encode();
                validate_user_buf(ptr, encoded.len())?;
                copy_to_user_slice(&encoded, ptr).await?;
                Ok(0)
            }
            ZRAM_IOC_SET_MEM_LIMIT => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_MEM_LIMIT_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_MEM_LIMIT_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let req = ZramMemLimitReq::decode(&raw).map_err(zram_err)?;
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .set_mem_limit(req)
                    .map_err(zram_err)?;
                Ok(0)
            }
            ZRAM_IOC_CHECK_BACKING => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ZRAM_BACKING_CHECK_REQ_SIZE)?;
                let mut raw = [0u8; ZRAM_BACKING_CHECK_REQ_SIZE];
                copy_from_user_slice(ptr, &mut raw).await?;
                let raw_kind = decode_u32_le(&raw);
                self.shared
                    .ctrl
                    .lock_save_irq()
                    .check_backing_kind(raw_kind)
                    .map_err(zram_err)?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct ZramOpenable {
    shared: Arc<ZramShared>,
}

impl OpenableDevice for ZramOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(ZramFileOps {
                shared: Arc::clone(&self.shared),
            }),
            flags,
        )))
    }
}

struct ZramCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for ZramCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == 0).then(|| Arc::clone(&self.dev))
    }
}

/// Global handle to the live `/dev/zram0` controller for `/sys/block/zram0` hooks.
static ZRAM_SHARED: SpinLock<Option<Arc<ZramShared>>> = SpinLock::new(None);

fn require_zram_admin() -> Result<()> {
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn active_zram_shared() -> Result<Arc<ZramShared>> {
    ZRAM_SHARED
        .lock_save_irq()
        .as_ref()
        .map(Arc::clone)
        .ok_or(KernelError::Fs(FsError::NoDevice))
}

/// Renders `/sys/block/zram0/disksize` from the live `/dev/zram0` instance.
pub fn sysfs_read_disksize() -> Result<String> {
    let shared = active_zram_shared()?;
    Ok(shared.ctrl.lock_save_irq().sysfs_read_disksize())
}

/// Parses and writes `/sys/block/zram0/disksize` (requires `CAP_SYS_ADMIN` or root).
pub fn sysfs_write_disksize(raw: &str) -> Result<()> {
    require_zram_admin()?;
    let shared = active_zram_shared()?;
    shared
        .ctrl
        .lock_save_irq()
        .sysfs_write_disksize(raw)
        .map_err(zram_err)
}

/// Renders `/sys/block/zram0/comp_algorithm` from the live `/dev/zram0` instance.
pub fn sysfs_read_comp_algorithm() -> Result<String> {
    let shared = active_zram_shared()?;
    Ok(shared.ctrl.lock_save_irq().sysfs_read_comp_algorithm())
}

/// Parses and writes `/sys/block/zram0/comp_algorithm` (requires `CAP_SYS_ADMIN` or root).
pub fn sysfs_write_comp_algorithm(raw: &str) -> Result<()> {
    require_zram_admin()?;
    let shared = active_zram_shared()?;
    shared
        .ctrl
        .lock_save_irq()
        .sysfs_write_comp_algorithm(raw)
        .map_err(zram_err)
}

/// Renders `/sys/block/zram0/mm_stat` from the live `/dev/zram0` instance.
pub fn sysfs_read_mm_stat() -> Result<String> {
    let shared = active_zram_shared()?;
    Ok(shared.ctrl.lock_save_irq().sysfs_read_mm_stat())
}

/// Renders `/sys/block/zram0/mem_limit` from the live `/dev/zram0` instance.
pub fn sysfs_read_mem_limit() -> Result<String> {
    let shared = active_zram_shared()?;
    Ok(shared.ctrl.lock_save_irq().sysfs_read_mem_limit())
}

/// Parses and writes `/sys/block/zram0/mem_limit` (requires `CAP_SYS_ADMIN` or root).
pub fn sysfs_write_mem_limit(raw: &str) -> Result<()> {
    require_zram_admin()?;
    let shared = active_zram_shared()?;
    shared
        .ctrl
        .lock_save_irq()
        .sysfs_write_mem_limit(raw)
        .map_err(zram_err)
}

/// Parses and writes `/sys/block/zram0/reset` (requires `CAP_SYS_ADMIN` or root).
pub fn sysfs_write_reset(raw: &str) -> Result<usize> {
    require_zram_admin()?;
    let shared = active_zram_shared()?;
    shared
        .ctrl
        .lock_save_irq()
        .sysfs_write_reset(raw)
        .map_err(zram_err)
}

/// Renders `/sys/block/zram0/initstate` from the live `/dev/zram0` instance.
pub fn sysfs_read_initstate() -> Result<&'static str> {
    let shared = active_zram_shared()?;
    Ok(shared.ctrl.lock_save_irq().sysfs_read_initstate())
}

struct ZramDisksizeAttr;

impl SysfsAttrOps for ZramDisksizeAttr {
    fn mode(&self) -> u16 {
        0o644
    }

    fn read(&self) -> Result<String> {
        sysfs_read_disksize()
    }

    fn write(&self, raw: &str) -> Result<()> {
        sysfs_write_disksize(raw)
    }
}

struct ZramCompAlgorithmAttr;

impl SysfsAttrOps for ZramCompAlgorithmAttr {
    fn mode(&self) -> u16 {
        0o644
    }

    fn read(&self) -> Result<String> {
        sysfs_read_comp_algorithm()
    }

    fn write(&self, raw: &str) -> Result<()> {
        sysfs_write_comp_algorithm(raw)
    }
}

struct ZramMemLimitAttr;

impl SysfsAttrOps for ZramMemLimitAttr {
    fn mode(&self) -> u16 {
        0o644
    }

    fn read(&self) -> Result<String> {
        sysfs_read_mem_limit()
    }

    fn write(&self, raw: &str) -> Result<()> {
        sysfs_write_mem_limit(raw)
    }
}

struct ZramResetAttr;

impl SysfsAttrOps for ZramResetAttr {
    fn mode(&self) -> u16 {
        0o200
    }

    fn write(&self, raw: &str) -> Result<()> {
        sysfs_write_reset(raw).map(|_| ())
    }
}

struct ZramMmStatAttr;

impl SysfsAttrOps for ZramMmStatAttr {
    fn mode(&self) -> u16 {
        0o444
    }

    fn read(&self) -> Result<String> {
        sysfs_read_mm_stat()
    }
}

struct ZramInitstateAttr;

impl SysfsAttrOps for ZramInitstateAttr {
    fn mode(&self) -> u16 {
        0o444
    }

    fn read(&self) -> Result<String> {
        sysfs_read_initstate().map(String::from)
    }
}

fn register_zram_sysfs_attrs() -> Result<()> {
    register_block_attr("zram0", "disksize", Arc::new(ZramDisksizeAttr))?;
    register_block_attr("zram0", "comp_algorithm", Arc::new(ZramCompAlgorithmAttr))?;
    register_block_attr("zram0", "mem_limit", Arc::new(ZramMemLimitAttr))?;
    register_block_attr("zram0", "reset", Arc::new(ZramResetAttr))?;
    register_block_attr("zram0", "mm_stat", Arc::new(ZramMmStatAttr))?;
    register_block_attr("zram0", "initstate", Arc::new(ZramInitstateAttr))?;
    Ok(())
}

pub fn zram_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let ctrl = ZramController::with_defaults().map_err(zram_err)?;
    let major = dm._allocate_major();
    let shared = Arc::new(ZramShared {
        ctrl: SpinLock::new(ctrl),
    });
    dm.register_char_driver(
        major,
        Arc::new(ZramCharDriver {
            dev: Arc::new(ZramOpenable {
                shared: Arc::clone(&shared),
            }),
        }),
    )?;
    devfs().mknod(
        String::from("zram0"),
        CharDevDescriptor { major, minor: 0 },
        FilePermissions::from_bits_retain(0o660),
    )?;
    *ZRAM_SHARED.lock_save_irq() = Some(shared);
    register_zram_sysfs_attrs()?;
    info!("zram: /dev/zram0 and /sys/block/zram0 online (major={major})");
    Ok(())
}

kernel_driver!(zram_chardev_init);

#[cfg(test)]
mod tests {
    use super::{is_read_only_ioctl, zram_err};
    use libkernel::error::{
        FsError, KernelError,
        syscall_error::{
            EBUSY, EINVAL, EIO, ENOMEM, ENOSPC, EOPNOTSUPP, EPERM, kern_err_to_syscall,
        },
    };
    use libkernel_zswap::{
        ZRAM_IOC_CHECK_BACKING, ZRAM_IOC_DISCARD, ZRAM_IOC_EVAL_WATERMARK, ZRAM_IOC_GET_STATS,
        ZRAM_IOC_READ_PAGE, ZRAM_IOC_RESET, ZRAM_IOC_SET_CODEC, ZRAM_IOC_SET_DISKSIZE,
        ZRAM_IOC_SET_MEM_LIMIT, ZRAM_IOC_SHRINK, ZRAM_IOC_WRITE_PAGE, ZramError, ZswapError,
    };
    use moss_macros::ktest;

    #[ktest]
    fn zram_error_maps_non_swappable_to_eperm_and_config_to_einval() {
        let cases = [
            (ZramError::NonSwappable, KernelError::NotPermitted, EPERM),
            (
                ZramError::EncryptionRequired,
                KernelError::NotPermitted,
                EPERM,
            ),
            (ZramError::InvalidConfig, KernelError::InvalidValue, EINVAL),
            (ZramError::InvalidSector, KernelError::InvalidValue, EINVAL),
            (ZramError::BufferTooSmall, KernelError::InvalidValue, EINVAL),
            (
                ZramError::DoubleCompressionDisallowed,
                KernelError::InvalidValue,
                EINVAL,
            ),
            (ZramError::DeviceBusy, KernelError::InUse, EBUSY),
            (
                ZramError::AuthenticationFailed,
                KernelError::Fs(FsError::Io),
                EIO,
            ),
            (
                ZramError::BackingStoreUnavailable,
                KernelError::OpNotSupported,
                EOPNOTSUPP,
            ),
            (ZramError::BackingStoreFull, KernelError::NoSpace, ENOSPC),
            (
                ZramError::Zswap(ZswapError::OutOfMemory),
                KernelError::NoMemory,
                ENOMEM,
            ),
        ];

        for (err, expected_kerr, expected_errno) in cases {
            let kerr = zram_err(err);
            assert_eq!(kerr, expected_kerr);
            assert_eq!(kern_err_to_syscall(kerr), expected_errno);
        }
    }

    #[ktest]
    fn zram_ioctl_privilege_classification() {
        assert!(is_read_only_ioctl(ZRAM_IOC_GET_STATS));
        assert!(is_read_only_ioctl(ZRAM_IOC_READ_PAGE));
        for cmd in [
            ZRAM_IOC_SET_DISKSIZE,
            ZRAM_IOC_SET_CODEC,
            ZRAM_IOC_RESET,
            ZRAM_IOC_WRITE_PAGE,
            ZRAM_IOC_DISCARD,
            ZRAM_IOC_SHRINK,
            ZRAM_IOC_EVAL_WATERMARK,
            ZRAM_IOC_SET_MEM_LIMIT,
            ZRAM_IOC_CHECK_BACKING,
        ] {
            assert!(!is_read_only_ioctl(cmd));
        }
    }

    #[ktest]
    fn zram_sysfs_hooks_render_and_parse_roundtrip() {
        let mut ctrl = libkernel_zswap::ZramController::with_defaults().expect("default zram");
        assert_eq!(ctrl.sysfs_read_initstate(), "1\n");
        assert_eq!(
            ctrl.sysfs_read_comp_algorithm(),
            "rle-same [lz4] zstd-light\n"
        );
        ctrl.sysfs_write_comp_algorithm("zstd\n")
            .expect("switch to zstd-light");
        assert_eq!(
            ctrl.sysfs_read_comp_algorithm(),
            "rle-same lz4 [zstd-light]\n"
        );
        ctrl.sysfs_write_disksize("65536\n")
            .expect("resize to 64 KiB");
        assert_eq!(ctrl.sysfs_read_disksize(), "65536\n");
        let parsed =
            libkernel_zswap::ZramMmStat::parse(&ctrl.sysfs_read_mm_stat()).expect("valid mm_stat");
        assert_eq!(parsed.orig_data_size, 0);
        assert_eq!(parsed.compr_data_size, 0);
        assert_eq!(
            zram_err(ctrl.sysfs_write_disksize("512").unwrap_err()),
            KernelError::InvalidValue
        );
    }

    #[ktest]
    fn zram_mlocked_flag_refused_with_eperm_and_writeback_budget_bounded() {
        let mut ctrl = libkernel_zswap::ZramController::with_defaults().expect("default zram");
        let hdr = libkernel_zswap::ZramPageHeader {
            page_idx: 0,
            sensitivity: libkernel_zswap::PageSensitivity::Normal,
            flags: libkernel_zswap::ZRAM_PAGE_FLAG_MLOCKED,
            now_ms: 10,
        };
        let decoded = libkernel_zswap::ZramPageHeader::decode(&hdr.encode()).expect("valid flags");
        assert_eq!(
            decoded.flags & libkernel_zswap::ZRAM_PAGE_FLAG_MLOCKED,
            libkernel_zswap::ZRAM_PAGE_FLAG_MLOCKED
        );
        let err = ctrl
            .write_page_for_cgroup(
                libkernel_zswap::CgroupId::ROOT,
                0,
                &[0u8; libkernel_zswap::PAGE_SIZE],
                decoded.sensitivity,
                (decoded.flags & libkernel_zswap::ZRAM_PAGE_FLAG_MLOCKED) != 0,
                decoded.now_ms,
            )
            .unwrap_err();
        assert_eq!(zram_err(err), KernelError::NotPermitted);
        assert_eq!(kern_err_to_syscall(zram_err(err)), EPERM);
        assert_eq!(libkernel_zswap::bounded_writeback_budget(100, 16), 16);
        assert_eq!(libkernel_zswap::bounded_writeback_budget(4, 16), 4);
    }
}
