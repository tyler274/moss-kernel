//! Pure-safe Linux `device-mapper` (`dm-crypt`) kernel driver and encrypted
//! [`BlockDevice`] adapter.
//!
//! Built entirely without `unsafe` on top of [`libkernel_dm_crypt`]. Exposes
//! `/dev/mapper/control` on demand via [`init_dm_control`] handling:
//! - `DM_VERSION`
//! - `DM_DEV_CREATE` / `DM_DEV_REMOVE`
//! - `DM_DEV_SUSPEND` (suspend / resume + atomic inactive->active table swap)
//! - `DM_DEV_STATUS`
//! - `DM_TABLE_LOAD` (validates `aes-xts-plain64` target params and immediately
//!   zeroizes transient userspace parameter buffers)
//! - `DM_TABLE_CLEAR` (zeroizes both active and inactive key schedules)

#![forbid(unsafe_code)]

use alloc::{boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec};
use async_trait::async_trait;
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{BlockDevice, OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use libkernel_dm_crypt::{
    DM_DEV_CREATE, DM_DEV_REMOVE, DM_DEV_STATUS, DM_DEV_SUSPEND, DM_IOCTL_SIZE, DM_READONLY_FLAG,
    DM_SUSPEND_FLAG, DM_TABLE_CLEAR, DM_TABLE_LOAD, DM_TARGET_SPEC_SIZE, DM_VERSION,
    DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL, DmCryptSession, DmCryptTable,
    DmIoctlError, DmIoctlHeader, DmTargetSpecHeader, parse_crypt_target_params, wipe_param_buf,
};
use log::info;

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sync::SpinLock,
};

/// Maximum payload bytes copied during `DM_TABLE_LOAD`.
const MAX_DM_TABLE_PAYLOAD: usize = 4096;

/// Maps [`DmIoctlError`] to the corresponding [`KernelError`].
fn map_dm_err(err: DmIoctlError) -> KernelError {
    match err {
        DmIoctlError::BufferTooShort
        | DmIoctlError::VersionMismatch
        | DmIoctlError::InvalidDataBounds
        | DmIoctlError::InvalidString
        | DmIoctlError::InvalidParams
        | DmIoctlError::Crypto(_) => KernelError::InvalidValue,
        DmIoctlError::UnsupportedTarget | DmIoctlError::UnsupportedCipher => {
            KernelError::NotSupported
        }
        DmIoctlError::Suspended | DmIoctlError::NoActiveTable => FsError::NoDevice.into(),
        DmIoctlError::ReadOnly => FsError::ReadOnlyFilesystem.into(),
    }
}

/// Encrypted [`BlockDevice`] wrapper backed by a [`DmCryptSession`] running
/// `aes-xts-plain64`.
///
/// Fails closed when suspended, unkeyed, or read-only, and zeroizes transient
/// plaintext/ciphertext bounce buffers before returning.
#[allow(dead_code)] // Constructed when mounting encrypted backing block devices.
pub struct CryptBlockDevice<B: BlockDevice> {
    inner: B,
    session: Arc<SpinLock<DmCryptSession>>,
}

#[allow(dead_code)]
impl<B: BlockDevice> CryptBlockDevice<B> {
    /// Wraps `inner` with the shared [`DmCryptSession`].
    pub fn new(inner: B, session: Arc<SpinLock<DmCryptSession>>) -> Self {
        Self { inner, session }
    }

    /// Returns a handle to the underlying [`DmCryptSession`].
    pub fn session(&self) -> Arc<SpinLock<DmCryptSession>> {
        self.session.clone()
    }
}

#[async_trait]
impl<B: BlockDevice> BlockDevice for CryptBlockDevice<B> {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let sector_size = self.block_size();
        if buf.is_empty() || !buf.len().is_multiple_of(sector_size) {
            return Err(KernelError::InvalidValue);
        }
        let start_sector = {
            let guard = self.session.lock_save_irq();
            let table = guard.active_live().map_err(map_dm_err)?;
            if table.sector_size != sector_size {
                return Err(KernelError::InvalidValue);
            }
            table
                .start_sector
                .checked_add(block_id)
                .ok_or(KernelError::InvalidValue)?
        };
        self.inner.read(start_sector, buf).await?;
        let guard = self.session.lock_save_irq();
        if let Err(err) = guard.decrypt_sectors_checked(block_id, buf) {
            // Fail closed: never expose raw or partially decrypted bytes.
            wipe_param_buf(buf);
            return Err(map_dm_err(err));
        }
        Ok(())
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let sector_size = self.block_size();
        if buf.is_empty() || !buf.len().is_multiple_of(sector_size) {
            return Err(KernelError::InvalidValue);
        }
        let mut scratch = vec![0u8; buf.len()];
        scratch.copy_from_slice(buf);
        let start_sector = {
            let guard = self.session.lock_save_irq();
            let table = guard.active_live().map_err(map_dm_err)?;
            if table.sector_size != sector_size {
                wipe_param_buf(&mut scratch);
                return Err(KernelError::InvalidValue);
            }
            let start = match table.start_sector.checked_add(block_id) {
                Some(s) => s,
                None => {
                    wipe_param_buf(&mut scratch);
                    return Err(KernelError::InvalidValue);
                }
            };
            if let Err(err) = table.encrypt_sectors(block_id, &mut scratch) {
                wipe_param_buf(&mut scratch);
                return Err(map_dm_err(err));
            }
            start
        };
        let res = self.inner.write(start_sector, &scratch).await;
        wipe_param_buf(&mut scratch);
        res
    }

    fn block_size(&self) -> usize {
        self.inner.block_size()
    }

    fn size_bytes(&self) -> Option<u64> {
        let guard = self.session.lock_save_irq();
        let table = guard.active_live().ok()?;
        table.total_sectors.checked_mul(table.sector_size as u64)
    }

    async fn sync(&self) -> Result<()> {
        self.inner.sync().await
    }
}

/// Global registry of named `dm-crypt` sessions managed via `/dev/mapper/control`.
struct DmControlState {
    devices: BTreeMap<String, Arc<SpinLock<DmCryptSession>>>,
    next_minor: u64,
    registered: bool,
}

impl DmControlState {
    const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            next_minor: 1,
            registered: false,
        }
    }
}

static DM_STATE: SpinLock<DmControlState> = SpinLock::new(DmControlState::new());

/// Looks up the shared [`DmCryptSession`] for a named device-mapper target.
pub fn lookup_dm_session(name: &str) -> Option<Arc<SpinLock<DmCryptSession>>> {
    DM_STATE.lock_save_irq().devices.get(name).cloned()
}

struct DmControlFileOps;

#[async_trait]
impl FileOps for DmControlFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::NotSupported)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::NotSupported)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let ptr = UA::from_value(argp);
        validate_user_buf(ptr, DM_IOCTL_SIZE)?;
        let mut raw_hdr = [0u8; DM_IOCTL_SIZE];
        copy_from_user_slice(ptr, &mut raw_hdr).await?;
        let mut hdr = DmIoctlHeader::decode(&raw_hdr).map_err(map_dm_err)?;

        match request {
            DM_VERSION => {
                hdr.version = [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL];
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_DEV_CREATE => {
                let name = parse_dm_name(&hdr)?;
                let minor = {
                    let mut state = DM_STATE.lock_save_irq();
                    if state.devices.contains_key(&name) {
                        return Err(KernelError::InUse);
                    }
                    let minor = state.next_minor;
                    state.next_minor = state.next_minor.saturating_add(1);
                    state
                        .devices
                        .insert(name, Arc::new(SpinLock::new(DmCryptSession::new())));
                    minor
                };
                hdr.dev = minor;
                hdr.flags = 0;
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_DEV_REMOVE => {
                let name = parse_dm_name(&hdr)?;
                let removed = DM_STATE.lock_save_irq().devices.remove(&name);
                let Some(sess) = removed else {
                    return Err(FsError::NoDevice.into());
                };
                sess.lock_save_irq().clear_and_zeroize();
                hdr.flags = 0;
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_DEV_SUSPEND => {
                let name = parse_dm_name(&hdr)?;
                let sess = lookup_dm_session(&name).ok_or(FsError::NoDevice)?;
                let flags = {
                    let mut guard = sess.lock_save_irq();
                    if (hdr.flags & DM_SUSPEND_FLAG) != 0 {
                        guard.suspend();
                    } else {
                        guard.resume();
                    }
                    guard.status_flags()
                };
                hdr.flags = flags;
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_DEV_STATUS => {
                let name = parse_dm_name(&hdr)?;
                let sess = lookup_dm_session(&name).ok_or(FsError::NoDevice)?;
                hdr.flags = sess.lock_save_irq().status_flags();
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_TABLE_CLEAR => {
                let name = parse_dm_name(&hdr)?;
                let sess = lookup_dm_session(&name).ok_or(FsError::NoDevice)?;
                sess.lock_save_irq().clear_and_zeroize();
                hdr.flags = 0;
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            DM_TABLE_LOAD => {
                let name = parse_dm_name(&hdr)?;
                let sess = lookup_dm_session(&name).ok_or(FsError::NoDevice)?;
                if hdr.target_count != 1 {
                    return Err(KernelError::InvalidValue);
                }
                let start = hdr.data_start as usize;
                let total = hdr.data_size as usize;
                if start < DM_IOCTL_SIZE || start >= total {
                    return Err(KernelError::InvalidValue);
                }
                let payload_len = total - start;
                if !(DM_TARGET_SPEC_SIZE..=MAX_DM_TABLE_PAYLOAD).contains(&payload_len) {
                    return Err(KernelError::InvalidValue);
                }
                let payload_ptr =
                    UA::from_value(argp.checked_add(start).ok_or(KernelError::InvalidValue)?);
                validate_user_buf(payload_ptr, payload_len)?;
                let mut payload = vec![0u8; payload_len];
                if let Err(e) = copy_from_user_slice(payload_ptr, &mut payload).await {
                    wipe_param_buf(&mut payload);
                    return Err(e);
                }

                let parse_res = (|| -> Result<DmCryptTable> {
                    let spec = DmTargetSpecHeader::decode(&payload[..DM_TARGET_SPEC_SIZE])
                        .map_err(map_dm_err)?;
                    if spec.target_type_bytes() != b"crypt" {
                        return Err(KernelError::NotSupported);
                    }
                    let params = parse_crypt_target_params(&payload[DM_TARGET_SPEC_SIZE..])
                        .map_err(map_dm_err)?;
                    let sectors_per_unit = (params.sector_size / 512) as u64;
                    if sectors_per_unit == 0 || !spec.length.is_multiple_of(sectors_per_unit) {
                        return Err(KernelError::InvalidValue);
                    }
                    let total_sectors = spec.length / sectors_per_unit;
                    let readonly = (hdr.flags & DM_READONLY_FLAG) != 0;
                    DmCryptTable::from_params(params, total_sectors, readonly).map_err(map_dm_err)
                })();

                // Always scrub transient userspace key hex immediately.
                wipe_param_buf(&mut payload);
                let table = parse_res?;
                let flags = {
                    let mut guard = sess.lock_save_irq();
                    guard.load_inactive(table);
                    guard.status_flags()
                };
                hdr.flags = flags;
                hdr.encode(&mut raw_hdr).map_err(map_dm_err)?;
                copy_to_user_slice(&raw_hdr, ptr).await?;
                Ok(0)
            }
            _ => Err(KernelError::NotSupported),
        }
    }
}

fn parse_dm_name(hdr: &DmIoctlHeader) -> Result<String> {
    let raw = hdr.name_bytes();
    if raw.is_empty() {
        return Err(KernelError::InvalidValue);
    }
    let s = core::str::from_utf8(raw).map_err(|_| KernelError::InvalidValue)?;
    if s.contains('/') || s == "." || s == ".." {
        return Err(KernelError::InvalidValue);
    }
    Ok(String::from(s))
}

struct DmControlOpenable;

impl OpenableDevice for DmControlOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(Box::new(DmControlFileOps), flags)))
    }
}

struct DmControlDriver;

impl CharDriver for DmControlDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(Arc::new(DmControlOpenable))
        } else {
            None
        }
    }
}

/// Registers `/dev/mapper/control` using a dynamically allocated character
/// major number. Safe to call multiple times (idempotent).
pub fn init_dm_control(dm: &mut DriverManager) -> Result<()> {
    let state = DM_STATE.lock_save_irq();
    if state.registered {
        return Ok(());
    }
    let major = dm._allocate_major();
    let desc = CharDevDescriptor { major, minor: 0 };
    let perms = FilePermissions::from_bits_retain(0o600);
    drop(state);

    devfs().mknod_in_dir("mapper", "control", desc, perms)?;
    dm.register_char_driver(major, Arc::new(DmControlDriver))?;
    DM_STATE.lock_save_irq().registered = true;
    info!("dm-crypt: registered /dev/mapper/control (major={major})");
    Ok(())
}
