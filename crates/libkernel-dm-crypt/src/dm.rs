//! Pure-safe Linux `device-mapper` (`dm-crypt`) ioctl wire codec and session
//! state machine.
//!
//! Covers:
//! - Linux `dm_ioctl` (`312` bytes) and `dm_target_spec` (`40` bytes) codecs.
//! - `DM_VERSION`, `DM_DEV_CREATE`, `DM_DEV_REMOVE`, `DM_DEV_SUSPEND`,
//!   `DM_DEV_STATUS`, `DM_TABLE_LOAD`, and `DM_TABLE_CLEAR` request numbers.
//! - `"crypt"` target parameter parsing (`aes-xts-plain64 <hex-key> <iv_offset>
//!   <dev> <start_sector>`) with immediate zeroization of transient key buffers.
//! - [`DmCryptSession`] active/inactive table state machine enforcing
//!   fail-closed suspension, read-only guards, sector bounds, and deterministic
//!   key zeroization on clear/remove/drop.

use core::fmt;

use crate::crypto::{SecretKey, zeroize_bytes};
use crate::xts::{XtsAes, XtsError, is_valid_sector_size, validate_sector_range};

/// Linux device-mapper ioctl magic byte (`0xFD`).
pub const DM_IOCTL_TYPE: u8 = 0xFD;

/// Exact size of Linux `struct dm_ioctl` (bytes).
pub const DM_IOCTL_SIZE: usize = 312;

/// Exact size of Linux `struct dm_target_spec` (bytes).
pub const DM_TARGET_SPEC_SIZE: usize = 40;

/// Maximum length of a DM device name (`DM_NAME_LEN`).
pub const DM_NAME_LEN: usize = 128;

/// Maximum length of a DM UUID (`DM_UUID_LEN`).
pub const DM_UUID_LEN: usize = 129;

/// Maximum length of a DM target type name (`DM_MAX_TYPE_NAME`).
pub const DM_MAX_TYPE_NAME: usize = 16;

/// Linux device-mapper ioctl interface version reported by `DM_VERSION`.
pub const DM_VERSION_MAJOR: u32 = 4;
/// Minor version reported by `DM_VERSION`.
pub const DM_VERSION_MINOR: u32 = 48;
/// Patch level reported by `DM_VERSION`.
pub const DM_VERSION_PATCHLEVEL: u32 = 0;

/// Computes Linux `_IOWR(DM_IOCTL_TYPE, nr, DM_IOCTL_SIZE)`.
#[must_use]
pub const fn dm_iowr(nr: u8) -> usize {
    (3usize << 30) | (DM_IOCTL_SIZE << 16) | ((DM_IOCTL_TYPE as usize) << 8) | (nr as usize)
}

/// `DM_VERSION` ioctl request code.
pub const DM_VERSION: usize = dm_iowr(0);
/// `DM_DEV_CREATE` ioctl request code.
pub const DM_DEV_CREATE: usize = dm_iowr(3);
/// `DM_DEV_REMOVE` ioctl request code.
pub const DM_DEV_REMOVE: usize = dm_iowr(4);
/// `DM_DEV_SUSPEND` ioctl request code.
pub const DM_DEV_SUSPEND: usize = dm_iowr(6);
/// `DM_DEV_STATUS` ioctl request code.
pub const DM_DEV_STATUS: usize = dm_iowr(7);
/// `DM_TABLE_LOAD` ioctl request code.
pub const DM_TABLE_LOAD: usize = dm_iowr(9);
/// `DM_TABLE_CLEAR` ioctl request code.
pub const DM_TABLE_CLEAR: usize = dm_iowr(10);

/// `DM_READONLY_FLAG`: device is read-only.
pub const DM_READONLY_FLAG: u32 = 1 << 0;
/// `DM_SUSPEND_FLAG`: suspend device (otherwise resume).
pub const DM_SUSPEND_FLAG: u32 = 1 << 1;
/// `DM_ACTIVE_PRESENT_FLAG`: an active table is loaded.
pub const DM_ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
/// `DM_INACTIVE_PRESENT_FLAG`: an inactive table is staged.
pub const DM_INACTIVE_PRESENT_FLAG: u32 = 1 << 6;

/// Errors returned by device-mapper codec and session operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmIoctlError {
    /// Input buffer is shorter than the fixed header or declared `data_size`.
    BufferTooShort,
    /// Incompatible `dm_ioctl` major version.
    VersionMismatch,
    /// `data_start` or `data_size` is out of bounds or overflows.
    InvalidDataBounds,
    /// Name or UUID lacks NUL termination or contains invalid bytes.
    InvalidString,
    /// Target type is not `"crypt"`.
    UnsupportedTarget,
    /// Cipher specification is not `"aes-xts-plain64"`.
    UnsupportedCipher,
    /// Malformed target parameter string or invalid hex key.
    InvalidParams,
    /// XTS key validation or sector operation failed.
    Crypto(XtsError),
    /// Operation rejected because device is suspended.
    Suspended,
    /// Operation rejected because device has no active crypto table.
    NoActiveTable,
    /// Write rejected because device is marked read-only.
    ReadOnly,
}

impl From<XtsError> for DmIoctlError {
    fn from(err: XtsError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for DmIoctlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("dm_ioctl buffer too short"),
            Self::VersionMismatch => f.write_str("unsupported dm_ioctl major version"),
            Self::InvalidDataBounds => f.write_str("invalid dm_ioctl data_start/data_size"),
            Self::InvalidString => f.write_str("invalid NUL-terminated string in dm_ioctl"),
            Self::UnsupportedTarget => f.write_str("unsupported dm target (expected crypt)"),
            Self::UnsupportedCipher => f.write_str("unsupported dm-crypt cipher"),
            Self::InvalidParams => f.write_str("invalid dm-crypt target parameters"),
            Self::Crypto(e) => fmt::Display::fmt(e, f),
            Self::Suspended => f.write_str("dm-crypt device is suspended"),
            Self::NoActiveTable => f.write_str("dm-crypt device has no active table"),
            Self::ReadOnly => f.write_str("dm-crypt device is read-only"),
        }
    }
}

/// Decoded Linux `struct dm_ioctl` header (312 bytes, native little-endian on
/// `x86_64`/`aarch64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmIoctlHeader {
    /// ABI version `[major, minor, patchlevel]`.
    pub version: [u32; 3],
    /// Total buffer size allocated by userspace (`>= 312`).
    pub data_size: u32,
    /// Offset from start of `dm_ioctl` to target payload (`>= 312`).
    pub data_start: u32,
    /// Number of targets in payload.
    pub target_count: u32,
    /// Open reference count (output).
    pub open_count: i32,
    /// `DM_*_FLAG` bitmask.
    pub flags: u32,
    /// Event counter.
    pub event_nr: u32,
    /// Encoded backing `dev_t`.
    pub dev: u64,
    /// NUL-padded device name.
    pub name: [u8; DM_NAME_LEN],
    /// Length of device name before NUL.
    pub name_len: usize,
    /// NUL-padded UUID string.
    pub uuid: [u8; DM_UUID_LEN],
    /// Length of UUID before NUL.
    pub uuid_len: usize,
}

impl DmIoctlHeader {
    /// Decodes a `DmIoctlHeader` from a 312-byte little-endian buffer.
    pub fn decode(buf: &[u8]) -> Result<Self, DmIoctlError> {
        if buf.len() < DM_IOCTL_SIZE {
            return Err(DmIoctlError::BufferTooShort);
        }
        let version = [
            read_le_u32(buf, 0),
            read_le_u32(buf, 4),
            read_le_u32(buf, 8),
        ];
        let data_size = read_le_u32(buf, 12);
        let data_start = read_le_u32(buf, 16);
        let target_count = read_le_u32(buf, 20);
        let open_count = read_le_u32(buf, 24) as i32;
        let flags = read_le_u32(buf, 28);
        let event_nr = read_le_u32(buf, 32);
        // offset 36..40 is padding
        let dev = read_le_u64(buf, 40);

        let mut name = [0u8; DM_NAME_LEN];
        name.copy_from_slice(&buf[48..48 + DM_NAME_LEN]);
        let name_len = nul_len(&name).ok_or(DmIoctlError::InvalidString)?;

        let mut uuid = [0u8; DM_UUID_LEN];
        uuid.copy_from_slice(&buf[176..176 + DM_UUID_LEN]);
        let uuid_len = nul_len(&uuid).ok_or(DmIoctlError::InvalidString)?;

        if data_size < DM_IOCTL_SIZE as u32 {
            return Err(DmIoctlError::InvalidDataBounds);
        }
        if data_start != 0 && (data_start < DM_IOCTL_SIZE as u32 || data_start > data_size) {
            return Err(DmIoctlError::InvalidDataBounds);
        }

        Ok(Self {
            version,
            data_size,
            data_start,
            target_count,
            open_count,
            flags,
            event_nr,
            dev,
            name,
            name_len,
            uuid,
            uuid_len,
        })
    }

    /// Encodes the header into a 312-byte little-endian buffer.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), DmIoctlError> {
        if out.len() < DM_IOCTL_SIZE {
            return Err(DmIoctlError::BufferTooShort);
        }
        out[..DM_IOCTL_SIZE].fill(0);
        out[0..4].copy_from_slice(&self.version[0].to_le_bytes());
        out[4..8].copy_from_slice(&self.version[1].to_le_bytes());
        out[8..12].copy_from_slice(&self.version[2].to_le_bytes());
        out[12..16].copy_from_slice(&self.data_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.data_start.to_le_bytes());
        out[20..24].copy_from_slice(&self.target_count.to_le_bytes());
        out[24..28].copy_from_slice(&(self.open_count as u32).to_le_bytes());
        out[28..32].copy_from_slice(&self.flags.to_le_bytes());
        out[32..36].copy_from_slice(&self.event_nr.to_le_bytes());
        out[40..48].copy_from_slice(&self.dev.to_le_bytes());
        out[48..48 + DM_NAME_LEN].copy_from_slice(&self.name);
        out[176..176 + DM_UUID_LEN].copy_from_slice(&self.uuid);
        Ok(())
    }

    /// Returns the device name bytes without trailing NUL padding.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

/// Decoded Linux `struct dm_target_spec` header (40 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmTargetSpecHeader {
    /// Start sector in the logical DM device.
    pub sector_start: u64,
    /// Number of 512-byte sectors covered by this target.
    pub length: u64,
    /// Target status code.
    pub status: i32,
    /// Offset from start of this target spec to the next spec.
    pub next: u32,
    /// Target type name (e.g. `b"crypt"`).
    pub target_type: [u8; DM_MAX_TYPE_NAME],
    /// Length of target type before NUL.
    pub target_type_len: usize,
}

impl DmTargetSpecHeader {
    /// Decodes a `DmTargetSpecHeader` from a 40-byte little-endian buffer.
    pub fn decode(buf: &[u8]) -> Result<Self, DmIoctlError> {
        if buf.len() < DM_TARGET_SPEC_SIZE {
            return Err(DmIoctlError::BufferTooShort);
        }
        let sector_start = read_le_u64(buf, 0);
        let length = read_le_u64(buf, 8);
        let status = read_le_u32(buf, 16) as i32;
        let next = read_le_u32(buf, 20);
        let mut target_type = [0u8; DM_MAX_TYPE_NAME];
        target_type.copy_from_slice(&buf[24..24 + DM_MAX_TYPE_NAME]);
        let target_type_len = nul_len(&target_type).ok_or(DmIoctlError::InvalidString)?;
        Ok(Self {
            sector_start,
            length,
            status,
            next,
            target_type,
            target_type_len,
        })
    }

    /// Returns the target type bytes without trailing NUL padding.
    #[must_use]
    pub fn target_type_bytes(&self) -> &[u8] {
        &self.target_type[..self.target_type_len]
    }
}

/// Parsed `dm-crypt` target parameters for `aes-xts-plain64` (AES-256-XTS,
/// 64-byte key).
///
/// Key material is held in [`SecretKey<64>`] and zeroized deterministically on
/// drop.
pub struct CryptTargetParams {
    /// 64-byte XTS-AES-256 key (`K1 || K2`).
    pub key: SecretKey<64>,
    /// IV tweak sector offset.
    pub iv_offset: u64,
    /// Starting sector on the backing block device.
    pub start_sector: u64,
    /// Logical sector size (512..=4096 power of two).
    pub sector_size: usize,
}

impl fmt::Debug for CryptTargetParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptTargetParams")
            .field("key", &self.key)
            .field("iv_offset", &self.iv_offset)
            .field("start_sector", &self.start_sector)
            .field("sector_size", &self.sector_size)
            .finish()
    }
}

/// Parses Linux `dm-crypt` table parameter text:
/// `aes-xts-plain64 <128-hex-chars> <iv_offset> <dev> <start_sector> [sector_size:<N>]`.
///
/// Zeroizes the temporary decoded key buffer immediately on error.
pub fn parse_crypt_target_params(params: &[u8]) -> Result<CryptTargetParams, DmIoctlError> {
    let trimmed = trim_nul_and_ws(params);
    let mut parts = SplitWs::new(trimmed);

    let cipher = parts.next().ok_or(DmIoctlError::InvalidParams)?;
    if cipher != b"aes-xts-plain64" {
        return Err(DmIoctlError::UnsupportedCipher);
    }

    let key_hex = parts.next().ok_or(DmIoctlError::InvalidParams)?;
    if key_hex.len() != 128 {
        return Err(DmIoctlError::InvalidParams);
    }
    let mut key = SecretKey::zeroed();
    if !decode_hex_into(key_hex, key.expose_bytes_mut()) {
        key.zeroize();
        return Err(DmIoctlError::InvalidParams);
    }

    let iv_str = parts.next().ok_or(DmIoctlError::InvalidParams)?;
    let iv_offset = parse_ascii_u64(iv_str)?;
    let _dev = parts.next().ok_or(DmIoctlError::InvalidParams)?;
    let start_str = parts.next().ok_or(DmIoctlError::InvalidParams)?;
    let start_sector = parse_ascii_u64(start_str)?;

    let mut sector_size = 512usize;
    while let Some(opt) = parts.next() {
        if let Some(rest) = opt.strip_prefix(b"sector_size:") {
            let parsed = parse_ascii_u64(rest)?;
            let sz = usize::try_from(parsed).map_err(|_| DmIoctlError::InvalidParams)?;
            if !is_valid_sector_size(sz) {
                return Err(DmIoctlError::InvalidParams);
            }
            sector_size = sz;
        }
    }

    // Validate K1 != K2 upfront before returning the parsed params.
    let _ = XtsAes::new_aes256(key.expose_bytes())?;

    Ok(CryptTargetParams {
        key,
        iv_offset,
        start_sector,
        sector_size,
    })
}

/// Active or inactive `dm-crypt` mapping table entry.
pub struct DmCryptTable {
    cipher: XtsAes,
    /// IV tweak offset added to the logical sector index.
    pub iv_offset: u64,
    /// Backing device starting sector.
    pub start_sector: u64,
    /// Total mapped sectors (of `sector_size` bytes).
    pub total_sectors: u64,
    /// Logical sector size (512, 1024, 2048, or 4096).
    pub sector_size: usize,
    /// Whether writes are forbidden.
    pub readonly: bool,
}

impl DmCryptTable {
    /// Builds a validated table from parsed parameters and device length.
    pub fn from_params(
        mut params: CryptTargetParams,
        total_sectors: u64,
        readonly: bool,
    ) -> Result<Self, DmIoctlError> {
        let cipher = XtsAes::new_aes256(params.key.expose_bytes())?;
        params.key.zeroize();
        if total_sectors == 0 || !is_valid_sector_size(params.sector_size) {
            return Err(DmIoctlError::InvalidParams);
        }
        Ok(Self {
            cipher,
            iv_offset: params.iv_offset,
            start_sector: params.start_sector,
            total_sectors,
            sector_size: params.sector_size,
            readonly,
        })
    }

    /// Encrypts `buf` in place for logical `sector` using `plain64` IV.
    pub fn encrypt_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<(), DmIoctlError> {
        if self.readonly {
            return Err(DmIoctlError::ReadOnly);
        }
        let _ = validate_sector_range(sector, buf.len(), self.sector_size, self.total_sectors)?;
        let iv_sector = sector
            .checked_add(self.iv_offset)
            .ok_or(XtsError::SectorOverflow)?;
        self.cipher
            .encrypt_sectors(iv_sector, self.sector_size, buf)?;
        Ok(())
    }

    /// Decrypts `buf` in place for logical `sector` using `plain64` IV.
    pub fn decrypt_sectors(&self, sector: u64, buf: &mut [u8]) -> Result<(), DmIoctlError> {
        let _ = validate_sector_range(sector, buf.len(), self.sector_size, self.total_sectors)?;
        let iv_sector = sector
            .checked_add(self.iv_offset)
            .ok_or(XtsError::SectorOverflow)?;
        self.cipher
            .decrypt_sectors(iv_sector, self.sector_size, buf)?;
        Ok(())
    }
}

impl fmt::Debug for DmCryptTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmCryptTable")
            .field("cipher", &self.cipher)
            .field("iv_offset", &self.iv_offset)
            .field("start_sector", &self.start_sector)
            .field("total_sectors", &self.total_sectors)
            .field("sector_size", &self.sector_size)
            .field("readonly", &self.readonly)
            .finish()
    }
}

/// Device-mapper crypt session managing active/inactive tables, suspend/resume
/// transitions, and deterministic zeroization on clear or drop.
#[derive(Default)]
pub struct DmCryptSession {
    active: Option<DmCryptTable>,
    inactive: Option<DmCryptTable>,
    suspended: bool,
}

impl DmCryptSession {
    /// Creates an empty session with no loaded tables.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: None,
            inactive: None,
            suspended: false,
        }
    }

    /// Stages a new inactive table (replacing and dropping any prior inactive
    /// table, which zeroizes its key schedule).
    pub fn load_inactive(&mut self, table: DmCryptTable) {
        self.inactive = Some(table);
    }

    /// Suspends the device (fail-closed: all reads/writes return
    /// [`DmIoctlError::Suspended`]).
    pub fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Resumes the device, swapping any staged inactive table into the active
    /// slot and zeroizing the superseded active table on drop.
    pub fn resume(&mut self) {
        if let Some(new_active) = self.inactive.take() {
            self.active = Some(new_active);
        }
        self.suspended = false;
    }

    /// Drops and zeroizes both inactive and active tables.
    pub fn clear_and_zeroize(&mut self) {
        self.inactive = None;
        self.active = None;
        self.suspended = false;
    }

    /// Returns current `DM_*_FLAG` status bits.
    #[must_use]
    pub fn status_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.suspended {
            flags |= DM_SUSPEND_FLAG;
        }
        if let Some(ref a) = self.active {
            flags |= DM_ACTIVE_PRESENT_FLAG;
            if a.readonly {
                flags |= DM_READONLY_FLAG;
            }
        }
        if self.inactive.is_some() {
            flags |= DM_INACTIVE_PRESENT_FLAG;
        }
        flags
    }

    /// Returns the active table when the device is live and unsuspended.
    pub fn active_live(&self) -> Result<&DmCryptTable, DmIoctlError> {
        if self.suspended {
            return Err(DmIoctlError::Suspended);
        }
        self.active.as_ref().ok_or(DmIoctlError::NoActiveTable)
    }

    /// Returns `true` if the device is suspended.
    #[must_use]
    pub const fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Encrypts `buf` through the active live table.
    pub fn encrypt_sectors_checked(&self, sector: u64, buf: &mut [u8]) -> Result<(), DmIoctlError> {
        self.active_live()?.encrypt_sectors(sector, buf)
    }

    /// Decrypts `buf` through the active live table.
    pub fn decrypt_sectors_checked(&self, sector: u64, buf: &mut [u8]) -> Result<(), DmIoctlError> {
        self.active_live()?.decrypt_sectors(sector, buf)
    }
}

impl Drop for DmCryptSession {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for DmCryptSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmCryptSession")
            .field("active", &self.active)
            .field("inactive", &self.inactive)
            .field("suspended", &self.suspended)
            .finish()
    }
}

/// Zeroizes a transient userspace parameter buffer after parsing.
pub fn wipe_param_buf(buf: &mut [u8]) {
    zeroize_bytes(buf);
}

fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn nul_len(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn trim_nul_and_ws(mut s: &[u8]) -> &[u8] {
    if let Some(nul) = nul_len(s) {
        s = &s[..nul];
    }
    while let Some(&first) = s.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

struct SplitWs<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SplitWs<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn next(&mut self) -> Option<&'a [u8]> {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return None;
        }
        let start = self.pos;
        while self.pos < self.bytes.len()
            && !matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
        Some(&self.bytes[start..self.pos])
    }
}

fn decode_hex_into(hex: &[u8], out: &mut [u8]) -> bool {
    if hex.len() != out.len() * 2 {
        return false;
    }
    let mut i = 0;
    while i < out.len() {
        let Some(hi) = hex_val(hex[2 * i]) else {
            return false;
        };
        let Some(lo) = hex_val(hex[2 * i + 1]) else {
            return false;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    true
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_ascii_u64(bytes: &[u8]) -> Result<u64, DmIoctlError> {
    if bytes.is_empty() {
        return Err(DmIoctlError::InvalidParams);
    }
    let mut acc = 0u64;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return Err(DmIoctlError::InvalidParams);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(DmIoctlError::InvalidParams)?;
        i += 1;
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_ioctl_header_and_target_spec_roundtrip() {
        let mut hdr = DmIoctlHeader {
            version: [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL],
            data_size: 1024,
            data_start: DM_IOCTL_SIZE as u32,
            target_count: 1,
            open_count: 0,
            flags: DM_SUSPEND_FLAG,
            event_nr: 7,
            dev: 0x00fd_0001,
            name: [0u8; DM_NAME_LEN],
            name_len: 10,
            uuid: [0u8; DM_UUID_LEN],
            uuid_len: 4,
        };
        hdr.name[..10].copy_from_slice(b"cyrene-xfs");
        hdr.uuid[..4].copy_from_slice(b"uuid");

        let mut buf = [0u8; DM_IOCTL_SIZE];
        hdr.encode(&mut buf).unwrap();
        let decoded = DmIoctlHeader::decode(&buf).unwrap();
        assert_eq!(decoded.name_bytes(), b"cyrene-xfs");
        assert_eq!(decoded.version, [4, 48, 0]);
        assert_eq!(decoded.data_size, 1024);
        assert_eq!(decoded.flags, DM_SUSPEND_FLAG);

        let mut spec_buf = [0u8; DM_TARGET_SPEC_SIZE];
        spec_buf[0..8].copy_from_slice(&0u64.to_le_bytes());
        spec_buf[8..16].copy_from_slice(&2048u64.to_le_bytes());
        spec_buf[24..29].copy_from_slice(b"crypt");
        let spec = DmTargetSpecHeader::decode(&spec_buf).unwrap();
        assert_eq!(spec.length, 2048);
        assert_eq!(spec.target_type_bytes(), b"crypt");
    }

    #[test]
    fn parse_crypt_params_and_session_lifecycle() {
        let key_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                       202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
        let mut raw = [0u8; 256];
        let mut pos = 0;
        for chunk in [
            b"aes-xts-plain64 ".as_slice(),
            key_hex.as_bytes(),
            b" 0 /dev/nvme0n1p2 32768 sector_size:4096\0".as_slice(),
        ] {
            raw[pos..pos + chunk.len()].copy_from_slice(chunk);
            pos += chunk.len();
        }
        let params = parse_crypt_target_params(&raw[..pos]).unwrap();
        assert_eq!(params.sector_size, 4096);
        assert_eq!(params.start_sector, 32768);

        let table = DmCryptTable::from_params(params, 16, false).unwrap();
        let mut session = DmCryptSession::new();
        assert_eq!(
            session.encrypt_sectors_checked(0, &mut [0u8; 4096]),
            Err(DmIoctlError::NoActiveTable)
        );
        session.load_inactive(table);
        assert_eq!(
            session.status_flags() & DM_INACTIVE_PRESENT_FLAG,
            DM_INACTIVE_PRESENT_FLAG
        );
        session.resume();
        assert_eq!(
            session.status_flags() & DM_ACTIVE_PRESENT_FLAG,
            DM_ACTIVE_PRESENT_FLAG
        );

        let mut data = [0x42u8; 4096];
        session.encrypt_sectors_checked(3, &mut data).unwrap();
        assert_ne!(data, [0x42u8; 4096]);
        session.suspend();
        assert_eq!(
            session.decrypt_sectors_checked(3, &mut data),
            Err(DmIoctlError::Suspended)
        );
        session.resume();
        session.decrypt_sectors_checked(3, &mut data).unwrap();
        assert_eq!(data, [0x42u8; 4096]);

        session.clear_and_zeroize();
        assert_eq!(session.status_flags(), 0);
    }

    #[test]
    fn rejects_equal_keys_and_bad_cipher() {
        let equal_hex = [b'a'; 128];
        let mut raw = [0u8; 192];
        raw[..16].copy_from_slice(b"aes-xts-plain64 ");
        raw[16..144].copy_from_slice(&equal_hex);
        raw[144..161].copy_from_slice(b" 0 /dev/null 0\0\0\0");
        assert_eq!(
            parse_crypt_target_params(&raw).unwrap_err(),
            DmIoctlError::Crypto(XtsError::EqualKeys)
        );
        assert_eq!(
            parse_crypt_target_params(b"aes-cbc-essiv:sha256 00 0 /dev/null 0\0").unwrap_err(),
            DmIoctlError::UnsupportedCipher
        );
    }
}
