#![forbid(unsafe_code)]
//! Pure-safe protective MBR (`0xEE`) and GUID Partition Table (GPT) parser.
//!
//! Reference: UEFI Specification 2.10 §5.2 (Legacy MBR / Protective MBR) and
//! §5.3 (GUID Partition Table):
//! - Protective MBR at LBA 0: boot signature `0x55AA` at `510..512`, partition
//!   entry with OS type `0xEE` at offset `446 + 16 * i`.
//! - GPT header signature `"EFI PART"` (`0..8`), header size (`12..16` LE,
//!   `>= 92`), IEEE 802.3 CRC32 over `header[0..header_size]` with bytes
//!   `16..20` zeroed, and CRC32 over the partition entry array
//!   (`num_entries * entry_size` bytes).
//! - Validates `first_lba <= last_lba`, containment within
//!   `[first_usable_lba, last_usable_lba]`, and pairwise disjointness across
//!   all populated partition entries.

#[cfg(test)]
extern crate alloc;

use alloc::{string::String, vec::Vec};

/// Minimum sector/LBA size supported for MBR + GPT headers.
pub const MIN_LBA_SIZE: usize = 512;

/// MBR signature bytes at offset `510..512`.
pub const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];

/// MBR partition table offset within LBA 0.
pub const MBR_TABLE_OFFSET: usize = 446;

/// Size of one MBR partition entry.
pub const MBR_ENTRY_SIZE: usize = 16;

/// Protective MBR partition OS type byte.
pub const MBR_TYPE_PROTECTIVE_GPT: u8 = 0xEE;

/// GPT header signature bytes (`"EFI PART"`).
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";

/// Minimum GPT header size in bytes (UEFI 2.10 Table 5.5).
pub const GPT_HEADER_MIN_SIZE: usize = 92;

/// Minimum GPT partition entry size in bytes (UEFI 2.10 Table 5.6).
pub const GPT_ENTRY_MIN_SIZE: usize = 128;

/// Maximum GPT partition entry array byte size allocated during live disk probing.
pub const MAX_GPT_ARRAY_BYTES: usize = 1024 * 1024;

/// Zero GUID indicating an unused GPT partition entry.
pub const GUID_UNUSED: [u8; 16] = [0u8; 16];

/// EFI System Partition: `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`.
pub const GUID_EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Solaris / OpenZFS pool partition (`/usr`): `6A898CC3-1DD2-11B2-99A6-080020736631`.
pub const GUID_ZFS_POOL: [u8; 16] = [
    0xC3, 0x8C, 0x89, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
];

/// Solaris / ZFS root partition: `6A85CF4D-1DD2-11B2-99A6-080020736631`.
pub const GUID_ZFS_ROOT: [u8; 16] = [
    0x4D, 0xCF, 0x85, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66, 0x31,
];

/// Linux swap partition: `0657FD6D-A4AB-43C4-84E5-0933C84B4F4F`.
pub const GUID_LINUX_SWAP: [u8; 16] = [
    0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F,
];

/// Linux filesystem data partition: `0FC63DAF-8483-4772-8E79-3D69D8477DE4`.
pub const GUID_LINUX_FILESYSTEM: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Precomputed IEEE 802.3 CRC32 lookup table (reflected polynomial `0xEDB8_8320`).
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Computes the IEEE 802.3 CRC32 checksum over `data`.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    crc
}

/// Computes the GPT header CRC32 over `header[0..header_size]` with the
/// `header_crc32` field (`16..20`) treated as zero.
pub fn gpt_header_crc32(header: &[u8], header_size: usize) -> Result<u32, GptError> {
    if header_size < GPT_HEADER_MIN_SIZE || header_size > header.len() {
        return Err(GptError::InvalidHeaderSize {
            size: header_size,
            lba_size: header.len(),
        });
    }
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, &header[..16]);
    crc = crc32_update(crc, &[0u8; 4]);
    crc = crc32_update(crc, &header[20..header_size]);
    Ok(crc ^ 0xFFFF_FFFF)
}

/// Errors returned while validating MBR/GPT metadata or slicing partitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptError {
    /// Input buffer is too short for the requested MBR/GPT structure.
    BufferTooShort { len: usize, required: usize },
    /// LBA size is smaller than 512 or not a power of two.
    InvalidLbaSize { lba_size: usize },
    /// MBR lacks the `0x55AA` boot signature.
    InvalidMbrSignature,
    /// MBR lacks a protective `0xEE` partition entry.
    MissingProtectiveMbrEntry,
    /// GPT header signature does not equal `"EFI PART"`.
    InvalidSignature,
    /// GPT header size is below 92 bytes or exceeds the LBA size.
    InvalidHeaderSize { size: usize, lba_size: usize },
    /// GPT header CRC32 mismatch.
    HeaderCrcMismatch { expected: u32, actual: u32 },
    /// Partition entry array CRC32 mismatch.
    EntriesCrcMismatch { expected: u32, actual: u32 },
    /// Usable LBA range is inverted (`first_usable_lba > last_usable_lba`).
    InvalidUsableRange { first: u64, last: u64 },
    /// Partition entry size is `< 128` or not a multiple of 8 bytes.
    InvalidEntrySize { size: usize },
    /// Arithmetic overflow when computing byte or LBA offsets.
    Overflow,
    /// Partition has `first_lba > last_lba`.
    InvertedPartitionRange {
        index: usize,
        first_lba: u64,
        last_lba: u64,
    },
    /// Partition extends outside `[first_usable_lba, last_usable_lba]`.
    PartitionOutOfBounds {
        index: usize,
        first_lba: u64,
        last_lba: u64,
        first_usable: u64,
        last_usable: u64,
    },
    /// Two populated partitions have overlapping LBA extents.
    OverlappingPartitions {
        first_index: usize,
        second_index: usize,
    },
    /// Neither primary nor backup GPT header validated cleanly.
    BothHeadersInvalid {
        primary: GptErrorKind,
        backup: GptErrorKind,
    },
    /// Requested partition index does not exist.
    PartitionNotFound { index: usize },
    /// Requested slice exceeds the partition boundary.
    SliceOutOfBounds,
}

/// Discriminant-only copy of [`GptError`] for `BothHeadersInvalid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptErrorKind {
    BufferTooShort,
    InvalidLbaSize,
    InvalidMbrSignature,
    MissingProtectiveMbrEntry,
    InvalidSignature,
    InvalidHeaderSize,
    HeaderCrcMismatch,
    EntriesCrcMismatch,
    InvalidUsableRange,
    InvalidEntrySize,
    Overflow,
    InvertedPartitionRange,
    PartitionOutOfBounds,
    OverlappingPartitions,
    Other,
}

impl GptError {
    /// Returns the coarse error kind for reporting dual-header failures.
    pub const fn kind(self) -> GptErrorKind {
        match self {
            Self::BufferTooShort { .. } => GptErrorKind::BufferTooShort,
            Self::InvalidLbaSize { .. } => GptErrorKind::InvalidLbaSize,
            Self::InvalidMbrSignature => GptErrorKind::InvalidMbrSignature,
            Self::MissingProtectiveMbrEntry => GptErrorKind::MissingProtectiveMbrEntry,
            Self::InvalidSignature => GptErrorKind::InvalidSignature,
            Self::InvalidHeaderSize { .. } => GptErrorKind::InvalidHeaderSize,
            Self::HeaderCrcMismatch { .. } => GptErrorKind::HeaderCrcMismatch,
            Self::EntriesCrcMismatch { .. } => GptErrorKind::EntriesCrcMismatch,
            Self::InvalidUsableRange { .. } => GptErrorKind::InvalidUsableRange,
            Self::InvalidEntrySize { .. } => GptErrorKind::InvalidEntrySize,
            Self::Overflow => GptErrorKind::Overflow,
            Self::InvertedPartitionRange { .. } => GptErrorKind::InvertedPartitionRange,
            Self::PartitionOutOfBounds { .. } => GptErrorKind::PartitionOutOfBounds,
            Self::OverlappingPartitions { .. } => GptErrorKind::OverlappingPartitions,
            Self::BothHeadersInvalid { .. }
            | Self::PartitionNotFound { .. }
            | Self::SliceOutOfBounds => GptErrorKind::Other,
        }
    }
}

/// Validated protective MBR entry describing the GPT span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectiveMbr {
    /// Entry index (`0..4`) containing type `0xEE`.
    pub entry_index: usize,
    /// Starting LBA recorded in the protective entry (normally `1`).
    pub starting_lba: u32,
    /// Length in LBAs recorded in the protective entry (`0xFFFF_FFFF` when clamped).
    pub size_in_lba: u32,
}

/// Validates that `mbr` contains a valid `0x55AA` boot signature and at least
/// one protective GPT (`0xEE`) partition entry.
pub fn validate_protective_mbr(mbr: &[u8]) -> Result<ProtectiveMbr, GptError> {
    if mbr.len() < MIN_LBA_SIZE {
        return Err(GptError::BufferTooShort {
            len: mbr.len(),
            required: MIN_LBA_SIZE,
        });
    }
    if mbr[510..512] != MBR_SIGNATURE {
        return Err(GptError::InvalidMbrSignature);
    }
    for i in 0..4 {
        let base = MBR_TABLE_OFFSET + i * MBR_ENTRY_SIZE;
        let os_type = mbr[base + 4];
        if os_type == MBR_TYPE_PROTECTIVE_GPT {
            let starting_lba =
                u32::from_le_bytes([mbr[base + 8], mbr[base + 9], mbr[base + 10], mbr[base + 11]]);
            let size_in_lba = u32::from_le_bytes([
                mbr[base + 12],
                mbr[base + 13],
                mbr[base + 14],
                mbr[base + 15],
            ]);
            if size_in_lba > 0 {
                return Ok(ProtectiveMbr {
                    entry_index: i,
                    starting_lba,
                    size_in_lba,
                });
            }
        }
    }
    Err(GptError::MissingProtectiveMbrEntry)
}

/// Which GPT header validated and produced a [`GptTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptHeaderSource {
    Primary,
    Backup,
}

/// Recognized GPT partition type GUID classifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
    EfiSystem,
    /// OpenZFS / Solaris `/usr` pool partition (`6A898CC3-1DD2-11B2-99A6-080020736631`).
    ZfsPool,
    /// Solaris / ZFS root partition (`6A85CF4D-1DD2-11B2-99A6-080020736631`).
    ZfsRoot,
    /// Linux swap partition (`0657FD6D-A4AB-43C4-84E5-0933C84B4F4F`).
    LinuxSwap,
    /// Linux filesystem data (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
    LinuxFilesystem,
    /// Any other non-zero partition type GUID.
    Unknown([u8; 16]),
}

impl PartitionKind {
    /// Classifies a mixed-endian UEFI GPT partition type GUID.
    pub const fn from_guid(guid: [u8; 16]) -> Self {
        match guid {
            GUID_EFI_SYSTEM => Self::EfiSystem,
            GUID_ZFS_POOL => Self::ZfsPool,
            GUID_ZFS_ROOT => Self::ZfsRoot,
            GUID_LINUX_SWAP => Self::LinuxSwap,
            GUID_LINUX_FILESYSTEM => Self::LinuxFilesystem,
            other => Self::Unknown(other),
        }
    }
}

/// Formats a mixed-endian UEFI GUID into canonical uppercase
/// `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` form.
pub fn format_guid(g: [u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    alloc::format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

/// Parsed GPT header metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptHeader {
    pub source: GptHeaderSource,
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub size_of_partition_entry: u32,
    pub partition_entry_array_crc32: u32,
}

/// One populated GPT partition entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartition {
    /// Zero-based entry slot inside the GPT partition array.
    pub slot_index: usize,
    /// Raw mixed-endian partition type GUID.
    pub type_guid: [u8; 16],
    /// Decoded partition type classification.
    pub kind: PartitionKind,
    /// Raw mixed-endian unique partition GUID.
    pub unique_guid: [u8; 16],
    /// Inclusive first LBA of the partition.
    pub first_lba: u64,
    /// Inclusive last LBA of the partition.
    pub last_lba: u64,
    /// Partition attribute flags.
    pub attributes: u64,
    /// Decoded UTF-16LE partition label (truncated at first NUL).
    pub name: String,
}

impl GptPartition {
    /// Returns the partition length in LBAs (`last_lba - first_lba + 1`).
    #[inline]
    pub const fn lba_count(&self) -> Option<u64> {
        match self.last_lba.checked_sub(self.first_lba) {
            Some(diff) => diff.checked_add(1),
            None => None,
        }
    }

    /// Returns the partition length in bytes for `lba_size`, or `None` on overflow.
    #[inline]
    pub const fn size_bytes(&self, lba_size: usize) -> Option<u64> {
        match self.lba_count() {
            Some(count) => count.checked_mul(lba_size as u64),
            None => None,
        }
    }

    /// Returns `true` when `self` and `other` share at least one LBA.
    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.first_lba <= other.last_lba && other.first_lba <= self.last_lba
    }
}

/// Validated GPT table with header metadata and populated non-overlapping partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptTable {
    pub header: GptHeader,
    pub lba_size: usize,
    pub partitions: Vec<GptPartition>,
}

impl GptTable {
    /// Resolves a partition-relative `(rel_lba, block_count)` range to an
    /// absolute disk LBA and byte offset, rejecting any out-of-bounds access.
    pub fn resolve_lba_range(
        &self,
        partition_index: usize,
        rel_lba: u64,
        block_count: u64,
    ) -> Result<(u64, u64), GptError> {
        let part = self
            .partitions
            .get(partition_index)
            .ok_or(GptError::PartitionNotFound {
                index: partition_index,
            })?;
        let total = part.lba_count().ok_or(GptError::Overflow)?;
        let rel_end = rel_lba.checked_add(block_count).ok_or(GptError::Overflow)?;
        if rel_end > total {
            return Err(GptError::SliceOutOfBounds);
        }
        let abs_lba = part
            .first_lba
            .checked_add(rel_lba)
            .ok_or(GptError::Overflow)?;
        let byte_off = abs_lba
            .checked_mul(self.lba_size as u64)
            .ok_or(GptError::Overflow)?;
        Ok((abs_lba, byte_off))
    }

    /// Returns a read-only byte subslice strictly inside partition
    /// `partition_index` at partition-relative `byte_offset` with length `len`.
    pub fn slice_partition_bytes<'a>(
        &self,
        disk: &'a [u8],
        partition_index: usize,
        byte_offset: u64,
        len: usize,
    ) -> Result<&'a [u8], GptError> {
        let part = self
            .partitions
            .get(partition_index)
            .ok_or(GptError::PartitionNotFound {
                index: partition_index,
            })?;
        slice_bytes(disk, self.lba_size, part, byte_offset, len)
    }
}

/// Safe byte-slice helper bounded strictly within `part`'s `[first_lba, last_lba]`.
pub fn slice_bytes<'a>(
    disk: &'a [u8],
    lba_size: usize,
    part: &GptPartition,
    byte_offset: u64,
    len: usize,
) -> Result<&'a [u8], GptError> {
    if lba_size < MIN_LBA_SIZE || !lba_size.is_power_of_two() {
        return Err(GptError::InvalidLbaSize { lba_size });
    }
    let part_start = part
        .first_lba
        .checked_mul(lba_size as u64)
        .ok_or(GptError::Overflow)?;
    let part_bytes = part.size_bytes(lba_size).ok_or(GptError::Overflow)?;
    let rel_end = byte_offset
        .checked_add(len as u64)
        .ok_or(GptError::Overflow)?;
    if rel_end > part_bytes {
        return Err(GptError::SliceOutOfBounds);
    }
    let abs_start = part_start
        .checked_add(byte_offset)
        .ok_or(GptError::Overflow)?;
    let abs_end = abs_start
        .checked_add(len as u64)
        .ok_or(GptError::Overflow)?;
    let start_usize = usize::try_from(abs_start).map_err(|_| GptError::Overflow)?;
    let end_usize = usize::try_from(abs_end).map_err(|_| GptError::Overflow)?;
    disk.get(start_usize..end_usize)
        .ok_or(GptError::SliceOutOfBounds)
}

/// Resolves a block-device I/O request `(rel_lba, byte_len)` within a
/// validated GPT partition extent `[first_lba, last_lba]`.
///
/// Enforces power-of-two `lba_size >= MIN_LBA_SIZE`, sector-aligned `byte_len`,
/// non-inverted partition bounds, and overflow-free containment, returning the
/// absolute disk LBA to pass to the parent namespace driver.
pub fn resolve_partition_io(
    first_lba: u64,
    last_lba: u64,
    rel_lba: u64,
    byte_len: usize,
    lba_size: usize,
) -> Result<u64, GptError> {
    if lba_size < MIN_LBA_SIZE || !lba_size.is_power_of_two() {
        return Err(GptError::InvalidLbaSize { lba_size });
    }
    if !byte_len.is_multiple_of(lba_size) {
        return Err(GptError::SliceOutOfBounds);
    }
    let total_lbas = last_lba
        .checked_sub(first_lba)
        .and_then(|diff| diff.checked_add(1))
        .ok_or(GptError::Overflow)?;
    let block_count = (byte_len / lba_size) as u64;
    let rel_end = rel_lba.checked_add(block_count).ok_or(GptError::Overflow)?;
    if rel_end > total_lbas {
        return Err(GptError::SliceOutOfBounds);
    }
    first_lba.checked_add(rel_lba).ok_or(GptError::Overflow)
}

/// Parses and validates a single GPT header (without reading the entry array).
pub fn parse_gpt_header(
    header_bytes: &[u8],
    lba_size: usize,
    source: GptHeaderSource,
) -> Result<GptHeader, GptError> {
    if lba_size < MIN_LBA_SIZE || !lba_size.is_power_of_two() {
        return Err(GptError::InvalidLbaSize { lba_size });
    }
    if header_bytes.len() < GPT_HEADER_MIN_SIZE {
        return Err(GptError::BufferTooShort {
            len: header_bytes.len(),
            required: GPT_HEADER_MIN_SIZE,
        });
    }
    if header_bytes[0..8] != GPT_SIGNATURE {
        return Err(GptError::InvalidSignature);
    }
    let revision = read_le_u32(header_bytes, 8)?;
    let header_size = read_le_u32(header_bytes, 12)?;
    let header_size_usize = header_size as usize;
    if header_size_usize < GPT_HEADER_MIN_SIZE
        || header_size_usize > lba_size
        || header_size_usize > header_bytes.len()
    {
        return Err(GptError::InvalidHeaderSize {
            size: header_size_usize,
            lba_size,
        });
    }
    let expected_crc = read_le_u32(header_bytes, 16)?;
    let actual_crc = gpt_header_crc32(header_bytes, header_size_usize)?;
    if actual_crc != expected_crc {
        return Err(GptError::HeaderCrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let my_lba = read_le_u64(header_bytes, 24)?;
    let alternate_lba = read_le_u64(header_bytes, 32)?;
    let first_usable_lba = read_le_u64(header_bytes, 40)?;
    let last_usable_lba = read_le_u64(header_bytes, 48)?;
    if first_usable_lba > last_usable_lba {
        return Err(GptError::InvalidUsableRange {
            first: first_usable_lba,
            last: last_usable_lba,
        });
    }

    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&header_bytes[56..72]);

    let partition_entry_lba = read_le_u64(header_bytes, 72)?;
    let num_partition_entries = read_le_u32(header_bytes, 80)?;
    let size_of_partition_entry = read_le_u32(header_bytes, 84)?;
    let entry_size_usize = size_of_partition_entry as usize;
    if entry_size_usize < GPT_ENTRY_MIN_SIZE || !entry_size_usize.is_multiple_of(8) {
        return Err(GptError::InvalidEntrySize {
            size: entry_size_usize,
        });
    }
    let partition_entry_array_crc32 = read_le_u32(header_bytes, 88)?;

    Ok(GptHeader {
        source,
        revision,
        header_size,
        header_crc32: expected_crc,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partition_entry_lba,
        num_partition_entries,
        size_of_partition_entry,
        partition_entry_array_crc32,
    })
}

/// Parses and validates a GPT header and its partition entry array.
pub fn parse_gpt(
    header_bytes: &[u8],
    entries_bytes: &[u8],
    lba_size: usize,
    source: GptHeaderSource,
) -> Result<GptTable, GptError> {
    let header = parse_gpt_header(header_bytes, lba_size, source)?;
    let entry_size = header.size_of_partition_entry as usize;
    let entry_count = header.num_partition_entries as usize;
    let array_len = entry_count
        .checked_mul(entry_size)
        .ok_or(GptError::Overflow)?;
    if entries_bytes.len() < array_len {
        return Err(GptError::BufferTooShort {
            len: entries_bytes.len(),
            required: array_len,
        });
    }

    let array_slice = &entries_bytes[..array_len];
    let actual_entries_crc = crc32_ieee(array_slice);
    if actual_entries_crc != header.partition_entry_array_crc32 {
        return Err(GptError::EntriesCrcMismatch {
            expected: header.partition_entry_array_crc32,
            actual: actual_entries_crc,
        });
    }

    let mut partitions: Vec<GptPartition> = Vec::new();
    for slot_index in 0..entry_count {
        let base = slot_index * entry_size;
        let entry = &array_slice[base..base + entry_size];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entry[0..16]);
        if type_guid == GUID_UNUSED {
            continue;
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&entry[16..32]);
        let first_lba = read_le_u64(entry, 32)?;
        let last_lba = read_le_u64(entry, 40)?;
        let attributes = read_le_u64(entry, 48)?;

        if first_lba > last_lba {
            return Err(GptError::InvertedPartitionRange {
                index: slot_index,
                first_lba,
                last_lba,
            });
        }
        if first_lba < header.first_usable_lba || last_lba > header.last_usable_lba {
            return Err(GptError::PartitionOutOfBounds {
                index: slot_index,
                first_lba,
                last_lba,
                first_usable: header.first_usable_lba,
                last_usable: header.last_usable_lba,
            });
        }

        let name = decode_utf16le_name(&entry[56..128]);
        let candidate = GptPartition {
            slot_index,
            type_guid,
            kind: PartitionKind::from_guid(type_guid),
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        };
        for prev in &partitions {
            if prev.overlaps(&candidate) {
                return Err(GptError::OverlappingPartitions {
                    first_index: prev.slot_index,
                    second_index: candidate.slot_index,
                });
            }
        }
        partitions.push(candidate);
    }

    Ok(GptTable {
        header,
        lba_size,
        partitions,
    })
}

/// Validates the protective MBR (`0xEE`), tries the primary GPT header/array,
/// and falls back to the backup GPT header/array if primary validation fails.
pub fn parse_gpt_with_backup(
    mbr: &[u8],
    primary_header: &[u8],
    primary_entries: &[u8],
    backup_header: &[u8],
    backup_entries: &[u8],
    lba_size: usize,
) -> Result<GptTable, GptError> {
    let _ = validate_protective_mbr(mbr)?;
    match parse_gpt(
        primary_header,
        primary_entries,
        lba_size,
        GptHeaderSource::Primary,
    ) {
        Ok(table) => Ok(table),
        Err(primary_err) => match parse_gpt(
            backup_header,
            backup_entries,
            lba_size,
            GptHeaderSource::Backup,
        ) {
            Ok(table) => Ok(table),
            Err(backup_err) => Err(GptError::BothHeadersInvalid {
                primary: primary_err.kind(),
                backup: backup_err.kind(),
            }),
        },
    }
}

/// Parses a complete disk image slice, validating LBA 0 protective MBR, trying
/// LBA 1 primary GPT, and falling back to the final-LBA backup GPT.
pub fn parse_gpt_from_disk(disk: &[u8], lba_size: usize) -> Result<GptTable, GptError> {
    if lba_size < MIN_LBA_SIZE || !lba_size.is_power_of_two() {
        return Err(GptError::InvalidLbaSize { lba_size });
    }
    let min_disk_len = lba_size.checked_mul(3).ok_or(GptError::Overflow)?;
    if disk.len() < min_disk_len {
        return Err(GptError::BufferTooShort {
            len: disk.len(),
            required: min_disk_len,
        });
    }
    let total_lbas = disk.len() / lba_size;
    let mbr = &disk[..lba_size];
    let _ = validate_protective_mbr(mbr)?;

    let primary_try = (|| -> Result<GptTable, GptError> {
        let hdr_bytes = &disk[lba_size..2 * lba_size];
        let hdr = parse_gpt_header(hdr_bytes, lba_size, GptHeaderSource::Primary)?;
        let entries_start = hdr
            .partition_entry_lba
            .checked_mul(lba_size as u64)
            .ok_or(GptError::Overflow)?;
        let entries_start_usize = usize::try_from(entries_start).map_err(|_| GptError::Overflow)?;
        let entries = disk
            .get(entries_start_usize..)
            .ok_or(GptError::BufferTooShort {
                len: disk.len(),
                required: entries_start_usize,
            })?;
        parse_gpt(hdr_bytes, entries, lba_size, GptHeaderSource::Primary)
    })();

    match primary_try {
        Ok(table) => Ok(table),
        Err(primary_err) => {
            let backup_try = (|| -> Result<GptTable, GptError> {
                let backup_off = (total_lbas - 1)
                    .checked_mul(lba_size)
                    .ok_or(GptError::Overflow)?;
                let hdr_bytes = disk.get(backup_off..backup_off + lba_size).ok_or(
                    GptError::BufferTooShort {
                        len: disk.len(),
                        required: backup_off + lba_size,
                    },
                )?;
                let hdr = parse_gpt_header(hdr_bytes, lba_size, GptHeaderSource::Backup)?;
                let entries_start = hdr
                    .partition_entry_lba
                    .checked_mul(lba_size as u64)
                    .ok_or(GptError::Overflow)?;
                let entries_start_usize =
                    usize::try_from(entries_start).map_err(|_| GptError::Overflow)?;
                let entries = disk
                    .get(entries_start_usize..)
                    .ok_or(GptError::BufferTooShort {
                        len: disk.len(),
                        required: entries_start_usize,
                    })?;
                parse_gpt(hdr_bytes, entries, lba_size, GptHeaderSource::Backup)
            })();

            match backup_try {
                Ok(table) => Ok(table),
                Err(backup_err) => Err(GptError::BothHeadersInvalid {
                    primary: primary_err.kind(),
                    backup: backup_err.kind(),
                }),
            }
        }
    }
}

fn decode_utf16le_name(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for &chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(chunk);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    String::from_utf16_lossy(&units)
}

#[inline]
fn read_le_u32(buf: &[u8], offset: usize) -> Result<u32, GptError> {
    let end = offset.checked_add(4).ok_or(GptError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(GptError::BufferTooShort {
        len: buf.len(),
        required: end,
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_le_u64(buf: &[u8], offset: usize) -> Result<u64, GptError> {
    let end = offset.checked_add(8).ok_or(GptError::Overflow)?;
    let slice = buf.get(offset..end).ok_or(GptError::BufferTooShort {
        len: buf.len(),
        required: end,
    })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf16le_name(name: &str) -> [u8; 72] {
        let mut out = [0u8; 72];
        for (i, u) in name.encode_utf16().take(36).enumerate() {
            let b = u.to_le_bytes();
            out[2 * i] = b[0];
            out[2 * i + 1] = b[1];
        }
        out
    }

    fn build_protective_mbr(disk_lbas: u64) -> [u8; 512] {
        let mut mbr = [0u8; 512];
        mbr[446 + 4] = MBR_TYPE_PROTECTIVE_GPT;
        mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        let span = (disk_lbas.saturating_sub(1)).min(u32::MAX as u64) as u32;
        mbr[446 + 12..446 + 16].copy_from_slice(&span.to_le_bytes());
        mbr[510..512].copy_from_slice(&MBR_SIGNATURE);
        mbr
    }

    fn build_gpt_entry(
        type_guid: [u8; 16],
        unique_guid: [u8; 16],
        first_lba: u64,
        last_lba: u64,
        name: &str,
    ) -> [u8; 128] {
        let mut e = [0u8; 128];
        e[0..16].copy_from_slice(&type_guid);
        e[16..32].copy_from_slice(&unique_guid);
        e[32..40].copy_from_slice(&first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&last_lba.to_le_bytes());
        e[56..128].copy_from_slice(&encode_utf16le_name(name));
        e
    }

    fn build_gpt_header(
        my_lba: u64,
        alt_lba: u64,
        first_usable: u64,
        last_usable: u64,
        entry_lba: u64,
        num_entries: u32,
        entries: &[u8],
    ) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(&GPT_SIGNATURE);
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&(GPT_HEADER_MIN_SIZE as u32).to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&[0x11; 16]);
        h[72..80].copy_from_slice(&entry_lba.to_le_bytes());
        h[80..84].copy_from_slice(&num_entries.to_le_bytes());
        h[84..88].copy_from_slice(&(GPT_ENTRY_MIN_SIZE as u32).to_le_bytes());
        let entries_crc = crc32_ieee(entries);
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hdr_crc = gpt_header_crc32(&h, GPT_HEADER_MIN_SIZE).unwrap();
        h[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
        h
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn guid_formatting_matches_canonical_efi_system_guid() {
        assert_eq!(
            format_guid(GUID_EFI_SYSTEM),
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
        assert_eq!(
            format_guid(GUID_ZFS_POOL),
            "6A898CC3-1DD2-11B2-99A6-080020736631"
        );
    }

    #[test]
    fn synthetic_cyrene_nvme2n1_esp_and_zfs_rpool() {
        // Synthetic Cyrene nvme2n1 layout (4TB = 7_814_037_168 512B LBAs):
        // - Partition 1: 32 GiB EFI System Partition (2048 ..= 67_110_911)
        // - Partition 2: ZFS rpool mirror member (67_110_912 ..= 7_814_037_134)
        let total_lbas: u64 = 7_814_037_168;
        let esp_first: u64 = 2_048;
        let esp_lbas: u64 = (32u64 * 1024 * 1024 * 1024) / 512; // 67_108_864
        let esp_last: u64 = esp_first + esp_lbas - 1;
        let zfs_first: u64 = esp_last + 1;
        let zfs_last: u64 = total_lbas - 34;

        let mbr = build_protective_mbr(total_lbas);
        let mut entries = alloc::vec![0u8; 4 * 128];
        entries[0..128].copy_from_slice(&build_gpt_entry(
            GUID_EFI_SYSTEM,
            [0xA1; 16],
            esp_first,
            esp_last,
            "EFI System Partition",
        ));
        entries[128..256].copy_from_slice(&build_gpt_entry(
            GUID_ZFS_POOL,
            [0xB2; 16],
            zfs_first,
            zfs_last,
            "rpool",
        ));

        let primary = build_gpt_header(1, total_lbas - 1, 34, total_lbas - 34, 2, 4, &entries);
        let backup = build_gpt_header(
            total_lbas - 1,
            1,
            34,
            total_lbas - 34,
            total_lbas - 5,
            4,
            &entries,
        );

        let table = parse_gpt_with_backup(&mbr, &primary, &entries, &backup, &entries, 512)
            .expect("valid Cyrene GPT");
        assert_eq!(table.header.source, GptHeaderSource::Primary);
        assert_eq!(table.partitions.len(), 2);

        let esp = &table.partitions[0];
        assert_eq!(esp.kind, PartitionKind::EfiSystem);
        assert_eq!(esp.name, "EFI System Partition");
        assert_eq!(esp.size_bytes(512), Some(32 * 1024 * 1024 * 1024));

        let rpool = &table.partitions[1];
        assert_eq!(rpool.kind, PartitionKind::ZfsPool);
        assert_eq!(rpool.name, "rpool");
        assert_eq!(rpool.first_lba, zfs_first);
        assert_eq!(rpool.last_lba, zfs_last);
        assert!(!esp.overlaps(rpool));

        // Relative LBA resolution stays inside partition bounds.
        assert_eq!(
            table.resolve_lba_range(0, 10, 4),
            Ok((esp_first + 10, (esp_first + 10) * 512))
        );
        assert_eq!(
            table.resolve_lba_range(0, esp_lbas, 1),
            Err(GptError::SliceOutOfBounds)
        );
        assert_eq!(
            table.resolve_lba_range(5, 0, 1),
            Err(GptError::PartitionNotFound { index: 5 })
        );
    }

    #[test]
    fn rejects_bad_crc_and_falls_back_to_backup_header() {
        let total_lbas = 256u64;
        let mbr = build_protective_mbr(total_lbas);
        let mut entries = alloc::vec![0u8; 4 * 128];
        entries[0..128].copy_from_slice(&build_gpt_entry(
            GUID_ZFS_ROOT,
            [1; 16],
            34,
            100,
            "zfs-root",
        ));
        entries[128..256].copy_from_slice(&build_gpt_entry(
            GUID_LINUX_SWAP,
            [2; 16],
            101,
            150,
            "swap",
        ));
        entries[256..384].copy_from_slice(&build_gpt_entry(
            GUID_LINUX_FILESYSTEM,
            [3; 16],
            151,
            200,
            "data",
        ));

        let primary = build_gpt_header(1, total_lbas - 1, 34, 222, 2, 4, &entries);
        let backup = build_gpt_header(total_lbas - 1, 1, 34, 222, total_lbas - 2, 4, &entries);

        // Corrupt primary header CRC32.
        let mut bad_primary_hdr = primary;
        bad_primary_hdr[20] ^= 0xFF;
        assert!(matches!(
            parse_gpt(&bad_primary_hdr, &entries, 512, GptHeaderSource::Primary),
            Err(GptError::HeaderCrcMismatch { .. })
        ));
        let fallback =
            parse_gpt_with_backup(&mbr, &bad_primary_hdr, &entries, &backup, &entries, 512)
                .expect("backup fallback should succeed");
        assert_eq!(fallback.header.source, GptHeaderSource::Backup);
        assert_eq!(fallback.partitions[0].kind, PartitionKind::ZfsRoot);
        assert_eq!(fallback.partitions[1].kind, PartitionKind::LinuxSwap);
        assert_eq!(fallback.partitions[2].kind, PartitionKind::LinuxFilesystem);

        // Corrupt primary entry array CRC32.
        let mut bad_entries = entries.clone();
        bad_entries[60] ^= 0x01;
        assert!(matches!(
            parse_gpt(&primary, &bad_entries, 512, GptHeaderSource::Primary),
            Err(GptError::EntriesCrcMismatch { .. })
        ));
        let fallback2 = parse_gpt_with_backup(&mbr, &primary, &bad_entries, &backup, &entries, 512)
            .expect("backup fallback on bad entry CRC should succeed");
        assert_eq!(fallback2.header.source, GptHeaderSource::Backup);

        // Both invalid returns BothHeadersInvalid.
        assert!(matches!(
            parse_gpt_with_backup(&mbr, &bad_primary_hdr, &entries, &backup, &bad_entries, 512),
            Err(GptError::BothHeadersInvalid {
                primary: GptErrorKind::HeaderCrcMismatch,
                backup: GptErrorKind::EntriesCrcMismatch,
            })
        ));
    }

    #[test]
    fn rejects_overlapping_inverted_and_out_of_bounds_partitions() {
        // Overlapping extents (34..=100 and 100..=150 share LBA 100).
        let mut overlap = alloc::vec![0u8; 2 * 128];
        overlap[0..128].copy_from_slice(&build_gpt_entry(GUID_EFI_SYSTEM, [1; 16], 34, 100, "a"));
        overlap[128..256].copy_from_slice(&build_gpt_entry(GUID_ZFS_POOL, [2; 16], 100, 150, "b"));
        let hdr = build_gpt_header(1, 255, 34, 222, 2, 2, &overlap);
        assert_eq!(
            parse_gpt(&hdr, &overlap, 512, GptHeaderSource::Primary),
            Err(GptError::OverlappingPartitions {
                first_index: 0,
                second_index: 1
            })
        );

        // Out-of-bounds partition (last_lba 223 > last_usable 222).
        let mut oob = alloc::vec![0u8; 128];
        oob[0..128].copy_from_slice(&build_gpt_entry(GUID_EFI_SYSTEM, [1; 16], 34, 223, "oob"));
        let hdr_oob = build_gpt_header(1, 255, 34, 222, 2, 1, &oob);
        assert_eq!(
            parse_gpt(&hdr_oob, &oob, 512, GptHeaderSource::Primary),
            Err(GptError::PartitionOutOfBounds {
                index: 0,
                first_lba: 34,
                last_lba: 223,
                first_usable: 34,
                last_usable: 222
            })
        );

        // Inverted partition (first_lba > last_lba).
        let mut inv = alloc::vec![0u8; 128];
        inv[0..128].copy_from_slice(&build_gpt_entry(GUID_EFI_SYSTEM, [1; 16], 90, 80, "inv"));
        let hdr_inv = build_gpt_header(1, 255, 34, 222, 2, 1, &inv);
        assert_eq!(
            parse_gpt(&hdr_inv, &inv, 512, GptHeaderSource::Primary),
            Err(GptError::InvertedPartitionRange {
                index: 0,
                first_lba: 90,
                last_lba: 80
            })
        );
    }

    #[test]
    fn parse_gpt_from_disk_and_slice_bytes_work_with_backup_fallback() {
        let total_lbas = 64usize;
        let lba_size = 512usize;
        let mut disk = alloc::vec![0u8; total_lbas * lba_size];
        disk[0..512].copy_from_slice(&build_protective_mbr(total_lbas as u64));

        let mut entries = alloc::vec![0u8; 2 * 128];
        entries[0..128].copy_from_slice(&build_gpt_entry(GUID_EFI_SYSTEM, [9; 16], 34, 40, "ESP"));
        let primary = build_gpt_header(1, (total_lbas - 1) as u64, 34, 60, 2, 2, &entries);
        let backup = build_gpt_header(
            (total_lbas - 1) as u64,
            1,
            34,
            60,
            (total_lbas - 2) as u64,
            2,
            &entries,
        );
        disk[512..1024].copy_from_slice(&primary);
        disk[1024..1280].copy_from_slice(&entries);
        disk[(total_lbas - 2) * 512..(total_lbas - 2) * 512 + 256].copy_from_slice(&entries);
        disk[(total_lbas - 1) * 512..].copy_from_slice(&backup);

        // Write sentinel bytes inside partition 0 at relative offset 512.
        let sentinel = b"MOSS-ESP";
        disk[35 * 512..35 * 512 + sentinel.len()].copy_from_slice(sentinel);

        // Corrupt primary signature to force backup recovery.
        disk[512] = b'X';
        let table = parse_gpt_from_disk(&disk, lba_size).expect("backup recovery");
        assert_eq!(table.header.source, GptHeaderSource::Backup);
        let sliced = table
            .slice_partition_bytes(&disk, 0, 512, sentinel.len())
            .expect("slice inside partition");
        assert_eq!(sliced, sentinel);
        assert_eq!(
            table.slice_partition_bytes(&disk, 0, 7 * 512, 1),
            Err(GptError::SliceOutOfBounds)
        );
    }

    #[test]
    fn resolve_partition_io_enforces_bounds_alignment_and_no_overflow() {
        assert_eq!(resolve_partition_io(2048, 4095, 0, 512, 512), Ok(2048));
        assert_eq!(resolve_partition_io(2048, 4095, 2047, 512, 512), Ok(4095));
        assert_eq!(resolve_partition_io(2048, 4095, 2048, 0, 512), Ok(4096));
        assert_eq!(
            resolve_partition_io(2048, 4095, 2047, 1024, 512),
            Err(GptError::SliceOutOfBounds)
        );
        assert_eq!(
            resolve_partition_io(2048, 4095, u64::MAX, 512, 512),
            Err(GptError::Overflow)
        );
        assert_eq!(
            resolve_partition_io(4096, 2048, 0, 512, 512),
            Err(GptError::Overflow)
        );
        assert_eq!(
            resolve_partition_io(2048, 4095, 0, 513, 512),
            Err(GptError::SliceOutOfBounds)
        );
        assert_eq!(
            resolve_partition_io(2048, 4095, 0, 512, 500),
            Err(GptError::InvalidLbaSize { lba_size: 500 })
        );
    }
}
