//! Mach-O 64-bit (`mach_header_64`) and Universal/Fat binary (`fat_header`,
//! `fat_arch`, `fat_arch_64`) header parsers.

/// `MH_MAGIC_64` (native/little-endian 64-bit Mach-O).
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// `MH_CIGAM_64` (byte-swapped 64-bit Mach-O).
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;
/// `FAT_MAGIC` (32-bit Universal binary, big-endian on disk).
pub const FAT_MAGIC: u32 = 0xcafe_babe;
/// `FAT_CIGAM` (byte-swapped 32-bit Universal binary magic).
pub const FAT_CIGAM: u32 = 0xbeba_feca;
/// `FAT_MAGIC_64` (64-bit Universal binary, big-endian on disk).
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// `FAT_CIGAM_64` (byte-swapped 64-bit Universal binary magic).
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

/// Exact size of `struct mach_header_64`.
pub const MACH_HEADER_64_SIZE: usize = 32;
/// Exact size of `struct fat_header`.
pub const FAT_HEADER_SIZE: usize = 8;
/// Exact size of `struct fat_arch`.
pub const FAT_ARCH_SIZE: usize = 20;
/// Exact size of `struct fat_arch_64`.
pub const FAT_ARCH_64_SIZE: usize = 32;

/// `CPU_TYPE_X86_64` (`CPU_TYPE_X86 | CPU_ARCH_ABI64`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// `CPU_TYPE_ARM64` (`CPU_TYPE_ARM | CPU_ARCH_ABI64`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// `CPU_TYPE_ARM64_32` (`CPU_TYPE_ARM | CPU_ARCH_ABI64_32`).
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

/// `MH_EXECUTE` file type.
pub const MH_EXECUTE: u32 = 2;
/// `MH_NOUNDEFS` header flag.
pub const MH_NOUNDEFS: u32 = 0x0000_0001;
/// `MH_DYLDLINK` header flag.
pub const MH_DYLDLINK: u32 = 0x0000_0004;
/// `MH_TWOLEVEL` header flag.
pub const MH_TWOLEVEL: u32 = 0x0000_0080;
/// `MH_PIE` header flag (position-independent executable).
pub const MH_PIE: u32 = 0x0020_0000;
/// `MH_NO_HEAP_EXECUTION` header flag.
pub const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

/// Maximum number of fat slices accepted by header validation.
pub const MAX_FAT_ARCHES: u32 = 32;
/// Maximum alignment exponent (`2^30` bytes) accepted in `fat_arch`.
pub const MAX_FAT_ALIGN_EXP: u32 = 30;

/// Error returned while parsing or validating a Mach-O or Fat binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachOError {
    /// Input buffer is shorter than the required structure.
    Truncated,
    /// Magic number does not match any supported Mach-O 64 or Fat header.
    InvalidMagic,
    /// Integer overflow while computing offsets, sizes, or address ranges.
    Overflow,
    /// `sizeofcmds` or `ncmds` exceeds the image bounds or alignment rules.
    InvalidLoadCommandTable,
    /// Load command `cmdsize` is smaller than 8 bytes, misaligned, or exceeds `sizeofcmds`.
    InvalidLoadCommandSize,
    /// Load command string offset is out of bounds, missing NUL, or invalid UTF-8.
    InvalidString,
    /// Segment `fileoff..fileoff+filesize` exceeds the image slice.
    SegmentOutOfBounds,
    /// Segment virtual address range overlaps another segment.
    OverlappingSegments,
    /// Segment violates W^X (`VM_PROT_WRITE | VM_PROT_EXECUTE`).
    WritableExecutableSegment,
    /// Section falls outside its owning segment's virtual or file bounds.
    SectionOutOfBounds,
    /// `LC_MAIN` entrypoint offset is missing from any executable segment.
    InvalidEntryPoint,
    /// Required `LC_LOAD_DYLINKER` or `LC_MAIN` command is missing or invalid.
    MissingRequiredCommand,
    /// Duplicate singleton load command (e.g. two `LC_MAIN` or `LC_UUID` entries).
    DuplicateSingletonCommand,
    /// Fat binary contains zero or too many architecture slices.
    InvalidFatHeader,
    /// Fat architecture slice is out of bounds or improperly aligned.
    InvalidFatSlice,
    /// Requested CPU architecture was not present in the Fat binary.
    ArchNotFound,
    /// Embedded code signature `SuperBlob` header or blob index table is invalid.
    InvalidCodeSignature,
}

/// Byte order of a Mach-O or Fat header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    /// Little-endian.
    Little,
    /// Big-endian.
    Big,
}

impl Endian {
    /// Read a `u32` from `bytes` starting at `off`.
    #[inline]
    #[must_use]
    pub fn read_u32(self, bytes: &[u8], off: usize) -> Option<u32> {
        let end = off.checked_add(4)?;
        if end > bytes.len() {
            return None;
        }
        let arr = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        Some(match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        })
    }

    /// Read a `u64` from `bytes` starting at `off`.
    #[inline]
    #[must_use]
    pub fn read_u64(self, bytes: &[u8], off: usize) -> Option<u64> {
        let end = off.checked_add(8)?;
        if end > bytes.len() {
            return None;
        }
        let arr = [
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ];
        Some(match self {
            Self::Little => u64::from_le_bytes(arr),
            Self::Big => u64::from_be_bytes(arr),
        })
    }
}

/// Recognized Mach-O CPU types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuType {
    /// `x86_64` (`0x0100_0007`).
    X86_64,
    /// `arm64` (`0x0100_000c`).
    Arm64,
    /// `arm64_32` (`0x0200_000c`).
    Arm64_32,
    /// Unrecognized raw `cpu_type_t` value.
    Other(u32),
}

impl CpuType {
    /// Decode a raw `cpu_type_t`.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            CPU_TYPE_X86_64 => Self::X86_64,
            CPU_TYPE_ARM64 => Self::Arm64,
            CPU_TYPE_ARM64_32 => Self::Arm64_32,
            other => Self::Other(other),
        }
    }

    /// Raw `cpu_type_t` integer value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::X86_64 => CPU_TYPE_X86_64,
            Self::Arm64 => CPU_TYPE_ARM64,
            Self::Arm64_32 => CPU_TYPE_ARM64_32,
            Self::Other(v) => v,
        }
    }
}

/// Recognized Mach-O file types (`mach_header_64.filetype`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachOFileType {
    /// Relocatable object (`MH_OBJECT = 1`).
    Object,
    /// Demand-paged executable (`MH_EXECUTE = 2`).
    Execute,
    /// Core file (`MH_CORE = 4`).
    Core,
    /// Preloaded executable (`MH_PRELOAD = 5`).
    Preload,
    /// Dynamically bound shared library (`MH_DYLIB = 6`).
    Dylib,
    /// Dynamic link editor (`MH_DYLINKER = 7`).
    Dylinker,
    /// Dynamically bound bundle (`MH_BUNDLE = 8`).
    Bundle,
    /// Other raw file type.
    Other(u32),
}

impl MachOFileType {
    /// Decode a raw `filetype` field.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::Object,
            2 => Self::Execute,
            4 => Self::Core,
            5 => Self::Preload,
            6 => Self::Dylib,
            7 => Self::Dylinker,
            8 => Self::Bundle,
            other => Self::Other(other),
        }
    }
}

/// Parsed 32-byte `struct mach_header_64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachHeader64 {
    /// Detected endianness from magic (`MH_MAGIC_64` vs `MH_CIGAM_64`).
    pub endian: Endian,
    /// CPU architecture.
    pub cputype: CpuType,
    /// CPU subtype.
    pub cpusubtype: u32,
    /// Mach-O file type.
    pub filetype: MachOFileType,
    /// Number of load commands immediately following the header.
    pub ncmds: u32,
    /// Total byte size of all load commands.
    pub sizeofcmds: u32,
    /// Header flags (`MH_PIE`, `MH_DYLDLINK`, ...).
    pub flags: u32,
    /// Reserved field (should be 0).
    pub reserved: u32,
}

impl MachHeader64 {
    /// Parse a 64-bit Mach-O header from the start of `data`.
    pub fn parse(data: &[u8]) -> Result<Self, MachOError> {
        if data.len() < MACH_HEADER_64_SIZE {
            return Err(MachOError::Truncated);
        }
        let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let endian = match magic_le {
            MH_MAGIC_64 => Endian::Little,
            MH_CIGAM_64 => Endian::Big,
            _ => return Err(MachOError::InvalidMagic),
        };
        Ok(Self {
            endian,
            cputype: CpuType::from_raw(endian.read_u32(data, 4).ok_or(MachOError::Truncated)?),
            cpusubtype: endian.read_u32(data, 8).ok_or(MachOError::Truncated)?,
            filetype: MachOFileType::from_raw(
                endian.read_u32(data, 12).ok_or(MachOError::Truncated)?,
            ),
            ncmds: endian.read_u32(data, 16).ok_or(MachOError::Truncated)?,
            sizeofcmds: endian.read_u32(data, 20).ok_or(MachOError::Truncated)?,
            flags: endian.read_u32(data, 24).ok_or(MachOError::Truncated)?,
            reserved: endian.read_u32(data, 28).ok_or(MachOError::Truncated)?,
        })
    }

    /// Whether `MH_PIE` is set.
    #[must_use]
    pub const fn is_pie(&self) -> bool {
        (self.flags & MH_PIE) != 0
    }
}

/// Parsed 8-byte Universal/Fat header (`struct fat_header`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatHeader {
    /// `true` for `FAT_MAGIC_64` (`fat_arch_64` entries), `false` for `FAT_MAGIC`.
    pub is_64: bool,
    /// Number of architecture entries immediately following the header.
    pub nfat_arch: u32,
}

impl FatHeader {
    /// Parse a Universal/Fat header (always big-endian on disk per Apple spec).
    pub fn parse(data: &[u8]) -> Result<Self, MachOError> {
        if data.len() < FAT_HEADER_SIZE {
            return Err(MachOError::Truncated);
        }
        let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let is_64 = match magic_be {
            FAT_MAGIC => false,
            FAT_MAGIC_64 => true,
            _ => return Err(MachOError::InvalidMagic),
        };
        let nfat_arch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if nfat_arch == 0 || nfat_arch > MAX_FAT_ARCHES {
            return Err(MachOError::InvalidFatHeader);
        }
        Ok(Self { is_64, nfat_arch })
    }

    /// Byte size of each arch entry following the header.
    #[must_use]
    pub const fn entry_size(&self) -> usize {
        if self.is_64 {
            FAT_ARCH_64_SIZE
        } else {
            FAT_ARCH_SIZE
        }
    }
}

/// Unified architecture slice descriptor (`fat_arch` / `fat_arch_64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatArch {
    /// Target CPU type.
    pub cputype: CpuType,
    /// Target CPU subtype.
    pub cpusubtype: u32,
    /// File offset of the Mach-O slice.
    pub offset: u64,
    /// Byte length of the Mach-O slice.
    pub size: u64,
    /// Power-of-two alignment exponent (`0..=30`).
    pub align: u32,
}

/// Return the number of architecture slices in a Universal/Fat binary.
pub fn fat_arch_count(data: &[u8]) -> Result<u32, MachOError> {
    Ok(FatHeader::parse(data)?.nfat_arch)
}

/// Parse and validate all architecture entries in a Universal/Fat binary.
pub fn iter_fat_arches(data: &[u8]) -> Result<FatArchIter<'_>, MachOError> {
    let hdr = FatHeader::parse(data)?;
    let table_len = (hdr.nfat_arch as usize)
        .checked_mul(hdr.entry_size())
        .ok_or(MachOError::Overflow)?;
    let table_end = FAT_HEADER_SIZE
        .checked_add(table_len)
        .ok_or(MachOError::Overflow)?;
    if table_end > data.len() {
        return Err(MachOError::Truncated);
    }
    Ok(FatArchIter {
        data,
        is_64: hdr.is_64,
        index: 0,
        count: hdr.nfat_arch,
        table_end: table_end as u64,
    })
}

/// Bounds-checked iterator over `fat_arch` / `fat_arch_64` records.
pub struct FatArchIter<'a> {
    data: &'a [u8],
    is_64: bool,
    index: u32,
    count: u32,
    table_end: u64,
}

/// Validate bounds, alignment, and overflow invariants for a single fat slice.
#[inline]
pub(crate) fn validate_fat_arch_bounds(
    data_len: u64,
    table_end: u64,
    slice_off: u64,
    slice_size: u64,
    align: u32,
) -> Result<(), MachOError> {
    if align > MAX_FAT_ALIGN_EXP || slice_size == 0 || slice_off < table_end {
        return Err(MachOError::InvalidFatSlice);
    }
    let align_mask = (1u64 << align) - 1;
    if (slice_off & align_mask) != 0 {
        return Err(MachOError::InvalidFatSlice);
    }
    let end = slice_off
        .checked_add(slice_size)
        .ok_or(MachOError::Overflow)?;
    if end > data_len {
        return Err(MachOError::InvalidFatSlice);
    }
    Ok(())
}

impl FatArchIter<'_> {
    fn parse_next(&mut self) -> Result<FatArch, MachOError> {
        let stride = if self.is_64 {
            FAT_ARCH_64_SIZE
        } else {
            FAT_ARCH_SIZE
        };
        let off = FAT_HEADER_SIZE + (self.index as usize) * stride;
        self.index += 1;

        let cpu = Endian::Big
            .read_u32(self.data, off)
            .ok_or(MachOError::Truncated)?;
        let sub = Endian::Big
            .read_u32(self.data, off + 4)
            .ok_or(MachOError::Truncated)?;
        let (slice_off, slice_size, align) = if self.is_64 {
            (
                Endian::Big
                    .read_u64(self.data, off + 8)
                    .ok_or(MachOError::Truncated)?,
                Endian::Big
                    .read_u64(self.data, off + 16)
                    .ok_or(MachOError::Truncated)?,
                Endian::Big
                    .read_u32(self.data, off + 24)
                    .ok_or(MachOError::Truncated)?,
            )
        } else {
            (
                u64::from(
                    Endian::Big
                        .read_u32(self.data, off + 8)
                        .ok_or(MachOError::Truncated)?,
                ),
                u64::from(
                    Endian::Big
                        .read_u32(self.data, off + 12)
                        .ok_or(MachOError::Truncated)?,
                ),
                Endian::Big
                    .read_u32(self.data, off + 16)
                    .ok_or(MachOError::Truncated)?,
            )
        };

        validate_fat_arch_bounds(
            self.data.len() as u64,
            self.table_end,
            slice_off,
            slice_size,
            align,
        )?;

        Ok(FatArch {
            cputype: CpuType::from_raw(cpu),
            cpusubtype: sub,
            offset: slice_off,
            size: slice_size,
            align,
        })
    }
}

impl Iterator for FatArchIter<'_> {
    type Item = Result<FatArch, MachOError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }
        Some(self.parse_next())
    }
}

/// Select and return the validated Mach-O slice matching `preferred_cputype`
/// from a Universal/Fat binary.
pub fn select_fat_slice(data: &[u8], preferred_cputype: u32) -> Result<&[u8], MachOError> {
    let mut found: Option<FatArch> = None;
    for item in iter_fat_arches(data)? {
        let arch = item?;
        if arch.cputype.raw() == preferred_cputype && found.is_none() {
            found = Some(arch);
        }
    }
    let arch = found.ok_or(MachOError::ArchNotFound)?;
    let start = usize::try_from(arch.offset).map_err(|_| MachOError::Overflow)?;
    let len = usize::try_from(arch.size).map_err(|_| MachOError::Overflow)?;
    let end = start.checked_add(len).ok_or(MachOError::Overflow)?;
    data.get(start..end).ok_or(MachOError::InvalidFatSlice)
}
