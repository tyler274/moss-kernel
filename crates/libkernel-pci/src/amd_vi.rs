//! AMD I/O Virtualization Technology (AMD-Vi / AMD IOMMU) table and
//! descriptor encodings.
//!
//! Pure, allocation-free helpers shared by the kernel AMD-Vi driver, host unit
//! tests, and bounded Kani proofs:
//!
//! - ACPI `IVRS` parsing (`IVHD` type `0x10` / `0x11` / `0x40` blocks, `IVMD`
//!   skipping, and `IVHD` device-entry iteration).
//! - MMIO register offsets and base-register encodings (Device Table, Command
//!   Buffer, Event Log).
//! - 256-bit Device Table Entries (`DTE`) for passthrough, blocked, and
//!   translated (host page table) domains.
//! - 4-level AMD I/O page-table entries (`PDE` / 4 KiB leaf `PTE`).
//! - 128-bit command encodings (`COMPLETION_WAIT`, `INVALIDATE_DEVTAB_ENTRY`,
//!   `INVALIDATE_IOMMU_PAGES`, `INVALIDATE_INTERRUPT_TABLE`,
//!   `INVALIDATE_IOMMU_ALL`) and Event Log entry decoding.
//!
//! Field layouts follow the AMD I/O Virtualization Technology (IOMMU)
//! Specification (#48882), matching Linux `drivers/iommu/amd/amd_iommu_types.h`.

/// Length of the fixed `IVRS` header (36-byte ACPI SDT header + `IVinfo` +
/// 8 reserved bytes) preceding the first `IVHD` / `IVMD` block.
pub const IVRS_HEADER_LEN: usize = 48;
/// Offset of the 32-bit `IVinfo` field inside `IVRS`.
pub const IVRS_IVINFO_OFFSET: usize = 36;

/// `IVHD` block type `0x10` (legacy, 24-byte header).
pub const IVHD_TYPE_10: u8 = 0x10;
/// `IVHD` block type `0x11` (40-byte header with `EFR` image).
pub const IVHD_TYPE_11: u8 = 0x11;
/// `IVHD` block type `0x40` (40-byte header, ACPI HID device entries).
pub const IVHD_TYPE_40: u8 = 0x40;
/// `IVMD` block types (`0x20` all, `0x21` select, `0x22` range).
pub const IVMD_TYPES: [u8; 3] = [0x20, 0x21, 0x22];

/// `IVHD` device entry: 4-byte padding.
pub const IVHD_DEV_PAD4: u8 = 0x00;
/// `IVHD` device entry: applies to all device IDs.
pub const IVHD_DEV_ALL: u8 = 0x01;
/// `IVHD` device entry: single device ID.
pub const IVHD_DEV_SELECT: u8 = 0x02;
/// `IVHD` device entry: start of an inclusive device ID range.
pub const IVHD_DEV_RANGE_START: u8 = 0x03;
/// `IVHD` device entry: end of an inclusive device ID range.
pub const IVHD_DEV_RANGE_END: u8 = 0x04;
/// `IVHD` device entry: alias select (8 bytes).
pub const IVHD_DEV_ALIAS: u8 = 0x42;
/// `IVHD` device entry: alias start of range (8 bytes).
pub const IVHD_DEV_ALIAS_RANGE: u8 = 0x43;
/// `IVHD` device entry: extended select (8 bytes).
pub const IVHD_DEV_EXT_SELECT: u8 = 0x46;
/// `IVHD` device entry: extended start of range (8 bytes).
pub const IVHD_DEV_EXT_RANGE: u8 = 0x47;
/// `IVHD` device entry: special device (IOAPIC / HPET, 8 bytes).
pub const IVHD_DEV_SPECIAL: u8 = 0x48;
/// `IVHD` device entry: ACPI HID named device (variable length).
pub const IVHD_DEV_ACPI_HID: u8 = 0xF0;

/// Minimum IOMMU MMIO register window size (`16 KiB`).
pub const MMIO_REGION_LEN: usize = 0x4000;
/// Device Table Base Address Register.
pub const MMIO_DEV_TABLE_BASE: usize = 0x0000;
/// Command Buffer Base Address Register.
pub const MMIO_CMD_BUF_BASE: usize = 0x0008;
/// Event Log Base Address Register.
pub const MMIO_EVT_LOG_BASE: usize = 0x0010;
/// IOMMU Control Register.
pub const MMIO_CONTROL: usize = 0x0018;
/// Exclusion Range Base Register.
pub const MMIO_EXCL_BASE: usize = 0x0020;
/// Exclusion Range Limit Register.
pub const MMIO_EXCL_LIMIT: usize = 0x0028;
/// Extended Feature Register (`EFR`).
pub const MMIO_EXT_FEATURES: usize = 0x0030;
/// Command Buffer Head Pointer Register.
pub const MMIO_CMD_HEAD: usize = 0x2000;
/// Command Buffer Tail Pointer Register.
pub const MMIO_CMD_TAIL: usize = 0x2008;
/// Event Log Head Pointer Register.
pub const MMIO_EVT_HEAD: usize = 0x2010;
/// Event Log Tail Pointer Register.
pub const MMIO_EVT_TAIL: usize = 0x2018;
/// IOMMU Status Register.
pub const MMIO_STATUS: usize = 0x2020;

/// Control: `IommuEn`.
pub const CTRL_IOMMU_EN: u64 = 1 << 0;
/// Control: `HtTunEn`.
pub const CTRL_HT_TUN_EN: u64 = 1 << 1;
/// Control: `EventLogEn`.
pub const CTRL_EVT_LOG_EN: u64 = 1 << 2;
/// Control: `EventIntEn`.
pub const CTRL_EVT_INT_EN: u64 = 1 << 3;
/// Control: `ComWaitIntEn`.
pub const CTRL_COMW_INT_EN: u64 = 1 << 4;
/// Control: `PassPW`.
pub const CTRL_PASS_PW: u64 = 1 << 8;
/// Control: `ResPassPW`.
pub const CTRL_RES_PASS_PW: u64 = 1 << 9;
/// Control: `Coherent`.
pub const CTRL_COHERENT: u64 = 1 << 10;
/// Control: `Isoc`.
pub const CTRL_ISOC: u64 = 1 << 11;
/// Control: `CmdBufEn`.
pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;

/// Status: `EventOverflow`.
pub const STATUS_EVT_OVERFLOW: u64 = 1 << 0;
/// Status: `EventLogInt`.
pub const STATUS_EVT_LOG_INT: u64 = 1 << 1;
/// Status: `ComWaitInt`.
pub const STATUS_COMW_INT: u64 = 1 << 2;
/// Status: `EventLogRun`.
pub const STATUS_EVT_LOG_RUN: u64 = 1 << 3;
/// Status: `CmdBufRun`.
pub const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

/// `EFR` bit 6: `IASup` (`INVALIDATE_IOMMU_ALL` supported).
pub const EFR_IA_SUP: u64 = 1 << 6;

/// `IVHD` flag bit 0: `HtTunEn`.
pub const IVHD_FLAG_HT_TUN_EN: u8 = 1 << 0;
/// `IVHD` flag bit 1: `PassPW`.
pub const IVHD_FLAG_PASS_PW: u8 = 1 << 1;
/// `IVHD` flag bit 2: `ResPassPW`.
pub const IVHD_FLAG_RES_PASS_PW: u8 = 1 << 2;
/// `IVHD` flag bit 3: `Isoc`.
pub const IVHD_FLAG_ISOC: u8 = 1 << 3;

/// Size of one Device Table Entry (`256` bits).
pub const DTE_SIZE: usize = 32;
/// Maximum number of Device Table Entries (16-bit device ID space).
pub const DEV_TABLE_MAX_ENTRIES: usize = 1 << 16;
/// Device Table Entries per 4 KiB page.
pub const DTE_PER_PAGE: usize = 4096 / DTE_SIZE;
/// Size of one Command Buffer / Event Log entry (`128` bits).
pub const RING_ENTRY_SIZE: usize = 16;
/// Minimum ring length exponent (`2^8 = 256` entries, one 4 KiB page).
pub const RING_MIN_LOG2: u8 = 8;
/// Maximum ring length exponent (`2^15` entries, 512 KiB).
pub const RING_MAX_LOG2: u8 = 15;

/// Mask of the 52-bit system physical address space usable by the IOMMU.
pub const PHYS_ADDR_LIMIT: u64 = 1 << 52;
/// Mask selecting a 4 KiB-aligned 52-bit physical address (`bits 51:12`).
pub const PHYS_PAGE_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Error returned by [`parse_ivrs_header`] and [`IvrsBlocks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvrsError {
    /// Table shorter than [`IVRS_HEADER_LEN`] or header length field.
    Truncated,
    /// Signature is not `IVRS`.
    BadSignature,
    /// A block declares a length that is too short or overruns the table.
    BadBlockLength {
        /// Byte offset of the malformed block.
        offset: usize,
    },
}

/// Parsed fixed header of an `IVRS` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvrsHeader {
    /// Total table length from the ACPI header (clamped to the slice).
    pub length: usize,
    /// ACPI table revision.
    pub revision: u8,
    /// `IVinfo` (virtual/physical address sizes, `EFRSup`, ...).
    pub iv_info: u32,
}

impl IvrsHeader {
    /// Guest/host virtual address size in bits (`IVinfo[21:15]`).
    #[inline]
    pub const fn va_size(&self) -> u8 {
        ((self.iv_info >> 15) & 0x7F) as u8
    }

    /// Physical address size in bits (`IVinfo[14:8]`).
    #[inline]
    pub const fn pa_size(&self) -> u8 {
        ((self.iv_info >> 8) & 0x7F) as u8
    }
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// Validates the `IVRS` signature and returns the parsed fixed header.
pub fn parse_ivrs_header(table: &[u8]) -> Result<IvrsHeader, IvrsError> {
    if table.len() < IVRS_HEADER_LEN {
        return Err(IvrsError::Truncated);
    }
    if &table[0..4] != b"IVRS" {
        return Err(IvrsError::BadSignature);
    }
    let length = rd_u32(table, 4).ok_or(IvrsError::Truncated)? as usize;
    if length < IVRS_HEADER_LEN || length > table.len() {
        return Err(IvrsError::Truncated);
    }
    Ok(IvrsHeader {
        length,
        revision: table[8],
        iv_info: rd_u32(table, IVRS_IVINFO_OFFSET).ok_or(IvrsError::Truncated)?,
    })
}

/// One IOMMU hardware definition (`IVHD`) block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvhdUnit<'a> {
    /// Block type (`0x10`, `0x11`, or `0x40`).
    pub block_type: u8,
    /// `IVHD` flags (`HtTunEn`, `PassPW`, `ResPassPW`, `Isoc`, ...).
    pub flags: u8,
    /// PCI device ID (`BDF`) of the IOMMU function itself.
    pub iommu_devid: u16,
    /// Offset of the IOMMU capability block in PCI configuration space.
    pub cap_offset: u16,
    /// Physical base address of the IOMMU MMIO register window.
    pub mmio_base: u64,
    /// PCI segment group.
    pub pci_segment: u16,
    /// `IOMMU Info` (MSI number, unit ID).
    pub iommu_info: u16,
    /// Feature reporting (type `0x10`) or IOMMU attributes (`0x11`/`0x40`).
    pub attributes: u32,
    /// Extended Feature Register image (types `0x11` / `0x40` only).
    pub efr_image: Option<u64>,
    /// Raw device-entry bytes following the block header.
    pub device_entries: &'a [u8],
}

impl<'a> IvhdUnit<'a> {
    /// Iterates the `IVHD` device entries of this block.
    #[inline]
    pub fn entries(&self) -> IvhdDeviceEntries<'a> {
        IvhdDeviceEntries {
            bytes: self.device_entries,
            off: 0,
        }
    }

    /// Returns the inclusive `(min, max)` device ID span explicitly covered by
    /// this block's device entries, or `(0, 0xFFFF)` if it contains an
    /// `IVHD_DEV_ALL` entry. Returns `None` if no device ID is described.
    pub fn device_id_span(&self) -> Option<(u16, u16)> {
        let mut lo = u16::MAX;
        let mut hi = 0u16;
        let mut any = false;
        let mut range_start: Option<u16> = None;
        for e in self.entries() {
            match e.entry_type {
                IVHD_DEV_ALL => return Some((0, u16::MAX)),
                IVHD_DEV_SELECT | IVHD_DEV_ALIAS | IVHD_DEV_EXT_SELECT => {
                    lo = lo.min(e.devid);
                    hi = hi.max(e.devid);
                    any = true;
                }
                IVHD_DEV_RANGE_START | IVHD_DEV_ALIAS_RANGE | IVHD_DEV_EXT_RANGE => {
                    range_start = Some(e.devid);
                }
                IVHD_DEV_RANGE_END => {
                    if let Some(start) = range_start.take() {
                        lo = lo.min(start.min(e.devid));
                        hi = hi.max(start.max(e.devid));
                        any = true;
                    }
                }
                _ => {}
            }
        }
        any.then_some((lo, hi))
    }
}

/// One parsed `IVRS` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvrsBlock<'a> {
    /// IOMMU hardware definition block.
    Ivhd(IvhdUnit<'a>),
    /// IOMMU memory definition block (`IVMD`, type `0x20..=0x22`).
    Ivmd {
        /// Block type.
        block_type: u8,
        /// Block flags.
        flags: u8,
    },
    /// Unknown / unsupported block type (skipped by length).
    Unknown {
        /// Block type.
        block_type: u8,
    },
}

/// Iterator over the `IVHD` / `IVMD` blocks of an `IVRS` table.
#[derive(Clone, Debug)]
pub struct IvrsBlocks<'a> {
    table: &'a [u8],
    off: usize,
    failed: bool,
}

/// Returns an iterator over the blocks of `IVRS` table `table`.
pub fn ivrs_blocks(table: &[u8]) -> Result<IvrsBlocks<'_>, IvrsError> {
    let hdr = parse_ivrs_header(table)?;
    Ok(IvrsBlocks {
        table: &table[..hdr.length],
        off: IVRS_HEADER_LEN,
        failed: false,
    })
}

impl<'a> Iterator for IvrsBlocks<'a> {
    type Item = Result<IvrsBlock<'a>, IvrsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.off + 4 > self.table.len() {
            return None;
        }
        let off = self.off;
        let block_type = self.table[off];
        let flags = self.table[off + 1];
        let len = match rd_u16(self.table, off + 2) {
            Some(l) => l as usize,
            None => {
                self.failed = true;
                return Some(Err(IvrsError::BadBlockLength { offset: off }));
            }
        };
        let end = match off.checked_add(len) {
            Some(e) if len >= 4 && e <= self.table.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(IvrsError::BadBlockLength { offset: off }));
            }
        };
        self.off = end;
        let block = &self.table[off..end];

        let item = match block_type {
            IVHD_TYPE_10 | IVHD_TYPE_11 | IVHD_TYPE_40 => {
                let hdr_len = if block_type == IVHD_TYPE_10 { 24 } else { 40 };
                if block.len() < hdr_len {
                    self.failed = true;
                    return Some(Err(IvrsError::BadBlockLength { offset: off }));
                }
                IvrsBlock::Ivhd(IvhdUnit {
                    block_type,
                    flags,
                    iommu_devid: rd_u16(block, 4).unwrap_or(0),
                    cap_offset: rd_u16(block, 6).unwrap_or(0),
                    mmio_base: rd_u64(block, 8).unwrap_or(0),
                    pci_segment: rd_u16(block, 16).unwrap_or(0),
                    iommu_info: rd_u16(block, 18).unwrap_or(0),
                    attributes: rd_u32(block, 20).unwrap_or(0),
                    efr_image: if block_type == IVHD_TYPE_10 {
                        None
                    } else {
                        rd_u64(block, 24)
                    },
                    device_entries: &block[hdr_len..],
                })
            }
            t if IVMD_TYPES.contains(&t) => IvrsBlock::Ivmd {
                block_type: t,
                flags,
            },
            t => IvrsBlock::Unknown { block_type: t },
        };
        Some(Ok(item))
    }
}

/// Returns `true` if `candidate` should replace `current` when several `IVHD`
/// blocks describe the same IOMMU (same segment + device ID): the highest
/// supported block type wins (`0x40` > `0x11` > `0x10`), matching Linux.
#[inline]
pub const fn ivhd_supersedes(current_type: u8, candidate_type: u8) -> bool {
    const fn rank(t: u8) -> u8 {
        match t {
            IVHD_TYPE_40 => 3,
            IVHD_TYPE_11 => 2,
            IVHD_TYPE_10 => 1,
            _ => 0,
        }
    }
    rank(candidate_type) > rank(current_type)
}

/// One `IVHD` device entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvhdDeviceEntry {
    /// Entry type.
    pub entry_type: u8,
    /// Device ID (or reserved for `IVHD_DEV_ALL`).
    pub devid: u16,
    /// DTE setting byte (`LINT0/1`, `NMI`, `INIT`, `ExtInt` pass-through).
    pub dte_setting: u8,
    /// Source device ID for alias entries / special-device device ID.
    pub ext_devid: Option<u16>,
}

/// Iterator over `IVHD` device entries.
#[derive(Clone, Debug)]
pub struct IvhdDeviceEntries<'a> {
    bytes: &'a [u8],
    off: usize,
}

/// Returns the encoded length of an `IVHD` device entry of `entry_type`
/// starting at `entry` (which must contain at least the type byte), or `None`
/// if the variable-length entry is truncated.
pub fn ivhd_entry_len(entry: &[u8]) -> Option<usize> {
    let t = *entry.first()?;
    if t < 0x80 {
        Some(4usize << (t >> 6))
    } else if t == IVHD_DEV_ACPI_HID {
        // type, devid(2), dte, HID(8), CID(8), UID format, UID length, UID...
        let uid_len = *entry.get(21)? as usize;
        Some(22 + uid_len)
    } else {
        // Reserved types 0x80..=0xEF: 16 bytes per the spec size encoding.
        Some(16)
    }
}

impl Iterator for IvhdDeviceEntries<'_> {
    type Item = IvhdDeviceEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.bytes.get(self.off..)?;
        if rest.is_empty() {
            return None;
        }
        let len = ivhd_entry_len(rest)?;
        if len == 0 || len > rest.len() {
            self.off = self.bytes.len();
            return None;
        }
        self.off += len;
        let entry_type = rest[0];
        let devid = rd_u16(rest, 1).unwrap_or(0);
        let dte_setting = rest.get(3).copied().unwrap_or(0);
        let ext_devid = match entry_type {
            IVHD_DEV_ALIAS | IVHD_DEV_ALIAS_RANGE => rd_u16(rest, 5),
            IVHD_DEV_SPECIAL => rd_u16(rest, 5),
            _ => None,
        };
        Some(IvhdDeviceEntry {
            entry_type,
            devid,
            dte_setting,
            ext_devid,
        })
    }
}

/// Encodes the Device Table Base Address Register for a table at physical
/// address `pa` holding `entries` DTEs (`128..=65536`, multiple of 128).
#[inline]
pub const fn encode_dev_table_base(pa: u64, entries: usize) -> Option<u64> {
    if (pa & 0xFFF) != 0
        || pa >= PHYS_ADDR_LIMIT
        || entries < DTE_PER_PAGE
        || entries > DEV_TABLE_MAX_ENTRIES
        || !entries.is_multiple_of(DTE_PER_PAGE)
    {
        return None;
    }
    let pages = (entries / DTE_PER_PAGE) as u64;
    Some(pa | (pages - 1))
}

/// Encodes a Command Buffer / Event Log Base Address Register for a ring at
/// `pa` holding `2^log2_entries` 16-byte entries.
#[inline]
pub const fn encode_ring_base(pa: u64, log2_entries: u8) -> Option<u64> {
    if (pa & 0xFFF) != 0
        || pa >= PHYS_ADDR_LIMIT
        || log2_entries < RING_MIN_LOG2
        || log2_entries > RING_MAX_LOG2
    {
        return None;
    }
    Some(pa | ((log2_entries as u64) << 56))
}

/// Byte length of a ring holding `2^log2_entries` entries.
#[inline]
pub const fn ring_bytes(log2_entries: u8) -> usize {
    RING_ENTRY_SIZE << log2_entries
}

/// Advances a ring head/tail byte offset by one entry, wrapping at
/// `ring_bytes`.
#[inline]
pub const fn ring_advance(offset: usize, ring_bytes: usize) -> usize {
    let next = offset + RING_ENTRY_SIZE;
    if next >= ring_bytes { 0 } else { next }
}

/// Normalizes a raw Head/Tail Pointer Register value into a ring byte offset
/// (`bits 18:4`, wrapped into `0..ring_bytes`).
#[inline]
pub const fn ring_ptr(reg: u64, ring_bytes: usize) -> usize {
    ((reg & 0x7_FFF0) as usize) % ring_bytes
}

/// Number of free entries in a ring given producer `tail` and consumer `head`
/// byte offsets (one slot is always kept empty to disambiguate full/empty).
#[inline]
pub const fn ring_free_entries(head: usize, tail: usize, ring_bytes: usize) -> usize {
    let used = if tail >= head {
        tail - head
    } else {
        ring_bytes - head + tail
    };
    (ring_bytes - used) / RING_ENTRY_SIZE - 1
}

/// DTE qword 0: `V` (valid).
pub const DTE_V: u64 = 1 << 0;
/// DTE qword 0: `TV` (translation information valid).
pub const DTE_TV: u64 = 1 << 1;
/// DTE qword 0: `Mode` field shift (`bits 11:9`).
pub const DTE_MODE_SHIFT: u32 = 9;
/// DTE qword 0: `Mode` field mask.
pub const DTE_MODE_MASK: u64 = 0x7 << DTE_MODE_SHIFT;
/// DTE qword 0: `IR` (DMA read permission).
pub const DTE_IR: u64 = 1 << 61;
/// DTE qword 0: `IW` (DMA write permission).
pub const DTE_IW: u64 = 1 << 62;
/// DTE qword 2: `IV` (interrupt map valid; `0` passes interrupts through).
pub const DTE_IV: u64 = 1 << 0;

/// Domain IDs are limited to 8 bits in emulated IOMMUs that reserve DTE
/// qword-1 bit 8 (QEMU); Moss allocates domain IDs in `1..=255`.
pub const MAX_DOMAIN_ID: u16 = 0xFF;

/// A 256-bit AMD-Vi Device Table Entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dte(pub [u64; 4]);

impl Dte {
    /// All-zero DTE (`V = 0`): DMA and interrupts pass through untranslated.
    pub const INVALID: Self = Self([0; 4]);

    /// Identity / passthrough domain: `V = TV = 1`, `Mode = 0`, `IR = IW = 1`,
    /// interrupts not remapped (`IV = 0`).
    #[inline]
    pub const fn passthrough(domain_id: u16) -> Option<Self> {
        if domain_id == 0 || domain_id > MAX_DOMAIN_ID {
            return None;
        }
        Some(Self([
            DTE_V | DTE_TV | DTE_IR | DTE_IW,
            domain_id as u64,
            0,
            0,
        ]))
    }

    /// Blocked domain: `V = TV = 1`, `Mode = 0`, `IR = IW = 0` (all DMA faults).
    #[inline]
    pub const fn blocked(domain_id: u16) -> Option<Self> {
        if domain_id == 0 || domain_id > MAX_DOMAIN_ID {
            return None;
        }
        Some(Self([DTE_V | DTE_TV, domain_id as u64, 0, 0]))
    }

    /// Translated domain rooted at the 4 KiB-aligned I/O page table `root_pa`
    /// with `levels` paging levels (`1..=6`).
    #[inline]
    pub const fn translated(
        domain_id: u16,
        root_pa: u64,
        levels: u8,
        read: bool,
        write: bool,
    ) -> Option<Self> {
        if domain_id == 0
            || domain_id > MAX_DOMAIN_ID
            || levels == 0
            || levels > 6
            || (root_pa & !PHYS_PAGE_MASK) != 0
        {
            return None;
        }
        let mut q0 = DTE_V | DTE_TV | root_pa | ((levels as u64) << DTE_MODE_SHIFT);
        if read {
            q0 |= DTE_IR;
        }
        if write {
            q0 |= DTE_IW;
        }
        Some(Self([q0, domain_id as u64, 0, 0]))
    }

    /// `true` if `V` is set.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.0[0] & DTE_V) != 0
    }

    /// `true` if `TV` is set.
    #[inline]
    pub const fn translation_valid(&self) -> bool {
        (self.0[0] & DTE_TV) != 0
    }

    /// Paging mode (`0` = no translation, `1..=6` = page table levels).
    #[inline]
    pub const fn mode(&self) -> u8 {
        ((self.0[0] & DTE_MODE_MASK) >> DTE_MODE_SHIFT) as u8
    }

    /// Host page table root pointer.
    #[inline]
    pub const fn root(&self) -> u64 {
        self.0[0] & PHYS_PAGE_MASK
    }

    /// Domain ID.
    #[inline]
    pub const fn domain_id(&self) -> u16 {
        (self.0[1] & 0xFFFF) as u16
    }

    /// `(IR, IW)` DMA permissions.
    #[inline]
    pub const fn permissions(&self) -> (bool, bool) {
        ((self.0[0] & DTE_IR) != 0, (self.0[0] & DTE_IW) != 0)
    }

    /// `true` if interrupt remapping is enabled for this device (`IV = 1`).
    #[inline]
    pub const fn interrupt_remap(&self) -> bool {
        (self.0[2] & DTE_IV) != 0
    }

    /// Serializes this DTE to its 32-byte little-endian in-memory layout.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; DTE_SIZE] {
        let mut out = [0u8; DTE_SIZE];
        for (i, q) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&q.to_le_bytes());
        }
        out
    }

    /// Deserializes a DTE from its 32-byte little-endian layout.
    #[inline]
    pub fn from_le_bytes(bytes: &[u8; DTE_SIZE]) -> Self {
        let mut q = [0u64; 4];
        for (i, slot) in q.iter_mut().enumerate() {
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            *slot = u64::from_le_bytes(a);
        }
        Self(q)
    }
}

/// I/O PTE/PDE: `PR` (present).
pub const IOPTE_PR: u64 = 1 << 0;
/// I/O PTE/PDE: `NextLevel` field shift (`bits 11:9`).
pub const IOPTE_NEXT_LEVEL_SHIFT: u32 = 9;
/// I/O PTE/PDE: `NextLevel` field mask.
pub const IOPTE_NEXT_LEVEL_MASK: u64 = 0x7 << IOPTE_NEXT_LEVEL_SHIFT;
/// I/O PTE: `FC` (force coherent).
pub const IOPTE_FC: u64 = 1 << 60;
/// I/O PTE/PDE: `IR` (read permission).
pub const IOPTE_IR: u64 = 1 << 61;
/// I/O PTE/PDE: `IW` (write permission).
pub const IOPTE_IW: u64 = 1 << 62;
/// Entries per 4 KiB I/O page table.
pub const IOPT_ENTRIES: usize = 512;
/// Highest IOVA (exclusive) addressable by a 4-level I/O page table.
pub const IOVA_LIMIT_4LEVEL: u64 = 1 << 48;

/// Encodes a non-leaf I/O page directory entry pointing at the table at
/// `next_pa` whose level is `next_level` (`1..=6`).
#[inline]
pub const fn io_pde(next_pa: u64, next_level: u8) -> Option<u64> {
    if (next_pa & !PHYS_PAGE_MASK) != 0 || next_level == 0 || next_level > 6 {
        return None;
    }
    Some(next_pa | IOPTE_PR | IOPTE_IR | IOPTE_IW | ((next_level as u64) << IOPTE_NEXT_LEVEL_SHIFT))
}

/// Encodes a 4 KiB leaf I/O PTE (`NextLevel = 0`) mapping `pa`.
#[inline]
pub const fn io_pte_4k(pa: u64, read: bool, write: bool) -> Option<u64> {
    if (pa & !PHYS_PAGE_MASK) != 0 {
        return None;
    }
    let mut pte = pa | IOPTE_PR | IOPTE_FC;
    if read {
        pte |= IOPTE_IR;
    }
    if write {
        pte |= IOPTE_IW;
    }
    Some(pte)
}

/// Decoded I/O page table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoPte {
    /// `PR` bit.
    pub present: bool,
    /// `NextLevel` (`0` for a 4 KiB leaf).
    pub next_level: u8,
    /// Output / next-table physical address (`bits 51:12`).
    pub addr: u64,
    /// `IR` bit.
    pub read: bool,
    /// `IW` bit.
    pub write: bool,
}

/// Decodes an I/O page table entry.
#[inline]
pub const fn io_pte_decode(pte: u64) -> IoPte {
    IoPte {
        present: (pte & IOPTE_PR) != 0,
        next_level: ((pte & IOPTE_NEXT_LEVEL_MASK) >> IOPTE_NEXT_LEVEL_SHIFT) as u8,
        addr: pte & PHYS_PAGE_MASK,
        read: (pte & IOPTE_IR) != 0,
        write: (pte & IOPTE_IW) != 0,
    }
}

/// Returns the table index (`0..512`) used for `iova` at page-table `level`
/// (`1` = leaf table, `4` = root of a 4-level table), or `None` for
/// `level` outside `1..=6`.
#[inline]
pub const fn io_pt_index(iova: u64, level: u8) -> Option<usize> {
    if level == 0 || level > 6 {
        return None;
    }
    let shift = 12 + 9 * (level as u32 - 1);
    Some(((iova >> shift) & 0x1FF) as usize)
}

/// Command opcode: `COMPLETION_WAIT`.
pub const CMD_COMPLETION_WAIT: u32 = 0x01;
/// Command opcode: `INVALIDATE_DEVTAB_ENTRY`.
pub const CMD_INV_DEV_ENTRY: u32 = 0x02;
/// Command opcode: `INVALIDATE_IOMMU_PAGES`.
pub const CMD_INV_IOMMU_PAGES: u32 = 0x03;
/// Command opcode: `INVALIDATE_INTERRUPT_TABLE`.
pub const CMD_INV_IRT: u32 = 0x05;
/// Command opcode: `INVALIDATE_IOMMU_ALL`.
pub const CMD_INV_IOMMU_ALL: u32 = 0x08;
/// `INVALIDATE_IOMMU_PAGES` address selecting the whole domain (with `S = 1`).
pub const INV_ALL_PAGES_ADDRESS: u64 = 0x7FFF_FFFF_FFFF_F000;

/// One 128-bit AMD-Vi command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdViCommand {
    /// Store `data` to 8-byte aligned `store_pa` once all prior commands complete.
    CompletionWait {
        /// 8-byte aligned physical store address.
        store_pa: u64,
        /// 64-bit value written on completion.
        data: u64,
    },
    /// Invalidate cached copies of the DTE for `devid`.
    InvalidateDevtabEntry {
        /// Device ID.
        devid: u16,
    },
    /// Invalidate IOTLB / page-walk cache entries of `domain_id` for the
    /// 4 KiB page at `iova` (or the whole domain with `all = true`).
    InvalidateIommuPages {
        /// Domain ID.
        domain_id: u16,
        /// Page-aligned IOVA (ignored when `all`).
        iova: u64,
        /// Invalidate every page of the domain.
        all: bool,
    },
    /// Invalidate the cached interrupt remapping table of `devid`.
    InvalidateInterruptTable {
        /// Device ID.
        devid: u16,
    },
    /// Invalidate every IOMMU cache (requires `EFR.IASup`).
    InvalidateIommuAll,
}

impl AmdViCommand {
    /// Encodes the command into its four little-endian dwords, returning
    /// `None` for misaligned or out-of-range addresses.
    pub const fn encode(&self) -> Option<[u32; 4]> {
        match *self {
            Self::CompletionWait { store_pa, data } => {
                if (store_pa & 0x7) != 0 || store_pa >= PHYS_ADDR_LIMIT {
                    return None;
                }
                Some([
                    (store_pa as u32) | 0x1, // S (store)
                    ((store_pa >> 32) as u32) | (CMD_COMPLETION_WAIT << 28),
                    data as u32,
                    (data >> 32) as u32,
                ])
            }
            Self::InvalidateDevtabEntry { devid } => {
                Some([devid as u32, CMD_INV_DEV_ENTRY << 28, 0, 0])
            }
            Self::InvalidateIommuPages {
                domain_id,
                iova,
                all,
            } => {
                let (addr, size) = if all {
                    (INV_ALL_PAGES_ADDRESS, 1u64)
                } else {
                    if (iova & 0xFFF) != 0 {
                        return None;
                    }
                    (iova, 0)
                };
                // S (bit 0) + PDE (bit 1): also flush cached page directory entries.
                let lo = addr | size | 0x2;
                Some([
                    0,
                    (domain_id as u32) | (CMD_INV_IOMMU_PAGES << 28),
                    lo as u32,
                    (lo >> 32) as u32,
                ])
            }
            Self::InvalidateInterruptTable { devid } => {
                Some([devid as u32, CMD_INV_IRT << 28, 0, 0])
            }
            Self::InvalidateIommuAll => Some([0, CMD_INV_IOMMU_ALL << 28, 0, 0]),
        }
    }

    /// Encodes the command into its 16-byte in-memory layout.
    pub fn to_le_bytes(&self) -> Option<[u8; RING_ENTRY_SIZE]> {
        let d = self.encode()?;
        let mut out = [0u8; RING_ENTRY_SIZE];
        for (i, w) in d.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        Some(out)
    }
}

/// Event Log entry codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdViEventKind {
    /// `ILLEGAL_DEV_TABLE_ENTRY` (`0x1`).
    IllegalDevTableEntry,
    /// `IO_PAGE_FAULT` (`0x2`).
    IoPageFault,
    /// `DEV_TAB_HARDWARE_ERROR` (`0x3`).
    DevTabHardwareError,
    /// `PAGE_TAB_HARDWARE_ERROR` (`0x4`).
    PageTabHardwareError,
    /// `ILLEGAL_COMMAND_ERROR` (`0x5`).
    IllegalCommand,
    /// `COMMAND_HARDWARE_ERROR` (`0x6`).
    CommandHardwareError,
    /// `IOTLB_INV_TIMEOUT` (`0x7`).
    IotlbInvTimeout,
    /// `INVALID_DEVICE_REQUEST` (`0x8`).
    InvalidDeviceRequest,
    /// `INVALID_PPR_REQUEST` (`0x9`).
    InvalidPprRequest,
    /// `EVENT_COUNTER_ZERO` (`0xA`).
    EventCounterZero,
    /// Unknown event code.
    Unknown(u8),
}

impl AmdViEventKind {
    /// Decodes a 4-bit event code.
    #[inline]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0x1 => Self::IllegalDevTableEntry,
            0x2 => Self::IoPageFault,
            0x3 => Self::DevTabHardwareError,
            0x4 => Self::PageTabHardwareError,
            0x5 => Self::IllegalCommand,
            0x6 => Self::CommandHardwareError,
            0x7 => Self::IotlbInvTimeout,
            0x8 => Self::InvalidDeviceRequest,
            0x9 => Self::InvalidPprRequest,
            0xA => Self::EventCounterZero,
            c => Self::Unknown(c),
        }
    }

    /// `true` for events indicating broken IOMMU configuration (as opposed
    /// to a device-originated translation fault).
    #[inline]
    pub const fn is_configuration_error(&self) -> bool {
        matches!(
            self,
            Self::IllegalDevTableEntry
                | Self::DevTabHardwareError
                | Self::PageTabHardwareError
                | Self::IllegalCommand
                | Self::CommandHardwareError
        )
    }
}

/// Decoded 128-bit Event Log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViEvent {
    /// Event code.
    pub kind: AmdViEventKind,
    /// Requester device ID.
    pub devid: u16,
    /// Event-specific flags (`bits 27:16` of dword 1).
    pub flags: u16,
    /// Domain ID / PASID field (event-specific).
    pub domain_or_pasid: u32,
    /// Faulting address / event-specific 64-bit operand.
    pub address: u64,
}

/// Decodes a 128-bit Event Log entry given as four little-endian dwords.
#[inline]
pub const fn decode_event(d: [u32; 4]) -> AmdViEvent {
    AmdViEvent {
        kind: AmdViEventKind::from_code(((d[1] >> 28) & 0xF) as u8),
        devid: (d[0] & 0xFFFF) as u16,
        flags: ((d[1] >> 16) & 0xFFF) as u16,
        domain_or_pasid: ((d[0] >> 16) & 0xFFFF) | ((d[1] & 0xF) << 16),
        address: ((d[3] as u64) << 32) | (d[2] as u64),
    }
}

/// Formats a device ID as `(bus, device, function)`.
#[inline]
pub const fn devid_to_bdf(devid: u16) -> (u8, u8, u8) {
    (
        (devid >> 8) as u8,
        ((devid >> 3) & 0x1F) as u8,
        (devid & 0x7) as u8,
    )
}

/// Builds a device ID from `(bus, device, function)`.
#[inline]
pub const fn bdf_to_devid(bus: u8, device: u8, function: u8) -> u16 {
    ((bus as u16) << 8) | (((device & 0x1F) as u16) << 3) | ((function & 0x7) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a QEMU-like `IVRS` table with one type `0x10` and one type
    /// `0x11` block for the same IOMMU plus an `IVMD` block.
    fn sample_ivrs() -> Vec<u8> {
        let mut t = vec![0u8; IVRS_HEADER_LEN];
        t[0..4].copy_from_slice(b"IVRS");
        t[8] = 2;
        // IVinfo: VAsize=64 (bits 21:15), PAsize=48 (bits 14:8).
        let iv_info: u32 = (64 << 15) | (48 << 8);
        t[36..40].copy_from_slice(&iv_info.to_le_bytes());

        let entries: Vec<u8> = vec![
            IVHD_DEV_ALL,
            0,
            0,
            0, // select all
            IVHD_DEV_SELECT,
            0x08,
            0x00,
            0, // 00:01.0
            IVHD_DEV_RANGE_START,
            0x00,
            0x01,
            0, // 01:00.0
            IVHD_DEV_RANGE_END,
            0xFF,
            0x01,
            0, // 01:1f.7
            IVHD_DEV_SPECIAL,
            0,
            0,
            0xD7,
            0x00,
            0xA0,
            0x00,
            0x01, // IOAPIC @ 00:14.0
        ];

        // Type 0x10 block (24-byte header).
        let mut b10 = vec![0u8; 24];
        b10[0] = IVHD_TYPE_10;
        b10[1] = IVHD_FLAG_HT_TUN_EN | IVHD_FLAG_ISOC;
        b10[4..6].copy_from_slice(&0x0010u16.to_le_bytes());
        b10[6..8].copy_from_slice(&0x40u16.to_le_bytes());
        b10[8..16].copy_from_slice(&0xFED8_0000u64.to_le_bytes());
        b10.extend_from_slice(&entries);
        let len10 = b10.len() as u16;
        b10[2..4].copy_from_slice(&len10.to_le_bytes());

        // Type 0x11 block (40-byte header with EFR image).
        let mut b11 = vec![0u8; 40];
        b11[0] = IVHD_TYPE_11;
        b11[4..6].copy_from_slice(&0x0010u16.to_le_bytes());
        b11[6..8].copy_from_slice(&0x40u16.to_le_bytes());
        b11[8..16].copy_from_slice(&0xFED8_0000u64.to_le_bytes());
        b11[24..32].copy_from_slice(&(EFR_IA_SUP | 1).to_le_bytes());
        b11.extend_from_slice(&entries[4..16]);
        let len11 = b11.len() as u16;
        b11[2..4].copy_from_slice(&len11.to_le_bytes());

        // IVMD (type 0x21, 32 bytes).
        let mut ivmd = vec![0u8; 32];
        ivmd[0] = 0x21;
        ivmd[2..4].copy_from_slice(&32u16.to_le_bytes());

        t.extend_from_slice(&b10);
        t.extend_from_slice(&b11);
        t.extend_from_slice(&ivmd);
        let total = t.len() as u32;
        t[4..8].copy_from_slice(&total.to_le_bytes());
        t
    }

    #[test]
    fn parses_ivrs_header_and_blocks() {
        let t = sample_ivrs();
        let hdr = parse_ivrs_header(&t).unwrap();
        assert_eq!(hdr.length, t.len());
        assert_eq!(hdr.va_size(), 64);
        assert_eq!(hdr.pa_size(), 48);

        let blocks: Vec<_> = ivrs_blocks(&t).unwrap().map(Result::unwrap).collect();
        assert_eq!(blocks.len(), 3);
        let IvrsBlock::Ivhd(u10) = blocks[0] else {
            panic!("expected IVHD")
        };
        assert_eq!(u10.block_type, IVHD_TYPE_10);
        assert_eq!(u10.iommu_devid, 0x0010);
        assert_eq!(u10.cap_offset, 0x40);
        assert_eq!(u10.mmio_base, 0xFED8_0000);
        assert_eq!(u10.efr_image, None);
        assert_eq!(u10.device_id_span(), Some((0, 0xFFFF)));

        let entries: Vec<_> = u10.entries().collect();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[1].devid, 0x0008);
        assert_eq!(entries[4].entry_type, IVHD_DEV_SPECIAL);
        assert_eq!(entries[4].ext_devid, Some(0x00A0));

        let IvrsBlock::Ivhd(u11) = blocks[1] else {
            panic!("expected IVHD")
        };
        assert_eq!(u11.efr_image, Some(EFR_IA_SUP | 1));
        assert_eq!(u11.device_id_span(), Some((0x0008, 0x01FF)));
        assert!(ivhd_supersedes(u10.block_type, u11.block_type));
        assert!(!ivhd_supersedes(u11.block_type, u10.block_type));

        assert_eq!(
            blocks[2],
            IvrsBlock::Ivmd {
                block_type: 0x21,
                flags: 0
            }
        );
    }

    #[test]
    fn rejects_malformed_ivrs() {
        let mut t = sample_ivrs();
        assert_eq!(parse_ivrs_header(&t[..40]), Err(IvrsError::Truncated));
        let mut bad_sig = t.clone();
        bad_sig[0] = b'X';
        assert_eq!(parse_ivrs_header(&bad_sig), Err(IvrsError::BadSignature));

        // Corrupt the first block length so it overruns the table.
        t[IVRS_HEADER_LEN + 2..IVRS_HEADER_LEN + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let mut it = ivrs_blocks(&t).unwrap();
        assert_eq!(
            it.next(),
            Some(Err(IvrsError::BadBlockLength {
                offset: IVRS_HEADER_LEN
            }))
        );
        assert_eq!(it.next(), None);
    }

    #[test]
    fn device_entry_lengths_follow_type_encoding() {
        assert_eq!(ivhd_entry_len(&[IVHD_DEV_SELECT]), Some(4));
        assert_eq!(ivhd_entry_len(&[IVHD_DEV_ALIAS]), Some(8));
        assert_eq!(ivhd_entry_len(&[IVHD_DEV_SPECIAL]), Some(8));
        let mut hid = [0u8; 22];
        hid[0] = IVHD_DEV_ACPI_HID;
        hid[21] = 5;
        assert_eq!(ivhd_entry_len(&hid), Some(27));
        assert_eq!(ivhd_entry_len(&hid[..10]), None);
    }

    #[test]
    fn base_register_encodings() {
        assert_eq!(
            encode_dev_table_base(0x1_0000_0000, DEV_TABLE_MAX_ENTRIES),
            Some(0x1_0000_0000 | 0x1FF)
        );
        assert_eq!(encode_dev_table_base(0x1000, 128), Some(0x1000));
        assert_eq!(encode_dev_table_base(0x1001, 128), None);
        assert_eq!(encode_dev_table_base(0x1000, 100), None);
        assert_eq!(encode_ring_base(0x2000, 8), Some(0x2000 | (8u64 << 56)));
        assert_eq!(encode_ring_base(0x2000, 7), None);
        assert_eq!(ring_bytes(8), 4096);
        assert_eq!(ring_advance(4080, 4096), 0);
        assert_eq!(ring_ptr(4096, 4096), 0);
        assert_eq!(ring_free_entries(0, 0, 4096), 255);
        assert_eq!(ring_free_entries(0, 4080, 4096), 0);
    }

    #[test]
    fn dte_encodings_roundtrip() {
        let pt = Dte::passthrough(1).unwrap();
        assert!(pt.is_valid() && pt.translation_valid());
        assert_eq!(pt.mode(), 0);
        assert_eq!(pt.permissions(), (true, true));
        assert!(!pt.interrupt_remap());
        assert_eq!(pt.0[3], 0);
        assert_eq!(Dte::from_le_bytes(&pt.to_le_bytes()), pt);

        let tr = Dte::translated(2, 0x1234_5000, 4, true, false).unwrap();
        assert_eq!(tr.mode(), 4);
        assert_eq!(tr.root(), 0x1234_5000);
        assert_eq!(tr.domain_id(), 2);
        assert_eq!(tr.permissions(), (true, false));

        assert_eq!(Dte::blocked(3).unwrap().permissions(), (false, false));
        assert_eq!(Dte::passthrough(0), None);
        assert_eq!(Dte::passthrough(256), None);
        assert_eq!(Dte::translated(2, 0x1234_5001, 4, true, true), None);
        assert_eq!(Dte::translated(2, 0x1000, 7, true, true), None);
    }

    #[test]
    fn io_page_table_entries() {
        let pde = io_pde(0x8_0000, 3).unwrap();
        let d = io_pte_decode(pde);
        assert!(d.present && d.read && d.write);
        assert_eq!((d.next_level, d.addr), (3, 0x8_0000));

        let pte = io_pte_4k(0xABC_D000, true, false).unwrap();
        let d = io_pte_decode(pte);
        assert_eq!(
            (d.next_level, d.addr, d.read, d.write),
            (0, 0xABC_D000, true, false)
        );
        assert_eq!(io_pte_4k(0x1001, true, true), None);

        let iova = 0x0000_7FAB_CDEF_1000u64;
        assert_eq!(io_pt_index(iova, 1), Some(((iova >> 12) & 0x1FF) as usize));
        assert_eq!(io_pt_index(iova, 4), Some(((iova >> 39) & 0x1FF) as usize));
        assert_eq!(io_pt_index(iova, 0), None);
    }

    #[test]
    fn command_encodings_keep_reserved_bits_clear() {
        let cw = AmdViCommand::CompletionWait {
            store_pa: 0x1_2345_6788,
            data: 0xDEAD_BEEF_0000_0001,
        }
        .encode()
        .unwrap();
        assert_eq!(cw[0], 0x2345_6789);
        assert_eq!(cw[1], 0x1 | (CMD_COMPLETION_WAIT << 28));
        assert_eq!((cw[2], cw[3]), (0x0000_0001, 0xDEAD_BEEF));
        assert_eq!(
            AmdViCommand::CompletionWait {
                store_pa: 0x1004,
                data: 0
            }
            .encode(),
            None
        );

        let dte = AmdViCommand::InvalidateDevtabEntry { devid: 0xFFFF }
            .encode()
            .unwrap();
        assert_eq!(dte, [0xFFFF, CMD_INV_DEV_ENTRY << 28, 0, 0]);

        let all = AmdViCommand::InvalidateIommuPages {
            domain_id: 7,
            iova: 0,
            all: true,
        }
        .encode()
        .unwrap();
        assert_eq!(all[1], 7 | (CMD_INV_IOMMU_PAGES << 28));
        assert_eq!(all[2] & 0xFF8, 0, "address bits 11:3 must be zero");
        assert_eq!(all[2] & 0x3, 0x3);
        assert_eq!(all[3], 0x7FFF_FFFF);

        let one = AmdViCommand::InvalidateIommuPages {
            domain_id: 7,
            iova: 0x1000_0000,
            all: false,
        }
        .encode()
        .unwrap();
        assert_eq!(one[2], 0x1000_0002);
        assert_eq!(
            AmdViCommand::InvalidateIommuAll.encode(),
            Some([0, CMD_INV_IOMMU_ALL << 28, 0, 0])
        );
    }

    #[test]
    fn event_decoding() {
        let ev = decode_event([0x0002_00A0, (0x2 << 28) | (0x45 << 16), 0x1000_0000, 0x1]);
        assert_eq!(ev.kind, AmdViEventKind::IoPageFault);
        assert_eq!(ev.devid, 0x00A0);
        assert_eq!(ev.flags, 0x45);
        assert_eq!(ev.domain_or_pasid, 0x2);
        assert_eq!(ev.address, 0x1_1000_0000);
        assert!(!ev.kind.is_configuration_error());
        assert!(AmdViEventKind::IllegalDevTableEntry.is_configuration_error());
        assert_eq!(devid_to_bdf(bdf_to_devid(0x12, 0x1F, 7)), (0x12, 0x1F, 7));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn dte_translated_preserves_root_and_has_no_reserved_bits() {
        let domain: u16 = kani::any();
        let root: u64 = kani::any();
        let levels: u8 = kani::any();
        let r: bool = kani::any();
        let w: bool = kani::any();
        if let Some(dte) = Dte::translated(domain, root, levels, r, w) {
            assert!(dte.is_valid() && dte.translation_valid());
            assert!(dte.root() == root);
            assert!(dte.mode() == levels && (1..=6).contains(&levels));
            assert!(dte.domain_id() == domain && domain != 0 && domain <= MAX_DOMAIN_ID);
            assert!(dte.permissions() == (r, w));
            // Bits 2..=8 and 52..=60 of qword 0, qword 2 and qword 3 stay clear.
            assert!(dte.0[0] & 0x1FF0_0000_0000_01FC == 0);
            assert!(dte.0[0] & (1 << 63) == 0);
            assert!(dte.0[2] == 0 && dte.0[3] == 0);
        }
    }

    #[kani::proof]
    fn io_pte_roundtrip_and_index_in_bounds() {
        let pa: u64 = kani::any();
        let r: bool = kani::any();
        let w: bool = kani::any();
        if let Some(pte) = io_pte_4k(pa, r, w) {
            let d = io_pte_decode(pte);
            assert!(d.present && d.next_level == 0);
            assert!(d.addr == pa && d.read == r && d.write == w);
        }
        let next: u64 = kani::any();
        let lvl: u8 = kani::any();
        if let Some(pde) = io_pde(next, lvl) {
            let d = io_pte_decode(pde);
            assert!(d.present && d.addr == next && d.next_level == lvl);
        }
        let iova: u64 = kani::any();
        let level: u8 = kani::any();
        if let Some(idx) = io_pt_index(iova, level) {
            assert!(idx < IOPT_ENTRIES);
        }
    }

    #[kani::proof]
    fn commands_keep_reserved_fields_clear() {
        let devid: u16 = kani::any();
        let d = AmdViCommand::InvalidateDevtabEntry { devid }
            .encode()
            .unwrap();
        assert!(d[0] >> 16 == 0 && d[1] == CMD_INV_DEV_ENTRY << 28 && d[2] == 0 && d[3] == 0);

        let store_pa: u64 = kani::any();
        let data: u64 = kani::any();
        if let Some(c) = (AmdViCommand::CompletionWait { store_pa, data }).encode() {
            // Opcode in bits 31:28 of dword 1, reserved bits 27:20 clear.
            assert!(c[1] >> 28 == CMD_COMPLETION_WAIT);
            assert!((c[1] >> 20) & 0xFF == 0);
            let addr = ((c[1] as u64 & 0xF_FFFF) << 32) | (c[0] as u64 & !0x7);
            assert!(addr == store_pa);
        }

        let domain_id: u16 = kani::any();
        let iova: u64 = kani::any();
        let all: bool = kani::any();
        if let Some(c) = (AmdViCommand::InvalidateIommuPages {
            domain_id,
            iova,
            all,
        })
        .encode()
        {
            assert!(c[0] == 0);
            assert!(c[1] & 0x0FFF_0000 == 0);
            assert!(c[2] & 0xFF8 == 0);
        }
    }

    #[kani::proof]
    fn ring_arithmetic_stays_in_bounds() {
        let log2: u8 = kani::any();
        kani::assume((RING_MIN_LOG2..=RING_MAX_LOG2).contains(&log2));
        let bytes = ring_bytes(log2);
        let head_reg: u64 = kani::any();
        let tail_reg: u64 = kani::any();
        let head = ring_ptr(head_reg, bytes) & !(RING_ENTRY_SIZE - 1);
        let tail = ring_ptr(tail_reg, bytes) & !(RING_ENTRY_SIZE - 1);
        assert!(head < bytes && tail < bytes);
        let next = ring_advance(tail, bytes);
        assert!(next < bytes && next % RING_ENTRY_SIZE == 0);
        assert!(ring_free_entries(head, tail, bytes) < (bytes / RING_ENTRY_SIZE));
    }
}
