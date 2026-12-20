//! Pure-safe ACPI table checksum verification and parsers.
//!
//! Covers: `RSDP`, `SDT` header, `RSDT`/`XSDT`, `MADT` (`APIC`), `MCFG`,
//! `FADT` (`FACP`), `DMAR` (Intel VT-d), `IVRS` (AMD-Vi), and `TPM2`.

use crate::cursor::{TableCursor, TableError};

/// Expected signature for ACPI RSDP (8 bytes).
pub const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
/// Length of the ACPI 1.0 RSDP structure.
pub const RSDP_V1_LEN: usize = 20;
/// Minimum length of the ACPI 2.0+ extended RSDP structure.
pub const RSDP_V2_MIN_LEN: usize = 36;

/// Length of the standard ACPI System Description Table header.
pub const SDT_HEADER_LEN: usize = 36;
/// Minimum length of the ACPI `MADT` (`APIC`) table header.
pub const MADT_HEADER_LEN: usize = 44;
/// Minimum length of the ACPI `MCFG` table header (36B SDT + 8B reserved).
pub const MCFG_HEADER_LEN: usize = 44;
/// Size of one PCIe ECAM allocation entry in `MCFG`.
pub const MCFG_ENTRY_LEN: usize = 16;
/// Minimum length of the ACPI `FADT` (`FACP`) covering `PM_TMR_BLK` and `flags`.
pub const FADT_MIN_LEN: usize = 116;
/// Minimum length of the ACPI `FADT` covering `RESET_REG` and `RESET_VALUE`.
pub const FADT_RESET_MIN_LEN: usize = 129;
/// Length of the fixed ACPI `DMAR` header (36B SDT + HAW + flags + 10B reserved).
pub const DMAR_HEADER_LEN: usize = 48;
/// Length of the fixed ACPI `IVRS` header (36B SDT + `IVinfo` + 8B reserved).
pub const IVRS_HEADER_LEN: usize = 48;
/// Minimum length of the TCG ACPI `TPM2` table header.
pub const TPM2_MIN_LEN: usize = 52;
/// Minimum length of the TCG ACPI `TPM2` table including LAML and LASA fields.
pub const TPM2_LOG_MIN_LEN: usize = 76;

/// Streaming wrapping-sum accumulator for ACPI byte checksums.
///
/// An ACPI table checksum is valid when the wrapping `u8` sum of every byte in
/// the table equals `0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChecksumAcc {
    sum: u8,
}

impl ChecksumAcc {
    /// Creates a new zeroed checksum accumulator.
    #[inline]
    pub const fn new() -> Self {
        Self { sum: 0 }
    }

    /// Feeds `bytes` into the running wrapping sum.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.sum = self.sum.wrapping_add(b);
        }
    }

    /// Returns the accumulated byte sum.
    #[inline]
    pub const fn sum(&self) -> u8 {
        self.sum
    }

    /// Returns `true` when the accumulated checksum equals `0`.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.sum == 0
    }
}

/// Returns `true` if the wrapping `u8` sum of `bytes` is `0` and `bytes` is non-empty.
#[inline]
pub fn checksum_ok(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut acc = ChecksumAcc::new();
    acc.update(bytes);
    acc.is_valid()
}

/// Parsed ACPI Root System Description Pointer (`RSDP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rsdp {
    /// OEM identifier string (6 bytes, may be space-padded).
    pub oem_id: [u8; 6],
    /// ACPI revision (`0` for 1.0, `>= 2` for 2.0+).
    pub revision: u8,
    /// 32-bit physical address of `RSDT`.
    pub rsdt_addr: u32,
    /// Declared structure length (`20` for v1, `>= 36` for v2+).
    pub length: u32,
    /// 64-bit physical address of `XSDT` (`0` for v1).
    pub xsdt_addr: u64,
}

/// Parses and validates an ACPI 1.0 20-byte `RSDP` prefix (signature + v1 checksum).
///
/// For `revision >= 2`, callers reading from bounded physical memory can follow
/// this with a full-length checksum pass and [`parse_rsdp_v2_fields`], or pass
/// the complete slice to [`parse_rsdp`].
pub fn parse_rsdp_v1(bytes: &[u8]) -> Result<Rsdp, TableError> {
    let mut c = TableCursor::new(bytes);
    let sig = c.read_array::<8>()?;
    if &sig != RSDP_SIGNATURE {
        return Err(TableError::BadMagic);
    }
    let v1_slice = bytes.get(..RSDP_V1_LEN).ok_or(TableError::Truncated)?;
    if !checksum_ok(v1_slice) {
        return Err(TableError::BadChecksum);
    }
    let _checksum = c.read_u8()?;
    let oem_id = c.read_array::<6>()?;
    let revision = c.read_u8()?;
    let rsdt_addr = c.read_u32_le()?;
    Ok(Rsdp {
        oem_id,
        revision,
        rsdt_addr,
        length: RSDP_V1_LEN as u32,
        xsdt_addr: 0,
    })
}

/// Parses the extended ACPI 2.0+ `RSDP` fields from at least 36 bytes.
///
/// `v1_and_extended_checksum_ok` must be `true` when the caller already
/// verified the wrapping checksum over `length` bytes (for example via
/// [`ChecksumAcc`] across chunked physical-memory reads).
pub fn parse_rsdp_v2_fields(
    bytes: &[u8],
    extended_checksum_verified: bool,
) -> Result<Rsdp, TableError> {
    let mut base = parse_rsdp_v1(bytes)?;
    if base.revision < 2 {
        return Ok(base);
    }
    let mut c = TableCursor::new(bytes);
    c.skip(RSDP_V1_LEN)?;
    let length = c.read_u32_le()?;
    if (length as usize) < RSDP_V2_MIN_LEN {
        return Err(TableError::InvalidLength);
    }
    let xsdt_addr = c.read_u64_le()?;
    let _ext_checksum = c.read_u8()?;
    let _reserved = c.read_array::<3>()?;
    if !extended_checksum_verified {
        let len_usize = usize::try_from(length).map_err(|_| TableError::Overflow)?;
        let full = bytes.get(..len_usize).ok_or(TableError::Truncated)?;
        if !checksum_ok(full) {
            return Err(TableError::BadChecksum);
        }
    }
    base.length = length;
    base.xsdt_addr = xsdt_addr;
    Ok(base)
}

/// Parses and fully checksum-validates an ACPI 1.0 or 2.0+ `RSDP` in memory.
pub fn parse_rsdp(bytes: &[u8]) -> Result<Rsdp, TableError> {
    parse_rsdp_v2_fields(bytes, false)
}

/// Parsed 36-byte ACPI System Description Table (`SDT`) header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdtHeader {
    /// Four-byte ASCII signature (e.g. `b"APIC"`, `b"MCFG"`, `b"DMAR"`).
    pub signature: [u8; 4],
    /// Total table length in bytes, including this 36-byte header.
    pub length: u32,
    /// Specification revision.
    pub revision: u8,
    /// Table checksum byte (full wrapping sum equals `0`).
    pub checksum: u8,
    /// OEM ID.
    pub oem_id: [u8; 6],
    /// OEM Table ID.
    pub oem_table_id: [u8; 8],
    /// OEM revision.
    pub oem_revision: u32,
    /// ASL/AML compiler or creator ID.
    pub creator_id: [u8; 4],
    /// Creator revision.
    pub creator_revision: u32,
}

/// Parses a 36-byte ACPI `SDT` header without validating the full table checksum.
pub fn parse_sdt_header(bytes: &[u8]) -> Result<SdtHeader, TableError> {
    let mut c = TableCursor::new(bytes);
    let signature = c.read_array::<4>()?;
    let length = c.read_u32_le()?;
    if (length as usize) < SDT_HEADER_LEN {
        return Err(TableError::InvalidLength);
    }
    let revision = c.read_u8()?;
    let checksum = c.read_u8()?;
    let oem_id = c.read_array::<6>()?;
    let oem_table_id = c.read_array::<8>()?;
    let oem_revision = c.read_u32_le()?;
    let creator_id = c.read_array::<4>()?;
    let creator_revision = c.read_u32_le()?;
    Ok(SdtHeader {
        signature,
        length,
        revision,
        checksum,
        oem_id,
        oem_table_id,
        oem_revision,
        creator_id,
        creator_revision,
    })
}

/// Validates an ACPI `SDT` header signature, minimum length, buffer bounds, and
/// full-table checksum, returning the parsed header and exact table slice.
pub fn validate_sdt<'a>(
    bytes: &'a [u8],
    expected_sig: &[u8; 4],
    min_len: usize,
) -> Result<(SdtHeader, &'a [u8]), TableError> {
    let header = parse_sdt_header(bytes)?;
    if &header.signature != expected_sig {
        return Err(TableError::BadMagic);
    }
    let len = usize::try_from(header.length).map_err(|_| TableError::Overflow)?;
    if len < min_len || len < SDT_HEADER_LEN {
        return Err(TableError::InvalidLength);
    }
    let table = bytes.get(..len).ok_or(TableError::Truncated)?;
    if !checksum_ok(table) {
        return Err(TableError::BadChecksum);
    }
    Ok((header, table))
}

/// Iterator over 32-bit physical table pointers inside an ACPI `RSDT`.
#[derive(Clone, Copy, Debug)]
pub struct RsdtIter<'a> {
    cursor: TableCursor<'a>,
}

impl Iterator for RsdtIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor.read_u32_le().ok()
    }
}

/// Parses and validates an ACPI `RSDT`, returning its header and entry iterator.
pub fn parse_rsdt<'a>(bytes: &'a [u8]) -> Result<(SdtHeader, RsdtIter<'a>), TableError> {
    let (header, table) = validate_sdt(bytes, b"RSDT", SDT_HEADER_LEN)?;
    let mut cursor = TableCursor::new(table);
    cursor.skip(SDT_HEADER_LEN)?;
    Ok((header, RsdtIter { cursor }))
}

/// Iterator over 64-bit physical table pointers inside an ACPI `XSDT`.
#[derive(Clone, Copy, Debug)]
pub struct XsdtIter<'a> {
    cursor: TableCursor<'a>,
}

impl Iterator for XsdtIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor.read_u64_le().ok()
    }
}

/// Parses and validates an ACPI `XSDT`, returning its header and entry iterator.
pub fn parse_xsdt<'a>(bytes: &'a [u8]) -> Result<(SdtHeader, XsdtIter<'a>), TableError> {
    let (header, table) = validate_sdt(bytes, b"XSDT", SDT_HEADER_LEN)?;
    let mut cursor = TableCursor::new(table);
    cursor.skip(SDT_HEADER_LEN)?;
    Ok((header, XsdtIter { cursor }))
}

/// Parsed ACPI `MADT` (`APIC`) table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Madt<'a> {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// 32-bit Local APIC MMIO physical base address.
    pub lapic_addr: u32,
    /// MADT flags (bit 0 = dual-8259 PC-AT compatibility).
    pub flags: u32,
    /// Raw interrupt controller structure bytes following the 44-byte header.
    pub payload: &'a [u8],
}

impl<'a> Madt<'a> {
    /// Returns an iterator over the MADT interrupt controller structures.
    #[inline]
    pub fn entries(&self) -> MadtEntryIter<'a> {
        MadtEntryIter::new(self.payload)
    }
}

/// Parses the 44-byte `MADT` header fields from a pre-validated table slice or prefix.
pub fn parse_madt_header_fields(bytes: &[u8]) -> Result<(SdtHeader, u32, u32), TableError> {
    let header = parse_sdt_header(bytes)?;
    if &header.signature != b"APIC" {
        return Err(TableError::BadMagic);
    }
    if (header.length as usize) < MADT_HEADER_LEN {
        return Err(TableError::InvalidLength);
    }
    let mut c = TableCursor::new(bytes);
    c.skip(SDT_HEADER_LEN)?;
    let lapic_addr = c.read_u32_le()?;
    let flags = c.read_u32_le()?;
    Ok((header, lapic_addr, flags))
}

/// Parses and validates an ACPI `MADT` (`APIC`) table.
pub fn parse_madt<'a>(bytes: &'a [u8]) -> Result<Madt<'a>, TableError> {
    let (header, table) = validate_sdt(bytes, b"APIC", MADT_HEADER_LEN)?;
    let mut c = TableCursor::new(table);
    c.skip(SDT_HEADER_LEN)?;
    let lapic_addr = c.read_u32_le()?;
    let flags = c.read_u32_le()?;
    let payload = c.remaining_slice();
    Ok(Madt {
        header,
        lapic_addr,
        flags,
        payload,
    })
}

/// Parsed ACPI `MADT` interrupt controller structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MadtEntry<'a> {
    /// Type 0: Processor Local APIC.
    LocalApic {
        /// ACPI Processor UID.
        processor_uid: u8,
        /// Hardware APIC ID.
        apic_id: u8,
        /// Enable / Online Capable flags.
        flags: u32,
    },
    /// Type 1: I/O APIC.
    IoApic {
        /// I/O APIC ID.
        ioapic_id: u8,
        /// Physical MMIO base address.
        ioapic_addr: u32,
        /// Global System Interrupt base.
        gsi_base: u32,
    },
    /// Type 2: Interrupt Source Override.
    InterruptSourceOverride {
        /// Bus (0 = ISA).
        bus: u8,
        /// Bus-relative interrupt source.
        source: u8,
        /// Target Global System Interrupt.
        gsi: u32,
        /// MPS INTI polarity/trigger flags.
        flags: u16,
    },
    /// Type 3: Non-Maskable Interrupt Source.
    NmiSource {
        /// MPS INTI flags.
        flags: u16,
        /// Target Global System Interrupt.
        gsi: u32,
    },
    /// Type 4: Local APIC NMI.
    LocalApicNmi {
        /// ACPI Processor UID (`0xFF` = all processors).
        processor_uid: u8,
        /// MPS INTI flags.
        flags: u16,
        /// Local APIC LINT# input (`0` or `1`).
        lint: u8,
    },
    /// Type 5: 64-bit Local APIC Address Override.
    LocalApicAddressOverride {
        /// 64-bit physical address of the Local APIC.
        lapic_addr: u64,
    },
    /// Type 9: Processor Local x2APIC.
    LocalX2Apic {
        /// 32-bit hardware x2APIC ID.
        x2apic_id: u32,
        /// Enable / Online Capable flags.
        flags: u32,
        /// ACPI Processor UID.
        processor_uid: u32,
    },
    /// Type 10: Local x2APIC NMI.
    LocalX2ApicNmi {
        /// MPS INTI flags.
        flags: u16,
        /// ACPI Processor UID (`0xFFFF_FFFF` = all processors).
        processor_uid: u32,
        /// Local APIC LINT# input (`0` or `1`).
        lint: u8,
    },
    /// Type 11: ARM GIC CPU Interface (`GICC`).
    GicCpuInterface {
        /// CPU interface number.
        cpu_iface_number: u32,
        /// ACPI Processor UID.
        acpi_processor_uid: u32,
        /// GICC flags.
        flags: u32,
        /// Parked address.
        parked_addr: u64,
        /// GICC physical base address.
        gic_base_addr: u64,
        /// MPIDR value.
        mpidr: u64,
    },
    /// Type 12: ARM GIC Distributor (`GICD`).
    GicDistributor {
        /// GIC hardware ID.
        gic_id: u32,
        /// Physical base address.
        physical_base_addr: u64,
        /// GIC architecture version.
        gic_version: u8,
    },
    /// Type 14: ARM GIC Redistributor (`GICR`).
    GicRedistributor {
        /// Discovery range base physical address.
        discovery_range_base_addr: u64,
        /// Discovery range length in bytes.
        discovery_range_len: u32,
    },
    /// Type 15: ARM GIC Interrupt Translation Service (`ITS`).
    GicIts {
        /// ITS hardware ID.
        gic_its_id: u32,
        /// Physical base address.
        physical_base_addr: u64,
    },
    /// Unrecognized or vendor-defined MADT entry.
    Unknown {
        /// Raw entry type byte.
        entry_type: u8,
        /// Declared record length.
        length: u8,
        /// Full raw record slice including the 2-byte header.
        raw: &'a [u8],
    },
}

/// Parses one `MADT` record from the start of `bytes`, returning the parsed
/// record and its exact byte length (`>= 2`).
pub fn parse_madt_record<'a>(bytes: &'a [u8]) -> Result<(MadtEntry<'a>, usize), TableError> {
    let mut hdr = TableCursor::new(bytes);
    let entry_type = hdr.read_u8()?;
    let entry_len = hdr.read_u8()? as usize;
    if entry_len < 2 || entry_len > bytes.len() {
        return Err(TableError::InvalidLength);
    }
    let raw = bytes.get(..entry_len).ok_or(TableError::Truncated)?;
    let mut c = TableCursor::new(raw);
    c.skip(2)?;
    let entry = match entry_type {
        0 if entry_len >= 8 => {
            let processor_uid = c.read_u8()?;
            let apic_id = c.read_u8()?;
            let flags = c.read_u32_le()?;
            MadtEntry::LocalApic {
                processor_uid,
                apic_id,
                flags,
            }
        }
        1 if entry_len >= 12 => {
            let ioapic_id = c.read_u8()?;
            let _reserved = c.read_u8()?;
            let ioapic_addr = c.read_u32_le()?;
            let gsi_base = c.read_u32_le()?;
            MadtEntry::IoApic {
                ioapic_id,
                ioapic_addr,
                gsi_base,
            }
        }
        2 if entry_len >= 10 => {
            let bus = c.read_u8()?;
            let source = c.read_u8()?;
            let gsi = c.read_u32_le()?;
            let flags = c.read_u16_le()?;
            MadtEntry::InterruptSourceOverride {
                bus,
                source,
                gsi,
                flags,
            }
        }
        3 if entry_len >= 8 => {
            let flags = c.read_u16_le()?;
            let gsi = c.read_u32_le()?;
            MadtEntry::NmiSource { flags, gsi }
        }
        4 if entry_len >= 6 => {
            let processor_uid = c.read_u8()?;
            let flags = c.read_u16_le()?;
            let lint = c.read_u8()?;
            MadtEntry::LocalApicNmi {
                processor_uid,
                flags,
                lint,
            }
        }
        5 if entry_len >= 12 => {
            let _reserved = c.read_u16_le()?;
            let lapic_addr = c.read_u64_le()?;
            MadtEntry::LocalApicAddressOverride { lapic_addr }
        }
        9 if entry_len >= 16 => {
            let _reserved = c.read_u16_le()?;
            let x2apic_id = c.read_u32_le()?;
            let flags = c.read_u32_le()?;
            let processor_uid = c.read_u32_le()?;
            MadtEntry::LocalX2Apic {
                x2apic_id,
                flags,
                processor_uid,
            }
        }
        10 if entry_len >= 12 => {
            let flags = c.read_u16_le()?;
            let processor_uid = c.read_u32_le()?;
            let lint = c.read_u8()?;
            MadtEntry::LocalX2ApicNmi {
                flags,
                processor_uid,
                lint,
            }
        }
        11 if entry_len >= 76 => {
            let _reserved = c.read_u16_le()?;
            let cpu_iface_number = c.read_u32_le()?;
            let acpi_processor_uid = c.read_u32_le()?;
            let flags = c.read_u32_le()?;
            let _parking_version = c.read_u32_le()?;
            let _perf_irq = c.read_u32_le()?;
            let parked_addr = c.read_u64_le()?;
            let gic_base_addr = c.read_u64_le()?;
            let _gicv = c.read_u64_le()?;
            let _gich = c.read_u64_le()?;
            let _vgic_maint = c.read_u32_le()?;
            let _gicr_base = c.read_u64_le()?;
            let mpidr = c.read_u64_le()?;
            MadtEntry::GicCpuInterface {
                cpu_iface_number,
                acpi_processor_uid,
                flags,
                parked_addr,
                gic_base_addr,
                mpidr,
            }
        }
        12 if entry_len >= 24 => {
            let _reserved = c.read_u16_le()?;
            let gic_id = c.read_u32_le()?;
            let physical_base_addr = c.read_u64_le()?;
            let _sys_vec_base = c.read_u32_le()?;
            let gic_version = c.read_u8()?;
            MadtEntry::GicDistributor {
                gic_id,
                physical_base_addr,
                gic_version,
            }
        }
        14 if entry_len >= 16 => {
            let _reserved = c.read_u16_le()?;
            let discovery_range_base_addr = c.read_u64_le()?;
            let discovery_range_len = c.read_u32_le()?;
            MadtEntry::GicRedistributor {
                discovery_range_base_addr,
                discovery_range_len,
            }
        }
        15 if entry_len >= 20 => {
            let _reserved = c.read_u16_le()?;
            let gic_its_id = c.read_u32_le()?;
            let physical_base_addr = c.read_u64_le()?;
            MadtEntry::GicIts {
                gic_its_id,
                physical_base_addr,
            }
        }
        _ => MadtEntry::Unknown {
            entry_type,
            length: entry_len as u8,
            raw,
        },
    };
    Ok((entry, entry_len))
}

/// Iterator over variable-length records inside an ACPI `MADT`.
#[derive(Clone, Copy, Debug)]
pub struct MadtEntryIter<'a> {
    cursor: TableCursor<'a>,
    done: bool,
}

impl<'a> MadtEntryIter<'a> {
    /// Creates an iterator starting at the beginning of a MADT payload slice.
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            cursor: TableCursor::new(payload),
            done: false,
        }
    }
}

impl<'a> Iterator for MadtEntryIter<'a> {
    type Item = Result<MadtEntry<'a>, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        match parse_madt_record(self.cursor.remaining_slice()) {
            Ok((entry, len)) => {
                if self.cursor.skip(len).is_err() {
                    self.done = true;
                    return Some(Err(TableError::Overflow));
                }
                Some(Ok(entry))
            }
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

/// Parsed 16-byte PCIe ECAM allocation entry from ACPI `MCFG`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McfgEntry {
    /// Base physical address of the enhanced configuration mechanism space.
    pub base_phys: u64,
    /// PCI segment group number.
    pub segment: u16,
    /// Start PCI bus number.
    pub start_bus: u8,
    /// End PCI bus number (inclusive).
    pub end_bus: u8,
}

/// Parses one 16-byte `MCFG` allocation entry.
pub fn parse_mcfg_entry(bytes: &[u8]) -> Result<McfgEntry, TableError> {
    let mut c = TableCursor::new(bytes);
    let base_phys = c.read_u64_le()?;
    let segment = c.read_u16_le()?;
    let start_bus = c.read_u8()?;
    let end_bus = c.read_u8()?;
    let _reserved = c.read_u32_le()?;
    Ok(McfgEntry {
        base_phys,
        segment,
        start_bus,
        end_bus,
    })
}

/// Parsed ACPI `MCFG` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mcfg<'a> {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// Raw 16-byte allocation entry array following the 44-byte header.
    pub payload: &'a [u8],
}

impl<'a> Mcfg<'a> {
    /// Returns an iterator over the 16-byte ECAM allocation entries.
    #[inline]
    pub fn entries(&self) -> McfgEntryIter<'a> {
        McfgEntryIter {
            cursor: TableCursor::new(self.payload),
        }
    }
}

/// Iterator over [`McfgEntry`] records in an ACPI `MCFG` table.
#[derive(Clone, Copy, Debug)]
pub struct McfgEntryIter<'a> {
    cursor: TableCursor<'a>,
}

impl Iterator for McfgEntryIter<'_> {
    type Item = McfgEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = self.cursor.read_bytes(MCFG_ENTRY_LEN).ok()?;
        parse_mcfg_entry(raw).ok()
    }
}

/// Parses and validates an ACPI `MCFG` table.
pub fn parse_mcfg<'a>(bytes: &'a [u8]) -> Result<Mcfg<'a>, TableError> {
    let (header, table) = validate_sdt(bytes, b"MCFG", MCFG_HEADER_LEN)?;
    let mut c = TableCursor::new(table);
    c.skip(MCFG_HEADER_LEN)?;
    Ok(Mcfg {
        header,
        payload: c.remaining_slice(),
    })
}

/// Parsed subset of ACPI `FADT` (`FACP`) used for PM timer and reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fadt {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// I/O port address of the PM timer register block.
    pub pm_timer_blk: u32,
    /// Fixed feature flags.
    pub flags: u32,
    /// Whether the extended `RESET_REG` / `RESET_VALUE` fields were present.
    pub has_reset_reg: bool,
    /// `RESET_REG` Generic Address Structure address space ID.
    pub reset_reg_space: u8,
    /// `RESET_REG` physical/port address.
    pub reset_reg_addr: u64,
    /// Value written to `RESET_REG` to trigger a system reset.
    pub reset_value: u8,
}

/// Parses `FADT` (`FACP`) fields from a prefix buffer (at least 116 bytes) after
/// the caller has already verified the full table checksum.
pub fn parse_fadt_fields(bytes: &[u8]) -> Result<Fadt, TableError> {
    let header = parse_sdt_header(bytes)?;
    if &header.signature != b"FACP" {
        return Err(TableError::BadMagic);
    }
    let table_len = usize::try_from(header.length).map_err(|_| TableError::Overflow)?;
    if table_len < FADT_MIN_LEN || bytes.len() < FADT_MIN_LEN {
        return Err(TableError::InvalidLength);
    }
    let mut c = TableCursor::new(bytes);
    c.seek(76)?;
    let pm_timer_blk = c.read_u32_le()?;
    c.seek(112)?;
    let flags = c.read_u32_le()?;
    let (has_reset_reg, reset_reg_space, reset_reg_addr, reset_value) =
        if table_len >= FADT_RESET_MIN_LEN && bytes.len() >= FADT_RESET_MIN_LEN {
            c.seek(116)?;
            let space = c.read_u8()?;
            c.skip(3)?;
            let addr = c.read_u64_le()?;
            let value = c.read_u8()?;
            (true, space, addr, value)
        } else {
            (false, 0, 0, 0)
        };
    Ok(Fadt {
        header,
        pm_timer_blk,
        flags,
        has_reset_reg,
        reset_reg_space,
        reset_reg_addr,
        reset_value,
    })
}

/// Parses and validates an ACPI `FADT` (`FACP`) table.
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, TableError> {
    let (_header, table) = validate_sdt(bytes, b"FACP", FADT_MIN_LEN)?;
    parse_fadt_fields(table)
}

/// Parsed Intel VT-d ACPI `DMAR` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dmar<'a> {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// Host Address Width minus 1 (`HAW + 1` gives total physical address bits).
    pub host_address_width: u8,
    /// `DMAR` flags (bit 0 = INTR_REMAP, bit 1 = X2APIC_OPT_OUT).
    pub flags: u8,
    /// Raw remapping structures following the 48-byte header.
    pub payload: &'a [u8],
}

impl<'a> Dmar<'a> {
    /// Returns the host physical address width in bits (`host_address_width + 1`).
    #[inline]
    pub const fn host_address_bits(&self) -> u16 {
        self.host_address_width as u16 + 1
    }

    /// Returns an iterator over the `DMAR` remapping structures.
    #[inline]
    pub fn entries(&self) -> DmarEntryIter<'a> {
        DmarEntryIter {
            cursor: TableCursor::new(self.payload),
            done: false,
        }
    }
}

/// Parses and validates an Intel VT-d ACPI `DMAR` table.
pub fn parse_dmar<'a>(bytes: &'a [u8]) -> Result<Dmar<'a>, TableError> {
    let (header, table) = validate_sdt(bytes, b"DMAR", DMAR_HEADER_LEN)?;
    let mut c = TableCursor::new(table);
    c.skip(SDT_HEADER_LEN)?;
    let host_address_width = c.read_u8()?;
    let flags = c.read_u8()?;
    c.skip(10)?;
    Ok(Dmar {
        header,
        host_address_width,
        flags,
        payload: c.remaining_slice(),
    })
}

/// Parsed ACPI `DMAR` remapping structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarEntry<'a> {
    /// Type 0: DMA Remapping Hardware Unit Definition (`DRHD`).
    Drhd {
        /// DRHD flags (bit 0 = `INCLUDE_PCI_ALL`).
        flags: u8,
        /// PCI segment number.
        segment: u16,
        /// Physical base address of VT-d remapping registers.
        register_base_addr: u64,
        /// Raw device-scope entries following the 16-byte DRHD header.
        device_scopes: &'a [u8],
    },
    /// Type 1: Reserved Memory Region Reporting (`RMRR`).
    Rmrr {
        /// PCI segment number.
        segment: u16,
        /// Base physical address of the reserved region.
        base_addr: u64,
        /// Inclusive limit physical address of the reserved region.
        limit_addr: u64,
        /// Raw device-scope entries following the 24-byte RMRR header.
        device_scopes: &'a [u8],
    },
    /// Type 2: Root Port ATS Capability Reporting (`ATSR`).
    Atsr {
        /// ATSR flags (bit 0 = `ALL_PORTS`).
        flags: u8,
        /// PCI segment number.
        segment: u16,
        /// Raw device-scope entries following the 8-byte ATSR header.
        device_scopes: &'a [u8],
    },
    /// Type 3: Remapping Hardware Static Affinity (`RHSA`).
    Rhsa {
        /// Physical register base address matching a DRHD unit.
        base_addr: u64,
        /// Proximity domain ID.
        proximity_domain: u32,
    },
    /// Type 4: ACPI Name-space Device Declaration (`ANDD`).
    Andd {
        /// ACPI device number.
        acpi_device_number: u8,
        /// ACPI object name bytes.
        object_name: &'a [u8],
    },
    /// Type 5: SoC Integrated Address Translation Cache (`SATC`).
    Satc {
        /// SATC flags.
        flags: u8,
        /// PCI segment number.
        segment: u16,
        /// Raw device-scope entries following the 8-byte SATC header.
        device_scopes: &'a [u8],
    },
    /// Unrecognized `DMAR` structure type.
    Unknown {
        /// Structure type ID.
        entry_type: u16,
        /// Declared byte length.
        length: u16,
        /// Raw bytes including the 4-byte header.
        raw: &'a [u8],
    },
}

/// Iterator over remapping structures inside an ACPI `DMAR` table.
#[derive(Clone, Copy, Debug)]
pub struct DmarEntryIter<'a> {
    cursor: TableCursor<'a>,
    done: bool,
}

impl<'a> DmarEntryIter<'a> {
    /// Creates an iterator over `DMAR` remapping structures in `payload`.
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            cursor: TableCursor::new(payload),
            done: false,
        }
    }
}

impl<'a> Iterator for DmarEntryIter<'a> {
    type Item = Result<DmarEntry<'a>, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        let tail = self.cursor.remaining_slice();
        let mut hdr = TableCursor::new(tail);
        let entry_type = match hdr.read_u16_le() {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let entry_len_u16 = match hdr.read_u16_le() {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let entry_len = entry_len_u16 as usize;
        if entry_len < 4 || entry_len > tail.len() {
            self.done = true;
            return Some(Err(TableError::InvalidLength));
        }
        let raw = match self.cursor.read_bytes(entry_len) {
            Ok(s) => s,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let mut c = TableCursor::new(raw);
        let _ = c.skip(4);
        let entry = match entry_type {
            0 => {
                if entry_len < 16 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(flags), Ok(_res), Ok(segment), Ok(register_base_addr)) =
                    (c.read_u8(), c.read_u8(), c.read_u16_le(), c.read_u64_le())
                else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Drhd {
                    flags,
                    segment,
                    register_base_addr,
                    device_scopes: c.remaining_slice(),
                }
            }
            1 => {
                if entry_len < 24 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(_res), Ok(segment), Ok(base_addr), Ok(limit_addr)) = (
                    c.read_u16_le(),
                    c.read_u16_le(),
                    c.read_u64_le(),
                    c.read_u64_le(),
                ) else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Rmrr {
                    segment,
                    base_addr,
                    limit_addr,
                    device_scopes: c.remaining_slice(),
                }
            }
            2 => {
                if entry_len < 8 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(flags), Ok(_res), Ok(segment)) =
                    (c.read_u8(), c.read_u8(), c.read_u16_le())
                else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Atsr {
                    flags,
                    segment,
                    device_scopes: c.remaining_slice(),
                }
            }
            3 => {
                if entry_len < 20 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(_res), Ok(base_addr), Ok(proximity_domain)) =
                    (c.read_u32_le(), c.read_u64_le(), c.read_u32_le())
                else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Rhsa {
                    base_addr,
                    proximity_domain,
                }
            }
            4 => {
                if entry_len < 8 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(_res), Ok(acpi_device_number)) = (c.read_array::<3>(), c.read_u8()) else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Andd {
                    acpi_device_number,
                    object_name: c.remaining_slice(),
                }
            }
            5 => {
                if entry_len < 8 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(flags), Ok(_res), Ok(segment)) =
                    (c.read_u8(), c.read_u8(), c.read_u16_le())
                else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                DmarEntry::Satc {
                    flags,
                    segment,
                    device_scopes: c.remaining_slice(),
                }
            }
            _ => DmarEntry::Unknown {
                entry_type,
                length: entry_len_u16,
                raw,
            },
        };
        Some(Ok(entry))
    }
}

/// Parsed AMD-Vi ACPI `IVRS` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivrs<'a> {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// `IVinfo` bitfield at offset 36.
    pub iv_info: u32,
    /// Raw `IVHD`/`IVMD` blocks following the 48-byte header.
    pub payload: &'a [u8],
}

impl<'a> Ivrs<'a> {
    /// Host physical address size in bits (`IVinfo[14:8]`).
    #[inline]
    pub const fn pa_size(&self) -> u8 {
        ((self.iv_info >> 8) & 0x7F) as u8
    }

    /// Guest/host virtual address size in bits (`IVinfo[21:15]`).
    #[inline]
    pub const fn va_size(&self) -> u8 {
        ((self.iv_info >> 15) & 0x7F) as u8
    }

    /// `HT_ATS_RESV` flag (`IVinfo[22]`).
    #[inline]
    pub const fn ht_ats_resv(&self) -> bool {
        (self.iv_info & (1 << 22)) != 0
    }

    /// Returns an iterator over `IVHD` and `IVMD` blocks in this `IVRS` table.
    #[inline]
    pub fn blocks(&self) -> IvrsBlockIter<'a> {
        IvrsBlockIter {
            cursor: TableCursor::new(self.payload),
            done: false,
        }
    }
}

/// Parses and validates an AMD-Vi ACPI `IVRS` table.
pub fn parse_ivrs<'a>(bytes: &'a [u8]) -> Result<Ivrs<'a>, TableError> {
    let (header, table) = validate_sdt(bytes, b"IVRS", IVRS_HEADER_LEN)?;
    let mut c = TableCursor::new(table);
    c.skip(SDT_HEADER_LEN)?;
    let iv_info = c.read_u32_le()?;
    c.skip(8)?;
    Ok(Ivrs {
        header,
        iv_info,
        payload: c.remaining_slice(),
    })
}

/// Parsed block inside an AMD-Vi `IVRS` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvrsBlock<'a> {
    /// `IVHD` block (`0x10`, `0x11`, or `0x40`).
    Ivhd {
        /// Block type (`0x10`, `0x11`, or `0x40`).
        block_type: u8,
        /// `IVHD` flags.
        flags: u8,
        /// IOMMU PCI DeviceID (`bus << 8 | dev << 3 | func`).
        device_id: u16,
        /// Offset of the IOMMU capability block in PCI config space.
        cap_offset: u16,
        /// MMIO physical base address of the IOMMU unit.
        iommu_base_addr: u64,
        /// PCI segment group.
        pci_segment: u16,
        /// IOMMU info field.
        iommu_info: u16,
        /// Extended Feature Register image (present on types `0x11` and `0x40`).
        efr_image: Option<u64>,
        /// Raw device-entry bytes following the block header.
        entries: &'a [u8],
    },
    /// `IVMD` block (`0x20`, `0x21`, or `0x22`).
    Ivmd {
        /// Block type (`0x20`, `0x21`, or `0x22`).
        block_type: u8,
        /// Exclusion flags.
        flags: u8,
        /// Target device ID (or start of range).
        device_id: u16,
        /// Auxiliary data (or end of range for type `0x22`).
        aux_data: u16,
        /// Exclusion range starting physical address.
        start_addr: u64,
        /// Exclusion range length in bytes.
        memory_length: u64,
    },
    /// Unrecognized `IVRS` block type.
    Unknown {
        /// Block type byte.
        block_type: u8,
        /// Flags byte.
        flags: u8,
        /// Declared byte length.
        length: u16,
        /// Full raw block bytes.
        raw: &'a [u8],
    },
}

/// Iterator over blocks inside an AMD-Vi `IVRS` table.
#[derive(Clone, Copy, Debug)]
pub struct IvrsBlockIter<'a> {
    cursor: TableCursor<'a>,
    done: bool,
}

impl<'a> IvrsBlockIter<'a> {
    /// Creates an iterator over `IVRS` blocks in `payload`.
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            cursor: TableCursor::new(payload),
            done: false,
        }
    }
}

impl<'a> Iterator for IvrsBlockIter<'a> {
    type Item = Result<IvrsBlock<'a>, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        let tail = self.cursor.remaining_slice();
        let mut hdr = TableCursor::new(tail);
        let (Ok(block_type), Ok(flags), Ok(length_u16)) =
            (hdr.read_u8(), hdr.read_u8(), hdr.read_u16_le())
        else {
            self.done = true;
            return Some(Err(TableError::Truncated));
        };
        let block_len = length_u16 as usize;
        if block_len < 4 || block_len > tail.len() {
            self.done = true;
            return Some(Err(TableError::InvalidLength));
        }
        let raw = match self.cursor.read_bytes(block_len) {
            Ok(s) => s,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let mut c = TableCursor::new(raw);
        let _ = c.skip(4);
        let block = match block_type {
            0x10 | 0x11 | 0x40 => {
                let min_hdr = if block_type == 0x10 { 24 } else { 40 };
                if block_len < min_hdr {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (
                    Ok(device_id),
                    Ok(cap_offset),
                    Ok(iommu_base_addr),
                    Ok(pci_segment),
                    Ok(iommu_info),
                    Ok(_feature_info),
                ) = (
                    c.read_u16_le(),
                    c.read_u16_le(),
                    c.read_u64_le(),
                    c.read_u16_le(),
                    c.read_u16_le(),
                    c.read_u32_le(),
                )
                else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                let efr_image = if block_type == 0x10 {
                    None
                } else {
                    let (Ok(efr), Ok(_efr2)) = (c.read_u64_le(), c.read_u64_le()) else {
                        self.done = true;
                        return Some(Err(TableError::Truncated));
                    };
                    Some(efr)
                };
                IvrsBlock::Ivhd {
                    block_type,
                    flags,
                    device_id,
                    cap_offset,
                    iommu_base_addr,
                    pci_segment,
                    iommu_info,
                    efr_image,
                    entries: c.remaining_slice(),
                }
            }
            0x20..=0x22 => {
                if block_len < 32 {
                    self.done = true;
                    return Some(Err(TableError::InvalidLength));
                }
                let (Ok(device_id), Ok(aux_data), Ok(_res), Ok(start_addr), Ok(memory_length)) = (
                    c.read_u16_le(),
                    c.read_u16_le(),
                    c.read_u64_le(),
                    c.read_u64_le(),
                    c.read_u64_le(),
                ) else {
                    self.done = true;
                    return Some(Err(TableError::Truncated));
                };
                IvrsBlock::Ivmd {
                    block_type,
                    flags,
                    device_id,
                    aux_data,
                    start_addr,
                    memory_length,
                }
            }
            _ => IvrsBlock::Unknown {
                block_type,
                flags,
                length: length_u16,
                raw,
            },
        };
        Some(Ok(block))
    }
}

/// Parsed TCG ACPI `TPM2` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2<'a> {
    /// Standard SDT header.
    pub header: SdtHeader,
    /// Platform class (`0` = client, `1` = server).
    pub platform_class: u16,
    /// Physical address of the TPM2 control area.
    pub control_area_addr: u64,
    /// Start method (e.g. `2` = ACPI, `6` = MMIO, `7` = CRB, `8` = CRB+SMC).
    pub start_method: u32,
    /// Optional start-method-specific parameters (0..=12 bytes).
    pub start_method_params: &'a [u8],
    /// Optional Log Area Minimum Length (`LAML`, present when table >= 76 bytes).
    pub log_area_min_length: Option<u32>,
    /// Optional Log Area Start Address (`LASA`, present when table >= 76 bytes).
    pub log_area_start_addr: Option<u64>,
}

/// Parses and validates a TCG ACPI `TPM2` table.
pub fn parse_tpm2<'a>(bytes: &'a [u8]) -> Result<Tpm2<'a>, TableError> {
    let (header, table) = validate_sdt(bytes, b"TPM2", TPM2_MIN_LEN)?;
    let mut c = TableCursor::new(table);
    c.skip(SDT_HEADER_LEN)?;
    let platform_class = c.read_u16_le()?;
    let _reserved = c.read_u16_le()?;
    let control_area_addr = c.read_u64_le()?;
    let start_method = c.read_u32_le()?;

    let (start_method_params, log_area_min_length, log_area_start_addr) =
        if table.len() >= TPM2_LOG_MIN_LEN {
            let params = c.read_bytes(12)?;
            let laml = c.read_u32_le()?;
            let lasa = c.read_u64_le()?;
            (params, Some(laml), Some(lasa))
        } else {
            let params_len = c.remaining().min(12);
            let params = c.read_bytes(params_len)?;
            (params, None, None)
        };

    Ok(Tpm2 {
        header,
        platform_class,
        control_area_addr,
        start_method,
        start_method_params,
        log_area_min_length,
        log_area_start_addr,
    })
}
