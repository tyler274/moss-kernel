//! Pure-safe Intel MultiProcessor Specification (`_MP_` / `PCMP`) parsers.

use crate::acpi::checksum_ok;
use crate::cursor::{TableCursor, TableError};

/// Expected signature for the MP Floating Pointer Structure.
pub const MP_FP_SIGNATURE: &[u8; 4] = b"_MP_";
/// Expected signature for the MP Configuration Table Header.
pub const PCMP_SIGNATURE: &[u8; 4] = b"PCMP";
/// Fixed length of the MP Configuration Table header in bytes.
pub const PCMP_HEADER_LEN: usize = 44;

/// Parsed Intel MP Floating Pointer Structure (`_MP_`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpFloatingPtr {
    /// Physical address of the `PCMP` configuration table (`0` for default config).
    pub config_table_addr: u32,
    /// Structure length in bytes (`length_paras * 16`).
    pub length_bytes: usize,
    /// MP specification revision (`1` = 1.1, `4` = 1.4).
    pub spec_rev: u8,
    /// MP feature information bytes 1..=5.
    pub features: [u8; 5],
}

/// Parses and checksum-validates an Intel MP Floating Pointer structure (`_MP_`).
pub fn parse_mp_floating_ptr(bytes: &[u8]) -> Result<MpFloatingPtr, TableError> {
    let mut c = TableCursor::new(bytes);
    let sig = c.read_array::<4>()?;
    if &sig != MP_FP_SIGNATURE {
        return Err(TableError::BadMagic);
    }
    let config_table_addr = c.read_u32_le()?;
    let len_paras = c.read_u8()? as usize;
    if len_paras == 0 {
        return Err(TableError::InvalidLength);
    }
    let length_bytes = len_paras.checked_mul(16).ok_or(TableError::Overflow)?;
    let full = bytes.get(..length_bytes).ok_or(TableError::Truncated)?;
    if !checksum_ok(full) {
        return Err(TableError::BadChecksum);
    }
    let spec_rev = c.read_u8()?;
    let _checksum = c.read_u8()?;
    let features = c.read_array::<5>()?;
    Ok(MpFloatingPtr {
        config_table_addr,
        length_bytes,
        spec_rev,
        features,
    })
}

/// Parsed Intel MP Configuration Table Header (`PCMP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpConfigHeader {
    /// Base configuration table length in bytes.
    pub base_length: u16,
    /// MP specification revision.
    pub spec_rev: u8,
    /// Number of entries in the base table.
    pub entry_count: u16,
    /// Physical address of the Local APIC.
    pub lapic_addr: u32,
}

/// Parses a `PCMP` header from at least 44 bytes without checking the full table checksum.
pub fn parse_mp_config_header(bytes: &[u8]) -> Result<MpConfigHeader, TableError> {
    let mut c = TableCursor::new(bytes);
    let sig = c.read_array::<4>()?;
    if &sig != PCMP_SIGNATURE {
        return Err(TableError::BadMagic);
    }
    let base_length = c.read_u16_le()?;
    if (base_length as usize) < PCMP_HEADER_LEN {
        return Err(TableError::InvalidLength);
    }
    let spec_rev = c.read_u8()?;
    let _checksum = c.read_u8()?;
    c.seek(34)?;
    let entry_count = c.read_u16_le()?;
    let lapic_addr = c.read_u32_le()?;
    Ok(MpConfigHeader {
        base_length,
        spec_rev,
        entry_count,
        lapic_addr,
    })
}

/// Parsed entry from an Intel `PCMP` configuration table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpEntry {
    /// Type 0: Processor entry (20 bytes).
    Processor {
        /// Local APIC ID.
        apic_id: u8,
        /// Local APIC version.
        apic_version: u8,
        /// CPU flags (bit 0 = enabled, bit 1 = BSP).
        flags: u8,
        /// CPU signature (stepping/model/family).
        signature: u32,
        /// CPUID feature flags.
        features: u32,
    },
    /// Type 1: Bus entry (8 bytes).
    Bus {
        /// Bus ID.
        bus_id: u8,
        /// ASCII bus type string (e.g. `b"ISA   "` or `b"PCI   "`).
        bus_type: [u8; 6],
    },
    /// Type 2: I/O APIC entry (8 bytes).
    IoApic {
        /// I/O APIC ID.
        ioapic_id: u8,
        /// I/O APIC version.
        ioapic_version: u8,
        /// Flags (bit 0 = enabled).
        flags: u8,
        /// Physical base address of the I/O APIC.
        ioapic_addr: u32,
    },
    /// Type 3: I/O Interrupt Assignment entry (8 bytes).
    IoInterruptAssignment {
        /// Interrupt type (`0` = INT, `1` = NMI, `2` = SMI, `3` = ExtINT).
        irq_type: u8,
        /// Polarity/trigger mode flags.
        flags: u16,
        /// Source bus ID.
        src_bus_id: u8,
        /// Source bus IRQ.
        src_bus_irq: u8,
        /// Destination I/O APIC ID.
        dst_ioapic_id: u8,
        /// Destination I/O APIC INTIN# pin.
        dst_ioapic_intin: u8,
    },
    /// Type 4: Local Interrupt Assignment entry (8 bytes).
    LocalInterruptAssignment {
        /// Interrupt type.
        irq_type: u8,
        /// Polarity/trigger mode flags.
        flags: u16,
        /// Source bus ID.
        src_bus_id: u8,
        /// Source bus IRQ.
        src_bus_irq: u8,
        /// Destination Local APIC ID (`0xFF` = all).
        dst_lapic_id: u8,
        /// Destination Local APIC LINTIN# pin.
        dst_lapic_lintin: u8,
    },
}

/// Parses one `PCMP` entry from the start of `bytes`, returning the entry and
/// its fixed byte length (`20` for Processor, `8` for types `1..=4`).
pub fn parse_mp_entry(bytes: &[u8]) -> Result<(MpEntry, usize), TableError> {
    let mut c = TableCursor::new(bytes);
    let entry_type = c.read_u8()?;
    match entry_type {
        0 => {
            let apic_id = c.read_u8()?;
            let apic_version = c.read_u8()?;
            let flags = c.read_u8()?;
            let signature = c.read_u32_le()?;
            let features = c.read_u32_le()?;
            let _reserved = c.read_bytes(8)?;
            Ok((
                MpEntry::Processor {
                    apic_id,
                    apic_version,
                    flags,
                    signature,
                    features,
                },
                20,
            ))
        }
        1 => {
            let bus_id = c.read_u8()?;
            let bus_type = c.read_array::<6>()?;
            Ok((MpEntry::Bus { bus_id, bus_type }, 8))
        }
        2 => {
            let ioapic_id = c.read_u8()?;
            let ioapic_version = c.read_u8()?;
            let flags = c.read_u8()?;
            let ioapic_addr = c.read_u32_le()?;
            Ok((
                MpEntry::IoApic {
                    ioapic_id,
                    ioapic_version,
                    flags,
                    ioapic_addr,
                },
                8,
            ))
        }
        3 => {
            let irq_type = c.read_u8()?;
            let flags = c.read_u16_le()?;
            let src_bus_id = c.read_u8()?;
            let src_bus_irq = c.read_u8()?;
            let dst_ioapic_id = c.read_u8()?;
            let dst_ioapic_intin = c.read_u8()?;
            Ok((
                MpEntry::IoInterruptAssignment {
                    irq_type,
                    flags,
                    src_bus_id,
                    src_bus_irq,
                    dst_ioapic_id,
                    dst_ioapic_intin,
                },
                8,
            ))
        }
        4 => {
            let irq_type = c.read_u8()?;
            let flags = c.read_u16_le()?;
            let src_bus_id = c.read_u8()?;
            let src_bus_irq = c.read_u8()?;
            let dst_lapic_id = c.read_u8()?;
            let dst_lapic_lintin = c.read_u8()?;
            Ok((
                MpEntry::LocalInterruptAssignment {
                    irq_type,
                    flags,
                    src_bus_id,
                    src_bus_irq,
                    dst_lapic_id,
                    dst_lapic_lintin,
                },
                8,
            ))
        }
        _ => Err(TableError::InvalidField),
    }
}

/// Iterator over entries in an Intel `PCMP` configuration table.
#[derive(Clone, Copy, Debug)]
pub struct MpEntryIter<'a> {
    cursor: TableCursor<'a>,
    remaining_entries: u16,
    done: bool,
}

impl<'a> MpEntryIter<'a> {
    /// Creates an iterator over `entry_count` MP entries in `payload`.
    #[inline]
    pub const fn new(payload: &'a [u8], entry_count: u16) -> Self {
        Self {
            cursor: TableCursor::new(payload),
            remaining_entries: entry_count,
            done: false,
        }
    }
}

impl Iterator for MpEntryIter<'_> {
    type Item = Result<MpEntry, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.remaining_entries == 0 || self.cursor.is_empty() {
            return None;
        }
        match parse_mp_entry(self.cursor.remaining_slice()) {
            Ok((entry, len)) => {
                if self.cursor.skip(len).is_err() {
                    self.done = true;
                    return Some(Err(TableError::Overflow));
                }
                self.remaining_entries -= 1;
                Some(Ok(entry))
            }
            Err(err) => {
                self.done = true;
                Some(Err(err))
            }
        }
    }
}

/// Parses and checksum-validates a full Intel `PCMP` configuration table.
pub fn parse_mp_config<'a>(
    bytes: &'a [u8],
) -> Result<(MpConfigHeader, MpEntryIter<'a>), TableError> {
    let header = parse_mp_config_header(bytes)?;
    let len = header.base_length as usize;
    let table = bytes.get(..len).ok_or(TableError::Truncated)?;
    if !checksum_ok(table) {
        return Err(TableError::BadChecksum);
    }
    let mut cursor = TableCursor::new(table);
    cursor.skip(PCMP_HEADER_LEN)?;
    Ok((
        header,
        MpEntryIter {
            cursor,
            remaining_entries: header.entry_count,
            done: false,
        },
    ))
}
