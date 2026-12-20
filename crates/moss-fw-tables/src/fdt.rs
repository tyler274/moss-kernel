//! Pure-safe Flattened Device Tree (DTB / FDT) header, memory reservation,
//! and structure block parser.
//!
//! Matches the Devicetree Specification v0.4 (big-endian wire format).

use crate::cursor::{TableCursor, TableError};

/// Expected DTB magic value (`0xD00DFEED` big-endian).
pub const FDT_MAGIC: u32 = 0xD00D_FEED;
/// Length of the fixed DTB header in bytes.
pub const FDT_HEADER_LEN: usize = 40;
/// Structure block token: begin node.
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
/// Structure block token: end node.
pub const FDT_END_NODE: u32 = 0x0000_0002;
/// Structure block token: property.
pub const FDT_PROP: u32 = 0x0000_0003;
/// Structure block token: no-op padding.
pub const FDT_NOP: u32 = 0x0000_0004;
/// Structure block token: end of structure block.
pub const FDT_END: u32 = 0x0000_0009;

/// Parsed 40-byte Flattened Device Tree header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdtHeader {
    /// Magic value ([`FDT_MAGIC`]).
    pub magic: u32,
    /// Total DTB size in bytes.
    pub totalsize: u32,
    /// Byte offset to the structure block.
    pub off_dt_struct: u32,
    /// Byte offset to the strings block.
    pub off_dt_strings: u32,
    /// Byte offset to the memory reservation block.
    pub off_mem_rsvmap: u32,
    /// DTB format version (`>= 16` supported).
    pub version: u32,
    /// Last compatible format version.
    pub last_comp_version: u32,
    /// Physical ID of the boot CPU.
    pub boot_cpuid_phys: u32,
    /// Size of the strings block in bytes.
    pub size_dt_strings: u32,
    /// Size of the structure block in bytes.
    pub size_dt_struct: u32,
}

/// Parses and validates a 40-byte big-endian DTB header without requiring the
/// full blob slice to be present (useful for early boot size discovery).
///
/// Validates magic, format version, `totalsize >= FDT_HEADER_LEN`, alignment of
/// `off_mem_rsvmap` (8-byte) and `off_dt_struct` (4-byte), and overflow-free
/// internal block bounds against `totalsize`.
pub fn parse_fdt_header_fields(bytes: &[u8]) -> Result<FdtHeader, TableError> {
    let mut c = TableCursor::new(bytes);
    let magic = c.read_u32_be()?;
    if magic != FDT_MAGIC {
        return Err(TableError::BadMagic);
    }
    let totalsize = c.read_u32_be()?;
    let off_dt_struct = c.read_u32_be()?;
    let off_dt_strings = c.read_u32_be()?;
    let off_mem_rsvmap = c.read_u32_be()?;
    let version = c.read_u32_be()?;
    let last_comp_version = c.read_u32_be()?;
    let boot_cpuid_phys = c.read_u32_be()?;
    let size_dt_strings = c.read_u32_be()?;
    let size_dt_struct = c.read_u32_be()?;

    if version < 16 || last_comp_version > version {
        return Err(TableError::UnsupportedVersion);
    }

    let total = usize::try_from(totalsize).map_err(|_| TableError::Overflow)?;
    if total < FDT_HEADER_LEN {
        return Err(TableError::InvalidLength);
    }

    let rsv_off = usize::try_from(off_mem_rsvmap).map_err(|_| TableError::Overflow)?;
    if !rsv_off.is_multiple_of(8) {
        return Err(TableError::Misaligned);
    }
    if rsv_off < FDT_HEADER_LEN || rsv_off > total {
        return Err(TableError::InvalidField);
    }

    let struct_off = usize::try_from(off_dt_struct).map_err(|_| TableError::Overflow)?;
    let struct_sz = usize::try_from(size_dt_struct).map_err(|_| TableError::Overflow)?;
    if !struct_off.is_multiple_of(4) {
        return Err(TableError::Misaligned);
    }
    let struct_end = struct_off
        .checked_add(struct_sz)
        .ok_or(TableError::Overflow)?;
    if struct_off < FDT_HEADER_LEN || struct_end > total {
        return Err(TableError::InvalidField);
    }

    let str_off = usize::try_from(off_dt_strings).map_err(|_| TableError::Overflow)?;
    let str_sz = usize::try_from(size_dt_strings).map_err(|_| TableError::Overflow)?;
    let str_end = str_off.checked_add(str_sz).ok_or(TableError::Overflow)?;
    if str_off < FDT_HEADER_LEN || str_end > total {
        return Err(TableError::InvalidField);
    }

    Ok(FdtHeader {
        magic,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        version,
        last_comp_version,
        boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    })
}

/// Parses and validates a 40-byte big-endian DTB header against `bytes.len()`.
pub fn parse_fdt_header(bytes: &[u8]) -> Result<FdtHeader, TableError> {
    let header = parse_fdt_header_fields(bytes)?;
    let total = usize::try_from(header.totalsize).map_err(|_| TableError::Overflow)?;
    if total > bytes.len() {
        return Err(TableError::Truncated);
    }
    Ok(header)
}

/// Entry from the DTB memory reservation block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdtReserveEntry {
    /// Physical base address of reserved memory.
    pub address: u64,
    /// Size of reserved memory in bytes.
    pub size: u64,
}

/// Iterator over DTB memory reservation entries, stopping at the `(0, 0)` sentinel.
#[derive(Clone, Copy, Debug)]
pub struct FdtReserveIter<'a> {
    cursor: TableCursor<'a>,
    done: bool,
}

impl Iterator for FdtReserveIter<'_> {
    type Item = Result<FdtReserveEntry, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        let address = match self.cursor.read_u64_be() {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        let size = match self.cursor.read_u64_be() {
            Ok(v) => v,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        if address == 0 && size == 0 {
            self.done = true;
            return None;
        }
        Some(Ok(FdtReserveEntry { address, size }))
    }
}

/// Token emitted while scanning the DTB structure block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdtToken<'a> {
    /// `FDT_BEGIN_NODE` carrying the NUL-stripped node name bytes.
    BeginNode {
        /// Node name (empty slice for the root node).
        name: &'a [u8],
    },
    /// `FDT_END_NODE`.
    EndNode,
    /// `FDT_PROP` carrying the property name (from strings block) and raw value.
    Prop {
        /// Property name slice (excluding NUL).
        name: &'a [u8],
        /// Raw property value bytes.
        value: &'a [u8],
    },
    /// `FDT_NOP` padding token.
    Nop,
    /// `FDT_END` terminator token.
    End,
}

/// Iterator over tokens inside a DTB structure block.
#[derive(Clone, Copy, Debug)]
pub struct FdtStructIter<'a> {
    cursor: TableCursor<'a>,
    strings: &'a [u8],
    done: bool,
}

impl<'a> FdtStructIter<'a> {
    /// Creates a token iterator over a DTB structure block and strings block.
    #[inline]
    pub const fn new(struct_block: &'a [u8], strings: &'a [u8]) -> Self {
        Self {
            cursor: TableCursor::new(struct_block),
            strings,
            done: false,
        }
    }
}

impl<'a> Iterator for FdtStructIter<'a> {
    type Item = Result<FdtToken<'a>, TableError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.is_empty() {
            return None;
        }
        let token = match self.cursor.read_u32_be() {
            Ok(t) => t,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        match token {
            FDT_BEGIN_NODE => {
                let name = match self.cursor.read_cstr() {
                    Ok(n) => n,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                };
                if let Err(e) = self.cursor.align_up(4) {
                    self.done = true;
                    return Some(Err(e));
                }
                Some(Ok(FdtToken::BeginNode { name }))
            }
            FDT_END_NODE => Some(Ok(FdtToken::EndNode)),
            FDT_PROP => {
                let len = match self.cursor.read_u32_be() {
                    Ok(v) => v as usize,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                };
                let nameoff = match self.cursor.read_u32_be() {
                    Ok(v) => v as usize,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                };
                let name = match TableCursor::read_cstr_at(self.strings, nameoff) {
                    Ok(n) => n,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                };
                let value = match self.cursor.read_bytes(len) {
                    Ok(v) => v,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                };
                if let Err(e) = self.cursor.align_up(4) {
                    self.done = true;
                    return Some(Err(e));
                }
                Some(Ok(FdtToken::Prop { name, value }))
            }
            FDT_NOP => Some(Ok(FdtToken::Nop)),
            FDT_END => {
                self.done = true;
                Some(Ok(FdtToken::End))
            }
            _ => {
                self.done = true;
                Some(Err(TableError::InvalidField))
            }
        }
    }
}

/// Validated view over a Flattened Device Tree blob.
#[derive(Clone, Copy, Debug)]
pub struct Fdt<'a> {
    blob: &'a [u8],
    header: FdtHeader,
    struct_block: &'a [u8],
    strings_block: &'a [u8],
}

impl<'a> Fdt<'a> {
    /// Parses and validates a DTB header and its block bounds.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, TableError> {
        let header = parse_fdt_header(bytes)?;
        let total = header.totalsize as usize;
        let blob = bytes.get(..total).ok_or(TableError::Truncated)?;

        let s_off = header.off_dt_struct as usize;
        let s_end = s_off
            .checked_add(header.size_dt_struct as usize)
            .ok_or(TableError::Overflow)?;
        let struct_block = blob.get(s_off..s_end).ok_or(TableError::Truncated)?;

        let st_off = header.off_dt_strings as usize;
        let st_end = st_off
            .checked_add(header.size_dt_strings as usize)
            .ok_or(TableError::Overflow)?;
        let strings_block = blob.get(st_off..st_end).ok_or(TableError::Truncated)?;

        Ok(Self {
            blob,
            header,
            struct_block,
            strings_block,
        })
    }

    /// Returns the validated DTB header.
    #[inline]
    pub const fn header(&self) -> &FdtHeader {
        &self.header
    }

    /// Returns an iterator over the memory reservation map entries.
    pub fn reserve_entries(&self) -> FdtReserveIter<'a> {
        let tail = self
            .blob
            .get(self.header.off_mem_rsvmap as usize..)
            .unwrap_or(&[]);
        FdtReserveIter {
            cursor: TableCursor::new(tail),
            done: false,
        }
    }

    /// Returns an iterator over the structure block tokens.
    pub fn tokens(&self) -> FdtStructIter<'a> {
        FdtStructIter {
            cursor: TableCursor::new(self.struct_block),
            strings: self.strings_block,
            done: false,
        }
    }
}
