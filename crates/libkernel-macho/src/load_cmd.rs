//! Bounds-checked Mach-O load-command iterator and typed command decoders.

use crate::header::{Endian, MachOError};

/// Flag OR'd into load command IDs required by `dyld`.
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
/// `LC_SYMTAB`.
pub const LC_SYMTAB: u32 = 0x02;
/// `LC_DYSYMTAB`.
pub const LC_DYSYMTAB: u32 = 0x0b;
/// `LC_LOAD_DYLIB`.
pub const LC_LOAD_DYLIB: u32 = 0x0c;
/// `LC_ID_DYLIB`.
pub const LC_ID_DYLIB: u32 = 0x0d;
/// `LC_LOAD_DYLINKER`.
pub const LC_LOAD_DYLINKER: u32 = 0x0e;
/// `LC_ID_DYLINKER`.
pub const LC_ID_DYLINKER: u32 = 0x0f;
/// `LC_SEGMENT_64`.
pub const LC_SEGMENT_64: u32 = 0x19;
/// `LC_UUID`.
pub const LC_UUID: u32 = 0x1b;
/// `LC_CODE_SIGNATURE`.
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
/// `LC_FUNCTION_STARTS`.
pub const LC_FUNCTION_STARTS: u32 = 0x26;
/// `LC_DATA_IN_CODE`.
pub const LC_DATA_IN_CODE: u32 = 0x29;
/// `LC_BUILD_VERSION`.
pub const LC_BUILD_VERSION: u32 = 0x32;
/// `LC_LOAD_WEAK_DYLIB`.
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
/// `LC_RPATH`.
pub const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
/// `LC_REEXPORT_DYLIB`.
pub const LC_REEXPORT_DYLIB: u32 = 0x1f | LC_REQ_DYLD;
/// `LC_DYLD_INFO_ONLY`.
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
/// `LC_MAIN`.
pub const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
/// `LC_DYLD_EXPORTS_TRIE`.
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
/// `LC_DYLD_CHAINED_FIXUPS`.
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;

/// Exact size of `struct segment_command_64`.
pub const SEGMENT_COMMAND_64_SIZE: usize = 72;
/// Exact size of `struct section_64`.
pub const SECTION_64_SIZE: usize = 80;

/// Virtual memory protection: readable.
pub const VM_PROT_READ: u32 = 0x01;
/// Virtual memory protection: writable.
pub const VM_PROT_WRITE: u32 = 0x02;
/// Virtual memory protection: executable.
pub const VM_PROT_EXECUTE: u32 = 0x04;

/// `S_ZEROFILL` section type (occupies no bytes in the file).
const S_ZEROFILL: u32 = 0x01;
/// `S_GB_ZEROFILL` section type.
const S_GB_ZEROFILL: u32 = 0x0c;
/// `S_THREAD_LOCAL_ZEROFILL` section type.
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const SECTION_TYPE_MASK: u32 = 0x0000_00ff;

/// Parsed `struct segment_command_64` with slice pointing to trailing `section_64` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment64<'a> {
    /// Segment name bytes (up to 16, NUL-padded).
    pub segname: [u8; 16],
    /// Virtual memory start address.
    pub vmaddr: u64,
    /// Virtual memory size.
    pub vmsize: u64,
    /// File offset.
    pub fileoff: u64,
    /// File size.
    pub filesize: u64,
    /// Maximum VM protections (`VM_PROT_*`).
    pub maxprot: u32,
    /// Initial VM protections (`VM_PROT_*`).
    pub initprot: u32,
    /// Number of `section_64` entries.
    pub nsects: u32,
    /// Segment flags.
    pub flags: u32,
    /// Raw bytes for the `nsects` `section_64` records.
    sections_raw: &'a [u8],
    endian: Endian,
}

impl<'a> Segment64<'a> {
    /// Segment name as UTF-8 trimmed at the first NUL byte.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        let end = self
            .segname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.segname.len());
        core::str::from_utf8(&self.segname[..end]).ok()
    }

    /// Iterate over all `section_64` records in this segment.
    pub fn sections(&self) -> impl Iterator<Item = Section64> + 'a {
        let raw = self.sections_raw;
        let endian = self.endian;
        (0..self.nsects as usize).filter_map(move |i| {
            let off = i.checked_mul(SECTION_64_SIZE)?;
            let slice = raw.get(off..off.checked_add(SECTION_64_SIZE)?)?;
            Section64::parse(slice, endian).ok()
        })
    }
}

/// Parsed `struct section_64` (80 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section64 {
    /// Section name (16 bytes, NUL-padded).
    pub sectname: [u8; 16],
    /// Owning segment name (16 bytes, NUL-padded).
    pub segname: [u8; 16],
    /// Virtual memory address.
    pub addr: u64,
    /// Size in bytes.
    pub size: u64,
    /// File offset.
    pub offset: u32,
    /// Alignment exponent (`2^align`).
    pub align: u32,
    /// Section flags/type.
    pub flags: u32,
}

impl Section64 {
    /// Parse an 80-byte `section_64`.
    pub fn parse(data: &[u8], endian: Endian) -> Result<Self, MachOError> {
        if data.len() < SECTION_64_SIZE {
            return Err(MachOError::Truncated);
        }
        let mut sectname = [0u8; 16];
        let mut segname = [0u8; 16];
        sectname.copy_from_slice(&data[0..16]);
        segname.copy_from_slice(&data[16..32]);
        Ok(Self {
            sectname,
            segname,
            addr: endian.read_u64(data, 32).ok_or(MachOError::Truncated)?,
            size: endian.read_u64(data, 40).ok_or(MachOError::Truncated)?,
            offset: endian.read_u32(data, 48).ok_or(MachOError::Truncated)?,
            align: endian.read_u32(data, 52).ok_or(MachOError::Truncated)?,
            flags: endian.read_u32(data, 64).ok_or(MachOError::Truncated)?,
        })
    }

    /// Whether this section is zero-filled (`S_ZEROFILL` / `S_GB_ZEROFILL` / TLV zerofill).
    #[must_use]
    pub const fn is_zerofill(&self) -> bool {
        matches!(
            self.flags & SECTION_TYPE_MASK,
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        )
    }
}

/// Parsed `LC_SYMTAB` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymtabCommand {
    /// File offset of symbol table.
    pub symoff: u32,
    /// Number of symbols.
    pub nsyms: u32,
    /// File offset of string table.
    pub stroff: u32,
    /// Byte size of string table.
    pub strsize: u32,
}

/// Parsed `LC_LOAD_DYLIB` / `LC_ID_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DylibCommand<'a> {
    /// Load command ID.
    pub cmd: u32,
    /// Install name / library path.
    pub name: &'a str,
    /// Timestamp.
    pub timestamp: u32,
    /// Current version.
    pub current_version: u32,
    /// Compatibility version.
    pub compatibility_version: u32,
}

/// Parsed `LC_BUILD_VERSION` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildVersion {
    /// Platform ID (e.g. macOS = 1).
    pub platform: u32,
    /// Minimum OS version (`XXXX.YY.ZZ`).
    pub minos: u32,
    /// SDK version (`XXXX.YY.ZZ`).
    pub sdk: u32,
    /// Number of trailing `build_tool_version` entries.
    pub ntools: u32,
}

/// Parsed `LC_CODE_SIGNATURE` / `LC_FUNCTION_STARTS` / `LC_DATA_IN_CODE` /
/// `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_CHAINED_FIXUPS` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkeditData {
    /// File offset.
    pub dataoff: u32,
    /// Byte length.
    pub datasize: u32,
}

/// Decoded Mach-O load command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadCommand<'a> {
    /// `LC_SEGMENT_64`.
    Segment64(Segment64<'a>),
    /// `LC_SYMTAB`.
    Symtab(SymtabCommand),
    /// `LC_LOAD_DYLIB` / `LC_ID_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB`.
    Dylib(DylibCommand<'a>),
    /// `LC_LOAD_DYLINKER` or `LC_ID_DYLINKER`.
    Dylinker {
        /// Command ID.
        cmd: u32,
        /// NUL-terminated dynamic linker path.
        path: &'a str,
    },
    /// `LC_RPATH`.
    Rpath(&'a str),
    /// `LC_UUID`.
    Uuid([u8; 16]),
    /// `LC_MAIN` (`entryoff`, `stacksize`).
    Main {
        /// Entrypoint offset relative to `__TEXT` file start.
        entryoff: u64,
        /// Initial stack size (0 for OS default).
        stacksize: u64,
    },
    /// `LC_BUILD_VERSION`.
    BuildVersion(BuildVersion),
    /// `LC_CODE_SIGNATURE`.
    CodeSignature(LinkeditData),
    /// `LC_DYLD_EXPORTS_TRIE`.
    DyldExportsTrie(LinkeditData),
    /// `LC_DYLD_CHAINED_FIXUPS`.
    DyldChainedFixups(LinkeditData),
    /// `LC_FUNCTION_STARTS` or `LC_DATA_IN_CODE`.
    LinkeditRange {
        /// Command ID.
        cmd: u32,
        /// File range.
        range: LinkeditData,
    },
    /// Any other valid, bounds-checked load command.
    Other {
        /// Raw command ID.
        cmd: u32,
        /// Raw command slice (including 8-byte header).
        raw: &'a [u8],
    },
}

fn parse_lc_string(
    cmd_bytes: &[u8],
    str_off_pos: usize,
    min_off: usize,
    endian: Endian,
) -> Result<&str, MachOError> {
    let off = endian
        .read_u32(cmd_bytes, str_off_pos)
        .ok_or(MachOError::Truncated)? as usize;
    if off < min_off || off >= cmd_bytes.len() {
        return Err(MachOError::InvalidString);
    }
    let tail = &cmd_bytes[off..];
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(MachOError::InvalidString)?;
    core::str::from_utf8(&tail[..nul]).map_err(|_| MachOError::InvalidString)
}

pub(crate) fn parse_linkedit_data(
    cmd_bytes: &[u8],
    endian: Endian,
) -> Result<LinkeditData, MachOError> {
    if cmd_bytes.len() < 16 {
        return Err(MachOError::InvalidLoadCommandSize);
    }
    Ok(LinkeditData {
        dataoff: endian.read_u32(cmd_bytes, 8).ok_or(MachOError::Truncated)?,
        datasize: endian
            .read_u32(cmd_bytes, 12)
            .ok_or(MachOError::Truncated)?,
    })
}

/// Validate framing bounds (`cmdsize >= 8`, 4-byte aligned, no overflow, in-bounds).
#[inline]
pub(crate) fn validate_load_cmd_frame(
    cmds_len: usize,
    pos: usize,
    cmdsize: usize,
) -> Result<usize, MachOError> {
    if cmdsize < 8 || (cmdsize & 3) != 0 {
        return Err(MachOError::InvalidLoadCommandSize);
    }
    let end = pos.checked_add(cmdsize).ok_or(MachOError::Overflow)?;
    if end > cmds_len {
        return Err(MachOError::InvalidLoadCommandSize);
    }
    Ok(end)
}

/// Bounds-checked iterator over the load-command region following `mach_header_64`.
pub struct LoadCommandIter<'a> {
    cmds: &'a [u8],
    pos: usize,
    remaining: u32,
    endian: Endian,
}

impl<'a> LoadCommandIter<'a> {
    /// Construct a new iterator over `cmds` containing `ncmds` commands.
    #[must_use]
    pub const fn new(cmds: &'a [u8], ncmds: u32, endian: Endian) -> Self {
        Self {
            cmds,
            pos: 0,
            remaining: ncmds,
            endian,
        }
    }
}

impl<'a> LoadCommandIter<'a> {
    fn parse_next(&mut self) -> Result<LoadCommand<'a>, MachOError> {
        let cmd = self
            .endian
            .read_u32(self.cmds, self.pos)
            .ok_or(MachOError::InvalidLoadCommandTable)?;
        let cmdsize = self
            .endian
            .read_u32(self.cmds, self.pos + 4)
            .ok_or(MachOError::InvalidLoadCommandTable)? as usize;
        let end = validate_load_cmd_frame(self.cmds.len(), self.pos, cmdsize)?;
        let raw = self
            .cmds
            .get(self.pos..end)
            .ok_or(MachOError::InvalidLoadCommandSize)?;
        self.pos = end;

        match cmd {
            LC_SEGMENT_64 => {
                if raw.len() < SEGMENT_COMMAND_64_SIZE {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                let mut segname = [0u8; 16];
                segname.copy_from_slice(&raw[8..24]);
                let vmaddr = self.endian.read_u64(raw, 24).ok_or(MachOError::Truncated)?;
                let vmsize = self.endian.read_u64(raw, 32).ok_or(MachOError::Truncated)?;
                let fileoff = self.endian.read_u64(raw, 40).ok_or(MachOError::Truncated)?;
                let filesize = self.endian.read_u64(raw, 48).ok_or(MachOError::Truncated)?;
                let maxprot = self.endian.read_u32(raw, 56).ok_or(MachOError::Truncated)?;
                let initprot = self.endian.read_u32(raw, 60).ok_or(MachOError::Truncated)?;
                let nsects = self.endian.read_u32(raw, 64).ok_or(MachOError::Truncated)?;
                let flags = self.endian.read_u32(raw, 68).ok_or(MachOError::Truncated)?;
                let sects_len = (nsects as usize)
                    .checked_mul(SECTION_64_SIZE)
                    .ok_or(MachOError::Overflow)?;
                let sects_end = SEGMENT_COMMAND_64_SIZE
                    .checked_add(sects_len)
                    .ok_or(MachOError::Overflow)?;
                let sections_raw = raw
                    .get(SEGMENT_COMMAND_64_SIZE..sects_end)
                    .ok_or(MachOError::InvalidLoadCommandSize)?;
                Ok(LoadCommand::Segment64(Segment64 {
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
                    nsects,
                    flags,
                    sections_raw,
                    endian: self.endian,
                }))
            }
            LC_SYMTAB => {
                if raw.len() < 24 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                Ok(LoadCommand::Symtab(SymtabCommand {
                    symoff: self.endian.read_u32(raw, 8).ok_or(MachOError::Truncated)?,
                    nsyms: self.endian.read_u32(raw, 12).ok_or(MachOError::Truncated)?,
                    stroff: self.endian.read_u32(raw, 16).ok_or(MachOError::Truncated)?,
                    strsize: self.endian.read_u32(raw, 20).ok_or(MachOError::Truncated)?,
                }))
            }
            LC_LOAD_DYLIB | LC_ID_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB => {
                if raw.len() < 24 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                let name = parse_lc_string(raw, 8, 24, self.endian)?;
                Ok(LoadCommand::Dylib(DylibCommand {
                    cmd,
                    name,
                    timestamp: self.endian.read_u32(raw, 12).ok_or(MachOError::Truncated)?,
                    current_version: self.endian.read_u32(raw, 16).ok_or(MachOError::Truncated)?,
                    compatibility_version: self
                        .endian
                        .read_u32(raw, 20)
                        .ok_or(MachOError::Truncated)?,
                }))
            }
            LC_LOAD_DYLINKER | LC_ID_DYLINKER | LC_RPATH => {
                if raw.len() < 12 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                let path = parse_lc_string(raw, 8, 12, self.endian)?;
                if cmd == LC_RPATH {
                    Ok(LoadCommand::Rpath(path))
                } else {
                    Ok(LoadCommand::Dylinker { cmd, path })
                }
            }
            LC_UUID => {
                if raw.len() < 24 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(&raw[8..24]);
                Ok(LoadCommand::Uuid(uuid))
            }
            LC_MAIN => {
                if raw.len() < 24 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                Ok(LoadCommand::Main {
                    entryoff: self.endian.read_u64(raw, 8).ok_or(MachOError::Truncated)?,
                    stacksize: self.endian.read_u64(raw, 16).ok_or(MachOError::Truncated)?,
                })
            }
            LC_BUILD_VERSION => {
                if raw.len() < 24 {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                let ntools = self.endian.read_u32(raw, 20).ok_or(MachOError::Truncated)?;
                let tools_len = (ntools as usize)
                    .checked_mul(8)
                    .ok_or(MachOError::Overflow)?;
                if 24usize
                    .checked_add(tools_len)
                    .is_none_or(|need| need > raw.len())
                {
                    return Err(MachOError::InvalidLoadCommandSize);
                }
                Ok(LoadCommand::BuildVersion(BuildVersion {
                    platform: self.endian.read_u32(raw, 8).ok_or(MachOError::Truncated)?,
                    minos: self.endian.read_u32(raw, 12).ok_or(MachOError::Truncated)?,
                    sdk: self.endian.read_u32(raw, 16).ok_or(MachOError::Truncated)?,
                    ntools,
                }))
            }
            LC_CODE_SIGNATURE => Ok(LoadCommand::CodeSignature(parse_linkedit_data(
                raw,
                self.endian,
            )?)),
            LC_DYLD_EXPORTS_TRIE => Ok(LoadCommand::DyldExportsTrie(parse_linkedit_data(
                raw,
                self.endian,
            )?)),
            LC_DYLD_CHAINED_FIXUPS => Ok(LoadCommand::DyldChainedFixups(parse_linkedit_data(
                raw,
                self.endian,
            )?)),
            LC_FUNCTION_STARTS | LC_DATA_IN_CODE => Ok(LoadCommand::LinkeditRange {
                cmd,
                range: parse_linkedit_data(raw, self.endian)?,
            }),
            _ => Ok(LoadCommand::Other { cmd, raw }),
        }
    }
}

impl<'a> Iterator for LoadCommandIter<'a> {
    type Item = Result<LoadCommand<'a>, MachOError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(self.parse_next())
    }
}
