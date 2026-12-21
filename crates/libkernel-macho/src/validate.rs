//! `dyld` header, segment W^X, entrypoint, and code-signature validation.

use alloc::{string::String, vec::Vec};

use crate::header::{Endian, MACH_HEADER_64_SIZE, MachHeader64, MachOError, MachOFileType};
use crate::load_cmd::{
    BuildVersion, LC_LOAD_DYLINKER, LoadCommand, LoadCommandIter, VM_PROT_EXECUTE, VM_PROT_WRITE,
};

/// `CSMAGIC_EMBEDDED_SIGNATURE` (big-endian `SuperBlob` magic).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
/// `CSMAGIC_CODEDIRECTORY` (big-endian `CodeDirectory` magic).
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
/// Minimum `CS_SuperBlob` header size (`magic` + `length` + `count`).
pub const CS_SUPERBLOB_HEADER_SIZE: usize = 12;
/// Size of one `CS_BlobIndex` entry (`type` + `offset`).
pub const CS_BLOB_INDEX_SIZE: usize = 8;

/// Validation options for [`validate_dyld_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldValidationOptions {
    /// Reject segments that are simultaneously writable and executable (`W^X`).
    pub enforce_wx: bool,
    /// Require `LC_LOAD_DYLINKER` on `MH_EXECUTE` images.
    pub require_dylinker: bool,
    /// Require `LC_MAIN` on `MH_EXECUTE` images.
    pub require_entry_point: bool,
    /// Require and validate `LC_CODE_SIGNATURE` `SuperBlob` header bounds.
    pub require_code_signature: bool,
}

impl DyldValidationOptions {
    /// Strict validation profile matching modern macOS/dyld policies.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            enforce_wx: true,
            require_dylinker: true,
            require_entry_point: true,
            require_code_signature: false,
        }
    }
}

/// Validated `CS_SuperBlob` header from an `LC_CODE_SIGNATURE` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeSignatureHeader {
    /// Total blob length in bytes reported by the header.
    pub length: u32,
    /// Number of indexed sub-blobs.
    pub count: u32,
}

/// Parse and bounds-check an embedded code-signature `SuperBlob` (big-endian).
pub fn parse_code_signature_superblob(blob: &[u8]) -> Result<CodeSignatureHeader, MachOError> {
    if blob.len() < CS_SUPERBLOB_HEADER_SIZE {
        return Err(MachOError::Truncated);
    }
    let magic = Endian::Big
        .read_u32(blob, 0)
        .ok_or(MachOError::InvalidCodeSignature)?;
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(MachOError::InvalidCodeSignature);
    }
    let length = Endian::Big
        .read_u32(blob, 4)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let count = Endian::Big
        .read_u32(blob, 8)
        .ok_or(MachOError::InvalidCodeSignature)?;

    let len_usize = length as usize;
    if len_usize < CS_SUPERBLOB_HEADER_SIZE || len_usize > blob.len() {
        return Err(MachOError::InvalidCodeSignature);
    }
    let index_bytes = (count as usize)
        .checked_mul(CS_BLOB_INDEX_SIZE)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let index_end = CS_SUPERBLOB_HEADER_SIZE
        .checked_add(index_bytes)
        .ok_or(MachOError::InvalidCodeSignature)?;
    if index_end > len_usize {
        return Err(MachOError::InvalidCodeSignature);
    }
    for i in 0..count as usize {
        let off_pos = CS_SUPERBLOB_HEADER_SIZE + i * CS_BLOB_INDEX_SIZE + 4;
        let sub_off = Endian::Big
            .read_u32(blob, off_pos)
            .ok_or(MachOError::InvalidCodeSignature)? as usize;
        if sub_off < index_end || sub_off.checked_add(8).is_none_or(|e| e > len_usize) {
            return Err(MachOError::InvalidCodeSignature);
        }
    }
    Ok(CodeSignatureHeader { length, count })
}

/// Summary of a validated segment range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedSegment {
    /// Virtual start address.
    pub vmaddr: u64,
    /// Virtual length in bytes.
    pub vmsize: u64,
    /// File start offset.
    pub fileoff: u64,
    /// File length in bytes.
    pub filesize: u64,
    /// Initial VM protection bits.
    pub initprot: u32,
    /// Maximum VM protection bits.
    pub maxprot: u32,
}

/// Result returned by [`validate_dyld_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMachO {
    /// Parsed 64-bit Mach-O header.
    pub header: MachHeader64,
    /// Validated non-overlapping `LC_SEGMENT_64` ranges.
    pub segments: Vec<ValidatedSegment>,
    /// `LC_MAIN` entrypoint offset (if present).
    pub entry_offset: Option<u64>,
    /// `LC_LOAD_DYLINKER` path (if present).
    pub dylinker_path: Option<String>,
    /// `LC_UUID` bytes (if present).
    pub uuid: Option<[u8; 16]>,
    /// `LC_BUILD_VERSION` metadata (if present).
    pub build_version: Option<BuildVersion>,
    /// Validated `LC_CODE_SIGNATURE` header (if present).
    pub code_signature: Option<CodeSignatureHeader>,
    /// Total count of `LC_*_DYLIB` commands.
    pub dylib_count: usize,
    /// Whether `MH_PIE` is enabled.
    pub is_pie: bool,
    /// Whether every segment satisfies `W^X` in both `initprot` and `maxprot`.
    pub is_wx_clean: bool,
}

/// Validate a single 64-bit Mach-O slice for `dyld` loading.
pub fn validate_dyld_image(
    data: &[u8],
    options: DyldValidationOptions,
) -> Result<ValidatedMachO, MachOError> {
    let header = MachHeader64::parse(data)?;
    let cmds_len = header.sizeofcmds as usize;
    let cmds_end = MACH_HEADER_64_SIZE
        .checked_add(cmds_len)
        .ok_or(MachOError::Overflow)?;
    let cmds = data
        .get(MACH_HEADER_64_SIZE..cmds_end)
        .ok_or(MachOError::InvalidLoadCommandTable)?;
    if header.ncmds > 0 && cmds_len < 8 {
        return Err(MachOError::InvalidLoadCommandTable);
    }

    let file_len = data.len() as u64;
    let mut segments: Vec<ValidatedSegment> = Vec::new();
    let mut entry_offset: Option<u64> = None;
    let mut dylinker_path: Option<String> = None;
    let mut uuid: Option<[u8; 16]> = None;
    let mut build_version: Option<BuildVersion> = None;
    let mut code_signature: Option<CodeSignatureHeader> = None;
    let mut dylib_count = 0usize;
    let mut is_wx_clean = true;

    for item in LoadCommandIter::new(cmds, header.ncmds, header.endian) {
        match item? {
            LoadCommand::Segment64(seg) => {
                let vm_end = seg
                    .vmaddr
                    .checked_add(seg.vmsize)
                    .ok_or(MachOError::Overflow)?;
                let file_end = seg
                    .fileoff
                    .checked_add(seg.filesize)
                    .ok_or(MachOError::Overflow)?;
                if file_end > file_len || seg.filesize > seg.vmsize {
                    return Err(MachOError::SegmentOutOfBounds);
                }
                let wx_violation = (seg.initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE))
                    == (VM_PROT_WRITE | VM_PROT_EXECUTE)
                    || (seg.maxprot & (VM_PROT_WRITE | VM_PROT_EXECUTE))
                        == (VM_PROT_WRITE | VM_PROT_EXECUTE);
                if wx_violation {
                    is_wx_clean = false;
                    if options.enforce_wx {
                        return Err(MachOError::WritableExecutableSegment);
                    }
                }
                // Check virtual range overlap against prior non-empty segments.
                if seg.vmsize > 0 {
                    for prev in &segments {
                        if prev.vmsize == 0 {
                            continue;
                        }
                        let prev_end = prev.vmaddr + prev.vmsize;
                        if seg.vmaddr < prev_end && prev.vmaddr < vm_end {
                            return Err(MachOError::OverlappingSegments);
                        }
                    }
                }
                // Validate every section lies inside its owning segment.
                for sect in seg.sections() {
                    let s_end = sect
                        .addr
                        .checked_add(sect.size)
                        .ok_or(MachOError::Overflow)?;
                    if sect.addr < seg.vmaddr || s_end > vm_end {
                        return Err(MachOError::SectionOutOfBounds);
                    }
                    if !sect.is_zerofill() && sect.size > 0 {
                        let f_end = u64::from(sect.offset)
                            .checked_add(sect.size)
                            .ok_or(MachOError::Overflow)?;
                        if u64::from(sect.offset) < seg.fileoff || f_end > file_end {
                            return Err(MachOError::SectionOutOfBounds);
                        }
                    }
                }
                segments.push(ValidatedSegment {
                    vmaddr: seg.vmaddr,
                    vmsize: seg.vmsize,
                    fileoff: seg.fileoff,
                    filesize: seg.filesize,
                    initprot: seg.initprot,
                    maxprot: seg.maxprot,
                });
            }
            LoadCommand::Main { entryoff, .. } => {
                if entry_offset.is_some() {
                    return Err(MachOError::DuplicateSingletonCommand);
                }
                entry_offset = Some(entryoff);
            }
            LoadCommand::Dylinker { cmd, path } if cmd == LC_LOAD_DYLINKER => {
                if dylinker_path.is_some() {
                    return Err(MachOError::DuplicateSingletonCommand);
                }
                if path.is_empty() || !path.starts_with('/') {
                    return Err(MachOError::InvalidString);
                }
                dylinker_path = Some(String::from(path));
            }
            LoadCommand::Uuid(bytes) => {
                if uuid.is_some() {
                    return Err(MachOError::DuplicateSingletonCommand);
                }
                uuid = Some(bytes);
            }
            LoadCommand::BuildVersion(bv) => {
                if build_version.is_some() {
                    return Err(MachOError::DuplicateSingletonCommand);
                }
                build_version = Some(bv);
            }
            LoadCommand::CodeSignature(range) => {
                if code_signature.is_some() {
                    return Err(MachOError::DuplicateSingletonCommand);
                }
                let start = range.dataoff as usize;
                let end = start
                    .checked_add(range.datasize as usize)
                    .ok_or(MachOError::Overflow)?;
                let blob = data
                    .get(start..end)
                    .ok_or(MachOError::InvalidCodeSignature)?;
                code_signature = Some(parse_code_signature_superblob(blob)?);
            }
            LoadCommand::Dylib(_) => {
                dylib_count = dylib_count.saturating_add(1);
            }
            _ => {}
        }
    }

    if header.filetype == MachOFileType::Execute {
        if options.require_dylinker && dylinker_path.is_none() {
            return Err(MachOError::MissingRequiredCommand);
        }
        if options.require_entry_point && entry_offset.is_none() {
            return Err(MachOError::MissingRequiredCommand);
        }
        if let Some(entryoff) = entry_offset {
            let entry_valid = segments.iter().any(|s| {
                (s.initprot & VM_PROT_EXECUTE) != 0
                    && entryoff >= s.fileoff
                    && entryoff < s.fileoff.saturating_add(s.filesize)
            });
            if !entry_valid {
                return Err(MachOError::InvalidEntryPoint);
            }
        }
    }

    if options.require_code_signature && code_signature.is_none() {
        return Err(MachOError::InvalidCodeSignature);
    }

    Ok(ValidatedMachO {
        is_pie: header.is_pie(),
        header,
        segments,
        entry_offset,
        dylinker_path,
        uuid,
        build_version,
        code_signature,
        dylib_count,
        is_wx_clean,
    })
}
