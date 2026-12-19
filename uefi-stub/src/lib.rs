//! Pure `no_std` core logic for Moss's UEFI PE32+ EFI-stub / UKI loader.
//!
//! Handles ELF64 segment & `.note.Moss` (`_start64`) parsing, UTF-16LE UEFI
//! `LoadOptions` decoding, UEFI-to-PVH/E820 memory-map coalescing, and
//! `HvmStartInfo` construction so Moss's higher-half `_start64` boots seamlessly
//! under OVMF + Sprout enforcing Secure Boot.

#![no_std]

pub mod uefi_abi;

use core::mem::{offset_of, size_of};

use uefi_abi::{
    EFI_BOOT_SERVICES_CODE, EFI_BOOT_SERVICES_DATA, EFI_CONVENTIONAL_MEMORY, EFI_LOADER_CODE,
    EFI_LOADER_DATA, MemoryDescriptor,
};

/// Page size (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

/// Xen/Firecracker PVH `hvm_start_info` magic (`"xEn3"` LE).
pub const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;

/// Optional `HvmStartInfo::flags` bit identifying UEFI EFI-stub handoff.
pub const MOSS_BOOT_FLAG_UEFI: u32 = 1 << 0;

/// Optional `HvmStartInfo::flags` bit indicating `modlist[0]` carries a `MossBootKeyHandoff`.
pub const MOSS_BOOT_FLAG_BOOT_KEY: u32 = 1 << 1;

/// Magic tag identifying a valid `MossBootKeyHandoff` record (`"MOSSTPMK"`).
pub const BOOT_KEY_MAGIC: u64 = 0x4D4F_5353_5450_4D4B;
/// Handoff format version understood by `moss-kernel`.
pub const BOOT_KEY_VERSION: u32 = 1;
/// Flag indicating `key` was unsealed from a TPM 2.0 sealed object prior to `ExitBootServices`.
pub const BOOT_KEY_FLAG_SEALED_TPM: u32 = 1 << 0;
/// Flag indicating early-boot TPM 2.0 unsealing was requested but failed.
pub const BOOT_KEY_FLAG_ERROR: u32 = 1 << 1;
/// Raw wrapping key length in bytes (OpenZFS `keyformat=raw`).
pub const BOOT_KEY_RAW_LEN: usize = 32;

/// Inclusive range of TPM 2.0 persistent object handles (`TPM_HT_PERSISTENT`).
pub const TPM2_PERSISTENT_MIN: u32 = 0x8100_0000;
pub const TPM2_PERSISTENT_MAX: u32 = 0x81FF_FFFF;

/// TPM 2.0 protocol constants (TPM 2.0 Library Spec Part 2 & 3).
pub const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM2_ST_SESSIONS: u16 = 0x8002;
pub const TPM2_CC_UNSEAL: u32 = 0x0000_015E;
pub const TPM2_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const TPM2_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub const TPM2_CC_POLICY_PCR: u32 = 0x0000_017F;
pub const TPM2_ALG_SHA256: u16 = 0x000B;
pub const TPM2_ALG_NULL: u16 = 0x0010;
pub const TPM2_RH_NULL: u32 = 0x4000_0007;
pub const TPM2_RS_PW: u32 = 0x4000_0009;
pub const TPM2_SE_POLICY: u8 = 0x01;

/// E820 / PVH memory-map entry type for usable RAM.
pub const HVM_MEMMAP_TYPE_RAM: u32 = 1;

/// E820 / PVH memory-map entry type for reserved / firmware / MMIO ranges.
pub const HVM_MEMMAP_TYPE_RESERVED: u32 = 2;

/// E820 / PVH memory-map entry type for ACPI reclaimable memory.
pub const HVM_MEMMAP_TYPE_ACPI: u32 = 3;

/// E820 / PVH memory-map entry type for ACPI NVS memory.
pub const HVM_MEMMAP_TYPE_NVS: u32 = 4;

/// Maximum number of coalesced E820/PVH memory-map entries handed to Moss.
pub const MAX_MEMMAP_ENTRIES: usize = 128;

/// Maximum kernel command-line buffer length (including trailing NUL).
pub const MAX_CMDLINE_LEN: usize = 512;

/// Maximum `PT_LOAD` segments accepted from the embedded Moss ELF64 kernel.
pub const MAX_LOAD_SEGMENTS: usize = 16;

/// `MOSS_ELFNOTE_ENTRY64` note type carrying the 64-bit `_start64` VMA.
pub const MOSS_ELFNOTE_ENTRY64: u32 = 1;

/// PVH `hvm_start_info` handoff struct (ABI-identical to `moss::arch::x86_64::boot::pvh`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvmStartInfo {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    pub reserved: u32,
}

/// PVH `hvm_memmap_table_entry` (ABI-identical to `moss::arch::x86_64::boot::pvh`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvmMemmapEntry {
    pub addr: u64,
    pub size: u64,
    pub entry_type: u32,
    pub reserved: u32,
}

/// PVH `hvm_modlist_entry` (ABI-identical to Xen PVH and `moss::arch::x86_64::boot::pvh`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvmModlistEntry {
    pub paddr: u64,
    pub size: u64,
    pub cmdline_paddr: u64,
    pub reserved: u64,
}

/// Early-boot TPM2-unsealed root-key handoff record (64 bytes).
/// ABI-identical to `moss::arch::x86_64::boot::pvh::MossBootKeyHandoff`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MossBootKeyHandoff {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub key_len: u32,
    pub tpm_handle: u32,
    pub tpm_rc: u32,
    pub reserved: u32,
    pub key: [u8; BOOT_KEY_RAW_LEN],
}

impl Default for MossBootKeyHandoff {
    fn default() -> Self {
        Self::empty()
    }
}

impl MossBootKeyHandoff {
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            version: 0,
            flags: 0,
            key_len: 0,
            tpm_handle: 0,
            tpm_rc: 0,
            reserved: 0,
            key: [0u8; BOOT_KEY_RAW_LEN],
        }
    }

    pub fn zeroize_key(&mut self) {
        zeroize_bytes(&mut self.key);
        self.key_len = 0;
    }
}

/// Parsed non-secret TPM2 unseal configuration extracted from UEFI `LoadOptions`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTpmConfig {
    pub handle: u32,
    /// Optional 24-bit SHA-256 PCR selection bitmap (`None` uses `TPM_RS_PW` empty auth).
    pub pcr_mask: Option<u32>,
}

/// Errors returned while validating UEFI cmdline for TPM2 boot-key policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmCmdlineError {
    KeyMaterialInCmdline,
    InvalidTpmHandle,
    InvalidPcrSpec,
}

const _: () = {
    assert!(size_of::<HvmStartInfo>() == 56);
    assert!(offset_of!(HvmStartInfo, magic) == 0);
    assert!(offset_of!(HvmStartInfo, flags) == 8);
    assert!(offset_of!(HvmStartInfo, cmdline_paddr) == 24);
    assert!(offset_of!(HvmStartInfo, rsdp_paddr) == 32);
    assert!(offset_of!(HvmStartInfo, memmap_paddr) == 40);
    assert!(offset_of!(HvmStartInfo, memmap_entries) == 48);
    assert!(size_of::<HvmMemmapEntry>() == 24);
    assert!(size_of::<HvmModlistEntry>() == 32);
    assert!(size_of::<MossBootKeyHandoff>() == 64);
    assert!(offset_of!(MossBootKeyHandoff, key) == 32);
};

/// One parsed `PT_LOAD` segment from the embedded Moss ELF64 kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadSegment {
    pub file_offset: usize,
    pub file_size: usize,
    pub mem_size: usize,
    pub phys_addr: u64,
    pub virt_addr: u64,
}

/// Parsed Moss ELF64 kernel layout and 64-bit higher-half entry point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedKernelElf {
    pub entry64_vma: u64,
    pub min_paddr: u64,
    pub max_paddr: u64,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
}

impl ParsedKernelElf {
    pub fn load_segments(&self) -> &[LoadSegment] {
        &self.segments[..self.segment_count]
    }
}

/// Errors returned while parsing the embedded Moss ELF64 image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    Truncated,
    BadMagic,
    UnsupportedFormat,
    TooManySegments,
    NoLoadSegments,
    MissingEntry64Note,
    InvalidSegmentBounds,
}

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const EM_X86_64: u16 = 62;
const HIGHER_HALF_MIN: u64 = 0xffff_ffff_8000_0000;

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, ElfError> {
    let slice = bytes.get(off..off + 2).ok_or(ElfError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, ElfError> {
    let slice = bytes.get(off..off + 4).ok_or(ElfError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, ElfError> {
    let slice = bytes.get(off..off + 8).ok_or(ElfError::Truncated)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Parses an embedded little-endian `ELF64` `x86_64` Moss kernel image, extracting
/// all `PT_LOAD` segments and the 64-bit `_start64` VMA from `.note.Moss`.
pub fn parse_moss_elf(bytes: &[u8]) -> Result<ParsedKernelElf, ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if bytes[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(ElfError::BadMagic);
    }
    // ELFCLASS64 (2), ELFDATA2LSB (1), EV_CURRENT (1)
    if bytes[4] != 2 || bytes[5] != 1 || bytes[6] != 1 {
        return Err(ElfError::UnsupportedFormat);
    }
    let machine = read_u16_le(bytes, 18)?;
    if machine != EM_X86_64 {
        return Err(ElfError::UnsupportedFormat);
    }

    let phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| ElfError::Truncated)?;
    let phentsize = read_u16_le(bytes, 54)? as usize;
    let phnum = read_u16_le(bytes, 56)? as usize;
    if phentsize < 56 {
        return Err(ElfError::UnsupportedFormat);
    }

    let mut segments = [LoadSegment::default(); MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut min_paddr = u64::MAX;
    let mut max_paddr = 0u64;
    let mut entry64_vma: Option<u64> = None;

    for idx in 0..phnum {
        let base = phoff
            .checked_add(idx.checked_mul(phentsize).ok_or(ElfError::Truncated)?)
            .ok_or(ElfError::Truncated)?;
        if base.checked_add(56).is_none_or(|end| end > bytes.len()) {
            return Err(ElfError::Truncated);
        }

        let p_type = read_u32_le(bytes, base)?;
        let p_offset = read_u64_le(bytes, base + 8)?;
        let p_vaddr = read_u64_le(bytes, base + 16)?;
        let p_paddr = read_u64_le(bytes, base + 24)?;
        let p_filesz = read_u64_le(bytes, base + 32)?;
        let p_memsz = read_u64_le(bytes, base + 40)?;

        match p_type {
            PT_LOAD => {
                if p_memsz == 0 {
                    continue;
                }
                if p_filesz > p_memsz {
                    return Err(ElfError::InvalidSegmentBounds);
                }
                let file_offset =
                    usize::try_from(p_offset).map_err(|_| ElfError::InvalidSegmentBounds)?;
                let file_size =
                    usize::try_from(p_filesz).map_err(|_| ElfError::InvalidSegmentBounds)?;
                let mem_size =
                    usize::try_from(p_memsz).map_err(|_| ElfError::InvalidSegmentBounds)?;

                let file_end = file_offset
                    .checked_add(file_size)
                    .ok_or(ElfError::InvalidSegmentBounds)?;
                if file_end > bytes.len() {
                    return Err(ElfError::Truncated);
                }

                let phys_end = p_paddr
                    .checked_add(p_memsz)
                    .ok_or(ElfError::InvalidSegmentBounds)?;
                if segment_count >= MAX_LOAD_SEGMENTS {
                    return Err(ElfError::TooManySegments);
                }

                segments[segment_count] = LoadSegment {
                    file_offset,
                    file_size,
                    mem_size,
                    phys_addr: p_paddr,
                    virt_addr: p_vaddr,
                };
                segment_count += 1;
                if p_paddr < min_paddr {
                    min_paddr = p_paddr;
                }
                if phys_end > max_paddr {
                    max_paddr = phys_end;
                }
            }
            PT_NOTE => {
                let note_off = usize::try_from(p_offset).map_err(|_| ElfError::Truncated)?;
                let note_len = usize::try_from(p_filesz).map_err(|_| ElfError::Truncated)?;
                let note_end = note_off.checked_add(note_len).ok_or(ElfError::Truncated)?;
                if note_end > bytes.len() {
                    return Err(ElfError::Truncated);
                }
                if let Some(vma) = parse_moss_entry64_note(&bytes[note_off..note_end]) {
                    entry64_vma = Some(vma);
                }
            }
            _ => {}
        }
    }

    if segment_count == 0 {
        return Err(ElfError::NoLoadSegments);
    }

    let entry64_vma = entry64_vma.ok_or(ElfError::MissingEntry64Note)?;
    if entry64_vma < HIGHER_HALF_MIN {
        return Err(ElfError::UnsupportedFormat);
    }

    Ok(ParsedKernelElf {
        entry64_vma,
        min_paddr,
        max_paddr,
        segments,
        segment_count,
    })
}

/// Scans an ELF `PT_NOTE` byte slice for `("Moss\0", MOSS_ELFNOTE_ENTRY64, u64)`.
pub fn parse_moss_entry64_note(note_bytes: &[u8]) -> Option<u64> {
    let mut off = 0usize;
    while off + 12 <= note_bytes.len() {
        let namesz = read_u32_le(note_bytes, off).ok()? as usize;
        let descsz = read_u32_le(note_bytes, off + 4).ok()? as usize;
        let n_type = read_u32_le(note_bytes, off + 8).ok()?;

        let name_off = off + 12;
        let name_aligned = namesz.checked_add(3)? & !3;
        let desc_off = name_off.checked_add(name_aligned)?;
        let desc_aligned = descsz.checked_add(3)? & !3;
        let next_off = desc_off.checked_add(desc_aligned)?;
        if desc_off.checked_add(descsz)? > note_bytes.len() {
            return None;
        }

        let name = note_bytes.get(name_off..name_off + namesz)?;
        if n_type == MOSS_ELFNOTE_ENTRY64 && name == b"Moss\0" && descsz == 8 {
            return read_u64_le(note_bytes, desc_off).ok();
        }

        if next_off <= off {
            return None;
        }
        off = next_off;
    }
    None
}

/// Decodes UEFI UTF-16LE `LoadOptions` bytes into a NUL-terminated ASCII/UTF-8
/// command line in `out`, returning the byte length excluding the trailing NUL.
///
/// Strips trailing NULs and leading/trailing ASCII whitespace. Non-ASCII UTF-16
/// code units are replaced with `'?'` to keep the early-boot command line clean.
pub fn decode_utf16le_cmdline(raw: &[u8], out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let max_bytes = out.len() - 1;
    let mut len = 0usize;
    let mut started = false;

    for &pair in raw.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            break;
        }
        let b = if unit <= 0x7f { unit as u8 } else { b'?' };
        if !started && b.is_ascii_whitespace() {
            continue;
        }
        started = true;
        if len >= max_bytes {
            break;
        }
        out[len] = b;
        len += 1;
    }

    while len > 0 && out[len - 1].is_ascii_whitespace() {
        len -= 1;
    }
    out[len] = 0;
    len
}

/// Copies an ASCII/UTF-8 fallback command line into `out` with a trailing NUL.
pub fn copy_ascii_cmdline(src: &str, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let bytes = src.as_bytes();
    let len = bytes.len().min(out.len() - 1);
    out[..len].copy_from_slice(&bytes[..len]);
    out[len] = 0;
    len
}

/// Maps a UEFI `EFI_MEMORY_TYPE` to an E820 / PVH memory-map type after `ExitBootServices`.
#[inline]
pub const fn uefi_mem_type_to_e820(uefi_ty: u32) -> u32 {
    match uefi_ty {
        // After ExitBootServices, Boot Services and Loader code/data become normal RAM
        // (Moss reserves its own kernel image and handoff pages explicitly).
        EFI_CONVENTIONAL_MEMORY
        | EFI_BOOT_SERVICES_CODE
        | EFI_BOOT_SERVICES_DATA
        | EFI_LOADER_CODE
        | EFI_LOADER_DATA => HVM_MEMMAP_TYPE_RAM,
        uefi_abi::EFI_ACPI_RECLAIM_MEMORY => HVM_MEMMAP_TYPE_ACPI,
        uefi_abi::EFI_ACPI_MEMORY_NVS => HVM_MEMMAP_TYPE_NVS,
        _ => HVM_MEMMAP_TYPE_RESERVED,
    }
}

/// Converts raw UEFI memory-map bytes (strided by `desc_size`) into coalesced,
/// sorted E820 / PVH `HvmMemmapEntry` entries in `out`.
///
/// Adjacent regions with identical E820 type are merged so OVMF's 80–200 UEFI
/// descriptors compact down to ~8–16 clean regions well within `MAX_MEMMAP_ENTRIES`.
pub fn build_coalesced_memmap(
    raw_map: &[u8],
    desc_size: usize,
    out: &mut [HvmMemmapEntry],
) -> usize {
    if desc_size < size_of::<MemoryDescriptor>() || out.is_empty() {
        return 0;
    }

    let mut count = 0usize;
    let mut off = 0usize;
    while off + size_of::<MemoryDescriptor>() <= raw_map.len() {
        // SAFETY: `off + size_of::<MemoryDescriptor>() <= raw_map.len()`, unaligned read.
        let desc = unsafe {
            core::ptr::read_unaligned(raw_map.as_ptr().add(off) as *const MemoryDescriptor)
        };
        off += desc_size;

        let Some(size) = desc.number_of_pages.checked_mul(PAGE_SIZE) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let addr = desc.physical_start;
        let entry_type = uefi_mem_type_to_e820(desc.ty);

        // Coalesce with the immediately preceding entry when contiguous and same type.
        if count > 0 {
            let prev = &mut out[count - 1];
            if prev.entry_type == entry_type
                && prev.addr.checked_add(prev.size) == Some(addr)
                && let Some(merged_size) = prev.size.checked_add(size)
            {
                prev.size = merged_size;
                continue;
            }
        }

        if count >= out.len() {
            break;
        }
        out[count] = HvmMemmapEntry {
            addr,
            size,
            entry_type,
            reserved: 0,
        };
        count += 1;
    }

    // Insertion-sort by physical address and perform a second coalescing pass in case
    // firmware emitted descriptors out of physical-address order.
    for i in 1..count {
        let key = out[i];
        let mut j = i;
        while j > 0 && out[j - 1].addr > key.addr {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = key;
    }

    if count <= 1 {
        return count;
    }

    let mut write_idx = 0usize;
    for read_idx in 1..count {
        let cur = out[read_idx];
        let prev = &mut out[write_idx];
        if prev.entry_type == cur.entry_type
            && prev.addr.checked_add(prev.size) == Some(cur.addr)
            && let Some(merged_size) = prev.size.checked_add(cur.size)
        {
            prev.size = merged_size;
        } else {
            write_idx += 1;
            out[write_idx] = cur;
        }
    }

    write_idx + 1
}

/// Checks whether two half-open physical address intervals `[a_start, a_end)` and
/// `[b_start, b_end)` overlap.
#[inline]
pub const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Overwrite sensitive buffers with zeros in a way the optimizer cannot elide.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(&*bytes);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

const FORBIDDEN_CMDLINE_PREFIXES: &[&str] = &[
    "zfs.key=",
    "zfs.raw_key=",
    "zfs.passphrase=",
    "moss.zfs.key=",
    "--zfs-key=",
    "--zfs-raw-key=",
    "--zfs-passphrase=",
    "--root-key=",
    "--passphrase=",
    "key=",
    "raw_key=",
    "passphrase=",
    "keylocation=prompt",
];

const FORBIDDEN_CMDLINE_FLAGS: &[&str] = &[
    "--zfs-key",
    "--zfs-raw-key",
    "--zfs-passphrase",
    "--root-key",
    "--passphrase",
];

fn parse_handle_str(raw: &str) -> Result<u32, TpmCmdlineError> {
    let val = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| TpmCmdlineError::InvalidTpmHandle)?
    } else {
        raw.parse::<u32>()
            .map_err(|_| TpmCmdlineError::InvalidTpmHandle)?
    };
    if (TPM2_PERSISTENT_MIN..=TPM2_PERSISTENT_MAX).contains(&val) {
        Ok(val)
    } else {
        Err(TpmCmdlineError::InvalidTpmHandle)
    }
}

fn parse_pcr_mask_str(raw: &str) -> Result<u32, TpmCmdlineError> {
    if raw.is_empty() {
        return Err(TpmCmdlineError::InvalidPcrSpec);
    }
    let mut mask = 0u32;
    for part in raw.split(',') {
        let idx = part
            .parse::<u32>()
            .map_err(|_| TpmCmdlineError::InvalidPcrSpec)?;
        if idx > 23 {
            return Err(TpmCmdlineError::InvalidPcrSpec);
        }
        mask |= 1u32 << idx;
    }
    Ok(mask)
}

/// Validates that the UEFI command line carries no raw key material or passphrases,
/// and extracts optional `--zfs-tpm-handle` / `--zfs-tpm-pcrs` selectors.
pub fn parse_tpm_cmdline(cmdline: &str) -> Result<Option<BootTpmConfig>, TpmCmdlineError> {
    let mut handle: Option<u32> = None;
    let mut pcr_mask: Option<u32> = None;
    let mut iter = cmdline.split_whitespace();
    while let Some(tok) = iter.next() {
        for &flag in FORBIDDEN_CMDLINE_FLAGS {
            if tok.eq_ignore_ascii_case(flag) {
                return Err(TpmCmdlineError::KeyMaterialInCmdline);
            }
        }
        for &prefix in FORBIDDEN_CMDLINE_PREFIXES {
            if tok.len() >= prefix.len() && tok[..prefix.len()].eq_ignore_ascii_case(prefix) {
                return Err(TpmCmdlineError::KeyMaterialInCmdline);
            }
        }
        if let Some(val) = tok.strip_prefix("--zfs-tpm-handle=") {
            handle = Some(parse_handle_str(val)?);
        } else if tok == "--zfs-tpm-handle" {
            let val = iter.next().ok_or(TpmCmdlineError::InvalidTpmHandle)?;
            handle = Some(parse_handle_str(val)?);
        } else if let Some(val) = tok.strip_prefix("--zfs-tpm-pcrs=") {
            pcr_mask = Some(parse_pcr_mask_str(val)?);
        } else if tok == "--zfs-tpm-pcrs" {
            let val = iter.next().ok_or(TpmCmdlineError::InvalidPcrSpec)?;
            pcr_mask = Some(parse_pcr_mask_str(val)?);
        }
    }
    Ok(handle.map(|h| BootTpmConfig {
        handle: h,
        pcr_mask,
    }))
}

fn read_be_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Encode `TPM2_StartAuthSession` (unbound/unsalted SHA-256 policy session). Returns command length (59 bytes).
pub fn encode_tpm2_start_policy_session(nonce: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    const CMD_LEN: usize = 59;
    if out.len() < CMD_LEN {
        return None;
    }
    out[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
    out[2..6].copy_from_slice(&(CMD_LEN as u32).to_be_bytes());
    out[6..10].copy_from_slice(&TPM2_CC_START_AUTH_SESSION.to_be_bytes());
    out[10..14].copy_from_slice(&TPM2_RH_NULL.to_be_bytes()); // tpmKey
    out[14..18].copy_from_slice(&TPM2_RH_NULL.to_be_bytes()); // bind
    out[18..20].copy_from_slice(&(nonce.len() as u16).to_be_bytes());
    out[20..52].copy_from_slice(nonce);
    out[52..54].copy_from_slice(&0u16.to_be_bytes()); // encryptedSalt (empty)
    out[54] = TPM2_SE_POLICY;
    out[55..57].copy_from_slice(&TPM2_ALG_NULL.to_be_bytes()); // symmetric
    out[57..59].copy_from_slice(&TPM2_ALG_SHA256.to_be_bytes()); // authHash
    Some(CMD_LEN)
}

/// Decode `TPM2_StartAuthSession` response, returning the `sessionHandle` or TPM RC.
pub fn decode_tpm2_start_policy_session(resp: &[u8]) -> Result<u32, u32> {
    let size = read_be_u32(resp, 2).ok_or(0xFFFF_0001u32)? as usize;
    let rc = read_be_u32(resp, 6).ok_or(0xFFFF_0001u32)?;
    if rc != 0 {
        return Err(rc);
    }
    if size < 14 || size > resp.len() {
        return Err(0xFFFF_0002u32);
    }
    read_be_u32(resp, 10).ok_or(0xFFFF_0002u32)
}

/// Encode `TPM2_PolicyPCR` with an empty `pcrDigest` so the TPM hashes live SHA-256 PCR values.
pub fn encode_tpm2_policy_pcr(session_handle: u32, pcr_mask: u32, out: &mut [u8]) -> Option<usize> {
    const CMD_LEN: usize = 26;
    if out.len() < CMD_LEN {
        return None;
    }
    let pcr_select = [
        (pcr_mask & 0xFF) as u8,
        ((pcr_mask >> 8) & 0xFF) as u8,
        ((pcr_mask >> 16) & 0xFF) as u8,
    ];
    out[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
    out[2..6].copy_from_slice(&(CMD_LEN as u32).to_be_bytes());
    out[6..10].copy_from_slice(&TPM2_CC_POLICY_PCR.to_be_bytes());
    out[10..14].copy_from_slice(&session_handle.to_be_bytes());
    out[14..16].copy_from_slice(&0u16.to_be_bytes()); // pcrDigest empty
    out[16..20].copy_from_slice(&1u32.to_be_bytes()); // TPML_PCR_SELECTION count
    out[20..22].copy_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    out[22] = 3; // sizeofSelect
    out[23..26].copy_from_slice(&pcr_select);
    Some(CMD_LEN)
}

/// Decode a TPM 2.0 response header, returning `Ok(())` when `responseCode == 0`.
pub fn decode_tpm2_header_rc(resp: &[u8]) -> Result<(), u32> {
    let size = read_be_u32(resp, 2).ok_or(0xFFFF_0001u32)? as usize;
    let rc = read_be_u32(resp, 6).ok_or(0xFFFF_0001u32)?;
    if rc != 0 {
        return Err(rc);
    }
    if size < 10 || size > resp.len() {
        return Err(0xFFFF_0002u32);
    }
    Ok(())
}

/// Encode `TPM2_Unseal` for persistent `item_handle` authorized by `session_handle`
/// (either `TPM2_RS_PW` or a policy session handle from `TPM2_StartAuthSession`).
pub fn encode_tpm2_unseal(item_handle: u32, session_handle: u32, out: &mut [u8]) -> Option<usize> {
    const CMD_LEN: usize = 27;
    if out.len() < CMD_LEN {
        return None;
    }
    out[0..2].copy_from_slice(&TPM2_ST_SESSIONS.to_be_bytes());
    out[2..6].copy_from_slice(&(CMD_LEN as u32).to_be_bytes());
    out[6..10].copy_from_slice(&TPM2_CC_UNSEAL.to_be_bytes());
    out[10..14].copy_from_slice(&item_handle.to_be_bytes());
    out[14..18].copy_from_slice(&9u32.to_be_bytes()); // authorizationSize
    out[18..22].copy_from_slice(&session_handle.to_be_bytes());
    out[22..24].copy_from_slice(&0u16.to_be_bytes()); // nonceCaller empty
    out[24] = 0; // sessionAttributes (auto-flush on success)
    out[25..27].copy_from_slice(&0u16.to_be_bytes()); // hmac empty
    Some(CMD_LEN)
}

/// Decode `TPM2_Unseal` response and copy the 32-byte sealed secret into `out_key`.
/// Fails closed if the TPM returned an error code or any length other than 32 bytes.
pub fn decode_tpm2_unseal(resp: &[u8], out_key: &mut [u8; BOOT_KEY_RAW_LEN]) -> Result<(), u32> {
    let tag = read_be_u16(resp, 0).ok_or(0xFFFF_0001u32)?;
    let size = read_be_u32(resp, 2).ok_or(0xFFFF_0001u32)? as usize;
    let rc = read_be_u32(resp, 6).ok_or(0xFFFF_0001u32)?;
    if rc != 0 {
        return Err(rc);
    }
    if size < 12 || size > resp.len() {
        return Err(0xFFFF_0002u32);
    }
    let cursor = if tag == TPM2_ST_SESSIONS {
        let param_size = read_be_u32(resp, 10).ok_or(0xFFFF_0002u32)? as usize;
        if 14usize.saturating_add(param_size) > size {
            return Err(0xFFFF_0002u32);
        }
        14usize
    } else {
        10usize
    };
    let secret_len = read_be_u16(resp, cursor).ok_or(0xFFFF_0002u32)? as usize;
    if secret_len != BOOT_KEY_RAW_LEN || cursor + 2 + secret_len > size {
        return Err(0xFFFF_0003u32);
    }
    out_key.copy_from_slice(&resp[cursor + 2..cursor + 2 + secret_len]);
    Ok(())
}

/// Encode `TPM2_FlushContext` to release an active transient/session handle.
pub fn encode_tpm2_flush_context(handle: u32, out: &mut [u8]) -> Option<usize> {
    const CMD_LEN: usize = 14;
    if out.len() < CMD_LEN {
        return None;
    }
    out[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
    out[2..6].copy_from_slice(&(CMD_LEN as u32).to_be_bytes());
    out[6..10].copy_from_slice(&TPM2_CC_FLUSH_CONTEXT.to_be_bytes());
    out[10..14].copy_from_slice(&handle.to_be_bytes());
    Some(CMD_LEN)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn build_synthetic_moss_elf(entry64: u64) -> Vec<u8> {
        let mut elf = vec![0u8; 0x3000];
        // ELF64 header
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // Note payload at 0x1000: Xen note (20B) + Moss note (28B)
        let note_off = 0x1000usize;
        // Xen note
        elf[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
        elf[note_off + 4..note_off + 8].copy_from_slice(&4u32.to_le_bytes());
        elf[note_off + 8..note_off + 12].copy_from_slice(&18u32.to_le_bytes());
        elf[note_off + 12..note_off + 16].copy_from_slice(b"Xen\0");
        elf[note_off + 16..note_off + 20].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        // Moss note
        let moss_off = note_off + 20;
        elf[moss_off..moss_off + 4].copy_from_slice(&5u32.to_le_bytes());
        elf[moss_off + 4..moss_off + 8].copy_from_slice(&8u32.to_le_bytes());
        elf[moss_off + 8..moss_off + 12].copy_from_slice(&MOSS_ELFNOTE_ENTRY64.to_le_bytes());
        elf[moss_off + 12..moss_off + 17].copy_from_slice(b"Moss\0");
        elf[moss_off + 20..moss_off + 28].copy_from_slice(&entry64.to_le_bytes());

        // PHDR 0: PT_LOAD higher-half text+bss
        let ph0 = 64usize;
        elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph0 + 8..ph0 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
        elf[ph0 + 16..ph0 + 24].copy_from_slice(&0xffff_ffff_8010_8000u64.to_le_bytes());
        elf[ph0 + 24..ph0 + 32].copy_from_slice(&0x0010_8000u64.to_le_bytes());
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x3000u64.to_le_bytes());

        // PHDR 1: PT_NOTE
        let ph1 = 64 + 56;
        elf[ph1..ph1 + 4].copy_from_slice(&PT_NOTE.to_le_bytes());
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&48u64.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&48u64.to_le_bytes());

        elf
    }

    #[test]
    fn parses_synthetic_moss_elf_and_note() {
        let elf = build_synthetic_moss_elf(0xffff_ffff_8010_84e0);
        let parsed = parse_moss_elf(&elf).expect("synthetic Moss ELF should parse");
        assert_eq!(parsed.entry64_vma, 0xffff_ffff_8010_84e0);
        assert_eq!(parsed.segment_count, 1);
        assert_eq!(parsed.min_paddr, 0x0010_8000);
        assert_eq!(parsed.max_paddr, 0x0010_b000);
        assert_eq!(parsed.load_segments()[0].file_size, 0x1000);
        assert_eq!(parsed.load_segments()[0].mem_size, 0x3000);
    }

    #[test]
    fn rejects_low_entry64_or_corrupt_elf() {
        assert_eq!(parse_moss_elf(&[]), Err(ElfError::Truncated));
        let mut bad = build_synthetic_moss_elf(0xffff_ffff_8010_84e0);
        bad[0] = 0;
        assert_eq!(parse_moss_elf(&bad), Err(ElfError::BadMagic));

        let low = build_synthetic_moss_elf(0x0010_0000);
        assert_eq!(parse_moss_elf(&low), Err(ElfError::UnsupportedFormat));
    }

    #[test]
    fn decodes_utf16le_load_options() {
        let text = "  console=ttyS0 root=/dev/vda \0ignored";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut out = [0u8; 64];
        let n = decode_utf16le_cmdline(&utf16, &mut out);
        assert_eq!(&out[..n], b"console=ttyS0 root=/dev/vda");
        assert_eq!(out[n], 0);
    }

    #[test]
    fn coalesces_out_of_order_uefi_memory_map() {
        let descs = [
            MemoryDescriptor {
                ty: EFI_BOOT_SERVICES_DATA,
                pad: 0,
                physical_start: 0x0020_0000,
                virtual_start: 0,
                number_of_pages: 512,
                attribute: 0,
            },
            MemoryDescriptor {
                ty: EFI_CONVENTIONAL_MEMORY,
                pad: 0,
                physical_start: 0x0010_0000,
                virtual_start: 0,
                number_of_pages: 256,
                attribute: 0,
            },
            MemoryDescriptor {
                ty: uefi_abi::EFI_ACPI_RECLAIM_MEMORY,
                pad: 0,
                physical_start: 0x0040_0000,
                virtual_start: 0,
                number_of_pages: 16,
                attribute: 0,
            },
            MemoryDescriptor {
                ty: EFI_LOADER_CODE,
                pad: 0,
                physical_start: 0x0041_0000,
                virtual_start: 0,
                number_of_pages: 32,
                attribute: 0,
            },
        ];

        // Simulate OVMF 48-byte stride (40-byte struct + 8 bytes padding).
        let stride = 48usize;
        let mut raw = vec![0u8; descs.len() * stride];
        for (i, d) in descs.iter().enumerate() {
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (d as *const MemoryDescriptor) as *const u8,
                    size_of::<MemoryDescriptor>(),
                )
            };
            raw[i * stride..i * stride + bytes.len()].copy_from_slice(bytes);
        }

        let mut out = [HvmMemmapEntry::default(); 16];
        let count = build_coalesced_memmap(&raw, stride, &mut out);
        assert_eq!(count, 3);
        // 0x10_0000 (1 MiB) + 0x20_0000 (2 MiB) coalesced into 3 MiB usable RAM
        assert_eq!(out[0].addr, 0x0010_0000);
        assert_eq!(out[0].size, 0x0030_0000);
        assert_eq!(out[0].entry_type, HVM_MEMMAP_TYPE_RAM);
        // ACPI reclaim preserved separately
        assert_eq!(out[1].addr, 0x0040_0000);
        assert_eq!(out[1].size, 0x0001_0000);
        assert_eq!(out[1].entry_type, HVM_MEMMAP_TYPE_ACPI);
        // Loader code after ACPI becomes usable RAM
        assert_eq!(out[2].addr, 0x0041_0000);
        assert_eq!(out[2].size, 0x0002_0000);
        assert_eq!(out[2].entry_type, HVM_MEMMAP_TYPE_RAM);
    }

    #[test]
    fn parses_tpm_cmdline_and_rejects_secrets() {
        assert_eq!(parse_tpm_cmdline("console=ttyS0 --rootfs=zfs"), Ok(None));
        assert_eq!(
            parse_tpm_cmdline(
                "--rootfs=zfs --zfs-root-dataset=rpool/root --zfs-tpm-handle=0x81000001 --zfs-tpm-pcrs=5,7,11,12"
            ),
            Ok(Some(BootTpmConfig {
                handle: 0x8100_0001,
                pcr_mask: Some((1 << 5) | (1 << 7) | (1 << 11) | (1 << 12)),
            }))
        );
        assert_eq!(
            parse_tpm_cmdline("--zfs-tpm-handle 0x81000002"),
            Ok(Some(BootTpmConfig {
                handle: 0x8100_0002,
                pcr_mask: None,
            }))
        );
        assert_eq!(
            parse_tpm_cmdline("--zfs-key=deadbeef --zfs-tpm-handle=0x81000001"),
            Err(TpmCmdlineError::KeyMaterialInCmdline)
        );
        assert_eq!(
            parse_tpm_cmdline("--zfs-tpm-handle=0x01000001"),
            Err(TpmCmdlineError::InvalidTpmHandle)
        );
        assert_eq!(
            parse_tpm_cmdline("--zfs-tpm-handle=0x81000001 --zfs-tpm-pcrs=24"),
            Err(TpmCmdlineError::InvalidPcrSpec)
        );
    }

    #[test]
    fn encodes_and_decodes_tpm2_unseal_commands() {
        let mut cmd = [0u8; 64];
        let nonce = [0x42u8; 32];
        assert_eq!(encode_tpm2_start_policy_session(&nonce, &mut cmd), Some(59));
        assert_eq!(read_be_u16(&cmd, 0), Some(TPM2_ST_NO_SESSIONS));
        assert_eq!(read_be_u32(&cmd, 6), Some(TPM2_CC_START_AUTH_SESSION));

        let mut sess_resp = [0u8; 16];
        sess_resp[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        sess_resp[2..6].copy_from_slice(&16u32.to_be_bytes());
        sess_resp[6..10].copy_from_slice(&0u32.to_be_bytes());
        sess_resp[10..14].copy_from_slice(&0x0300_0001u32.to_be_bytes());
        assert_eq!(
            decode_tpm2_start_policy_session(&sess_resp),
            Ok(0x0300_0001)
        );

        assert_eq!(
            encode_tpm2_policy_pcr(0x0300_0001, 1 << 7, &mut cmd),
            Some(26)
        );
        assert_eq!(cmd[23..26], [0x80, 0x00, 0x00]);

        assert_eq!(
            encode_tpm2_unseal(0x8100_0001, TPM2_RS_PW, &mut cmd),
            Some(27)
        );
        assert_eq!(read_be_u16(&cmd, 0), Some(TPM2_ST_SESSIONS));
        assert_eq!(read_be_u32(&cmd, 6), Some(TPM2_CC_UNSEAL));
        assert_eq!(read_be_u32(&cmd, 10), Some(0x8100_0001));

        assert_eq!(encode_tpm2_flush_context(0x0300_0001, &mut cmd), Some(14));

        // Valid 32-byte TPM2_Unseal response with TPM_ST_SESSIONS header.
        let mut resp = [0u8; 64];
        let total = 14 + 2 + 32 + 5;
        resp[0..2].copy_from_slice(&TPM2_ST_SESSIONS.to_be_bytes());
        resp[2..6].copy_from_slice(&(total as u32).to_be_bytes());
        resp[6..10].copy_from_slice(&0u32.to_be_bytes());
        resp[10..14].copy_from_slice(&34u32.to_be_bytes()); // parameterSize
        resp[14..16].copy_from_slice(&32u16.to_be_bytes()); // outData.size
        resp[16..48].fill(0x9A);
        let mut key = [0u8; BOOT_KEY_RAW_LEN];
        assert_eq!(decode_tpm2_unseal(&resp[..total], &mut key), Ok(()));
        assert_eq!(key, [0x9A; BOOT_KEY_RAW_LEN]);

        // Reject wrong secret length and non-zero TPM RC.
        resp[14..16].copy_from_slice(&16u16.to_be_bytes());
        assert!(decode_tpm2_unseal(&resp[..total], &mut key).is_err());

        resp[6..10].copy_from_slice(&0x0000_099Du32.to_be_bytes());
        assert_eq!(
            decode_tpm2_unseal(&resp[..total], &mut key),
            Err(0x0000_099D)
        );
    }
}
