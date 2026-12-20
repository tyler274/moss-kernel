//! Pure-safe GSP-RM Ada (`AD102`) boot sequencer, WPR2 layout validator,
//! `LIBOS` boot-args builder, firmware ELF/signature staging state machine,
//! and `GSP_INIT_DONE` / `GSP_POST_NOCAT_RECORD` RPC event decoding.
//!
//! Zero `unsafe`, zero heap allocation (`no_std`), and zero `kani::assume`
//! formal verification harnesses. Nothing here touches hardware MMIO or
//! authenticates/executes firmware.
//!
//! Layout constants follow the MIT-licensed `NVIDIA/open-gpu-kernel-modules`
//! headers (`nv_vgpu_msg_events`, `LibosMemoryRegionInitArgument`, and
//! `NV_PFB_PRI_MMU_WPR2_ADDR_{LO,HI}`) and Nouveau `gsp/{ad102,r535}.c`.

use core::ops::Range;

use crate::nvidia::{
    GspEventCode, LibosMemRegionKind, LibosMemRegionLoc, LibosMemoryRegion, Wpr2Bounds,
};

/// Ada `WPR2` lower-bound alignment (`128 KiB`).
pub const WPR2_START_ALIGN: u64 = 128 * 1024;
/// Ada `WPR2` upper-bound mask (`4 KiB` inclusive page end).
pub const WPR2_END_PAGE_MASK: u64 = 0xFFF;
/// `WPR2` firmware image placement alignment (`64 KiB`).
pub const WPR2_IMAGE_ALIGN: u64 = 64 * 1024;
/// Maximum physical VRAM address representable in `WPR2_ADDR_{LO,HI}` (`40`-bit).
pub const WPR2_PA_LIMIT: u64 = 1u64 << 40;
/// `NV_OK` status code.
pub const NV_OK: u32 = 0;

/// Maximum number of `LIBOS` memory regions encoded in one boot-args page
/// (`4096 / 32 = 128`, bounded here to `8` standard boot regions).
pub const LIBOS_MAX_REGIONS: usize = 8;
/// Byte size of the serialized `LIBOS` region table buffer.
pub const LIBOS_ARGS_BYTES: usize = LIBOS_MAX_REGIONS * LibosMemoryRegion::ABI_SIZE;

/// Standard 8-byte ASCII tag for the GSP-RM command queue.
pub const LIBOS_ID_CMDQ: u64 = u64::from_le_bytes(*b"GSP_CMDQ");
/// Standard 8-byte ASCII tag for the GSP-RM status/message queue.
pub const LIBOS_ID_MSGQ: u64 = u64::from_le_bytes(*b"GSP_MSGQ");
/// Standard 8-byte ASCII tag for the LIBOS log buffer.
pub const LIBOS_ID_LOG: u64 = u64::from_le_bytes(*b"GSP_LOG\0");
/// Standard 8-byte ASCII tag for WPR2 metadata.
pub const LIBOS_ID_WPR2_META: u64 = u64::from_le_bytes(*b"WPR_META");

/// Minimum header size of a `GSP_POST_NOCAT_RECORD` event payload:
/// `version (u32) | record_type (u32) | timestamp_ns (u64) | detail_len (u32) | flags (u32)`.
pub const NOCAT_HEADER_SIZE: usize = 24;
/// `NV_VGPU_MSG_EVENT_GSP_INIT_DONE` (r535 / shared event ID).
pub const EVENT_GSP_INIT_DONE: u32 = 0x1001;
/// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER`.
pub const EVENT_GSP_RUN_CPU_SEQUENCER: u32 = 0x1002;
/// `NV_VGPU_MSG_EVENT_POST_NOCAT_RECORD`.
pub const EVENT_POST_NOCAT_RECORD: u32 = 0x1003;
/// `NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE` (legacy/canonical enum value).
pub const EVENT_GSP_LOCKDOWN_NOTICE: u32 = 0x1004;
/// `NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT` (legacy/canonical enum value).
pub const EVENT_UCODE_LIBOS_PRINT: u32 = 0x1005;
/// `NV_VGPU_MSG_EVENT_OS_ERROR_LOG` (r535).
pub const EVENT_OS_ERROR_LOG: u32 = 0x1006;
/// `NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT` (r535 wire ID).
pub const EVENT_UCODE_LIBOS_PRINT_R535: u32 = 0x100c;
/// `NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE` (r535 wire ID).
pub const EVENT_GSP_LOCKDOWN_NOTICE_R535: u32 = 0x101d;

/// Errors returned while validating `WPR2` layout and register encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wpr2ConfigError {
    /// `WPR2` is disabled or `start` is zero / misaligned to 128 KiB.
    InvalidStart,
    /// `WPR2` `end` exceeds the 40-bit address limit or is not page-end aligned.
    InvalidEnd,
    /// `WPR2` region is empty or inverted (`end <= start`).
    EmptyRegion,
    /// Firmware image, heap, or bootloader does not fit in VRAM / `WPR2`.
    InsufficientSpace,
    /// Arithmetic overflow computing region offsets.
    Overflow,
}

/// Validated top-down `WPR2` VRAM layout for Ada (`AD102`) GSP-RM boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wpr2Layout {
    /// Outer `WPR2` bounds (128 KiB-aligned `start`, inclusive 4 KiB-end `end`).
    pub bounds: Wpr2Bounds,
    /// Start address of the `WPR2` firmware heap (128 KiB-aligned).
    pub heap_addr: u64,
    /// Heap size in bytes.
    pub heap_size: u64,
    /// 64 KiB-aligned VRAM address where `.fwimage` is staged.
    pub image_addr: u64,
    /// Firmware image length in bytes.
    pub image_size: u64,
    /// Start address (exclusive ceiling for `.fwimage`) of the bootloader slot.
    pub boot_addr: u64,
    /// Bootloader slot length in bytes.
    pub boot_size: u64,
}

/// Validates an Ada `WPR2` range (`start` non-zero & 128 KiB aligned, `end`
/// `< 1 << 40`, `end & 0xfff == 0xfff`, `end > start`).
pub const fn validate_wpr2_bounds(wpr: Wpr2Bounds) -> Result<(), Wpr2ConfigError> {
    if wpr.start == 0 || (wpr.start & (WPR2_START_ALIGN - 1)) != 0 {
        return Err(Wpr2ConfigError::InvalidStart);
    }
    if wpr.end >= WPR2_PA_LIMIT || (wpr.end & WPR2_END_PAGE_MASK) != WPR2_END_PAGE_MASK {
        return Err(Wpr2ConfigError::InvalidEnd);
    }
    if wpr.end <= wpr.start {
        return Err(Wpr2ConfigError::EmptyRegion);
    }
    Ok(())
}

/// Encodes validated [`Wpr2Bounds`] into `(NV_PFB_PRI_MMU_WPR2_ADDR_LO, HI)`
/// register values (`PA[39:12]` in bits `[31:4]`, low flag bits cleared).
///
/// Round-trips cleanly with [`Wpr2Bounds::from_regs`].
pub const fn encode_wpr2_regs(wpr: Wpr2Bounds) -> Option<(u32, u32)> {
    if wpr.start == 0
        || (wpr.start & 0xFFF) != 0
        || wpr.end >= WPR2_PA_LIMIT
        || (wpr.end & 0xFFF) != 0xFFF
        || wpr.end <= wpr.start
    {
        return None;
    }
    let lo_pfn = wpr.start >> 12;
    let hi_pfn = wpr.end >> 12;
    let lo_reg = (lo_pfn << 4) as u32;
    let hi_reg = (hi_pfn << 4) as u32;
    if lo_reg == 0 || hi_pfn <= lo_pfn {
        return None;
    }
    Some((lo_reg, hi_reg))
}

/// Validates that an `image_len`-byte firmware image fits below `boot_addr`
/// inside an Ada `WPR2` region at a 64 KiB-aligned VRAM address.
///
/// Returns the aligned `image_addr` on success.
pub const fn validate_wpr2_slot(
    wpr: Wpr2Bounds,
    boot_addr: u64,
    image_len: u64,
) -> Result<u64, Wpr2ConfigError> {
    if let Err(e) = validate_wpr2_bounds(wpr) {
        return Err(e);
    }
    if image_len == 0 || boot_addr > wpr.end {
        return Err(Wpr2ConfigError::InsufficientSpace);
    }
    let raw = match boot_addr.checked_sub(image_len) {
        Some(v) => v,
        None => return Err(Wpr2ConfigError::InsufficientSpace),
    };
    let image_addr = raw & !(WPR2_IMAGE_ALIGN - 1);
    if image_addr < wpr.start {
        return Err(Wpr2ConfigError::InsufficientSpace);
    }
    Ok(image_addr)
}

/// Computes a validated top-down Ada `WPR2` layout inside `vram_size` bytes
/// reserving `boot_size`, `image_size`, and `heap_size` (with `boot` at the
/// top of VRAM below `WPR2_PA_LIMIT`, `.fwimage` aligned down to 64 KiB, and
/// `heap` aligned down to 128 KiB).
pub const fn plan_wpr2_layout(
    vram_size: u64,
    heap_size: u64,
    image_size: u64,
    boot_size: u64,
) -> Result<Wpr2Layout, Wpr2ConfigError> {
    if vram_size == 0 || heap_size == 0 || image_size == 0 || boot_size == 0 {
        return Err(Wpr2ConfigError::InsufficientSpace);
    }
    let ceiling = if vram_size > WPR2_PA_LIMIT {
        WPR2_PA_LIMIT
    } else {
        vram_size
    };
    // Round exclusive ceiling down to a 4 KiB page boundary so `wpr_end` is inclusive page-end.
    let top_excl = ceiling & !WPR2_END_PAGE_MASK;
    if top_excl < WPR2_START_ALIGN * 2 {
        return Err(Wpr2ConfigError::InsufficientSpace);
    }
    let wpr_end = top_excl - 1;

    let boot_raw = match top_excl.checked_sub(boot_size) {
        Some(v) => v,
        None => return Err(Wpr2ConfigError::InsufficientSpace),
    };
    let boot_addr = boot_raw & !WPR2_END_PAGE_MASK;

    let img_raw = match boot_addr.checked_sub(image_size) {
        Some(v) => v,
        None => return Err(Wpr2ConfigError::InsufficientSpace),
    };
    let image_addr = img_raw & !(WPR2_IMAGE_ALIGN - 1);

    let heap_raw = match image_addr.checked_sub(heap_size) {
        Some(v) => v,
        None => return Err(Wpr2ConfigError::InsufficientSpace),
    };
    let heap_addr = heap_raw & !(WPR2_START_ALIGN - 1);
    let bounds = Wpr2Bounds {
        start: heap_addr,
        end: wpr_end,
    };
    if let Err(e) = validate_wpr2_bounds(bounds) {
        return Err(e);
    }
    Ok(Wpr2Layout {
        bounds,
        heap_addr,
        heap_size,
        image_addr,
        image_size,
        boot_addr,
        boot_size,
    })
}

/// Errors returned by [`LibosBootArgs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibosArgsError {
    /// Region table is full ([`LIBOS_MAX_REGIONS`]).
    Full,
    /// Region has zero size, misaligned address/size, or overflowing range.
    InvalidRegion,
    /// Region overlaps an existing region in the same aperture (`loc`).
    OverlapsExisting,
    /// Output buffer is too small for the encoded table.
    BufferTooSmall,
    /// `id8` tag is zero.
    EmptyTag,
}

/// Pure-safe validated table of `LibosMemoryRegionInitArgument` descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibosBootArgs {
    regions: [Option<LibosMemoryRegion>; LIBOS_MAX_REGIONS],
    count: usize,
}

impl Default for LibosBootArgs {
    fn default() -> Self {
        Self::new()
    }
}

impl LibosBootArgs {
    /// Creates an empty `LIBOS` boot-args table.
    pub const fn new() -> Self {
        Self {
            regions: [None; LIBOS_MAX_REGIONS],
            count: 0,
        }
    }

    /// Number of validated regions currently registered.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no regions have been added.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the registered region at `index`, if present.
    pub const fn get(&self, index: usize) -> Option<LibosMemoryRegion> {
        if index < self.count {
            self.regions[index]
        } else {
            None
        }
    }

    /// Validates and appends a [`LibosMemoryRegion`], rejecting zero tags,
    /// unaligned/zero/overflowing ranges, and overlap with any existing region
    /// sharing the same aperture (`loc`).
    pub const fn push(&mut self, region: LibosMemoryRegion) -> Result<(), LibosArgsError> {
        if self.count >= LIBOS_MAX_REGIONS {
            return Err(LibosArgsError::Full);
        }
        if region.id8 == 0 {
            return Err(LibosArgsError::EmptyTag);
        }
        if region.size == 0 || (region.pa & 0xFFF) != 0 || (region.size & 0xFFF) != 0 {
            return Err(LibosArgsError::InvalidRegion);
        }
        let Some(end) = region.pa.checked_add(region.size) else {
            return Err(LibosArgsError::InvalidRegion);
        };
        if region.kind > LibosMemRegionKind::NonContiguous as u8
            || region.loc > LibosMemRegionLoc::Coherent as u8
        {
            return Err(LibosArgsError::InvalidRegion);
        }
        let mut i = 0;
        while i < self.count {
            if let Some(existing) = self.regions[i]
                && existing.loc == region.loc
            {
                let ex_end = existing.pa + existing.size;
                if region.pa < ex_end && existing.pa < end {
                    return Err(LibosArgsError::OverlapsExisting);
                }
            }
            i += 1;
        }
        self.regions[self.count] = Some(region);
        self.count += 1;
        Ok(())
    }

    /// Convenience helper appending a contiguous page-aligned `SYSMEM` region.
    pub const fn push_sysmem(
        &mut self,
        id8: u64,
        pa: u64,
        size: u64,
    ) -> Result<(), LibosArgsError> {
        let Some(r) = LibosMemoryRegion::sysmem_contiguous(id8, pa, size) else {
            return Err(LibosArgsError::InvalidRegion);
        };
        self.push(r)
    }

    /// Convenience helper appending a contiguous page-aligned `FB` (VRAM) region.
    pub const fn push_fb(&mut self, id8: u64, pa: u64, size: u64) -> Result<(), LibosArgsError> {
        if size == 0 || (pa & 0xFFF) != 0 || (size & 0xFFF) != 0 {
            return Err(LibosArgsError::InvalidRegion);
        }
        self.push(LibosMemoryRegion {
            id8,
            pa,
            size,
            kind: LibosMemRegionKind::Contiguous as u8,
            loc: LibosMemRegionLoc::Fb as u8,
            _pad: [0; 6],
        })
    }

    /// Serializes all registered regions into `out` in the exact 32-byte
    /// `LibosMemoryRegionInitArgument` ABI wire format, returning bytes written.
    pub fn encode_table(&self, out: &mut [u8]) -> Result<usize, LibosArgsError> {
        let needed = self
            .count
            .checked_mul(LibosMemoryRegion::ABI_SIZE)
            .ok_or(LibosArgsError::BufferTooSmall)?;
        if out.len() < needed {
            return Err(LibosArgsError::BufferTooSmall);
        }
        out[..needed].fill(0);
        let mut i = 0;
        while i < self.count {
            if let Some(r) = self.regions[i] {
                let off = i * LibosMemoryRegion::ABI_SIZE;
                out[off..off + 8].copy_from_slice(&r.id8.to_le_bytes());
                out[off + 8..off + 16].copy_from_slice(&r.pa.to_le_bytes());
                out[off + 16..off + 24].copy_from_slice(&r.size.to_le_bytes());
                out[off + 24] = r.kind;
                out[off + 25] = r.loc;
            }
            i += 1;
        }
        Ok(needed)
    }
}

/// Errors returned when decoding GSP-RM boot events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspEventError {
    /// `GSP_INIT_DONE` carried a non-`NV_OK` status code.
    InitFailed {
        /// Raw `NV_STATUS` value.
        status: u32,
    },
    /// `GSP_POST_NOCAT_RECORD` header or detail slice was truncated/invalid.
    MalformedNocat,
}

/// Decoded `NV_VGPU_MSG_EVENT_POST_NOCAT_RECORD` diagnostic event payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NocatRecord<'a> {
    /// Record format version.
    pub version: u32,
    /// Diagnostic record type identifier.
    pub record_type: u32,
    /// Monotonic GPU-side timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Flags word.
    pub flags: u32,
    /// Raw diagnostic detail bytes borrowed from the RPC payload.
    pub detail: &'a [u8],
}

/// Decodes a `GSP_POST_NOCAT_RECORD` payload with strict bounds checks.
pub fn decode_nocat_record(payload: &[u8]) -> Result<NocatRecord<'_>, GspEventError> {
    if payload.len() < NOCAT_HEADER_SIZE {
        return Err(GspEventError::MalformedNocat);
    }
    let version = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let record_type = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let timestamp_ns = u64::from_le_bytes([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ]);
    let detail_len =
        u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]) as usize;
    let flags = u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]);
    let end = NOCAT_HEADER_SIZE
        .checked_add(detail_len)
        .ok_or(GspEventError::MalformedNocat)?;
    if end > payload.len() {
        return Err(GspEventError::MalformedNocat);
    }
    Ok(NocatRecord {
        version,
        record_type,
        timestamp_ns,
        flags,
        detail: &payload[NOCAT_HEADER_SIZE..end],
    })
}

/// Structured view of an inbound GSP-RM asynchronous boot event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspBootEvent<'a> {
    /// `NV_VGPU_MSG_EVENT_GSP_INIT_DONE` with `NV_OK`.
    InitDone {
        /// Optional status/init payload bytes.
        payload: &'a [u8],
    },
    /// `NV_VGPU_MSG_EVENT_POST_NOCAT_RECORD` diagnostic record.
    PostNocatRecord(NocatRecord<'a>),
    /// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER` payload.
    RunCpuSequencer {
        /// Sequencer command bytes.
        payload: &'a [u8],
    },
    /// `NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE` payload.
    LockdownNotice {
        /// Notice bytes.
        payload: &'a [u8],
    },
    /// `NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT` log line.
    LibosPrint {
        /// Raw log bytes.
        payload: &'a [u8],
    },
    /// `NV_VGPU_MSG_EVENT_OS_ERROR_LOG` diagnostic bytes.
    OsErrorLog {
        /// Raw log bytes.
        payload: &'a [u8],
    },
    /// Any other RPC event code.
    Other {
        /// Raw RPC function/event ID.
        function: u32,
        /// `rpc_result` field.
        result: u32,
        /// Raw payload bytes.
        payload: &'a [u8],
    },
}

/// Decodes an RPC boot event from raw header fields and payload slice.
///
/// Rejects `GSP_INIT_DONE` carrying a non-`NV_OK` status and malformed
/// `POST_NOCAT_RECORD` payloads.
pub fn decode_rpc_event_raw(
    function: u32,
    rpc_result: u32,
    payload: &[u8],
) -> Result<GspBootEvent<'_>, GspEventError> {
    match GspEventCode::from_raw(function) {
        GspEventCode::GspInitDone => {
            if rpc_result != NV_OK {
                return Err(GspEventError::InitFailed { status: rpc_result });
            }
            Ok(GspBootEvent::InitDone { payload })
        }
        GspEventCode::PostNocatRecord => {
            decode_nocat_record(payload).map(GspBootEvent::PostNocatRecord)
        }
        GspEventCode::GspRunCpuSequencer => Ok(GspBootEvent::RunCpuSequencer { payload }),
        GspEventCode::GspLockdownNotice => Ok(GspBootEvent::LockdownNotice { payload }),
        GspEventCode::UcodeLibosPrint => Ok(GspBootEvent::LibosPrint { payload }),
        _ => match function {
            EVENT_UCODE_LIBOS_PRINT_R535 => Ok(GspBootEvent::LibosPrint { payload }),
            EVENT_GSP_LOCKDOWN_NOTICE_R535 => Ok(GspBootEvent::LockdownNotice { payload }),
            EVENT_OS_ERROR_LOG => Ok(GspBootEvent::OsErrorLog { payload }),
            _ => Ok(GspBootEvent::Other {
                function,
                result: rpc_result,
                payload,
            }),
        },
    }
}

/// Errors returned by firmware ELF/signature parsing and staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageError {
    /// Invalid or truncated ELF64 header/section table.
    Elf,
    /// Missing, duplicate, malformed, or overlapping firmware section.
    Section,
    /// Invalid or insufficient `WPR2` bounds.
    Wpr,
}

/// Parsed, non-overlapping Ada (`AD102`) GSP firmware image slices borrowed
/// from one immutable ELF64 snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaFwImage<'a> {
    /// `.fwimage` section bytes.
    pub image: &'a [u8],
    /// `.fwsignature_ad10x` section bytes.
    pub signature: &'a [u8],
    /// Optional `.fwbootloader` section bytes when present.
    pub bootloader: Option<&'a [u8]>,
}

/// Validated Ada staging plan tying firmware slices to a 64 KiB-aligned VRAM slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaStage<'a> {
    /// `.fwimage` payload bytes.
    pub image: &'a [u8],
    /// `.fwsignature_ad10x` payload bytes.
    pub signature: &'a [u8],
    /// 64 KiB-aligned VRAM address inside `WPR2`.
    pub image_addr: u64,
}

fn elf_field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], StageError> {
    data.get(offset..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or(StageError::Elf)
}

fn elf_section_extent(header: &[u8], file_len: usize) -> Result<Range<usize>, StageError> {
    let start = u64::from_le_bytes(elf_field(header, 24)?);
    let len = u64::from_le_bytes(elf_field(header, 32)?);
    let end = start.checked_add(len).ok_or(StageError::Section)?;
    if start < 64 || len == 0 || end > file_len as u64 {
        return Err(StageError::Section);
    }
    Ok(start as usize..end as usize)
}

fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Parses an immutable Ada GSP firmware ELF64 blob, validating header fields,
/// section bounds, and pairwise non-overlap across the section table,
/// `shstrtab`, `.fwimage`, `.fwsignature_ad10x`, and optional `.fwbootloader`.
pub fn parse_ada_fw_elf(file: &[u8]) -> Result<AdaFwImage<'_>, StageError> {
    if !file.starts_with(b"\x7fELF\x02\x01\x01")
        || u32::from_le_bytes(elf_field(file, 20)?) != 1
        || u16::from_le_bytes(elf_field(file, 52)?) != 64
        || u16::from_le_bytes(elf_field(file, 58)?) != 64
    {
        return Err(StageError::Elf);
    }
    let offset =
        usize::try_from(u64::from_le_bytes(elf_field(file, 40)?)).map_err(|_| StageError::Elf)?;
    let count = usize::from(u16::from_le_bytes(elf_field(file, 60)?));
    let names_idx = usize::from(u16::from_le_bytes(elf_field(file, 62)?));
    if offset < 64 || count > 4096 || names_idx == 0 || names_idx >= count {
        return Err(StageError::Elf);
    }
    let table_bytes = count.checked_mul(64).ok_or(StageError::Elf)?;
    let table_end = offset.checked_add(table_bytes).ok_or(StageError::Elf)?;
    let table = offset..table_end;
    let (headers, remainder) = file
        .get(table.clone())
        .ok_or(StageError::Elf)?
        .as_chunks::<64>();
    if !remainder.is_empty() {
        return Err(StageError::Elf);
    }
    let names_hdr = &headers[names_idx];
    if u32::from_le_bytes(elf_field(names_hdr, 4)?) != 3 {
        return Err(StageError::Elf);
    }
    let names = elf_section_extent(names_hdr, file.len())?;
    let strings = &file[names.clone()];

    let mut image = None;
    let mut signature = None;
    let mut bootloader = None;
    for hdr in headers.iter().skip(1) {
        let index = u32::from_le_bytes(elf_field(hdr, 0)?) as usize;
        let name = strings.get(index..).ok_or(StageError::Section)?;
        let slot = if name.starts_with(b".fwimage\0") {
            &mut image
        } else if name.starts_with(b".fwsignature_ad10x\0") {
            &mut signature
        } else if name.starts_with(b".fwbootloader\0") {
            &mut bootloader
        } else {
            continue;
        };
        if slot.is_some() || u32::from_le_bytes(elf_field(hdr, 4)?) != 1 {
            return Err(StageError::Section);
        }
        *slot = Some(elf_section_extent(hdr, file.len())?);
    }

    let image = image.ok_or(StageError::Section)?;
    let signature = signature.ok_or(StageError::Section)?;

    let occupied: [Option<Range<usize>>; 5] = [
        Some(table),
        Some(names),
        Some(image.clone()),
        Some(signature.clone()),
        bootloader.clone(),
    ];
    for i in 0..occupied.len() {
        let Some(ref a) = occupied[i] else {
            continue;
        };
        for prev in occupied.iter().take(i).flatten() {
            if ranges_overlap(a, prev) {
                return Err(StageError::Section);
            }
        }
    }

    Ok(AdaFwImage {
        image: &file[image],
        signature: &file[signature],
        bootloader: bootloader.map(|r| &file[r]),
    })
}

/// Parses an Ada firmware ELF and validates its placement below `boot_addr`
/// inside `wpr`.
pub fn plan_ada_stage(
    file: &[u8],
    wpr: Wpr2Bounds,
    boot_addr: u64,
) -> Result<AdaStage<'_>, StageError> {
    let fw = parse_ada_fw_elf(file)?;
    let image_addr =
        validate_wpr2_slot(wpr, boot_addr, fw.image.len() as u64).map_err(|_| StageError::Wpr)?;
    Ok(AdaStage {
        image: fw.image,
        signature: fw.signature,
        image_addr,
    })
}

/// Monotonic lifecycle phase of the GSP-RM boot sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspBootPhase {
    /// No GPU attached or sequencer freshly reset.
    Dormant,
    /// `BAR0` (UC) and `BAR1` (WC) validated.
    BarsValidated,
    /// `SYSMEM` command and status DMA queues allocated and framed.
    QueuesAllocated,
    /// Ada firmware ELF64 and signature parsed cleanly.
    FirmwareParsed,
    /// `WPR2` VRAM slot validated and non-overlapping.
    Wpr2Validated,
    /// `LIBOS` boot-args table validated and encoded.
    LibosArgsReady,
    /// Firmware handoff issued; awaiting `GSP_INIT_DONE`.
    BootLaunched,
    /// `GSP_INIT_DONE` (`NV_OK`) received from GSP-RM.
    InitDone,
    /// Terminal failure state until [`GspBootSequencer::reset`] is called.
    Failed,
}

impl GspBootPhase {
    /// Short stable label for `/dev/nvidiactl` telemetry.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dormant => "dormant",
            Self::BarsValidated => "bars_validated",
            Self::QueuesAllocated => "queues_allocated",
            Self::FirmwareParsed => "fw_parsed",
            Self::Wpr2Validated => "wpr2_validated",
            Self::LibosArgsReady => "libos_ready",
            Self::BootLaunched => "launched",
            Self::InitDone => "init_done",
            Self::Failed => "failed",
        }
    }

    /// Legacy `gsp_boot=` token kept stable for pre-launch `/dev/nvidiactl` compatibility.
    pub const fn legacy_boot_token(self) -> &'static str {
        match self {
            Self::Dormant | Self::BarsValidated | Self::QueuesAllocated => "not_started",
            Self::FirmwareParsed | Self::Wpr2Validated | Self::LibosArgsReady => "staged",
            Self::BootLaunched => "launched",
            Self::InitDone => "init_done",
            Self::Failed => "failed",
        }
    }
}

/// Errors returned on illegal or failed sequencer transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSeqError {
    /// Transition attempted from an invalid predecessor phase.
    InvalidPhase {
        /// Current phase when rejected.
        current: GspBootPhase,
        /// Phase required to perform the transition.
        expected: GspBootPhase,
    },
    /// Firmware ELF/signature validation failed.
    Stage(StageError),
    /// `WPR2` bounds/slot validation failed.
    Wpr2(Wpr2ConfigError),
    /// `LIBOS` boot args validation failed.
    Libos(LibosArgsError),
    /// `GSP_INIT_DONE` or `POST_NOCAT_RECORD` event failed decoding.
    Event(GspEventError),
}

/// Read-only snapshot of boot sequencer progress and telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSeqSnapshot {
    /// Current lifecycle phase.
    pub phase: GspBootPhase,
    /// Validated `WPR2` bounds, once staged.
    pub wpr2: Option<Wpr2Bounds>,
    /// Aligned VRAM firmware image address, once staged.
    pub image_addr: Option<u64>,
    /// Number of validated `LIBOS` regions registered.
    pub libos_region_count: usize,
    /// Number of `POST_NOCAT_RECORD` events observed (saturating).
    pub nocat_count: u32,
    /// Type ID of the most recent `POST_NOCAT_RECORD`, if any.
    pub last_nocat_type: u32,
    /// `GSP_INIT_DONE` status code once observed (`0` == `NV_OK`).
    pub init_status: Option<u32>,
}

/// Pure-safe monotonic GSP-RM boot sequencer state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspBootSequencer {
    phase: GspBootPhase,
    wpr2: Option<Wpr2Bounds>,
    image_addr: Option<u64>,
    image_len: u64,
    signature_len: u64,
    libos_region_count: usize,
    nocat_count: u32,
    last_nocat_type: u32,
    init_status: Option<u32>,
}

impl Default for GspBootSequencer {
    fn default() -> Self {
        Self::new()
    }
}

impl GspBootSequencer {
    /// Creates a fresh sequencer in [`GspBootPhase::Dormant`].
    pub const fn new() -> Self {
        Self {
            phase: GspBootPhase::Dormant,
            wpr2: None,
            image_addr: None,
            image_len: 0,
            signature_len: 0,
            libos_region_count: 0,
            nocat_count: 0,
            last_nocat_type: 0,
            init_status: None,
        }
    }

    /// Current lifecycle phase.
    pub const fn phase(&self) -> GspBootPhase {
        self.phase
    }

    /// Returns a compact telemetry snapshot.
    pub const fn snapshot(&self) -> BootSeqSnapshot {
        BootSeqSnapshot {
            phase: self.phase,
            wpr2: self.wpr2,
            image_addr: self.image_addr,
            libos_region_count: self.libos_region_count,
            nocat_count: self.nocat_count,
            last_nocat_type: self.last_nocat_type,
            init_status: self.init_status,
        }
    }

    /// Resets the sequencer back to [`GspBootPhase::Dormant`], clearing telemetry.
    pub const fn reset(&mut self) {
        *self = Self::new();
    }

    /// Marks the sequencer as failed.
    pub const fn mark_failed(&mut self) {
        self.phase = GspBootPhase::Failed;
    }

    const fn expect(&self, expected: GspBootPhase) -> Result<(), BootSeqError> {
        if matches!(
            (self.phase, expected),
            (GspBootPhase::Dormant, GspBootPhase::Dormant)
                | (GspBootPhase::BarsValidated, GspBootPhase::BarsValidated)
                | (GspBootPhase::QueuesAllocated, GspBootPhase::QueuesAllocated)
                | (GspBootPhase::FirmwareParsed, GspBootPhase::FirmwareParsed)
                | (GspBootPhase::Wpr2Validated, GspBootPhase::Wpr2Validated)
                | (GspBootPhase::LibosArgsReady, GspBootPhase::LibosArgsReady)
                | (GspBootPhase::BootLaunched, GspBootPhase::BootLaunched)
                | (GspBootPhase::InitDone, GspBootPhase::InitDone)
                | (GspBootPhase::Failed, GspBootPhase::Failed)
        ) {
            Ok(())
        } else {
            Err(BootSeqError::InvalidPhase {
                current: self.phase,
                expected,
            })
        }
    }

    /// Advances `Dormant -> BarsValidated`.
    pub const fn mark_bars_validated(&mut self) -> Result<(), BootSeqError> {
        if let Err(e) = self.expect(GspBootPhase::Dormant) {
            return Err(e);
        }
        self.phase = GspBootPhase::BarsValidated;
        Ok(())
    }

    /// Advances `BarsValidated -> QueuesAllocated`.
    pub const fn mark_queues_allocated(&mut self) -> Result<(), BootSeqError> {
        if let Err(e) = self.expect(GspBootPhase::BarsValidated) {
            return Err(e);
        }
        self.phase = GspBootPhase::QueuesAllocated;
        Ok(())
    }

    /// Parses firmware ELF/signature bytes and advances `QueuesAllocated -> FirmwareParsed`.
    pub fn stage_firmware<'a>(&mut self, elf: &'a [u8]) -> Result<AdaFwImage<'a>, BootSeqError> {
        self.expect(GspBootPhase::QueuesAllocated)?;
        let fw = match parse_ada_fw_elf(elf) {
            Ok(fw) => fw,
            Err(e) => {
                self.phase = GspBootPhase::Failed;
                return Err(BootSeqError::Stage(e));
            }
        };
        self.image_len = fw.image.len() as u64;
        self.signature_len = fw.signature.len() as u64;
        self.phase = GspBootPhase::FirmwareParsed;
        Ok(fw)
    }

    /// Validates `WPR2` slot placement for the staged firmware image and
    /// advances `FirmwareParsed -> Wpr2Validated`.
    pub const fn validate_wpr2(
        &mut self,
        wpr: Wpr2Bounds,
        boot_addr: u64,
    ) -> Result<u64, BootSeqError> {
        if let Err(e) = self.expect(GspBootPhase::FirmwareParsed) {
            return Err(e);
        }
        match validate_wpr2_slot(wpr, boot_addr, self.image_len) {
            Ok(image_addr) => {
                self.wpr2 = Some(wpr);
                self.image_addr = Some(image_addr);
                self.phase = GspBootPhase::Wpr2Validated;
                Ok(image_addr)
            }
            Err(e) => {
                self.phase = GspBootPhase::Failed;
                Err(BootSeqError::Wpr2(e))
            }
        }
    }

    /// Validates a non-empty [`LibosBootArgs`] table and advances
    /// `Wpr2Validated -> LibosArgsReady`.
    pub const fn commit_libos_args(&mut self, args: &LibosBootArgs) -> Result<(), BootSeqError> {
        if let Err(e) = self.expect(GspBootPhase::Wpr2Validated) {
            return Err(e);
        }
        if args.is_empty() {
            self.phase = GspBootPhase::Failed;
            return Err(BootSeqError::Libos(LibosArgsError::InvalidRegion));
        }
        self.libos_region_count = args.len();
        self.phase = GspBootPhase::LibosArgsReady;
        Ok(())
    }

    /// Advances `LibosArgsReady -> BootLaunched`.
    pub const fn mark_boot_launched(&mut self) -> Result<(), BootSeqError> {
        if let Err(e) = self.expect(GspBootPhase::LibosArgsReady) {
            return Err(e);
        }
        self.phase = GspBootPhase::BootLaunched;
        Ok(())
    }

    /// Processes a decoded [`GspBootEvent`]:
    /// - `InitDone` transitions `BootLaunched -> InitDone` (`NV_OK`).
    /// - `PostNocatRecord` increments the saturating NOCAT telemetry counter.
    /// - Other events leave the phase unchanged.
    pub fn observe_event(&mut self, event: &GspBootEvent<'_>) -> Result<(), BootSeqError> {
        match event {
            GspBootEvent::InitDone { .. } => {
                self.expect(GspBootPhase::BootLaunched)?;
                self.init_status = Some(NV_OK);
                self.phase = GspBootPhase::InitDone;
                Ok(())
            }
            GspBootEvent::PostNocatRecord(rec) => {
                self.nocat_count = self.nocat_count.saturating_add(1);
                self.last_nocat_type = rec.record_type;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Decodes a raw RPC event and feeds it into [`Self::observe_event`].
    /// A failed `GSP_INIT_DONE` records `init_status` and latches `Failed`.
    pub fn observe_rpc_raw(
        &mut self,
        function: u32,
        rpc_result: u32,
        payload: &[u8],
    ) -> Result<(), BootSeqError> {
        match decode_rpc_event_raw(function, rpc_result, payload) {
            Ok(ev) => self.observe_event(&ev),
            Err(e @ GspEventError::InitFailed { status }) => {
                if matches!(self.phase, GspBootPhase::BootLaunched) {
                    self.init_status = Some(status);
                    self.phase = GspBootPhase::Failed;
                }
                Err(BootSeqError::Event(e))
            }
            Err(e) => Err(BootSeqError::Event(e)),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn wpr2_regs_roundtrip_zero_assume() {
        let lo: u32 = kani::any();
        let hi: u32 = kani::any();
        // `Wpr2Bounds::from_regs` checks `lo_reg != 0` rather than `lo_pfn != 0`,
        // so flag-only `lo_reg` values (`1..=15`) yield `start == 0`, which
        // `encode_wpr2_regs` intentionally rejects.
        if let Some(bounds) = Wpr2Bounds::from_regs(lo, hi) {
            if bounds.start == 0 {
                assert_eq!(encode_wpr2_regs(bounds), None);
            } else {
                assert!(bounds.start < bounds.end);
                assert!(bounds.end < WPR2_PA_LIMIT);
                assert!(bounds.size_bytes() >= 4096);
                let encoded = encode_wpr2_regs(bounds);
                assert!(encoded.is_some());
                let (lo2, hi2) = encoded.unwrap();
                let decoded = Wpr2Bounds::from_regs(lo2, hi2);
                assert_eq!(decoded, Some(bounds));
            }
        }
    }

    #[kani::proof]
    fn wpr2_slot_layout_disjoint_and_aligned() {
        let wpr = Wpr2Bounds {
            start: kani::any(),
            end: kani::any(),
        };
        let boot_addr: u64 = kani::any();
        let image_len: u64 = kani::any();
        if let Ok(image_addr) = validate_wpr2_slot(wpr, boot_addr, image_len) {
            assert!(wpr.start != 0);
            assert!((wpr.start & (WPR2_START_ALIGN - 1)) == 0);
            assert!(wpr.end < WPR2_PA_LIMIT);
            assert!((wpr.end & WPR2_END_PAGE_MASK) == WPR2_END_PAGE_MASK);
            assert!((image_addr & (WPR2_IMAGE_ALIGN - 1)) == 0);
            assert!(image_addr >= wpr.start);
            let img_end = image_addr.checked_add(image_len);
            assert!(img_end.is_some());
            assert!(img_end.unwrap() <= boot_addr);
            assert!(boot_addr <= wpr.end);
        }
    }

    #[kani::proof]
    fn libos_args_pairwise_disjoint_and_aligned() {
        let mut args = LibosBootArgs::new();
        let r0 = LibosMemoryRegion {
            id8: kani::any(),
            pa: kani::any(),
            size: kani::any(),
            kind: kani::any(),
            loc: kani::any(),
            _pad: [0; 6],
        };
        let r1 = LibosMemoryRegion {
            id8: kani::any(),
            pa: kani::any(),
            size: kani::any(),
            kind: kani::any(),
            loc: kani::any(),
            _pad: [0; 6],
        };
        if args.push(r0).is_ok() && args.push(r1).is_ok() {
            let e0 = r0.pa.checked_add(r0.size);
            let e1 = r1.pa.checked_add(r1.size);
            assert!(e0.is_some() && e1.is_some());
            assert!(r0.size > 0 && r1.size > 0);
            assert!((r0.pa & 0xFFF) == 0 && (r0.size & 0xFFF) == 0);
            assert!((r1.pa & 0xFFF) == 0 && (r1.size & 0xFFF) == 0);
            if r0.loc == r1.loc {
                assert!(!(r0.pa < e1.unwrap() && r1.pa < e0.unwrap()));
            }
            assert_eq!(args.len(), 2);
        }
    }

    #[kani::proof]
    fn nocat_record_decode_no_panic() {
        let buf: [u8; 32] = kani::any();
        let len: usize = (buf[0] as usize) % 33;
        if let Ok(rec) = decode_nocat_record(&buf[..len]) {
            assert!(NOCAT_HEADER_SIZE + rec.detail.len() <= len);
        }
    }

    #[kani::proof]
    fn boot_sequencer_gates_init_done_and_resets() {
        let mut seq = GspBootSequencer::new();
        let start_choice: u8 = kani::any();
        if (start_choice & 1) != 0 {
            let _ = seq.mark_bars_validated();
        }
        if (start_choice & 2) != 0 {
            let _ = seq.mark_queues_allocated();
        }
        // Without firmware/WPR2/LIBOS/launch, InitDone must always be rejected.
        let res = seq.observe_event(&GspBootEvent::InitDone { payload: &[] });
        assert!(res.is_err());
        assert_ne!(seq.phase(), GspBootPhase::InitDone);
        seq.reset();
        assert_eq!(seq.phase(), GspBootPhase::Dormant);
        assert_eq!(seq.snapshot().nocat_count, 0);
    }

    #[kani::proof]
    fn boot_event_decode_init_failed_preserves_status() {
        let status: u32 = kani::any();
        let res = decode_rpc_event_raw(EVENT_GSP_INIT_DONE, status, &[]);
        if status == NV_OK {
            assert!(matches!(res, Ok(GspBootEvent::InitDone { .. })));
        } else {
            assert_eq!(res, Err(GspEventError::InitFailed { status }));
        }
    }
}
