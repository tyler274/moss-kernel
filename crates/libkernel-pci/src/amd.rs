//! Pure-safe AMD Granite Ridge Radeon 610M (`1002:13c0`) PCIe BAR layout,
//! UEFI GOP / `simpledrm` framebuffer validation, and dual-GPU DRM arbitration.
//!
//! No MMIO, DMA, or vendor firmware blobs live in this module. Runtime PCIe
//! probing and framebuffer bring-up layer on top of these `#![no_std]`,
//! `#![forbid(unsafe_code)]`, Kani-verified contracts.

use crate::nvidia::NVIDIA_VENDOR_ID;
use crate::{PciBar, PciBdf};

/// AMD PCI vendor ID (`0x1002`).
pub const AMD_VENDOR_ID: u16 = 0x1002;
/// AMD Granite Ridge Radeon 610M integrated GPU PCI device ID (`0x13C0`).
pub const AMD_GRANITE_RIDGE_IGPU_DEVICE_ID: u16 = 0x13C0;
/// Companion AMD Granite Ridge HDMI/DP HD Audio function PCI device ID (`0x1640`).
pub const AMD_GRANITE_RIDGE_HDA_DEVICE_ID: u16 = 0x1640;

/// NVIDIA GeForce RTX 4090 (`AD102`) discrete GPU PCI device ID (`0x2684`).
pub const NVIDIA_RTX_4090_DEVICE_ID: u16 = 0x2684;

/// PCI base class code for Display Controller (`0x03`).
pub const PCI_CLASS_DISPLAY: u8 = 0x03;
/// PCI subclass code for VGA-compatible controller (`0x00`).
pub const PCI_SUBCLASS_VGA: u8 = 0x00;
/// PCI subclass code for other Display controller (`0x80`).
pub const PCI_SUBCLASS_DISPLAY_OTHER: u8 = 0x80;
/// PCI base class code for Multimedia controller (`0x04`).
pub const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
/// PCI subclass code for High Definition Audio (`0x03`).
pub const PCI_SUBCLASS_HDA: u8 = 0x03;

/// Minimum expected `BAR0` VRAM/framebuffer aperture size (`2 MiB`).
pub const AMD_IGPU_BAR0_MIN_SIZE: u64 = 2 * 1024 * 1024;
/// Minimum expected `BAR2` doorbell aperture size (`2 MiB`).
pub const AMD_IGPU_BAR2_MIN_SIZE: u64 = 2 * 1024 * 1024;
/// Minimum expected `BAR5` MMIO register aperture size (`256 KiB`).
pub const AMD_IGPU_BAR5_MIN_SIZE: u64 = 256 * 1024;

/// Maximum accepted UEFI GOP / `simpledrm` width or height in pixels.
pub const MAX_FRAMEBUFFER_DIM: u32 = 16_384;

/// AMD GPU family classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdGpuFamily {
    /// Granite Ridge / Raphael-family RDNA2 integrated GPU (`0x13C0`).
    GraniteRidge,
    /// Unrecognized AMD GPU device ID.
    Unknown(u16),
}

/// Static identification metadata for a recognized AMD display function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdGpuDeviceInfo {
    /// PCI device ID.
    pub device_id: u16,
    /// GPU family classification.
    pub family: AmdGpuFamily,
    /// Human-readable device name.
    pub name: &'static str,
    /// Expected companion HDMI/DP HD Audio device ID, if any.
    pub companion_hda_device_id: Option<u16>,
}

/// Result of matching a `(vendor_id, device_id)` pair against known AMD
/// Granite Ridge display/audio functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdPciMatch {
    /// Display controller function (`1002:13c0`).
    Display(AmdGpuDeviceInfo),
    /// Companion HDMI/DP HD Audio function (`1002:1640`).
    CompanionAudio,
}

/// Returns `true` when `(vendor_id, device_id)` is the AMD Granite Ridge
/// Radeon 610M iGPU (`1002:13c0`).
#[inline]
#[must_use]
pub const fn is_granite_ridge_igpu(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == AMD_VENDOR_ID && device_id == AMD_GRANITE_RIDGE_IGPU_DEVICE_ID
}

/// Returns `true` when `(vendor_id, device_id)` is the companion AMD Granite
/// Ridge HDMI/DP HD Audio function (`1002:1640`).
#[inline]
#[must_use]
pub const fn is_granite_ridge_hda(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == AMD_VENDOR_ID && device_id == AMD_GRANITE_RIDGE_HDA_DEVICE_ID
}

/// Looks up known AMD Granite Ridge display and companion audio IDs.
#[inline]
#[must_use]
pub const fn lookup_amd_pci_device(vendor_id: u16, device_id: u16) -> Option<AmdPciMatch> {
    if vendor_id != AMD_VENDOR_ID {
        return None;
    }
    match device_id {
        AMD_GRANITE_RIDGE_IGPU_DEVICE_ID => Some(AmdPciMatch::Display(AmdGpuDeviceInfo {
            device_id: AMD_GRANITE_RIDGE_IGPU_DEVICE_ID,
            family: AmdGpuFamily::GraniteRidge,
            name: "Radeon 610M (Granite Ridge)",
            companion_hda_device_id: Some(AMD_GRANITE_RIDGE_HDA_DEVICE_ID),
        })),
        AMD_GRANITE_RIDGE_HDA_DEVICE_ID => Some(AmdPciMatch::CompanionAudio),
        _ => None,
    }
}

/// Returns `true` when `hda_bdf` is the companion HD Audio function (`fn 1`) of
/// the display controller at `igpu_bdf` (`fn 0`) on the same segment/bus/device.
#[inline]
#[must_use]
pub const fn is_companion_hda(igpu_bdf: PciBdf, hda_bdf: PciBdf) -> bool {
    igpu_bdf.segment == hda_bdf.segment
        && igpu_bdf.bus == hda_bdf.bus
        && igpu_bdf.device == hda_bdf.device
        && igpu_bdf.function == 0
        && hda_bdf.function == 1
}

/// Architectural role assigned to an AMD GPU PCI Base Address Register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdBarRole {
    /// `BAR0`: VRAM / integrated graphics framebuffer aperture (64-bit prefetchable).
    VramAperture,
    /// `BAR2`: Doorbell register aperture (64-bit prefetchable).
    Doorbell,
    /// `BAR5`: MMIO register aperture (32-bit non-prefetchable).
    MmioRegs,
    /// Legacy port I/O aperture (typically `BAR4`).
    IoLegacy,
    /// Unassigned or unused BAR slot.
    Unused,
}

/// Classifies a decoded PCI BAR slot for an AMD Granite Ridge iGPU.
#[inline]
#[must_use]
pub const fn classify_amd_bar(bar_index: u8, bar: PciBar) -> AmdBarRole {
    match (bar_index, bar) {
        (0, PciBar::Memory { .. }) => AmdBarRole::VramAperture,
        (2, PciBar::Memory { .. }) => AmdBarRole::Doorbell,
        (5, PciBar::Memory { .. }) => AmdBarRole::MmioRegs,
        (_, PciBar::Io { .. }) => AmdBarRole::IoLegacy,
        _ => AmdBarRole::Unused,
    }
}

/// Validated physical aperture for a single AMD GPU BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdBarAperture {
    /// Architectural role of this BAR.
    pub role: AmdBarRole,
    /// PCI BAR index (`0`, `2`, or `5`).
    pub bar_index: u8,
    /// Non-zero naturally aligned base physical address.
    pub base: u64,
    /// Non-zero power-of-two size in bytes.
    pub size: u64,
    /// `true` for 64-bit memory BARs.
    pub is_64bit: bool,
    /// `true` for prefetchable apertures eligible for WC mapping.
    pub prefetchable: bool,
}

impl AmdBarAperture {
    /// Returns the exclusive end physical address (`base + size`), or `None` on overflow.
    #[inline]
    #[must_use]
    pub const fn end_phys(self) -> Option<u64> {
        self.base.checked_add(self.size)
    }

    /// Returns `true` if `self` and `other` overlap in physical address space.
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        let (Some(self_end), Some(other_end)) = (self.end_phys(), other.end_phys()) else {
            return true;
        };
        self.base < other_end && other.base < self_end
    }
}

/// Validated `BAR0` / `BAR2` / `BAR5` layout for an AMD Granite Ridge iGPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdGpuBarLayout {
    /// `BAR0` VRAM / framebuffer aperture (64-bit prefetchable).
    pub vram_bar0: AmdBarAperture,
    /// `BAR2` doorbell aperture (64-bit prefetchable).
    pub doorbell_bar2: AmdBarAperture,
    /// `BAR5` MMIO register aperture (32-bit non-prefetchable).
    pub mmio_bar5: AmdBarAperture,
}

/// Errors produced when validating AMD Granite Ridge BAR apertures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdBarError {
    /// Required BAR slot (`0`, `2`, or `5`) is missing.
    MissingBar(u8),
    /// BAR is port I/O instead of MMIO.
    WrongSpace(u8),
    /// BAR width or prefetchability flags do not match hardware requirements.
    UnexpectedAttributes(u8),
    /// BAR base is zero or not naturally aligned to its size.
    Misaligned(u8),
    /// BAR size is zero, not a power of two, or smaller than the hardware minimum.
    TooSmall(u8),
    /// BAR `[base, base + size)` overflows `u64` (or `u32` range for `BAR5`).
    Overflow(u8),
    /// Two validated BAR apertures overlap in physical address space.
    Overlapping,
}

const fn validate_mem_bar(
    bar_index: u8,
    role: AmdBarRole,
    bar: Option<PciBar>,
    min_size: u64,
    expect_64bit: bool,
    expect_prefetchable: bool,
) -> Result<AmdBarAperture, AmdBarError> {
    let Some(bar) = bar else {
        return Err(AmdBarError::MissingBar(bar_index));
    };
    let PciBar::Memory {
        base,
        size,
        is_64bit,
        prefetchable,
    } = bar
    else {
        return Err(AmdBarError::WrongSpace(bar_index));
    };

    if is_64bit != expect_64bit || prefetchable != expect_prefetchable {
        return Err(AmdBarError::UnexpectedAttributes(bar_index));
    }
    if size == 0 || !size.is_power_of_two() || size < min_size {
        return Err(AmdBarError::TooSmall(bar_index));
    }
    if base == 0 || (base & (size - 1)) != 0 {
        return Err(AmdBarError::Misaligned(bar_index));
    }
    let Some(end) = base.checked_add(size) else {
        return Err(AmdBarError::Overflow(bar_index));
    };
    if !expect_64bit && end > (u32::MAX as u64) + 1 {
        return Err(AmdBarError::Overflow(bar_index));
    }

    Ok(AmdBarAperture {
        role,
        bar_index,
        base,
        size,
        is_64bit,
        prefetchable,
    })
}

/// Validates and classifies the `BAR0`, `BAR2`, and `BAR5` apertures of an AMD
/// Granite Ridge Radeon 610M iGPU (`1002:13c0`).
///
/// Enforces exact width/prefetchability expectations, natural alignment,
/// minimum aperture sizes, overflow freedom, and pairwise non-overlap.
pub const fn decode_granite_ridge_bars(
    bar0: Option<PciBar>,
    bar2: Option<PciBar>,
    bar5: Option<PciBar>,
) -> Result<AmdGpuBarLayout, AmdBarError> {
    let vram_bar0 = match validate_mem_bar(
        0,
        AmdBarRole::VramAperture,
        bar0,
        AMD_IGPU_BAR0_MIN_SIZE,
        true,
        true,
    ) {
        Ok(b) => b,
        Err(e) => return Err(e),
    };
    let doorbell_bar2 = match validate_mem_bar(
        2,
        AmdBarRole::Doorbell,
        bar2,
        AMD_IGPU_BAR2_MIN_SIZE,
        true,
        true,
    ) {
        Ok(b) => b,
        Err(e) => return Err(e),
    };
    let mmio_bar5 = match validate_mem_bar(
        5,
        AmdBarRole::MmioRegs,
        bar5,
        AMD_IGPU_BAR5_MIN_SIZE,
        false,
        false,
    ) {
        Ok(b) => b,
        Err(e) => return Err(e),
    };

    if vram_bar0.overlaps(doorbell_bar2)
        || vram_bar0.overlaps(mmio_bar5)
        || doorbell_bar2.overlaps(mmio_bar5)
    {
        return Err(AmdBarError::Overlapping);
    }

    Ok(AmdGpuBarLayout {
        vram_bar0,
        doorbell_bar2,
        mmio_bar5,
    })
}

/// Supported 32-bit packed pixel formats for UEFI GOP / `simpledrm` handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GopPixelFormat {
    /// `PixelBlueGreenRedReserved8BitPerColor` (DRM `XRGB8888` in little-endian).
    Bgrx8888,
    /// `PixelRedGreenBlueReserved8BitPerColor` (DRM `XBGR8888` in little-endian).
    Rgbx8888,
    /// Unsupported or unrecognized UEFI GOP pixel format enum value.
    Unknown(u32),
}

impl GopPixelFormat {
    /// Decodes the raw UEFI `EFI_GRAPHICS_PIXEL_FORMAT` discriminant.
    #[inline]
    #[must_use]
    pub const fn from_uefi(raw: u32) -> Self {
        match raw {
            0 => Self::Rgbx8888,
            1 => Self::Bgrx8888,
            other => Self::Unknown(other),
        }
    }

    /// Bytes per pixel for supported linear formats (`Some(4)` for 32-bit GOP).
    #[inline]
    #[must_use]
    pub const fn bytes_per_pixel(self) -> Option<u32> {
        match self {
            Self::Bgrx8888 | Self::Rgbx8888 => Some(4),
            Self::Unknown(_) => None,
        }
    }
}

/// Raw UEFI GOP / `simpledrm` linear framebuffer descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GopFramebuffer {
    /// Physical base address of the linear framebuffer.
    pub base_phys: u64,
    /// Total mapped framebuffer size reported by firmware, in bytes.
    pub size_bytes: usize,
    /// Horizontal active resolution in pixels.
    pub width: u32,
    /// Vertical active resolution in pixels.
    pub height: u32,
    /// Stride in pixels (may exceed `width` for scanline padding).
    pub pixels_per_scanline: u32,
    /// Pixel format reported by UEFI GOP.
    pub format: GopPixelFormat,
}

/// Validation failure returned by [`validate_gop_framebuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GopValidationError {
    /// Physical base address is zero.
    ZeroBase,
    /// Physical base address is not 4-byte aligned.
    UnalignedBase,
    /// Width or height is zero.
    ZeroDimension,
    /// Width, height, or scanline stride exceeds [`MAX_FRAMEBUFFER_DIM`].
    DimensionTooLarge,
    /// Scanline stride (`pixels_per_scanline`) is narrower than `width`.
    StrideSmallerThanWidth,
    /// Pixel format is not a supported 32-bit linear BGRA/RGBA layout.
    UnsupportedFormat,
    /// Pitch, total required bytes, or `base_phys + size_bytes` overflows.
    SizeOverflow,
    /// Reported `size_bytes` is smaller than `pitch_bytes * height`.
    BufferTooSmall,
}

/// Validated UEFI GOP / `simpledrm` framebuffer descriptor with precomputed,
/// overflow-free scanline geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedGopFramebuffer {
    fb: GopFramebuffer,
    pitch_bytes: u64,
    required_bytes: u64,
}

impl ValidatedGopFramebuffer {
    /// Physical base address of the framebuffer.
    #[inline]
    #[must_use]
    pub const fn base_phys(self) -> u64 {
        self.fb.base_phys
    }

    /// Total firmware-reported framebuffer size in bytes.
    #[inline]
    #[must_use]
    pub const fn size_bytes(self) -> usize {
        self.fb.size_bytes
    }

    /// Horizontal active resolution in pixels.
    #[inline]
    #[must_use]
    pub const fn width(self) -> u32 {
        self.fb.width
    }

    /// Vertical active resolution in pixels.
    #[inline]
    #[must_use]
    pub const fn height(self) -> u32 {
        self.fb.height
    }

    /// Stride in pixels per scanline.
    #[inline]
    #[must_use]
    pub const fn pixels_per_scanline(self) -> u32 {
        self.fb.pixels_per_scanline
    }

    /// Validated 32-bit pixel format.
    #[inline]
    #[must_use]
    pub const fn format(self) -> GopPixelFormat {
        self.fb.format
    }

    /// Stride in bytes (`pixels_per_scanline * 4`).
    #[inline]
    #[must_use]
    pub const fn pitch_bytes(self) -> u64 {
        self.pitch_bytes
    }

    /// Minimum bytes required to cover all `height` scanlines.
    #[inline]
    #[must_use]
    pub const fn required_bytes(self) -> u64 {
        self.required_bytes
    }

    /// Computes the byte offset of pixel `(x, y)` within the framebuffer,
    /// returning `None` if `(x, y)` is out of bounds or arithmetic overflows.
    #[inline]
    #[must_use]
    pub const fn pixel_offset(self, x: u32, y: u32) -> Option<usize> {
        if x >= self.fb.width || y >= self.fb.height {
            return None;
        }
        let Some(row_off) = (y as u64).checked_mul(self.pitch_bytes) else {
            return None;
        };
        let Some(col_off) = (x as u64).checked_mul(4) else {
            return None;
        };
        let Some(off) = row_off.checked_add(col_off) else {
            return None;
        };
        let Some(end) = off.checked_add(4) else {
            return None;
        };
        if end > (self.fb.size_bytes as u64) || off > (usize::MAX as u64) {
            return None;
        }
        Some(off as usize)
    }

    /// Returns `true` if the entire firmware-reported framebuffer fits inside
    /// `bar`'s physical address range.
    #[inline]
    #[must_use]
    pub const fn is_contained_in_bar(self, bar: AmdBarAperture) -> bool {
        let (Some(fb_end), Some(bar_end)) = (
            self.fb.base_phys.checked_add(self.fb.size_bytes as u64),
            bar.end_phys(),
        ) else {
            return false;
        };
        self.fb.base_phys >= bar.base && fb_end <= bar_end
    }
}

/// Validates a raw UEFI GOP / `simpledrm` framebuffer descriptor.
pub const fn validate_gop_framebuffer(
    fb: GopFramebuffer,
) -> Result<ValidatedGopFramebuffer, GopValidationError> {
    if fb.base_phys == 0 {
        return Err(GopValidationError::ZeroBase);
    }
    if (fb.base_phys & 0x3) != 0 {
        return Err(GopValidationError::UnalignedBase);
    }
    if fb.width == 0 || fb.height == 0 {
        return Err(GopValidationError::ZeroDimension);
    }
    if fb.width > MAX_FRAMEBUFFER_DIM
        || fb.height > MAX_FRAMEBUFFER_DIM
        || fb.pixels_per_scanline > MAX_FRAMEBUFFER_DIM
    {
        return Err(GopValidationError::DimensionTooLarge);
    }
    if fb.pixels_per_scanline < fb.width {
        return Err(GopValidationError::StrideSmallerThanWidth);
    }
    let Some(bpp) = fb.format.bytes_per_pixel() else {
        return Err(GopValidationError::UnsupportedFormat);
    };
    let Some(pitch_bytes) = (fb.pixels_per_scanline as u64).checked_mul(bpp as u64) else {
        return Err(GopValidationError::SizeOverflow);
    };
    let Some(required_bytes) = pitch_bytes.checked_mul(fb.height as u64) else {
        return Err(GopValidationError::SizeOverflow);
    };
    if fb.base_phys.checked_add(fb.size_bytes as u64).is_none() {
        return Err(GopValidationError::SizeOverflow);
    }
    if required_bytes > (fb.size_bytes as u64) {
        return Err(GopValidationError::BufferTooSmall);
    }

    Ok(ValidatedGopFramebuffer {
        fb,
        pitch_bytes,
        required_bytes,
    })
}

/// Candidate display controller supplied to dual-GPU DRM arbitration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuCandidate {
    /// PCIe Bus/Device/Function address.
    pub bdf: PciBdf,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// `true` if firmware marked this controller as the primary boot VGA device.
    pub boot_vga: bool,
    /// `true` if the active UEFI GOP / `simpledrm` framebuffer maps to this GPU.
    pub has_active_gop: bool,
}

/// DRM arbitration policy selected for the detected GPU topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArbitrationPolicy {
    /// Discrete NVIDIA GPU drives primary KMS; AMD Granite Ridge iGPU (`1002:13c0`)
    /// serves as secondary render / fallback display node.
    DiscretePrimaryWithIgpuRender,
    /// Discrete NVIDIA GPU only.
    DiscreteOnly,
    /// AMD Granite Ridge iGPU (`1002:13c0`) drives primary KMS as fallback.
    IntegratedOnlyFallback,
    /// Unclassified GPU selected via firmware `boot_vga` flag or first slot.
    BootVgaFallback,
    /// No display controller candidates were provided.
    NoGpu,
}

/// Conflict-free DRM primary KMS and secondary render-node assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmNodeAssignment {
    /// BDF assigned to primary KMS (`/dev/dri/card0`).
    pub primary_kms: Option<PciBdf>,
    /// BDF assigned to secondary render/fallback display (`/dev/dri/renderD129`),
    /// guaranteed distinct from `primary_kms` whenever both are `Some`.
    pub secondary_render: Option<PciBdf>,
    /// BDF currently owning the active UEFI GOP / `simpledrm` framebuffer, if any.
    pub gop_owner: Option<PciBdf>,
    /// Policy that produced this assignment.
    pub policy: ArbitrationPolicy,
}

const fn bdf_less_than(a: PciBdf, b: PciBdf) -> bool {
    if a.segment != b.segment {
        return a.segment < b.segment;
    }
    if a.bus != b.bus {
        return a.bus < b.bus;
    }
    if a.device != b.device {
        return a.device < b.device;
    }
    a.function < b.function
}

const fn bdf_eq(a: PciBdf, b: PciBdf) -> bool {
    a.segment == b.segment && a.bus == b.bus && a.device == b.device && a.function == b.function
}

const fn is_better_nvidia(cand: GpuCandidate, current: GpuCandidate) -> bool {
    let cand_4090 = cand.device_id == NVIDIA_RTX_4090_DEVICE_ID;
    let cur_4090 = current.device_id == NVIDIA_RTX_4090_DEVICE_ID;
    if cand_4090 != cur_4090 {
        return cand_4090;
    }
    if cand.boot_vga != current.boot_vga {
        return cand.boot_vga;
    }
    bdf_less_than(cand.bdf, current.bdf)
}

const fn is_better_generic(cand: GpuCandidate, current: GpuCandidate) -> bool {
    if cand.boot_vga != current.boot_vga {
        return cand.boot_vga;
    }
    bdf_less_than(cand.bdf, current.bdf)
}

/// Computes a deterministic, order-independent, conflict-free dual-GPU DRM
/// assignment from probed display candidates.
///
/// Prefers discrete NVIDIA (`10de:2684` RTX 4090 first) as primary KMS and the
/// AMD Granite Ridge Radeon 610M iGPU (`1002:13c0`) as secondary render/fallback
/// display node. Falls back cleanly to single-GPU iGPU-only operation when no
/// discrete NVIDIA GPU is present.
#[must_use]
pub const fn arbitrate_dual_gpu(candidates: &[GpuCandidate]) -> DrmNodeAssignment {
    let mut best_nvidia: Option<GpuCandidate> = None;
    let mut best_amd_igpu: Option<GpuCandidate> = None;
    let mut best_generic: Option<GpuCandidate> = None;
    let mut gop_candidate: Option<GpuCandidate> = None;

    let mut i = 0;
    while i < candidates.len() {
        let c = candidates[i];
        if c.vendor_id == NVIDIA_VENDOR_ID {
            best_nvidia = match best_nvidia {
                None => Some(c),
                Some(cur) if is_better_nvidia(c, cur) => Some(c),
                Some(cur) => Some(cur),
            };
        } else if is_granite_ridge_igpu(c.vendor_id, c.device_id) {
            best_amd_igpu = match best_amd_igpu {
                None => Some(c),
                Some(cur) if is_better_generic(c, cur) => Some(c),
                Some(cur) => Some(cur),
            };
        } else {
            best_generic = match best_generic {
                None => Some(c),
                Some(cur) if is_better_generic(c, cur) => Some(c),
                Some(cur) => Some(cur),
            };
        }

        if c.has_active_gop {
            gop_candidate = match gop_candidate {
                None => Some(c),
                Some(cur) => {
                    let c_nv = c.vendor_id == NVIDIA_VENDOR_ID;
                    let cur_nv = cur.vendor_id == NVIDIA_VENDOR_ID;
                    if (c_nv && !cur_nv) || (c_nv == cur_nv && bdf_less_than(c.bdf, cur.bdf)) {
                        Some(c)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
        i += 1;
    }

    let gop_owner = match gop_candidate {
        Some(c) => Some(c.bdf),
        None => None,
    };

    match (best_nvidia, best_amd_igpu) {
        (Some(nv), Some(amd)) => {
            let secondary = if bdf_eq(nv.bdf, amd.bdf) {
                None
            } else {
                Some(amd.bdf)
            };
            DrmNodeAssignment {
                primary_kms: Some(nv.bdf),
                secondary_render: secondary,
                gop_owner,
                policy: if secondary.is_some() {
                    ArbitrationPolicy::DiscretePrimaryWithIgpuRender
                } else {
                    ArbitrationPolicy::DiscreteOnly
                },
            }
        }
        (Some(nv), None) => DrmNodeAssignment {
            primary_kms: Some(nv.bdf),
            secondary_render: None,
            gop_owner,
            policy: ArbitrationPolicy::DiscreteOnly,
        },
        (None, Some(amd)) => DrmNodeAssignment {
            primary_kms: Some(amd.bdf),
            secondary_render: None,
            gop_owner,
            policy: ArbitrationPolicy::IntegratedOnlyFallback,
        },
        (None, None) => match best_generic {
            Some(g) => DrmNodeAssignment {
                primary_kms: Some(g.bdf),
                secondary_render: None,
                gop_owner,
                policy: ArbitrationPolicy::BootVgaFallback,
            },
            None => DrmNodeAssignment {
                primary_kms: None,
                secondary_render: None,
                gop_owner: None,
                policy: ArbitrationPolicy::NoGpu,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_bar0() -> PciBar {
        PciBar::Memory {
            base: 0x0000_00FC_0000_0000,
            size: 256 * 1024 * 1024,
            is_64bit: true,
            prefetchable: true,
        }
    }

    fn valid_bar2() -> PciBar {
        PciBar::Memory {
            base: 0x0000_00FC_1000_0000,
            size: 2 * 1024 * 1024,
            is_64bit: true,
            prefetchable: true,
        }
    }

    fn valid_bar5() -> PciBar {
        PciBar::Memory {
            base: 0xDC40_0000,
            size: 512 * 1024,
            is_64bit: false,
            prefetchable: false,
        }
    }

    #[test]
    fn pci_id_lookup_and_companion_hda_pairing() {
        assert!(is_granite_ridge_igpu(0x1002, 0x13C0));
        assert!(!is_granite_ridge_igpu(0x10DE, 0x13C0));
        assert!(!is_granite_ridge_igpu(0x1002, 0x1640));
        assert!(is_granite_ridge_hda(0x1002, 0x1640));
        assert!(!is_granite_ridge_hda(0x1002, 0x13C0));

        match lookup_amd_pci_device(0x1002, 0x13C0) {
            Some(AmdPciMatch::Display(info)) => {
                assert_eq!(info.family, AmdGpuFamily::GraniteRidge);
                assert_eq!(info.companion_hda_device_id, Some(0x1640));
            }
            other => panic!("unexpected lookup result: {other:?}"),
        }
        assert_eq!(
            lookup_amd_pci_device(0x1002, 0x1640),
            Some(AmdPciMatch::CompanionAudio)
        );
        assert_eq!(lookup_amd_pci_device(0x1002, 0x9999), None);
        assert_eq!(lookup_amd_pci_device(0x8086, 0x13C0), None);

        let igpu = PciBdf::new(0, 0x7A, 0, 0).unwrap();
        let hda = PciBdf::new(0, 0x7A, 0, 1).unwrap();
        let wrong_bus = PciBdf::new(0, 0x7B, 0, 1).unwrap();
        assert!(is_companion_hda(igpu, hda));
        assert!(!is_companion_hda(igpu, wrong_bus));
        assert!(!is_companion_hda(igpu, igpu));
    }

    #[test]
    fn bar_classification_and_validation() {
        assert_eq!(classify_amd_bar(0, valid_bar0()), AmdBarRole::VramAperture);
        assert_eq!(classify_amd_bar(2, valid_bar2()), AmdBarRole::Doorbell);
        assert_eq!(classify_amd_bar(5, valid_bar5()), AmdBarRole::MmioRegs);
        assert_eq!(
            classify_amd_bar(
                4,
                PciBar::Io {
                    base: 0xF000,
                    size: 256
                }
            ),
            AmdBarRole::IoLegacy
        );
        assert_eq!(classify_amd_bar(1, valid_bar5()), AmdBarRole::Unused);

        let layout =
            decode_granite_ridge_bars(Some(valid_bar0()), Some(valid_bar2()), Some(valid_bar5()))
                .expect("valid Granite Ridge BAR layout");
        assert_eq!(layout.vram_bar0.base, 0x0000_00FC_0000_0000);
        assert_eq!(layout.doorbell_bar2.base, 0x0000_00FC_1000_0000);
        assert_eq!(layout.mmio_bar5.base, 0xDC40_0000);

        assert_eq!(
            decode_granite_ridge_bars(None, Some(valid_bar2()), Some(valid_bar5())),
            Err(AmdBarError::MissingBar(0))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(PciBar::Io {
                    base: 0xE000,
                    size: 256
                }),
                Some(valid_bar2()),
                Some(valid_bar5()),
            ),
            Err(AmdBarError::WrongSpace(0))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(valid_bar0()),
                Some(valid_bar2()),
                Some(PciBar::Memory {
                    base: 0xDC40_0000,
                    size: 512 * 1024,
                    is_64bit: true,
                    prefetchable: false,
                }),
            ),
            Err(AmdBarError::UnexpectedAttributes(5))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(PciBar::Memory {
                    base: 0,
                    size: 256 * 1024 * 1024,
                    is_64bit: true,
                    prefetchable: true,
                }),
                Some(valid_bar2()),
                Some(valid_bar5()),
            ),
            Err(AmdBarError::Misaligned(0))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(valid_bar0()),
                Some(PciBar::Memory {
                    base: 0x0000_00FC_1000_0000,
                    size: 1024 * 1024,
                    is_64bit: true,
                    prefetchable: true,
                }),
                Some(valid_bar5()),
            ),
            Err(AmdBarError::TooSmall(2))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(valid_bar0()),
                Some(valid_bar2()),
                Some(PciBar::Memory {
                    base: 0x1_0000_0000,
                    size: 512 * 1024,
                    is_64bit: false,
                    prefetchable: false,
                }),
            ),
            Err(AmdBarError::Overflow(5))
        );
        assert_eq!(
            decode_granite_ridge_bars(
                Some(valid_bar0()),
                Some(PciBar::Memory {
                    base: 0x0000_00FC_0000_0000,
                    size: 2 * 1024 * 1024,
                    is_64bit: true,
                    prefetchable: true,
                }),
                Some(valid_bar5()),
            ),
            Err(AmdBarError::Overlapping)
        );
    }

    #[test]
    fn gop_framebuffer_validation_and_bounds() {
        let fb = GopFramebuffer {
            base_phys: 0x0000_00FC_0000_0000,
            size_bytes: 2048 * 1080 * 4,
            width: 1920,
            height: 1080,
            pixels_per_scanline: 2048,
            format: GopPixelFormat::from_uefi(1),
        };
        let validated = validate_gop_framebuffer(fb).expect("valid GOP framebuffer");
        assert_eq!(validated.format(), GopPixelFormat::Bgrx8888);
        assert_eq!(validated.pitch_bytes(), 2048 * 4);
        assert_eq!(validated.required_bytes(), 2048 * 1080 * 4);
        assert_eq!(validated.pixel_offset(0, 0), Some(0));
        assert_eq!(
            validated.pixel_offset(1919, 1079),
            Some((1079 * 2048 + 1919) * 4)
        );
        assert_eq!(validated.pixel_offset(1920, 0), None);
        assert_eq!(validated.pixel_offset(0, 1080), None);

        let layout =
            decode_granite_ridge_bars(Some(valid_bar0()), Some(valid_bar2()), Some(valid_bar5()))
                .unwrap();
        assert!(validated.is_contained_in_bar(layout.vram_bar0));
        assert!(!validated.is_contained_in_bar(layout.mmio_bar5));

        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer { base_phys: 0, ..fb }),
            Err(GopValidationError::ZeroBase)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                base_phys: 0x1002,
                ..fb
            }),
            Err(GopValidationError::UnalignedBase)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer { width: 0, ..fb }),
            Err(GopValidationError::ZeroDimension)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                width: MAX_FRAMEBUFFER_DIM + 1,
                pixels_per_scanline: MAX_FRAMEBUFFER_DIM + 1,
                ..fb
            }),
            Err(GopValidationError::DimensionTooLarge)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                pixels_per_scanline: 1024,
                ..fb
            }),
            Err(GopValidationError::StrideSmallerThanWidth)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                format: GopPixelFormat::from_uefi(2),
                ..fb
            }),
            Err(GopValidationError::UnsupportedFormat)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                base_phys: u64::MAX - 3,
                size_bytes: 16,
                width: 2,
                height: 2,
                pixels_per_scanline: 2,
                format: GopPixelFormat::Rgbx8888,
            }),
            Err(GopValidationError::SizeOverflow)
        );
        assert_eq!(
            validate_gop_framebuffer(GopFramebuffer {
                size_bytes: fb.size_bytes - 4,
                ..fb
            }),
            Err(GopValidationError::BufferTooSmall)
        );
    }

    #[test]
    fn dual_gpu_arbitration_is_order_independent_and_handles_fallbacks() {
        let rtx4090 = GpuCandidate {
            bdf: PciBdf::new(0, 1, 0, 0).unwrap(),
            vendor_id: NVIDIA_VENDOR_ID,
            device_id: NVIDIA_RTX_4090_DEVICE_ID,
            boot_vga: true,
            has_active_gop: true,
        };
        let radeon610m = GpuCandidate {
            bdf: PciBdf::new(0, 0x7A, 0, 0).unwrap(),
            vendor_id: AMD_VENDOR_ID,
            device_id: AMD_GRANITE_RIDGE_IGPU_DEVICE_ID,
            boot_vga: false,
            has_active_gop: false,
        };

        let a = arbitrate_dual_gpu(&[rtx4090, radeon610m]);
        let b = arbitrate_dual_gpu(&[radeon610m, rtx4090]);
        assert_eq!(a, b);
        assert_eq!(a.primary_kms, Some(rtx4090.bdf));
        assert_eq!(a.secondary_render, Some(radeon610m.bdf));
        assert_eq!(a.gop_owner, Some(rtx4090.bdf));
        assert_eq!(a.policy, ArbitrationPolicy::DiscretePrimaryWithIgpuRender);

        // GOP on iGPU is tracked accurately without demoting RTX 4090 from primary KMS.
        let rtx_no_gop = GpuCandidate {
            has_active_gop: false,
            ..rtx4090
        };
        let igpu_gop = GpuCandidate {
            has_active_gop: true,
            ..radeon610m
        };
        let gop_on_igpu = arbitrate_dual_gpu(&[rtx_no_gop, igpu_gop]);
        assert_eq!(gop_on_igpu.primary_kms, Some(rtx4090.bdf));
        assert_eq!(gop_on_igpu.secondary_render, Some(radeon610m.bdf));
        assert_eq!(gop_on_igpu.gop_owner, Some(radeon610m.bdf));

        // Single-GPU iGPU-only fallback.
        let igpu_only = arbitrate_dual_gpu(&[igpu_gop]);
        assert_eq!(igpu_only.primary_kms, Some(radeon610m.bdf));
        assert_eq!(igpu_only.secondary_render, None);
        assert_eq!(igpu_only.gop_owner, Some(radeon610m.bdf));
        assert_eq!(igpu_only.policy, ArbitrationPolicy::IntegratedOnlyFallback);

        // Discrete-only.
        let nv_only = arbitrate_dual_gpu(&[rtx4090]);
        assert_eq!(nv_only.primary_kms, Some(rtx4090.bdf));
        assert_eq!(nv_only.secondary_render, None);
        assert_eq!(nv_only.policy, ArbitrationPolicy::DiscreteOnly);

        // Empty list.
        let none = arbitrate_dual_gpu(&[]);
        assert_eq!(none.primary_kms, None);
        assert_eq!(none.secondary_render, None);
        assert_eq!(none.gop_owner, None);
        assert_eq!(none.policy, ArbitrationPolicy::NoGpu);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_opt_bar() -> Option<PciBar> {
        let present: bool = kani::any();
        if !present {
            return None;
        }
        let is_mem: bool = kani::any();
        if is_mem {
            Some(PciBar::Memory {
                base: kani::any(),
                size: kani::any(),
                is_64bit: kani::any(),
                prefetchable: kani::any(),
            })
        } else {
            Some(PciBar::Io {
                base: kani::any(),
                size: kani::any(),
            })
        }
    }

    fn any_candidate() -> GpuCandidate {
        GpuCandidate {
            bdf: PciBdf {
                segment: kani::any(),
                bus: kani::any(),
                device: kani::any(),
                function: kani::any(),
            },
            vendor_id: kani::any(),
            device_id: kani::any(),
            boot_vga: kani::any(),
            has_active_gop: kani::any(),
        }
    }

    #[kani::proof]
    fn kani_amd_bar_layout_non_overlapping_and_aligned() {
        let bar0 = any_opt_bar();
        let bar2 = any_opt_bar();
        let bar5 = any_opt_bar();

        if let Ok(layout) = decode_granite_ridge_bars(bar0, bar2, bar5) {
            let b0 = layout.vram_bar0;
            let b2 = layout.doorbell_bar2;
            let b5 = layout.mmio_bar5;

            assert!(b0.base != 0 && b0.size >= AMD_IGPU_BAR0_MIN_SIZE && b0.size.is_power_of_two());
            assert!(b2.base != 0 && b2.size >= AMD_IGPU_BAR2_MIN_SIZE && b2.size.is_power_of_two());
            assert!(b5.base != 0 && b5.size >= AMD_IGPU_BAR5_MIN_SIZE && b5.size.is_power_of_two());
            assert!((b0.base & (b0.size - 1)) == 0);
            assert!((b2.base & (b2.size - 1)) == 0);
            assert!((b5.base & (b5.size - 1)) == 0);
            assert!(b0.is_64bit && b0.prefetchable);
            assert!(b2.is_64bit && b2.prefetchable);
            assert!(!b5.is_64bit && !b5.prefetchable);
            assert!(b5.end_phys().unwrap() <= (u32::MAX as u64) + 1);
            assert!(!b0.overlaps(b2));
            assert!(!b0.overlaps(b5));
            assert!(!b2.overlaps(b5));
        }
    }

    #[kani::proof]
    fn kani_gop_framebuffer_bounds_and_no_overflow() {
        let fb = GopFramebuffer {
            base_phys: kani::any(),
            size_bytes: kani::any(),
            width: kani::any(),
            height: kani::any(),
            pixels_per_scanline: kani::any(),
            format: GopPixelFormat::from_uefi(kani::any()),
        };
        let x: u32 = kani::any();
        let y: u32 = kani::any();

        if let Ok(validated) = validate_gop_framebuffer(fb) {
            assert!(validated.base_phys() != 0);
            assert!((validated.base_phys() & 0x3) == 0);
            assert!(validated.width() >= 1 && validated.width() <= MAX_FRAMEBUFFER_DIM);
            assert!(validated.height() >= 1 && validated.height() <= MAX_FRAMEBUFFER_DIM);
            assert!(validated.pixels_per_scanline() >= validated.width());
            assert!(validated.pitch_bytes() == (validated.pixels_per_scanline() as u64) * 4);
            assert!(validated.required_bytes() <= validated.size_bytes() as u64);
            assert!(
                validated
                    .base_phys()
                    .checked_add(validated.size_bytes() as u64)
                    .is_some()
            );

            if let Some(off) = validated.pixel_offset(x, y) {
                assert!(x < validated.width() && y < validated.height());
                assert!((off as u64) + 4 <= validated.size_bytes() as u64);
            }
        }
    }

    #[kani::proof]
    fn kani_dual_gpu_arbitration_never_collides() {
        let c0 = any_candidate();
        let c1 = any_candidate();
        let res = arbitrate_dual_gpu(&[c0, c1]);

        if let (Some(p), Some(s)) = (res.primary_kms, res.secondary_render) {
            assert!(p != s);
            assert_eq!(res.policy, ArbitrationPolicy::DiscretePrimaryWithIgpuRender);
        }
    }
}
