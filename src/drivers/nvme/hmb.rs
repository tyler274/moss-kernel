#![forbid(unsafe_code)]
//! Pure-safe NVMe Host Memory Buffer (HMB) capability parsing, size
//! negotiation, descriptor list encoding, and Admin Set Features (`FID = 0x0D`)
//! command encoding.
//!
//! Reference: NVM Express Base Specification 1.4 (Figures 249, 284) and 2.0
//! (Figures 275, 315):
//! - Identify Controller (`CNS = 0x01`):
//!   - `HMPRE` at bytes `272..276` (little-endian `u32`, 4 KiB memory page units)
//!   - `HMMIN` at bytes `276..280` (little-endian `u32`, 4 KiB memory page units)
//!   - `HMMINDS` at bytes `332..336` (little-endian `u32`, optional minimum
//!     descriptor entry size in 4 KiB memory page units; 0 if unspecified)
//!   - `HMMAXD` at bytes `336..338` (little-endian `u16`, optional maximum
//!     descriptor entries; 0 if unspecified)
//! - Set Features (`opcode = 0x09`, `FID = 0x0D`):
//!   - `CDW10[7:0]`: `0x0D` (`FID`), `CDW10[31]`: `SV = 0` (not saveable)
//!   - `CDW11[0]`: `EHM` (Enable Host Memory)
//!   - `CDW11[1]`: `MR` (Memory Return)
//!   - `CDW12`: `HSIZE` (total HMB size in memory page units)
//!   - `CDW13`: `HMDLLA` (bits `31:4` of descriptor list DMA address; `3:0` = 0)
//!   - `CDW14`: `HMDLUA` (bits `63:32` of descriptor list DMA address)
//!   - `CDW15`: `HMDLEC` (descriptor list entry count)
//! - Host Memory Buffer Descriptor Entry (16 bytes, `#[repr(C)]`):
//!   - bytes `0..8`: `BADD` (little-endian `u64`, memory-page-aligned DMA addr)
//!   - bytes `8..12`: `BSIZE` (little-endian `u32`, segment length in pages)
//!   - bytes `12..16`: reserved (`0`)

#[cfg(test)]
extern crate alloc;

use core::mem::size_of;

/// NVMe memory page size when `CC.MPS = 0` (4 KiB).
pub const NVME_HMB_PAGE_SIZE: usize = 4096;

/// Admin Set Features command opcode (`0x09`).
pub const NVME_ADMIN_OPC_SET_FEATURES: u8 = 0x09;

/// Host Memory Buffer Feature Identifier (`FID = 0x0D`).
pub const NVME_FEATURE_HMB: u8 = 0x0D;

/// Identify Controller byte offset for `HMPRE` (`u32` LE, 4 KiB units).
pub const NVME_ID_CTRL_HMPRE_OFFSET: usize = 272;

/// Identify Controller byte offset for `HMMIN` (`u32` LE, 4 KiB units).
pub const NVME_ID_CTRL_HMMIN_OFFSET: usize = 276;

/// Identify Controller byte offset for `HMMINDS` (`u32` LE, 4 KiB units).
pub const NVME_ID_CTRL_HMMINDS_OFFSET: usize = 332;

/// Identify Controller byte offset for `HMMAXD` (`u16` LE).
pub const NVME_ID_CTRL_HMMAXD_OFFSET: usize = 336;

/// Minimum Identify Controller slice length required to read `HMPRE` and `HMMIN`.
pub const NVME_ID_CTRL_MIN_LEN: usize = NVME_ID_CTRL_HMMIN_OFFSET + size_of::<u32>();

/// Identify Controller slice length covering `HMMINDS` and `HMMAXD`.
pub const NVME_ID_CTRL_EXT_LEN: usize = NVME_ID_CTRL_HMMAXD_OFFSET + size_of::<u16>();

/// PCI vendor ID for Micron / Crucial.
pub const CRUCIAL_P310_VENDOR_ID: u16 = 0xC0A9;

/// PCI device ID for Crucial P310 DRAM-less NVMe SSD (`c0a9:5426`).
pub const CRUCIAL_P310_DEVICE_ID: u16 = 0x5426;

/// Default host HMB budget (64 MiB), matching common DRAM-less SSD `HMPRE`.
pub const DEFAULT_HMB_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

/// Size of a single NVMe Host Memory Buffer Descriptor entry in bytes.
pub const HMB_DESCRIPTOR_SIZE: usize = 16;

/// Required DMA address alignment for the HMB descriptor list (`CDW13[3:0] = 0`).
pub const HMB_DESCRIPTOR_LIST_ALIGN: u64 = 16;

/// `CDW11` bit 0: Enable Host Memory (`EHM`).
pub const HMB_CDW11_EHM: u32 = 1 << 0;

/// `CDW11` bit 1: Memory Return (`MR`).
pub const HMB_CDW11_MR: u32 = 1 << 1;

/// Returns `true` when the PCI vendor/device IDs identify a Crucial P310 SSD.
#[inline]
pub const fn is_crucial_p310(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == CRUCIAL_P310_VENDOR_ID && device_id == CRUCIAL_P310_DEVICE_ID
}

/// Errors produced by HMB parsing, negotiation, and descriptor/command encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HmbError {
    /// Input buffer is shorter than required for the requested structure.
    BufferTooShort { len: usize, required: usize },
    /// Controller reported `HMMIN > HMPRE`.
    InvalidPreferredMin {
        preferred_pages: u32,
        min_pages: u32,
    },
    /// Host memory budget is zero or smaller than controller `HMMIN`.
    BudgetTooSmall { budget_pages: u32, min_pages: u32 },
    /// Memory page size is zero or not a power of two.
    InvalidPageSize { page_size: u64 },
    /// Descriptor page count or `HSIZE` is zero.
    ZeroDescriptor,
    /// Descriptor buffer DMA address is not aligned to the NVMe memory page size.
    MisalignedBufferAddress { addr: u64 },
    /// Descriptor list DMA address is not 16-byte aligned.
    MisalignedDescriptorList { addr: u64 },
    /// Byte size or descriptor end address overflows `u64`/`u32`.
    SizeOverflow,
    /// Descriptor list is empty when enabling HMB.
    EmptyDescriptorList,
    /// Descriptor list exceeds controller `HMMAXD` or caller limit.
    TooManyDescriptors { count: usize, max: usize },
    /// Descriptor entry is smaller than controller `HMMINDS`.
    DescriptorBelowMinSize { pages: u32, min_pages: u32 },
}

/// Parsed HMB capabilities from an NVMe Identify Controller structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HmbCapabilities {
    /// Host Memory Buffer Preferred Size (`HMPRE`) in 4 KiB units.
    pub hmpre_pages: u32,
    /// Host Memory Buffer Minimum Size (`HMMIN`) in 4 KiB units.
    pub hmmin_pages: u32,
    /// Minimum descriptor entry size (`HMMINDS`) in 4 KiB units (`0` if unspecified).
    pub hmminds_pages: u32,
    /// Maximum descriptor entries (`HMMAXD`; `0` if unspecified).
    pub hmmaxd: u16,
}

impl HmbCapabilities {
    /// Parses `HMPRE` (bytes `272..276` LE) and `HMMIN` (bytes `276..280` LE),
    /// plus `HMMINDS` (`332..336` LE) and `HMMAXD` (`336..338` LE) when present.
    pub fn parse_identify_controller(identify: &[u8]) -> Result<Self, HmbError> {
        if identify.len() < NVME_ID_CTRL_MIN_LEN {
            return Err(HmbError::BufferTooShort {
                len: identify.len(),
                required: NVME_ID_CTRL_MIN_LEN,
            });
        }
        let hmpre_pages = read_le_u32(identify, NVME_ID_CTRL_HMPRE_OFFSET)?;
        let hmmin_pages = read_le_u32(identify, NVME_ID_CTRL_HMMIN_OFFSET)?;
        let (hmminds_pages, hmmaxd) = if identify.len() >= NVME_ID_CTRL_EXT_LEN {
            (
                read_le_u32(identify, NVME_ID_CTRL_HMMINDS_OFFSET)?,
                read_le_u16(identify, NVME_ID_CTRL_HMMAXD_OFFSET)?,
            )
        } else {
            (0, 0)
        };
        Ok(Self {
            hmpre_pages,
            hmmin_pages,
            hmminds_pages,
            hmmaxd,
        })
    }

    /// Returns `true` when the controller advertises HMB support (`HMPRE > 0`).
    #[inline]
    pub const fn is_supported(&self) -> bool {
        self.hmpre_pages > 0
    }

    /// Returns `HMPRE` in bytes, or `None` on overflow.
    #[inline]
    pub const fn preferred_bytes(&self) -> Option<u64> {
        (self.hmpre_pages as u64).checked_mul(NVME_HMB_PAGE_SIZE as u64)
    }

    /// Returns `HMMIN` in bytes, or `None` on overflow.
    #[inline]
    pub const fn min_bytes(&self) -> Option<u64> {
        (self.hmmin_pages as u64).checked_mul(NVME_HMB_PAGE_SIZE as u64)
    }
}

/// Outcome of HMB size negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HmbPlan {
    /// Controller does not advertise HMB (`HMPRE == 0`); no-op.
    Disabled,
    /// Enable HMB with `pages` memory pages (`bytes == pages * page_size`).
    Enabled { pages: u32, bytes: u64 },
}

/// Negotiates a page-aligned HMB size clamped between `HMMIN` and
/// `min(HMPRE, floor(host_budget_bytes / page_size))`.
pub fn negotiate_hmb_size(
    caps: HmbCapabilities,
    host_budget_bytes: u64,
    page_size: u64,
) -> Result<HmbPlan, HmbError> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(HmbError::InvalidPageSize { page_size });
    }
    if caps.hmpre_pages == 0 {
        return Ok(HmbPlan::Disabled);
    }
    if caps.hmmin_pages > caps.hmpre_pages {
        return Err(HmbError::InvalidPreferredMin {
            preferred_pages: caps.hmpre_pages,
            min_pages: caps.hmmin_pages,
        });
    }
    let raw_budget_pages = host_budget_bytes / page_size;
    let budget_pages = if raw_budget_pages > u32::MAX as u64 {
        u32::MAX
    } else {
        raw_budget_pages as u32
    };
    if budget_pages == 0 || budget_pages < caps.hmmin_pages {
        return Err(HmbError::BudgetTooSmall {
            budget_pages,
            min_pages: caps.hmmin_pages,
        });
    }
    let pages = caps.hmpre_pages.min(budget_pages);
    let bytes = (pages as u64)
        .checked_mul(page_size)
        .ok_or(HmbError::SizeOverflow)?;
    Ok(HmbPlan::Enabled { pages, bytes })
}

/// Convenience wrapper for [`negotiate_hmb_size`] with the default 4 KiB page
/// size (`CC.MPS = 0`).
#[inline]
pub fn negotiate_hmb_pages(
    caps: HmbCapabilities,
    host_budget_bytes: u64,
) -> Result<HmbPlan, HmbError> {
    negotiate_hmb_size(caps, host_budget_bytes, NVME_HMB_PAGE_SIZE as u64)
}

/// 16-byte NVMe Host Memory Buffer Descriptor entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HmbDescriptor {
    /// Page-aligned physical DMA address of this segment (`BADD`).
    pub badd: u64,
    /// Segment size in memory page units (`BSIZE`).
    pub bsize: u32,
    /// Reserved; must be zero.
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<HmbDescriptor>() == HMB_DESCRIPTOR_SIZE);
};

impl HmbDescriptor {
    /// Constructs a validated descriptor for a 4 KiB-aligned DMA segment.
    pub fn new(phys_addr: u64, page_count: u32) -> Result<Self, HmbError> {
        Self::new_with_page_size(phys_addr, page_count, NVME_HMB_PAGE_SIZE as u64)
    }

    /// Constructs a validated descriptor for an explicit memory page size.
    pub fn new_with_page_size(
        phys_addr: u64,
        page_count: u32,
        page_size: u64,
    ) -> Result<Self, HmbError> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(HmbError::InvalidPageSize { page_size });
        }
        if page_count == 0 {
            return Err(HmbError::ZeroDescriptor);
        }
        if (phys_addr & (page_size - 1)) != 0 {
            return Err(HmbError::MisalignedBufferAddress { addr: phys_addr });
        }
        let seg_bytes = (page_count as u64)
            .checked_mul(page_size)
            .ok_or(HmbError::SizeOverflow)?;
        if phys_addr.checked_add(seg_bytes).is_none() {
            return Err(HmbError::SizeOverflow);
        }
        Ok(Self {
            badd: phys_addr,
            bsize: page_count,
            reserved: 0,
        })
    }

    /// Serializes the descriptor in little-endian wire format.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; HMB_DESCRIPTOR_SIZE] {
        let addr = self.badd.to_le_bytes();
        let size = self.bsize.to_le_bytes();
        let rsvd = self.reserved.to_le_bytes();
        [
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7], size[0],
            size[1], size[2], size[3], rsvd[0], rsvd[1], rsvd[2], rsvd[3],
        ]
    }

    /// Decodes a descriptor from little-endian wire format.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; HMB_DESCRIPTOR_SIZE]) -> Self {
        let badd = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bsize = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let reserved = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            badd,
            bsize,
            reserved,
        }
    }

    /// Validates a slice of descriptors against entry-count and minimum
    /// segment size constraints, returning the total `HSIZE` in pages.
    pub fn validate_list(
        descriptors: &[Self],
        max_entries: u16,
        min_desc_pages: u32,
        page_size: u64,
    ) -> Result<u32, HmbError> {
        if descriptors.is_empty() {
            return Err(HmbError::EmptyDescriptorList);
        }
        if max_entries > 0 && descriptors.len() > max_entries as usize {
            return Err(HmbError::TooManyDescriptors {
                count: descriptors.len(),
                max: max_entries as usize,
            });
        }
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(HmbError::InvalidPageSize { page_size });
        }
        let mut total_pages: u32 = 0;
        for desc in descriptors {
            let _ = Self::new_with_page_size(desc.badd, desc.bsize, page_size)?;
            if min_desc_pages > 0 && desc.bsize < min_desc_pages {
                return Err(HmbError::DescriptorBelowMinSize {
                    pages: desc.bsize,
                    min_pages: min_desc_pages,
                });
            }
            total_pages = total_pages
                .checked_add(desc.bsize)
                .ok_or(HmbError::SizeOverflow)?;
        }
        Ok(total_pages)
    }

    /// Validates and serializes `descriptors` into `out`, returning total
    /// `HSIZE` in 4 KiB pages.
    pub fn encode_list(
        descriptors: &[Self],
        max_entries: u16,
        min_desc_pages: u32,
        out: &mut [u8],
    ) -> Result<u32, HmbError> {
        let required = descriptors
            .len()
            .checked_mul(HMB_DESCRIPTOR_SIZE)
            .ok_or(HmbError::SizeOverflow)?;
        if out.len() < required {
            return Err(HmbError::BufferTooShort {
                len: out.len(),
                required,
            });
        }
        let total_pages = Self::validate_list(
            descriptors,
            max_entries,
            min_desc_pages,
            NVME_HMB_PAGE_SIZE as u64,
        )?;
        for (idx, desc) in descriptors.iter().enumerate() {
            let start = idx * HMB_DESCRIPTOR_SIZE;
            out[start..start + HMB_DESCRIPTOR_SIZE].copy_from_slice(&desc.to_le_bytes());
        }
        Ok(total_pages)
    }
}

/// Encoded NVMe Admin Set Features (`opcode = 0x09`, `FID = 0x0D`) command
/// dwords for Host Memory Buffer enable or disable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HmbSetFeaturesCmd {
    /// `CDW0`: opcode (`0x09`).
    pub cdw0: u32,
    /// `CDW10`: Feature Identifier (`0x0D`), `SV = 0`.
    pub cdw10: u32,
    /// `CDW11`: bit 0 `EHM`, bit 1 `MR`.
    pub cdw11: u32,
    /// `CDW12`: `HSIZE` in memory page units.
    pub cdw12: u32,
    /// `CDW13`: `HMDLLA` (bits `31:4` of descriptor list DMA address).
    pub cdw13: u32,
    /// `CDW14`: `HMDLUA` (bits `63:32` of descriptor list DMA address).
    pub cdw14: u32,
    /// `CDW15`: `HMDLEC` (descriptor list entry count).
    pub cdw15: u32,
}

impl HmbSetFeaturesCmd {
    /// Encodes a Set Features (`FID = 0x0D`) command enabling HMB (`EHM = 1`).
    pub fn encode_enable(
        hsize_pages: u32,
        desc_list_phys: u64,
        entry_count: u32,
        memory_return: bool,
    ) -> Result<Self, HmbError> {
        if hsize_pages == 0 {
            return Err(HmbError::ZeroDescriptor);
        }
        if entry_count == 0 {
            return Err(HmbError::EmptyDescriptorList);
        }
        if (desc_list_phys & (HMB_DESCRIPTOR_LIST_ALIGN - 1)) != 0 {
            return Err(HmbError::MisalignedDescriptorList {
                addr: desc_list_phys,
            });
        }
        let cdw11 = HMB_CDW11_EHM | if memory_return { HMB_CDW11_MR } else { 0 };
        Ok(Self {
            cdw0: NVME_ADMIN_OPC_SET_FEATURES as u32,
            cdw10: NVME_FEATURE_HMB as u32,
            cdw11,
            cdw12: hsize_pages,
            cdw13: (desc_list_phys as u32) & !0xFu32,
            cdw14: (desc_list_phys >> 32) as u32,
            cdw15: entry_count,
        })
    }

    /// Validates `descriptors`, computes total `HSIZE`, and encodes the enable
    /// command pointing at `desc_list_phys`.
    pub fn encode_from_descriptors(
        descriptors: &[HmbDescriptor],
        desc_list_phys: u64,
        max_entries: u16,
        min_desc_pages: u32,
        memory_return: bool,
    ) -> Result<Self, HmbError> {
        let total_pages = HmbDescriptor::validate_list(
            descriptors,
            max_entries,
            min_desc_pages,
            NVME_HMB_PAGE_SIZE as u64,
        )?;
        let entry_count = u32::try_from(descriptors.len()).map_err(|_| HmbError::SizeOverflow)?;
        Self::encode_enable(total_pages, desc_list_phys, entry_count, memory_return)
    }

    /// Encodes a Set Features (`FID = 0x0D`) command disabling HMB (`EHM = 0`).
    #[inline]
    pub const fn encode_disable() -> Self {
        Self {
            cdw0: NVME_ADMIN_OPC_SET_FEATURES as u32,
            cdw10: NVME_FEATURE_HMB as u32,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }
}

#[inline]
fn read_le_u16(buf: &[u8], offset: usize) -> Result<u16, HmbError> {
    let end = offset.checked_add(2).ok_or(HmbError::SizeOverflow)?;
    let slice = buf.get(offset..end).ok_or(HmbError::BufferTooShort {
        len: buf.len(),
        required: end,
    })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_le_u32(buf: &[u8], offset: usize) -> Result<u32, HmbError> {
    let end = offset.checked_add(4).ok_or(HmbError::SizeOverflow)?;
    let slice = buf.get(offset..end).ok_or(HmbError::BufferTooShort {
        len: buf.len(),
        required: end,
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_identify(hmpre: u32, hmmin: u32, hmminds: u32, hmmaxd: u16) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        buf[272..276].copy_from_slice(&hmpre.to_le_bytes());
        buf[276..280].copy_from_slice(&hmmin.to_le_bytes());
        buf[332..336].copy_from_slice(&hmminds.to_le_bytes());
        buf[336..338].copy_from_slice(&hmmaxd.to_le_bytes());
        buf
    }

    #[test]
    fn crucial_p310_hmpre_hmmin_negotiation_and_encoding() {
        assert!(is_crucial_p310(0xC0A9, 0x5426));
        assert!(!is_crucial_p310(0x1B36, 0x0010));

        // Crucial P310 4TB DRAM-less SSD: HMPRE = 64 MiB (16384 pages), HMMIN = 16 MiB (4096 pages).
        let id = synthetic_identify(16_384, 4_096, 16, 16);
        let caps = HmbCapabilities::parse_identify_controller(&id).unwrap();
        assert_eq!(caps.hmpre_pages, 16_384);
        assert_eq!(caps.hmmin_pages, 4_096);
        assert_eq!(caps.hmminds_pages, 16);
        assert_eq!(caps.hmmaxd, 16);
        assert!(caps.is_supported());
        assert_eq!(caps.preferred_bytes(), Some(64 * 1024 * 1024));
        assert_eq!(caps.min_bytes(), Some(16 * 1024 * 1024));

        // Full 64 MiB budget grants HMPRE.
        let plan = negotiate_hmb_pages(caps, 64 * 1024 * 1024).unwrap();
        assert_eq!(
            plan,
            HmbPlan::Enabled {
                pages: 16_384,
                bytes: 64 * 1024 * 1024
            }
        );

        // Unaligned 32 MiB + 123 byte budget clamps down to exact 4 KiB page boundary.
        let clamped = negotiate_hmb_pages(caps, 32 * 1024 * 1024 + 123).unwrap();
        assert_eq!(
            clamped,
            HmbPlan::Enabled {
                pages: 8_192,
                bytes: 32 * 1024 * 1024
            }
        );

        // Budget larger than HMPRE clamps to HMPRE.
        let over = negotiate_hmb_pages(caps, 256 * 1024 * 1024).unwrap();
        assert_eq!(
            over,
            HmbPlan::Enabled {
                pages: 16_384,
                bytes: 64 * 1024 * 1024
            }
        );

        // Encode 2 descriptors covering 32 MiB and verify Set Features CDW10-CDW15.
        let d0 = HmbDescriptor::new(0x0000_0001_0020_0000, 4_096).unwrap();
        let d1 = HmbDescriptor::new(0x0000_0002_0040_0000, 4_096).unwrap();
        let mut raw_list = [0u8; 32];
        let total_pages =
            HmbDescriptor::encode_list(&[d0, d1], caps.hmmaxd, caps.hmminds_pages, &mut raw_list)
                .unwrap();
        assert_eq!(total_pages, 8_192);
        assert_eq!(
            HmbDescriptor::from_le_bytes(raw_list[0..16].try_into().unwrap()),
            d0
        );
        assert_eq!(
            HmbDescriptor::from_le_bytes(raw_list[16..32].try_into().unwrap()),
            d1
        );

        let desc_list_phys = 0x0000_0003_ABCD_EF10u64;
        let cmd = HmbSetFeaturesCmd::encode_from_descriptors(
            &[d0, d1],
            desc_list_phys,
            caps.hmmaxd,
            caps.hmminds_pages,
            true,
        )
        .unwrap();
        assert_eq!(cmd.cdw0, 0x09);
        assert_eq!(cmd.cdw10, 0x0D);
        assert_eq!(cmd.cdw11, HMB_CDW11_EHM | HMB_CDW11_MR);
        assert_eq!(cmd.cdw12, 8_192);
        assert_eq!(cmd.cdw13, 0xABCD_EF10);
        assert_eq!(cmd.cdw14, 0x0000_0003);
        assert_eq!(cmd.cdw15, 2);

        let disable = HmbSetFeaturesCmd::encode_disable();
        assert_eq!(disable.cdw0, 0x09);
        assert_eq!(disable.cdw10, 0x0D);
        assert_eq!(disable.cdw11, 0);
        assert_eq!(disable.cdw15, 0);
    }

    #[test]
    fn zero_hmb_is_noop() {
        let id = synthetic_identify(0, 0, 0, 0);
        let caps = HmbCapabilities::parse_identify_controller(&id).unwrap();
        assert!(!caps.is_supported());
        assert_eq!(negotiate_hmb_pages(caps, 0), Ok(HmbPlan::Disabled));
        assert_eq!(
            negotiate_hmb_pages(caps, DEFAULT_HMB_BUDGET_BYTES),
            Ok(HmbPlan::Disabled)
        );
    }

    #[test]
    fn rejects_short_identify_and_invalid_or_undersized_budgets() {
        assert!(matches!(
            HmbCapabilities::parse_identify_controller(&[0u8; 279]),
            Err(HmbError::BufferTooShort {
                len: 279,
                required: 280
            })
        ));
        // Minimal 280-byte slice works without extended fields.
        let mut short = [0u8; 280];
        short[272..276].copy_from_slice(&4096u32.to_le_bytes());
        short[276..280].copy_from_slice(&1024u32.to_le_bytes());
        let caps = HmbCapabilities::parse_identify_controller(&short).unwrap();
        assert_eq!(caps.hmminds_pages, 0);
        assert_eq!(caps.hmmaxd, 0);

        // Undersized budget below HMMIN.
        assert_eq!(
            negotiate_hmb_pages(caps, 512 * 4096),
            Err(HmbError::BudgetTooSmall {
                budget_pages: 512,
                min_pages: 1024
            })
        );
        // Zero budget when controller advertises HMB.
        assert_eq!(
            negotiate_hmb_pages(caps, 0),
            Err(HmbError::BudgetTooSmall {
                budget_pages: 0,
                min_pages: 1024
            })
        );
        // Invalid HMMIN > HMPRE.
        let bad = HmbCapabilities {
            hmpre_pages: 1024,
            hmmin_pages: 2048,
            hmminds_pages: 0,
            hmmaxd: 0,
        };
        assert_eq!(
            negotiate_hmb_pages(bad, 64 * 1024 * 1024),
            Err(HmbError::InvalidPreferredMin {
                preferred_pages: 1024,
                min_pages: 2048
            })
        );
        // Invalid page size (zero or non-power-of-two).
        assert_eq!(
            negotiate_hmb_size(caps, 64 * 1024 * 1024, 0),
            Err(HmbError::InvalidPageSize { page_size: 0 })
        );
        assert_eq!(
            negotiate_hmb_size(caps, 64 * 1024 * 1024, 3000),
            Err(HmbError::InvalidPageSize { page_size: 3000 })
        );
    }

    #[test]
    fn descriptor_bounds_alignment_and_overflow_safety() {
        assert_eq!(HmbDescriptor::new(0x1000, 0), Err(HmbError::ZeroDescriptor));
        assert_eq!(
            HmbDescriptor::new(0x1001, 4),
            Err(HmbError::MisalignedBufferAddress { addr: 0x1001 })
        );
        assert_eq!(
            HmbDescriptor::new(u64::MAX & !0xFFF, 2),
            Err(HmbError::SizeOverflow)
        );

        let mut buf = [0u8; 32];
        assert_eq!(
            HmbDescriptor::encode_list(&[], 0, 0, &mut buf),
            Err(HmbError::EmptyDescriptorList)
        );

        let d0 = HmbDescriptor::new(0x10_0000, u32::MAX).unwrap();
        let d1 = HmbDescriptor::new(0x20_0000, 1).unwrap();
        assert_eq!(
            HmbDescriptor::encode_list(&[d0, d1], 0, 0, &mut buf),
            Err(HmbError::SizeOverflow)
        );

        let small = HmbDescriptor::new(0x10_0000, 4).unwrap();
        assert_eq!(
            HmbDescriptor::encode_list(&[small], 1, 8, &mut buf),
            Err(HmbError::DescriptorBelowMinSize {
                pages: 4,
                min_pages: 8
            })
        );
        assert_eq!(
            HmbDescriptor::encode_list(&[small, small], 1, 0, &mut buf),
            Err(HmbError::TooManyDescriptors { count: 2, max: 1 })
        );
        let mut tiny = [0u8; 15];
        assert_eq!(
            HmbDescriptor::encode_list(&[small], 0, 0, &mut tiny),
            Err(HmbError::BufferTooShort {
                len: 15,
                required: 16
            })
        );

        assert_eq!(
            HmbSetFeaturesCmd::encode_enable(4, 0x1008, 1, false),
            Err(HmbError::MisalignedDescriptorList { addr: 0x1008 })
        );
        assert_eq!(
            HmbSetFeaturesCmd::encode_enable(0, 0x1000, 1, false),
            Err(HmbError::ZeroDescriptor)
        );
        assert_eq!(
            HmbSetFeaturesCmd::encode_enable(4, 0x1000, 0, false),
            Err(HmbError::EmptyDescriptorList)
        );
    }
}
