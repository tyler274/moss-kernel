//! Intel Hardware Feedback Interface (`HFI`) and Thread Director table parser.
//!
//! Layouts and scaling match Linux `v7.4` `drivers/thermal/intel/intel_hfi.c`
//! and `arch/x86/include/asm/msr-index.h`.

/// `MSR_IA32_HW_FEEDBACK_PTR` — physical base address of the HFI table.
pub const MSR_IA32_HW_FEEDBACK_PTR: u32 = 0x0000_17D0;
/// `MSR_IA32_HW_FEEDBACK_CONFIG` — enables HFI reporting (`bit 0`).
pub const MSR_IA32_HW_FEEDBACK_CONFIG: u32 = 0x0000_17D1;

/// `MSR_IA32_HW_FEEDBACK_PTR[0]`: table pointer valid bit.
pub const HW_FEEDBACK_PTR_VALID_BIT: u64 = 1 << 0;
/// Mask extracting the 4 KiB-aligned physical address from `MSR_IA32_HW_FEEDBACK_PTR`.
pub const HW_FEEDBACK_PTR_ADDR_MASK: u64 = !0x0FFF_u64;
/// `MSR_IA32_HW_FEEDBACK_CONFIG[0]`: enable HFI bit.
pub const HW_FEEDBACK_CONFIG_HFI_ENABLE_BIT: u64 = 1 << 0;

/// Architectural HFI table page size (4 KiB).
pub const HFI_PAGE_SIZE: usize = 4096;
/// Size of the leading `u64` timestamp at offset `0` of the HFI table.
pub const HFI_TIMESTAMP_SIZE: usize = 8;

/// Maximum number of Thread Director workload classes decoded per row.
pub const MAX_HFI_CLASSES: usize = 4;

/// Errors returned when validating or parsing an HFI table or MSR configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HfiError {
    /// Hardware does not advertise mandatory HFI performance capability.
    UnsupportedFeatures,
    /// Table physical address is not 4 KiB-aligned or is zero.
    UnalignedTablePtr,
    /// Table slice is shorter than required for timestamp, header, or CPU row.
    TruncatedTable,
    /// CPU row index is negative or outside the table bounds.
    InvalidCpuIndex,
    /// Computing byte offsets or page count overflowed `usize`.
    OffsetOverflow,
}

/// Decoded `CPUID.6.EDX` HFI capability metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiFeatures {
    /// Bit 0: performance capability column is present.
    pub perf_supported: bool,
    /// Bit 1: energy-efficiency capability column is present.
    pub ee_supported: bool,
    /// Number of 4 KiB pages occupied by the HFI table (`table_pages + 1`).
    pub nr_table_pages: usize,
    /// Table header size in bytes (rounded up to a multiple of 8).
    pub hdr_size: usize,
    /// Per-CPU row stride in bytes (rounded up to a multiple of 8).
    pub cpu_stride: usize,
    /// Signed HFI row index for the queried logical processor (`CPUID.6.EDX[31:16]`).
    pub cpu_index: i16,
}

impl HfiFeatures {
    /// Parses `CPUID.6.EDX` using Linux `v7.4` `hfi_parse_features()` rules.
    pub const fn from_cpuid6_edx(edx: u32) -> Result<Self, HfiError> {
        let caps_bits = (edx & 0x03) as u8;
        let perf_supported = (caps_bits & 0x01) != 0;
        let ee_supported = (caps_bits & 0x02) != 0;
        if !perf_supported {
            return Err(HfiError::UnsupportedFeatures);
        }

        let nr_caps = caps_bits.count_ones() as usize;
        let table_pages_raw = ((edx >> 8) & 0x0F) as usize;
        let nr_table_pages = table_pages_raw + 1;
        let rounded = nr_caps.div_ceil(8) * 8;
        let cpu_index = (edx >> 16) as i16;

        Ok(Self {
            perf_supported,
            ee_supported,
            nr_table_pages,
            hdr_size: rounded,
            cpu_stride: rounded,
            cpu_index,
        })
    }

    /// Total HFI table size in bytes (`nr_table_pages * 4096`).
    pub const fn table_len_bytes(&self) -> Result<usize, HfiError> {
        match self.nr_table_pages.checked_mul(HFI_PAGE_SIZE) {
            Some(v) => Ok(v),
            None => Err(HfiError::OffsetOverflow),
        }
    }
}

/// Encodes `MSR_IA32_HW_FEEDBACK_PTR` for a 4 KiB-aligned non-zero physical address.
pub const fn encode_hw_feedback_ptr(phys_addr: u64, valid: bool) -> Result<u64, HfiError> {
    if phys_addr == 0 || (phys_addr & 0x0FFF) != 0 {
        return Err(HfiError::UnalignedTablePtr);
    }
    Ok((phys_addr & HW_FEEDBACK_PTR_ADDR_MASK) | if valid { HW_FEEDBACK_PTR_VALID_BIT } else { 0 })
}

/// Decoded HFI table header (`struct hfi_hdr`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiHeader {
    /// Non-zero when hardware updated performance capabilities.
    pub perf_updated: u8,
    /// Non-zero when hardware updated energy-efficiency capabilities.
    pub ee_updated: u8,
}

/// Single-class performance and energy-efficiency capability row (`struct hfi_cpu_data`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiCpuData {
    /// Unitless performance capability (`0..=255`).
    pub perf_cap: u8,
    /// Unitless energy-efficiency capability (`0..=255`).
    pub ee_cap: u8,
}

impl HfiCpuData {
    /// Scales `perf_cap` to `[0, 1020]` (`perf_cap << 2`), matching Linux `intel_hfi.c`.
    #[must_use]
    pub const fn scale_perf_1024(self) -> u16 {
        (self.perf_cap as u16) << 2
    }

    /// Scales `ee_cap` to `[0, 1020]` (`ee_cap << 2`), matching Linux `intel_hfi.c`.
    #[must_use]
    pub const fn scale_ee_1024(self) -> u16 {
        (self.ee_cap as u16) << 2
    }
}

/// Decoded Intel Thread Director multi-class entry for a single CPU row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiClassRow {
    /// Number of valid workload classes populated in `classes`.
    pub class_count: usize,
    /// Per-class `(perf_cap, ee_cap)` entries.
    pub classes: [HfiCpuData; MAX_HFI_CLASSES],
}

/// Parsed view of the leading fields of an HFI table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiTableHeaderView {
    /// Monotonic update timestamp (`u64` at byte offset `0`).
    pub timestamp: u64,
    /// Header update-indicator flags immediately following the timestamp.
    pub header: HfiHeader,
    /// Byte offset where CPU row `0` begins.
    pub data_offset: usize,
}

/// Parses the timestamp and header from a raw HFI table byte slice.
pub fn parse_hfi_header(
    table: &[u8],
    features: &HfiFeatures,
) -> Result<HfiTableHeaderView, HfiError> {
    if !features.perf_supported || features.hdr_size == 0 || features.cpu_stride == 0 {
        return Err(HfiError::UnsupportedFeatures);
    }
    let data_offset = HFI_TIMESTAMP_SIZE
        .checked_add(features.hdr_size)
        .ok_or(HfiError::OffsetOverflow)?;
    if table.len() < data_offset {
        return Err(HfiError::TruncatedTable);
    }

    let mut ts_bytes = [0_u8; 8];
    ts_bytes.copy_from_slice(&table[..8]);
    let timestamp = u64::from_le_bytes(ts_bytes);
    let perf_updated = table[HFI_TIMESTAMP_SIZE];
    let ee_updated = if features.ee_supported && features.hdr_size >= 2 {
        table[HFI_TIMESTAMP_SIZE + 1]
    } else {
        0
    };

    Ok(HfiTableHeaderView {
        timestamp,
        header: HfiHeader {
            perf_updated,
            ee_updated,
        },
        data_offset,
    })
}

/// Parses a single logical CPU's `(perf_cap, ee_cap)` entry at `cpu_index`.
pub fn parse_hfi_cpu_entry(
    table: &[u8],
    features: &HfiFeatures,
    cpu_index: i16,
) -> Result<(u64, HfiCpuData), HfiError> {
    if cpu_index < 0 {
        return Err(HfiError::InvalidCpuIndex);
    }
    let hdr = parse_hfi_header(table, features)?;
    let row_off = (cpu_index as usize)
        .checked_mul(features.cpu_stride)
        .and_then(|o| hdr.data_offset.checked_add(o))
        .ok_or(HfiError::OffsetOverflow)?;
    let row_end = row_off
        .checked_add(features.cpu_stride)
        .ok_or(HfiError::OffsetOverflow)?;
    if row_end > table.len() {
        return Err(HfiError::TruncatedTable);
    }

    let perf_cap = table[row_off];
    let ee_cap = if features.ee_supported && features.cpu_stride >= 2 {
        table[row_off + 1]
    } else {
        0
    };

    Ok((hdr.timestamp, HfiCpuData { perf_cap, ee_cap }))
}

/// Parses up to `num_classes` Intel Thread Director workload classes for `cpu_index`.
pub fn parse_hfi_thread_director_row(
    table: &[u8],
    features: &HfiFeatures,
    cpu_index: i16,
    num_classes: usize,
) -> Result<(u64, HfiClassRow), HfiError> {
    if cpu_index < 0 {
        return Err(HfiError::InvalidCpuIndex);
    }
    if num_classes == 0 || num_classes > MAX_HFI_CLASSES {
        return Err(HfiError::UnsupportedFeatures);
    }
    let bytes_per_class = if features.ee_supported { 2 } else { 1 };
    let needed = num_classes
        .checked_mul(bytes_per_class)
        .ok_or(HfiError::OffsetOverflow)?;
    if needed > features.cpu_stride {
        return Err(HfiError::TruncatedTable);
    }

    let hdr = parse_hfi_header(table, features)?;
    let row_off = (cpu_index as usize)
        .checked_mul(features.cpu_stride)
        .and_then(|o| hdr.data_offset.checked_add(o))
        .ok_or(HfiError::OffsetOverflow)?;
    let row_end = row_off
        .checked_add(features.cpu_stride)
        .ok_or(HfiError::OffsetOverflow)?;
    if row_end > table.len() {
        return Err(HfiError::TruncatedTable);
    }

    let mut row = HfiClassRow {
        class_count: num_classes,
        classes: [HfiCpuData::default(); MAX_HFI_CLASSES],
    };
    let mut c = 0;
    while c < num_classes {
        let base = row_off + c * bytes_per_class;
        let perf_cap = table[base];
        let ee_cap = if features.ee_supported {
            table[base + 1]
        } else {
            0
        };
        row.classes[c] = HfiCpuData { perf_cap, ee_cap };
        c += 1;
    }

    Ok((hdr.timestamp, row))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hfi_features_header_cpu_and_classes() {
        // perf + ee enabled, table_pages=0 (1 page), cpu_index=2
        let edx: u32 = 0x03 | (2 << 16);
        let feats = HfiFeatures::from_cpuid6_edx(edx).unwrap();
        assert!(feats.perf_supported);
        assert!(feats.ee_supported);
        assert_eq!(feats.nr_table_pages, 1);
        assert_eq!(feats.hdr_size, 8);
        assert_eq!(feats.cpu_stride, 8);
        assert_eq!(feats.cpu_index, 2);
        assert_eq!(feats.table_len_bytes(), Ok(4096));

        let mut table = [0_u8; 64];
        table[..8].copy_from_slice(&0x1234_5678_9ABC_DEF0_u64.to_le_bytes());
        table[8] = 1; // perf_updated
        table[9] = 1; // ee_updated
        // Row 2 starts at offset 8 + 8 + 2 * 8 = 32
        table[32] = 200; // class 0 perf
        table[33] = 120; // class 0 ee
        table[34] = 180; // class 1 perf
        table[35] = 240; // class 1 ee

        let hdr = parse_hfi_header(&table, &feats).unwrap();
        assert_eq!(hdr.timestamp, 0x1234_5678_9ABC_DEF0);
        assert_eq!(hdr.header.perf_updated, 1);
        assert_eq!(hdr.header.ee_updated, 1);

        let (ts, cpu2) = parse_hfi_cpu_entry(&table, &feats, 2).unwrap();
        assert_eq!(ts, hdr.timestamp);
        assert_eq!(cpu2.perf_cap, 200);
        assert_eq!(cpu2.ee_cap, 120);
        assert_eq!(cpu2.scale_perf_1024(), 800);
        assert_eq!(cpu2.scale_ee_1024(), 480);

        let (_, td) = parse_hfi_thread_director_row(&table, &feats, 2, 2).unwrap();
        assert_eq!(td.class_count, 2);
        assert_eq!(td.classes[1].perf_cap, 180);
        assert_eq!(td.classes[1].ee_cap, 240);

        assert_eq!(
            parse_hfi_cpu_entry(&table, &feats, -1),
            Err(HfiError::InvalidCpuIndex)
        );
        assert_eq!(
            parse_hfi_cpu_entry(&table, &feats, 10),
            Err(HfiError::TruncatedTable)
        );
    }

    #[test]
    fn rejects_unsupported_features_and_unaligned_ptr() {
        assert_eq!(
            HfiFeatures::from_cpuid6_edx(0x02),
            Err(HfiError::UnsupportedFeatures)
        );
        assert_eq!(
            encode_hw_feedback_ptr(0, true),
            Err(HfiError::UnalignedTablePtr)
        );
        assert_eq!(
            encode_hw_feedback_ptr(0x1001, true),
            Err(HfiError::UnalignedTablePtr)
        );
        assert_eq!(encode_hw_feedback_ptr(0x2000, true), Ok(0x2001));
    }
}
