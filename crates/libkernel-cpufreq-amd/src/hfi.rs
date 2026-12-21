//! Pure-safe AMD Hardware Feedback Interface (`AMDI0104`) PCC shared-memory
//! ranking table parser.
//!
//! Reference: Linux `v7.4` `drivers/platform/x86/amd/hfi/hfi.c`.

/// ACPI HID for AMD Hardware Feedback Interface (`AMDI0104`).
pub const AMD_HFI_ACPI_HID: &str = "AMDI0104";
/// CPUID leaf advertising AMD heterogeneous ranking support (`0x8000_0027`).
pub const AMD_HETERO_CPUID_27: u32 = 0x8000_0027;
/// Minimum supported ranking table version.
pub const AMD_HETERO_RANKING_TABLE_MIN_VER: u8 = 2;
/// Maximum supported ranking table version.
pub const AMD_HETERO_RANKING_TABLE_MAX_VER: u8 = 3;
/// ACPI PCCT extended shared-memory signature (`"PCC\0"` in LE).
pub const PCC_SIGNATURE: u32 = 0x5043_4300;
/// Size of `struct acpi_pcct_ext_pcc_shared_memory` (16 bytes: signature,
/// flags, length, command) + 8 metadata bytes (`version`, `n_logical_processors`,
/// `n_capabilities`, `table_update_context`, `n_bitmaps`, `reserved[3]`).
pub const AMD_HFI_HEADER_LEN: usize = 24;

/// Errors returned while validating an AMD HFI PCC ranking table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdHfiError {
    /// Input buffer shorter than required header or table payload.
    Truncated,
    /// Shared-memory header signature did not match `PCC_SIGNATURE`.
    InvalidSignature,
    /// Ranking table version outside `2..=3`.
    UnsupportedVersion(u8),
    /// Bitmap count or entry index overflows buffer bounds.
    BoundsOverflow,
}

/// Decoded AMD HFI PCC shared-memory ranking table header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdHfiHeader {
    /// Table format version (`2` or `3`).
    pub version_number: u8,
    /// Number of logical processors described in the table.
    pub n_logical_processors: u8,
    /// Number of ranking dimensions (workload classes).
    pub n_capabilities: u8,
    /// Command/update context byte from the subspace.
    pub table_update_context: u8,
    /// Number of 32-bit APIC-ID enablement bitmap words at `table_data[0..n_bitmaps]`.
    pub n_bitmaps: u8,
}

/// Performance and efficiency ranking pair for one workload class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdHfiClassCap {
    /// Unitless performance capability score.
    pub perf: u32,
    /// Unitless power-efficiency capability score.
    pub eff: u32,
}

/// Parses and bounds-checks an AMD HFI PCC shared-memory ranking table header.
///
/// Enforces the same `struct_size` overflow check Linux `v7.4` uses so a
/// malicious/corrupt firmware `n_bitmaps` cannot push reads past `shmem`.
pub fn parse_amd_hfi_header(shmem: &[u8]) -> Result<AmdHfiHeader, AmdHfiError> {
    if shmem.len() < AMD_HFI_HEADER_LEN {
        return Err(AmdHfiError::Truncated);
    }
    let sig = u32::from_le_bytes([shmem[0], shmem[1], shmem[2], shmem[3]]);
    if sig != PCC_SIGNATURE {
        return Err(AmdHfiError::InvalidSignature);
    }
    let version_number = shmem[16];
    if !(AMD_HETERO_RANKING_TABLE_MIN_VER..=AMD_HETERO_RANKING_TABLE_MAX_VER)
        .contains(&version_number)
    {
        return Err(AmdHfiError::UnsupportedVersion(version_number));
    }
    let n_logical_processors = shmem[17];
    let n_capabilities = shmem[18];
    let table_update_context = shmem[19];
    let n_bitmaps = shmem[20];

    let bitmap_bytes = (n_bitmaps as usize)
        .checked_mul(4)
        .ok_or(AmdHfiError::BoundsOverflow)?;
    let min_len = AMD_HFI_HEADER_LEN
        .checked_add(bitmap_bytes)
        .ok_or(AmdHfiError::BoundsOverflow)?;
    if min_len > shmem.len() {
        return Err(AmdHfiError::BoundsOverflow);
    }

    Ok(AmdHfiHeader {
        version_number,
        n_logical_processors,
        n_capabilities,
        table_update_context,
        n_bitmaps,
    })
}

/// Checks whether `apic_id` is enabled in the ranking table's bitmap words.
pub fn hfi_apic_enabled(
    shmem: &[u8],
    hdr: AmdHfiHeader,
    apic_id: u32,
) -> Result<bool, AmdHfiError> {
    let word_idx = (apic_id / 32) as usize;
    let bit_idx = apic_id % 32;
    if word_idx >= hdr.n_bitmaps as usize {
        return Ok(false);
    }
    let off = AMD_HFI_HEADER_LEN
        .checked_add(word_idx.checked_mul(4).ok_or(AmdHfiError::BoundsOverflow)?)
        .ok_or(AmdHfiError::BoundsOverflow)?;
    let end = off.checked_add(4).ok_or(AmdHfiError::BoundsOverflow)?;
    if end > shmem.len() {
        return Err(AmdHfiError::Truncated);
    }
    let word = u32::from_le_bytes([shmem[off], shmem[off + 1], shmem[off + 2], shmem[off + 3]]);
    Ok((word & (1u32 << bit_idx)) != 0)
}

/// Parses one `(perf, eff)` capability entry immediately following the bitmaps
/// at `(cpu_slot, class_idx)`.
pub fn parse_amd_hfi_class_cap(
    shmem: &[u8],
    hdr: AmdHfiHeader,
    cpu_slot: usize,
    class_idx: usize,
) -> Result<AmdHfiClassCap, AmdHfiError> {
    if cpu_slot >= hdr.n_logical_processors as usize || class_idx >= hdr.n_capabilities as usize {
        return Err(AmdHfiError::BoundsOverflow);
    }
    let bitmap_bytes = (hdr.n_bitmaps as usize)
        .checked_mul(4)
        .ok_or(AmdHfiError::BoundsOverflow)?;
    let per_cpu_bytes = (hdr.n_capabilities as usize)
        .checked_mul(8)
        .ok_or(AmdHfiError::BoundsOverflow)?;
    let off = AMD_HFI_HEADER_LEN
        .checked_add(bitmap_bytes)
        .and_then(|x| x.checked_add(cpu_slot.checked_mul(per_cpu_bytes)?))
        .and_then(|x| x.checked_add(class_idx.checked_mul(8)?))
        .ok_or(AmdHfiError::BoundsOverflow)?;
    let end = off.checked_add(8).ok_or(AmdHfiError::BoundsOverflow)?;
    if end > shmem.len() {
        return Err(AmdHfiError::Truncated);
    }
    Ok(AmdHfiClassCap {
        perf: u32::from_le_bytes([shmem[off], shmem[off + 1], shmem[off + 2], shmem[off + 3]]),
        eff: u32::from_le_bytes([
            shmem[off + 4],
            shmem[off + 5],
            shmem[off + 6],
            shmem[off + 7],
        ]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_and_reject_bad_hfi_tables() {
        let mut buf = [0u8; 44];
        buf[0..4].copy_from_slice(&PCC_SIGNATURE.to_le_bytes());
        // Bytes 4..16: flags, length, command (must not be parsed as metadata).
        buf[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        buf[16] = 3; // version
        buf[17] = 2; // n_logical_processors
        buf[18] = 1; // n_capabilities
        buf[19] = 7; // table_update_context
        buf[20] = 1; // n_bitmaps
        // Bitmap word 0 at offset 24: APIC IDs 0 and 2 enabled
        buf[24..28].copy_from_slice(&0b0101u32.to_le_bytes());
        // Slot 0 class 0: perf=180, eff=120
        buf[28..32].copy_from_slice(&180u32.to_le_bytes());
        buf[32..36].copy_from_slice(&120u32.to_le_bytes());
        // Slot 1 class 0: perf=110, eff=200
        buf[36..40].copy_from_slice(&110u32.to_le_bytes());
        buf[40..44].copy_from_slice(&200u32.to_le_bytes());

        let hdr = parse_amd_hfi_header(&buf).unwrap();
        assert_eq!(hdr.table_update_context, 7);
        assert_eq!(hfi_apic_enabled(&buf, hdr, 0), Ok(true));
        assert_eq!(hfi_apic_enabled(&buf, hdr, 1), Ok(false));
        assert_eq!(hfi_apic_enabled(&buf, hdr, 2), Ok(true));
        assert_eq!(hfi_apic_enabled(&buf, hdr, 99), Ok(false));
        assert_eq!(
            parse_amd_hfi_class_cap(&buf, hdr, 1, 0),
            Ok(AmdHfiClassCap {
                perf: 110,
                eff: 200
            })
        );
        assert_eq!(
            parse_amd_hfi_class_cap(&buf, hdr, 2, 0),
            Err(AmdHfiError::BoundsOverflow)
        );

        // Corrupt n_bitmaps beyond buffer fails closed.
        buf[20] = 20;
        assert_eq!(parse_amd_hfi_header(&buf), Err(AmdHfiError::BoundsOverflow));
        // Wrong version fails closed.
        buf[20] = 1;
        buf[16] = 1;
        assert_eq!(
            parse_amd_hfi_header(&buf),
            Err(AmdHfiError::UnsupportedVersion(1))
        );
        // Wrong signature fails closed.
        buf[0] = 0xFF;
        assert_eq!(
            parse_amd_hfi_header(&buf),
            Err(AmdHfiError::InvalidSignature)
        );
    }
}
