//! Pure-safe `#![no_std]` consumer for the `philia093` v1 EFI Configuration
//! Table handoff record (`PHILIA_HANDOFF_GUID`).
//!
//! Decodes and validates the exact 64-byte little-endian `RawBootHandoffV1`
//! record emitted by Sprout / PhiLia093 with IEEE 802.3 CRC-32 verification,
//! strict reserved-bit/word checking, AMD SKINIT SLB bounds validation, and
//! fail-closed policy invariants.

/// Canonical UUID string for the PhiLia093 v1 EFI Configuration Table.
pub const PHILIA_HANDOFF_GUID_STR: &str = "a393b963-0957-4bc2-a214-a0fd4489ebad";

/// UEFI mixed-endian (`EFI_GUID` / `bytes_le`) encoding of [`PHILIA_HANDOFF_GUID_STR`].
pub const PHILIA_HANDOFF_GUID_BYTES: [u8; 16] = [
    0x63, 0xb9, 0x93, 0xa3, 0x57, 0x09, 0xc2, 0x4b, 0xa2, 0x14, 0xa0, 0xfd, 0x44, 0x89, 0xeb, 0xad,
];

/// Fixed magic header tagging a serialized PhiLia093 handoff record.
pub const PHILIA_HANDOFF_MAGIC: [u8; 8] = *b"PL093HND";

/// Supported schema version of the binary handoff record.
pub const PHILIA_HANDOFF_SCHEMA_VERSION: u16 = 1;

/// Exact byte length of `RawBootHandoffV1`.
pub const PHILIA_HANDOFF_BINARY_LEN: usize = 64;

/// Number of leading bytes covered by the trailing IEEE 802.3 CRC-32.
pub const PHILIA_HANDOFF_CRC_RANGE_LEN: usize = 60;

/// AMD SKINIT architectural maximum Secure Loader Block (SLB) size (64 KiB).
pub const SKINIT_MAX_SLB_BYTES: u32 = 64 * 1024;

/// Required physical alignment of the AMD SKINIT SLB base address (64 KiB).
pub const SKINIT_SLB_ALIGNMENT: u64 = 64 * 1024;

/// Exclusive upper bound for an AMD SKINIT SLB physical address (4 GiB).
pub const SKINIT_MAX_SLB_END_PHYS: u64 = 1u64 << 32;

/// `flags` bit: pre-boot DMA locking is active and verified.
pub const PHILIA_FLAG_DMA_LOCKED: u8 = 0x01;
/// `flags` bit: AMD SKINIT DRTM launch was engaged.
pub const PHILIA_FLAG_DRTM_ACTIVE: u8 = 0x02;
/// `flags` bit: policy requires a verified signed `.vdb` driver blocklist.
pub const PHILIA_FLAG_DRIVER_BLOCKLIST_REQUIRED: u8 = 0x04;
/// `flags` bit: verified signed `.vdb` driver blocklist was loaded.
pub const PHILIA_FLAG_DRIVER_BLOCKLIST_LOADED: u8 = 0x08;
/// Reserved `flags` bits (must be zero).
pub const PHILIA_FLAG_RESERVED_MASK: u8 = 0xF0;

/// `acpi_table_flags` bit: firmware advertised an `IVRS` (AMD-Vi) table.
pub const PHILIA_ACPI_IVRS_PRESENT: u32 = 0x01;
/// `acpi_table_flags` bit: firmware advertised a `DMAR` (Intel VT-d) table.
pub const PHILIA_ACPI_DMAR_PRESENT: u32 = 0x02;
/// `acpi_table_flags` bit: firmware located a valid ACPI `RSDP`.
pub const PHILIA_ACPI_RSDP_FOUND: u32 = 0x04;
/// Reserved `acpi_table_flags` bits (must be zero).
pub const PHILIA_ACPI_RESERVED_MASK: u32 = !0x07;

/// Computes the standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB8_8320`,
/// init `0xFFFF_FFFF`, xorout `0xFFFF_FFFF`) over the first `len` bytes of `bytes`.
const fn crc32_ieee_prefix(bytes: &[u8], len: usize) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < len {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Computes the standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB8_8320`,
/// init `0xFFFF_FFFF`, xorout `0xFFFF_FFFF`).
#[must_use]
pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_ieee_prefix(bytes, bytes.len())
}

/// Validates an AMD SKINIT SLB physical address range: non-zero 64 KiB-aligned
/// base, size in `1..=65536`, and overflow-free end `<= 4 GiB`.
#[must_use]
pub const fn validate_slb_range(base_phys: u64, size_bytes: u32) -> bool {
    if size_bytes == 0 || size_bytes > SKINIT_MAX_SLB_BYTES {
        return false;
    }
    if base_phys == 0 || !base_phys.is_multiple_of(SKINIT_SLB_ALIGNMENT) {
        return false;
    }
    match base_phys.checked_add(size_bytes as u64) {
        Some(end) => end <= SKINIT_MAX_SLB_END_PHYS,
        None => false,
    }
}

/// Execution phase reported in `RawBootHandoffV1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PhiliaBootStage {
    /// Early firmware initialization.
    EarlyInit = 0,
    /// Core Isolation evaluation.
    CoreIsolation = 1,
    /// Signed UEFI driver loading.
    DriverLoad = 2,
    /// Boot-pool resolution.
    PoolResolve = 3,
    /// Boot entry selection and measurement.
    EntrySelect = 4,
    /// Final verified handoff.
    Handoff = 5,
}

impl PhiliaBootStage {
    const fn from_byte(raw: u8) -> Result<Self, PhiliaHandoffError> {
        match raw {
            0 => Ok(Self::EarlyInit),
            1 => Ok(Self::CoreIsolation),
            2 => Ok(Self::DriverLoad),
            3 => Ok(Self::PoolResolve),
            4 => Ok(Self::EntrySelect),
            5 => Ok(Self::Handoff),
            _ => Err(PhiliaHandoffError::InvalidField),
        }
    }
}

/// UEFI Secure Boot posture reported in `RawBootHandoffV1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PhiliaSecureBootMode {
    /// Secure Boot is disabled.
    Disabled = 0,
    /// Setup Mode.
    Setup = 1,
    /// Audit Mode.
    Audit = 2,
    /// User Mode (enforcing).
    UserEnforcing = 3,
    /// Deployed Mode (enforcing).
    DeployedEnforcing = 4,
}

impl PhiliaSecureBootMode {
    const fn from_byte(raw: u8) -> Result<Self, PhiliaHandoffError> {
        match raw {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::Setup),
            2 => Ok(Self::Audit),
            3 => Ok(Self::UserEnforcing),
            4 => Ok(Self::DeployedEnforcing),
            _ => Err(PhiliaHandoffError::InvalidField),
        }
    }

    /// Returns `true` when firmware actively enforces Secure Boot signatures.
    #[must_use]
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::UserEnforcing | Self::DeployedEnforcing)
    }
}

/// Pre-boot DMA protection policy reported in `RawBootHandoffV1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PhiliaDmaPolicy {
    /// Disabled.
    Disabled = 0,
    /// Best-effort DMA locking.
    BestEffort = 1,
    /// Required DMA locking (fail closed if not locked).
    Required = 2,
}

impl PhiliaDmaPolicy {
    const fn from_byte(raw: u8) -> Result<Self, PhiliaHandoffError> {
        match raw {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::BestEffort),
            2 => Ok(Self::Required),
            _ => Err(PhiliaHandoffError::InvalidField),
        }
    }
}

/// AMD SKINIT DRTM policy reported in `RawBootHandoffV1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PhiliaDrtmPolicy {
    /// Static SRTM only.
    Disabled = 0,
    /// Best-effort SKINIT DRTM.
    BestEffort = 1,
    /// Required SKINIT DRTM (fail closed if inactive or SLB invalid).
    Required = 2,
}

impl PhiliaDrtmPolicy {
    const fn from_byte(raw: u8) -> Result<Self, PhiliaHandoffError> {
        match raw {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::BestEffort),
            2 => Ok(Self::Required),
            _ => Err(PhiliaHandoffError::InvalidField),
        }
    }
}

/// Storage backing kind for the selected boot artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PhiliaBootPoolKind {
    /// FAT32 EFI System Partition.
    Fat32Esp = 0,
    /// Read-only OpenZFS boot pool/dataset/snapshot.
    ZfsBootPool = 1,
}

impl PhiliaBootPoolKind {
    const fn from_byte(raw: u8) -> Result<Self, PhiliaHandoffError> {
        match raw {
            0 => Ok(Self::Fat32Esp),
            1 => Ok(Self::ZfsBootPool),
            _ => Err(PhiliaHandoffError::InvalidField),
        }
    }
}

/// Error returned while parsing or validating a PhiLia093 v1 handoff table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhiliaHandoffError {
    /// Input slice is shorter than [`PHILIA_HANDOFF_BINARY_LEN`].
    BufferTooShort,
    /// Header magic does not match [`PHILIA_HANDOFF_MAGIC`].
    InvalidMagic,
    /// Schema version is unsupported.
    UnsupportedSchema(u16),
    /// Declared `table_len` is not [`PHILIA_HANDOFF_BINARY_LEN`].
    InvalidTableLength(u16),
    /// Trailing IEEE 802.3 CRC-32 did not match bytes `[0..60]`.
    CrcMismatch {
        /// CRC computed from bytes `[0..60]`.
        computed: u32,
        /// CRC recorded in bytes `[60..64]`.
        recorded: u32,
    },
    /// Reserved bits or reserved words were non-zero.
    NonZeroReserved,
    /// An enum discriminant field carried an unrecognized value.
    InvalidField,
    /// Bootloader reported a stage earlier than [`PhiliaBootStage::Handoff`].
    IncompleteStage(PhiliaBootStage),
    /// Required DMA protection was requested without `dma_locked`.
    DmaLockNotSatisfied,
    /// Required DRTM launch was requested without `drtm_active`.
    DrtmNotSatisfied,
    /// SKINIT SLB physical range was invalid when required or populated.
    InvalidSlbRange,
    /// Required signed `.vdb` driver blocklist was not loaded.
    DriverBlocklistNotLoaded,
}

/// Decoded PhiLia093 v1 EFI Configuration Table handoff record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedPhiliaHandoff {
    /// Bootloader major version.
    pub version_major: u16,
    /// Bootloader minor version.
    pub version_minor: u16,
    /// Bootloader patch version.
    pub version_patch: u16,
    /// Boot stage reached at handoff time.
    pub stage: PhiliaBootStage,
    /// Active UEFI Secure Boot posture.
    pub secure_boot: PhiliaSecureBootMode,
    /// Requested pre-boot DMA protection policy.
    pub dma_policy: PhiliaDmaPolicy,
    /// Whether active pre-boot DMA locking was confirmed.
    pub dma_locked: bool,
    /// Requested DRTM launch policy.
    pub drtm_policy: PhiliaDrtmPolicy,
    /// Whether DRTM launch was engaged.
    pub drtm_active: bool,
    /// Storage backing kind for the selected boot artifact.
    pub boot_pool: PhiliaBootPoolKind,
    /// Active TPM 2.0 PCR bank bitmask (`0` when absent).
    pub tpm2_pcr_banks: u32,
    /// Whether policy requires a verified `.vdb` driver blocklist.
    pub driver_blocklist_required: bool,
    /// Whether a verified `.vdb` driver blocklist was loaded.
    pub driver_blocklist_loaded: bool,
    /// Anti-rollback epoch of the loaded `.vdb` blocklist (`0` when unloaded).
    pub driver_blocklist_epoch: u32,
    /// Physical base address of the AMD SKINIT SLB (`0` when absent).
    pub slb_base_phys: u64,
    /// Size of the AMD SKINIT SLB in bytes (`0` when absent).
    pub slb_size_bytes: u32,
    /// Raw `acpi_table_flags` bitmask (`IVRS`, `DMAR`, `RSDP`).
    pub acpi_table_flags: u32,
}

impl ParsedPhiliaHandoff {
    /// Returns `true` if firmware advertised an ACPI `IVRS` (AMD-Vi) table.
    #[must_use]
    pub const fn has_ivrs(self) -> bool {
        (self.acpi_table_flags & PHILIA_ACPI_IVRS_PRESENT) != 0
    }

    /// Returns `true` if firmware advertised an ACPI `DMAR` (Intel VT-d) table.
    #[must_use]
    pub const fn has_dmar(self) -> bool {
        (self.acpi_table_flags & PHILIA_ACPI_DMAR_PRESENT) != 0
    }

    /// Returns `true` if firmware located a valid ACPI `RSDP`.
    #[must_use]
    pub const fn has_rsdp(self) -> bool {
        (self.acpi_table_flags & PHILIA_ACPI_RSDP_FOUND) != 0
    }

    /// Encodes this record back into the exact 64-byte little-endian wire layout.
    #[must_use]
    pub const fn encode_v1(self) -> [u8; PHILIA_HANDOFF_BINARY_LEN] {
        let mut out = [0u8; PHILIA_HANDOFF_BINARY_LEN];
        let mut i = 0;
        while i < 8 {
            out[i] = PHILIA_HANDOFF_MAGIC[i];
            i += 1;
        }
        let schema = PHILIA_HANDOFF_SCHEMA_VERSION.to_le_bytes();
        out[8] = schema[0];
        out[9] = schema[1];
        let len = (PHILIA_HANDOFF_BINARY_LEN as u16).to_le_bytes();
        out[10] = len[0];
        out[11] = len[1];
        let maj = self.version_major.to_le_bytes();
        out[12] = maj[0];
        out[13] = maj[1];
        let min = self.version_minor.to_le_bytes();
        out[14] = min[0];
        out[15] = min[1];
        let pat = self.version_patch.to_le_bytes();
        out[16] = pat[0];
        out[17] = pat[1];
        out[18] = self.stage as u8;
        out[19] = self.secure_boot as u8;
        out[20] = self.dma_policy as u8;
        out[21] = self.drtm_policy as u8;
        out[22] = self.boot_pool as u8;

        let mut flags = 0u8;
        if self.dma_locked {
            flags |= PHILIA_FLAG_DMA_LOCKED;
        }
        if self.drtm_active {
            flags |= PHILIA_FLAG_DRTM_ACTIVE;
        }
        if self.driver_blocklist_required {
            flags |= PHILIA_FLAG_DRIVER_BLOCKLIST_REQUIRED;
        }
        if self.driver_blocklist_loaded {
            flags |= PHILIA_FLAG_DRIVER_BLOCKLIST_LOADED;
        }
        out[23] = flags;

        let pcr = self.tpm2_pcr_banks.to_le_bytes();
        out[24] = pcr[0];
        out[25] = pcr[1];
        out[26] = pcr[2];
        out[27] = pcr[3];
        let epoch = self.driver_blocklist_epoch.to_le_bytes();
        out[28] = epoch[0];
        out[29] = epoch[1];
        out[30] = epoch[2];
        out[31] = epoch[3];
        let slb_base = self.slb_base_phys.to_le_bytes();
        let mut j = 0;
        while j < 8 {
            out[32 + j] = slb_base[j];
            j += 1;
        }
        let slb_size = self.slb_size_bytes.to_le_bytes();
        out[40] = slb_size[0];
        out[41] = slb_size[1];
        out[42] = slb_size[2];
        out[43] = slb_size[3];
        let acpi = (self.acpi_table_flags & !PHILIA_ACPI_RESERVED_MASK).to_le_bytes();
        out[44] = acpi[0];
        out[45] = acpi[1];
        out[46] = acpi[2];
        out[47] = acpi[3];

        let crc_bytes = crc32_ieee_prefix(&out, PHILIA_HANDOFF_CRC_RANGE_LEN).to_le_bytes();
        out[60] = crc_bytes[0];
        out[61] = crc_bytes[1];
        out[62] = crc_bytes[2];
        out[63] = crc_bytes[3];
        out
    }

    /// Validates fail-closed handoff policy invariants.
    pub const fn validate(self) -> Result<(), PhiliaHandoffError> {
        if !matches!(self.stage, PhiliaBootStage::Handoff) {
            return Err(PhiliaHandoffError::IncompleteStage(self.stage));
        }
        if matches!(self.dma_policy, PhiliaDmaPolicy::Required) && !self.dma_locked {
            return Err(PhiliaHandoffError::DmaLockNotSatisfied);
        }
        if matches!(self.drtm_policy, PhiliaDrtmPolicy::Required) && !self.drtm_active {
            return Err(PhiliaHandoffError::DrtmNotSatisfied);
        }
        if (self.drtm_active || self.slb_base_phys != 0 || self.slb_size_bytes != 0)
            && !validate_slb_range(self.slb_base_phys, self.slb_size_bytes)
        {
            return Err(PhiliaHandoffError::InvalidSlbRange);
        }
        if self.driver_blocklist_required && !self.driver_blocklist_loaded {
            return Err(PhiliaHandoffError::DriverBlocklistNotLoaded);
        }
        Ok(())
    }
}

/// Parses and CRC-verifies a raw 64-byte PhiLia093 v1 EFI Configuration Table.
///
/// Checks magic, schema version, exact table length, reserved bits/words, enum
/// discriminants, and IEEE 802.3 CRC-32 over `[0..60]`. Call
/// [`ParsedPhiliaHandoff::validate`] to additionally enforce fail-closed policy
/// requirements.
pub fn parse_philia_handoff_v1(bytes: &[u8]) -> Result<ParsedPhiliaHandoff, PhiliaHandoffError> {
    if bytes.len() < PHILIA_HANDOFF_BINARY_LEN {
        return Err(PhiliaHandoffError::BufferTooShort);
    }
    let frame = &bytes[..PHILIA_HANDOFF_BINARY_LEN];
    if frame[0..8] != PHILIA_HANDOFF_MAGIC {
        return Err(PhiliaHandoffError::InvalidMagic);
    }
    let schema_version = u16::from_le_bytes([frame[8], frame[9]]);
    if schema_version != PHILIA_HANDOFF_SCHEMA_VERSION {
        return Err(PhiliaHandoffError::UnsupportedSchema(schema_version));
    }
    let table_len = u16::from_le_bytes([frame[10], frame[11]]);
    if usize::from(table_len) != PHILIA_HANDOFF_BINARY_LEN {
        return Err(PhiliaHandoffError::InvalidTableLength(table_len));
    }

    let computed = crc32_ieee(&frame[..PHILIA_HANDOFF_CRC_RANGE_LEN]);
    let recorded = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]);
    if computed != recorded {
        return Err(PhiliaHandoffError::CrcMismatch { computed, recorded });
    }

    let flags = frame[23];
    let acpi_table_flags = u32::from_le_bytes([frame[44], frame[45], frame[46], frame[47]]);
    let reserved0 = u32::from_le_bytes([frame[48], frame[49], frame[50], frame[51]]);
    let reserved1 = u32::from_le_bytes([frame[52], frame[53], frame[54], frame[55]]);
    let reserved2 = u32::from_le_bytes([frame[56], frame[57], frame[58], frame[59]]);
    if (flags & PHILIA_FLAG_RESERVED_MASK) != 0
        || (acpi_table_flags & PHILIA_ACPI_RESERVED_MASK) != 0
        || reserved0 != 0
        || reserved1 != 0
        || reserved2 != 0
    {
        return Err(PhiliaHandoffError::NonZeroReserved);
    }

    Ok(ParsedPhiliaHandoff {
        version_major: u16::from_le_bytes([frame[12], frame[13]]),
        version_minor: u16::from_le_bytes([frame[14], frame[15]]),
        version_patch: u16::from_le_bytes([frame[16], frame[17]]),
        stage: PhiliaBootStage::from_byte(frame[18])?,
        secure_boot: PhiliaSecureBootMode::from_byte(frame[19])?,
        dma_policy: PhiliaDmaPolicy::from_byte(frame[20])?,
        dma_locked: (flags & PHILIA_FLAG_DMA_LOCKED) != 0,
        drtm_policy: PhiliaDrtmPolicy::from_byte(frame[21])?,
        drtm_active: (flags & PHILIA_FLAG_DRTM_ACTIVE) != 0,
        boot_pool: PhiliaBootPoolKind::from_byte(frame[22])?,
        tpm2_pcr_banks: u32::from_le_bytes([frame[24], frame[25], frame[26], frame[27]]),
        driver_blocklist_required: (flags & PHILIA_FLAG_DRIVER_BLOCKLIST_REQUIRED) != 0,
        driver_blocklist_loaded: (flags & PHILIA_FLAG_DRIVER_BLOCKLIST_LOADED) != 0,
        driver_blocklist_epoch: u32::from_le_bytes([frame[28], frame[29], frame[30], frame[31]]),
        slb_base_phys: u64::from_le_bytes([
            frame[32], frame[33], frame[34], frame[35], frame[36], frame[37], frame[38], frame[39],
        ]),
        slb_size_bytes: u32::from_le_bytes([frame[40], frame[41], frame[42], frame[43]]),
        acpi_table_flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_handoff() -> ParsedPhiliaHandoff {
        ParsedPhiliaHandoff {
            version_major: 0,
            version_minor: 1,
            version_patch: 0,
            stage: PhiliaBootStage::Handoff,
            secure_boot: PhiliaSecureBootMode::UserEnforcing,
            dma_policy: PhiliaDmaPolicy::Required,
            dma_locked: true,
            drtm_policy: PhiliaDrtmPolicy::Required,
            drtm_active: true,
            boot_pool: PhiliaBootPoolKind::ZfsBootPool,
            tpm2_pcr_banks: 0x0003,
            driver_blocklist_required: true,
            driver_blocklist_loaded: true,
            driver_blocklist_epoch: 7,
            slb_base_phys: 0x0010_0000,
            slb_size_bytes: 32 * 1024,
            acpi_table_flags: PHILIA_ACPI_IVRS_PRESENT | PHILIA_ACPI_RSDP_FOUND,
        }
    }

    #[test]
    fn crc32_matches_ieee_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn roundtrip_and_fail_closed_validation() {
        let h = sample_handoff();
        let raw = h.encode_v1();
        assert_eq!(raw.len(), PHILIA_HANDOFF_BINARY_LEN);
        let parsed = parse_philia_handoff_v1(&raw).unwrap();
        assert_eq!(parsed, h);
        assert!(parsed.has_ivrs());
        assert!(!parsed.has_dmar());
        assert!(parsed.has_rsdp());
        assert!(parsed.secure_boot.is_enforcing());
        assert_eq!(parsed.validate(), Ok(()));

        // Corrupt a payload byte -> CRC mismatch.
        let mut bad_crc = raw;
        bad_crc[24] ^= 0x01;
        assert!(matches!(
            parse_philia_handoff_v1(&bad_crc),
            Err(PhiliaHandoffError::CrcMismatch { .. })
        ));

        // Set a reserved flag bit and recompute CRC -> NonZeroReserved.
        let mut bad_res = raw;
        bad_res[23] |= 0x10;
        let crc = crc32_ieee(&bad_res[..PHILIA_HANDOFF_CRC_RANGE_LEN]);
        bad_res[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            parse_philia_handoff_v1(&bad_res),
            Err(PhiliaHandoffError::NonZeroReserved)
        );

        // Fail-closed policy checks.
        let mut no_dma = h;
        no_dma.dma_locked = false;
        assert_eq!(
            no_dma.validate(),
            Err(PhiliaHandoffError::DmaLockNotSatisfied)
        );
        let mut bad_slb = h;
        bad_slb.slb_base_phys = 0xFFFF_8000;
        bad_slb.slb_size_bytes = SKINIT_MAX_SLB_BYTES;
        assert_eq!(bad_slb.validate(), Err(PhiliaHandoffError::InvalidSlbRange));
        let mut no_vdb = h;
        no_vdb.driver_blocklist_loaded = false;
        assert_eq!(
            no_vdb.validate(),
            Err(PhiliaHandoffError::DriverBlocklistNotLoaded)
        );
    }

    #[test]
    fn rejects_short_bad_magic_schema_and_length() {
        let raw = sample_handoff().encode_v1();
        assert_eq!(
            parse_philia_handoff_v1(&raw[..63]),
            Err(PhiliaHandoffError::BufferTooShort)
        );
        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        assert_eq!(
            parse_philia_handoff_v1(&bad_magic),
            Err(PhiliaHandoffError::InvalidMagic)
        );
        let mut bad_schema = raw;
        bad_schema[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            parse_philia_handoff_v1(&bad_schema),
            Err(PhiliaHandoffError::UnsupportedSchema(2))
        );
        let mut bad_len = raw;
        bad_len[10..12].copy_from_slice(&128u16.to_le_bytes());
        assert_eq!(
            parse_philia_handoff_v1(&bad_len),
            Err(PhiliaHandoffError::InvalidTableLength(128))
        );
    }
}
