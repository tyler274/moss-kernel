//! Pure-safe Xen/Firecracker PVH `hvm_start_info` and related boot parsers.
//!
//! Field layouts match Xen `include/public/arch-x86/hvm/start_info.h`,
//! Firecracker's PVH direct boot contract, and Moss's `moss-uefi` handoff.

use core::fmt;

use crate::cursor::{TableCursor, TableError};

/// Expected magic value in `HvmStartInfo::magic` (`"xEn3"` little-endian).
pub const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
/// E820 / PVH memory-map entry type for usable RAM.
pub const HVM_MEMMAP_TYPE_RAM: u32 = 1;
/// Serialized byte size of [`HvmStartInfo`].
pub const HVM_START_INFO_LEN: usize = 56;
/// Serialized byte size of [`HvmMemmapEntry`].
pub const HVM_MEMMAP_ENTRY_LEN: usize = 24;
/// Serialized byte size of [`HvmModlistEntry`].
pub const HVM_MODLIST_ENTRY_LEN: usize = 32;
/// Serialized byte size of [`MossBootKeyHandoff`].
pub const MOSS_BOOT_KEY_HANDOFF_LEN: usize = 64;

/// Parsed PVH `hvm_start_info` descriptor (56 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvmStartInfo {
    /// Magic signature ([`XEN_HVM_START_MAGIC_VALUE`]).
    pub magic: u32,
    /// Protocol version (`>= 1` provides `memmap_paddr` and `memmap_entries`).
    pub version: u32,
    /// Boot flags.
    pub flags: u32,
    /// Number of boot modules in `modlist_paddr`.
    pub nr_modules: u32,
    /// Physical address of module list array.
    pub modlist_paddr: u64,
    /// Physical address of NUL-terminated kernel command line.
    pub cmdline_paddr: u64,
    /// Physical address of ACPI RSDP.
    pub rsdp_paddr: u64,
    /// Physical address of memory-map table.
    pub memmap_paddr: u64,
    /// Number of entries in the memory-map table.
    pub memmap_entries: u32,
    /// Reserved field.
    pub reserved: u32,
}

/// Parsed PVH `hvm_memmap_table_entry` descriptor (24 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvmMemmapEntry {
    /// Starting physical address.
    pub addr: u64,
    /// Length in bytes.
    pub size: u64,
    /// Entry type (`1` = usable RAM).
    pub entry_type: u32,
    /// Reserved field.
    pub reserved: u32,
}

/// Parsed PVH `hvm_modlist_entry` descriptor (32 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HvmModlistEntry {
    /// Starting physical address of module payload.
    pub paddr: u64,
    /// Payload size in bytes.
    pub size: u64,
    /// Optional physical address of module command line.
    pub cmdline_paddr: u64,
    /// Reserved field.
    pub reserved: u64,
}

/// Parsed early-boot TPM2-unsealed root-key handoff record (64 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MossBootKeyHandoff {
    /// Handoff magic value.
    pub magic: u64,
    /// Format version.
    pub version: u32,
    /// Handoff flags.
    pub flags: u32,
    /// Valid key byte count in `key`.
    pub key_len: u32,
    /// TPM2 persistent handle used to unseal the key.
    pub tpm_handle: u32,
    /// TPM2 return code.
    pub tpm_rc: u32,
    /// Reserved field.
    pub reserved: u32,
    /// Raw 32-byte key buffer.
    pub key: [u8; 32],
}

impl fmt::Debug for MossBootKeyHandoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MossBootKeyHandoff")
            .field("magic", &self.magic)
            .field("version", &self.version)
            .field("flags", &self.flags)
            .field("key_len", &self.key_len)
            .field("tpm_handle", &self.tpm_handle)
            .field("tpm_rc", &self.tpm_rc)
            .field("reserved", &self.reserved)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Parses and validates a 56-byte PVH `hvm_start_info` structure.
pub fn parse_hvm_start_info(bytes: &[u8]) -> Result<HvmStartInfo, TableError> {
    let mut c = TableCursor::new(bytes);
    let magic = c.read_u32_le()?;
    if magic != XEN_HVM_START_MAGIC_VALUE {
        return Err(TableError::BadMagic);
    }
    let version = c.read_u32_le()?;
    let flags = c.read_u32_le()?;
    let nr_modules = c.read_u32_le()?;
    let modlist_paddr = c.read_u64_le()?;
    let cmdline_paddr = c.read_u64_le()?;
    let rsdp_paddr = c.read_u64_le()?;
    let memmap_paddr = c.read_u64_le()?;
    let memmap_entries = c.read_u32_le()?;
    let reserved = c.read_u32_le()?;
    Ok(HvmStartInfo {
        magic,
        version,
        flags,
        nr_modules,
        modlist_paddr,
        cmdline_paddr,
        rsdp_paddr,
        memmap_paddr,
        memmap_entries,
        reserved,
    })
}

/// Parses one 24-byte PVH `hvm_memmap_table_entry`.
pub fn parse_memmap_entry(bytes: &[u8]) -> Result<HvmMemmapEntry, TableError> {
    let mut c = TableCursor::new(bytes);
    let addr = c.read_u64_le()?;
    let size = c.read_u64_le()?;
    let entry_type = c.read_u32_le()?;
    let reserved = c.read_u32_le()?;
    Ok(HvmMemmapEntry {
        addr,
        size,
        entry_type,
        reserved,
    })
}

/// Parses one 32-byte PVH `hvm_modlist_entry`.
pub fn parse_modlist_entry(bytes: &[u8]) -> Result<HvmModlistEntry, TableError> {
    let mut c = TableCursor::new(bytes);
    let paddr = c.read_u64_le()?;
    let size = c.read_u64_le()?;
    let cmdline_paddr = c.read_u64_le()?;
    let reserved = c.read_u64_le()?;
    Ok(HvmModlistEntry {
        paddr,
        size,
        cmdline_paddr,
        reserved,
    })
}

/// Parses one 64-byte `MossBootKeyHandoff` record.
pub fn parse_boot_key_handoff(bytes: &[u8]) -> Result<MossBootKeyHandoff, TableError> {
    let mut c = TableCursor::new(bytes);
    let magic = c.read_u64_le()?;
    let version = c.read_u32_le()?;
    let flags = c.read_u32_le()?;
    let key_len = c.read_u32_le()?;
    let tpm_handle = c.read_u32_le()?;
    let tpm_rc = c.read_u32_le()?;
    let reserved = c.read_u32_le()?;
    let key = c.read_array::<32>()?;
    Ok(MossBootKeyHandoff {
        magic,
        version,
        flags,
        key_len,
        tpm_handle,
        tpm_rc,
        reserved,
        key,
    })
}
