//! Firecracker / Xen PVH `hvm_start_info` boot protocol parser.
//!
//! Reference: Xen `include/public/arch-x86/hvm/start_info.h` and Firecracker's
//! `linux-loader` PVH direct ELF boot contract.

use core::cell::SyncUnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::error::{KernelError, Result};

/// Expected magic value in `HvmStartInfo::magic` (`"xEn3"` little-endian).
pub const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;

/// E820 / PVH memory-map entry type for usable RAM.
pub const HVM_MEMMAP_TYPE_RAM: u32 = 1;

/// Optional `HvmStartInfo::flags` bit set when handed off from Moss's UEFI EFI-stub (`moss-uefi`).
pub const MOSS_BOOT_FLAG_UEFI: u32 = 1 << 0;

/// Maximum number of PVH memory-map entries copied during early boot.
pub const MAX_MEMMAP_ENTRIES: usize = 128;

/// Maximum kernel command-line length copied during early boot.
pub const MAX_CMDLINE_LEN: usize = 2048;

/// Xen/Firecracker PVH `hvm_start_info` structure passed in physical `EBX` at `_start32`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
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

/// PVH `hvm_memmap_table_entry` describing one physical address range.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HvmMemmapEntry {
    pub addr: u64,
    pub size: u64,
    pub entry_type: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<HvmStartInfo>() == 56);
    assert!(offset_of!(HvmStartInfo, magic) == 0);
    assert!(offset_of!(HvmStartInfo, cmdline_paddr) == 24);
    assert!(offset_of!(HvmStartInfo, rsdp_paddr) == 32);
    assert!(offset_of!(HvmStartInfo, memmap_paddr) == 40);
    assert!(offset_of!(HvmStartInfo, memmap_entries) == 48);
    assert!(size_of::<HvmMemmapEntry>() == 24);
};

/// Parsed, higher-half-resident snapshot of PVH boot metadata.
///
/// Copying out of low physical memory before dropping the identity map guarantees
/// that command-line and memory-map metadata remain safely accessible once `CR3`
/// switches onto the higher-half kernel page tables.
pub struct PvhBootInfo {
    pub version: u32,
    pub flags: u32,
    pub rsdp_paddr: u64,
    pub start_info_paddr: usize,
    pub memmap_paddr: usize,
    pub cmdline_paddr: usize,
    memmap: [HvmMemmapEntry; MAX_MEMMAP_ENTRIES],
    memmap_len: usize,
    cmdline: [u8; MAX_CMDLINE_LEN],
    cmdline_len: usize,
}

impl PvhBootInfo {
    const fn empty() -> Self {
        Self {
            version: 0,
            flags: 0,
            rsdp_paddr: 0,
            start_info_paddr: 0,
            memmap_paddr: 0,
            cmdline_paddr: 0,
            memmap: [HvmMemmapEntry {
                addr: 0,
                size: 0,
                entry_type: 0,
                reserved: 0,
            }; MAX_MEMMAP_ENTRIES],
            memmap_len: 0,
            cmdline: [0; MAX_CMDLINE_LEN],
            cmdline_len: 0,
        }
    }

    pub fn memmap_entries(&self) -> &[HvmMemmapEntry] {
        &self.memmap[..self.memmap_len]
    }

    pub fn cmdline_str(&self) -> &str {
        core::str::from_utf8(&self.cmdline[..self.cmdline_len]).unwrap_or("")
    }

    pub fn cmdline_bytes_len(&self) -> usize {
        self.cmdline_len
    }

    pub fn is_uefi_boot(&self) -> bool {
        (self.flags & MOSS_BOOT_FLAG_UEFI) != 0
    }
}

static PVH_INFO_READY: AtomicBool = AtomicBool::new(false);
static PVH_INFO: SyncUnsafeCell<PvhBootInfo> = SyncUnsafeCell::new(PvhBootInfo::empty());

/// Parses `hvm_start_info` at physical address `pvh_start_info_pa` while the
/// early 1 GiB identity mapping is still active, storing a higher-half copy in
/// `PVH_INFO`.
///
/// # Safety
/// Must be called once during early single-core boot while `[0, 1 GiB)` is
/// identity-mapped.
pub unsafe fn parse_and_store(pvh_start_info_pa: usize) -> Result<&'static PvhBootInfo> {
    if pvh_start_info_pa == 0 {
        return Err(KernelError::InvalidValue);
    }

    // SAFETY: Identity map covers low physical RAM where Firecracker places PVH tables.
    let raw_info = unsafe { core::ptr::read_unaligned(pvh_start_info_pa as *const HvmStartInfo) };

    if raw_info.magic != XEN_HVM_START_MAGIC_VALUE {
        return Err(KernelError::InvalidValue);
    }

    let mut parsed = PvhBootInfo::empty();
    parsed.version = raw_info.version;
    parsed.flags = raw_info.flags;
    parsed.rsdp_paddr = raw_info.rsdp_paddr;
    parsed.start_info_paddr = pvh_start_info_pa;

    // Copy memory map table if version >= 1 and memmap_paddr is present.
    if raw_info.version >= 1 && raw_info.memmap_paddr != 0 && raw_info.memmap_entries > 0 {
        parsed.memmap_paddr = raw_info.memmap_paddr as usize;
        let count = (raw_info.memmap_entries as usize).min(MAX_MEMMAP_ENTRIES);
        let base_ptr = raw_info.memmap_paddr as *const HvmMemmapEntry;
        for (i, slot) in parsed.memmap.iter_mut().enumerate().take(count) {
            *slot = unsafe { core::ptr::read_unaligned(base_ptr.add(i)) };
        }
        parsed.memmap_len = count;
    }

    // Copy NUL-terminated kernel command line if present.
    if raw_info.cmdline_paddr != 0 {
        parsed.cmdline_paddr = raw_info.cmdline_paddr as usize;
        let mut ptr = raw_info.cmdline_paddr as *const u8;
        let mut len = 0;
        while len < MAX_CMDLINE_LEN {
            let b = unsafe { ptr.read() };
            if b == 0 {
                break;
            }
            parsed.cmdline[len] = b;
            len += 1;
            ptr = unsafe { ptr.add(1) };
        }
        parsed.cmdline_len = len;
    }

    // SAFETY: Single-core early boot initialization before `PVH_INFO_READY` is published.
    unsafe {
        PVH_INFO.get().write(parsed);
    }
    PVH_INFO_READY.store(true, Ordering::Release);

    Ok(unsafe { &*PVH_INFO.get() })
}

/// Returns the parsed kernel command line, if PVH boot info was initialized.
pub fn get_cmdline() -> Option<&'static str> {
    if !PVH_INFO_READY.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `PVH_INFO` is immutable once `PVH_INFO_READY` is true.
    Some(unsafe { (&*PVH_INFO.get()).cmdline_str() })
}

/// Returns the parsed PVH physical memory map entries, if PVH boot info was initialized.
pub fn memmap_entries() -> &'static [HvmMemmapEntry] {
    if !PVH_INFO_READY.load(Ordering::Acquire) {
        return &[];
    }
    // SAFETY: `PVH_INFO` is immutable once `PVH_INFO_READY` is true.
    unsafe { (&*PVH_INFO.get()).memmap_entries() }
}

/// Returns `true` when Moss was booted via the UEFI EFI-stub (`moss-uefi`).
pub fn is_uefi_boot() -> bool {
    if !PVH_INFO_READY.load(Ordering::Acquire) {
        return false;
    }
    // SAFETY: `PVH_INFO` is immutable once `PVH_INFO_READY` is true.
    unsafe { (&*PVH_INFO.get()).is_uefi_boot() }
}
