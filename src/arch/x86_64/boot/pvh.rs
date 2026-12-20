//! Firecracker / Xen PVH `hvm_start_info` boot protocol parser.
//!
//! Reference: Xen `include/public/arch-x86/hvm/start_info.h` and Firecracker's
//! `linux-loader` PVH direct ELF boot contract. All wire decoding is delegated
//! to the pure-safe `#![forbid(unsafe_code)]` [`moss_fw_tables::pvh`] module.

#![deny(clippy::undocumented_unsafe_blocks)]

use core::cell::SyncUnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::error::{KernelError, Result};
use moss_fw_tables::pvh::{
    HVM_MEMMAP_ENTRY_LEN, HVM_MODLIST_ENTRY_LEN, HVM_START_INFO_LEN, MOSS_BOOT_KEY_HANDOFF_LEN,
    parse_boot_key_handoff, parse_hvm_start_info, parse_memmap_entry, parse_modlist_entry,
};
pub use moss_fw_tables::pvh::{HVM_MEMMAP_TYPE_RAM, HvmMemmapEntry, MossBootKeyHandoff};

/// Optional `HvmStartInfo::flags` bit set when handed off from Moss's UEFI EFI-stub (`moss-uefi`).
pub const MOSS_BOOT_FLAG_UEFI: u32 = 1 << 0;

/// Optional `HvmStartInfo::flags` bit indicating `modlist[0]` carries a `MossBootKeyHandoff`.
pub const MOSS_BOOT_FLAG_BOOT_KEY: u32 = 1 << 1;

/// Maximum number of PVH memory-map entries copied during early boot.
pub const MAX_MEMMAP_ENTRIES: usize = 128;

/// Maximum kernel command-line length copied during early boot.
pub const MAX_CMDLINE_LEN: usize = 2048;

/// Upper bound of the early bootstrap 4 GiB identity mapping (`start.S` `PML4[0]`).
const EARLY_IDENTITY_LIMIT: usize = 0x1_0000_0000;

const EMPTY_BOOT_KEY: MossBootKeyHandoff = MossBootKeyHandoff {
    magic: 0,
    version: 0,
    flags: 0,
    key_len: 0,
    tpm_handle: 0,
    tpm_rc: 0,
    reserved: 0,
    key: [0u8; 32],
};

const _: () = {
    assert!(HVM_START_INFO_LEN == 56);
    assert!(HVM_MEMMAP_ENTRY_LEN == 24);
    assert!(HVM_MODLIST_ENTRY_LEN == 32);
    assert!(MOSS_BOOT_KEY_HANDOFF_LEN == 64);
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
static BOOT_KEY_PRESENT: AtomicBool = AtomicBool::new(false);
static BOOT_KEY_HANDOFF: SyncUnsafeCell<MossBootKeyHandoff> = SyncUnsafeCell::new(EMPTY_BOOT_KEY);

#[inline]
fn range_in_early_identity(pa: usize, len: usize) -> bool {
    pa != 0
        && len > 0
        && pa
            .checked_add(len)
            .is_some_and(|end| end <= EARLY_IDENTITY_LIMIT)
}

/// Copies `dst.len()` volatile bytes from early identity-mapped physical memory.
///
/// # Safety
/// Must only be called while `[0, EARLY_IDENTITY_LIMIT)` is identity-mapped
/// and `pa` references readable boot metadata.
unsafe fn read_phys_bytes(pa: usize, dst: &mut [u8]) -> bool {
    if !range_in_early_identity(pa, dst.len()) {
        return false;
    }
    let src = ptr::with_exposed_provenance::<u8>(pa);
    for (i, slot) in dst.iter_mut().enumerate() {
        // SAFETY: `range_in_early_identity` bounds `pa + i < EARLY_IDENTITY_LIMIT`
        // without overflow, and caller guarantees the early boot range is readable.
        *slot = unsafe { src.add(i).read_volatile() };
    }
    true
}

/// Overwrites memory bytes using volatile writes so the compiler cannot elide zeroization.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
unsafe fn volatile_zeroize(ptr: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: Caller guarantees `ptr..ptr.add(len)` is writable.
        unsafe { ptr::write_volatile(ptr.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Parses `hvm_start_info` at physical address `pvh_start_info_pa` while the
/// early 4 GiB identity mapping is still active, storing a higher-half copy in
/// `PVH_INFO`.
///
/// # Safety
/// Must be called once during early single-core boot while `[0, 4 GiB)` is
/// identity-mapped.
pub unsafe fn parse_and_store(pvh_start_info_pa: usize) -> Result<&'static PvhBootInfo> {
    let mut info_buf = [0u8; HVM_START_INFO_LEN];
    // SAFETY: Caller guarantees `[0, EARLY_IDENTITY_LIMIT)` is identity-mapped during early boot.
    if !unsafe { read_phys_bytes(pvh_start_info_pa, &mut info_buf) } {
        return Err(KernelError::InvalidValue);
    }

    let raw_info = parse_hvm_start_info(&info_buf).map_err(|_| KernelError::InvalidValue)?;

    let mut parsed = PvhBootInfo::empty();
    parsed.version = raw_info.version;
    parsed.flags = raw_info.flags;
    parsed.rsdp_paddr = raw_info.rsdp_paddr;
    parsed.start_info_paddr = pvh_start_info_pa;

    // Copy memory map table if version >= 1 and memmap_paddr is present.
    if raw_info.version >= 1
        && raw_info.memmap_paddr != 0
        && raw_info.memmap_entries > 0
        && let Ok(memmap_pa) = usize::try_from(raw_info.memmap_paddr)
    {
        parsed.memmap_paddr = memmap_pa;
        let count = (raw_info.memmap_entries as usize).min(MAX_MEMMAP_ENTRIES);
        let mut entry_buf = [0u8; HVM_MEMMAP_ENTRY_LEN];
        let mut written = 0usize;
        for (i, slot) in parsed.memmap.iter_mut().enumerate().take(count) {
            let Some(off) = i.checked_mul(HVM_MEMMAP_ENTRY_LEN) else {
                break;
            };
            let Some(entry_pa) = memmap_pa.checked_add(off) else {
                break;
            };
            // SAFETY: Early boot identity map covers boot tables within `EARLY_IDENTITY_LIMIT`.
            if !unsafe { read_phys_bytes(entry_pa, &mut entry_buf) } {
                break;
            }
            let Ok(entry) = parse_memmap_entry(&entry_buf) else {
                break;
            };
            *slot = entry;
            written += 1;
        }
        parsed.memmap_len = written;
    }

    // Copy NUL-terminated kernel command line if present.
    if raw_info.cmdline_paddr != 0
        && let Ok(cmdline_pa) = usize::try_from(raw_info.cmdline_paddr)
    {
        parsed.cmdline_paddr = cmdline_pa;
        let mut len = 0usize;
        let mut byte = [0u8; 1];
        while len < MAX_CMDLINE_LEN {
            let Some(addr) = cmdline_pa.checked_add(len) else {
                break;
            };
            // SAFETY: Early boot identity map covers the command-line buffer within bounds.
            if !unsafe { read_phys_bytes(addr, &mut byte) } || byte[0] == 0 {
                break;
            }
            parsed.cmdline[len] = byte[0];
            len += 1;
        }
        parsed.cmdline_len = len;
    }

    // Copy and immediately wipe any early-boot TPM2 key handoff before dropping identity map.
    if (raw_info.flags & MOSS_BOOT_FLAG_BOOT_KEY) != 0
        && raw_info.nr_modules >= 1
        && raw_info.modlist_paddr != 0
        && let Ok(modlist_pa) = usize::try_from(raw_info.modlist_paddr)
    {
        let mut mod_buf = [0u8; HVM_MODLIST_ENTRY_LEN];
        // SAFETY: Identity map covers low physical RAM where `moss-uefi` placed the modlist.
        if unsafe { read_phys_bytes(modlist_pa, &mut mod_buf) }
            && let Ok(mod_entry) = parse_modlist_entry(&mod_buf)
            && mod_entry.paddr != 0
            && mod_entry.size >= MOSS_BOOT_KEY_HANDOFF_LEN as u64
            && let Ok(key_pa) = usize::try_from(mod_entry.paddr)
        {
            let mut key_buf = [0u8; MOSS_BOOT_KEY_HANDOFF_LEN];
            // SAFETY: Single-core early boot before `BOOT_KEY_PRESENT` is published.
            if unsafe { read_phys_bytes(key_pa, &mut key_buf) }
                && let Ok(handoff) = parse_boot_key_handoff(&key_buf)
            {
                let key_ptr = ptr::with_exposed_provenance_mut::<u8>(key_pa);
                // SAFETY: `read_phys_bytes` verified `[key_pa, key_pa + 64)` lies within the
                // writable early-boot identity map; wipe immediately so key bytes cannot linger.
                unsafe { volatile_zeroize(key_ptr, MOSS_BOOT_KEY_HANDOFF_LEN) };
                // SAFETY: Single-core early boot before `BOOT_KEY_PRESENT` is published.
                unsafe { BOOT_KEY_HANDOFF.get().write(handoff) };
                BOOT_KEY_PRESENT.store(true, Ordering::Release);
            }
        }
    }

    // SAFETY: Single-core early boot initialization before `PVH_INFO_READY` is published.
    unsafe {
        PVH_INFO.get().write(parsed);
    }
    PVH_INFO_READY.store(true, Ordering::Release);

    // SAFETY: `PVH_INFO` is immutable once `PVH_INFO_READY` is published.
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

/// Consumes and zeroizes the single-use early-boot TPM2 key handoff record, if present.
pub fn take_boot_key() -> Option<MossBootKeyHandoff> {
    if !BOOT_KEY_PRESENT.swap(false, Ordering::AcqRel) {
        return None;
    }
    let ptr = BOOT_KEY_HANDOFF.get();
    // SAFETY: Exclusive access granted by the `swap(false)` above.
    let handoff = unsafe { ptr::read(ptr) };
    // SAFETY: Zeroize the static handoff slot immediately after taking ownership.
    unsafe { volatile_zeroize(ptr.cast::<u8>(), MOSS_BOOT_KEY_HANDOFF_LEN) };
    Some(handoff)
}
