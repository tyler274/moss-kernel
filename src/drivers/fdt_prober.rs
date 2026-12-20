use super::{DM, DeviceDescriptor, init::PLATFORM_BUS, probe::FdtFlags};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use fdt_parser::Fdt;
use libkernel::{
    error::{KernelError, ProbeError, Result},
    memory::address::{TVA, VA},
};
use log::{error, warn};
use moss_fw_tables::fdt::{
    FDT_HEADER_LEN, Fdt as ValidatedFdt, FdtHeader, parse_fdt_header_fields,
};
use moss_ostd::mmio::MmioRegion;

/// Maximum accepted Flattened Device Tree blob size (2 MiB).
pub const MAX_FDT_SZ: usize = 2 * 1024 * 1024;

static FDT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Reads and validates only the 40-byte big-endian DTB header at `base` using
/// pure-safe [`moss_fw_tables::fdt::parse_fdt_header_fields`].
///
/// # Safety
/// Caller must ensure `base`, if non-null, points to at least
/// [`FDT_HEADER_LEN`] readable bytes of the mapped DTB header.
pub unsafe fn read_fdt_header_at(base: *const u8) -> Result<FdtHeader> {
    if base.is_null() {
        return Err(KernelError::InvalidValue);
    }
    // Expose provenance once so `moss_ostd::mmio::MmioRegion` performs
    // bounds-checked volatile reads instead of raw pointer arithmetic.
    let addr = base.expose_provenance();
    // SAFETY: Caller guarantees `base..base.add(FDT_HEADER_LEN)` stays mapped
    // and readable without aliasing mutable Rust references during this read.
    let region = unsafe { MmioRegion::new(VA::from_value(addr), FDT_HEADER_LEN) };
    let mut hdr_buf = [0u8; FDT_HEADER_LEN];
    for (i, slot) in hdr_buf.iter_mut().enumerate() {
        *slot = region
            .read::<u8>(i)
            .map_err(|_| KernelError::InvalidValue)?;
    }
    parse_fdt_header_fields(&hdr_buf).map_err(|_| KernelError::InvalidValue)
}

/// Validates a DTB header and full blob bounds at `base` via
/// [`moss_fw_tables::fdt`], returning the bounded byte slice when valid and
/// `totalsize <= max_len`.
///
/// # Safety
/// Caller must ensure `base`, if non-null, points to a readable, immutable DTB
/// mapping valid for the returned `'static` lifetime (or caller-bounded borrow)
/// covering at least `header.totalsize` bytes when the header is valid.
pub unsafe fn read_validated_fdt_bytes(base: *const u8, max_len: usize) -> Result<&'static [u8]> {
    // SAFETY: Caller guarantees the DTB header is readable at `base`.
    let hdr = unsafe { read_fdt_header_at(base)? };
    let total_sz = usize::try_from(hdr.totalsize).map_err(|_| KernelError::InvalidValue)?;
    if total_sz > max_len {
        return Err(KernelError::TooLarge);
    }
    // SAFETY: `parse_fdt_header_fields` validated `totalsize >= FDT_HEADER_LEN`
    // and overflow-free internal block bounds; `total_sz <= max_len` and caller
    // guarantees the DTB mapping stays valid and immutable.
    let bytes = unsafe { core::slice::from_raw_parts(base, total_sz) };
    ValidatedFdt::parse(bytes).map_err(|_| KernelError::InvalidValue)?;
    Ok(bytes)
}

pub fn set_fdt_va(fdt: TVA<u8>) {
    FDT.store(fdt.value(), Ordering::Release);
}

pub fn get_fdt() -> Fdt<'static> {
    let raw = FDT.load(Ordering::Acquire);
    if raw == usize::MAX {
        panic!("Attempted to access FDT VA before set");
    }

    let fdt_va = TVA::<u8>::from_value(raw);
    // SAFETY: `set_fdt_va` stores the fixmap VA of the immutable boot DTB.
    let bytes = unsafe { read_validated_fdt_bytes(fdt_va.as_ptr(), MAX_FDT_SZ) }
        .expect("Boot FDT failed moss-fw-tables validation");
    Fdt::from_bytes(bytes).expect("Validated boot FDT rejected by fdt-parser")
}

pub fn is_intc_root(node: &fdt_parser::Node) -> bool {
    assert!(node.find_property("interrupt-controller").is_some());

    match node.interrupt_parent() {
        Some(n) if n.node.name == node.name => true,
        None => true,
        _ => false,
    }
}

pub fn probe_for_fdt_devices() {
    let fdt = get_fdt();
    let mut driver_man = DM.lock_save_irq();
    let platform_bus = PLATFORM_BUS.lock_save_irq();

    let mut to_probe: Vec<_> = fdt
        .all_nodes()
        .filter(|node| {
            // Pre-filter nodes that are disabled, already probed, or have no
            // compatible string.
            driver_man.find_by_name(node.name).is_none()
                && node.status().unwrap_or(fdt_parser::Status::Okay) == fdt_parser::Status::Okay
                && node.compatible().is_some()
        })
        .map(|node| {
            let flags = if is_active_console(node.name) {
                FdtFlags::ACTIVE_CONSOLE
            } else {
                FdtFlags::empty()
            };

            DeviceDescriptor::Fdt(node, flags)
        })
        .collect();

    let mut deferred_list = Vec::new();
    let mut progress_made = true;

    // Loop as long as we are successfully probing drivers.
    while progress_made {
        progress_made = false;
        deferred_list.clear();

        for desc in to_probe.drain(..) {
            match platform_bus.probe_device(&mut driver_man, desc.clone()) {
                Ok(Some(_)) => {
                    progress_made = true;
                }
                Err(KernelError::Probe(ProbeError::Deferred)) => {
                    deferred_list.push(desc);
                }
                Err(KernelError::Probe(ProbeError::NoMatch)) => {
                    // Driver inspected the device but it's not a match; skip silently.
                }
                Ok(None) => {
                    // No driver found for this compatible string. Not an error, just ignore.
                }
                Err(e) => {
                    // A fatal error occurred during probe.
                    error!("Fatal error while probing device \"{desc}\": {e}");
                }
            }
        }

        // The next iteration of the loop will only try the devices that were deferred.
        to_probe.append(&mut deferred_list);

        // If we made no progress in a full pass, we are done (or have an unresolvable dependency).
        if !progress_made && !to_probe.is_empty() {
            for desc in &to_probe {
                warn!("Could not probe device \"{desc}\" due to missing dependencies.");
            }
            break;
        }
    }
}

pub fn is_active_console(name: &'static str) -> bool {
    let fdt = get_fdt();

    fdt.chosen()
        .and_then(|chosen| chosen.stdout())
        .map(|stdout| stdout.node.name == name)
        .unwrap_or(false)
}
