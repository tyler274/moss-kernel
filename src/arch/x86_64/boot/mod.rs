//! x86_64 Firecracker PVH / bare-metal bootstrap entry point.

use core::arch::global_asm;

use libkernel::CpuOps;

use super::X86_64;

global_asm!(include_str!("start.S"), options(att_syntax));

/// Rust entry point invoked from `_start64` in the higher half with the
/// physical address of Firecracker's `hvm_start_info` in `pvh_start_info_pa`.
///
/// Full x86_64 early boot (GDT/TSS/IDT, serial COM1 console, PVH/e820 memory
/// discovery, LAPIC/IOAPIC, and handoff to `kmain`) is implemented in TYL-157.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_boot_main(_pvh_start_info_pa: usize) -> ! {
    // Wave 1 (TYL-156) establishes the bare-metal build, higher-half linker
    // script, PVH ELF note, and long-mode trampoline. Halt cleanly until
    // TYL-157 wires COM1 serial + PVH memory map + `kmain` handoff.
    X86_64::halt()
}
