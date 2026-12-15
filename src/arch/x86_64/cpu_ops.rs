//! Low-level x86_64 CPU interrupt and halt primitives.

use core::arch::asm;

/// RFLAGS bit 9: Interrupt Flag (IF).
pub const RFLAGS_IF: u64 = 1 << 9;

/// Reads the current `RFLAGS` register and disables maskable interrupts (`cli`).
#[inline]
pub fn local_irq_save() -> u64 {
    let flags: u64;
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

/// Restores the interrupt-enable state from a previous `RFLAGS` snapshot.
#[inline]
pub fn local_irq_restore(flags: u64) {
    if (flags & RFLAGS_IF) != 0 {
        enable_interrupts();
    }
}

/// Enables maskable interrupts (`sti`).
#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Halts the CPU until the next interrupt (`hlt`).
#[inline]
pub fn halt_once() {
    unsafe {
        asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Reads the initial APIC ID from CPUID leaf 1 (`EBX[31:24]`).
#[inline]
pub fn initial_apic_id() -> usize {
    let ebx: u32;
    unsafe {
        // Save/restore RBX because LLVM reserves RBX in some codegen modes.
        asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "mov {0:e}, ebx",
            "pop rbx",
            out(reg) ebx,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    (ebx >> 24) as usize
}
