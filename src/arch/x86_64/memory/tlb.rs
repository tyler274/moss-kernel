//! x86_64 TLB invalidation (`invlpg` and `CR3` reload) implementing
//! `libkernel::memory::paging::TLBInvalidator`.

use core::arch::asm;

use libkernel::memory::paging::{TLBInvalidator, TranslationChange};

/// Single-core / local-CPU x86_64 TLB invalidator.
///
/// Uses `invlpg` for leaf 4 KiB / 2 MiB / 1 GiB entries and falls back to a
/// full `CR3` reload when an entire upper-level page table subtree is cleared.
/// Cross-CPU SMP TLB shootdown IPIs will layer on top in TYL-160.
pub struct LocalTlbInvalidator;

impl LocalTlbInvalidator {
    pub const fn new() -> Self {
        Self
    }
}

impl TLBInvalidator for LocalTlbInvalidator {
    fn prepare(&self, _change: &TranslationChange) {
        // x86_64 TSO orders prior stores to child page tables ahead of the
        // link store; a compiler fence prevents instruction reordering.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
    }

    fn invalidate(&self, change: &TranslationChange) {
        // Table-level changes (512 GiB PML4 entry) invalidate an entire subtree.
        if change.size >= (1usize << 39) {
            flush_all_local();
        } else {
            invlpg(change.va.value());
        }
    }

    fn publish(&self, _change: &TranslationChange) {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Invalidates the local TLB entry for the canonical virtual address `va`.
#[inline]
pub fn invlpg(va: usize) {
    unsafe {
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
}

/// Flushes all non-global TLB entries on the current CPU by reloading `CR3`.
#[inline]
pub fn flush_all_local() {
    unsafe {
        asm!(
            "mov {tmp}, cr3",
            "mov cr3, {tmp}",
            tmp = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
}

/// Loads `cr3_pa` as the active PML4 root on the current CPU.
#[inline]
pub unsafe fn write_cr3(cr3_pa: usize) {
    unsafe {
        asm!("mov cr3, {}", in(reg) cr3_pa, options(nostack, preserves_flags));
    }
}
