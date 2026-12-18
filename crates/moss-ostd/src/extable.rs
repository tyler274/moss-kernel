//! Ring-0 exception-fixup table (`.__moss_ex_table`) for x86_64.
//!
//! A fault-tolerant load registers its single faulting instruction in the
//! read-only `.__moss_ex_table` section as an `(insn_rip, fixup_rip)` pair.
//! When a Ring-0 `#PF` or `#GP` lands on a registered `insn_rip`, the
//! exception handler calls [`fixup`] and resumes at the landing pad, which
//! reports the fault to the caller as `None` instead of panicking.
//!
//! The section bounds come from the kernel linker script
//! (`__start_moss_ex_table` / `__stop_moss_ex_table`), so [`entries`] and
//! [`fixup`] are only available on bare-metal targets. The probes themselves
//! also build for the host, where only non-faulting reads are exercised.

use core::arch::asm;

#[cfg(target_os = "none")]
use libkernel_cpu::fault_recovery::{ExTable, ExTableEntry};

#[cfg(target_os = "none")]
unsafe extern "C" {
    static __start_moss_ex_table: u8;
    static __stop_moss_ex_table: u8;
}

/// Returns the linker-emitted `.__moss_ex_table` entries.
#[cfg(target_os = "none")]
#[inline]
pub fn entries() -> &'static [ExTableEntry] {
    let start = (&raw const __start_moss_ex_table).addr();
    let stop = (&raw const __stop_moss_ex_table).addr();
    let count = stop.saturating_sub(start) / size_of::<ExTableEntry>();
    if count == 0 {
        return &[];
    }
    // SAFETY: the kernel linker script places `__start_moss_ex_table` and
    // `__stop_moss_ex_table` around the `KEEP`ed, read-only `.__moss_ex_table`
    // input sections. Every contribution is emitted by the probes below as a
    // `.balign 8` pair of `.quad`s, matching `ExTableEntry`'s `repr(C)` layout
    // (16 bytes, 8-byte aligned), and `count` whole entries fit in the range.
    unsafe { core::slice::from_raw_parts((&raw const __start_moss_ex_table).cast(), count) }
}

/// Returns the landing pad registered for a faulting Ring-0 `rip`, or `None`
/// if `rip` is not a registered probe instruction (a genuine kernel fault).
#[cfg(target_os = "none")]
#[inline]
pub fn fixup(rip: u64) -> Option<u64> {
    ExTable::lookup(entries(), rip)
}

/// Reads a `u64` from `addr`, returning `None` instead of faulting if the
/// load raises `#PF` or `#GP` (unmapped or non-canonical address).
///
/// The load is a plain `mov`; on a mapped address it reads whatever is there,
/// so callers use this for diagnostics, not as a typed memory accessor.
pub fn peek_u64(addr: usize) -> Option<u64> {
    let val: u64;
    let faulted: u32;
    // SAFETY: the only instruction that may fault is the load at `2:`, which
    // is registered in `.__moss_ex_table` with landing pad `3:`. The kernel's
    // `#PF`/`#GP` handler resumes there via `fixup`, which sets `faulted`.
    // The asm touches no stack and clobbers only its declared outputs, and the
    // loaded value is returned as an integer, so no Rust reference or
    // provenance is created from `addr`.
    unsafe {
        asm!(
            "xor {faulted:e}, {faulted:e}",
            "xor {val:e}, {val:e}",
            "2:",
            "mov {val}, qword ptr [{addr}]",
            "jmp 4f",
            "3:",
            "mov {faulted:e}, 1",
            "4:",
            ".pushsection .__moss_ex_table, \"a\"",
            ".balign 8",
            ".quad 2b",
            ".quad 3b",
            ".popsection",
            addr = in(reg) addr,
            val = out(reg) val,
            faulted = out(reg) faulted,
            options(nostack, readonly),
        );
    }
    if faulted == 0 { Some(val) } else { None }
}

/// Reads a `u32` from `addr`, returning `None` instead of faulting if the
/// load raises `#PF` or `#GP`. Used to probe device registers that may not
/// be decoded.
pub fn probe_u32(addr: usize) -> Option<u32> {
    let val: u32;
    let faulted: u32;
    // SAFETY: same contract as `peek_u64`: the single load at `2:` is
    // registered with landing pad `3:` in `.__moss_ex_table`.
    unsafe {
        asm!(
            "xor {faulted:e}, {faulted:e}",
            "xor {val:e}, {val:e}",
            "2:",
            "mov {val:e}, dword ptr [{addr}]",
            "jmp 4f",
            "3:",
            "mov {faulted:e}, 1",
            "4:",
            ".pushsection .__moss_ex_table, \"a\"",
            ".balign 8",
            ".quad 2b",
            ".quad 3b",
            ".popsection",
            addr = in(reg) addr,
            val = out(reg) val,
            faulted = out(reg) faulted,
            options(nostack, readonly),
        );
    }
    if faulted == 0 { Some(val) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "inline asm")]
    fn peek_reads_mapped_memory() {
        let sentinel: u64 = 0x5A3C_96A5_1357_2468;
        assert_eq!(peek_u64((&raw const sentinel).addr()), Some(sentinel));
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline asm")]
    fn probe_reads_mapped_memory() {
        let sentinel: u32 = 0x1357_2468;
        assert_eq!(probe_u32((&raw const sentinel).addr()), Some(sentinel));
    }
}
