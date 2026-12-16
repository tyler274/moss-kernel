//! x86_64 `#PF` (Page Fault, vector 14) handler integrating demand paging,
//! Copy-on-Write (`handle_protection_fault`), and `.exception_fixups` uaccess.

use alloc::{boxed::Box, sync::Arc};
use core::mem;

use libkernel::{
    error::Result,
    memory::{
        address::VA,
        address_space::{AccessKind, UserAddressSpace},
        paging::permissions::PtePermissions,
        region::VirtMemoryRegion,
    },
};

use crate::{
    arch::x86_64::exceptions::X86_64ExceptionFrame,
    memory::fault::{FaultResolution, handle_demand_fault_with_mode, handle_protection_fault},
    process::{ProcVM, thread_group::signal::SigId},
    sched::{current_work, spawn_kernel_work, syscall_ctx::ProcessCtx},
    sync::SpinLock,
};

use super::{
    tlb,
    uaccess::{UAccessResult, USER_VA_LIMIT},
};

// x86_64 Page Fault error-code bits (Intel SDM Vol. 3A §4.7).
const PF_ERR_PRESENT: u64 = 1 << 0;
const PF_ERR_WRITE: u64 = 1 << 1;
const PF_ERR_IFETCH: u64 = 1 << 4;

#[repr(C)]
struct FixupTable {
    start: VA,
    end: VA,
    fixup: VA,
}

unsafe extern "C" {
    static __X86_64_UACCESS_FIXUP: FixupTable;
}

impl FixupTable {
    fn contains(&self, addr: VA) -> bool {
        VirtMemoryRegion::from_start_end_address(self.start, self.end).contains_address(addr)
    }
}

#[inline]
fn access_kind_from_pf_error(error_code: u64) -> AccessKind {
    if (error_code & PF_ERR_IFETCH) != 0 {
        AccessKind::Execute
    } else if (error_code & PF_ERR_WRITE) != 0 {
        AccessKind::Write
    } else {
        AccessKind::Read
    }
}

#[inline]
fn pte_allows_user_access(perms: PtePermissions, access_kind: AccessKind) -> bool {
    if !perms.is_user() {
        return false;
    }
    match access_kind {
        AccessKind::Read => perms.is_read(),
        AccessKind::Write => perms.is_write(),
        AccessKind::Execute => perms.is_execute(),
    }
}

fn run_mem_fault_handler(
    proc_vm: Arc<SpinLock<ProcVM>>,
    fault_addr: VA,
    error_code: u64,
    from_user: bool,
) -> Result<FaultResolution> {
    if fault_addr.value() >= USER_VA_LIMIT {
        return Ok(FaultResolution::Denied);
    }

    let access_kind = access_kind_from_pf_error(error_code);
    if (error_code & PF_ERR_PRESENT) == 0 {
        handle_demand_fault_with_mode(proc_vm, fault_addr, access_kind, from_user)
    } else {
        let mut vm = proc_vm.lock_save_irq();
        let Some(pg_info) = vm.mm_mut().address_space_mut().translate(fault_addr) else {
            // Another CPU sharing this address space unmapped the page concurrently;
            // flush any stale local TLB entry and re-evaluate as a demand fault.
            drop(vm);
            tlb::invlpg(fault_addr.value());
            return handle_demand_fault_with_mode(proc_vm, fault_addr, access_kind, from_user);
        };

        // Benign SMP race: another `CLONE_VM` thread resolved CoW or upgraded
        // PTE permissions while this CPU still held a stale TLB entry.
        if pte_allows_user_access(pg_info.perms, access_kind) {
            tlb::invlpg(fault_addr.value());
            return Ok(FaultResolution::Resolved);
        }

        handle_protection_fault(&mut vm, fault_addr, access_kind, pg_info)
    }
}

/// Attempts to resolve a Ring-0 `#PF` if `frame.rip` lies inside the
/// `.exception_fixups` uaccess table. Returns `true` if handled (either
/// resolved in place or redirected to `__x86_64_uaccess_fixup`), `false` if
/// this is a genuine fatal kernel page fault.
pub fn try_handle_kernel_uaccess_pf(
    fault_addr: VA,
    error_code: u64,
    frame: &mut X86_64ExceptionFrame,
) -> bool {
    let rip = VA::from_value(frame.rip as usize);
    if !unsafe { __X86_64_UACCESS_FIXUP.contains(rip) } {
        return false;
    }

    let fixup_rip = unsafe { __X86_64_UACCESS_FIXUP.fixup.value() as u64 };
    match run_mem_fault_handler(current_work().vm.shared_vm(), fault_addr, error_code, false) {
        Ok(FaultResolution::Resolved) => {}
        Ok(FaultResolution::Denied) | Err(_) => {
            frame.rax = UAccessResult::AbortDenied as u64;
            frame.rip = fixup_rip;
        }
        Ok(FaultResolution::Deferred(fut)) => {
            let raw = Box::into_raw(fut);
            let (data_ptr, vtable_ptr): (*mut (), *const ()) = unsafe { mem::transmute(raw) };
            frame.rax = UAccessResult::AbortDeferred as u64;
            frame.rdi = data_ptr.addr() as u64;
            frame.rsi = vtable_ptr.addr() as u64;
            frame.rip = fixup_rip;
        }
    }

    true
}

// Linux `si_code` values for `SIGSEGV`.
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;

/// Delivers a synchronous `SIGSEGV` to the faulting task with exact `si_code`
/// and `si_addr`. Per POSIX/Linux, if `SIGSEGV` is blocked or ignored on a
/// non-init process, force immediate default termination to prevent livelock.
fn deliver_sync_sigsegv(ctx: &ProcessCtx, fault_addr: VA, error_code: u64) {
    let task = ctx.shared();
    let si_code = if (error_code & PF_ERR_PRESENT) != 0
        || task
            .vm
            .shared_vm()
            .lock_save_irq()
            .mm()
            .find_vma(fault_addr)
            .is_some()
    {
        SEGV_ACCERR
    } else {
        SEGV_MAPERR
    };

    let blocked = task
        .sig_mask
        .load()
        .contains(crate::process::thread_group::signal::SigSet::SIGSEGV);
    let ignored = task
        .process
        .signals
        .lock_save_irq()
        .is_ignored(SigId::SIGSEGV);

    if (blocked || ignored) && !task.process.tgid.is_init() {
        crate::process::exit::kernel_exit_with_signal(task.clone(), SigId::SIGSEGV, true);
        return;
    }

    *task.last_fault_info.lock_save_irq() =
        Some((SigId::SIGSEGV, si_code, fault_addr.value() as u64));
    task.raise_task_signal(SigId::SIGSEGV);
}

/// Handles a Ring-3 `#PF` on `fault_addr`, resolving demand/CoW faults,
/// spawning deferred async fault work, or delivering `SIGSEGV`.
pub fn handle_user_page_fault(ctx: &mut ProcessCtx, fault_addr: VA, error_code: u64) {
    match run_mem_fault_handler(ctx.shared().vm.shared_vm(), fault_addr, error_code, true) {
        Ok(FaultResolution::Resolved) => {}
        Ok(FaultResolution::Denied) => {
            if crate::arch::x86_64::debug::debug_faults_enabled() {
                let state = ctx.task().ctx.user();
                log::warn!(
                    "[debug-faults] #PF denied pid={} tid={} cpu={} va=0x{:x} err=0x{:x} rip=0x{:x} rsp=0x{:x}",
                    ctx.task().process.tgid.value(),
                    ctx.task().tid.value(),
                    <crate::arch::x86_64::X86_64 as libkernel::CpuOps>::id(),
                    fault_addr.value(),
                    error_code,
                    state.rip,
                    state.rsp,
                );
            }
            deliver_sync_sigsegv(ctx, fault_addr, error_code);
        }
        Ok(FaultResolution::Deferred(fut)) => spawn_kernel_work(ctx, async {
            if Box::into_pin(fut).await.is_err() {
                panic!("Deferred x86_64 page fault failed (SIGBUS)");
            }
        }),
        Err(err) => {
            if crate::arch::x86_64::debug::debug_faults_enabled() {
                log::warn!(
                    "[debug-faults] #PF error pid={} va=0x{:x} err=0x{:x}: {err}",
                    ctx.task().process.tgid.value(),
                    fault_addr.value(),
                    error_code,
                );
            }
            deliver_sync_sigsegv(ctx, fault_addr, error_code);
        }
    }
}
