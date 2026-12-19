use core::mem;

use crate::{
    arch::arm64::{
        boot::memory::KERNEL_STACK_AREA,
        exceptions::{
            ExceptionState,
            esr::{AbortIss, Exception, IfscCategory},
        },
        memory::uaccess::UAccessResult,
    },
    memory::fault::{
        BUS_ADRERR, FaultResolution, deliver_sync_fault_signal, handle_demand_fault_with_mode,
        handle_protection_fault,
    },
    process::{ProcVM, thread_group::signal::SigId},
    sched::{current_work, spawn_kernel_work, syscall_ctx::ProcessCtx},
    sync::SpinLock,
};
use alloc::{boxed::Box, sync::Arc};
use libkernel::{
    error::{KernelError, Result},
    memory::{
        address::VA,
        address_space::{AccessKind, UserAddressSpace},
        region::VirtMemoryRegion,
    },
};

#[repr(C)]
struct FixupTable {
    start: VA,
    end: VA,
    fixup: VA,
}

unsafe extern "C" {
    static __UACCESS_FIXUP: FixupTable;
}

impl FixupTable {
    fn is_in_fixup(&self, addr: VA) -> bool {
        VirtMemoryRegion::from_start_end_address(self.start, self.end).contains_address(addr)
    }
}

fn run_mem_fault_handler(
    proc_vm: Arc<SpinLock<ProcVM>>,
    exception: Exception,
    info: AbortIss,
    from_user: bool,
) -> Result<FaultResolution> {
    let access_kind = determine_access_kind(exception, info);

    if let Some(far) = info.far {
        let fault_addr = VA::from_value(far as usize);

        match info.ifsc.category() {
            IfscCategory::TranslationFault => {
                handle_demand_fault_with_mode(proc_vm.clone(), fault_addr, access_kind, from_user)
            }
            IfscCategory::PermissionFault => {
                let mut vm = proc_vm.lock_save_irq();

                let pg_info = vm
                    .mm_mut()
                    .address_space_mut()
                    .translate(fault_addr)
                    .expect("Could not find PTE in permission fault");

                handle_protection_fault(&mut vm, fault_addr, access_kind, pg_info)
            }
            _ if from_user => Err(KernelError::Fault),
            _ => panic!("Unhandled memory fault"),
        }
    } else if from_user {
        Err(KernelError::Fault)
    } else {
        panic!("Instruction/Data abort with no valid Fault Address Register",);
    }
}

fn handle_uacess_abort(exception: Exception, info: AbortIss, state: &mut ExceptionState) {
    match run_mem_fault_handler(current_work().vm.shared_vm(), exception, info, false) {
        // We mapped in a page, the uacess handler can proceed.
        Ok(FaultResolution::Resolved) => (),
        // If the fault couldn't be resolved, signal to the uacess fixup that
        // the abort failed.
        Ok(FaultResolution::Denied) => {
            state.x[0] = UAccessResult::AbortDenied as _;
            state.elr_el1 = unsafe { __UACCESS_FIXUP.fixup.value() as u64 };
        }
        // If the page fault involves sleepy kernel work, we send that work
        // over to the uacess future for it to then await it.
        Ok(FaultResolution::Deferred(fut)) => {
            let ptr = Box::into_raw(fut);

            // A fat pointer is guaranteed to be a (data_ptr, vtable_ptr)
            // pair. Transmute it into a tuple of thin pointers to get the
            // components.
            let (data_ptr, vtable_ptr): (*mut (), *const ()) = unsafe { mem::transmute(ptr) };

            state.x[0] = UAccessResult::AbortDeferred as _;
            state.x[1] = data_ptr as _;
            state.x[3] = vtable_ptr as _;
            state.elr_el1 = unsafe { __UACCESS_FIXUP.fixup.value() as u64 };
        }
        Err(_) => panic!("Page fault handler error, SIGBUS on process"),
    }
}

pub fn handle_kernel_mem_fault(exception: Exception, info: AbortIss, state: &mut ExceptionState) {
    if unsafe { __UACCESS_FIXUP.is_in_fixup(VA::from_value(state.elr_el1 as usize)) } {
        handle_uacess_abort(exception, info, state);
        return;
    }

    // If the source of the fault (ELR), wasn't in the uacess fixup section,
    // then any abort genereated by the kernel is a panic since we don't
    // demand-page any kernel memory.
    //
    // Try and differentiate between a stack overflow condition and other
    // faults.
    if let Some(far) = info.far
        && KERNEL_STACK_AREA.contains_address(VA::from_value(far as _))
    {
        panic!("Kernel stack overflow detected.  Context:\n{state}");
    } else {
        panic!("Kernel memory fault detected.  Context:\n{state}");
    }
}

// Linux `si_code` values for `SIGSEGV` and alignment `SIGBUS`.
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRALN: i32 = 1;
const IFSC_ALIGNMENT_FAULT: u8 = 0b10_0001;

fn deliver_sync_sigsegv(ctx: &ProcessCtx, info: AbortIss, fault_va: VA) {
    let task = ctx.shared();
    let si_code = if info.ifsc.category() == IfscCategory::PermissionFault
        || task
            .vm
            .shared_vm()
            .lock_save_irq()
            .mm()
            .find_vma(fault_va)
            .is_some()
    {
        SEGV_ACCERR
    } else {
        SEGV_MAPERR
    };

    deliver_sync_fault_signal(task, SigId::SIGSEGV, si_code, fault_va);
}

pub fn handle_mem_fault(ctx: &mut ProcessCtx, exception: Exception, info: AbortIss) {
    let fault_va =
        VA::from_value(info.far.unwrap_or_else(|| ctx.task().ctx.user().elr_el1) as usize);
    match run_mem_fault_handler(ctx.shared().vm.shared_vm(), exception, info, true) {
        Ok(FaultResolution::Resolved) => {}
        Ok(FaultResolution::Denied) => {
            deliver_sync_sigsegv(ctx, info, fault_va);
        }
        Ok(FaultResolution::Deferred(fut)) => {
            let task = ctx.shared().clone();
            spawn_kernel_work(ctx, async move {
                if Box::into_pin(fut).await.is_err() {
                    deliver_sync_fault_signal(&task, SigId::SIGBUS, BUS_ADRERR, fault_va);
                }
            });
        }
        Err(_) => {
            let si_code = if info.ifsc.0 == IFSC_ALIGNMENT_FAULT {
                BUS_ADRALN
            } else {
                BUS_ADRERR
            };
            deliver_sync_fault_signal(ctx.shared(), SigId::SIGBUS, si_code, fault_va);
        }
    }
}

fn determine_access_kind(exception: Exception, info: AbortIss) -> AccessKind {
    if matches!(exception, Exception::InstrAbortLowerEL(_)) {
        AccessKind::Execute
    } else {
        // We know it must be a DataAbort, so we can use `info.write`.
        if info.write {
            AccessKind::Write
        } else {
            AccessKind::Read
        }
    }
}
