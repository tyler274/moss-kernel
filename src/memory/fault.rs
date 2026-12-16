use crate::{
    process::{
        ProcVM, Task,
        thread_group::signal::{SigId, SigSet},
    },
    sync::SpinLock,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use libkernel::{
    error::{IoError, KernelError, MapError, Result},
    memory::{
        PAGE_SIZE,
        address::VA,
        address_space::{AccessKind, PageInfo, UserAddressSpace},
        paging::permissions::PtePermissions,
        proc_vm::vmarea::VMAreaKind,
    },
};

use super::{PAGE_ALLOC, page::ClaimedPage, shared_file::SharedFileBacking};

/// Represents the outcome of a page fault handling attempt.
///
/// This enum is the return type of `handle_demand_fault` and
/// `handle_protection_fault` and communicates to the caller (the exception
/// handler) how the fault was handled and what action to take next.
pub enum FaultResolution {
    /// The page fault was handled successfully and synchronously. The necessary
    /// page has been allocated and mapped. Or, in the case of CoW, the page has
    /// been copied and an owned-writable page has been mapped in its place. The
    /// faulting instruction can now be safely re-executed.
    Resolved,

    /// The memory access was denied. This indicates a segmentation fault: the
    /// process attempted to access a virtual address that is not mapped in any
    /// valid `VMArea`, or the access permissions (read/write/execute) were
    /// violated. The caller should send a `SIGSEGV` signal to the faulting
    /// process.
    Denied,

    /// The fault resolution has been deferred and requires asynchronous work.
    /// This occurs for faults on pages that need to be filled by a blocking
    /// operation, such as reading from a disk. The contained `Future` will
    /// perform the I/O, map the page, and complete the resolution. The caller
    /// is responsible for polling this future and putting the faulting task to
    /// sleep until the future completes.
    Deferred(Box<dyn Future<Output = Result<()>> + 'static + Send>),
}

/// Handle a page fault when a PTE is not present.
pub fn handle_demand_fault(
    proc_vm: Arc<SpinLock<ProcVM>>,
    faulting_addr: VA,
    access_kind: AccessKind,
) -> Result<FaultResolution> {
    handle_demand_fault_with_mode(proc_vm, faulting_addr, access_kind, false)
}

/// Handle a demand page fault, indicating whether it originated in Ring-3 user
/// execution (`from_user = true`) or kernel `uaccess` (`from_user = false`).
pub fn handle_demand_fault_with_mode(
    proc_vm: Arc<SpinLock<ProcVM>>,
    faulting_addr: VA,
    access_kind: AccessKind,
    from_user: bool,
) -> Result<FaultResolution> {
    let mut vm = proc_vm.lock_save_irq();

    let vma = match vm.find_vma_for_fault(faulting_addr, access_kind) {
        Some(vma) => vma,
        None => return Ok(FaultResolution::Denied),
    }
    .clone();

    let page_va = faulting_addr.page_aligned();

    if !vma.is_file_backed()
        && !vma.is_shared()
        && let Some(uffd_fut) =
            super::userfaultfd::maybe_defer_fault(&proc_vm, page_va, access_kind, from_user)
    {
        return Ok(FaultResolution::Deferred(uffd_fut));
    }

    if let VMAreaKind::SharedAnon(mapping) = vma.kind() {
        let offset = page_va.value() - vma.region.start_address().value();
        if let Some(shared_file) = mapping
            .backing()
            .as_any()
            .and_then(|a| a.downcast_ref::<SharedFileBacking>())
        {
            let file_offset = mapping
                .offset()
                .checked_add(offset)
                .ok_or(KernelError::InvalidValue)?;
            let shared_file = shared_file.arc_self();
            drop(vm);

            return Ok(FaultResolution::Deferred(Box::new(async move {
                let frame = shared_file.ensure_page_and_claim(file_offset).await?;
                // SAFETY: `ensure_page_and_claim` returns one owned reference
                // which will be leaked only once installed in the page table.
                let shared_page = unsafe { ClaimedPage::from_pfn(frame) };

                let mut vm = proc_vm.lock_save_irq();
                let is_vma_still_valid = vm
                    .find_vma_for_fault(faulting_addr, access_kind)
                    .is_some_and(|validated_vma| *validated_vma == vma);
                if !is_vma_still_valid {
                    return Ok(());
                }

                match vm.mm_mut().address_space_mut().map_page(
                    frame,
                    page_va,
                    vma.permissions().into(),
                ) {
                    Ok(()) => {
                        shared_page.leak();
                        Ok(())
                    }
                    Err(KernelError::MappingError(MapError::AlreadyMapped)) => Ok(()),
                    Err(e) => Err(e),
                }
            })));
        }

        let frame = mapping.claim_page(offset)?;
        // SAFETY: claim_page transfers an owned allocator reference to us.
        let shared_page = unsafe { ClaimedPage::from_pfn(frame) };

        return match vm.mm_mut().address_space_mut().map_page(
            frame,
            page_va,
            vma.permissions().into(),
        ) {
            Ok(()) => {
                // Transfer only this extra reference to the page table.
                shared_page.leak();
                Ok(FaultResolution::Resolved)
            }
            Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
                // The owned extra reference is dropped, not the backing page.
                Ok(FaultResolution::Resolved)
            }
            Err(e) => Err(e),
        };
    }

    let mut new_page = ClaimedPage::alloc_zeroed()?;

    if let Some(vma_read) = vma.resolve_fault(faulting_addr) {
        drop(vm);

        Ok(FaultResolution::Deferred(Box::new(async move {
            let file_size = vma_read.inode.getattr().await?.size;
            let eof_limit = file_size
                .div_ceil(PAGE_SIZE as u64)
                .saturating_mul(PAGE_SIZE as u64);
            if vma_read.file_offset >= eof_limit {
                return Err(IoError::OutOfBounds.into());
            }

            let pg_buf = &mut new_page.as_slice_mut()
                [vma_read.page_offset..vma_read.page_offset + vma_read.read_len];

            vma_read.inode.read_at(vma_read.file_offset, pg_buf).await?;

            // Since the above may have put the task to sleep, revalidate the
            // VMA access.
            let mut vm = proc_vm.lock_save_irq();

            // If the handler in the deferred case is no longer valid. Allow
            // the program to back to user-space without touching the page
            // tables, to restart the fault handler logic from scratch.
            let is_vma_still_valid = vm
                .find_vma_for_fault(faulting_addr, access_kind)
                .is_some_and(|validated_vma| *validated_vma == vma);

            if !is_vma_still_valid {
                return Ok(());
            }

            match vm.mm_mut().address_space_mut().map_page(
                new_page.pa().to_pfn(),
                page_va,
                PtePermissions::from(vma.permissions()),
            ) {
                Ok(_) => {
                    // We mapped our page, leak it for reclamation by the
                    // address-space tear-down code.
                    new_page.leak();

                    Ok(())
                }
                Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
                    // Another CPU mapped the page for us, since we've validated the
                    // VMA is still valid and the same mapping code has been
                    // executed, it's guaranteed that the correct page will have
                    // been mapped by the other CPU.
                    //
                    // Do not leak the page, since it's not going to be used.
                    Ok(())
                }
                e => e,
            }
        })))
    } else {
        // Anonymous mapping, no need to defer.
        match vm.mm_mut().address_space_mut().map_page(
            new_page.pa().to_pfn(),
            page_va,
            vma.permissions().into(),
        ) {
            Ok(()) => {
                // As per logic above.
                new_page.leak();
                Ok(FaultResolution::Resolved)
            }
            Err(KernelError::MappingError(MapError::AlreadyMapped)) => {
                // As per logic above.
                Ok(FaultResolution::Resolved)
            }
            Err(e) => Err(e),
        }
    }
}

/// Handle a page fault when a page is present, but the access kind differ from
/// permissible accesses defined in the PTE, a 'protection' fault.
pub fn handle_protection_fault(
    vm: &mut ProcVM,
    faulting_addr: VA,
    access_kind: AccessKind,
    pg_info: PageInfo,
) -> Result<FaultResolution> {
    // Detect CoW condition.
    if access_kind == AccessKind::Write && pg_info.perms.is_cow() {
        let new_pte_perms = pg_info.perms.from_cow();

        // After handling a CoW fault, the new, writable page table permissions
        // must be consistent with the VMA permissions
        debug_assert!(
            new_pte_perms
                == vm
                    .find_vma_for_fault(faulting_addr, access_kind)
                    .unwrap()
                    .permissions()
                    .into()
        );

        // We are handling a CoW access.  Check the ref count.
        if PAGE_ALLOC
            .get()
            .unwrap()
            .is_allocated_exclusive(pg_info.pfn)
        {
            // Take ownership of the page.
            vm.mm_mut()
                .address_space_mut()
                .protect_range(faulting_addr.page_region(), new_pte_perms)?;

            Ok(FaultResolution::Resolved)
        } else {
            let mut new_page = ClaimedPage::alloc_zeroed()?;

            // Otherwise, copy data from the new page, map it and decrement
            // the refcount on the shared page.
            let src_page = unsafe { ClaimedPage::from_pfn(pg_info.pfn) };

            let src = src_page.as_slice();
            let dst = new_page.as_slice_mut();

            dst.copy_from_slice(src);

            // Remap the existing CoW mapping with the fresh page.
            vm.mm_mut()
                .address_space_mut()
                .remap(faulting_addr, new_page.leak(), new_pte_perms)
                .unwrap();

            Ok(FaultResolution::Resolved)
        }
    } else {
        // Any other protection fault *should* be a segmentation fault. Let's
        // just verify.
        debug_assert!(vm.find_vma_for_fault(faulting_addr, access_kind).is_none());

        Ok(FaultResolution::Denied)
    }
}

/// `BUS_ADRERR`: non-existent physical address / mapping beyond object EOF.
pub const BUS_ADRERR: i32 = 2;

/// Delivers a synchronous fault signal (`SIGSEGV` or `SIGBUS`) with `si_code`
/// and `si_addr`. Forces immediate termination if blocked or ignored on a
/// non-init process so user threads cannot spin indefinitely on the fault.
pub fn deliver_sync_fault_signal(task: &Arc<Task>, sig: SigId, si_code: i32, fault_addr: VA) {
    match crate::process::partition::try_recover_sync_fault(task, 14, fault_addr.value() as u64) {
        crate::process::partition::FaultRecoveryOutcome::HandledAndResume => return,
        crate::process::partition::FaultRecoveryOutcome::EscalateFailClosed => {
            crate::process::exit::kernel_exit_with_signal(task.clone(), sig, true);
            return;
        }
        crate::process::partition::FaultRecoveryOutcome::DefaultPosixSignal => {}
    }

    let sig_bit: SigSet = sig.into();
    let blocked = task.sig_mask.load().contains(sig_bit);
    let ignored = task.process.signals.lock_save_irq().is_ignored(sig);

    if (blocked || ignored) && !task.process.tgid.is_init() {
        crate::process::exit::kernel_exit_with_signal(task.clone(), sig, true);
        return;
    }

    *task.last_fault_info.lock_save_irq() = Some((sig, si_code, fault_addr.value() as u64));
    task.raise_task_signal(sig);
}
