//! x86_64 process context switching, signal delivery, and user `rt_sigreturn` trampoline.

use alloc::sync::Arc;
use libkernel::memory::{PAGE_SIZE, address::VA, page::PageFrame, region::PhysMemoryRegion};

use crate::{
    memory::{PAGE_ALLOC, PageOffsetTranslator, page::ClaimedPage},
    process::Task,
    sync::OnceLock,
};

pub mod signal;

/// Fixed user-accessible RX page hosting the default `rt_sigreturn` trampoline
/// (`mov $15, %eax; syscall; ud2`).
pub const SIGTRAMP_VA: VA = VA::from_value(0x0000_7f00_0000_0000);

static SIGTRAMP_PAGE: OnceLock<PageFrame> = OnceLock::new();

/// Returns a refcounted `PageFrame` for the shared user `rt_sigreturn` trampoline.
pub fn clone_sigtramp_page() -> Option<PageFrame> {
    let page_alloc = PAGE_ALLOC.get()?;
    let pfn = *SIGTRAMP_PAGE.get_or_init(|| {
        // `mov eax, 15; syscall; ud2` (SYS_rt_sigreturn = 15 on Linux x86_64).
        const SIGTRAMP_CODE: [u8; 9] = [0xB8, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B];
        let page = ClaimedPage::alloc_zeroed()
            .expect("Failed to allocate x86_64 sigtramp page")
            .leak();
        unsafe {
            let dst = page
                .pa()
                .to_va::<PageOffsetTranslator>()
                .cast::<u8>()
                .as_ptr_mut();
            core::ptr::copy_nonoverlapping(SIGTRAMP_CODE.as_ptr(), dst, SIGTRAMP_CODE.len());
        }
        page
    });

    // Increment refcount so tearing down a process address space does not free the shared page.
    let region = PhysMemoryRegion::new(pfn.pa(), PAGE_SIZE);
    let alloc = unsafe { page_alloc.alloc_from_region(region) };
    alloc.clone().leak();
    alloc.leak();
    Some(pfn)
}

/// Switches the active user address space (`CR3`) and `M6.5d` `PQR_ASSOC` QoS to `new`.
pub fn context_switch(new: Arc<Task>) {
    new.vm.activate();
    let (clos_id, rmid) = crate::process::partition::task_qos_ids(&new);
    crate::arch::x86_64::cpu_ops::apply_task_qos(clos_id, rmid);
}
