//! x86_64 implementation of Moss's `CpuOps`, `VirtualMemory`, and `Arch` traits.

use alloc::{string::String, sync::Arc};
use core::arch::asm;

use libkernel::{
    CpuOps,
    arch::x86_64::memory::pg_tables::PML4Table,
    error::Result,
    memory::{
        address::{UA, VA},
        address_space::VirtualMemory,
        paging::PgTableArray,
    },
    sync::spinlock::SpinLockIrqGuard,
};

use crate::{
    process::{
        Task,
        owned::OwnedTask,
        thread_group::signal::{SigId, ksigaction::UserspaceSigAction},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

use super::Arch;

pub mod acpi;
pub mod apic;
pub mod boot;
pub mod cpu_ops;
pub mod cpufreq;
pub mod debug;
pub mod exceptions;
pub mod gdt;
mod idt;
pub mod memory;
pub mod percpu;
pub mod proc;
pub mod ptrace;
pub mod serial;
pub mod svm;
pub mod tls;
pub mod typed_io;

use exceptions::X86_64ExceptionState;
use memory::{
    PAGE_OFFSET,
    address_space::X86_64ProcessAddressSpace,
    mmu::{KERN_ADDR_SPC, X86_64KernelAddressSpace},
};
use ptrace::X86_64PtraceGpRegs;

/// Concrete `Arch` implementation for `x86_64`.
pub struct X86_64;

impl CpuOps for X86_64 {
    type InterruptFlags = u64;

    fn id() -> usize {
        percpu::current_cpu_id()
    }

    fn halt() -> ! {
        loop {
            cpu_ops::halt_once();
        }
    }

    fn disable_interrupts() -> Self::InterruptFlags {
        cpu_ops::local_irq_save()
    }

    fn restore_interrupt_state(flags: Self::InterruptFlags) {
        cpu_ops::local_irq_restore(flags);
    }

    fn enable_interrupts() {
        cpu_ops::enable_interrupts();
    }
}

impl VirtualMemory for X86_64 {
    type PageTableRoot = PgTableArray<PML4Table>;
    type ProcessAddressSpace = X86_64ProcessAddressSpace;
    type KernelAddressSpace = X86_64KernelAddressSpace;
    type KernelAddressSpaceGuard<'a>
        = SpinLockIrqGuard<'a, Self::KernelAddressSpace, Self>
    where
        Self: 'a;

    fn kern_address_space() -> &'static SpinLock<Self::KernelAddressSpace> {
        KERN_ADDR_SPC.get().unwrap()
    }

    fn lock_kern_address_space<'a>() -> Self::KernelAddressSpaceGuard<'a>
    where
        Self: 'a,
    {
        Self::kern_address_space().lock_save_irq()
    }
}

impl Arch for X86_64 {
    type UserContext = X86_64ExceptionState;
    type UserContextRef<'a>
        = &'a Self::UserContext
    where
        Self: 'a;
    type PTraceGpRegs = X86_64PtraceGpRegs;

    const PAGE_OFFSET: usize = PAGE_OFFSET;

    fn name() -> &'static str {
        "x86_64"
    }

    fn cpu_count() -> usize {
        acpi::cpu_count()
    }

    fn new_user_context(entry_point: VA, stack_top: VA) -> Self::UserContext {
        // User code/data selectors and IF=1 + reserved bit 1 in RFLAGS.
        X86_64ExceptionState {
            rip: entry_point.value() as u64,
            rsp: stack_top.value() as u64,
            rflags: cpu_ops::RFLAGS_IF | 0x2,
            cs: gdt::USER_CS as u64,
            ss: gdt::USER_DS as u64,
            ..Default::default()
        }
    }

    fn context_switch(new: Arc<Task>) {
        proc::context_switch(new);
    }

    fn create_idle_task() -> OwnedTask {
        use crate::memory::{PageOffsetTranslator, page::ClaimedPage};
        use libkernel::memory::{
            address_space::UserAddressSpace,
            paging::permissions::PtePermissions,
            proc_vm::vmarea::{VMAPermissions, VMArea, VMAreaKind},
            region::VirtMemoryRegion,
        };

        // Minimal x86_64 idle loop: `pause; jmp .-2` (F3 90 EB FC) so userspace
        // CPL=3 never executes privileged `hlt`.
        const IDLE_CODE: [u8; 4] = [0xF3, 0x90, 0xEB, 0xFC];

        let code_page = ClaimedPage::alloc_zeroed().unwrap().leak();
        let code_addr = VA::from_value(0xd00d_0000);

        unsafe {
            let dst = code_page
                .pa()
                .to_va::<PageOffsetTranslator>()
                .cast::<u8>()
                .as_ptr_mut();
            core::ptr::copy_nonoverlapping(IDLE_CODE.as_ptr(), dst, IDLE_CODE.len());
        }

        let mut addr_space = <Self as VirtualMemory>::ProcessAddressSpace::new().unwrap();
        addr_space
            .map_page(code_page, code_addr, PtePermissions::rx(true))
            .unwrap();

        let ctx = Self::new_user_context(code_addr, VA::null());
        let code_map = VMArea::new(
            VirtMemoryRegion::new(code_addr, IDLE_CODE.len()),
            VMAreaKind::Anon,
            VMAPermissions::rx(),
        );

        OwnedTask::create_idle_task(addr_space, ctx, code_map)
    }

    fn power_off() -> ! {
        Self::disable_interrupts();
        // Deterministic exit sequence across QEMU, Firecracker, and bare metal:
        // 1. QEMU / Bochs ACPI PM1a S5 power-off ports (0x604, 0xB004) & isa-debug-exit (0x501)
        //    first — Firecracker ignores these ports, while QEMU/OVMF powers off cleanly
        //    instead of rebooting via i8042.
        // 2. Firecracker / i8042 keyboard controller reset/shutdown pulse (0x64 <- 0xFE),
        //    followed by a brief TSC pause so Firecracker's VMM thread can process the
        //    reset eventfd.
        // 3. Guaranteed triple-fault reset (zero-length IDTR + `int3`) if I/O ports are ignored.
        unsafe {
            cpu_ops::outw(0x604, 0x2000);
            cpu_ops::outw(0xB004, 0x2000);
            cpu_ops::outb(0x501, 0x00);
            cpu_ops::outb(0x64, 0xFE);
            let start = cpu_ops::rdtsc();
            while cpu_ops::rdtsc().wrapping_sub(start) < 100_000_000 {
                cpu_ops::pause();
            }

            #[repr(C, packed)]
            struct NullIdtr {
                limit: u16,
                base: u64,
            }
            let null_idtr = NullIdtr { limit: 0, base: 0 };
            asm!(
                "lidt [{0}]",
                "int3",
                in(reg) &raw const null_idtr,
                options(nostack),
            );
        }
        Self::halt()
    }

    fn restart() -> ! {
        Self::disable_interrupts();
        unsafe {
            // i8042 CPU reset line, then PCI CF9 full reset, then triple-fault fallback.
            cpu_ops::outb(0x64, 0xFE);
            cpu_ops::outb(0xCF9, 0x06);
        }
        Self::power_off()
    }

    fn get_cmdline() -> Option<String> {
        boot::pvh::get_cmdline().map(String::from)
    }

    fn do_signal(
        ctx: ProcessCtx,
        sig: SigId,
        action: UserspaceSigAction,
    ) -> impl Future<Output = Result<<Self as Arch>::UserContext>> {
        proc::signal::do_signal(ctx, sig, action)
    }

    fn do_signal_return(
        ctx: ProcessCtx,
    ) -> impl Future<Output = Result<<Self as Arch>::UserContext>> {
        proc::signal::do_signal_return(ctx)
    }

    unsafe fn copy_from_user(
        src: UA,
        dst: *mut (),
        len: usize,
    ) -> impl Future<Output = Result<()>> {
        memory::uaccess::X86_64CopyFromUser::new(src, dst, len)
    }

    unsafe fn try_copy_from_user(src: UA, dst: *mut (), len: usize) -> Result<()> {
        memory::uaccess::try_copy_from_user(src, dst, len)
    }

    unsafe fn copy_to_user(
        src: *const (),
        dst: UA,
        len: usize,
    ) -> impl Future<Output = Result<()>> {
        memory::uaccess::X86_64CopyToUser::new(src, dst, len)
    }

    unsafe fn copy_strn_from_user(
        src: UA,
        dst: *mut u8,
        len: usize,
    ) -> impl Future<Output = Result<usize>> {
        memory::uaccess::X86_64CopyStrnFromUser::new(src, dst, len)
    }
}
