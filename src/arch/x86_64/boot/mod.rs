//! x86_64 Firecracker PVH / bare-metal bootstrap entry point.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::arch::{asm, global_asm};

use libkernel::{
    CpuOps, driver::CharDevDescriptor, memory::allocators::phys::FrameAllocator,
    sync::per_cpu::setup_percpu,
};
use log::info;

use crate::{
    arch::Arch,
    console::{set_active_console, setup_console_logger},
    drivers::{ReservedMajors, init::run_initcalls, timer::x86_64_apic},
    interrupts::cpu_messenger::cpu_messenger_init,
    kmain,
    memory::{INITAL_ALLOCATOR, PAGE_ALLOC, heap as kernel_heap},
};

use super::{
    X86_64, acpi, apic, cpu_ops,
    exceptions::{X86_64ExceptionState, breakpoint_hits},
    gdt, idt, percpu,
    serial::{self, Com1Console},
};

pub mod paging;
pub mod pvh;
pub mod ring3_smoke;
pub mod smp;

global_asm!(include_str!("start.S"), options(att_syntax));

unsafe extern "C" {
    static __boot_stack: u8;
}

/// Rust entry point invoked from `_start64` in the higher half with the
/// physical address of Firecracker's `hvm_start_info` in `pvh_start_info_pa`.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_boot_main(pvh_start_info_pa: usize) -> ! {
    // 1. Initialize COM1 (16550 UART @ 0x3f8) immediately for early diagnostics.
    serial::init();
    serial::write_fmt(format_args!(
        "[moss-x86_64] Moss early boot ({}) entered higher-half _start64 (pvh_pa=0x{pvh_start_info_pa:x})\n",
        env!("MOSS_VERSION"),
    ));
    serial::write_fmt(format_args!("[moss-x86_64] Elysia stack · Miss Pink Elf\n"));

    // 2. Load BSP private GDT + TSS (with IST1 double-fault stack), initialize
    //    BSP `IA32_GS_BASE` (must happen AFTER `gdt::init_for_cpu` reloads `gs`),
    //    and load the shared 256-entry IDT.
    let bsp_apic_id = cpu_ops::initial_apic_id();
    let bsp_stack_top = (&raw const __boot_stack).addr() as u64;
    unsafe {
        gdt::init_for_cpu(0);
        percpu::init_for_cpu(0, bsp_apic_id);
        gdt::set_kernel_stack(0, bsp_stack_top);
        idt::init();
    }
    super::exceptions::syscall::init_for_current_cpu();
    cpu_ops::enable_cpu_features(0);
    serial::write_fmt(format_args!(
        "[moss-x86_64] GDT + TSS (IST1 #DF) + GSBASE (cpu=0, apic={bsp_apic_id}) + 256-entry IDT loaded\n"
    ));

    // Exercise the IDT live with a software breakpoint (#BP, vector 3).
    unsafe {
        asm!("int3", options(nomem, nostack));
    }
    assert_eq!(
        breakpoint_hits(),
        1,
        "IDT #BP self-test did not invoke exception handler"
    );

    // 3. Parse Firecracker PVH hvm_start_info and discover SMP/APIC topology
    //    (ACPI MADT or Intel MP table) while the early 1 GiB identity map is active.
    let pvh_info = unsafe { pvh::parse_and_store(pvh_start_info_pa) }
        .unwrap_or_else(|e| panic!("Failed to parse Firecracker PVH hvm_start_info: {e:?}"));
    if let Err(err) = moss_zfs::boot_key::reject_cmdline_key_material(pvh_info.cmdline_str()) {
        panic!("Refusing boot: {err}");
    }
    serial::write_fmt(format_args!(
        "[moss-x86_64] {} v{}: {} memmap entries, rsdp=0x{:x}, cmdline=\"{}\"\n",
        if pvh_info.is_uefi_boot() {
            "UEFI->PVH"
        } else {
            "PVH"
        },
        pvh_info.version,
        pvh_info.memmap_entries().len(),
        pvh_info.rsdp_paddr,
        pvh_info.cmdline_str()
    ));

    let topo = unsafe { acpi::discover_early(pvh_info.rsdp_paddr as usize) };
    serial::write_fmt(format_args!(
        "[moss-x86_64] SMP topology ({:?}): {} CPU(s) {:?}, lapic=0x{:x}, ioapic=0x{:x}\n",
        topo.source,
        topo.cpu_count,
        topo.apic_ids(),
        topo.lapic_phys,
        topo.ioapic_phys,
    ));

    // 4. Populate `smalloc`, build W^X higher-half + PAGE_OFFSET 4-level PML4 via
    //    `libkernel::arch::x86_64::memory`, and switch CR3 (unmapping low identity pages).
    let mem_summary = unsafe { paging::setup_memory_and_paging(pvh_info) }
        .unwrap_or_else(|e| panic!("Failed to initialize x86_64 paging: {e:?}"));
    serial::write_fmt(format_args!(
        "[moss-x86_64] CR3 switched to libkernel PML4 @ PA 0x{:x} (low identity unmapped; {} RAM region(s), {} MiB)\n",
        mem_summary.kernel_pml4.value(),
        mem_summary.ram_regions,
        mem_summary.total_ram_bytes / (1024 * 1024),
    ));

    // 5. Transition from `smalloc` to the buddy `FrameAllocator` + `ElyMalloc` (`MI_SECURE`) heap.
    let smalloc = INITAL_ALLOCATOR
        .lock_save_irq()
        .take()
        .expect("Smalloc should not have been taken yet");
    let (page_alloc, _frame_list) = unsafe { FrameAllocator::init(smalloc) };
    if PAGE_ALLOC.set(page_alloc).is_err() {
        panic!("Cannot setup physical memory allocator");
    }
    kernel_heap::init_bsp();

    // 6. Verify heap allocations and wire COM1 into Moss's Console + `log` subsystem.
    let mut heap_check: Vec<u64> = Vec::with_capacity(16);
    for i in 0..16u64 {
        heap_check.push(i * i);
    }
    assert_eq!(heap_check.iter().sum::<u64>(), 1240);
    drop(heap_check);

    setup_console_logger();
    let _ = set_active_console(
        Arc::new(Com1Console),
        CharDevDescriptor {
            major: ReservedMajors::Uart as u64,
            minor: 0,
        },
    );

    info!(
        "x86_64 buddy + ElyMalloc (MI_SECURE, GSBASE TLS) heap online (RAM={} MiB, PML4=0x{:x}, CPUs={})",
        mem_summary.total_ram_bytes / (1024 * 1024),
        mem_summary.kernel_pml4.value(),
        X86_64::cpu_count(),
    );
    cpu_ops::self_test_cpu_features();

    // 7. Pre-populate the shared MMIO PML4 root BEFORE `setup_percpu` creates idle
    //    task address spaces, initialize per-CPU storage, run driver initcalls, and
    //    register COM1 as `/dev/ttyS0` + `/dev/console`.
    <X86_64 as libkernel::memory::address_space::VirtualMemory>::kern_address_space()
        .lock_save_irq()
        .ensure_mmio_root()
        .unwrap_or_else(|e| panic!("Failed to pre-allocate MMIO PML4 root: {e}"));
    unsafe {
        setup_percpu(X86_64::cpu_count());
        run_initcalls();
    }
    crate::drivers::uart::register_uart_console(Arc::new(Com1Console), true)
        .unwrap_or_else(|e| panic!("Failed to register COM1 /dev/ttyS0 console: {e}"));
    super::exceptions::ex_table::run_boot_self_test();

    // 8. Initialize Local APIC / x2APIC + IOAPIC, TSC + APIC timer, entropy source, and `cpu_messenger`.
    apic::init_bsp().unwrap_or_else(|e| panic!("Failed to initialize x86_64 APIC: {e}"));
    x86_64_apic::init_bsp().unwrap_or_else(|e| panic!("Failed to initialize x86_64 timer: {e}"));
    register_x86_64_entropy_source();
    cpu_messenger_init(X86_64::cpu_count());
    X86_64::enable_interrupts();

    // 9. Bring up all secondary APs via INIT-SIPI-SIPI and verify timer + IPI delivery.
    smp::boot_secondaries(mem_summary.kernel_pml4.value());
    smp::verify_smp_timer_and_ipis();

    // 10. Hand off to Moss's architecture-independent Rust `kmain` and enter Ring 3.
    let cmdline = X86_64::get_cmdline().unwrap_or_else(|| "".to_string());
    let mut boot_frame = X86_64ExceptionState::default();
    kmain(cmdline, &raw mut boot_frame);

    unsafe { super::exceptions::enter_userspace(&raw mut boot_frame) }
}

/// Hardware `RDSEED`, then `RDRAND` (with TSC fallback) entropy source feeding Moss's global `EntropyPool`.
struct X86_64CpuEntropy;

impl crate::kernel::rand::EntropySource for X86_64CpuEntropy {
    fn get_entropy(&self, buf: &mut [u8]) -> (usize, usize) {
        let mut written = 0usize;
        let mut bits = 0usize;
        for chunk in buf.as_chunks_mut::<8>().0 {
            if let Some(val) = super::cpu_ops::rdseed64().or_else(super::cpu_ops::rdrand64) {
                *chunk = val.to_le_bytes();
                bits += 64;
            } else {
                // Fallback for CPUs/VMs without RDRAND: mix TSC with splitmix64.
                let mut x = super::cpu_ops::rdtsc().wrapping_add(0x9e37_79b9_7f4a_7c15);
                x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                x ^= x >> 31;
                *chunk = x.to_le_bytes();
                bits += 32;
            }
            written += 8;
        }
        (written, bits)
    }
}

fn register_x86_64_entropy_source() {
    let source = Arc::new(X86_64CpuEntropy);
    let mut seed = [0u8; 32];
    let (n, bits) = crate::kernel::rand::EntropySource::get_entropy(source.as_ref(), &mut seed);
    crate::kernel::rand::register_entropy_source(source);
    if n > 0 {
        crate::kernel::rand::entropy_pool().add_entropy(&seed[..n], bits.max(256));
    }
}
