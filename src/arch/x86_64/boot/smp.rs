//! x86_64 SMP Application Processor (AP) bring-up via INIT-SIPI-SIPI and
//! live multi-core timer, `cpu_messenger` IPI, and `ElyMalloc` SMP stress verification.

use alloc::{boxed::Box, vec::Vec};
use core::{
    arch::global_asm,
    mem::{offset_of, size_of},
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence},
    task::{RawWaker, RawWakerVTable, Waker},
    time::Duration,
};

use libkernel::{CpuOps, memory::PAGE_SIZE};
use log::{info, warn};

use crate::{
    arch::{
        Arch,
        x86_64::{
            X86_64, acpi, apic, cpu_ops, gdt, idt,
            memory::PAGE_OFFSET,
            percpu::{self, MAX_CPUS},
        },
    },
    drivers::timer::{self, kick_current_cpu, x86_64_apic},
    interrupts::{
        cpu_messenger::{Message, message_cpu},
        get_interrupt_root,
    },
    kernel::cpu_id::CpuId,
    memory::{PAGE_ALLOC, PageOffsetTranslator, heap as kernel_heap},
    sync::SpinLock,
};

global_asm!(include_str!("ap_trampoline.S"), options(att_syntax));

/// Low physical page hosting the 16-bit SIPI trampoline (`0x8000`, vector `0x08`).
const AP_TRAMPOLINE_PA: usize = 0x8000;
const AP_TRAMPOLINE_VECTOR: u8 = (AP_TRAMPOLINE_PA / PAGE_SIZE) as u8;

/// Buddy allocation order for per-AP kernel stacks (order 7 = 128 pages = 512 KiB,
/// generous headroom for unoptimized debug async syscall futures).
const AP_STACK_ORDER: u8 = 7;

unsafe extern "C" {
    static __boot_pml4: u8;
    static __ap_trampoline_start: u8;
    static __ap_trampoline_end: u8;
    static __ap_trampoline_params_offset: usize;
    fn __ap_entry64_high();
}

/// Shared parameter block patched inside the low-memory trampoline page before
/// each AP's SIPI. Must match the offsets read by `ap_trampoline.S`.
#[repr(C)]
struct ApBootParams {
    boot_pml4_pa: u64,
    kernel_pml4_pa: u64,
    stack_top: u64,
    entry_va: u64,
    cpu_id: u64,
    apic_id: u64,
}

const _: () = {
    assert!(size_of::<ApBootParams>() == 48);
    assert!(offset_of!(ApBootParams, boot_pml4_pa) == 0);
    assert!(offset_of!(ApBootParams, kernel_pml4_pa) == 8);
    assert!(offset_of!(ApBootParams, stack_top) == 16);
    assert!(offset_of!(ApBootParams, entry_va) == 24);
    assert!(offset_of!(ApBootParams, cpu_id) == 32);
    assert!(offset_of!(ApBootParams, apic_id) == 40);
};

static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static AP_ONLINE_ACK: AtomicBool = AtomicBool::new(false);

/// Returns the number of CPUs currently online (BSP + booted APs).
#[inline]
pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Rust entry point invoked on each secondary AP after `__ap_entry64_high`
/// switches `CR3` to the permanent kernel PML4 and loads the AP's kernel stack.
#[unsafe(no_mangle)]
extern "C" fn ap_rust_entry(cpu_id: usize, apic_id: u64, stack_top: u64) -> ! {
    let apic_id_u32 = apic_id as u32;

    // 1. Install this AP's private GDT + TSS (non-busy TSS descriptor + IST1 #DF stack),
    //    then program `IA32_GS_BASE` (must happen AFTER `gdt::init_for_cpu` reloads `gs`),
    //    configure TSS.rsp0 + SYSCALL kernel_rsp + SYSCALL/SYSRET MSRs, and load IDT.
    // SAFETY: Secondary AP runs once with unique `cpu_id` before enabling IRQs;
    // `gdt::init_for_cpu` reloads `gs` strictly before `percpu::init_for_cpu`.
    unsafe {
        gdt::init_for_cpu(cpu_id);
        percpu::init_for_cpu(cpu_id, apic_id_u32);
        gdt::set_kernel_stack(cpu_id, stack_top);
        idt::load();
    }
    crate::arch::x86_64::exceptions::syscall::init_for_current_cpu();
    cpu_ops::enable_cpu_features(cpu_id);

    // 2. Bind this AP's dedicated `ElyMalloc` `Theap` via `GSBASE` TLS slots.
    kernel_heap::init_for_this_cpu();

    // 3. Enable this AP's Local APIC and arm its per-CPU preemption timer.
    if let Some(root) = get_interrupt_root() {
        root.enable_core(cpu_id);
    }
    kick_current_cpu();

    // 4. Enable maskable interrupts so this AP handles timer IRQs and `cpu_messenger` IPIs.
    X86_64::enable_interrupts();

    // 5. Signal BSP that this AP is fully online.
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    AP_ONLINE_ACK.store(true, Ordering::Release);

    info!(
        "CPU {} (APIC {}) online (GSBASE id={}, mode={})",
        cpu_id,
        apic::current_apic_id(),
        X86_64::id(),
        if apic::is_x2apic() { "x2APIC" } else { "xAPIC" },
    );

    // Park in interruptible `hlt` idle loop; service timer IRQs, IPIs, and SMP stress phases.
    let mut last_phase = 0usize;
    loop {
        let phase = HEAP_STRESS_PHASE.load(Ordering::Acquire);
        if phase != last_phase {
            last_phase = phase;
            match phase {
                1 => run_heap_stress_phase1(cpu_id, online_cpus()),
                2 => run_heap_stress_phase2(cpu_id),
                3 => {
                    // Transition this AP into Moss's EEVDF scheduler and Ring-3 idle/task loop.
                    X86_64::disable_interrupts();
                    crate::sched::sched_init_secondary();
                    AP_SCHED_READY.fetch_add(1, Ordering::AcqRel);
                    let mut ap_frame =
                        crate::arch::x86_64::exceptions::X86_64ExceptionState::default();
                    crate::sched::uspc_ret::dispatch_userspace_task(&raw mut ap_frame);
                    // SAFETY: `ap_frame` was populated by `dispatch_userspace_task`
                    // with a valid Ring-3 context on this AP's kernel stack.
                    unsafe { crate::arch::x86_64::exceptions::enter_userspace(&raw mut ap_frame) }
                }
                _ => {}
            }
        }
        cpu_ops::halt_once();
    }
}

/// Brings up all secondary APs discovered by ACPI MADT / Intel MP tables via
/// INIT-SIPI-SIPI and returns the total number of online CPUs.
pub fn boot_secondaries(kernel_pml4_pa: usize) -> usize {
    let topo = acpi::topology();
    if topo.cpu_count <= 1 {
        return 1;
    }

    let tramp_start = (&raw const __ap_trampoline_start).addr();
    let tramp_end = (&raw const __ap_trampoline_end).addr();
    let tramp_len = tramp_end - tramp_start;
    assert!(
        tramp_len <= PAGE_SIZE,
        "AP trampoline ({tramp_len} bytes) exceeds 4 KiB page"
    );

    // Copy the relocatable trampoline into physical 0x8000 via `PAGE_OFFSET`.
    let tramp_dst_va = PAGE_OFFSET + AP_TRAMPOLINE_PA;
    let boot_pml4_pa = (&raw const __boot_pml4).addr();
    // SAFETY: `tramp_len <= PAGE_SIZE`, `AP_TRAMPOLINE_PA` is mapped via
    // `PAGE_OFFSET`, and `__ap_trampoline_params_offset` is emitted by
    // `ap_trampoline.S` within the trampoline page.
    let params_va = unsafe { install_ap_trampoline(tramp_dst_va, tramp_len, boot_pml4_pa) };
    let boot_pml4_pa = boot_pml4_pa as u64;
    let entry_va = (__ap_entry64_high as *const ()).addr() as u64;

    let page_alloc = PAGE_ALLOC
        .get()
        .expect("PAGE_ALLOC must be initialized before SMP bring-up");

    for (cpu_id, &apic_id) in topo.apic_ids().iter().enumerate().skip(1) {
        let stack_phys = page_alloc
            .alloc_frames(AP_STACK_ORDER)
            .expect("Failed to allocate secondary AP kernel stack")
            .leak();
        let stack_top = stack_phys
            .map_via::<PageOffsetTranslator>()
            .end_address()
            .value() as u64;
        debug_assert!(stack_top.is_multiple_of(16));

        AP_ONLINE_ACK.store(false, Ordering::Release);
        let params = ApBootParams {
            boot_pml4_pa,
            kernel_pml4_pa: kernel_pml4_pa as u64,
            stack_top,
            entry_va,
            cpu_id: cpu_id as u64,
            apic_id: apic_id as u64,
        };
        // SAFETY: Single-writer BSP patches the quiescent trampoline parameter
        // block before issuing INIT-SIPI-SIPI to this AP.
        unsafe { write_ap_boot_params(params_va, params) };
        fence(Ordering::SeqCst);

        // Intel SDM INIT-SIPI-SIPI sequence.
        apic::send_init_ipi(apic_id);
        x86_64_apic::delay_us(2_000);

        apic::send_sipi(apic_id, AP_TRAMPOLINE_VECTOR);

        // Wait up to 2 ms before issuing the standard second SIPI retry.
        let mut booted = wait_for_ap_ack(2_000);
        if !booted {
            apic::send_sipi(apic_id, AP_TRAMPOLINE_VECTOR);
            booted = wait_for_ap_ack(100_000);
        }

        if !booted {
            warn!("Timed out waiting for AP cpu_id={cpu_id} (APIC {apic_id})");
        }
    }

    online_cpus()
}

/// Copies the 16-bit AP trampoline into `tramp_dst_va`, ensures `__boot_pml4`
/// holds valid bootstrap page tables (needed on UEFI boot where `_start32` is
/// bypassed), and returns the virtual address of the `ApBootParams` slot.
///
/// # Safety
/// Must run once on the BSP before any AP SIPI is issued, with `tramp_len <= PAGE_SIZE`.
unsafe fn install_ap_trampoline(
    tramp_dst_va: usize,
    tramp_len: usize,
    boot_pml4_pa: usize,
) -> usize {
    // SAFETY: Caller guarantees `tramp_dst_va..tramp_dst_va + tramp_len` is writable low RAM.
    unsafe {
        ptr::copy_nonoverlapping(
            &raw const __ap_trampoline_start,
            ptr::with_exposed_provenance_mut::<u8>(tramp_dst_va),
            tramp_len,
        );
    }
    // SAFETY: Linker symbol emitted inside `ap_trampoline.S`.
    let params_offset = unsafe { (&raw const __ap_trampoline_params_offset).read() };
    // SAFETY: Caller guarantees single-core BSP bootstrap before SIPI.
    unsafe { ensure_ap_boot_pgtables(boot_pml4_pa) };
    tramp_dst_va + params_offset
}

/// Writes the per-AP parameter block into the trampoline page with volatile semantics.
///
/// # Safety
/// `params_va` must point to the aligned, writable `ApBootParams` slot inside
/// the AP trampoline page while no AP is concurrently reading it.
unsafe fn write_ap_boot_params(params_va: usize, params: ApBootParams) {
    // SAFETY: Caller guarantees exclusive access to the mapped `ApBootParams` slot.
    unsafe {
        ptr::with_exposed_provenance_mut::<ApBootParams>(params_va).write_volatile(params);
    }
}

/// Populates the 4 low-memory bootstrap page-table pages rooted at `__boot_pml4`
/// (layout from `start.S`: `pml4`, `pdpt_low`, `pdpt_high`, `pd[0]`) if they were
/// not already initialized by `_start32` (e.g. direct 64-bit UEFI EFI-stub handoff).
///
/// # Safety
/// Must run on the BSP before releasing secondary APs while `[boot_pml4_pa, +16 KiB)`
/// is mapped via `PAGE_OFFSET`.
unsafe fn ensure_ap_boot_pgtables(boot_pml4_pa: usize) {
    const PTE_PRESENT_RW: u64 = 0x003;
    const PTE_HUGE_2M_RW: u64 = 0x083;

    let pml4_va = PAGE_OFFSET + boot_pml4_pa;
    let base_ptr = ptr::with_exposed_provenance_mut::<u64>(pml4_va);
    // SAFETY: Caller guarantees the 4 contiguous 4 KiB bootstrap page-table pages are mapped.
    let tables = unsafe { core::slice::from_raw_parts_mut(base_ptr, 4 * 512) };
    if tables[0] != 0 {
        return;
    }

    let pdpt_low_pa = (boot_pml4_pa + PAGE_SIZE) as u64;
    let pdpt_high_pa = (boot_pml4_pa + 2 * PAGE_SIZE) as u64;
    let pd0_pa = (boot_pml4_pa + 3 * PAGE_SIZE) as u64;

    tables.fill(0);
    tables[0] = pdpt_low_pa | PTE_PRESENT_RW;
    tables[511] = pdpt_high_pa | PTE_PRESENT_RW;
    tables[512] = pd0_pa | PTE_PRESENT_RW; // pdpt_low[0]
    tables[1024 + 510] = pd0_pa | PTE_PRESENT_RW; // pdpt_high[510]
    for (i, entry) in tables[1536..2048].iter_mut().enumerate() {
        *entry = ((i as u64) * 0x0020_0000) | PTE_HUGE_2M_RW;
    }
    fence(Ordering::SeqCst);
}

fn wait_for_ap_ack(timeout_us: u64) -> bool {
    let freq = x86_64_apic::tsc_freq_hz();
    let deadline_ticks = ((freq as u128 * timeout_us as u128) / 1_000_000) as u64;
    let start = cpu_ops::rdtsc();
    while !AP_ONLINE_ACK.load(Ordering::Acquire) {
        if cpu_ops::rdtsc().wrapping_sub(start) >= deadline_ticks {
            return false;
        }
        cpu_ops::pause();
    }
    true
}

// ---------------------------------------------------------------------------
// Cross-CPU IPI + Timer live self-test
// ---------------------------------------------------------------------------

static IPI_PING_WOKEN: AtomicBool = AtomicBool::new(false);
static IPI_PING_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

fn make_static_waker(vtable: &'static RawWakerVTable) -> Waker {
    // SAFETY: Caller supplies a stateless `'static` vtable that never dereferences `data`.
    unsafe { Waker::from_raw(RawWaker::new(ptr::null(), vtable)) }
}

fn make_ipi_ping_waker() -> Waker {
    unsafe fn clone_fn(data: *const ()) -> RawWaker {
        RawWaker::new(data, &VTABLE)
    }
    unsafe fn wake_fn(_data: *const ()) {
        IPI_PING_CPU.store(X86_64::id(), Ordering::Release);
        IPI_PING_WOKEN.store(true, Ordering::Release);
    }
    unsafe fn drop_fn(_data: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
    make_static_waker(&VTABLE)
}

fn make_noop_waker() -> Waker {
    unsafe fn clone_fn(data: *const ()) -> RawWaker {
        RawWaker::new(data, &VTABLE)
    }
    unsafe fn wake_fn(_data: *const ()) {}
    unsafe fn drop_fn(_data: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
    make_static_waker(&VTABLE)
}

/// Verifies live SMP bring-up, per-CPU Local APIC timer interrupts, and
/// cross-CPU `cpu_messenger` IPI round-trips across all online APs.
pub fn verify_smp_timer_and_ipis() {
    let expected = X86_64::cpu_count();
    let online = online_cpus();
    assert_eq!(
        online, expected,
        "Expected {expected} online CPUs, got {online}"
    );

    // 1. Wait until BSP and all online APs have serviced at least one APIC timer IRQ.
    let deadline_ticks = x86_64_apic::tsc_freq_hz() / 2; // 500 ms upper bound
    let start = cpu_ops::rdtsc();
    loop {
        let all_ticked = (0..online).all(|cpu| {
            percpu::cpu_local(cpu)
                .map(|c| c.timer_irqs.load(Ordering::Relaxed) > 0)
                .unwrap_or(false)
        });
        if all_ticked {
            break;
        }
        assert!(
            cpu_ops::rdtsc().wrapping_sub(start) < deadline_ticks,
            "Timed out waiting for Local APIC timer interrupts on all {online} CPUs"
        );
        cpu_ops::halt_once();
    }

    let uptime = timer::uptime();
    assert!(
        uptime > Duration::ZERO,
        "SysTimer uptime did not advance after timer ticks"
    );

    // 2. Verify cross-CPU `cpu_messenger` IPI round-trip to every secondary AP.
    let mut ipi_ok = 0usize;
    for target_cpu in 1..online {
        IPI_PING_WOKEN.store(false, Ordering::Release);
        IPI_PING_CPU.store(usize::MAX, Ordering::Release);

        message_cpu(
            CpuId::from_value(target_cpu),
            Message::WakeupTask(make_ipi_ping_waker()),
        )
        .expect("Failed to enqueue cpu_messenger IPI");

        let ping_start = cpu_ops::rdtsc();
        let ping_timeout = x86_64_apic::tsc_freq_hz() / 5; // 200 ms
        while !IPI_PING_WOKEN.load(Ordering::Acquire) {
            assert!(
                cpu_ops::rdtsc().wrapping_sub(ping_start) < ping_timeout,
                "Timed out waiting for cpu_messenger IPI round-trip from CPU {target_cpu}"
            );
            cpu_ops::pause();
        }

        let handler_cpu = IPI_PING_CPU.load(Ordering::Acquire);
        assert_eq!(
            handler_cpu, target_cpu,
            "IPI targeted CPU {target_cpu} but handler ran on CPU {handler_cpu}"
        );
        ipi_ok += 1;
    }

    let total_timer_irqs: u64 = (0..online)
        .filter_map(|cpu| percpu::cpu_local(cpu).map(|c| c.timer_irqs.load(Ordering::Relaxed)))
        .sum();
    let total_ipi_irqs: u64 = (0..online)
        .filter_map(|cpu| percpu::cpu_local(cpu).map(|c| c.ipi_irqs.load(Ordering::Relaxed)))
        .sum();

    info!(
        "x86_64 SMP + APIC verification PASSED: {online}/{expected} CPUs online, timer_irqs={total_timer_irqs} (uptime={}ms), cpu_messenger IPI round-trips={ipi_ok}/{} (ipi_irqs={total_ipi_irqs})",
        uptime.as_millis(),
        online.saturating_sub(1),
    );
}

// ---------------------------------------------------------------------------
// Live 4-vCPU ElyMalloc (`MI_SECURE`) SMP heap stress + cross-CPU remote-free test
// ---------------------------------------------------------------------------

struct RemoteFreeItem {
    addr: usize,
    size: usize,
    tag: u8,
}

static HEAP_STRESS_PHASE: AtomicUsize = AtomicUsize::new(0);
static STRESS_PHASE1_DONE: AtomicUsize = AtomicUsize::new(0);
static STRESS_PHASE2_DONE: AtomicUsize = AtomicUsize::new(0);
static AP_SCHED_READY: AtomicUsize = AtomicUsize::new(0);
static STRESS_LOCAL_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static STRESS_REMOTE_FREES: AtomicUsize = AtomicUsize::new(0);

static REMOTE_FREE_QUEUES: [SpinLock<Vec<RemoteFreeItem>>; MAX_CPUS] =
    [const { SpinLock::new(Vec::new()) }; MAX_CPUS];

const STRESS_SIZES: [usize; 7] = [16, 48, 128, 512, 2048, 8192, 32768];
const STRESS_ALIGNS: [usize; 4] = [16, 64, 256, 4096];
const STRESS_ROUNDS_PER_CPU: usize = 8;

#[inline]
fn fill_tag(cpu_id: usize, round: usize, idx: usize) -> u8 {
    ((cpu_id as u8).wrapping_mul(37))
        .wrapping_add((round as u8).wrapping_mul(13))
        .wrapping_add(idx as u8)
        ^ 0xA5
}

/// Phase 1: concurrent per-CPU allocations (`Vec`/`Box` + `elymalloc_core::malloc_aligned`),
/// verifying higher-half VA bounds, alignment, `usable_size`, byte pattern/canary integrity,
/// local frees, and staging cross-CPU remote-free payloads to `(cpu_id + 1) % total_cpus`.
fn run_heap_stress_phase1(cpu_id: usize, total_cpus: usize) {
    let target_cpu = (cpu_id + 1) % total_cpus;
    let mut staged: Vec<RemoteFreeItem> = Vec::with_capacity(STRESS_ROUNDS_PER_CPU * 4);
    let mut local_count = 0usize;

    for round in 0..STRESS_ROUNDS_PER_CPU {
        // Exercise Rust global allocator (`Box` / `Vec`) under SMP + timer IRQs.
        let boxed = Box::new([cpu_id ^ round; 16]);
        assert_eq!(boxed[0], cpu_id ^ round);
        assert_eq!(boxed[15], cpu_id ^ round);
        drop(boxed);

        for (idx, &size) in STRESS_SIZES.iter().enumerate() {
            let align = STRESS_ALIGNS[(round + idx) % STRESS_ALIGNS.len()];
            // SAFETY: Stress test invokes initialized `ElyMalloc` C ABI allocator.
            let ptr = unsafe { elymalloc_core::malloc_aligned(size, align) };
            assert!(
                !ptr.is_null(),
                "ElyMalloc malloc_aligned({size}, {align}) returned null on CPU {cpu_id}"
            );
            let addr = ptr.addr();
            assert!(
                addr >= X86_64::PAGE_OFFSET,
                "ElyMalloc returned non-higher-half ptr 0x{addr:x} on CPU {cpu_id}"
            );
            assert!(
                addr.is_multiple_of(align),
                "ElyMalloc ptr 0x{addr:x} not {align}-byte aligned on CPU {cpu_id}"
            );
            let usable = elymalloc_core::usable_size(ptr);
            assert!(
                usable >= size,
                "ElyMalloc usable_size({usable}) < requested({size}) on CPU {cpu_id}"
            );

            let tag = fill_tag(cpu_id, round, idx);
            // SAFETY: `ptr` is non-null, uniquely owned, and covers at least `size` bytes.
            unsafe {
                ptr::write_bytes(ptr.cast::<u8>(), tag, size);
            }
            local_count += 1;

            if (round + idx).is_multiple_of(2) {
                // Verify pattern and free locally on this CPU's Theap (validates canary).
                // SAFETY: `ptr` is initialized for `size` bytes and exclusively owned here.
                let slice = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), size) };
                assert!(
                    slice.iter().all(|&b| b == tag),
                    "Pattern mismatch before local free on CPU {cpu_id}"
                );
                // SAFETY: `ptr` came from `malloc_aligned` and is freed exactly once.
                unsafe { elymalloc_core::free(ptr) };
            } else {
                // Hand off to next CPU for cross-CPU remote `thread_free`.
                staged.push(RemoteFreeItem { addr, size, tag });
            }
        }
    }

    REMOTE_FREE_QUEUES[target_cpu]
        .lock_save_irq()
        .extend(staged);

    STRESS_LOCAL_ALLOCS.fetch_add(local_count, Ordering::AcqRel);
    STRESS_PHASE1_DONE.fetch_add(1, Ordering::AcqRel);
}

/// Phase 2: drain allocations created on a remote CPU, verify intact payload &
/// `usable_size`, and invoke `elymalloc_core::free` on this CPU's remote path.
fn run_heap_stress_phase2(cpu_id: usize) {
    let items: Vec<RemoteFreeItem> = {
        let mut q = REMOTE_FREE_QUEUES[cpu_id].lock_save_irq();
        core::mem::take(&mut *q)
    };

    let count = items.len();
    for item in items {
        let ptr = ptr::with_exposed_provenance_mut::<u8>(item.addr);
        let usable = elymalloc_core::usable_size(ptr);
        assert!(
            usable >= item.size,
            "Remote usable_size({usable}) < {} on CPU {cpu_id}",
            item.size
        );
        // SAFETY: Remote allocation is uniquely transferred through `REMOTE_FREE_QUEUES`
        // and initialized for `item.size` bytes by Phase 1.
        let slice = unsafe { core::slice::from_raw_parts(ptr, item.size) };
        assert!(
            slice.iter().all(|&b| b == item.tag),
            "Cross-CPU payload corruption detected on CPU {cpu_id}"
        );
        // SAFETY: Allocation came from `malloc_aligned` and is freed exactly once.
        unsafe { elymalloc_core::free(ptr) };
    }

    STRESS_REMOTE_FREES.fetch_add(count, Ordering::AcqRel);
    STRESS_PHASE2_DONE.fetch_add(1, Ordering::AcqRel);
}

fn wake_all_aps_for_stress(online: usize) {
    for ap in 1..online {
        message_cpu(
            CpuId::from_value(ap),
            Message::WakeupTask(make_noop_waker()),
        )
        .expect("Failed to wake AP via cpu_messenger for heap stress");
    }
}

fn wait_for_barrier(counter: &AtomicUsize, target: usize, label: &str) {
    let timeout = x86_64_apic::tsc_freq_hz() * 2; // 2 s generous upper bound
    let start = cpu_ops::rdtsc();
    while counter.load(Ordering::Acquire) < target {
        assert!(
            cpu_ops::rdtsc().wrapping_sub(start) < timeout,
            "Timed out waiting for {label} ({}/{target})",
            counter.load(Ordering::Relaxed),
        );
        cpu_ops::pause();
    }
}

/// Executes a live multi-CPU `ElyMalloc` (`MI_SECURE`) heap stress + cross-CPU
/// remote-free verification across all online CPUs during `kmain` self-test.
pub fn run_elymalloc_smp_stress_test() {
    let online = online_cpus();
    assert!(
        elymalloc_core::platform::kernel::is_vmm_ready(),
        "ElyMalloc kernel VMM hooks must be active"
    );

    STRESS_PHASE1_DONE.store(0, Ordering::Release);
    STRESS_PHASE2_DONE.store(0, Ordering::Release);
    STRESS_LOCAL_ALLOCS.store(0, Ordering::Release);
    STRESS_REMOTE_FREES.store(0, Ordering::Release);

    // Phase 1: concurrent allocation & alignment/usable_size/canary verification across all CPUs.
    HEAP_STRESS_PHASE.store(1, Ordering::Release);
    wake_all_aps_for_stress(online);
    run_heap_stress_phase1(0, online);
    wait_for_barrier(&STRESS_PHASE1_DONE, online, "ElyMalloc stress phase 1");

    // Phase 2: cross-CPU remote frees via ElyMalloc lock-free `thread_free`.
    HEAP_STRESS_PHASE.store(2, Ordering::Release);
    wake_all_aps_for_stress(online);
    run_heap_stress_phase2(0);
    wait_for_barrier(&STRESS_PHASE2_DONE, online, "ElyMalloc stress phase 2");

    // Reclaim remote-freed blocks and verify counts.
    // SAFETY: `ElyMalloc` is initialized and all remote frees completed at the barrier above.
    unsafe {
        elymalloc_core::collect(true);
    }

    let expected_allocs = online * STRESS_ROUNDS_PER_CPU * STRESS_SIZES.len();
    let local_allocs = STRESS_LOCAL_ALLOCS.load(Ordering::Acquire);
    let remote_frees = STRESS_REMOTE_FREES.load(Ordering::Acquire);
    assert_eq!(local_allocs, expected_allocs);
    assert!(remote_frees > 0);

    info!(
        "ElyMalloc SMP stress PASSED: {online} CPU(s), allocs={local_allocs}, cross_cpu_remote_frees={remote_frees}, align/usable_size/canary OK, vmm_ready=true"
    );
}

/// Signals all online secondary APs to initialize their EEVDF runqueues and
/// enter Ring-3 userspace scheduling so forked tasks can migrate across CPUs.
pub fn enter_scheduler_on_aps() {
    let online = online_cpus();
    if online <= 1 {
        return;
    }
    AP_SCHED_READY.store(0, Ordering::Release);
    HEAP_STRESS_PHASE.store(3, Ordering::Release);
    wake_all_aps_for_stress(online);
    wait_for_barrier(&AP_SCHED_READY, online - 1, "AP scheduler init");
}
