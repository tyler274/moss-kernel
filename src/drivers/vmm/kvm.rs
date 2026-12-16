//! `/dev/kvm` Linux-compatible VMM character device driver backed by Zen 5
//! `AMD SVM` (`src/arch/x86_64/svm.rs`), `crates/libkernel-vmm`, and optional
//! `AMD-Vi` strict-domain DMA containment.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    mem::{align_of, offset_of, size_of},
    pin::Pin,
};

use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::{
        PAGE_SIZE,
        address::{TUA, UA},
        address_space::AccessKind,
        allocators::phys::PageAllocation,
    },
    pci::PciBdf,
};
use libkernel_vmm::{
    kvm_abi::{
        KVM_API_VERSION, KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_EXIT_IO_IN, KVM_EXIT_IO_OUT,
        KVM_GET_API_VERSION, KVM_GET_REGS, KVM_GET_SREGS, KVM_RUN, KVM_SET_REGS, KVM_SET_SREGS,
        KVM_SET_USER_MEMORY_REGION, KvmRegs, KvmRun, KvmRunIo, KvmRunMmio,
        KvmUserspaceMemoryRegion, exit_reason,
    },
    nested::{
        CPUID_AMD_SVM, NestedExitDecision, NestedSvmState, SvmFeatures, Vmcb12,
        classify_nested_exit,
    },
    npt::NptPerm,
    shadow_npt::ShadowNptTable,
    vcpu_sync::{NestedTlbCoordinator, VcpuRunCoordinator},
    vmcb::{
        EFER_SVME, INTERCEPT_CLGI, INTERCEPT_CPUID, INTERCEPT_HLT, INTERCEPT_IOIO_PROT,
        INTERCEPT_MSR_PROT, INTERCEPT_SHUTDOWN, INTERCEPT_SKINIT, INTERCEPT_STGI, INTERCEPT_VMLOAD,
        INTERCEPT_VMMCALL, INTERCEPT_VMRUN, INTERCEPT_VMSAVE, NP_ENABLE_BIT,
        TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ALL_ASID, Vmcb, VmcbControlArea, VmcbSeg,
    },
    vmexit::VmExitReason,
};
use log::info;

use crate::{
    arch::x86_64::{
        X86_64, acpi, cpu_ops,
        memory::uaccess::USER_VA_LIMIT,
        svm::{self, SvmGuestGprs},
    },
    drivers::{
        CharDriver, DriverManager, OpenableDevice, ReservedMajors, dma::DmaBuffer, fs::dev::devfs,
        iommu::amd_vi,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::{
        shared_anon::SharedAnon,
        uaccess::{
            UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
        },
    },
    process::fd_table::FdFlags,
    sched::current_work,
    sync::SpinLock,
};
use libkernel_security::{
    SecurityError,
    toctou::{CopyOnceSlice, SingleFetchGuard},
    uaccess::validate_user_slice,
};

use super::npt::{KvmMemorySlot, NptPageTable};

const KVM_MISC_MINOR: u64 = 232;
const INTERCEPT_INTR: u32 = 1 << 0;
const INTERCEPT_INVLPGA: u32 = 1 << 26;
const INTERCEPT_XSETBV: u32 = 1 << 13;
const KVM_CHECK_EXTENSION: usize = 0xAE03;
const KVM_GET_VCPU_MMAP_SIZE: usize = 0xAE04;
const KVM_CAP_NESTED_STATE: usize = 157;
const KVM_GET_NESTED_STATE: usize = 0xC080_AEBE;
const KVM_SET_NESTED_STATE: usize = 0x4080_AEBF;
const KVM_STATE_NESTED_FORMAT_SVM: u16 = 1;
const KVM_STATE_NESTED_GUEST_MODE: u16 = 0x0001;
const KVM_STATE_NESTED_RUN_PENDING: u16 = 0x0002;
const KVM_STATE_NESTED_GIF_SET: u16 = 0x0100;
const KVM_STATE_NESTED_ALLOWED_FLAGS: u16 =
    KVM_STATE_NESTED_GUEST_MODE | KVM_STATE_NESTED_RUN_PENDING | KVM_STATE_NESTED_GIF_SET;
const KVM_STATE_NESTED_HEADER_SIZE: usize = 128;
const KVM_STATE_NESTED_SVM_VMCB_SIZE: usize = PAGE_SIZE;
const KVM_STATE_NESTED_SVM_MAX_SIZE: usize =
    KVM_STATE_NESTED_HEADER_SIZE + KVM_STATE_NESTED_SVM_VMCB_SIZE;
const KVM_MEM_READONLY: u32 = 1 << 1;
const KVM_IO_DATA_OFFSET: usize = 2048;
const MAX_KERNEL_EXITS_PER_RUN: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
struct UserKvmNestedStateHeader {
    flags: u16,
    format: u16,
    size: u32,
    vmcb_pa: u64,
    gpat: u64,
    pad: [u8; 104],
}

const _: () = {
    assert!(size_of::<UserKvmNestedStateHeader>() == KVM_STATE_NESTED_HEADER_SIZE);
};

// SAFETY: `UserKvmNestedStateHeader` is a fixed 128-byte `#[repr(C)]` POD struct.
unsafe impl UserCopyable for UserKvmNestedStateHeader {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

const _: () = {
    assert!(size_of::<KvmSegment>() == 24);
    assert!(size_of::<KvmDtable>() == 16);
    assert!(size_of::<KvmSregs>() == 312);
    assert!(size_of::<KvmRun>() <= KVM_IO_DATA_OFFSET);
};

#[repr(C)]
#[derive(Clone, Copy)]
struct UserKvmRegs(KvmRegs);
// SAFETY: `UserKvmRegs` is a `#[repr(C)]` POD wrapper with no padding invariants.
unsafe impl UserCopyable for UserKvmRegs {}

// SAFETY: `KvmSregs` is a `#[repr(C)]` POD struct from `libkernel_vmm::kvm_abi`.
unsafe impl UserCopyable for KvmSregs {}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserKvmMemRegion(KvmUserspaceMemoryRegion);
// SAFETY: `UserKvmMemRegion` is a `#[repr(C)]` POD wrapper with no padding invariants.
unsafe impl UserCopyable for UserKvmMemRegion {}

fn vmcb_seg_to_kvm(seg: VmcbSeg) -> KvmSegment {
    let a = seg.attrib;
    let present = ((a >> 7) & 1) as u8;
    KvmSegment {
        base: seg.base,
        limit: seg.limit,
        selector: seg.selector,
        type_: (a & 0xF) as u8,
        present,
        dpl: ((a >> 5) & 0x3) as u8,
        db: ((a >> 10) & 1) as u8,
        s: ((a >> 4) & 1) as u8,
        l: ((a >> 9) & 1) as u8,
        g: ((a >> 11) & 1) as u8,
        avl: ((a >> 8) & 1) as u8,
        unusable: u8::from(present == 0),
        padding: 0,
    }
}

fn kvm_seg_to_vmcb(s: KvmSegment) -> VmcbSeg {
    let present = if s.unusable != 0 { 0 } else { s.present & 1 };
    let attrib = ((s.type_ as u16) & 0xF)
        | (((s.s as u16) & 1) << 4)
        | (((s.dpl as u16) & 0x3) << 5)
        | ((present as u16) << 7)
        | (((s.avl as u16) & 1) << 8)
        | (((s.l as u16) & 1) << 9)
        | (((s.db as u16) & 1) << 10)
        | (((s.g as u16) & 1) << 11);
    VmcbSeg {
        selector: s.selector,
        attrib,
        limit: s.limit,
        base: s.base,
    }
}

/// A KVM Virtual Machine owning a 4-level AMD NPT page table and optional
/// strict-isolation `AMD-Vi` IOMMU domain.
pub struct KvmVm {
    npt: SpinLock<NptPageTable>,
    nested_tlb: NestedTlbCoordinator,
    next_vcpu_id: SpinLock<u32>,
    vcpus: SpinLock<Vec<Weak<KvmVcpu>>>,
}

impl KvmVm {
    fn new() -> Result<Self> {
        let iommu_domain = if acpi::ivrs_bytes().is_some() {
            amd_vi::allocate_domain_id().and_then(|id| amd_vi::AmdViDomain::new(id).ok())
        } else {
            None
        };
        Ok(Self {
            npt: SpinLock::new(NptPageTable::new(iommu_domain)?),
            nested_tlb: NestedTlbCoordinator::new(),
            next_vcpu_id: SpinLock::new(0),
            vcpus: SpinLock::new(Vec::new()),
        })
    }

    fn register_vcpu(&self, vcpu: &Arc<KvmVcpu>) {
        let mut vcpus = self.vcpus.lock_save_irq();
        vcpus.retain(|w| w.strong_count() > 0);
        vcpus.push(Arc::downgrade(vcpu));
    }

    fn notify_npt_update(&self) {
        let _ = self.nested_tlb.invalidate_l0_mapping();
        let mut vcpus = self.vcpus.lock_save_irq();
        vcpus.retain(|w| {
            if let Some(v) = w.upgrade() {
                v.coord.bump_npt_and_kick();
                true
            } else {
                false
            }
        });
    }

    /// Attaches a PCIe endpoint to this VM's strict-isolation `AMD-Vi` domain
    /// when ACPI `IVRS` and an `AMD-Vi` unit are active.
    #[allow(dead_code)]
    pub fn attach_iommu_device(&self, bdf: PciBdf) -> Result<()> {
        let npt = self.npt.lock_save_irq();
        let Some(dom) = npt.iommu_domain() else {
            return Err(KernelError::NotSupported);
        };
        amd_vi::attach_domain(bdf, dom, true, true)
    }

    async fn set_user_memory_region(&self, reg: KvmUserspaceMemoryRegion) -> Result<()> {
        if (reg.guest_phys_addr & 0xFFF) != 0
            || (reg.memory_size & 0xFFF) != 0
            || (reg.userspace_addr & 0xFFF) != 0
            || reg.memory_size == 0
            || reg.memory_size > 256 * 1024 * 1024
        {
            return Err(KernelError::InvalidValue);
        }
        let Some(ua_end) = reg.userspace_addr.checked_add(reg.memory_size) else {
            return Err(KernelError::InvalidValue);
        };
        if reg.userspace_addr == 0 || ua_end > USER_VA_LIMIT as u64 {
            return Err(KernelError::InvalidValue);
        }

        let caller = current_work();
        let page_count = (reg.memory_size as usize) / PAGE_SIZE;
        let readonly = (reg.flags & KVM_MEM_READONLY) != 0;
        let access = if readonly {
            AccessKind::Read
        } else {
            AccessKind::Write
        };

        let mut pages: Vec<PageAllocation<'static, X86_64>> = Vec::with_capacity(page_count);
        for i in 0..page_count {
            let ua = UA::from_value(
                (reg.userspace_addr as usize)
                    .checked_add(i * PAGE_SIZE)
                    .ok_or(KernelError::Fault)?,
            );
            // SAFETY: `ua` is 4 KiB-aligned within the caller's address space and
            // `get_page` resolves demand/CoW faults and returns a refcounted page handle.
            let pg = unsafe { caller.get_page(ua, access).await? };
            pages.push(pg);
        }

        let slot = KvmMemorySlot {
            slot_id: reg.slot,
            readonly,
            guest_phys_addr: reg.guest_phys_addr,
            memory_size: reg.memory_size,
            pages,
        };
        let res = self.npt.lock_save_irq().set_slot(slot);
        self.notify_npt_update();
        res
    }
}

struct KvmVcpuInner {
    vmcb_page: DmaBuffer,
    vmcb02_page: DmaBuffer,
    iopm_page: DmaBuffer,
    msrpm_page: DmaBuffer,
    gprs: SvmGuestGprs,
    guest_efer: u64,
    apic_base: u64,
    last_npt_gen: u64,
    pending_io_in: Option<(u8, usize)>,
    nested_enabled: bool,
    nested_run_pending: bool,
    nested_gpat: u64,
    nested_epoch: Option<u64>,
    nested: NestedSvmState,
    shadow_npt: ShadowNptTable,
    shadow_npt_hw: NptPageTable,
    cached_vmcb12: Option<Vmcb>,
}

impl KvmVcpuInner {
    fn new(ncr3: u64) -> Result<Self> {
        const {
            assert!(size_of::<Vmcb>() == PAGE_SIZE);
            assert!(align_of::<Vmcb>() == PAGE_SIZE);
        }
        let mut vmcb_page = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
        let vmcb02_page = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
        let mut iopm_page = DmaBuffer::alloc_zeroed(3 * PAGE_SIZE)?;
        let mut msrpm_page = DmaBuffer::alloc_zeroed(2 * PAGE_SIZE)?;
        let shadow_npt_hw = NptPageTable::new(None)?;
        iopm_page.as_mut_slice().fill(0xFF);
        msrpm_page.as_mut_slice().fill(0xFF);

        // SAFETY: `vmcb_page` is 4 KiB-aligned (`PAGE_SIZE == size_of::<Vmcb>()`) and uniquely owned here.
        let vmcb = unsafe { &mut *(vmcb_page.as_mut_ptr() as *mut Vmcb) };
        *vmcb = Vmcb::default();
        vmcb.control.guest_asid = 1;
        vmcb.control.tlb_control = 1;
        vmcb.control.intercept_misc1 = INTERCEPT_CPUID
            | INTERCEPT_HLT
            | INTERCEPT_INVLPGA
            | INTERCEPT_SHUTDOWN
            | INTERCEPT_IOIO_PROT
            | INTERCEPT_MSR_PROT
            | INTERCEPT_INTR;
        vmcb.control.intercept_misc2 = INTERCEPT_VMRUN
            | INTERCEPT_VMMCALL
            | INTERCEPT_VMLOAD
            | INTERCEPT_VMSAVE
            | INTERCEPT_STGI
            | INTERCEPT_CLGI
            | INTERCEPT_SKINIT
            | INTERCEPT_XSETBV;
        vmcb.control.iopm_base_pa = iopm_page.phys_addr();
        vmcb.control.msrpm_base_pa = msrpm_page.phys_addr();
        vmcb.control.np_enable = NP_ENABLE_BIT;
        vmcb.control.ncr3 = ncr3;

        // Real-mode reset state matching Intel/AMD x86 reset + Linux KVM defaults.
        let data_seg = VmcbSeg {
            selector: 0,
            attrib: 0x0093,
            limit: 0xFFFF,
            base: 0,
        };
        let code_seg = VmcbSeg {
            selector: 0xF000,
            attrib: 0x009B,
            limit: 0xFFFF,
            base: 0xFFFF_0000,
        };
        vmcb.save.cs = code_seg;
        vmcb.save.ds = data_seg;
        vmcb.save.es = data_seg;
        vmcb.save.fs = data_seg;
        vmcb.save.gs = data_seg;
        vmcb.save.ss = data_seg;
        vmcb.save.tr = VmcbSeg {
            selector: 0,
            attrib: 0x008B,
            limit: 0xFFFF,
            base: 0,
        };
        vmcb.save.ldtr = VmcbSeg {
            selector: 0,
            attrib: 0x0082,
            limit: 0xFFFF,
            base: 0,
        };
        vmcb.save.gdtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: 0xFFFF,
            base: 0,
        };
        vmcb.save.idtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: 0xFFFF,
            base: 0,
        };
        vmcb.save.cr0 = 0x0000_0010;
        vmcb.save.dr6 = 0xFFFF_0FF0;
        vmcb.save.dr7 = 0x0000_0400;
        vmcb.save.efer = EFER_SVME;
        vmcb.save.rflags = 0x2;
        vmcb.save.rip = 0xFFF0;

        let svm_leaf = cpu_ops::cpuid(CPUID_AMD_SVM, 0);
        let svm_features =
            SvmFeatures::from_cpuid(svm_leaf.eax, svm_leaf.ebx, svm_leaf.ecx, svm_leaf.edx);

        Ok(Self {
            vmcb_page,
            vmcb02_page,
            iopm_page,
            msrpm_page,
            gprs: SvmGuestGprs::default(),
            guest_efer: 0,
            apic_base: 0xFEE0_0900,
            last_npt_gen: 0,
            pending_io_in: None,
            nested_enabled: false,
            nested_run_pending: false,
            nested_gpat: 0,
            nested_epoch: None,
            nested: NestedSvmState::new(svm_features),
            shadow_npt: ShadowNptTable::new(),
            shadow_npt_hw,
            cached_vmcb12: None,
        })
    }

    #[inline]
    fn vmcb(&self) -> &Vmcb {
        // SAFETY: `vmcb_page` is 4 KiB-aligned and exclusively protected by `KvmVcpu::state`.
        unsafe { &*(self.vmcb_page.as_slice().as_ptr() as *const Vmcb) }
    }

    #[inline]
    fn vmcb_mut(&mut self) -> &mut Vmcb {
        // SAFETY: `vmcb_page` is 4 KiB-aligned and exclusively protected by `KvmVcpu::state`.
        unsafe { &mut *(self.vmcb_page.as_mut_ptr() as *mut Vmcb) }
    }

    #[inline]
    fn vmcb02(&self) -> &Vmcb {
        // SAFETY: `vmcb02_page` is 4 KiB-aligned and exclusively protected by `KvmVcpu::state`.
        unsafe { &*(self.vmcb02_page.as_slice().as_ptr() as *const Vmcb) }
    }

    #[inline]
    fn vmcb02_mut(&mut self) -> &mut Vmcb {
        // SAFETY: `vmcb02_page` is 4 KiB-aligned and exclusively protected by `KvmVcpu::state`.
        unsafe { &mut *(self.vmcb02_page.as_mut_ptr() as *mut Vmcb) }
    }

    #[inline]
    fn active_vmcb(&self) -> &Vmcb {
        if self.nested.in_guest_mode {
            self.vmcb02()
        } else {
            self.vmcb()
        }
    }

    #[inline]
    fn active_vmcb_mut(&mut self) -> &mut Vmcb {
        if self.nested.in_guest_mode {
            self.vmcb02_mut()
        } else {
            self.vmcb_mut()
        }
    }

    #[inline]
    fn active_vmcb_pa(&self) -> u64 {
        if self.nested.in_guest_mode {
            self.vmcb02_page.phys_addr()
        } else {
            self.vmcb_page.phys_addr()
        }
    }

    fn keep_backing_pages_alive(&self) -> (u64, u64) {
        (self.iopm_page.phys_addr(), self.msrpm_page.phys_addr())
    }
}

struct KvmVcpu {
    vm: Arc<KvmVm>,
    #[allow(dead_code)]
    vcpu_id: u32,
    coord: VcpuRunCoordinator,
    state: SpinLock<KvmVcpuInner>,
    run_page: Arc<SharedAnon>,
}

impl KvmVcpu {
    fn new(vm: Arc<KvmVm>, vcpu_id: u32) -> Result<Self> {
        let ncr3 = vm.npt.lock_save_irq().root_pa();
        let run_page = Arc::new(SharedAnon::new());
        run_page.truncate(PAGE_SIZE);
        let init_run = KvmRun::default();
        // SAFETY: `init_run` is a `#[repr(C)]` value initialized cleanly with no uninit bytes read beyond POD bounds.
        let run_bytes = unsafe {
            core::slice::from_raw_parts((&raw const init_run) as *const u8, size_of::<KvmRun>())
        };
        run_page.write_at(0, run_bytes)?;

        Ok(Self {
            vm,
            vcpu_id,
            coord: VcpuRunCoordinator::new(),
            state: SpinLock::new(KvmVcpuInner::new(ncr3)?),
            run_page,
        })
    }

    fn write_kvm_run(&self, run: &KvmRun) -> Result<()> {
        // SAFETY: `run` is a live `#[repr(C)]` `KvmRun` value and `size_of::<KvmRun>()` matches its initialized byte span.
        let bytes = unsafe {
            core::slice::from_raw_parts((run as *const KvmRun) as *const u8, size_of::<KvmRun>())
        };
        self.run_page.write_at(0, bytes)
    }

    fn get_regs(&self) -> KvmRegs {
        let st = self.state.lock_save_irq();
        let s = &st.vmcb().save;
        KvmRegs {
            rax: s.rax,
            rbx: st.gprs.rbx,
            rcx: st.gprs.rcx,
            rdx: st.gprs.rdx,
            rsi: st.gprs.rsi,
            rdi: st.gprs.rdi,
            rsp: s.rsp,
            rbp: st.gprs.rbp,
            r8: st.gprs.r8,
            r9: st.gprs.r9,
            r10: st.gprs.r10,
            r11: st.gprs.r11,
            r12: st.gprs.r12,
            r13: st.gprs.r13,
            r14: st.gprs.r14,
            r15: st.gprs.r15,
            rip: s.rip,
            rflags: s.rflags,
        }
    }

    fn set_regs(&self, regs: KvmRegs) {
        let mut st = self.state.lock_save_irq();
        st.gprs = SvmGuestGprs {
            rbx: regs.rbx,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rsi: regs.rsi,
            rdi: regs.rdi,
            rbp: regs.rbp,
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
        };
        let save = &mut st.vmcb_mut().save;
        save.rax = regs.rax;
        save.rsp = regs.rsp;
        save.rip = regs.rip;
        save.rflags = regs.rflags | 0x2;
    }

    fn get_sregs(&self) -> KvmSregs {
        let st = self.state.lock_save_irq();
        let s = &st.vmcb().save;
        KvmSregs {
            cs: vmcb_seg_to_kvm(s.cs),
            ds: vmcb_seg_to_kvm(s.ds),
            es: vmcb_seg_to_kvm(s.es),
            fs: vmcb_seg_to_kvm(s.fs),
            gs: vmcb_seg_to_kvm(s.gs),
            ss: vmcb_seg_to_kvm(s.ss),
            tr: vmcb_seg_to_kvm(s.tr),
            ldt: vmcb_seg_to_kvm(s.ldtr),
            gdt: KvmDtable {
                base: s.gdtr.base,
                limit: s.gdtr.limit as u16,
                padding: [0; 3],
            },
            idt: KvmDtable {
                base: s.idtr.base,
                limit: s.idtr.limit as u16,
                padding: [0; 3],
            },
            cr0: s.cr0,
            cr2: s.cr2,
            cr3: s.cr3,
            cr4: s.cr4,
            cr8: 0,
            efer: st.guest_efer,
            apic_base: st.apic_base,
            interrupt_bitmap: [0; 4],
        }
    }

    fn set_sregs(&self, sr: KvmSregs) -> Result<()> {
        let mut st = self.state.lock_save_irq();
        st.guest_efer = sr.efer;
        st.apic_base = sr.apic_base;
        let save = &mut st.vmcb_mut().save;
        save.cs = kvm_seg_to_vmcb(sr.cs);
        save.ds = kvm_seg_to_vmcb(sr.ds);
        save.es = kvm_seg_to_vmcb(sr.es);
        save.fs = kvm_seg_to_vmcb(sr.fs);
        save.gs = kvm_seg_to_vmcb(sr.gs);
        save.ss = kvm_seg_to_vmcb(sr.ss);
        save.tr = kvm_seg_to_vmcb(sr.tr);
        save.ldtr = kvm_seg_to_vmcb(sr.ldt);
        save.gdtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: sr.gdt.limit as u32,
            base: sr.gdt.base,
        };
        save.idtr = VmcbSeg {
            selector: 0,
            attrib: 0,
            limit: sr.idt.limit as u32,
            base: sr.idt.base,
        };
        save.cr0 = sr.cr0;
        save.cr2 = sr.cr2;
        save.cr3 = sr.cr3;
        save.cr4 = sr.cr4;
        // Hardware VMRUN always requires `EFER.SVME` in `vmcb.save.efer`.
        save.efer = sr.efer | EFER_SVME;
        Ok(())
    }

    fn run_loop(&self) -> Result<usize> {
        struct GuestRunGuard<'a> {
            coord: &'a VcpuRunCoordinator,
            observed_gen: u64,
        }
        impl Drop for GuestRunGuard<'_> {
            fn drop(&mut self) {
                // Return to `Idle` cleanly on exit or early `?` so neither a fault
                // nor `KVM_EXIT_HLT` leaves the vCPU coordinator stranded in `Running`/`Halted`.
                self.coord.exit_guest(false, self.observed_gen);
            }
        }

        let Some(observed_gen) = self.coord.try_enter_guest() else {
            return Err(KernelError::InUse);
        };
        let _run_guard = GuestRunGuard {
            coord: &self.coord,
            observed_gen,
        };

        let mut st = self.state.lock_save_irq();
        let _ = st.keep_backing_pages_alive();

        // Complete any pending userspace `IN` port read from the prior `KVM_EXIT_IO`.
        if let Some((size, data_off)) = st.pending_io_in.take() {
            let mut buf = [0u8; 4];
            let sz = (size as usize).min(4);
            self.run_page.read_at(data_off, &mut buf[..sz]);
            let val = u32::from_le_bytes(buf) as u64;
            let mask = match sz {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            };
            st.vmcb_mut().save.rax = (st.vmcb().save.rax & !mask) | (val & mask);
        }

        let mut out_run = KvmRun::default();

        for _ in 0..MAX_KERNEL_EXITS_PER_RUN {
            {
                let npt = self.vm.npt.lock_save_irq();
                let ncr3 = npt.root_pa();
                let npt_gen = npt.generation();
                if st.last_npt_gen != npt_gen || st.vmcb().control.ncr3 != ncr3 {
                    st.vmcb_mut().control.ncr3 = ncr3;
                    st.vmcb_mut().control.tlb_control = 1;
                    st.last_npt_gen = npt_gen;
                }
            }

            if st.active_vmcb().validate().is_err() {
                out_run.exit_reason = exit_reason::FAIL_ENTRY;
                break;
            }

            let vmcb_pa = st.active_vmcb_pa();
            let gprs_ptr: *mut SvmGuestGprs = &raw mut st.gprs;
            // SAFETY: `st` holds unique access to active VMCB and `gprs` while running.
            if unsafe { svm::run_vcpu(vmcb_pa, &mut *gprs_ptr) }.is_err() {
                out_run.exit_reason = exit_reason::FAIL_ENTRY;
                break;
            }
            st.active_vmcb_mut().control.tlb_control = TLB_CONTROL_DO_NOTHING;

            let reason = {
                let ctrl = &st.active_vmcb().control;
                VmExitReason::decode(
                    ctrl.exit_code,
                    ctrl.exit_info1,
                    ctrl.exit_info2,
                    ctrl.next_rip,
                )
            };

            if st.nested.in_guest_mode
                && let Some(vmcb01_saved) = st.nested.vmcb01_saved
                && let Some(mut vmcb12) = st.cached_vmcb12
            {
                let shadow_only = match reason {
                    VmExitReason::NestedPageFault { gpa, .. } => {
                        self.vm.npt.lock_save_irq().translate_gpa(gpa).is_some()
                            && st.shadow_npt.lookup(gpa & !0xFFF).is_none()
                    }
                    _ => false,
                };
                if matches!(
                    classify_nested_exit(&vmcb01_saved, &vmcb12, reason, shadow_only),
                    NestedExitDecision::ReflectToL1
                ) {
                    let mut vmcb01_mut = *st.vmcb();
                    let vmcb02_copy = *st.vmcb02();
                    if st
                        .nested
                        .reflect_vmexit_to_l1(&mut vmcb01_mut, &mut vmcb12, &vmcb02_copy)
                        .is_ok()
                    {
                        *st.vmcb_mut() = vmcb01_mut;
                        st.cached_vmcb12 = Some(vmcb12);
                        if let Some(epoch) = st.nested_epoch.take() {
                            let _ = self.vm.nested_tlb.exit_l2(epoch);
                        }
                        if let Some(v12_gpa) = st.nested.vmcb12_gpa {
                            let bytes = vmcb_to_bytes(&vmcb12);
                            let _ = self
                                .vm
                                .npt
                                .lock_save_irq()
                                .write_guest_page(v12_gpa, &bytes);
                        }
                        st.vmcb_mut().control.tlb_control = TLB_CONTROL_FLUSH_ALL_ASID;
                        continue;
                    }
                }
            }

            match reason {
                VmExitReason::Intr | VmExitReason::Nmi => {
                    // Drop the IRQ-saving spinlock briefly so pending host interrupts
                    // can run in the host IDT before re-entering VMRUN.
                    drop(st);
                    core::hint::spin_loop();
                    st = self.state.lock_save_irq();
                    continue;
                }
                VmExitReason::NestedPageFault {
                    gpa,
                    is_write,
                    is_exec,
                    ..
                } => {
                    let resolved = self
                        .vm
                        .npt
                        .lock_save_irq()
                        .handle_npf(gpa, is_write, is_exec);
                    match resolved {
                        Ok(true) => {
                            st.vmcb_mut().control.tlb_control = 1;
                            continue;
                        }
                        Ok(false) => {
                            let mut mmio = KvmRunMmio::default();
                            mmio.phys_addr = gpa;
                            mmio.len = 4;
                            mmio.is_write = u8::from(is_write);
                            out_run.exit_reason = exit_reason::MMIO;
                            out_run.exit_data.mmio = mmio;
                            break;
                        }
                        Err(_) => {
                            out_run.exit_reason = exit_reason::SHUTDOWN;
                            break;
                        }
                    }
                }
                VmExitReason::Cpuid => {
                    let leaf = st.active_vmcb().save.rax as u32;
                    let subleaf = st.gprs.rcx as u32;
                    let mut res = cpu_ops::cpuid(leaf, subleaf);
                    if leaf == 0x8000_0001 && !st.nested_enabled {
                        // Hide CPUID SVM capability bit (ECX[2]) unless nested SVM is enabled.
                        res.ecx &= !(1 << 2);
                    }
                    st.active_vmcb_mut().save.rax = res.eax as u64;
                    st.gprs.rbx = res.ebx as u64;
                    st.gprs.rcx = res.ecx as u64;
                    st.gprs.rdx = res.edx as u64;
                    let next = st.active_vmcb().control.next_rip;
                    let rip = st.active_vmcb().save.rip;
                    st.active_vmcb_mut().save.rip = if next > rip { next } else { rip + 2 };
                    continue;
                }
                VmExitReason::Vmrun => {
                    if !st.nested_enabled || st.nested.in_guest_mode {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    }
                    let vmcb12_gpa = st.vmcb().save.rax;
                    let mut raw_buf = [0u8; PAGE_SIZE];
                    if self
                        .vm
                        .npt
                        .lock_save_irq()
                        .read_guest_page(vmcb12_gpa, &mut raw_buf)
                        .is_err()
                    {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    }
                    let raw_vmcb12 = bytes_to_vmcb(&raw_buf);
                    let Ok(vmcb12) = Vmcb12::new(vmcb12_gpa, raw_vmcb12, st.nested.features) else {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    };
                    self.sync_nested_shadow_npt(&mut st);
                    let Some((epoch, need_flush)) = self.vm.nested_tlb.try_enter_l2() else {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    };
                    let flush_by_asid = st.nested.features.flush_by_asid;
                    let tlb_ctrl = if need_flush {
                        TLB_CONTROL_FLUSH_ALL_ASID
                    } else {
                        st.shadow_npt.consume_tlb_control(flush_by_asid)
                    };
                    let vmcb01 = *st.vmcb();
                    let shadow_ncr3 = st.shadow_npt_hw.root_pa();
                    let l2_asid = vmcb12.raw.control.guest_asid.max(1);
                    let Ok(vmcb02) =
                        st.nested
                            .enter_l2(&vmcb01, &vmcb12, shadow_ncr3, l2_asid, tlb_ctrl)
                    else {
                        let _ = self.vm.nested_tlb.exit_l2(epoch);
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    };
                    *st.vmcb02_mut() = vmcb02;
                    st.nested_epoch = Some(epoch);
                    st.cached_vmcb12 = Some(vmcb12.raw);
                    continue;
                }
                VmExitReason::Ioio {
                    port,
                    is_out,
                    size,
                    next_rip,
                    ..
                } => {
                    let rip = st.vmcb().save.rip;
                    st.vmcb_mut().save.rip = if next_rip > rip { next_rip } else { rip + 1 };
                    let sz = (size as usize).clamp(1, 4);
                    if is_out {
                        let bytes = (st.vmcb().save.rax as u32).to_le_bytes();
                        self.run_page.write_at(KVM_IO_DATA_OFFSET, &bytes[..sz])?;
                    } else {
                        st.pending_io_in = Some((size, KVM_IO_DATA_OFFSET));
                    }
                    out_run.exit_reason = exit_reason::IO;
                    out_run.exit_data.io = KvmRunIo {
                        direction: if is_out {
                            KVM_EXIT_IO_OUT
                        } else {
                            KVM_EXIT_IO_IN
                        },
                        size,
                        port,
                        count: 1,
                        data_offset: KVM_IO_DATA_OFFSET as u64,
                    };
                    break;
                }
                VmExitReason::Hlt => {
                    let rip = st.vmcb().save.rip;
                    let next = st.vmcb().control.next_rip;
                    st.vmcb_mut().save.rip = if next > rip { next } else { rip + 1 };
                    out_run.exit_reason = exit_reason::HLT;
                    break;
                }
                VmExitReason::Shutdown => {
                    out_run.exit_reason = exit_reason::SHUTDOWN;
                    break;
                }
                _ => {
                    out_run.exit_reason = exit_reason::FAIL_ENTRY;
                    break;
                }
            }
        }

        drop(st);
        self.write_kvm_run(&out_run)?;
        Ok(0)
    }

    fn sync_nested_shadow_npt(&self, st: &mut KvmVcpuInner) {
        let l0_space = self.vm.npt.lock_save_irq().build_npt_space();
        if st.shadow_npt.sync_with_l0(&l0_space) > 0 {
            for m in l0_space.mappings() {
                if let Some(sm) = st.shadow_npt.lookup(m.gpa) {
                    let _ = st
                        .shadow_npt_hw
                        .map_4k(sm.l2_gpa, sm.l0_hpa, sm.effective_perm);
                }
            }
        }
    }

    fn set_nested_state(
        &self,
        hdr: UserKvmNestedStateHeader,
        vmcb12_bytes: Option<Vec<u8>>,
    ) -> Result<()> {
        if hdr.format != KVM_STATE_NESTED_FORMAT_SVM
            || (hdr.flags & !KVM_STATE_NESTED_ALLOWED_FLAGS) != 0
            || (hdr.size as usize) < KVM_STATE_NESTED_HEADER_SIZE
            || (hdr.size as usize) > KVM_STATE_NESTED_SVM_MAX_SIZE
        {
            return Err(KernelError::InvalidValue);
        }

        let mut st = self.state.lock_save_irq();
        if (hdr.flags & KVM_STATE_NESTED_GUEST_MODE) != 0 {
            let Some(bytes) = vmcb12_bytes else {
                return Err(KernelError::InvalidValue);
            };
            if bytes.len() != PAGE_SIZE {
                return Err(KernelError::InvalidValue);
            }
            let raw_vmcb12 = bytes_to_vmcb(&bytes);
            let vmcb12 = Vmcb12::new(hdr.vmcb_pa, raw_vmcb12, st.nested.features)
                .map_err(|_| KernelError::InvalidValue)?;

            if st.nested.in_guest_mode
                && let Some(epoch) = st.nested_epoch.take()
            {
                let _ = self.vm.nested_tlb.exit_l2(epoch);
                st.nested.in_guest_mode = false;
                if let Some(saved01) = st.nested.vmcb01_saved.take() {
                    *st.vmcb_mut() = saved01;
                }
            }

            let l0_space = self.vm.npt.lock_save_irq().build_npt_space();
            let _ = st.shadow_npt.sync_with_l0(&l0_space);
            if l0_space.lookup(hdr.vmcb_pa).is_some()
                && let Ok(entry) =
                    st.shadow_npt
                        .map_l2_page(&l0_space, hdr.vmcb_pa, hdr.vmcb_pa, NptPerm::RW)
            {
                let _ = st
                    .shadow_npt_hw
                    .map_4k(entry.l2_gpa, entry.l0_hpa, entry.effective_perm);
            }

            let (epoch, need_flush) = self
                .vm
                .nested_tlb
                .try_enter_l2()
                .ok_or(KernelError::InUse)?;
            let flush_by_asid = st.nested.features.flush_by_asid;
            let tlb_ctrl = if need_flush {
                TLB_CONTROL_FLUSH_ALL_ASID
            } else {
                st.shadow_npt.consume_tlb_control(flush_by_asid)
            };
            let vmcb01 = *st.vmcb();
            let shadow_ncr3 = st.shadow_npt_hw.root_pa();
            let l2_asid = vmcb12.raw.control.guest_asid.max(1);
            let vmcb02 = match st
                .nested
                .enter_l2(&vmcb01, &vmcb12, shadow_ncr3, l2_asid, tlb_ctrl)
            {
                Ok(v) => v,
                Err(_) => {
                    let _ = self.vm.nested_tlb.exit_l2(epoch);
                    return Err(KernelError::InvalidValue);
                }
            };
            *st.vmcb02_mut() = vmcb02;
            st.nested_epoch = Some(epoch);
            st.cached_vmcb12 = Some(vmcb12.raw);
        } else if st.nested.in_guest_mode {
            if let Some(epoch) = st.nested_epoch.take() {
                let _ = self.vm.nested_tlb.exit_l2(epoch);
            }
            if let Some(saved01) = st.nested.vmcb01_saved.take() {
                *st.vmcb_mut() = saved01;
            }
            st.nested.in_guest_mode = false;
            st.nested.vmcb12_gpa = None;
            st.cached_vmcb12 = None;
        }

        st.nested_enabled = true;
        st.nested.l1_gif = (hdr.flags & KVM_STATE_NESTED_GIF_SET) != 0;
        st.nested_run_pending = (hdr.flags & KVM_STATE_NESTED_RUN_PENDING) != 0;
        st.nested_gpat = hdr.gpat;
        Ok(())
    }

    fn get_nested_state(
        &self,
        buf_size: u32,
    ) -> Result<(UserKvmNestedStateHeader, Option<Vec<u8>>)> {
        if (buf_size as usize) < KVM_STATE_NESTED_HEADER_SIZE {
            return Err(KernelError::InvalidValue);
        }
        let st = self.state.lock_save_irq();
        let mut flags = 0u16;
        if st.nested.l1_gif {
            flags |= KVM_STATE_NESTED_GIF_SET;
        }
        if st.nested.in_guest_mode {
            flags |= KVM_STATE_NESTED_GUEST_MODE;
        }
        if st.nested_run_pending {
            flags |= KVM_STATE_NESTED_RUN_PENDING;
        }

        let need_vmcb = st.nested.in_guest_mode;
        let reported_size = if need_vmcb {
            KVM_STATE_NESTED_SVM_MAX_SIZE as u32
        } else {
            KVM_STATE_NESTED_HEADER_SIZE as u32
        };

        let hdr = UserKvmNestedStateHeader {
            flags,
            format: KVM_STATE_NESTED_FORMAT_SVM,
            size: reported_size,
            vmcb_pa: st.nested.vmcb12_gpa.unwrap_or(0),
            gpat: st.nested_gpat,
            pad: [0; 104],
        };

        let data = if need_vmcb && buf_size >= reported_size {
            let mut bytes = vec![0u8; PAGE_SIZE];
            bytes.copy_from_slice(&st.vmcb02_page.as_slice()[..PAGE_SIZE]);
            // Never leak L0 host-physical table pointers to userspace.
            for off in [
                offset_of!(VmcbControlArea, iopm_base_pa),
                offset_of!(VmcbControlArea, msrpm_base_pa),
                offset_of!(VmcbControlArea, ncr3),
                offset_of!(VmcbControlArea, avic_apic_bar),
                offset_of!(VmcbControlArea, guest_pa_of_ghcb),
                offset_of!(VmcbControlArea, avic_backing_page_ptr),
                offset_of!(VmcbControlArea, avic_logical_table_ptr),
                offset_of!(VmcbControlArea, avic_physical_table_ptr),
                offset_of!(VmcbControlArea, vmsa_ptr),
            ] {
                bytes[off..off + 8].fill(0);
            }
            Some(bytes)
        } else {
            None
        };

        Ok((hdr, data))
    }
}

#[inline]
fn bytes_to_vmcb(bytes: &[u8]) -> Vmcb {
    // SAFETY: `Vmcb` is a 4096-byte `#[repr(C)]` POD value; unaligned read copies all 4096 bytes.
    unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const Vmcb) }
}

#[inline]
fn vmcb_to_bytes(vmcb: &Vmcb) -> [u8; PAGE_SIZE] {
    let mut out = [0u8; PAGE_SIZE];
    // SAFETY: `Vmcb` is 4096 bytes with no uninitialized padding assumptions beyond raw bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            vmcb as *const Vmcb as *const u8,
            out.as_mut_ptr(),
            PAGE_SIZE,
        );
    }
    out
}

struct KvmSystemFileOps;

#[async_trait]
impl FileOps for KvmSystemFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_GET_API_VERSION as usize => Ok(KVM_API_VERSION as usize),
            KVM_GET_VCPU_MMAP_SIZE => Ok(PAGE_SIZE),
            KVM_CHECK_EXTENSION => match argp {
                // KVM_CAP_USER_MEMORY (3), KVM_CAP_NR_VCPUS (9), KVM_CAP_MAX_VCPUS (66)
                3 | 9 | 66 => Ok(1),
                // KVM_CAP_NESTED_STATE (157) returns max nested state buffer size.
                KVM_CAP_NESTED_STATE => Ok(KVM_STATE_NESTED_SVM_MAX_SIZE),
                _ => Ok(0),
            },
            x if x == KVM_CREATE_VM as usize => {
                let vm = Arc::new(KvmVm::new()?);
                let file = Arc::new(OpenFile::new(
                    Box::new(KvmVmFileOps { vm }),
                    OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
                ));
                let fd = current_work()
                    .fd_table
                    .lock_save_irq()
                    .insert_with_flags(file, FdFlags::CLOEXEC)?;
                Ok(fd.as_raw() as usize)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmVmFileOps {
    vm: Arc<KvmVm>,
}

#[async_trait]
impl FileOps for KvmVmFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_SET_USER_MEMORY_REGION as usize => {
                let raw = copy_from_user(TUA::<UserKvmMemRegion>::from_value(argp)).await?;
                let reg = SingleFetchGuard::from_single_copy(raw)
                    .validate(|r| {
                        let m = r.0;
                        if (m.guest_phys_addr & 0xFFF) != 0
                            || (m.memory_size & 0xFFF) != 0
                            || (m.userspace_addr & 0xFFF) != 0
                            || m.memory_size == 0
                            || m.memory_size > 256 * 1024 * 1024
                        {
                            return Err(SecurityError::Einval);
                        }
                        validate_user_slice(m.userspace_addr, m.memory_size as usize).map(|_| ())
                    })
                    .map_err(|_| KernelError::InvalidValue)?
                    .consume();
                self.vm.set_user_memory_region(reg.0).await?;
                Ok(0)
            }
            x if x == KVM_CREATE_VCPU as usize => {
                let vcpu_id = if argp == 0 {
                    let mut next = self.vm.next_vcpu_id.lock_save_irq();
                    let id = *next;
                    *next = next.saturating_add(1);
                    id
                } else {
                    argp as u32
                };
                let vcpu = Arc::new(KvmVcpu::new(self.vm.clone(), vcpu_id)?);
                self.vm.register_vcpu(&vcpu);
                let file = Arc::new(OpenFile::new(
                    Box::new(KvmVcpuFileOps { vcpu }),
                    OpenFlags::O_RDWR | OpenFlags::O_CLOEXEC,
                ));
                let fd = current_work()
                    .fd_table
                    .lock_save_irq()
                    .insert_with_flags(file, FdFlags::CLOEXEC)?;
                Ok(fd.as_raw() as usize)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmVcpuFileOps {
    vcpu: Arc<KvmVcpu>,
}

#[async_trait]
impl FileOps for KvmVcpuFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        if offset != 0 || len == 0 || len > PAGE_SIZE {
            return Some(Err(KernelError::InvalidValue));
        }
        Some(Ok((self.vcpu.run_page.clone(), 0)))
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            x if x == KVM_GET_REGS as usize => {
                let regs = UserKvmRegs(self.vcpu.get_regs());
                copy_to_user(TUA::<UserKvmRegs>::from_value(argp), regs).await?;
                Ok(0)
            }
            x if x == KVM_SET_REGS as usize => {
                let regs = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmRegs>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                self.vcpu.set_regs(regs.0);
                Ok(0)
            }
            x if x == KVM_GET_SREGS as usize => {
                let sregs = self.vcpu.get_sregs();
                copy_to_user(TUA::<KvmSregs>::from_value(argp), sregs).await?;
                Ok(0)
            }
            x if x == KVM_SET_SREGS as usize => {
                let sregs = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<KvmSregs>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                self.vcpu.set_sregs(sregs)?;
                Ok(0)
            }
            x if x == KVM_RUN as usize => self.vcpu.run_loop(),
            KVM_GET_NESTED_STATE => {
                let hdr_in = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmNestedStateHeader>::from_value(argp)).await?,
                )
                .validate(|h| {
                    if (h.size as usize) < KVM_STATE_NESTED_HEADER_SIZE {
                        return Err(SecurityError::Einval);
                    }
                    Ok(())
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let (hdr_out, data) = self.vcpu.get_nested_state(hdr_in.size)?;
                copy_to_user(TUA::<UserKvmNestedStateHeader>::from_value(argp), hdr_out).await?;
                if let Some(bytes) = data {
                    let data_ua = argp
                        .checked_add(KVM_STATE_NESTED_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    copy_to_user_slice(&bytes, UA::from_value(data_ua)).await?;
                }
                Ok(0)
            }
            KVM_SET_NESTED_STATE => {
                let hdr = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<UserKvmNestedStateHeader>::from_value(argp)).await?,
                )
                .validate(|h| {
                    if h.format != KVM_STATE_NESTED_FORMAT_SVM
                        || (h.flags & !KVM_STATE_NESTED_ALLOWED_FLAGS) != 0
                        || (h.size as usize) < KVM_STATE_NESTED_HEADER_SIZE
                        || (h.size as usize) > KVM_STATE_NESTED_SVM_MAX_SIZE
                    {
                        return Err(SecurityError::Einval);
                    }
                    Ok(())
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let vmcb12_bytes = if (hdr.flags & KVM_STATE_NESTED_GUEST_MODE) != 0 {
                    if (hdr.size as usize) < KVM_STATE_NESTED_SVM_MAX_SIZE {
                        return Err(KernelError::InvalidValue);
                    }
                    let data_ua = argp
                        .checked_add(KVM_STATE_NESTED_HEADER_SIZE)
                        .ok_or(KernelError::Fault)?;
                    let mut raw = vec![0u8; PAGE_SIZE];
                    copy_from_user_slice(UA::from_value(data_ua), &mut raw).await?;
                    let mut snap = CopyOnceSlice::from_kernel_snapshot(&raw);
                    let slice = snap
                        .take_bytes(PAGE_SIZE)
                        .map_err(|_| KernelError::InvalidValue)?;
                    Some(slice.to_vec())
                } else {
                    None
                };
                self.vcpu.set_nested_state(hdr, vmcb12_bytes)?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct KvmDevice;

impl OpenableDevice for KvmDevice {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if svm::probe_svm().is_none() {
            return Err(FsError::NoDevice.into());
        }
        Ok(Arc::new(OpenFile::new(Box::new(KvmSystemFileOps), flags)))
    }
}

struct KvmCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for KvmCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == KVM_MISC_MINOR).then(|| self.dev.clone())
    }
}

pub fn kvm_chardev_init(
    _bus: &mut crate::drivers::init::PlatformBus,
    dm: &mut DriverManager,
) -> Result<()> {
    let drv = Arc::new(KvmCharDriver {
        dev: Arc::new(KvmDevice),
    });
    dm.register_char_driver(ReservedMajors::Kvm as _, drv)?;
    let _ = devfs().mknod(
        alloc::string::String::from("kvm"),
        CharDevDescriptor {
            major: ReservedMajors::Kvm as _,
            minor: KVM_MISC_MINOR,
        },
        FilePermissions::from_bits_retain(0o660),
    );
    if let Some(caps) = svm::probe_svm() {
        info!(
            "kvm: Zen5/AMD SVM online on /dev/kvm (rev={}, nasid={}, np={}, nrips={})",
            caps.rev, caps.nasid, caps.np_supported, caps.nrips_supported
        );
    }
    Ok(())
}

kernel_driver!(kvm_chardev_init);
