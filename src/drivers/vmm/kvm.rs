//! `/dev/kvm` Linux-compatible VMM character device driver backed by Zen 5
//! `AMD SVM` (`src/arch/x86_64/svm.rs`), `crates/libkernel-vmm`, and optional
//! `AMD-Vi` strict-domain DMA containment.

#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    mem::{align_of, size_of},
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
    nested::{CPUID_AMD_SVM, NestedSvmState, SvmFeatures, Vmcb12},
    vcpu_sync::{VcpuRunCoordinator, VcpuState},
    vmcb::{
        EFER_SVME, INTERCEPT_CLGI, INTERCEPT_CPUID, INTERCEPT_HLT, INTERCEPT_IOIO_PROT,
        INTERCEPT_MSR_PROT, INTERCEPT_SHUTDOWN, INTERCEPT_SKINIT, INTERCEPT_STGI, INTERCEPT_VMLOAD,
        INTERCEPT_VMMCALL, INTERCEPT_VMRUN, INTERCEPT_VMSAVE, NP_ENABLE_BIT,
        TLB_CONTROL_FLUSH_ALL_ASID, Vmcb, VmcbSeg,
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
        CharDriver, DriverManager, OpenableDevice, ReservedMajors,
        dma::{DmaBuffer, TypedFrame},
        fs::dev::devfs,
        iommu::amd_vi,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::{
        shared_anon::SharedAnon,
        uaccess::{copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice},
    },
    process::fd_table::FdFlags,
    sched::current_work,
    sync::SpinLock,
};
use libkernel::pod::{Pod, as_bytes, from_bytes};
use libkernel_security::{
    SecurityError,
    toctou::{CopyOnceSlice, SingleFetchGuard},
    uaccess::validate_user_slice,
};

use super::{
    nested,
    npt::{KvmMemorySlot, NptPageTable},
};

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
#[derive(Clone, Copy, Pod)]
#[pod(crate = libkernel)]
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

crate::impl_user_copyable_pod!(UserKvmNestedStateHeader);

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = libkernel)]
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
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = libkernel)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = libkernel)]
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
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = libkernel)]
struct UserKvmRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

impl From<KvmRegs> for UserKvmRegs {
    fn from(r: KvmRegs) -> Self {
        Self {
            rax: r.rax,
            rbx: r.rbx,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            rsp: r.rsp,
            rbp: r.rbp,
            r8: r.r8,
            r9: r.r9,
            r10: r.r10,
            r11: r.r11,
            r12: r.r12,
            r13: r.r13,
            r14: r.r14,
            r15: r.r15,
            rip: r.rip,
            rflags: r.rflags,
        }
    }
}

impl From<UserKvmRegs> for KvmRegs {
    fn from(r: UserKvmRegs) -> Self {
        Self {
            rax: r.rax,
            rbx: r.rbx,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            rsp: r.rsp,
            rbp: r.rbp,
            r8: r.r8,
            r9: r.r9,
            r10: r.r10,
            r11: r.r11,
            r12: r.r12,
            r13: r.r13,
            r14: r.r14,
            r15: r.r15,
            rip: r.rip,
            rflags: r.rflags,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Pod)]
#[pod(crate = libkernel)]
struct UserKvmMemRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

impl From<UserKvmMemRegion> for KvmUserspaceMemoryRegion {
    fn from(m: UserKvmMemRegion) -> Self {
        Self {
            slot: m.slot,
            flags: m.flags,
            guest_phys_addr: m.guest_phys_addr,
            memory_size: m.memory_size,
            userspace_addr: m.userspace_addr,
        }
    }
}

const _: () = {
    assert!(size_of::<UserKvmRegs>() == size_of::<KvmRegs>());
    assert!(align_of::<UserKvmRegs>() == align_of::<KvmRegs>());
    assert!(size_of::<UserKvmMemRegion>() == size_of::<KvmUserspaceMemoryRegion>());
    assert!(align_of::<UserKvmMemRegion>() == align_of::<KvmUserspaceMemoryRegion>());
};

crate::impl_user_copyable_pod!(KvmSregs, UserKvmRegs, UserKvmMemRegion);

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
    next_vcpu_id: SpinLock<u32>,
    vcpus: SpinLock<Vec<Weak<KvmVcpu>>>,
}

impl KvmVm {
    fn new() -> Result<Self> {
        let iommu_domain = if acpi::ivrs_bytes().is_some() {
            amd_vi::AmdViDomain::new().ok()
        } else {
            None
        };
        Ok(Self {
            npt: SpinLock::new(NptPageTable::new(iommu_domain)?),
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
        // Every RUN publishes Running before acquiring npt. Don't release
        // backing pages while hardware can still walk an old L0 or L2 root.
        let res = {
            let mut npt = self.npt.lock_save_irq();
            if self
                .vcpus
                .lock_save_irq()
                .iter()
                .filter_map(Weak::upgrade)
                .any(|v| v.coord.state() == VcpuState::Running)
            {
                return Err(KernelError::InUse);
            }
            npt.set_slot(slot)
        };
        self.notify_npt_update();
        res
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct VmcbPage(Vmcb);

// SAFETY: `Vmcb` is a `#[repr(C, align(4096))]` 4096-byte struct whose fields
// (`VmcbControlArea` 1024 B + `VmcbSaveStateArea` 3072 B) are all plain
// integers/byte arrays with explicit `_reserved_*` fields covering every byte
// and zero implicit padding.
unsafe impl Pod for VmcbPage {}

struct KvmVcpuInner {
    vmcb_page: TypedFrame<VmcbPage>,
    vmcb02_page: TypedFrame<VmcbPage>,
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
    nested: NestedSvmState,
    shadow_npt_hw: NptPageTable,
    cached_vmcb12: Option<Vmcb>,
}

impl KvmVcpuInner {
    fn new(ncr3: u64) -> Result<Self> {
        const {
            assert!(size_of::<Vmcb>() == PAGE_SIZE);
            assert!(align_of::<Vmcb>() == PAGE_SIZE);
        }
        let mut vmcb_page = TypedFrame::<VmcbPage>::alloc_zeroed()?;
        let vmcb02_page = TypedFrame::<VmcbPage>::alloc_zeroed()?;
        let mut iopm_page = DmaBuffer::alloc_zeroed(3 * PAGE_SIZE)?;
        let mut msrpm_page = DmaBuffer::alloc_zeroed(2 * PAGE_SIZE)?;
        let shadow_npt_hw = NptPageTable::new(None)?;
        iopm_page.as_mut_slice().fill(0xFF);
        msrpm_page.as_mut_slice().fill(0xFF);

        let vmcb = &mut vmcb_page.as_mut().0;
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
            nested: NestedSvmState::new(svm_features),
            shadow_npt_hw,
            cached_vmcb12: None,
        })
    }

    #[inline]
    fn vmcb(&self) -> &Vmcb {
        &self.vmcb_page.as_ref().0
    }

    #[inline]
    fn vmcb_mut(&mut self) -> &mut Vmcb {
        &mut self.vmcb_page.as_mut().0
    }

    #[inline]
    fn vmcb02(&self) -> &Vmcb {
        &self.vmcb02_page.as_ref().0
    }

    #[inline]
    fn vmcb02_mut(&mut self) -> &mut Vmcb {
        &mut self.vmcb02_page.as_mut().0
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
            self.vmcb02_page.paddr()
        } else {
            self.vmcb_page.paddr()
        }
    }

    fn enter_nested(&mut self, vmcb12: Vmcb12, from_vmrun: bool) -> Result<()> {
        // Build the replacement off to the side. A rejected SET must not
        // consume a previous guest's L1 state, pending I/O, or shadow root.
        let mut nested = NestedSvmState::new(self.nested.features);
        let vmcb02 = nested
            .enter_l2(
                self.vmcb(),
                &vmcb12,
                self.shadow_npt_hw.root_pa(),
                self.vmcb().control.guest_asid,
                TLB_CONTROL_FLUSH_ALL_ASID,
            )
            .map_err(|_| KernelError::InvalidValue)?;
        let saved = nested.vmcb01_saved.as_mut().ok_or(KernelError::Fault)?;
        if from_vmrun {
            let next = saved.control.next_rip;
            saved.save.rip = if nested.features.nrips && next > saved.save.rip {
                next
            } else {
                saved.save.rip.wrapping_add(3)
            };
        }
        // The saved RIP already represents the L1 continuation, including
        // when restoring userspace state rather than emulating a VMRUN.
        saved.control.next_rip = 0;
        *self.vmcb_mut() = *saved;
        self.shadow_npt_hw.clear_shadow();
        *self.vmcb02_mut() = vmcb02;
        self.nested = nested;
        self.cached_vmcb12 = Some(vmcb12.raw);
        Ok(())
    }

    fn reflect_nested(&mut self, npt: &NptPageTable) -> Result<()> {
        let vmcb12 = self.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
        let active = *self.vmcb02();
        let l1 = nested::reflect(
            &mut self.nested,
            vmcb12,
            &active,
            KernelError::Fault,
            |gpa, guest| npt.write_guest_page(gpa, &vmcb_to_bytes(guest)),
        )?;
        *self.vmcb_mut() = l1;
        self.cached_vmcb12 = None;
        self.nested_run_pending = false;
        Ok(())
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

fn encode_kvm_run(run: &KvmRun, payload: &[u8]) -> [u8; 288] {
    const {
        assert!(size_of::<KvmRun>() == 288);
    }
    let mut buf = [0u8; 288];
    buf[0] = run.request_interrupt_window;
    buf[1] = run.immediate_exit;
    buf[8..12].copy_from_slice(&run.exit_reason.to_le_bytes());
    buf[12] = run.ready_for_interrupt_injection;
    buf[13] = run.if_flag;
    buf[14..16].copy_from_slice(&run.flags.to_le_bytes());
    buf[16..24].copy_from_slice(&run.cr8.to_le_bytes());
    buf[24..32].copy_from_slice(&run.apic_base.to_le_bytes());
    let copy_len = payload.len().min(256);
    buf[32..32 + copy_len].copy_from_slice(&payload[..copy_len]);
    buf
}

fn encode_kvm_run_io(io: &KvmRunIo) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0] = io.direction;
    buf[1] = io.size;
    buf[2..4].copy_from_slice(&io.port.to_le_bytes());
    buf[4..8].copy_from_slice(&io.count.to_le_bytes());
    buf[8..16].copy_from_slice(&io.data_offset.to_le_bytes());
    buf
}

fn encode_kvm_run_mmio(mmio: &KvmRunMmio) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0..8].copy_from_slice(&mmio.phys_addr.to_le_bytes());
    buf[8..16].copy_from_slice(&mmio.data);
    buf[16..20].copy_from_slice(&mmio.len.to_le_bytes());
    buf[20] = mmio.is_write;
    buf
}

impl KvmVcpu {
    fn new(vm: Arc<KvmVm>, vcpu_id: u32) -> Result<Self> {
        let ncr3 = vm.npt.lock_save_irq().root_pa();
        let run_page = Arc::new(SharedAnon::new());
        run_page.truncate(PAGE_SIZE);
        let init_run = KvmRun::default();
        let run_bytes = encode_kvm_run(&init_run, &[]);
        run_page.write_at(0, &run_bytes)?;

        Ok(Self {
            vm,
            vcpu_id,
            coord: VcpuRunCoordinator::new(),
            state: SpinLock::new(KvmVcpuInner::new(ncr3)?),
            run_page,
        })
    }

    fn write_kvm_run(&self, run: &KvmRun, payload: &[u8]) -> Result<()> {
        let bytes = encode_kvm_run(run, payload);
        self.run_page.write_at(0, &bytes)
    }

    fn get_regs(&self) -> KvmRegs {
        let st = self.state.lock_save_irq();
        let s = &st.active_vmcb().save;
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
        let save = &mut st.active_vmcb_mut().save;
        save.rax = regs.rax;
        save.rsp = regs.rsp;
        save.rip = regs.rip;
        save.rflags = regs.rflags | 0x2;
    }

    fn get_sregs(&self) -> KvmSregs {
        let st = self.state.lock_save_irq();
        let s = &st.active_vmcb().save;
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
            efer: if st.nested.in_guest_mode {
                s.efer
            } else {
                st.guest_efer
            },
            apic_base: st.apic_base,
            interrupt_bitmap: [0; 4],
        }
    }

    fn set_sregs(&self, sr: KvmSregs) -> Result<()> {
        let mut st = self.state.lock_save_irq();
        if !st.nested.in_guest_mode {
            st.guest_efer = sr.efer;
            st.apic_base = sr.apic_base;
        }
        let save = &mut st.active_vmcb_mut().save;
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
        if st.nested.in_guest_mode {
            // Userspace may have edited L1 page tables while L2 was stopped.
            st.shadow_npt_hw.clear_shadow();
        }

        // Complete any pending userspace `IN` port read from the prior `KVM_EXIT_IO`.
        if let Some((size, data_off)) = st.pending_io_in.take() {
            let mut buf = [0u8; 4];
            let sz = (size as usize).min(4);
            self.run_page.read_at(data_off, &mut buf[..sz]);
            let val = u32::from_le_bytes(buf) as u64;
            let mask = match sz {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => u64::MAX, // IN EAX zero-extends into RAX.
            };
            let save = &mut st.active_vmcb_mut().save;
            save.rax = (save.rax & !mask) | (val & mask);
        }

        let mut out_run = KvmRun::default();
        let mut out_payload = [0u8; 256];

        for _ in 0..MAX_KERNEL_EXITS_PER_RUN {
            {
                let npt = self.vm.npt.lock_save_irq();
                let ncr3 = npt.root_pa();
                let npt_gen = npt.generation();
                if st.last_npt_gen != npt_gen || st.vmcb().control.ncr3 != ncr3 {
                    st.vmcb_mut().control.ncr3 = ncr3;
                    st.shadow_npt_hw.clear_shadow();
                    st.last_npt_gen = npt_gen;
                }
            }

            if st.active_vmcb().validate().is_err() {
                out_run.exit_reason = exit_reason::FAIL_ENTRY;
                break;
            }

            // ASIDs are not allocated uniquely per physical CPU. Flush on
            // every hardware entry, also covering migration and root changes.
            st.active_vmcb_mut().control.tlb_control = TLB_CONTROL_FLUSH_ALL_ASID;
            let vmcb_pa = st.active_vmcb_pa();
            let gprs_ptr: *mut SvmGuestGprs = &raw mut st.gprs;
            // SAFETY: `st` holds unique access to active VMCB and `gprs` while running.
            if unsafe { svm::run_vcpu(vmcb_pa, &mut *gprs_ptr) }.is_err() {
                out_run.exit_reason = exit_reason::FAIL_ENTRY;
                break;
            }
            st.nested_run_pending = false;

            let reason = {
                let ctrl = &st.active_vmcb().control;
                VmExitReason::decode(
                    ctrl.exit_code,
                    ctrl.exit_info1,
                    ctrl.exit_info2,
                    ctrl.next_rip,
                )
            };

            if st.nested.in_guest_mode {
                let vmcb12 = st.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
                if let VmExitReason::NestedPageFault {
                    gpa, error_code, ..
                } = reason
                {
                    let npt = self.vm.npt.lock_save_irq();
                    match nested::walk(
                        vmcb12,
                        gpa,
                        error_code,
                        |addr| npt.read_guest_entry(addr),
                        |addr, old, new| npt.mark_guest_entry(addr, old, new),
                    ) {
                        Ok(l1_gpa) => {
                            // A missing L0 slot is not an L1 permission fault.
                            // Don't fabricate an MMIO width or completion for L2.
                            let (hpa, readonly) =
                                npt.translate_gpa(l1_gpa).ok_or(KernelError::Fault)?;
                            let (page, perm) = nested::shadow_leaf(gpa, readonly, error_code)
                                .ok_or(KernelError::NotPermitted)?;
                            st.shadow_npt_hw.map_4k(page, hpa, perm)?;
                        }
                        Err(nested::WalkError::Reflect(code)) => {
                            st.vmcb02_mut().control.exit_info1 = code;
                            st.reflect_nested(&npt)?;
                        }
                        Err(nested::WalkError::Backing) => return Err(KernelError::Fault),
                    }
                    continue;
                }
                if nested::intercepted(
                    vmcb12,
                    reason,
                    st.vmcb02().control.exit_code,
                    st.gprs.rcx as u32,
                    |addr| self.vm.npt.lock_save_irq().read_guest_entry(addr),
                )
                .ok_or(KernelError::Fault)?
                {
                    st.reflect_nested(&self.vm.npt.lock_save_irq())?;
                    continue;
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
                            let encoded = encode_kvm_run_mmio(&mmio);
                            out_payload[..encoded.len()].copy_from_slice(&encoded);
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
                    if leaf == 0x8000_0001 && (!st.nested_enabled || st.nested.in_guest_mode) {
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
                    if !st.nested_enabled
                        || st.nested.in_guest_mode
                        || st.guest_efer & EFER_SVME == 0
                        || st.vmcb().save.cr0 & 1 == 0
                        || st.vmcb().save.cpl != 0
                    {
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
                    if st.enter_nested(vmcb12, true).is_err() {
                        out_run.exit_reason = exit_reason::FAIL_ENTRY;
                        break;
                    }
                    continue;
                }
                VmExitReason::Ioio { str_op: true, .. } if st.nested.in_guest_mode => {
                    return Err(KernelError::NotSupported);
                }
                VmExitReason::Ioio {
                    port,
                    is_out,
                    size,
                    next_rip,
                    ..
                } => {
                    let active = st.active_vmcb_mut();
                    // IOIO also reports the following RIP in EXITINFO2 on
                    // machines without general NextRIP support.
                    active.save.rip = if active.control.exit_info2 != 0 {
                        active.control.exit_info2
                    } else if next_rip > active.save.rip {
                        next_rip
                    } else {
                        active.save.rip.wrapping_add(1)
                    };
                    let sz = (size as usize).clamp(1, 4);
                    if is_out {
                        let bytes = (active.save.rax as u32).to_le_bytes();
                        self.run_page.write_at(KVM_IO_DATA_OFFSET, &bytes[..sz])?;
                    } else {
                        st.pending_io_in = Some((size, KVM_IO_DATA_OFFSET));
                    }
                    out_run.exit_reason = exit_reason::IO;
                    let encoded = encode_kvm_run_io(&KvmRunIo {
                        direction: if is_out {
                            KVM_EXIT_IO_OUT
                        } else {
                            KVM_EXIT_IO_IN
                        },
                        size,
                        port,
                        count: 1,
                        data_offset: KVM_IO_DATA_OFFSET as u64,
                    });
                    out_payload[..encoded.len()].copy_from_slice(&encoded);
                    break;
                }
                VmExitReason::Hlt => {
                    let active = st.active_vmcb_mut();
                    let rip = active.save.rip;
                    let next = active.control.next_rip;
                    active.save.rip = if next > rip {
                        next
                    } else {
                        rip.wrapping_add(1)
                    };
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
        self.write_kvm_run(&out_run, &out_payload)?;
        Ok(0)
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
        if st.pending_io_in.is_some() || self.coord.state() == VcpuState::Running {
            return Err(KernelError::InUse);
        }
        if hdr.flags & KVM_STATE_NESTED_RUN_PENDING != 0
            && hdr.flags & KVM_STATE_NESTED_GUEST_MODE == 0
        {
            return Err(KernelError::InvalidValue);
        }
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

            st.enter_nested(vmcb12, false)?;
        } else if st.nested.in_guest_mode {
            let saved = st.nested.vmcb01_saved.take().ok_or(KernelError::Fault)?;
            *st.vmcb_mut() = saved;
            st.nested = NestedSvmState::new(st.nested.features);
            st.cached_vmcb12 = None;
            st.shadow_npt_hw.clear_shadow();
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
            let vmcb12 = st.cached_vmcb12.as_ref().ok_or(KernelError::Fault)?;
            let guest = nested::snapshot(vmcb12, st.vmcb02());
            Some(vmcb_to_bytes(&guest).to_vec())
        } else {
            None
        };

        Ok((hdr, data))
    }
}

#[inline]
fn bytes_to_vmcb(bytes: &[u8]) -> Vmcb {
    from_bytes::<VmcbPage>(&bytes[..PAGE_SIZE])
        .expect("vmcb snapshot buffer must be PAGE_SIZE bytes")
        .0
}

#[inline]
fn vmcb_to_bytes(vmcb: &Vmcb) -> [u8; PAGE_SIZE] {
    let mut out = [0u8; PAGE_SIZE];
    out.copy_from_slice(as_bytes(&VmcbPage(*vmcb)));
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
                        if (r.guest_phys_addr & 0xFFF) != 0
                            || (r.memory_size & 0xFFF) != 0
                            || (r.userspace_addr & 0xFFF) != 0
                            || r.memory_size == 0
                            || r.memory_size > 256 * 1024 * 1024
                        {
                            return Err(SecurityError::Einval);
                        }
                        validate_user_slice(r.userspace_addr, r.memory_size as usize).map(|_| ())
                    })
                    .map_err(|_| KernelError::InvalidValue)?
                    .consume();
                self.vm.set_user_memory_region(reg.into()).await?;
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
                let regs = UserKvmRegs::from(self.vcpu.get_regs());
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
                self.vcpu.set_regs(regs.into());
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
                if hdr_in.size < hdr_out.size {
                    return Err(KernelError::TooLarge);
                }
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
