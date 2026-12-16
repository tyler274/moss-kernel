//! AMD Zen 5 `SVM` 4 KiB `VMCB` Control and Save-State Area definitions.

use core::mem::{align_of, offset_of, size_of};

use crate::VmmError;

/// `EFER.SVME` bit (bit 12) required for AMD SVM guest execution.
pub const EFER_SVME: u64 = 1 << 12;

/// `CR0.PE` (Protection Enable, bit 0).
pub const CR0_PE: u64 = 1 << 0;

/// `CR0.PG` (Paging Enable, bit 31).
pub const CR0_PG: u64 = 1 << 31;

/// `NP_ENABLE` bit 0 (Nested Paging enabled).
pub const NP_ENABLE_BIT: u64 = 1 << 0;

/// `intercept_misc1` bit 24 (`HLT`).
pub const INTERCEPT_HLT: u32 = 1 << 24;
/// `intercept_misc1` bit 27 (`IOIO_PROT`).
pub const INTERCEPT_IOIO_PROT: u32 = 1 << 27;
/// `intercept_misc1` bit 28 (`MSR_PROT`).
pub const INTERCEPT_MSR_PROT: u32 = 1 << 28;
/// `intercept_misc1` bit 18 (`CPUID`).
pub const INTERCEPT_CPUID: u32 = 1 << 18;
/// `intercept_misc1` bit 31 (`SHUTDOWN`).
pub const INTERCEPT_SHUTDOWN: u32 = 1 << 31;

/// `intercept_misc2` bit 0 (`VMRUN`).
pub const INTERCEPT_VMRUN: u32 = 1 << 0;
/// `intercept_misc2` bit 1 (`VMMCALL`).
pub const INTERCEPT_VMMCALL: u32 = 1 << 1;
/// `intercept_misc2` bit 2 (`VMLOAD`).
pub const INTERCEPT_VMLOAD: u32 = 1 << 2;
/// `intercept_misc2` bit 3 (`VMSAVE`).
pub const INTERCEPT_VMSAVE: u32 = 1 << 3;
/// `intercept_misc2` bit 4 (`STGI`).
pub const INTERCEPT_STGI: u32 = 1 << 4;
/// `intercept_misc2` bit 5 (`CLGI`).
pub const INTERCEPT_CLGI: u32 = 1 << 5;
/// `intercept_misc2` bit 6 (`SKINIT`).
pub const INTERCEPT_SKINIT: u32 = 1 << 6;

/// `tlb_control` (`0x05C`): do not flush any TLB entries.
pub const TLB_CONTROL_DO_NOTHING: u8 = 0x00;
/// `tlb_control` (`0x05C`): flush entire TLB on `VMRUN` (all ASIDs).
pub const TLB_CONTROL_FLUSH_ALL_ASID: u8 = 0x01;
/// `tlb_control` (`0x05C`): flush TLB entries matching `guest_asid` (`FLUSH_BY_ASID`).
pub const TLB_CONTROL_FLUSH_ASID: u8 = 0x03;
/// `tlb_control` (`0x05C`): flush non-global TLB entries matching `guest_asid`.
pub const TLB_CONTROL_FLUSH_ASID_LOCAL: u8 = 0x07;

/// `v_tpr_int_ctl` (`0x060`) bit 8: virtual IRQ pending (`V_IRQ`).
pub const V_IRQ_MASK: u64 = 1 << 8;
/// `v_tpr_int_ctl` (`0x060`) bit 9: virtual Global Interrupt Flag (`V_GIF`).
pub const V_GIF_SHIFT: u32 = 9;
/// `v_tpr_int_ctl` (`0x060`) bit 9 mask (`V_GIF`).
pub const V_GIF_MASK: u64 = 1 << V_GIF_SHIFT;
/// `v_tpr_int_ctl` (`0x060`) bit 20: ignore virtual TPR (`V_IGN_TPR`).
pub const V_IGN_TPR_MASK: u64 = 1 << 20;
/// `v_tpr_int_ctl` (`0x060`) bit 24: virtual interrupt masking (`V_INTR_MASKING`).
pub const V_INTR_MASKING_MASK: u64 = 1 << 24;
/// `v_tpr_int_ctl` (`0x060`) bit 25 shift: enable virtual GIF (`V_GIF_ENABLE`).
pub const V_GIF_ENABLE_SHIFT: u32 = 25;
/// `v_tpr_int_ctl` (`0x060`) bit 25 mask (`V_GIF_ENABLE`).
pub const V_GIF_ENABLE_MASK: u64 = 1 << V_GIF_ENABLE_SHIFT;
/// `v_tpr_int_ctl` (`0x060`) bits `[39:32]`: virtual interrupt vector (`V_INTR_VECTOR`).
pub const V_INTR_VECTOR_MASK: u64 = 0xFF << 32;

/// `lbr_virt_enable` / `virt_ext` (`0x0B8`) bit 0: LBR virtualization enable.
pub const LBR_CTL_ENABLE_MASK: u64 = 1 << 0;
/// `lbr_virt_enable` / `virt_ext` (`0x0B8`) bit 1: Virtual `VMLOAD`/`VMSAVE` enable.
pub const VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK: u64 = 1 << 1;

/// Segment descriptor entry inside `VmcbSaveStateArea` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct VmcbSeg {
    /// Segment selector.
    pub selector: u16,
    /// Segment attribute bits.
    pub attrib: u16,
    /// Segment limit.
    pub limit: u32,
    /// Segment base address.
    pub base: u64,
}

/// AMD `VMCB` Control Area (`0x000..0x400`, 1024 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VmcbControlArea {
    /// Control-register read/write intercepts (`0x000`).
    pub intercept_cr_rw: u32,
    /// Debug-register read/write intercepts (`0x004`).
    pub intercept_dr_rw: u32,
    /// Exception vector intercepts (`0x008`).
    pub intercept_exceptions: u32,
    /// Miscellaneous instruction intercepts 1 (`0x00C`).
    pub intercept_misc1: u32,
    /// Miscellaneous instruction intercepts 2 (`0x010`).
    pub intercept_misc2: u32,
    /// Miscellaneous instruction intercepts 3 (`0x014`).
    pub intercept_misc3: u32,
    _reserved_018: [u8; 36],
    /// Pause-filter threshold (`0x03C`).
    pub pause_filter_thresh: u16,
    /// Pause-filter count (`0x03E`).
    pub pause_filter_count: u16,
    /// Physical address of IOPM (`0x040`).
    pub iopm_base_pa: u64,
    /// Physical address of MSRPM (`0x048`).
    pub msrpm_base_pa: u64,
    /// TSC offset (`0x050`).
    pub tsc_offset: u64,
    /// Guest ASID (`0x058`, must be non-zero).
    pub guest_asid: u32,
    /// TLB control byte (`0x05C`).
    pub tlb_control: u8,
    _reserved_05d: [u8; 3],
    /// Virtual TPR / interrupt control (`0x060`).
    pub v_tpr_int_ctl: u64,
    /// Interrupt shadow (`0x068`).
    pub interrupt_shadow: u64,
    /// VMEXIT code (`0x070`).
    pub exit_code: u64,
    /// VMEXIT info 1 (`0x078`).
    pub exit_info1: u64,
    /// VMEXIT info 2 (`0x080`).
    pub exit_info2: u64,
    /// VMEXIT interrupt info (`0x088`).
    pub exit_int_info: u64,
    /// Nested paging enable flags (`0x090`).
    pub np_enable: u64,
    /// AVIC APIC BAR (`0x098`).
    pub avic_apic_bar: u64,
    /// Guest PA of GHCB (`0x0A0`).
    pub guest_pa_of_ghcb: u64,
    /// Event injection (`0x0A8`).
    pub event_inj: u64,
    /// Nested CR3 (`0x0B0`).
    pub ncr3: u64,
    /// LBR virtualization enable (`0x0B8`).
    pub lbr_virt_enable: u64,
    /// VMCB clean bits (`0x0C0`).
    pub vmcb_clean: u32,
    _reserved_0c4: u32,
    /// Next sequential RIP (`0x0C8`).
    pub next_rip: u64,
    /// Number of guest instruction bytes fetched (`0x0D0`).
    pub num_bytes_fetched: u8,
    /// Fetched guest instruction bytes (`0x0D1`).
    pub guest_inst_bytes: [u8; 15],
    /// AVIC backing page pointer (`0x0E0`).
    pub avic_backing_page_ptr: u64,
    _reserved_0e8: u64,
    /// AVIC logical APIC ID table pointer (`0x0F0`).
    pub avic_logical_table_ptr: u64,
    /// AVIC physical APIC ID table pointer (`0x0F8`).
    pub avic_physical_table_ptr: u64,
    _reserved_100: u64,
    /// VMSA pointer for SEV-ES (`0x108`).
    pub vmsa_ptr: u64,
    _reserved_110: [u8; 0x400 - 0x110],
}

impl Default for VmcbControlArea {
    fn default() -> Self {
        Self {
            intercept_cr_rw: 0,
            intercept_dr_rw: 0,
            intercept_exceptions: 0,
            intercept_misc1: INTERCEPT_CPUID
                | INTERCEPT_HLT
                | INTERCEPT_SHUTDOWN
                | INTERCEPT_IOIO_PROT
                | INTERCEPT_MSR_PROT,
            intercept_misc2: INTERCEPT_VMRUN | INTERCEPT_VMMCALL,
            intercept_misc3: 0,
            _reserved_018: [0; 36],
            pause_filter_thresh: 0,
            pause_filter_count: 0,
            iopm_base_pa: 0,
            msrpm_base_pa: 0,
            tsc_offset: 0,
            guest_asid: 1,
            tlb_control: 0,
            _reserved_05d: [0; 3],
            v_tpr_int_ctl: 0,
            interrupt_shadow: 0,
            exit_code: 0,
            exit_info1: 0,
            exit_info2: 0,
            exit_int_info: 0,
            np_enable: NP_ENABLE_BIT,
            avic_apic_bar: 0,
            guest_pa_of_ghcb: 0,
            event_inj: 0,
            ncr3: 0,
            lbr_virt_enable: 0,
            vmcb_clean: 0,
            _reserved_0c4: 0,
            next_rip: 0,
            num_bytes_fetched: 0,
            guest_inst_bytes: [0; 15],
            avic_backing_page_ptr: 0,
            _reserved_0e8: 0,
            avic_logical_table_ptr: 0,
            avic_physical_table_ptr: 0,
            _reserved_100: 0,
            vmsa_ptr: 0,
            _reserved_110: [0; 0x400 - 0x110],
        }
    }
}

/// AMD `VMCB` Save-State Area (`0x400..0x1000`, 3072 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct VmcbSaveStateArea {
    /// ES segment (`0x000`).
    pub es: VmcbSeg,
    /// CS segment (`0x010`).
    pub cs: VmcbSeg,
    /// SS segment (`0x020`).
    pub ss: VmcbSeg,
    /// DS segment (`0x030`).
    pub ds: VmcbSeg,
    /// FS segment (`0x040`).
    pub fs: VmcbSeg,
    /// GS segment (`0x050`).
    pub gs: VmcbSeg,
    /// GDTR (`0x060`).
    pub gdtr: VmcbSeg,
    /// LDTR (`0x070`).
    pub ldtr: VmcbSeg,
    /// IDTR (`0x080`).
    pub idtr: VmcbSeg,
    /// TR (`0x090`).
    pub tr: VmcbSeg,
    _reserved_0a0: [u8; 43],
    /// Current Privilege Level (`0x0CB`).
    pub cpl: u8,
    _reserved_0cc: [u8; 4],
    /// Extended Feature Enable Register (`0x0D0`).
    pub efer: u64,
    _reserved_0d8: [u8; 112],
    /// CR4 (`0x148`).
    pub cr4: u64,
    /// CR3 (`0x150`).
    pub cr3: u64,
    /// CR0 (`0x158`).
    pub cr0: u64,
    /// DR7 (`0x160`).
    pub dr7: u64,
    /// DR6 (`0x168`).
    pub dr6: u64,
    /// RFLAGS (`0x170`).
    pub rflags: u64,
    /// RIP (`0x178`).
    pub rip: u64,
    _reserved_180: [u8; 88],
    /// RSP (`0x1D8`).
    pub rsp: u64,
    _reserved_1e0: [u8; 24],
    /// RAX (`0x1F8`).
    pub rax: u64,
    /// STAR MSR (`0x200`).
    pub star: u64,
    /// LSTAR MSR (`0x208`).
    pub lstar: u64,
    /// CSTAR MSR (`0x210`).
    pub cstar: u64,
    /// SFMASK MSR (`0x218`).
    pub sfmask: u64,
    /// KernelGSBase MSR (`0x220`).
    pub kernel_gs_base: u64,
    /// SYSENTER_CS (`0x228`).
    pub sysenter_cs: u64,
    /// SYSENTER_ESP (`0x230`).
    pub sysenter_esp: u64,
    /// SYSENTER_EIP (`0x238`).
    pub sysenter_eip: u64,
    /// CR2 (`0x240`).
    pub cr2: u64,
    _reserved_248: [u8; 32],
    /// Guest PAT (`0x268`).
    pub g_pat: u64,
    /// DBGCTL (`0x270`).
    pub dbgctl: u64,
    /// BR_FROM (`0x278`).
    pub br_from: u64,
    /// BR_TO (`0x280`).
    pub br_to: u64,
    /// LAST_EXCP_FROM (`0x288`).
    pub last_excp_from: u64,
    /// LAST_EXCP_TO (`0x290`).
    pub last_excp_to: u64,
    _reserved_298: [u8; 0xC00 - 0x298],
}

impl Default for VmcbSaveStateArea {
    fn default() -> Self {
        Self {
            es: VmcbSeg::default(),
            cs: VmcbSeg::default(),
            ss: VmcbSeg::default(),
            ds: VmcbSeg::default(),
            fs: VmcbSeg::default(),
            gs: VmcbSeg::default(),
            gdtr: VmcbSeg::default(),
            ldtr: VmcbSeg::default(),
            idtr: VmcbSeg::default(),
            tr: VmcbSeg::default(),
            _reserved_0a0: [0; 43],
            cpl: 0,
            _reserved_0cc: [0; 4],
            efer: EFER_SVME,
            _reserved_0d8: [0; 112],
            cr4: 0,
            cr3: 0,
            cr0: 0,
            dr7: 0,
            dr6: 0,
            rflags: 0x2,
            rip: 0,
            _reserved_180: [0; 88],
            rsp: 0,
            _reserved_1e0: [0; 24],
            rax: 0,
            star: 0,
            lstar: 0,
            cstar: 0,
            sfmask: 0,
            kernel_gs_base: 0,
            sysenter_cs: 0,
            sysenter_esp: 0,
            sysenter_eip: 0,
            cr2: 0,
            _reserved_248: [0; 32],
            g_pat: 0x0007_0406_0007_0406,
            dbgctl: 0,
            br_from: 0,
            br_to: 0,
            last_excp_from: 0,
            last_excp_to: 0,
            _reserved_298: [0; 0xC00 - 0x298],
        }
    }
}

/// Page-aligned 4 KiB AMD SVM Virtual Machine Control Block (`VMCB`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(4096))]
pub struct Vmcb {
    /// Control area (`0x000..0x400`).
    pub control: VmcbControlArea,
    /// Guest save-state area (`0x400..0x1000`).
    pub save: VmcbSaveStateArea,
}

const _: () = {
    assert!(size_of::<VmcbControlArea>() == 1024);
    assert!(size_of::<VmcbSaveStateArea>() == 3072);
    assert!(size_of::<Vmcb>() == 4096);
    assert!(align_of::<Vmcb>() == 4096);
    assert!(offset_of!(Vmcb, save) == 0x400);
    assert!(offset_of!(VmcbControlArea, guest_asid) == 0x058);
    assert!(offset_of!(VmcbControlArea, tlb_control) == 0x05C);
    assert!(offset_of!(VmcbControlArea, v_tpr_int_ctl) == 0x060);
    assert!(offset_of!(VmcbControlArea, exit_code) == 0x070);
    assert!(offset_of!(VmcbControlArea, np_enable) == 0x090);
    assert!(offset_of!(VmcbControlArea, ncr3) == 0x0B0);
    assert!(offset_of!(VmcbControlArea, lbr_virt_enable) == 0x0B8);
    assert!(offset_of!(VmcbControlArea, next_rip) == 0x0C8);
    assert!(offset_of!(VmcbSaveStateArea, efer) == 0x0D0);
    assert!(offset_of!(VmcbSaveStateArea, cr0) == 0x158);
    assert!(offset_of!(VmcbSaveStateArea, rip) == 0x178);
    assert!(offset_of!(VmcbSaveStateArea, rsp) == 0x1D8);
    assert!(offset_of!(VmcbSaveStateArea, rax) == 0x1F8);
    assert!(offset_of!(VmcbSaveStateArea, g_pat) == 0x268);
};

/// Returns `true` if `addr` is a canonical 48-bit x86_64 virtual address.
#[inline]
pub const fn is_canonical_va(addr: u64) -> bool {
    let sign_ext = ((addr as i64) << 16) >> 16;
    (sign_ext as u64) == addr
}

impl Vmcb {
    /// Validates `VMCB` architectural invariants prior to `VMRUN`.
    pub fn validate(&self) -> Result<(), VmmError> {
        const MAX_PA_END: u64 = 1u64 << 52;
        if self.control.guest_asid == 0 {
            return Err(VmmError::InvalidVmcb("guest_asid must be non-zero"));
        }
        if (self.control.intercept_misc2 & INTERCEPT_VMRUN) == 0 {
            return Err(VmmError::InvalidVmcb("INTERCEPT_VMRUN must be set"));
        }
        if (self.control.intercept_misc1 & INTERCEPT_IOIO_PROT) != 0
            && ((self.control.iopm_base_pa & 0xFFF) != 0 || self.control.iopm_base_pa >= MAX_PA_END)
        {
            return Err(VmmError::InvalidVmcb(
                "iopm_base_pa must be 4 KiB aligned < 2^52",
            ));
        }
        if (self.control.intercept_misc1 & INTERCEPT_MSR_PROT) != 0
            && ((self.control.msrpm_base_pa & 0xFFF) != 0
                || self.control.msrpm_base_pa >= MAX_PA_END)
        {
            return Err(VmmError::InvalidVmcb(
                "msrpm_base_pa must be 4 KiB aligned < 2^52",
            ));
        }
        if (self.save.efer & EFER_SVME) == 0 {
            return Err(VmmError::InvalidVmcb("EFER.SVME must be set"));
        }
        if (self.save.cr0 & CR0_PG) != 0 && (self.save.cr0 & CR0_PE) == 0 {
            return Err(VmmError::InvalidVmcb("CR0.PG without CR0.PE is illegal"));
        }
        if (self.control.np_enable & NP_ENABLE_BIT) != 0
            && ((self.control.ncr3 & 0xFFF) != 0 || self.control.ncr3 >= MAX_PA_END)
        {
            return Err(VmmError::InvalidVmcb("nCR3 must be 4 KiB aligned < 2^52"));
        }
        if !is_canonical_va(self.save.rip) || !is_canonical_va(self.save.rsp) {
            return Err(VmmError::InvalidVmcb("non-canonical guest RIP or RSP"));
        }
        Ok(())
    }
}
