//! AMD Zen 5 Nested SVM (`L0 -> L1 -> L2`) state, `Vmcb12` validation,
//! `Vmcb01 -> Vmcb02` intercept/control merging, `VGIF`/`V_VMSAVE_VMLOAD`/
//! `NRIPS`/`FLUSH_BY_ASID` capability handling, and nested `#VMEXIT` reflection.

use crate::VmmError;
use crate::npt::{MAX_NPT_GPA_END, MAX_NPT_HPA_END, NPT_PAGE_MASK};
use crate::vmcb::{
    EFER_SVME, INTERCEPT_CLGI, INTERCEPT_CPUID, INTERCEPT_HLT, INTERCEPT_IOIO_PROT,
    INTERCEPT_MSR_PROT, INTERCEPT_SHUTDOWN, INTERCEPT_SKINIT, INTERCEPT_STGI, INTERCEPT_VMLOAD,
    INTERCEPT_VMMCALL, INTERCEPT_VMRUN, INTERCEPT_VMSAVE, LBR_CTL_ENABLE_MASK, NP_ENABLE_BIT,
    TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ALL_ASID, TLB_CONTROL_FLUSH_ASID,
    TLB_CONTROL_FLUSH_ASID_LOCAL, V_GIF_ENABLE_MASK, V_GIF_MASK, V_IGN_TPR_MASK,
    V_INTR_MASKING_MASK, V_INTR_VECTOR_MASK, V_IRQ_MASK, VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK, Vmcb,
};
use crate::vmexit::VmExitReason;

/// Architectural CPUID leaf for AMD SVM capabilities (`CPUID.8000_000AH`).
pub const CPUID_AMD_SVM: u32 = 0x8000_000A;

/// Allowed non-AVIC virtual-interrupt control bits propagated into `vmcb02.control.v_tpr_int_ctl`.
pub const ALLOWED_NESTED_V_TPR_INT_CTL_MASK: u64 = 0xFF
    | V_IRQ_MASK
    | V_GIF_MASK
    | (0xF << 16)
    | V_IGN_TPR_MASK
    | V_INTR_MASKING_MASK
    | V_GIF_ENABLE_MASK
    | V_INTR_VECTOR_MASK;

/// Allowed `vmcb02.control.lbr_virt_enable` (`virt_ext`) bits.
pub const ALLOWED_NESTED_VIRT_EXT_MASK: u64 =
    LBR_CTL_ENABLE_MASK | VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK;

/// Hardware SVM capabilities decoded from `CPUID.8000_000AH`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SvmFeatures {
    /// SVM revision (`EAX[7:0]`).
    pub svm_rev: u8,
    /// Number of hardware Address Space IDs (`EBX`).
    pub nasid: u32,
    /// Nested Paging (`EDX[0]`).
    pub np: bool,
    /// LBR virtualization (`EDX[1]`).
    pub lbr_virt: bool,
    /// SVM Lock (`EDX[2]`).
    pub svm_lock: bool,
    /// Next-RIP save on `#VMEXIT` (`EDX[3]`).
    pub nrips: bool,
    /// TSC Rate MSR (`EDX[4]`).
    pub tsc_rate_msr: bool,
    /// VMCB Clean bits (`EDX[5]`).
    pub vmcb_clean: bool,
    /// Flush TLB by ASID (`EDX[6]`).
    pub flush_by_asid: bool,
    /// Decode Assists (`EDX[7]`).
    pub decode_assists: bool,
    /// Pause intercept filter (`EDX[10]`).
    pub pause_filter: bool,
    /// Pause filter threshold (`EDX[12]`).
    pub pause_filter_threshold: bool,
    /// Virtual `VMLOAD`/`VMSAVE` (`EDX[15]`).
    pub v_vmsave_vmload: bool,
    /// Virtual Global Interrupt Flag (`EDX[16]`).
    pub vgif: bool,
}

impl SvmFeatures {
    /// Decodes `CPUID.8000_000AH` register outputs `(eax, ebx, _ecx, edx)`.
    #[must_use]
    pub const fn from_cpuid(eax: u32, ebx: u32, _ecx: u32, edx: u32) -> Self {
        Self {
            svm_rev: (eax & 0xFF) as u8,
            nasid: ebx,
            np: (edx & (1 << 0)) != 0,
            lbr_virt: (edx & (1 << 1)) != 0,
            svm_lock: (edx & (1 << 2)) != 0,
            nrips: (edx & (1 << 3)) != 0,
            tsc_rate_msr: (edx & (1 << 4)) != 0,
            vmcb_clean: (edx & (1 << 5)) != 0,
            flush_by_asid: (edx & (1 << 6)) != 0,
            decode_assists: (edx & (1 << 7)) != 0,
            pause_filter: (edx & (1 << 10)) != 0,
            pause_filter_threshold: (edx & (1 << 12)) != 0,
            v_vmsave_vmload: (edx & (1 << 15)) != 0,
            vgif: (edx & (1 << 16)) != 0,
        }
    }

    /// Zen 5 baseline feature set enabling NP, NRIPS, VMCB clean, flush-by-ASID,
    /// virtual `VMLOAD`/`VMSAVE`, and `VGIF`.
    #[must_use]
    pub const fn zen5_baseline(nasid: u32) -> Self {
        Self {
            svm_rev: 1,
            nasid,
            np: true,
            lbr_virt: true,
            svm_lock: true,
            nrips: true,
            tsc_rate_msr: true,
            vmcb_clean: true,
            flush_by_asid: true,
            decode_assists: true,
            pause_filter: true,
            pause_filter_threshold: true,
            v_vmsave_vmload: true,
            vgif: true,
        }
    }
}

/// Validated `L1 -> L2` guest `VMCB` descriptor (`vmcb12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vmcb12 {
    /// Guest-physical address of `vmcb12` inside L1 memory.
    pub gpa: u64,
    /// Parsed `vmcb12` contents.
    pub raw: Vmcb,
}

impl Vmcb12 {
    /// Validates architectural nested `VMRUN` preconditions on `vmcb12`.
    pub fn new(gpa: u64, raw: Vmcb, features: SvmFeatures) -> Result<Self, VmmError> {
        if (gpa & NPT_PAGE_MASK) != 0 || gpa >= MAX_NPT_GPA_END {
            return Err(VmmError::InvalidVmcb(
                "vmcb12 GPA must be 4 KiB aligned < 2^48",
            ));
        }
        raw.validate()?;
        if features.nasid != 0 && raw.control.guest_asid >= features.nasid {
            return Err(VmmError::InvalidVmcb("vmcb12 guest_asid >= CPUID NASID"));
        }
        if (raw.control.np_enable & NP_ENABLE_BIT) != 0 && !features.np {
            return Err(VmmError::InvalidVmcb(
                "vmcb12 requested NP without CPUID NP support",
            ));
        }
        Ok(Self { gpa, raw })
    }
}

/// Normalizes a requested `tlb_control` byte against `FLUSH_BY_ASID` support.
#[inline]
#[must_use]
pub const fn normalize_tlb_control(requested: u8, flush_by_asid: bool) -> u8 {
    match requested {
        TLB_CONTROL_DO_NOTHING => TLB_CONTROL_DO_NOTHING,
        TLB_CONTROL_FLUSH_ALL_ASID => TLB_CONTROL_FLUSH_ALL_ASID,
        TLB_CONTROL_FLUSH_ASID | TLB_CONTROL_FLUSH_ASID_LOCAL => {
            if flush_by_asid {
                requested
            } else {
                TLB_CONTROL_FLUSH_ALL_ASID
            }
        }
        _ => TLB_CONTROL_FLUSH_ALL_ASID,
    }
}

/// Composes `vmcb02` for L2 execution by merging L0's `vmcb01` host policy with
/// L1's `vmcb12` controls, shadow `nCR3`, and Zen 5 `VGIF` / `V_VMSAVE_VMLOAD` /
/// `FLUSH_BY_ASID` capability gates.
pub fn merge_vmcb01_to_vmcb02(
    vmcb01: &Vmcb,
    vmcb12: &Vmcb,
    shadow_ncr3: u64,
    l2_asid: u32,
    features: SvmFeatures,
    tlb_flush: u8,
) -> Result<Vmcb, VmmError> {
    vmcb01.validate()?;
    vmcb12.validate()?;
    if !features.np {
        return Err(VmmError::InvalidVmcb(
            "nested VMRUN requires Nested Paging support",
        ));
    }
    if l2_asid == 0 || (features.nasid != 0 && l2_asid >= features.nasid) {
        return Err(VmmError::InvalidVmcb("invalid L2 ASID for CPUID NASID"));
    }
    if (shadow_ncr3 & NPT_PAGE_MASK) != 0 || shadow_ncr3 >= MAX_NPT_HPA_END {
        return Err(VmmError::InvalidVmcb(
            "shadow nCR3 must be 4 KiB aligned < 2^52",
        ));
    }

    let mut vmcb02 = *vmcb12;

    // Intercept dominance: L2 runs with the union of L0 and L1 intercepts so L1
    // can never clear an L0 hardware intercept.
    vmcb02.control.intercept_cr_rw =
        vmcb01.control.intercept_cr_rw | vmcb12.control.intercept_cr_rw;
    vmcb02.control.intercept_dr_rw =
        vmcb01.control.intercept_dr_rw | vmcb12.control.intercept_dr_rw;
    vmcb02.control.intercept_exceptions =
        vmcb01.control.intercept_exceptions | vmcb12.control.intercept_exceptions;
    vmcb02.control.intercept_misc1 =
        vmcb01.control.intercept_misc1 | vmcb12.control.intercept_misc1;
    vmcb02.control.intercept_misc2 =
        vmcb01.control.intercept_misc2 | vmcb12.control.intercept_misc2 | INTERCEPT_VMRUN;
    vmcb02.control.intercept_misc3 =
        vmcb01.control.intercept_misc3 | vmcb12.control.intercept_misc3;

    // L0 physical IOPM/MSRPM pointers always govern L2 hardware execution so L1
    // cannot point hardware directly at unvalidated guest physical addresses.
    vmcb02.control.iopm_base_pa = vmcb01.control.iopm_base_pa;
    vmcb02.control.msrpm_base_pa = vmcb01.control.msrpm_base_pa;

    // Strip all L1-controlled host-physical / SEV / AVIC table pointers so
    // malicious vmcb12 state can never direct hardware DMA into L0 host memory.
    vmcb02.control.avic_apic_bar = 0;
    vmcb02.control.guest_pa_of_ghcb = 0;
    vmcb02.control.avic_backing_page_ptr = 0;
    vmcb02.control.avic_logical_table_ptr = 0;
    vmcb02.control.avic_physical_table_ptr = 0;
    vmcb02.control.vmsa_ptr = 0;

    // Nested TSC offset is the sum of L0's offset and L1's requested offset.
    vmcb02.control.tsc_offset = vmcb01
        .control
        .tsc_offset
        .wrapping_add(vmcb12.control.tsc_offset);

    // Virtual GIF: strip AVIC/X2AVIC/V_NMI/reserved bits from v_tpr_int_ctl,
    // allow hardware VGIF passthrough only when supported by CPUID and L0 does
    // not intercept STGI/CLGI, and enforce L0's V_INTR_MASKING policy.
    let l0_intercepts_gif =
        (vmcb01.control.intercept_misc2 & (INTERCEPT_STGI | INTERCEPT_CLGI)) != 0;
    let l1_wants_vgif = (vmcb12.control.v_tpr_int_ctl & V_GIF_ENABLE_MASK) != 0;
    let mut v_ctl = vmcb12.control.v_tpr_int_ctl & ALLOWED_NESTED_V_TPR_INT_CTL_MASK;
    if features.vgif && l1_wants_vgif && !l0_intercepts_gif {
        v_ctl |= V_GIF_ENABLE_MASK;
    } else {
        v_ctl &= !(V_GIF_ENABLE_MASK | V_GIF_MASK);
        vmcb02.control.intercept_misc2 |= INTERCEPT_STGI | INTERCEPT_CLGI;
    }
    if (vmcb01.control.v_tpr_int_ctl & V_INTR_MASKING_MASK) != 0 {
        v_ctl |= V_INTR_MASKING_MASK;
    }
    vmcb02.control.v_tpr_int_ctl = v_ctl;

    // Virtual VMSAVE/VMLOAD: mask to known virt_ext bits before capability gating.
    let l0_intercepts_vls =
        (vmcb01.control.intercept_misc2 & (INTERCEPT_VMLOAD | INTERCEPT_VMSAVE)) != 0;
    let l1_wants_vls = (vmcb12.control.lbr_virt_enable & VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK) != 0;
    let mut virt_ext = vmcb12.control.lbr_virt_enable & ALLOWED_NESTED_VIRT_EXT_MASK;
    if !features.lbr_virt {
        virt_ext &= !LBR_CTL_ENABLE_MASK;
    }
    if features.v_vmsave_vmload && l1_wants_vls && !l0_intercepts_vls {
        virt_ext |= VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK;
    } else {
        virt_ext &= !VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK;
        vmcb02.control.intercept_misc2 |= INTERCEPT_VMLOAD | INTERCEPT_VMSAVE;
    }
    vmcb02.control.lbr_virt_enable = virt_ext;

    // Always bind L0's composed shadow NPT root and never raw vmcb12.ncr3.
    vmcb02.control.np_enable = vmcb01.control.np_enable | NP_ENABLE_BIT;
    vmcb02.control.ncr3 = shadow_ncr3;
    vmcb02.control.guest_asid = l2_asid;
    vmcb02.control.tlb_control = normalize_tlb_control(tlb_flush, features.flush_by_asid);

    // Clear stale exit fields and clean hints before VMRUN on vmcb02.
    vmcb02.control.exit_code = 0;
    vmcb02.control.exit_info1 = 0;
    vmcb02.control.exit_info2 = 0;
    vmcb02.control.exit_int_info = 0;
    vmcb02.control.vmcb_clean = 0;
    if !features.nrips {
        vmcb02.control.next_rip = 0;
    }

    vmcb02.save.efer |= EFER_SVME;
    vmcb02.validate()?;
    Ok(vmcb02)
}

/// Target hypervisor layer responsible for handling an L2 `#VMEXIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NestedExitDecision {
    /// Handled transparently by the L0 hypervisor without exiting to L1.
    HandleInL0,
    /// Reflected as a nested `#VMEXIT` into L1's `vmcb12`.
    ReflectToL1,
}

/// Determines whether an L2 `#VMEXIT` on `vmcb02` is handled by L0 or reflected
/// to L1's `vmcb12`.
///
/// For `NestedPageFault`, faults missing only from the shadow NPT (while mapped
/// in L1's NPT) are resolved in L0; faults present in shadow/L1 permission checks
/// are reflected when L1 enabled NPT. For intercepted instructions/events, L0's
/// `vmcb01` intercepts take precedence unless L1 exclusively requested the
/// intercept or the instruction is a nested SVM control instruction (`VMRUN` /
/// `VMLOAD` / `VMSAVE` / `STGI` / `CLGI`) intercepted by L1.
#[must_use]
pub fn classify_nested_exit(
    vmcb01: &Vmcb,
    vmcb12: &Vmcb,
    exit: VmExitReason,
    l2_fault_in_shadow_only: bool,
) -> NestedExitDecision {
    match exit {
        VmExitReason::Intr | VmExitReason::Nmi | VmExitReason::InvalidGuestState => {
            NestedExitDecision::HandleInL0
        }
        VmExitReason::NestedPageFault { .. } => {
            if l2_fault_in_shadow_only {
                NestedExitDecision::HandleInL0
            } else if (vmcb12.control.np_enable & NP_ENABLE_BIT) != 0 {
                NestedExitDecision::ReflectToL1
            } else {
                NestedExitDecision::HandleInL0
            }
        }
        VmExitReason::Cpuid => route_intercept(
            (vmcb01.control.intercept_misc1 & INTERCEPT_CPUID) != 0,
            (vmcb12.control.intercept_misc1 & INTERCEPT_CPUID) != 0,
        ),
        VmExitReason::Hlt => route_intercept(
            (vmcb01.control.intercept_misc1 & INTERCEPT_HLT) != 0,
            (vmcb12.control.intercept_misc1 & INTERCEPT_HLT) != 0,
        ),
        VmExitReason::Ioio { .. } => route_intercept(
            (vmcb01.control.intercept_misc1 & INTERCEPT_IOIO_PROT) != 0,
            (vmcb12.control.intercept_misc1 & INTERCEPT_IOIO_PROT) != 0,
        ),
        VmExitReason::Msr { .. } => route_intercept(
            (vmcb01.control.intercept_misc1 & INTERCEPT_MSR_PROT) != 0,
            (vmcb12.control.intercept_misc1 & INTERCEPT_MSR_PROT) != 0,
        ),
        VmExitReason::Shutdown => route_intercept(
            (vmcb01.control.intercept_misc1 & INTERCEPT_SHUTDOWN) != 0,
            (vmcb12.control.intercept_misc1 & INTERCEPT_SHUTDOWN) != 0,
        ),
        VmExitReason::Vmrun => {
            if (vmcb12.control.intercept_misc2 & INTERCEPT_VMRUN) != 0 {
                NestedExitDecision::ReflectToL1
            } else {
                NestedExitDecision::HandleInL0
            }
        }
        VmExitReason::Vmmcall => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_VMMCALL) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_VMMCALL) != 0,
        ),
        VmExitReason::Vmload => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_VMLOAD) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_VMLOAD) != 0,
        ),
        VmExitReason::Vmsave => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_VMSAVE) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_VMSAVE) != 0,
        ),
        VmExitReason::Stgi => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_STGI) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_STGI) != 0,
        ),
        VmExitReason::Clgi => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_CLGI) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_CLGI) != 0,
        ),
        VmExitReason::Skinit => route_intercept(
            (vmcb01.control.intercept_misc2 & INTERCEPT_SKINIT) != 0,
            (vmcb12.control.intercept_misc2 & INTERCEPT_SKINIT) != 0,
        ),
        VmExitReason::Unknown(_) => NestedExitDecision::HandleInL0,
    }
}

#[inline]
const fn route_intercept(l0_intercept: bool, l1_intercept: bool) -> NestedExitDecision {
    if l0_intercept {
        NestedExitDecision::HandleInL0
    } else if l1_intercept {
        NestedExitDecision::ReflectToL1
    } else {
        NestedExitDecision::HandleInL0
    }
}

/// Per-vCPU nested AMD SVM virtualization state (`L0 -> L1 -> L2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NestedSvmState {
    /// `true` while executing in L2 guest mode under `vmcb02`.
    pub in_guest_mode: bool,
    /// Emulated L1 Global Interrupt Flag (`GIF`), cleared to `false` on `#VMEXIT`.
    pub l1_gif: bool,
    /// Active `vmcb12` GPA while `in_guest_mode` is `true`.
    pub vmcb12_gpa: Option<u64>,
    /// Saved L1 host `vmcb01` preserved across L2 execution.
    pub vmcb01_saved: Option<Vmcb>,
    /// Active hardware ASID assigned to L2 (`vmcb02`).
    pub active_l2_asid: u32,
    /// Active shadow NPT root (`vmcb02.control.ncr3`).
    pub shadow_ncr3: u64,
    /// CPUID `8000_000AH` SVM capability snapshot.
    pub features: SvmFeatures,
}

impl NestedSvmState {
    /// Initializes nested SVM state for an L1 vCPU with `l1_gif = true`.
    #[must_use]
    pub const fn new(features: SvmFeatures) -> Self {
        Self {
            in_guest_mode: false,
            l1_gif: true,
            vmcb12_gpa: None,
            vmcb01_saved: None,
            active_l2_asid: 0,
            shadow_ncr3: 0,
            features,
        }
    }

    /// Transitions L1 into L2 guest mode on nested `VMRUN`, returning `vmcb02`.
    pub fn enter_l2(
        &mut self,
        vmcb01: &Vmcb,
        vmcb12: &Vmcb12,
        shadow_ncr3: u64,
        l2_asid: u32,
        tlb_flush: u8,
    ) -> Result<Vmcb, VmmError> {
        if self.in_guest_mode {
            return Err(VmmError::InvalidVmcb("nested L2 guest already active"));
        }
        let vmcb02 = merge_vmcb01_to_vmcb02(
            vmcb01,
            &vmcb12.raw,
            shadow_ncr3,
            l2_asid,
            self.features,
            tlb_flush,
        )?;
        self.vmcb01_saved = Some(*vmcb01);
        self.vmcb12_gpa = Some(vmcb12.gpa);
        self.active_l2_asid = l2_asid;
        self.shadow_ncr3 = shadow_ncr3;
        self.in_guest_mode = true;
        // Per AMD APM Vol. 2, VMRUN in L1 sets GIF=1 atomically upon entering L2.
        self.l1_gif = true;
        Ok(vmcb02)
    }

    /// Reflects an L2 `#VMEXIT` from `vmcb02` back into L1's `vmcb12` and
    /// restores L1's `vmcb01` host state.
    pub fn reflect_vmexit_to_l1(
        &mut self,
        vmcb01: &mut Vmcb,
        vmcb12: &mut Vmcb,
        vmcb02: &Vmcb,
    ) -> Result<(), VmmError> {
        if !self.in_guest_mode {
            return Err(VmmError::InvalidVmcb("reflect_vmexit called outside L2"));
        }
        let saved01 = self
            .vmcb01_saved
            .take()
            .ok_or(VmmError::InvalidVmcb("missing saved vmcb01 host state"))?;

        // Copy L2 guest state and VMEXIT metadata back to L1's vmcb12.
        vmcb12.save = vmcb02.save;
        vmcb12.control.exit_code = vmcb02.control.exit_code;
        vmcb12.control.exit_info1 = vmcb02.control.exit_info1;
        vmcb12.control.exit_info2 = vmcb02.control.exit_info2;
        vmcb12.control.exit_int_info = vmcb02.control.exit_int_info;
        vmcb12.control.next_rip = if self.features.nrips {
            vmcb02.control.next_rip
        } else {
            0
        };
        vmcb12.control.num_bytes_fetched = vmcb02.control.num_bytes_fetched;
        vmcb12.control.guest_inst_bytes = vmcb02.control.guest_inst_bytes;

        // Preserve L1's virtual IRQ/TPR/GIF status bits updated by hardware (only
        // sync V_GIF when hardware VGIF was actually active in vmcb02).
        let v_preserve = V_IRQ_MASK | V_INTR_VECTOR_MASK | 0xFF;
        let v_gif = if (vmcb02.control.v_tpr_int_ctl & V_GIF_ENABLE_MASK) != 0 {
            V_GIF_MASK
        } else {
            0
        };
        let mask = v_preserve | v_gif;
        vmcb12.control.v_tpr_int_ctl =
            (vmcb12.control.v_tpr_int_ctl & !mask) | (vmcb02.control.v_tpr_int_ctl & mask);

        // Restore L1 vmcb01 host save-state, advancing RIP past VMRUN if NRIPS is active.
        *vmcb01 = saved01;
        if self.features.nrips && vmcb01.control.next_rip > vmcb01.save.rip {
            vmcb01.save.rip = vmcb01.control.next_rip;
        }
        if vmcb01.control.guest_asid == self.active_l2_asid {
            vmcb01.control.tlb_control =
                normalize_tlb_control(TLB_CONTROL_FLUSH_ASID, self.features.flush_by_asid);
        }

        // AMD APM Vol. 2: #VMEXIT clears GIF = 0 until L1 executes STGI.
        self.l1_gif = false;
        self.in_guest_mode = false;
        self.vmcb12_gpa = None;
        self.active_l2_asid = 0;
        self.shadow_ncr3 = 0;
        Ok(())
    }
}
