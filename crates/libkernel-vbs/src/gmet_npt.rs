//! AMD Zen 5 `GMET` execute-trap encoding and 2 MiB NPT hugepage split/coalesce enforcement.
//!
//! Hardware references (AMD APM Vol. 2 §15.25.5 & Linux `v7.4` `arch/x86/include/asm/svm.h`):
//! - `CPUID 0x8000_000A EDX[17]` (`X86_FEATURE_GMET`): Guest Mode Execution Trap support.
//! - `VMCB misc_ctl[3]` (`SVM_MISC_ENABLE_GMET`): enables GMET in the control area (`0x090`).
//! - `VMCB misc_ctl[0]` (`SVM_MISC_ENABLE_NP`): enables Nested Paging (`NP`).
//! - AMD Erratum 1218: when `GMET` is enabled on a fetch `#NPF`, `EXITINFO1[2]` (`PFERR_USER`)
//!   may be set incorrectly and must be recomputed from guest `CPL == 3` (except SEV-ES).
//!
//! Every transition in [`GmetHugepage2M`] enforces:
//! - Strict `W^X` (`!(write && exec)`) on both 2 MiB PDEs and 4 KiB PTEs.
//! - `VTL0` / `VTL1` frame ownership isolation (`L0Private`, `Vtl1Private`, `Wiping`, `Free`
//!   never accessible to `VTL0`; `BounceShared` never executable in either VTL).
//! - Exact permission preservation across `2 MiB -> 512 x 4 KiB` split and uniform-entry
//!   requirement across `512 x 4 KiB -> 2 MiB` coalesce.
//! - Fail-closed rejection of `USER_ONLY` execute permissions under raw AMD `GMET` encoding
//!   (must use `SMEP` or software-split policy rather than silently granting supervisor exec).

#![forbid(unsafe_code)]

use crate::backend::{TrapReason, VbsError, VtlId};
use crate::hvci::{PAGE_SIZE_2M, Stage2ExecPerm};
use crate::npt::{AccessKind, AccessPerm, PAGE_OFFSET_MASK, PAGE_SHIFT, PAGE_SIZE, PageOwner};

/// `CPUID 0x8000_000A EDX` bit 17: AMD Guest Mode Execution Trap (`GMET`).
pub const CPUID_8000_000A_EDX_GMET: u32 = 1 << 17;

/// `VMCB` control offset `0x090` (`misc_ctl`) bit 0: Nested Paging enable (`NP`).
pub const SVM_MISC_ENABLE_NP: u64 = 1 << 0;

/// `VMCB` control offset `0x090` (`misc_ctl`) bit 3: Guest Mode Execution Trap (`GMET`).
pub const SVM_MISC_ENABLE_GMET: u64 = 1 << 3;

/// Number of 4 KiB subpages contained in a single 2 MiB NPT hugepage.
pub const NPT_PAGES_PER_2M: usize = 512;

/// Log2 shift corresponding to [`PAGE_SIZE_2M`].
pub const NPT_2M_SHIFT: u32 = 21;

/// Offset mask within a 2 MiB hugepage (`PAGE_SIZE_2M - 1`).
pub const NPT_2M_OFFSET_MASK: u64 = PAGE_SIZE_2M - 1;

/// Maximum architectural physical address bound modeled (`2^52`).
pub const NPT_MAX_PHYS_ADDR: u64 = 1u64 << 52;

/// NPT entry bit 0: Present.
pub const NPT_PRESENT: u64 = 1 << 0;

/// NPT entry bit 1: Writable.
pub const NPT_WRITABLE: u64 = 1 << 1;

/// NPT entry bit 2: User-accessible (under GMET, controls user-mode instruction fetch).
pub const NPT_USER: u64 = 1 << 2;

/// NPT entry bit 7: Page Size (1 = 2 MiB leaf in PDE, 0 = 4 KiB leaf in PTE).
pub const NPT_PAGE_SIZE: u64 = 1 << 7;

/// NPT entry bit 63: Execute-Disable (`NX`).
pub const NPT_NX: u64 = 1 << 63;

/// Physical address mask for a 4 KiB NPT leaf PTE (`bits [51:12]`).
pub const NPT_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical address mask for a 2 MiB NPT leaf PDE (`bits [51:21]`).
pub const NPT_2M_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000;

/// `#NPF` `EXITINFO1` bit 0: fault caused by a page-level protection violation.
pub const PFERR_PRESENT: u64 = 1 << 0;

/// `#NPF` `EXITINFO1` bit 1: fault caused by a write access.
pub const PFERR_WRITE: u64 = 1 << 1;

/// `#NPF` `EXITINFO1` bit 2: fault caused by a user-mode access (`CPL == 3`).
pub const PFERR_USER: u64 = 1 << 2;

/// `#NPF` `EXITINFO1` bit 4: fault caused by an instruction fetch.
pub const PFERR_FETCH: u64 = 1 << 4;

/// Returns `true` if `addr` is 2 MiB hugepage-aligned.
#[inline]
pub const fn is_2m_aligned(addr: u64) -> bool {
    (addr & NPT_2M_OFFSET_MASK) == 0
}

/// Hardware capability and enablement state for AMD Zen 5 `GMET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmetHardwareState {
    /// Host advertises `CPUID 0x8000_000A EDX[17]`.
    pub cpuid_gmet: bool,
    /// `VMCB misc_ctl` has `SVM_MISC_ENABLE_NP` set.
    pub np_enabled: bool,
    /// `VMCB misc_ctl` has `SVM_MISC_ENABLE_GMET` set.
    pub gmet_enabled: bool,
}

impl GmetHardwareState {
    /// Probes `GMET` capability from raw `CPUID 0x8000_000A EDX` and `VMCB misc_ctl`.
    #[inline]
    pub const fn from_hw(cpuid_ext_a_edx: u32, misc_ctl: u64) -> Self {
        let cpuid_gmet = (cpuid_ext_a_edx & CPUID_8000_000A_EDX_GMET) != 0;
        let np_enabled = (misc_ctl & SVM_MISC_ENABLE_NP) != 0;
        let gmet_enabled = cpuid_gmet && np_enabled && ((misc_ctl & SVM_MISC_ENABLE_GMET) != 0);
        Self {
            cpuid_gmet,
            np_enabled,
            gmet_enabled,
        }
    }

    /// Enables `SVM_MISC_ENABLE_GMET` in `misc_ctl` when supported and `NP` is active.
    pub fn enable_gmet(&mut self, misc_ctl: &mut u64) -> Result<(), VbsError> {
        if !self.cpuid_gmet || !self.np_enabled {
            return Err(VbsError::InvalidTransition);
        }
        *misc_ctl |= SVM_MISC_ENABLE_GMET;
        self.gmet_enabled = true;
        Ok(())
    }
}

/// Decoded architectural view of a single raw AMD NPT leaf entry (4 KiB PTE or 2 MiB PDE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedNptEntry {
    /// Whether `NPT_PRESENT` is set.
    pub present: bool,
    /// Whether `NPT_PAGE_SIZE` (2 MiB leaf) is set.
    pub is_2m: bool,
    /// Masked physical base address (`bits [51:12]` or `[51:21]`).
    pub hpa: u64,
    /// Effective `R`/`W`/`X` permissions (considering `gmet_enabled`).
    pub perm: AccessPerm,
    /// Independent supervisor/user execute permissions decoded from `U` and `NX`.
    pub exec_perm: Stage2ExecPerm,
    /// Raw `NPT_USER` bit.
    pub user_bit: bool,
    /// Raw `NPT_NX` bit.
    pub nx_bit: bool,
}

/// Encodes a hardware AMD NPT leaf entry (4 KiB PTE when `!is_2m`, 2 MiB PDE when `is_2m`).
///
/// Fails closed with:
/// - [`VbsError::UnalignedOrEmpty`] if `hpa` is misaligned for the requested page size;
/// - [`VbsError::AddressOverflow`] if `hpa + size > 2^52`;
/// - [`VbsError::IsolationViolation`] if `perm` violates `W^X`, disagrees with `exec_perm`,
///   or requests `USER_ONLY` execute (which raw AMD `GMET` cannot encode without `SMEP`).
pub fn encode_gmet_npt_entry(
    hpa: u64,
    perm: AccessPerm,
    exec_perm: Stage2ExecPerm,
    is_2m: bool,
) -> Result<u64, VbsError> {
    let size = if is_2m { PAGE_SIZE_2M } else { PAGE_SIZE };
    let aligned = if is_2m {
        is_2m_aligned(hpa)
    } else {
        (hpa & PAGE_OFFSET_MASK) == 0
    };
    if !aligned {
        return Err(VbsError::UnalignedOrEmpty);
    }
    let end = hpa.checked_add(size).ok_or(VbsError::AddressOverflow)?;
    if end > NPT_MAX_PHYS_ADDR {
        return Err(VbsError::AddressOverflow);
    }
    if !perm.is_wx_safe() {
        return Err(VbsError::IsolationViolation);
    }
    // Keep `perm.exec` strictly consistent with `exec_perm`.
    let any_exec = exec_perm.supervisor_exec || exec_perm.user_exec;
    if perm.exec != any_exec {
        return Err(VbsError::IsolationViolation);
    }
    // Raw AMD GMET uses `NX=0, U=0` for supervisor-only exec and `NX=0, U=1` for both;
    // user-only exec requires guest SMEP or software-split fallback.
    if exec_perm.user_exec && !exec_perm.supervisor_exec {
        return Err(VbsError::IsolationViolation);
    }
    if !perm.read && !perm.write && !perm.exec {
        return Ok(0);
    }

    let addr_mask = if is_2m {
        NPT_2M_PHYS_ADDR_MASK
    } else {
        NPT_PHYS_ADDR_MASK
    };
    let mut raw = (hpa & addr_mask) | NPT_PRESENT;
    if is_2m {
        raw |= NPT_PAGE_SIZE;
    }
    if perm.write {
        raw |= NPT_WRITABLE;
    }
    if perm.exec {
        // Under GMET, `U=0` traps CPL=3 instruction fetch while permitting CPL=0.
        if exec_perm.user_exec {
            raw |= NPT_USER;
        }
    } else {
        // Data-only pages set `NX=1` and `U=1` so standard guest data walks succeed.
        raw |= NPT_NX | NPT_USER;
    }
    Ok(raw)
}

/// Decodes a raw AMD NPT leaf entry into structured permission metadata.
pub const fn decode_gmet_npt_entry(raw: u64, gmet_enabled: bool) -> DecodedNptEntry {
    let present = (raw & NPT_PRESENT) != 0;
    let is_2m = (raw & NPT_PAGE_SIZE) != 0;
    let user_bit = (raw & NPT_USER) != 0;
    let nx_bit = (raw & NPT_NX) != 0;
    let writable = (raw & NPT_WRITABLE) != 0;
    let hpa = raw
        & if is_2m {
            NPT_2M_PHYS_ADDR_MASK
        } else {
            NPT_PHYS_ADDR_MASK
        };

    if !present {
        return DecodedNptEntry {
            present: false,
            is_2m,
            hpa,
            perm: AccessPerm::NONE,
            exec_perm: Stage2ExecPerm::NONE,
            user_bit,
            nx_bit,
        };
    }

    let exec_perm = if nx_bit {
        Stage2ExecPerm::NONE
    } else if gmet_enabled {
        Stage2ExecPerm {
            supervisor_exec: true,
            user_exec: user_bit,
        }
    } else if user_bit {
        // Without GMET, all NPT walks behave as user walks.
        Stage2ExecPerm::BOTH
    } else {
        Stage2ExecPerm::NONE
    };

    let exec = exec_perm.supervisor_exec || exec_perm.user_exec;
    DecodedNptEntry {
        present: true,
        is_2m,
        hpa,
        perm: AccessPerm {
            read: true,
            write: writable,
            exec,
        },
        exec_perm,
        user_bit,
        nx_bit,
    }
}

/// Evaluates whether an instruction fetch at guest `cpl` is permitted by `raw`.
///
/// Fails closed with [`TrapReason::Npf`] if the entry is non-present, `NX`, violates `W^X`,
/// lacks `U=1` under non-GMET, or attempts `CPL=3` fetch on a `GMET` supervisor-only entry.
#[inline]
pub const fn check_gmet_execute_trap(
    raw: u64,
    gmet_enabled: bool,
    cpl: u8,
) -> Result<(), TrapReason> {
    let decoded = decode_gmet_npt_entry(raw, gmet_enabled);
    if !decoded.present || !decoded.perm.is_wx_safe() {
        return Err(TrapReason::Npf);
    }
    let allowed = if cpl >= 3 {
        decoded.exec_perm.user_exec
    } else {
        decoded.exec_perm.supervisor_exec
    };
    if allowed {
        Ok(())
    } else {
        Err(TrapReason::Npf)
    }
}

/// Applies the AMD Erratum 1218 workaround for `EXITINFO1[2]` (`PFERR_USER`) on fetch `#NPF`.
///
/// Matches Linux `v7.4` `arch/x86/kvm/svm/svm.c`: when `!is_sev_es`, `SVM_MISC_ENABLE_GMET`
/// is active, and `PFERR_FETCH` is set, recompute `PFERR_USER` from `guest_cpl == 3`.
#[inline]
pub const fn normalize_gmet_exit_info1(
    exit_info1: u64,
    misc_ctl: u64,
    guest_cpl: u8,
    is_sev_es: bool,
) -> u64 {
    if !is_sev_es && (misc_ctl & SVM_MISC_ENABLE_GMET) != 0 && (exit_info1 & PFERR_FETCH) != 0 {
        if guest_cpl == 3 {
            exit_info1 | PFERR_USER
        } else {
            exit_info1 & !PFERR_USER
        }
    } else {
        exit_info1
    }
}

/// Compact 1-byte permission descriptor for one 4 KiB subpage inside [`GmetHugepage2M`].
///
/// Bit layout:
/// - bit 0: read
/// - bit 1: write
/// - bit 2: exec
/// - bit 3: supervisor_exec
/// - bit 4: user_exec
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedSubpagePerm(u8);

impl PackedSubpagePerm {
    const READ: u8 = 1 << 0;
    const WRITE: u8 = 1 << 1;
    const EXEC: u8 = 1 << 2;
    const SUP_EXEC: u8 = 1 << 3;
    const USR_EXEC: u8 = 1 << 4;

    /// Packs `(perm, exec_perm)` after validating `W^X` and GMET consistency.
    pub const fn pack(perm: AccessPerm, exec_perm: Stage2ExecPerm) -> Result<Self, VbsError> {
        if !perm.is_wx_safe() {
            return Err(VbsError::IsolationViolation);
        }
        let any_exec = exec_perm.supervisor_exec || exec_perm.user_exec;
        if perm.exec != any_exec {
            return Err(VbsError::IsolationViolation);
        }
        if exec_perm.user_exec && !exec_perm.supervisor_exec {
            return Err(VbsError::IsolationViolation);
        }
        let mut bits = 0u8;
        if perm.read {
            bits |= Self::READ;
        }
        if perm.write {
            bits |= Self::WRITE;
        }
        if perm.exec {
            bits |= Self::EXEC;
        }
        if exec_perm.supervisor_exec {
            bits |= Self::SUP_EXEC;
        }
        if exec_perm.user_exec {
            bits |= Self::USR_EXEC;
        }
        Ok(Self(bits))
    }

    /// Unpacks the `R`/`W`/`X` permission triple.
    #[inline]
    pub const fn perm(self) -> AccessPerm {
        AccessPerm {
            read: (self.0 & Self::READ) != 0,
            write: (self.0 & Self::WRITE) != 0,
            exec: (self.0 & Self::EXEC) != 0,
        }
    }

    /// Unpacks the supervisor/user execute permission pair.
    #[inline]
    pub const fn exec_perm(self) -> Stage2ExecPerm {
        Stage2ExecPerm {
            supervisor_exec: (self.0 & Self::SUP_EXEC) != 0,
            user_exec: (self.0 & Self::USR_EXEC) != 0,
        }
    }
}

/// Active translation granularity of a tracked 2 MiB NPT hugepage slot.
// Inline `Copy` storage keeps the 512-byte split PTE table usable in `#![no_std]` without `alloc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Hugepage2MState {
    /// Single unsplit 2 MiB NPT PDE leaf covering all 512 subpages uniformly.
    Large {
        /// Packed uniform permission triple for the whole 2 MiB leaf.
        packed: PackedSubpagePerm,
    },
    /// Split into 512 independent 4 KiB NPT PTE leaves (512 bytes total storage).
    Split {
        /// Packed per-4 KiB-subpage permission table.
        subpages: [PackedSubpagePerm; NPT_PAGES_PER_2M],
    },
}

/// Self-contained 2 MiB AMD `GMET` NPT region supporting atomic split and coalesce.
///
/// Tracks `owner` and `gmet_enabled` alongside either a single 2 MiB PDE leaf or
/// 512 packed 4 KiB PTE leaves (zero heap allocation, `#![no_std]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmetHugepage2M {
    /// 2 MiB-aligned guest physical base address.
    pub gpa_base: u64,
    /// 2 MiB-aligned host physical base address.
    pub hpa_base: u64,
    /// Physical ownership classification for the entire 2 MiB backing extent.
    pub owner: PageOwner,
    /// Whether AMD `GMET` is enabled for this translation domain.
    pub gmet_enabled: bool,
    /// Active large-page or split 4 KiB state.
    pub state: Hugepage2MState,
}

impl GmetHugepage2M {
    /// Constructs a new unsplit 2 MiB NPT hugepage mapping after validating alignment,
    /// ownership (`VTL0`/`VTL1` policy), `W^X`, `BounceShared` non-exec, and `GMET` rules.
    pub fn new_large(
        vtl: VtlId,
        gpa_base: u64,
        hpa_base: u64,
        owner: PageOwner,
        perm: AccessPerm,
        exec_perm: Stage2ExecPerm,
        gmet_enabled: bool,
    ) -> Result<Self, VbsError> {
        if !is_2m_aligned(gpa_base) || !is_2m_aligned(hpa_base) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        let gpa_end = gpa_base
            .checked_add(PAGE_SIZE_2M)
            .ok_or(VbsError::AddressOverflow)?;
        let hpa_end = hpa_base
            .checked_add(PAGE_SIZE_2M)
            .ok_or(VbsError::AddressOverflow)?;
        if gpa_end > NPT_MAX_PHYS_ADDR || hpa_end > NPT_MAX_PHYS_ADDR {
            return Err(VbsError::AddressOverflow);
        }
        Self::validate_owner_perm(vtl, owner, perm, exec_perm)?;
        let packed = PackedSubpagePerm::pack(perm, exec_perm)?;
        // Also verify hardware encoding succeeds.
        let _ = encode_gmet_npt_entry(hpa_base, perm, exec_perm, true)?;
        Ok(Self {
            gpa_base,
            hpa_base,
            owner,
            gmet_enabled,
            state: Hugepage2MState::Large { packed },
        })
    }

    const fn validate_owner_perm(
        vtl: VtlId,
        owner: PageOwner,
        perm: AccessPerm,
        exec_perm: Stage2ExecPerm,
    ) -> Result<(), VbsError> {
        let allowed = match vtl {
            VtlId::Vtl0 => owner.allowed_in_vtl0(),
            VtlId::Vtl1 => owner.allowed_in_vtl1(),
        };
        if !allowed {
            return Err(VbsError::IsolationViolation);
        }
        if matches!(owner, PageOwner::BounceShared)
            && (perm.exec || exec_perm.supervisor_exec || exec_perm.user_exec)
        {
            return Err(VbsError::IsolationViolation);
        }
        Ok(())
    }

    /// Returns `true` if the region is currently mapped as a single 2 MiB leaf PDE.
    #[inline]
    pub const fn is_large(&self) -> bool {
        matches!(self.state, Hugepage2MState::Large { .. })
    }

    /// Splits an unsplit 2 MiB PDE into 512 identical 4 KiB PTE entries.
    ///
    /// Preserves exact permissions and ownership across every subpage.
    pub fn split_2m_to_4k(&mut self) -> Result<(), VbsError> {
        let packed = match self.state {
            Hugepage2MState::Large { packed } => packed,
            Hugepage2MState::Split { .. } => return Err(VbsError::InvalidTransition),
        };
        self.state = Hugepage2MState::Split {
            subpages: [packed; NPT_PAGES_PER_2M],
        };
        Ok(())
    }

    /// Coalesces 512 uniform 4 KiB PTE entries back into a single 2 MiB leaf PDE.
    ///
    /// Refuses with [`VbsError::InvalidTransition`] if already large or if any two subpages
    /// differ in permission or execute policy.
    pub fn coalesce_4k_to_2m(&mut self) -> Result<(), VbsError> {
        let first = match &self.state {
            Hugepage2MState::Large { .. } => return Err(VbsError::InvalidTransition),
            Hugepage2MState::Split { subpages } => {
                let target = subpages[0];
                let mut i = 1;
                while i < NPT_PAGES_PER_2M {
                    if subpages[i] != target {
                        return Err(VbsError::InvalidTransition);
                    }
                    i += 1;
                }
                target
            }
        };
        // Re-validate hardware PDE encoding before collapsing.
        let _ = encode_gmet_npt_entry(self.hpa_base, first.perm(), first.exec_perm(), true)?;
        self.state = Hugepage2MState::Large { packed: first };
        Ok(())
    }

    /// Returns the subpage index (`0..512`) for `gpa`, rejecting addresses outside the 2 MiB span.
    fn subpage_index(&self, gpa: u64) -> Result<usize, VbsError> {
        let rel = gpa
            .checked_sub(self.gpa_base)
            .ok_or(VbsError::FrameNotFound)?;
        if rel >= PAGE_SIZE_2M {
            return Err(VbsError::FrameNotFound);
        }
        Ok((rel >> PAGE_SHIFT) as usize)
    }

    /// Updates permissions on one 4 KiB subpage inside a split 2 MiB region.
    ///
    /// Policy invariants:
    /// - Caller must be [`VtlId::Vtl1`] to grant execute or write permissions that were not
    ///   already held (monotonic restriction for `VTL0`).
    /// - Always enforces `W^X`, `BounceShared` non-exec, and `GMET` encoding rules.
    pub fn protect_subpage_4k_as(
        &mut self,
        caller: VtlId,
        target_vtl: VtlId,
        gpa: u64,
        new_perm: AccessPerm,
        new_exec_perm: Stage2ExecPerm,
    ) -> Result<(), VbsError> {
        if (gpa & PAGE_OFFSET_MASK) != 0 {
            return Err(VbsError::UnalignedOrEmpty);
        }
        let idx = self.subpage_index(gpa)?;
        Self::validate_owner_perm(target_vtl, self.owner, new_perm, new_exec_perm)?;
        let next = PackedSubpagePerm::pack(new_perm, new_exec_perm)?;
        let sub_hpa = self
            .hpa_base
            .checked_add((idx as u64) << PAGE_SHIFT)
            .ok_or(VbsError::AddressOverflow)?;
        let _ = encode_gmet_npt_entry(sub_hpa, new_perm, new_exec_perm, false)?;

        let subpages = match &mut self.state {
            Hugepage2MState::Large { .. } => return Err(VbsError::InvalidTransition),
            Hugepage2MState::Split { subpages } => subpages,
        };
        let cur = subpages[idx];
        if caller == VtlId::Vtl0 {
            let cur_p = cur.perm();
            let cur_e = cur.exec_perm();
            // Untrusted VTL0 may only restrict permissions, never widen R/W/X or exec mode.
            if (new_perm.read && !cur_p.read)
                || (new_perm.write && !cur_p.write)
                || (new_perm.exec && !cur_p.exec)
                || (new_exec_perm.supervisor_exec && !cur_e.supervisor_exec)
                || (new_exec_perm.user_exec && !cur_e.user_exec)
            {
                return Err(VbsError::IsolationViolation);
            }
        }
        subpages[idx] = next;
        Ok(())
    }

    /// Returns the packed permission descriptor governing `gpa`.
    pub fn subpage_perm(&self, gpa: u64) -> Result<PackedSubpagePerm, VbsError> {
        let idx = self.subpage_index(gpa)?;
        Ok(match &self.state {
            Hugepage2MState::Large { packed } => *packed,
            Hugepage2MState::Split { subpages } => subpages[idx],
        })
    }

    /// Encodes the active hardware AMD NPT entry (2 MiB PDE or 4 KiB PTE) for `gpa`.
    pub fn encode_entry_for_gpa(&self, gpa: u64) -> Result<u64, VbsError> {
        let idx = self.subpage_index(gpa)?;
        match &self.state {
            Hugepage2MState::Large { packed } => {
                encode_gmet_npt_entry(self.hpa_base, packed.perm(), packed.exec_perm(), true)
            }
            Hugepage2MState::Split { subpages } => {
                let p = subpages[idx];
                let hpa = self
                    .hpa_base
                    .checked_add((idx as u64) << PAGE_SHIFT)
                    .ok_or(VbsError::AddressOverflow)?;
                encode_gmet_npt_entry(hpa, p.perm(), p.exec_perm(), false)
            }
        }
    }

    /// Validates a guest-physical access from `vtl` at `cpl` and returns the translated HPA.
    ///
    /// Returns [`TrapReason::Npf`] on any isolation, `W^X`, permission, or `GMET` exec-trap fault.
    pub fn check_access(
        &self,
        vtl: VtlId,
        gpa: u64,
        access: AccessKind,
        cpl: u8,
    ) -> Result<u64, TrapReason> {
        let idx = self.subpage_index(gpa).map_err(|_| TrapReason::Npf)?;
        let allowed_owner = match vtl {
            VtlId::Vtl0 => self.owner.allowed_in_vtl0(),
            VtlId::Vtl1 => self.owner.allowed_in_vtl1(),
        };
        if !allowed_owner {
            return Err(TrapReason::Npf);
        }
        let packed = match &self.state {
            Hugepage2MState::Large { packed } => *packed,
            Hugepage2MState::Split { subpages } => subpages[idx],
        };
        let perm = packed.perm();
        if !perm.is_wx_safe() {
            return Err(TrapReason::Npf);
        }
        if self.owner == PageOwner::BounceShared && access == AccessKind::Execute {
            return Err(TrapReason::Npf);
        }
        if access == AccessKind::Execute {
            let raw = self
                .encode_entry_for_gpa(gpa)
                .map_err(|_| TrapReason::Npf)?;
            check_gmet_execute_trap(raw, self.gmet_enabled, cpl)?;
        } else if !perm.allows(access) {
            return Err(TrapReason::Npf);
        }

        let rel = gpa - self.gpa_base;
        self.hpa_base.checked_add(rel).ok_or(TrapReason::Npf)
    }

    /// Verifies that every active entry (single PDE or all 512 PTEs) satisfies `W^X`,
    /// ownership isolation, and `BounceShared` non-exec invariants.
    pub fn invariant_holds(&self, vtl: VtlId) -> bool {
        if !is_2m_aligned(self.gpa_base) || !is_2m_aligned(self.hpa_base) {
            return false;
        }
        match &self.state {
            Hugepage2MState::Large { packed } => {
                Self::validate_owner_perm(vtl, self.owner, packed.perm(), packed.exec_perm())
                    .is_ok()
                    && packed.perm().is_wx_safe()
            }
            Hugepage2MState::Split { subpages } => {
                let mut i = 0;
                while i < NPT_PAGES_PER_2M {
                    let p = subpages[i];
                    if Self::validate_owner_perm(vtl, self.owner, p.perm(), p.exec_perm()).is_err()
                        || !p.perm().is_wx_safe()
                    {
                        return false;
                    }
                    i += 1;
                }
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gmet_hw_state_and_erratum_1218() {
        let mut hw = GmetHardwareState::from_hw(0, SVM_MISC_ENABLE_NP);
        let mut misc_ctl = SVM_MISC_ENABLE_NP;
        assert!(!hw.cpuid_gmet);
        assert_eq!(
            hw.enable_gmet(&mut misc_ctl),
            Err(VbsError::InvalidTransition)
        );

        hw = GmetHardwareState::from_hw(CPUID_8000_000A_EDX_GMET, 0);
        assert_eq!(
            hw.enable_gmet(&mut misc_ctl),
            Err(VbsError::InvalidTransition)
        );

        hw = GmetHardwareState::from_hw(CPUID_8000_000A_EDX_GMET, SVM_MISC_ENABLE_NP);
        assert!(!hw.gmet_enabled);
        hw.enable_gmet(&mut misc_ctl).unwrap();
        assert!(hw.gmet_enabled);
        assert_ne!(misc_ctl & SVM_MISC_ENABLE_GMET, 0);

        // Erratum 1218: supervisor fetch clears bogus PFERR_USER; CPL=3 sets it; SEV-ES unchanged.
        let bogus_sup = PFERR_PRESENT | PFERR_FETCH | PFERR_USER;
        assert_eq!(
            normalize_gmet_exit_info1(bogus_sup, misc_ctl, 0, false),
            PFERR_PRESENT | PFERR_FETCH
        );
        let missing_usr = PFERR_PRESENT | PFERR_FETCH;
        assert_eq!(
            normalize_gmet_exit_info1(missing_usr, misc_ctl, 3, false),
            PFERR_PRESENT | PFERR_FETCH | PFERR_USER
        );
        assert_eq!(
            normalize_gmet_exit_info1(bogus_sup, misc_ctl, 0, true),
            bogus_sup
        );
        assert_eq!(
            normalize_gmet_exit_info1(bogus_sup, SVM_MISC_ENABLE_NP, 0, false),
            bogus_sup
        );
    }

    #[test]
    fn gmet_encode_decode_and_exec_trap() {
        let hpa = 0x0020_0000u64;
        // Supervisor-only RX sets P=1, PS=1, U=0, NX=0, W=0.
        let sup_pde =
            encode_gmet_npt_entry(hpa, AccessPerm::RX, Stage2ExecPerm::SUPERVISOR_ONLY, true)
                .unwrap();
        assert_eq!(
            sup_pde & (NPT_PRESENT | NPT_PAGE_SIZE),
            NPT_PRESENT | NPT_PAGE_SIZE
        );
        assert_eq!(sup_pde & (NPT_WRITABLE | NPT_USER | NPT_NX), 0);
        // Under GMET: CPL=0 allowed, CPL=3 traps #NPF.
        assert_eq!(check_gmet_execute_trap(sup_pde, true, 0), Ok(()));
        assert_eq!(
            check_gmet_execute_trap(sup_pde, true, 3),
            Err(TrapReason::Npf)
        );
        // Without GMET: all walks are user walks, so U=0 traps both CPL=0 and CPL=3.
        assert_eq!(
            check_gmet_execute_trap(sup_pde, false, 0),
            Err(TrapReason::Npf)
        );

        // RW data sets P=1, W=1, U=1, NX=1.
        let rw_pte =
            encode_gmet_npt_entry(hpa, AccessPerm::RW, Stage2ExecPerm::NONE, false).unwrap();
        assert_ne!(rw_pte & NPT_NX, 0);
        assert_eq!(rw_pte & NPT_PAGE_SIZE, 0);
        assert_eq!(
            check_gmet_execute_trap(rw_pte, true, 0),
            Err(TrapReason::Npf)
        );

        // W^X violation, USER_ONLY exec, misalignment, and overflow fail closed.
        assert_eq!(
            encode_gmet_npt_entry(hpa, AccessPerm::RWX, Stage2ExecPerm::SUPERVISOR_ONLY, false),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            encode_gmet_npt_entry(hpa, AccessPerm::RX, Stage2ExecPerm::USER_ONLY, false),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            encode_gmet_npt_entry(hpa + 0x1000, AccessPerm::RW, Stage2ExecPerm::NONE, true),
            Err(VbsError::UnalignedOrEmpty)
        );
        assert_eq!(
            encode_gmet_npt_entry(
                NPT_MAX_PHYS_ADDR,
                AccessPerm::RW,
                Stage2ExecPerm::NONE,
                true
            ),
            Err(VbsError::AddressOverflow)
        );
    }

    #[test]
    fn hugepage_2m_split_protect_coalesce_and_isolation() {
        let gpa_base = 0x0040_0000u64;
        let hpa_base = 0x0100_0000u64;

        // Private VTL1 frame cannot be mapped in VTL0; BounceShared cannot be exec.
        assert_eq!(
            GmetHugepage2M::new_large(
                VtlId::Vtl0,
                gpa_base,
                hpa_base,
                PageOwner::Vtl1Private,
                AccessPerm::RW,
                Stage2ExecPerm::NONE,
                true
            ),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            GmetHugepage2M::new_large(
                VtlId::Vtl0,
                gpa_base,
                hpa_base,
                PageOwner::BounceShared,
                AccessPerm::RX,
                Stage2ExecPerm::SUPERVISOR_ONLY,
                true
            ),
            Err(VbsError::IsolationViolation)
        );

        let mut region = GmetHugepage2M::new_large(
            VtlId::Vtl0,
            gpa_base,
            hpa_base,
            PageOwner::Vtl0Ram,
            AccessPerm::RW,
            Stage2ExecPerm::NONE,
            true,
        )
        .unwrap();
        assert!(region.is_large());
        assert!(region.invariant_holds(VtlId::Vtl0));
        assert_eq!(
            region.check_access(VtlId::Vtl0, gpa_base + 0x1234, AccessKind::Write, 0),
            Ok(hpa_base + 0x1234)
        );
        assert_eq!(
            region.check_access(VtlId::Vtl0, gpa_base + 0x1234, AccessKind::Execute, 0),
            Err(TrapReason::Npf)
        );

        // Split 2 MiB -> 512 x 4 KiB; double-split and premature protect fail cleanly.
        region.split_2m_to_4k().unwrap();
        assert!(!region.is_large());
        assert_eq!(region.split_2m_to_4k(), Err(VbsError::InvalidTransition));

        let target = gpa_base + 7 * PAGE_SIZE;
        // VTL0 cannot widen RW/NX to RX.
        assert_eq!(
            region.protect_subpage_4k_as(
                VtlId::Vtl0,
                VtlId::Vtl0,
                target,
                AccessPerm::RX,
                Stage2ExecPerm::SUPERVISOR_ONLY
            ),
            Err(VbsError::IsolationViolation)
        );
        // VTL1 seals subpage 7 as supervisor-only RX.
        region
            .protect_subpage_4k_as(
                VtlId::Vtl1,
                VtlId::Vtl0,
                target,
                AccessPerm::RX,
                Stage2ExecPerm::SUPERVISOR_ONLY,
            )
            .unwrap();
        assert_eq!(
            region.check_access(VtlId::Vtl0, target + 0x10, AccessKind::Execute, 0),
            Ok(hpa_base + 7 * PAGE_SIZE + 0x10)
        );
        assert_eq!(
            region.check_access(VtlId::Vtl0, target + 0x10, AccessKind::Execute, 3),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            region.check_access(VtlId::Vtl0, target + 0x10, AccessKind::Write, 0),
            Err(TrapReason::Npf)
        );
        // Non-uniform split cannot coalesce back to 2 MiB.
        assert_eq!(region.coalesce_4k_to_2m(), Err(VbsError::InvalidTransition));

        // Restore uniform RW/NX, then coalesce cleanly back to 2 MiB PDE.
        region
            .protect_subpage_4k_as(
                VtlId::Vtl1,
                VtlId::Vtl0,
                target,
                AccessPerm::RW,
                Stage2ExecPerm::NONE,
            )
            .unwrap();
        region.coalesce_4k_to_2m().unwrap();
        assert!(region.is_large());
        assert_ne!(
            region.encode_entry_for_gpa(gpa_base).unwrap() & NPT_PAGE_SIZE,
            0
        );
        assert!(region.invariant_holds(VtlId::Vtl0));
    }
}
