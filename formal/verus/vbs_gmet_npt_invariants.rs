use vstd::prelude::*;

verus! {

pub const NPT_PRESENT: u64 = 1u64 << 0;
pub const NPT_WRITABLE: u64 = 1u64 << 1;
pub const NPT_USER: u64 = 1u64 << 2;
pub const NPT_PAGE_SIZE: u64 = 1u64 << 7;
pub const NPT_NX: u64 = 1u64 << 63;
pub const SVM_MISC_ENABLE_GMET: u64 = 1u64 << 3;
pub const PFERR_USER: u64 = 1u64 << 2;
pub const PFERR_FETCH: u64 = 1u64 << 4;
pub const NPT_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000u64;
pub const NPT_2M_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000u64;
pub spec const NPT_PAGES_PER_2M: nat = 512;

/// Ownership classification matching `libkernel_vbs::npt::PageOwner`.
#[derive(PartialEq, Eq)]
pub enum SpecOwner {
    Free,
    L0Private,
    Vtl1Private,
    Vtl0Ram,
    BounceShared,
    Wiping,
}

/// Permission triple matching `libkernel_vbs::npt::AccessPerm`.
pub struct SpecPerm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// Independent supervisor/user execute permission matching `Stage2ExecPerm`.
pub struct SpecExecPerm {
    pub supervisor_exec: bool,
    pub user_exec: bool,
}

/// Single logical NPT mapping entry covering one 4 KiB frame.
pub struct SpecEntry {
    pub hpa: nat,
    pub perm: SpecPerm,
    pub exec_perm: SpecExecPerm,
}

pub open spec fn spec_owner_allowed_vtl0(o: SpecOwner) -> bool {
    matches!(o, SpecOwner::Vtl0Ram | SpecOwner::BounceShared)
}

pub open spec fn spec_owner_allowed_vtl1(o: SpecOwner) -> bool {
    matches!(o, SpecOwner::Vtl1Private | SpecOwner::Vtl0Ram | SpecOwner::BounceShared)
}

pub open spec fn spec_owner_private(o: SpecOwner) -> bool {
    matches!(o, SpecOwner::L0Private | SpecOwner::Vtl1Private | SpecOwner::Wiping | SpecOwner::Free)
}

pub open spec fn spec_wx_safe(p: SpecPerm) -> bool {
    !(p.write && p.exec)
}

pub open spec fn spec_exec_consistent(p: SpecPerm, e: SpecExecPerm) -> bool {
    p.exec == (e.supervisor_exec || e.user_exec)
        && !(e.user_exec && !e.supervisor_exec)
}

pub open spec fn spec_entry_valid_vtl0(owners: Map<nat, SpecOwner>, entry: SpecEntry) -> bool {
    owners.dom().contains(entry.hpa)
        && spec_owner_allowed_vtl0(owners[entry.hpa])
        && spec_wx_safe(entry.perm)
        && spec_exec_consistent(entry.perm, entry.exec_perm)
        && (owners[entry.hpa] == SpecOwner::BounceShared ==> !entry.perm.exec)
}

pub open spec fn spec_entry_valid_vtl1(owners: Map<nat, SpecOwner>, entry: SpecEntry) -> bool {
    owners.dom().contains(entry.hpa)
        && spec_owner_allowed_vtl1(owners[entry.hpa])
        && spec_wx_safe(entry.perm)
        && spec_exec_consistent(entry.perm, entry.exec_perm)
        && (owners[entry.hpa] == SpecOwner::BounceShared ==> !entry.perm.exec)
}

pub open spec fn spec_vtl0_table_safe(
    owners: Map<nat, SpecOwner>,
    vtl0_npt: Map<nat, SpecEntry>,
) -> bool {
    forall|gpa: nat| #[trigger] vtl0_npt.dom().contains(gpa) ==> spec_entry_valid_vtl0(owners, vtl0_npt[gpa])
}

pub open spec fn spec_vtl1_table_safe(
    owners: Map<nat, SpecOwner>,
    vtl1_npt: Map<nat, SpecEntry>,
) -> bool {
    forall|gpa: nat| #[trigger] vtl1_npt.dom().contains(gpa) ==> spec_entry_valid_vtl1(owners, vtl1_npt[gpa])
}

pub open spec fn spec_private_frames_disjoint_from_vtl0(
    owners: Map<nat, SpecOwner>,
    vtl0_npt: Map<nat, SpecEntry>,
) -> bool {
    forall|gpa: nat| #[trigger] vtl0_npt.dom().contains(gpa)
        ==> !spec_owner_private(owners[vtl0_npt[gpa].hpa])
}

pub open spec fn spec_global_wx_holds(table: Map<nat, SpecEntry>) -> bool {
    forall|gpa: nat| #[trigger] table.dom().contains(gpa) ==> spec_wx_safe(table[gpa].perm)
}

/// AMD Erratum 1218 normalization matching `gmet_npt::normalize_gmet_exit_info1`.
pub open spec fn spec_normalize_erratum_1218(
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

/// Bit-vector proof: AMD Erratum 1218 normalization recomputes only PFERR_USER and
/// preserves every other bit of EXITINFO1 verbatim.
pub proof fn lemma_erratum_1218_recomputes_user_bit(
    exit_info1: u64,
    misc_ctl: u64,
    guest_cpl: u8,
    is_sev_es: bool,
)
    by (bit_vector)
    ensures
        (!is_sev_es && (misc_ctl & (1u64 << 3)) != 0 && (exit_info1 & (1u64 << 4)) != 0)
            ==> ((spec_normalize_erratum_1218(exit_info1, misc_ctl, guest_cpl, is_sev_es) & (1u64 << 2)) != 0)
                == (guest_cpl == 3),
        (spec_normalize_erratum_1218(exit_info1, misc_ctl, guest_cpl, is_sev_es) & !(1u64 << 2))
            == (exit_info1 & !(1u64 << 2)),
        (is_sev_es || (misc_ctl & (1u64 << 3)) == 0 || (exit_info1 & (1u64 << 4)) == 0)
            ==> spec_normalize_erratum_1218(exit_info1, misc_ctl, guest_cpl, is_sev_es) == exit_info1,
{
}

/// Bit-vector proof: encoding AMD NPT leaf bits preserves P, W, U, PS, NX, and address
/// fields with zero bit-position aliasing.
pub proof fn lemma_gmet_npt_bit_encoding_disjoint(
    hpa_masked: u64,
    is_2m: bool,
    writable: bool,
    user_bit: bool,
    nx_bit: bool,
)
    by (bit_vector)
    requires
        !is_2m ==> (hpa_masked & !0x000F_FFFF_FFFF_F000u64) == 0,
        is_2m ==> (hpa_masked & !0x000F_FFFF_FFE0_0000u64) == 0,
    ensures
        ({
            let raw = hpa_masked
                | 1u64
                | (if is_2m { 1u64 << 7 } else { 0u64 })
                | (if writable { 1u64 << 1 } else { 0u64 })
                | (if user_bit { 1u64 << 2 } else { 0u64 })
                | (if nx_bit { 1u64 << 63 } else { 0u64 });
            (raw & 1u64) != 0
                && ((raw & (1u64 << 7)) != 0) == is_2m
                && ((raw & (1u64 << 1)) != 0) == writable
                && ((raw & (1u64 << 2)) != 0) == user_bit
                && ((raw & (1u64 << 63)) != 0) == nx_bit
                && (raw & (if is_2m { 0x000F_FFFF_FFE0_0000u64 } else { 0x000F_FFFF_FFFF_F000u64 })) == hpa_masked
        }),
{
}

/// Modeled hardware GMET execute-trap evaluation matching `gmet_npt::check_gmet_execute_trap`.
pub open spec fn spec_gmet_exec_allows(
    present: bool,
    writable: bool,
    user_bit: bool,
    nx_bit: bool,
    gmet_enabled: bool,
    cpl: u8,
) -> bool {
    if !present || nx_bit {
        false
    } else {
        let sup_ok = if gmet_enabled { true } else { user_bit };
        let usr_ok = user_bit;
        let any_exec = sup_ok || usr_ok;
        if writable && any_exec {
            false
        } else if cpl >= 3 {
            usr_ok
        } else {
            sup_ok
        }
    }
}

/// GMET execute-trap proof: NX=1 traps all CPLs, U=0 traps CPL=3 while allowing CPL=0
/// under GMET, non-GMET treats all walks as user walks, and W&&X is always denied.
pub proof fn lemma_gmet_exec_trap_enforces_cpl_and_wx(
    present: bool,
    writable: bool,
    user_bit: bool,
    nx_bit: bool,
    gmet_enabled: bool,
    cpl: u8,
)
    ensures
        !present ==> !spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
        nx_bit ==> !spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
        (gmet_enabled && !nx_bit && !user_bit && cpl >= 3)
            ==> !spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
        (gmet_enabled && present && !writable && !nx_bit && !user_bit && cpl < 3)
            ==> spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
        (!gmet_enabled && !user_bit)
            ==> !spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
        (writable && (!nx_bit && (gmet_enabled || user_bit)))
            ==> !spec_gmet_exec_allows(present, writable, user_bit, nx_bit, gmet_enabled, cpl),
{
}

/// Single-subpage ownership precondition helper providing a stable Z3 trigger.
pub open spec fn spec_subpage_hpa_valid_vtl0(
    owners: Map<nat, SpecOwner>,
    hpa_base: nat,
    i: nat,
    perm: SpecPerm,
) -> bool {
    owners.dom().contains(hpa_base + i)
        && spec_owner_allowed_vtl0(owners[hpa_base + i])
        && (owners[hpa_base + i] == SpecOwner::BounceShared ==> !perm.exec)
}

/// Characterization of a 2 MiB hugepage split into 512 x 4 KiB entries sharing a uniform mapping.
pub open spec fn spec_split_2m_holds(
    split: Map<nat, SpecEntry>,
    gpa_base: nat,
    hpa_base: nat,
    perm: SpecPerm,
    exec_perm: SpecExecPerm,
) -> bool {
    (forall|i: nat| i < NPT_PAGES_PER_2M ==> (
        #[trigger] split.dom().contains(gpa_base + i)
        && split[gpa_base + i].hpa == hpa_base + i
        && split[gpa_base + i].perm == perm
        && split[gpa_base + i].exec_perm == exec_perm
    ))
        && (forall|g: nat| #[trigger] split.dom().contains(g) ==> (
            gpa_base <= g && g < gpa_base + NPT_PAGES_PER_2M
        ))
}

/// Splitting a valid 2 MiB VTL0 region into 512 x 4 KiB entries preserves exact ownership
/// disjointness, VTL0/VTL1 separation, W^X, and GMET execute permissions at every subpage.
pub proof fn lemma_split_2m_to_4k_preserves_isolation_and_wx(
    owners: Map<nat, SpecOwner>,
    split: Map<nat, SpecEntry>,
    gpa_base: nat,
    hpa_base: nat,
    perm: SpecPerm,
    exec_perm: SpecExecPerm,
)
    requires
        spec_split_2m_holds(split, gpa_base, hpa_base, perm, exec_perm),
        spec_wx_safe(perm),
        spec_exec_consistent(perm, exec_perm),
        forall|i: nat| i < NPT_PAGES_PER_2M ==> #[trigger] spec_subpage_hpa_valid_vtl0(owners, hpa_base, i, perm),
    ensures
        spec_vtl0_table_safe(owners, split),
        spec_private_frames_disjoint_from_vtl0(owners, split),
        spec_global_wx_holds(split),
{
    assert forall|g: nat| #[trigger] split.dom().contains(g) implies spec_entry_valid_vtl0(owners, split[g]) by {
        assert(gpa_base <= g && g < gpa_base + NPT_PAGES_PER_2M);
        let i: nat = (g - gpa_base) as nat;
        assert(i < NPT_PAGES_PER_2M);
        assert(g == gpa_base + i);
        assert(split.dom().contains(gpa_base + i));
        assert(spec_subpage_hpa_valid_vtl0(owners, hpa_base, i, perm));
        assert(split[g].hpa == hpa_base + i);
        assert(split[g].perm == perm);
        assert(split[g].exec_perm == exec_perm);
    }
}

/// Single-subpage uniform-entry precondition helper for 2 MiB coalesce proofs.
pub open spec fn spec_subpage_uniform(
    split: Map<nat, SpecEntry>,
    gpa_base: nat,
    hpa_base: nat,
    perm: SpecPerm,
    exec_perm: SpecExecPerm,
    i: nat,
) -> bool {
    split.dom().contains(gpa_base + i)
        && split[gpa_base + i].hpa == hpa_base + i
        && split[gpa_base + i].perm == perm
        && split[gpa_base + i].exec_perm == exec_perm
}

/// Coalescing 512 x 4 KiB entries back to a 2 MiB PDE succeeds only when all subpages agree
/// and preserves W^X, ownership isolation, and GMET execute consistency.
pub proof fn lemma_coalesce_4k_to_2m_uniform_preserves_wx(
    owners: Map<nat, SpecOwner>,
    split: Map<nat, SpecEntry>,
    gpa_base: nat,
    hpa_base: nat,
    perm: SpecPerm,
    exec_perm: SpecExecPerm,
)
    requires
        spec_vtl0_table_safe(owners, split),
        forall|i: nat| i < NPT_PAGES_PER_2M
            ==> #[trigger] spec_subpage_uniform(split, gpa_base, hpa_base, perm, exec_perm, i),
    ensures
        spec_wx_safe(perm),
        spec_exec_consistent(perm, exec_perm),
        forall|i: nat| i < NPT_PAGES_PER_2M ==> (
            #[trigger] split.dom().contains(gpa_base + i)
            && spec_entry_valid_vtl0(owners, split[gpa_base + i])
            && !spec_owner_private(owners[hpa_base + i])
        ),
{
    assert(spec_subpage_uniform(split, gpa_base, hpa_base, perm, exec_perm, 0));
    assert(spec_entry_valid_vtl0(owners, split[gpa_base + 0]));
    assert forall|i: nat| i < NPT_PAGES_PER_2M implies (
        #[trigger] split.dom().contains(gpa_base + i)
        && spec_entry_valid_vtl0(owners, split[gpa_base + i])
        && !spec_owner_private(owners[hpa_base + i])
    ) by {
        assert(spec_subpage_uniform(split, gpa_base, hpa_base, perm, exec_perm, i));
        assert(spec_entry_valid_vtl0(owners, split[gpa_base + i]));
    }
}

/// Any VTL1-private frame mapped in VTL1's NPT can never be mapped at any GPA in VTL0's NPT.
pub proof fn lemma_vtl0_vtl1_private_frames_disjoint(
    owners: Map<nat, SpecOwner>,
    vtl0_npt: Map<nat, SpecEntry>,
    vtl1_npt: Map<nat, SpecEntry>,
    vtl0_gpa: nat,
    vtl1_gpa: nat,
)
    requires
        spec_vtl0_table_safe(owners, vtl0_npt),
        spec_vtl1_table_safe(owners, vtl1_npt),
        vtl0_npt.dom().contains(vtl0_gpa),
        vtl1_npt.dom().contains(vtl1_gpa),
        owners[vtl1_npt[vtl1_gpa].hpa] == SpecOwner::Vtl1Private,
    ensures
        vtl0_npt[vtl0_gpa].hpa != vtl1_npt[vtl1_gpa].hpa,
{
    assert(spec_entry_valid_vtl0(owners, vtl0_npt[vtl0_gpa]));
}

/// Permission monotonicity check for untrusted VTL0 subpage updates.
pub open spec fn spec_vtl0_restrict_only(old_e: SpecEntry, new_e: SpecEntry) -> bool {
    new_e.hpa == old_e.hpa
        && (new_e.perm.read ==> old_e.perm.read)
        && (new_e.perm.write ==> old_e.perm.write)
        && (new_e.perm.exec ==> old_e.perm.exec)
        && (new_e.exec_perm.supervisor_exec ==> old_e.exec_perm.supervisor_exec)
        && (new_e.exec_perm.user_exec ==> old_e.exec_perm.user_exec)
}

/// Global W^X monotonicity: restricting a valid VTL0 entry or applying a validated VTL1
/// update preserves global W^X and VTL0/VTL1 private-frame disjointness inductively.
pub proof fn lemma_global_wx_monotonicity(
    owners: Map<nat, SpecOwner>,
    vtl0_npt: Map<nat, SpecEntry>,
    gpa: nat,
    new_entry: SpecEntry,
    caller_is_vtl1: bool,
)
    requires
        spec_vtl0_table_safe(owners, vtl0_npt),
        vtl0_npt.dom().contains(gpa),
        spec_entry_valid_vtl0(owners, new_entry),
        !caller_is_vtl1 ==> spec_vtl0_restrict_only(vtl0_npt[gpa], new_entry),
    ensures
        ({
            let next = vtl0_npt.insert(gpa, new_entry);
            spec_vtl0_table_safe(owners, next)
                && spec_private_frames_disjoint_from_vtl0(owners, next)
                && spec_global_wx_holds(next)
                && (!caller_is_vtl1 && !vtl0_npt[gpa].perm.exec ==> !next[gpa].perm.exec)
                && (!caller_is_vtl1 && !vtl0_npt[gpa].perm.write ==> !next[gpa].perm.write)
        }),
{
    let next = vtl0_npt.insert(gpa, new_entry);
    assert forall|g: nat| #[trigger] next.dom().contains(g) implies spec_entry_valid_vtl0(owners, next[g]) by {
        if g == gpa {
            assert(next[g] == new_entry);
        } else {
            assert(vtl0_npt.dom().contains(g));
            assert(next[g] == vtl0_npt[g]);
        }
    }
}

} // verus!
