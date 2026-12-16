use vstd::prelude::*;

verus! {

pub struct L0Slot {
    pub l1_gpa_start: nat,
    pub size: nat,
    pub hpa_start: nat,
}

#[derive(PartialEq, Eq, Structural)]
pub struct NptPermSpec {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

pub struct L0NptEntry {
    pub hpa: nat,
    pub perm: NptPermSpec,
}

pub struct ShadowNptEntry {
    pub l1_gpa: nat,
    pub l0_hpa: nat,
    pub perm: NptPermSpec,
}

pub open spec fn wx_safe(p: NptPermSpec) -> bool {
    !(p.writable && p.executable)
}

pub open spec fn perm_leq(a: NptPermSpec, b: NptPermSpec) -> bool {
    (a.readable ==> b.readable)
    && (a.writable ==> b.writable)
    && (a.executable ==> b.executable)
}

pub open spec fn perm_intersect(a: NptPermSpec, b: NptPermSpec) -> NptPermSpec {
    NptPermSpec {
        readable: a.readable && b.readable,
        writable: a.writable && b.writable,
        executable: a.executable && b.executable,
    }
}

pub open spec fn slot_valid(s: L0Slot) -> bool {
    s.size > 0
}

pub open spec fn slots_disjoint_l1_gpa(a: L0Slot, b: L0Slot) -> bool {
    a.l1_gpa_start + a.size <= b.l1_gpa_start || b.l1_gpa_start + b.size <= a.l1_gpa_start
}

pub open spec fn slots_disjoint_hpa(a: L0Slot, b: L0Slot) -> bool {
    a.hpa_start + a.size <= b.hpa_start || b.hpa_start + b.size <= a.hpa_start
}

pub open spec fn slots_well_formed(slots: Seq<L0Slot>) -> bool {
    (forall|i: int| 0 <= i < slots.len() ==> slot_valid(slots[i]))
    && (forall|i: int, j: int|
        0 <= i < slots.len() && 0 <= j < slots.len() && i != j ==>
            slots_disjoint_l1_gpa(slots[i], slots[j]) && slots_disjoint_hpa(slots[i], slots[j]))
}

pub open spec fn l1_gpa_in_slot(l1_gpa: nat, s: L0Slot) -> bool {
    s.l1_gpa_start <= l1_gpa && l1_gpa < s.l1_gpa_start + s.size
}

pub open spec fn hpa_in_slot(hpa: nat, s: L0Slot) -> bool {
    s.hpa_start <= hpa && hpa < s.hpa_start + s.size
}

pub open spec fn l0_entry_safe(slots: Seq<L0Slot>, l1_gpa: nat, e: L0NptEntry) -> bool {
    wx_safe(e.perm)
    && exists|i: int| 0 <= i < slots.len()
        && l1_gpa_in_slot(l1_gpa, slots[i])
        && hpa_in_slot(e.hpa, slots[i])
        && e.hpa == slots[i].hpa_start + (l1_gpa - slots[i].l1_gpa_start)
}

pub open spec fn l0_npt_invariant(slots: Seq<L0Slot>, l0_npt: Map<nat, L0NptEntry>) -> bool {
    forall|g1: nat| #[trigger] l0_npt.dom().contains(g1) ==> l0_entry_safe(slots, g1, l0_npt[g1])
}

pub open spec fn shadow_entry_safe(
    slots: Seq<L0Slot>,
    l0_npt: Map<nat, L0NptEntry>,
    e: ShadowNptEntry,
) -> bool {
    l0_npt.dom().contains(e.l1_gpa)
    && l0_entry_safe(slots, e.l1_gpa, l0_npt[e.l1_gpa])
    && e.l0_hpa == l0_npt[e.l1_gpa].hpa
    && wx_safe(e.perm)
    && perm_leq(e.perm, l0_npt[e.l1_gpa].perm)
}

pub open spec fn shadow_npt_invariant(
    slots: Seq<L0Slot>,
    l0_npt: Map<nat, L0NptEntry>,
    shadow: Map<nat, ShadowNptEntry>,
) -> bool {
    forall|g2: nat| #[trigger] shadow.dom().contains(g2) ==> shadow_entry_safe(slots, l0_npt, shadow[g2])
}

pub proof fn theorem_perm_intersection_preserves_wx(a: NptPermSpec, b: NptPermSpec)
    requires
        wx_safe(a) && wx_safe(b),
    ensures
        wx_safe(perm_intersect(a, b)),
        perm_leq(perm_intersect(a, b), a),
        perm_leq(perm_intersect(a, b), b),
{
}

pub proof fn lemma_shadow_map_preserves_safety(
    slots: Seq<L0Slot>,
    l0_npt: Map<nat, L0NptEntry>,
    shadow: Map<nat, ShadowNptEntry>,
    l2_gpa: nat,
    l1_gpa: nat,
    l2_perm: NptPermSpec,
)
    requires
        slots_well_formed(slots),
        l0_npt_invariant(slots, l0_npt),
        shadow_npt_invariant(slots, l0_npt, shadow),
        l0_npt.dom().contains(l1_gpa),
        wx_safe(l2_perm),
    ensures
        shadow_npt_invariant(
            slots,
            l0_npt,
            shadow.insert(
                l2_gpa,
                ShadowNptEntry {
                    l1_gpa,
                    l0_hpa: l0_npt[l1_gpa].hpa,
                    perm: perm_intersect(l0_npt[l1_gpa].perm, l2_perm),
                },
            ),
        ),
{
    let l0_e = l0_npt[l1_gpa];
    theorem_perm_intersection_preserves_wx(l0_e.perm, l2_perm);
    let eff = perm_intersect(l0_e.perm, l2_perm);
    let se = ShadowNptEntry {
        l1_gpa,
        l0_hpa: l0_e.hpa,
        perm: eff,
    };
    let next = shadow.insert(l2_gpa, se);
    assert(shadow_entry_safe(slots, l0_npt, se));
    assert forall|g2: nat| #[trigger] next.dom().contains(g2) implies shadow_entry_safe(slots, l0_npt, next[g2]) by {
        if g2 == l2_gpa {
            assert(next[g2] == se);
        } else {
            assert(shadow.dom().contains(g2));
            assert(next[g2] == shadow[g2]);
        }
    }
}

pub proof fn lemma_shadow_sync_after_l0_unmap(
    slots: Seq<L0Slot>,
    l0_next: Map<nat, L0NptEntry>,
    shadow_prev: Map<nat, ShadowNptEntry>,
    shadow_synced: Map<nat, ShadowNptEntry>,
)
    requires
        l0_npt_invariant(slots, l0_next),
        forall|g2: nat| #[trigger] shadow_synced.dom().contains(g2) ==>
            shadow_prev.dom().contains(g2)
            && l0_next.dom().contains(shadow_synced[g2].l1_gpa)
            && shadow_synced[g2].l0_hpa == l0_next[shadow_synced[g2].l1_gpa].hpa
            && wx_safe(shadow_synced[g2].perm)
            && perm_leq(shadow_synced[g2].perm, l0_next[shadow_synced[g2].l1_gpa].perm),
    ensures
        shadow_npt_invariant(slots, l0_next, shadow_synced),
{
    assert forall|g2: nat| #[trigger] shadow_synced.dom().contains(g2)
        implies shadow_entry_safe(slots, l0_next, shadow_synced[g2]) by
    {
        let g1 = shadow_synced[g2].l1_gpa;
        assert(l0_next.dom().contains(g1));
        assert(l0_entry_safe(slots, g1, l0_next[g1]));
    }
}

pub proof fn lemma_shadow_no_host_aliasing_for_disjoint_l1(
    slots: Seq<L0Slot>,
    l0_npt: Map<nat, L0NptEntry>,
    shadow: Map<nat, ShadowNptEntry>,
    l2_a: nat,
    l2_b: nat,
)
    requires
        slots_well_formed(slots),
        l0_npt_invariant(slots, l0_npt),
        shadow_npt_invariant(slots, l0_npt, shadow),
        shadow.dom().contains(l2_a),
        shadow.dom().contains(l2_b),
        shadow[l2_a].l1_gpa != shadow[l2_b].l1_gpa,
    ensures
        shadow[l2_a].l0_hpa != shadow[l2_b].l0_hpa,
{
    let g1_a = shadow[l2_a].l1_gpa;
    let g1_b = shadow[l2_b].l1_gpa;
    let ia = choose|i: int| 0 <= i < slots.len()
        && l1_gpa_in_slot(g1_a, slots[i])
        && hpa_in_slot(l0_npt[g1_a].hpa, slots[i])
        && l0_npt[g1_a].hpa == slots[i].hpa_start + (g1_a - slots[i].l1_gpa_start);
    let ib = choose|i: int| 0 <= i < slots.len()
        && l1_gpa_in_slot(g1_b, slots[i])
        && hpa_in_slot(l0_npt[g1_b].hpa, slots[i])
        && l0_npt[g1_b].hpa == slots[i].hpa_start + (g1_b - slots[i].l1_gpa_start);
    if ia != ib {
        assert(slots_disjoint_hpa(slots[ia], slots[ib]));
    }
}

pub proof fn theorem_nested_intercept_merge_dominance(m01: u32, m12: u32, forced_l0: u32)
    ensures
        ((m01 | m12 | forced_l0) & m01) == m01,
        ((m01 | m12 | forced_l0) & m12) == m12,
        ((m01 | m12 | forced_l0) & forced_l0) == forced_l0,
{
    assert(((m01 | m12 | forced_l0) & m01) == m01) by (bit_vector);
    assert(((m01 | m12 | forced_l0) & m12) == m12) by (bit_vector);
    assert(((m01 | m12 | forced_l0) & forced_l0) == forced_l0) by (bit_vector);
}

} // verus!
