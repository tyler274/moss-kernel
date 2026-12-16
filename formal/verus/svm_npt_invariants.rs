use vstd::prelude::*;

verus! {

pub struct GuestSlot {
    pub gpa_start: nat,
    pub size: nat,
    pub hpa_start: nat,
}

pub struct NptEntry {
    pub hpa: nat,
    pub writable: bool,
    pub executable: bool,
}

pub open spec fn slot_valid(s: GuestSlot) -> bool {
    s.size > 0
}

pub open spec fn slots_disjoint_gpa(a: GuestSlot, b: GuestSlot) -> bool {
    a.gpa_start + a.size <= b.gpa_start || b.gpa_start + b.size <= a.gpa_start
}

pub open spec fn slots_disjoint_hpa(a: GuestSlot, b: GuestSlot) -> bool {
    a.hpa_start + a.size <= b.hpa_start || b.hpa_start + b.size <= a.hpa_start
}

pub open spec fn slots_well_formed(slots: Seq<GuestSlot>) -> bool {
    (forall|i: int| 0 <= i < slots.len() ==> slot_valid(slots[i]))
    && (forall|i: int, j: int|
        0 <= i < slots.len() && 0 <= j < slots.len() && i != j ==>
            slots_disjoint_gpa(slots[i], slots[j]) && slots_disjoint_hpa(slots[i], slots[j]))
}

pub open spec fn hpa_in_slot(hpa: nat, s: GuestSlot) -> bool {
    s.hpa_start <= hpa && hpa < s.hpa_start + s.size
}

pub open spec fn gpa_in_slot(gpa: nat, s: GuestSlot) -> bool {
    s.gpa_start <= gpa && gpa < s.gpa_start + s.size
}

pub open spec fn npt_entry_safe(slots: Seq<GuestSlot>, gpa: nat, e: NptEntry) -> bool {
    !(e.writable && e.executable)
    && exists|i: int| 0 <= i < slots.len()
        && gpa_in_slot(gpa, slots[i])
        && hpa_in_slot(e.hpa, slots[i])
        && e.hpa == slots[i].hpa_start + (gpa - slots[i].gpa_start)
}

pub open spec fn npt_map_invariant(slots: Seq<GuestSlot>, npt: Map<nat, NptEntry>) -> bool {
    forall|gpa: nat| #[trigger] npt.dom().contains(gpa) ==> npt_entry_safe(slots, gpa, npt[gpa])
}

pub proof fn lemma_npt_map_preserves_containment_and_wx(
    slots: Seq<GuestSlot>,
    npt: Map<nat, NptEntry>,
    slot_idx: int,
    gpa: nat,
    writable: bool,
    executable: bool,
)
    requires
        slots_well_formed(slots),
        npt_map_invariant(slots, npt),
        0 <= slot_idx < slots.len(),
        gpa_in_slot(gpa, slots[slot_idx]),
        !(writable && executable),
    ensures
        npt_map_invariant(
            slots,
            npt.insert(
                gpa,
                NptEntry {
                    hpa: slots[slot_idx].hpa_start + ((gpa - slots[slot_idx].gpa_start) as nat),
                    writable,
                    executable,
                },
            ),
        ),
{
    let hpa = slots[slot_idx].hpa_start + ((gpa - slots[slot_idx].gpa_start) as nat);
    let entry = NptEntry { hpa, writable, executable };
    let next = npt.insert(gpa, entry);
    assert(npt_entry_safe(slots, gpa, entry));
    assert forall|g: nat| #[trigger] next.dom().contains(g) implies npt_entry_safe(slots, g, next[g]) by {
        if g == gpa {
            assert(next[g] == entry);
        } else {
            assert(npt.dom().contains(g));
            assert(next[g] == npt[g]);
        }
    }
}

pub proof fn lemma_npt_zero_host_aliasing_across_slots(
    slots: Seq<GuestSlot>,
    npt: Map<nat, NptEntry>,
    gpa_a: nat,
    gpa_b: nat,
)
    requires
        slots_well_formed(slots),
        npt_map_invariant(slots, npt),
        npt.dom().contains(gpa_a),
        npt.dom().contains(gpa_b),
        gpa_a != gpa_b,
    ensures
        npt[gpa_a].hpa != npt[gpa_b].hpa,
{
    let ia = choose|i: int| 0 <= i < slots.len()
        && gpa_in_slot(gpa_a, slots[i])
        && hpa_in_slot(npt[gpa_a].hpa, slots[i])
        && npt[gpa_a].hpa == slots[i].hpa_start + (gpa_a - slots[i].gpa_start);
    let ib = choose|i: int| 0 <= i < slots.len()
        && gpa_in_slot(gpa_b, slots[i])
        && hpa_in_slot(npt[gpa_b].hpa, slots[i])
        && npt[gpa_b].hpa == slots[i].hpa_start + (gpa_b - slots[i].gpa_start);
    if ia != ib {
        assert(slots_disjoint_hpa(slots[ia], slots[ib]));
    }
}

} // verus!
