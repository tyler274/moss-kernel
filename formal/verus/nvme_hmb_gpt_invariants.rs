use vstd::arithmetic::div_mod::{lemma_mod_adds, lemma_mod_multiples_basic};
use vstd::prelude::*;

verus! {

/// Pure specification of NVMe Host Memory Buffer (HMB) page negotiation.
pub open spec fn hmb_negotiate_pages(
    hmpre: nat,
    hmmin: nat,
    budget_bytes: nat,
    page_size: nat,
) -> Option<nat> {
    if page_size == 0 {
        None
    } else if hmpre == 0 {
        Some(0)
    } else if hmmin > hmpre {
        None
    } else {
        let budget_pages = budget_bytes / page_size;
        if budget_pages == 0 || budget_pages < hmmin {
            None
        } else if hmpre <= budget_pages {
            Some(hmpre)
        } else {
            Some(budget_pages)
        }
    }
}

/// Pure specification of a single HMB descriptor entry `(badd, bsize_pages)`.
pub open spec fn hmb_descriptor_valid(badd: nat, bsize_pages: nat, page_size: nat) -> bool {
    page_size > 0
        && bsize_pages > 0
        && badd % page_size == 0
        && badd + bsize_pages * page_size <= 0x1_0000_0000_0000_0000nat
}

/// Zero-HMB controllers always negotiate a disabled (0-page) plan.
pub proof fn lemma_hmb_zero_hmpre_disabled(hmmin: nat, budget_bytes: nat, page_size: nat)
    requires
        page_size > 0,
    ensures
        hmb_negotiate_pages(0, hmmin, budget_bytes, page_size) == Some(0nat),
{
}

/// Any enabled HMB allocation is clamped to `[hmmin, hmpre]`, fits inside
/// `budget_bytes`, and is an exact multiple of `page_size`.
pub proof fn lemma_hmb_negotiate_clamped_and_aligned(
    hmpre: nat,
    hmmin: nat,
    budget_bytes: nat,
    page_size: nat,
    pages: nat,
)
    requires
        page_size > 0,
        hmpre > 0,
        hmb_negotiate_pages(hmpre, hmmin, budget_bytes, page_size) == Some(pages),
    ensures
        hmmin <= pages,
        pages <= hmpre,
        pages * page_size <= budget_bytes,
        (pages * page_size) % page_size == 0,
{
    let budget_pages = budget_bytes / page_size;
    assert(pages <= budget_pages);
    assert(budget_pages * page_size <= budget_bytes) by (nonlinear_arith)
        requires
            page_size > 0,
            budget_pages == budget_bytes / page_size;
    assert(pages * page_size <= budget_pages * page_size) by (nonlinear_arith)
        requires
            pages <= budget_pages,
            page_size > 0;
    lemma_mod_multiples_basic(pages as int, page_size as int);
}

/// Undersized or zero budgets are rejected whenever `hmpre > 0`.
pub proof fn lemma_hmb_rejects_undersized_budget(
    hmpre: nat,
    hmmin: nat,
    budget_bytes: nat,
    page_size: nat,
)
    requires
        page_size > 0,
        hmpre > 0,
        budget_bytes / page_size == 0 || budget_bytes / page_size < hmmin,
    ensures
        hmb_negotiate_pages(hmpre, hmmin, budget_bytes, page_size).is_none(),
{
}

/// Descriptor list physical address encoding (`addr & !0xF`) preserves exact
/// 16-byte-aligned addresses and always yields a 16-byte-aligned value.
pub proof fn lemma_hmb_desc_list_alignment(addr: u64)
    requires
        addr % 16 == 0,
    ensures
        (addr & !0xFu64) == addr,
        (addr & !0xFu64) % 16 == 0,
{
    assert((addr & !0xFu64) == addr) by (bit_vector)
        requires
            addr % 16 == 0;
}

/// Each valid HMB descriptor segment is non-empty, page-aligned, and free of
/// 64-bit end-address wraparound.
pub proof fn lemma_hmb_descriptor_bounds(badd: nat, bsize_pages: nat, page_size: nat)
    requires
        hmb_descriptor_valid(badd, bsize_pages, page_size),
    ensures
        badd < badd + bsize_pages * page_size,
        badd + bsize_pages * page_size <= 0x1_0000_0000_0000_0000nat,
        (badd + bsize_pages * page_size) % page_size == 0,
{
    assert(bsize_pages * page_size > 0) by (nonlinear_arith)
        requires
            bsize_pages > 0,
            page_size > 0;
    lemma_mod_multiples_basic(bsize_pages as int, page_size as int);
    lemma_mod_adds(badd as int, (bsize_pages * page_size) as int, page_size as int);
}

/// Inclusive LBA extent `[first_lba, last_lba]` for a GPT partition.
pub struct GptExtent {
    pub first_lba: nat,
    pub last_lba: nat,
}

/// Containment and non-emptiness of a single GPT partition extent.
pub open spec fn extent_valid(e: GptExtent, first_usable: nat, last_usable: nat) -> bool {
    first_usable <= e.first_lba && e.first_lba <= e.last_lba && e.last_lba <= last_usable
}

/// Strict disjointness for inclusive LBA extents.
pub open spec fn extents_disjoint(a: GptExtent, b: GptExtent) -> bool {
    a.last_lba < b.first_lba || b.last_lba < a.first_lba
}

/// Validity of an entire GPT partition table: every extent is contained in
/// `[first_usable, last_usable]` and all distinct pairs are disjoint.
pub open spec fn table_valid(
    parts: Seq<GptExtent>,
    first_usable: nat,
    last_usable: nat,
) -> bool {
    &&& forall|i: int| 0 <= i < parts.len() ==> extent_valid(#[trigger] parts[i], first_usable, last_usable)
    &&& forall|i: int, j: int|
        0 <= i < parts.len() && 0 <= j < parts.len() && i != j ==> extents_disjoint(
            #[trigger] parts[i],
            #[trigger] parts[j],
        )
}

/// An empty partition table is always valid.
pub proof fn lemma_empty_table_valid(first_usable: nat, last_usable: nat)
    ensures
        table_valid(Seq::empty(), first_usable, last_usable),
{
}

/// Appending a valid extent disjoint from all existing extents preserves
/// `table_valid`.
pub proof fn lemma_insert_disjoint_preserves_table_valid(
    parts: Seq<GptExtent>,
    new_ext: GptExtent,
    first_usable: nat,
    last_usable: nat,
)
    requires
        table_valid(parts, first_usable, last_usable),
        extent_valid(new_ext, first_usable, last_usable),
        forall|i: int| 0 <= i < parts.len() ==> extents_disjoint(#[trigger] parts[i], new_ext),
    ensures
        table_valid(parts.push(new_ext), first_usable, last_usable),
{
    let next = parts.push(new_ext);
    assert forall|i: int| 0 <= i < next.len() implies extent_valid(
        #[trigger] next[i],
        first_usable,
        last_usable,
    ) by {
        if i < parts.len() {
            assert(next[i] == parts[i]);
        } else {
            assert(next[i] == new_ext);
        }
    }
    assert forall|i: int, j: int|
        0 <= i < next.len() && 0 <= j < next.len() && i != j implies extents_disjoint(
        next[i],
        next[j],
    ) by {
        if i < parts.len() && j < parts.len() {
            assert(next[i] == parts[i] && next[j] == parts[j]);
        } else if i < parts.len() {
            assert(next[i] == parts[i] && next[j] == new_ext);
        } else {
            assert(next[i] == new_ext && next[j] == parts[j]);
            assert(extents_disjoint(parts[j], new_ext));
        }
    }
}

/// Any relative slice `(rel_lba, count)` within partition `i` maps strictly
/// inside both partition `i` and `[first_usable, last_usable]`.
pub proof fn lemma_partition_slice_in_usable_bounds(
    parts: Seq<GptExtent>,
    first_usable: nat,
    last_usable: nat,
    idx: int,
    rel_lba: nat,
    count: nat,
)
    requires
        table_valid(parts, first_usable, last_usable),
        0 <= idx < parts.len(),
        count > 0,
        rel_lba + count <= parts[idx].last_lba - parts[idx].first_lba + 1,
    ensures
        parts[idx].first_lba <= parts[idx].first_lba + rel_lba,
        parts[idx].first_lba + rel_lba + count - 1 <= parts[idx].last_lba,
        first_usable <= parts[idx].first_lba + rel_lba,
        parts[idx].first_lba + rel_lba + count - 1 <= last_usable,
{
}

/// Distinct partitions in a valid GPT table can never produce aliasing LBAs.
pub proof fn lemma_partition_slices_never_overlap(
    parts: Seq<GptExtent>,
    first_usable: nat,
    last_usable: nat,
    i: int,
    j: int,
    lba_i: nat,
    lba_j: nat,
)
    requires
        table_valid(parts, first_usable, last_usable),
        0 <= i < parts.len(),
        0 <= j < parts.len(),
        i != j,
        parts[i].first_lba <= lba_i <= parts[i].last_lba,
        parts[j].first_lba <= lba_j <= parts[j].last_lba,
    ensures
        lba_i != lba_j,
{
    assert(extents_disjoint(parts[i], parts[j]));
}

/// Any two extents sharing a witness LBA violate disjointness.
pub proof fn lemma_overlap_rejected(a: GptExtent, b: GptExtent, shared_lba: nat)
    requires
        a.first_lba <= shared_lba <= a.last_lba,
        b.first_lba <= shared_lba <= b.last_lba,
    ensures
        !extents_disjoint(a, b),
{
}

/// Concrete Cyrene `nvme2n1` layout check (32 GiB ESP + ZFS `rpool` partition).
pub proof fn lemma_cyrene_nvme2n1_layout_valid() {
    let first_usable: nat = 34;
    let last_usable: nat = 7_814_037_134;
    let esp = GptExtent {
        first_lba: 2_048,
        last_lba: 67_110_911,
    };
    let rpool = GptExtent {
        first_lba: 67_110_912,
        last_lba: 7_814_037_134,
    };
    let t0 = Seq::<GptExtent>::empty();
    let t1 = t0.push(esp);
    lemma_empty_table_valid(first_usable, last_usable);
    lemma_insert_disjoint_preserves_table_valid(t0, esp, first_usable, last_usable);
    lemma_insert_disjoint_preserves_table_valid(t1, rpool, first_usable, last_usable);
    assert(table_valid(t1.push(rpool), first_usable, last_usable));
}

} // verus!
