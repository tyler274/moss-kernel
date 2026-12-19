use vstd::prelude::*;

verus! {

/// Page size constant matching `libkernel_core::PAGE_SIZE` (4 KiB).
pub open spec fn page_size() -> nat {
    4096
}

/// Abstract model of a single live reservation in `RandomizedKvaArena`.
///
/// Every reservation spans three contiguous, page-aligned regions:
/// `[lead_start, usable_start)` (leading guard),
/// `[usable_start, usable_end)` (mapped usable memory), and
/// `[usable_end, trail_end)` (trailing guard).
pub struct KvaRes {
    pub lead_start: nat,
    pub usable_start: nat,
    pub usable_end: nat,
    pub trail_end: nat,
    pub align: nat,
}

/// Abstract state of `RandomizedKvaArena`.
pub struct KvaArenaModel {
    pub arena_start: nat,
    pub arena_end: nat,
    pub entries: Seq<KvaRes>,
}

/// Layout invariant for a single reservation, including non-zero leading and
/// trailing guard pages, page alignment, and bounded `usize` arithmetic.
pub open spec fn res_valid(r: KvaRes, max_addr: nat) -> bool {
    r.lead_start < r.usable_start
        && r.usable_start < r.usable_end
        && r.usable_end < r.trail_end
        && r.trail_end <= max_addr
        && (r.usable_start - r.lead_start) >= page_size()
        && (r.usable_end - r.usable_start) >= page_size()
        && (r.trail_end - r.usable_end) >= page_size()
        && r.lead_start % page_size() == 0
        && r.usable_start % page_size() == 0
        && r.usable_end % page_size() == 0
        && r.trail_end % page_size() == 0
        && r.align >= page_size()
        && r.usable_start % r.align == 0
}

/// Two intervals `[a_lo, a_hi)` and `[b_lo, b_hi)` are disjoint.
pub open spec fn intervals_disjoint(a_lo: nat, a_hi: nat, b_lo: nat, b_hi: nat) -> bool {
    a_hi <= b_lo || b_hi <= a_lo
}

/// Total-span disjointness: neither usable nor guard pages overlap between
/// `a` and `b`.
pub open spec fn res_total_disjoint(a: KvaRes, b: KvaRes) -> bool {
    intervals_disjoint(a.lead_start, a.trail_end, b.lead_start, b.trail_end)
}

/// Strictly ordered non-overlapping invariant on the sorted reservation list.
pub open spec fn entries_sorted_disjoint(entries: Seq<KvaRes>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < entries.len() ==>
            (#[trigger] entries[i]).trail_end <= (#[trigger] entries[j]).lead_start
}

/// Full arena invariant: valid arena window, every entry fits inside
/// `[arena_start, arena_end)` with mandatory non-zero guards, and all entries
/// are strictly sorted and pairwise disjoint on their total spans.
pub open spec fn arena_invariant(m: KvaArenaModel, max_addr: nat) -> bool {
    m.arena_start > 0
        && m.arena_start < m.arena_end
        && m.arena_end <= max_addr
        && m.arena_start % page_size() == 0
        && m.arena_end % page_size() == 0
        && (forall|i: int| 0 <= i < m.entries.len() ==>
            res_valid(#[trigger] m.entries[i], max_addr)
                && m.arena_start <= m.entries[i].lead_start
                && m.entries[i].trail_end <= m.arena_end)
        && entries_sorted_disjoint(m.entries)
}

/// Proves that checked slot placement math inside a free gap `[gap_start, gap_end)`
/// produces an overflow-free reservation with mandatory non-zero leading and
/// trailing guard pages and exact alignment.
pub proof fn lemma_slot_layout_sound(
    gap_start: nat,
    gap_end: nat,
    lead_bytes: nat,
    usable_bytes: nat,
    trail_bytes: nat,
    align: nat,
    slot_idx: nat,
    max_addr: nat,
)
    requires
        gap_start < gap_end,
        gap_end <= max_addr,
        gap_start % page_size() == 0,
        gap_end % page_size() == 0,
        lead_bytes >= page_size(),
        usable_bytes >= page_size(),
        trail_bytes >= page_size(),
        lead_bytes % page_size() == 0,
        usable_bytes % page_size() == 0,
        trail_bytes % page_size() == 0,
        align >= page_size(),
        align % page_size() == 0,
        gap_start + lead_bytes <= max_addr,
        ({
            let min_usable = gap_start + lead_bytes;
            let rem = min_usable % align;
            let pad: nat = if rem == 0 { 0 } else { (align - rem) as nat };
            let first_usable = min_usable + pad;
            let first_end = first_usable + usable_bytes + trail_bytes;
            first_end <= gap_end && slot_idx * align <= gap_end - first_end
        }),
    ensures
        ({
            let min_usable = gap_start + lead_bytes;
            let rem = min_usable % align;
            let pad: nat = if rem == 0 { 0 } else { (align - rem) as nat };
            let first_usable = min_usable + pad;
            let usable_start = first_usable + slot_idx * align;
            let r = KvaRes {
                lead_start: (usable_start - lead_bytes) as nat,
                usable_start,
                usable_end: usable_start + usable_bytes,
                trail_end: usable_start + usable_bytes + trail_bytes,
                align,
            };
            res_valid(r, max_addr)
                && gap_start <= r.lead_start
                && r.trail_end <= gap_end
                && r.usable_start - r.lead_start == lead_bytes
                && r.usable_end - r.usable_start == usable_bytes
                && r.trail_end - r.usable_end == trail_bytes
        }),
{
    let min_usable = gap_start + lead_bytes;
    let rem = min_usable % align;
    let pad: nat = if rem == 0 { 0 } else { (align - rem) as nat };
    let first_usable = min_usable + pad;
    let usable_start = first_usable + slot_idx * align;

    let q_min = min_usable / align;
    assert(min_usable == q_min * align + rem) by (nonlinear_arith)
        requires
            align > 0,
            q_min == min_usable / align,
            rem == min_usable % align;

    let q_first: nat = if rem == 0 { q_min } else { q_min + 1 };
    assert(first_usable == q_first * align) by (nonlinear_arith)
        requires
            align > 0,
            rem == min_usable % align,
            rem < align,
            min_usable == q_min * align + rem,
            pad == (if rem == 0 { 0 } else { (align - rem) as nat }),
            first_usable == min_usable + pad,
            q_first == (if rem == 0 { q_min } else { q_min + 1 });

    let q_usable = q_first + slot_idx;
    assert(usable_start == q_usable * align) by (nonlinear_arith)
        requires
            first_usable == q_first * align,
            usable_start == first_usable + slot_idx * align,
            q_usable == q_first + slot_idx;

    assert(usable_start % align == 0) by {
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_usable as int, align as int);
    };

    let q_align = align / page_size();
    assert(align == q_align * page_size()) by (nonlinear_arith)
        requires
            page_size() > 0,
            q_align == align / page_size(),
            align % page_size() == 0;

    let q_us_pg = q_usable * q_align;
    assert(usable_start == q_us_pg * page_size()) by (nonlinear_arith)
        requires
            usable_start == q_usable * align,
            align == q_align * page_size(),
            q_us_pg == q_usable * q_align;

    assert(usable_start % page_size() == 0) by {
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_us_pg as int, page_size() as int);
    };

    let q_lead = lead_bytes / page_size();
    assert(lead_bytes == q_lead * page_size()) by (nonlinear_arith)
        requires
            page_size() > 0,
            q_lead == lead_bytes / page_size(),
            lead_bytes % page_size() == 0;

    assert(usable_start >= lead_bytes);
    assert(q_us_pg >= q_lead) by (nonlinear_arith)
        requires
            page_size() > 0,
            usable_start == q_us_pg * page_size(),
            lead_bytes == q_lead * page_size(),
            usable_start >= lead_bytes;

    let q_lead_start: nat = (q_us_pg - q_lead) as nat;
    assert((usable_start - lead_bytes) as nat == q_lead_start * page_size()) by (nonlinear_arith)
        requires
            usable_start == q_us_pg * page_size(),
            lead_bytes == q_lead * page_size(),
            q_us_pg >= q_lead,
            q_lead_start == (q_us_pg - q_lead) as nat;

    assert(((usable_start - lead_bytes) as nat) % page_size() == 0) by {
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_lead_start as int, page_size() as int);
    };

    let q_use = usable_bytes / page_size();
    assert(usable_bytes == q_use * page_size()) by (nonlinear_arith)
        requires
            page_size() > 0,
            q_use == usable_bytes / page_size(),
            usable_bytes % page_size() == 0;

    let q_uend = q_us_pg + q_use;
    assert(usable_start + usable_bytes == q_uend * page_size()) by (nonlinear_arith)
        requires
            usable_start == q_us_pg * page_size(),
            usable_bytes == q_use * page_size(),
            q_uend == q_us_pg + q_use;

    assert((usable_start + usable_bytes) % page_size() == 0) by {
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_uend as int, page_size() as int);
    };

    let q_trail = trail_bytes / page_size();
    assert(trail_bytes == q_trail * page_size()) by (nonlinear_arith)
        requires
            page_size() > 0,
            q_trail == trail_bytes / page_size(),
            trail_bytes % page_size() == 0;

    let q_tend = q_uend + q_trail;
    assert(usable_start + usable_bytes + trail_bytes == q_tend * page_size()) by (nonlinear_arith)
        requires
            usable_start + usable_bytes == q_uend * page_size(),
            trail_bytes == q_trail * page_size(),
            q_tend == q_uend + q_trail;

    assert((usable_start + usable_bytes + trail_bytes) % page_size() == 0) by {
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_tend as int, page_size() as int);
    };
}

/// Proves that `arena_invariant` implies pairwise total-span disjointness,
/// usable-region disjointness, and full guard isolation (no byte of any usable
/// region falls inside any reservation's leading or trailing guard page).
pub proof fn lemma_guard_isolation_and_disjointness(m: KvaArenaModel, max_addr: nat, i: int, j: int)
    requires
        arena_invariant(m, max_addr),
        0 <= i < m.entries.len(),
        0 <= j < m.entries.len(),
        i != j,
    ensures
        res_total_disjoint(m.entries[i], m.entries[j]),
        intervals_disjoint(
            m.entries[i].usable_start,
            m.entries[i].usable_end,
            m.entries[j].usable_start,
            m.entries[j].usable_end,
        ),
        // Usable region `i` does not intersect leading or trailing guard of `j`.
        intervals_disjoint(
            m.entries[i].usable_start,
            m.entries[i].usable_end,
            m.entries[j].lead_start,
            m.entries[j].usable_start,
        ),
        intervals_disjoint(
            m.entries[i].usable_start,
            m.entries[i].usable_end,
            m.entries[j].usable_end,
            m.entries[j].trail_end,
        ),
        // Distinct non-shared guard pages enforce at least 2*page_size() separation.
        m.entries[i].usable_end + 2 * page_size() <= m.entries[j].usable_start
            || m.entries[j].usable_end + 2 * page_size() <= m.entries[i].usable_start,
{
    let a = m.entries[i];
    let b = m.entries[j];
    if i < j {
        assert(a.trail_end <= b.lead_start);
        assert(a.trail_end - a.usable_end >= page_size());
        assert(b.usable_start - b.lead_start >= page_size());
    } else {
        assert(b.trail_end <= a.lead_start);
        assert(b.trail_end - b.usable_end >= page_size());
        assert(a.usable_start - a.lead_start >= page_size());
    }
}

proof fn lemma_insert_index_valid(
    entries: Seq<KvaRes>,
    pos: int,
    r: KvaRes,
    arena_start: nat,
    arena_end: nat,
    max_addr: nat,
    i: int,
)
    requires
        0 <= pos <= entries.len(),
        res_valid(r, max_addr),
        arena_start <= r.lead_start,
        r.trail_end <= arena_end,
        forall|k: int| 0 <= k < entries.len() ==>
            res_valid(#[trigger] entries[k], max_addr)
                && arena_start <= entries[k].lead_start
                && entries[k].trail_end <= arena_end,
        0 <= i < entries.insert(pos, r).len(),
    ensures
        res_valid(entries.insert(pos, r)[i], max_addr)
            && arena_start <= entries.insert(pos, r)[i].lead_start
            && entries.insert(pos, r)[i].trail_end <= arena_end,
{
    let next = entries.insert(pos, r);
    if i < pos {
        assert(next[i] == entries[i]);
    } else if i == pos {
        assert(next[i] == r);
    } else {
        assert(next[i] == entries[i - 1]);
    }
}

proof fn lemma_insert_pair_ordered(
    entries: Seq<KvaRes>,
    pos: int,
    r: KvaRes,
    max_addr: nat,
    i: int,
    j: int,
)
    requires
        0 <= pos <= entries.len(),
        res_valid(r, max_addr),
        forall|k: int| 0 <= k < entries.len() ==> res_valid(#[trigger] entries[k], max_addr),
        entries_sorted_disjoint(entries),
        pos > 0 ==> entries[pos - 1].trail_end <= r.lead_start,
        pos < entries.len() ==> r.trail_end <= entries[pos].lead_start,
        0 <= i < j < entries.insert(pos, r).len(),
    ensures
        entries.insert(pos, r)[i].trail_end <= entries.insert(pos, r)[j].lead_start,
{
    let next = entries.insert(pos, r);
    if j < pos {
        assert(next[i] == entries[i]);
        assert(next[j] == entries[j]);
    } else if j == pos {
        assert(next[i] == entries[i]);
        assert(next[j] == r);
        if i == pos - 1 {
            assert(entries[i].trail_end <= r.lead_start);
        } else {
            let p = pos - 1;
            assert(entries[i].trail_end <= entries[p].lead_start);
            assert(entries[p].lead_start < entries[p].trail_end);
        }
    } else if i == pos {
        assert(next[i] == r);
        assert(next[j] == entries[j - 1]);
        if j - 1 == pos {
            assert(r.trail_end <= entries[pos].lead_start);
        } else {
            let q = j - 1;
            assert(entries[pos].trail_end <= entries[q].lead_start);
            assert(entries[pos].lead_start < entries[pos].trail_end);
        }
    } else if i < pos {
        assert(next[i] == entries[i]);
        assert(next[j] == entries[j - 1]);
    } else {
        assert(next[i] == entries[i - 1]);
        assert(next[j] == entries[j - 1]);
    }
}

/// Proves that inserting a valid reservation into the gap at index `pos`
/// preserves sortedness, bounds, mandatory guards, and total-span disjointness.
pub proof fn lemma_insert_preserves_arena_invariant(
    m: KvaArenaModel,
    pos: int,
    r: KvaRes,
    max_addr: nat,
)
    requires
        arena_invariant(m, max_addr),
        0 <= pos <= m.entries.len(),
        res_valid(r, max_addr),
        m.arena_start <= r.lead_start,
        r.trail_end <= m.arena_end,
        pos > 0 ==> m.entries[pos - 1].trail_end <= r.lead_start,
        pos < m.entries.len() ==> r.trail_end <= m.entries[pos].lead_start,
    ensures
        arena_invariant(
            KvaArenaModel {
                arena_start: m.arena_start,
                arena_end: m.arena_end,
                entries: m.entries.insert(pos, r),
            },
            max_addr,
        ),
{
    let next = m.entries.insert(pos, r);

    assert forall|i: int| 0 <= i < next.len() implies
        res_valid(#[trigger] next[i], max_addr)
            && m.arena_start <= next[i].lead_start
            && next[i].trail_end <= m.arena_end
    by {
        lemma_insert_index_valid(m.entries, pos, r, m.arena_start, m.arena_end, max_addr, i);
    }

    assert forall|i: int, j: int|
        0 <= i < j < next.len()
    implies (#[trigger] next[i]).trail_end <= (#[trigger] next[j]).lead_start
    by {
        lemma_insert_pair_ordered(m.entries, pos, r, max_addr, i, j);
    }
}

/// Proves that removing a reservation at `idx` (free) preserves sortedness,
/// bounds, mandatory guards, and total-span disjointness for all remaining
/// reservations.
pub proof fn lemma_free_preserves_arena_invariant(
    m: KvaArenaModel,
    idx: int,
    max_addr: nat,
)
    requires
        arena_invariant(m, max_addr),
        0 <= idx < m.entries.len(),
    ensures
        arena_invariant(
            KvaArenaModel {
                arena_start: m.arena_start,
                arena_end: m.arena_end,
                entries: m.entries.remove(idx),
            },
            max_addr,
        ),
{
    let next = m.entries.remove(idx);

    assert forall|i: int| 0 <= i < next.len() implies
        res_valid(#[trigger] next[i], max_addr)
            && m.arena_start <= next[i].lead_start
            && next[i].trail_end <= m.arena_end
    by {
        if i < idx {
            assert(next[i] == m.entries[i]);
        } else {
            assert(next[i] == m.entries[i + 1]);
        }
    }

    assert forall|i: int, j: int|
        0 <= i < j < next.len()
    implies (#[trigger] next[i]).trail_end <= (#[trigger] next[j]).lead_start
    by {
        let oi = if i < idx { i } else { i + 1 };
        let oj = if j < idx { j } else { j + 1 };
        assert(0 <= oi < oj < m.entries.len());
        assert(next[i] == m.entries[oi]);
        assert(next[j] == m.entries[oj]);
        assert(m.entries[oi].trail_end <= m.entries[oj].lead_start);
    }
}

/// Proves that the `usable_start` values of a valid arena are strictly
/// increasing, so binary search on `usable_base` uniquely identifies a live
/// reservation (and rejects unknown, interior, guard, or already-freed addresses).
pub proof fn lemma_usable_bases_strictly_increasing(m: KvaArenaModel, max_addr: nat, i: int, j: int)
    requires
        arena_invariant(m, max_addr),
        0 <= i < j < m.entries.len(),
    ensures
        m.entries[i].usable_start < m.entries[j].usable_start,
{
    assert(m.entries[i].usable_start < m.entries[i].trail_end);
    assert(m.entries[i].trail_end <= m.entries[j].lead_start);
    assert(m.entries[j].lead_start < m.entries[j].usable_start);
}

} // verus!
