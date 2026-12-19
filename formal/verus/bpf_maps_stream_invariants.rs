use vstd::prelude::*;

verus! {

/// Maximum virtual size of a sparse file-backed `BPF_MAP_TYPE_ARENA` (4 GiB).
pub spec const SPEC_ARENA_MAX_BYTES: nat = 4 * 1024 * 1024 * 1024;
/// Arena backing page size (4 KiB).
pub spec const SPEC_ARENA_PAGE_BYTES: nat = 4096;

/// Partition quota accounting state mirroring `RT-M3` `ArenaQuota` / `BpfQuota`.
pub struct SpecQuota {
    pub live: nat,
    pub limit: nat,
}

/// Pair of independent partitions used to prove strict quota isolation.
pub struct SpecQuotaPair {
    pub a: SpecQuota,
    pub b: SpecQuota,
}

pub open spec fn spec_quota_wf(q: SpecQuota) -> bool {
    q.live <= q.limit
}

pub open spec fn spec_charge_a(pair: SpecQuotaPair, bytes: nat) -> (SpecQuotaPair, bool) {
    if pair.a.live + bytes <= pair.a.limit {
        (SpecQuotaPair { a: SpecQuota { live: pair.a.live + bytes, limit: pair.a.limit }, b: pair.b }, true)
    } else {
        (pair, false)
    }
}

pub open spec fn spec_release_a(pair: SpecQuotaPair, bytes: nat) -> SpecQuotaPair {
    let next_live = if bytes <= pair.a.live { (pair.a.live - bytes) as nat } else { 0 };
    SpecQuotaPair {
        a: SpecQuota { live: next_live, limit: pair.a.limit },
        b: pair.b,
    }
}

/// Prove charging partition A preserves quota bounds and never modifies partition B.
pub proof fn lemma_quota_charge_isolation(pair: SpecQuotaPair, bytes: nat)
    requires
        spec_quota_wf(pair.a),
        spec_quota_wf(pair.b),
    ensures
        ({
            let (next, ok) = spec_charge_a(pair, bytes);
            &&& spec_quota_wf(next.a)
            &&& spec_quota_wf(next.b)
            &&& next.b == pair.b
            &&& (ok ==> next.a.live == pair.a.live + bytes)
            &&& (!ok ==> next.a == pair.a)
        }),
{
}

/// Prove releasing partition A preserves quota bounds, refunds accurately, and isolates B.
pub proof fn lemma_quota_release_isolation(pair: SpecQuotaPair, bytes: nat)
    requires
        spec_quota_wf(pair.a),
        spec_quota_wf(pair.b),
    ensures
        ({
            let next = spec_release_a(pair, bytes);
            &&& spec_quota_wf(next.a)
            &&& spec_quota_wf(next.b)
            &&& next.b == pair.b
            &&& next.a.live <= pair.a.live
            &&& (bytes <= pair.a.live ==> next.a.live + bytes == pair.a.live)
        }),
{
}

/// Prove charge-then-release round-trip restores partition A's exact live byte count.
pub proof fn lemma_quota_charge_release_roundtrip(pair: SpecQuotaPair, bytes: nat)
    requires
        spec_quota_wf(pair.a),
        spec_quota_wf(pair.b),
        pair.a.live + bytes <= pair.a.limit,
    ensures
        ({
            let (charged, ok) = spec_charge_a(pair, bytes);
            let restored = spec_release_a(charged, bytes);
            ok && restored == pair
        }),
{
}

/// Sparse file-backed `BPF_MAP_TYPE_ARENA` state.
pub struct SpecArena {
    pub virtual_bytes: nat,
    pub max_phys_pages: nat,
    pub faulted_pages: nat,
    pub quota_limit: nat,
}

pub open spec fn spec_arena_wf(a: SpecArena) -> bool {
    &&& a.virtual_bytes <= SPEC_ARENA_MAX_BYTES
    &&& a.faulted_pages <= a.max_phys_pages
    &&& a.max_phys_pages * SPEC_ARENA_PAGE_BYTES <= a.virtual_bytes
    &&& a.faulted_pages * SPEC_ARENA_PAGE_BYTES <= a.quota_limit
}

pub open spec fn spec_arena_fault(a: SpecArena, new_pages: nat) -> (SpecArena, bool) {
    let next_pages = a.faulted_pages + new_pages;
    if next_pages <= a.max_phys_pages && next_pages * SPEC_ARENA_PAGE_BYTES <= a.quota_limit {
        (SpecArena { faulted_pages: next_pages, ..a }, true)
    } else {
        (a, false)
    }
}

pub open spec fn spec_arena_punch_hole(a: SpecArena, freed_pages: nat) -> SpecArena {
    let next_pages = if freed_pages <= a.faulted_pages {
        (a.faulted_pages - freed_pages) as nat
    } else {
        0
    };
    SpecArena { faulted_pages: next_pages, ..a }
}

/// Prove arena page faults enforce both physical page cap and byte quota atomically.
pub proof fn lemma_arena_fault_preserves_caps(a: SpecArena, new_pages: nat)
    requires
        spec_arena_wf(a),
    ensures
        ({
            let (next, ok) = spec_arena_fault(a, new_pages);
            &&& spec_arena_wf(next)
            &&& next.virtual_bytes == a.virtual_bytes
            &&& (!ok ==> next == a)
            &&& (ok ==> next.faulted_pages == a.faulted_pages + new_pages)
        }),
{
}

/// Prove punching holes reduces resident pages without violating virtual or quota invariants.
pub proof fn lemma_arena_punch_hole_conserves(a: SpecArena, freed_pages: nat)
    requires
        spec_arena_wf(a),
    ensures
        ({
            let next = spec_arena_punch_hole(a, freed_pages);
            &&& spec_arena_wf(next)
            &&& next.faulted_pages <= a.faulted_pages
            &&& (freed_pages <= a.faulted_pages ==> next.faulted_pages + freed_pages == a.faulted_pages)
        }),
{
}

/// `bpf_stream` ring buffer state.
pub struct SpecStream {
    pub cap: nat,
    pub used: nat,
    pub dropped: nat,
}

pub open spec fn spec_stream_wf(s: SpecStream) -> bool {
    s.cap > 0 && s.used <= s.cap
}

pub open spec fn spec_stream_write(s: SpecStream, req: nat) -> (SpecStream, nat) {
    let free = (s.cap - s.used) as nat;
    let written = if req <= free { req } else { free };
    let drop_add = (req - written) as nat;
    (
        SpecStream {
            cap: s.cap,
            used: s.used + written,
            dropped: s.dropped + drop_add,
        },
        written,
    )
}

pub open spec fn spec_stream_read(s: SpecStream, req: nat) -> (SpecStream, nat) {
    let got = if req <= s.used { req } else { s.used };
    (
        SpecStream {
            cap: s.cap,
            used: (s.used - got) as nat,
            dropped: s.dropped,
        },
        got,
    )
}

/// Prove `bpf_stream` writes conserve bytes (written + dropped == req) and stay capped.
pub proof fn lemma_stream_write_conservation_and_cap(s: SpecStream, req: nat)
    requires
        spec_stream_wf(s),
    ensures
        ({
            let (next, written) = spec_stream_write(s, req);
            &&& spec_stream_wf(next)
            &&& written <= req
            &&& written + (next.dropped - s.dropped) == req
            &&& (req == 0 ==> next == s && written == 0)
        }),
{
}

/// Prove `bpf_stream` partial reads never underflow and preserve dropped-byte accounting.
pub proof fn lemma_stream_read_bounds(s: SpecStream, req: nat)
    requires
        spec_stream_wf(s),
    ensures
        ({
            let (next, got) = spec_stream_read(s, req);
            &&& spec_stream_wf(next)
            &&& got <= req
            &&& got <= s.used
            &&& next.used + got == s.used
            &&& next.dropped == s.dropped
            &&& (req == 0 ==> next == s && got == 0)
        }),
{
}

/// Prove Linux 7.2 extensible `common_attrs` rejects non-zero unknown tail bytes.
pub open spec fn spec_extensible_attr_ok(buf: Seq<u8>, known_len: nat) -> bool {
    forall|i: int| known_len <= i && i < buf.len() ==> buf[i] == 0u8
}

pub proof fn lemma_extensible_attr_rejects_nonzero_tail(buf: Seq<u8>, known_len: nat, idx: int)
    requires
        known_len <= idx,
        idx < buf.len(),
        buf[idx] != 0u8,
    ensures
        !spec_extensible_attr_ok(buf, known_len),
{
}

/// Prove unbounded Linux 7.3 `.percpu` direct offset resolution stays strictly in-bounds
/// and disjoint across distinct CPUs.
pub proof fn lemma_percpu_offset_in_bounds_and_disjoint(
    size: nat,
    stride: nat,
    num_cpus: nat,
    cpu_a: nat,
    cpu_b: nat,
    off_a: nat,
    len_a: nat,
    off_b: nat,
)
    requires
        size > 0,
        stride >= size,
        cpu_a < num_cpus,
        cpu_b < num_cpus,
        off_a + len_a <= size,
        off_b < size,
    ensures
        cpu_a * stride + off_a + len_a <= num_cpus * stride,
        cpu_a < cpu_b ==> cpu_a * stride + off_a + len_a <= cpu_b * stride + off_b,
{
    assert(cpu_a * stride + stride == (cpu_a + 1) * stride) by (nonlinear_arith);
    assert((cpu_a + 1) <= num_cpus);
    assert((cpu_a + 1) * stride <= num_cpus * stride) by (nonlinear_arith)
        requires
            cpu_a + 1 <= num_cpus,
    ;
    if cpu_a < cpu_b {
        assert((cpu_a + 1) * stride <= cpu_b * stride) by (nonlinear_arith)
            requires
                cpu_a + 1 <= cpu_b,
        ;
    }
}

} // verus!
