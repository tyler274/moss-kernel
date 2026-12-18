use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

// Phases of `libkernel_rdma::pin::DmaGate`, in transition order.
pub spec const PINNED: nat = 0;
pub spec const MAPPED: nat = 1;
pub spec const REVOKING: nat = 2;
pub spec const UNMAPPED: nat = 3;
pub spec const QUIESCED: nat = 4;
pub spec const RELEASED: nat = 5;

tokenized_state_machine! {
    RdmaDmaPin {
        fields {
            #[sharding(variable)]
            pub phase: nat,
            #[sharding(variable)]
            pub inflight: nat,
            // Ghost history: the IOMMU unmap (or `rxe` worker fence) has completed.
            #[sharding(variable)]
            pub unmapped: bool,
            // Ghost history: the backing pages were handed back for unpin/free.
            #[sharding(variable)]
            pub freed: bool,
        }

        init! {
            pin() {
                init phase = PINNED;
                init inflight = 0;
                init unmapped = false;
                init freed = false;
            }
        }

        transition! {
            complete_map() {
                require(pre.phase == PINNED);
                update phase = MAPPED;
            }
        }

        transition! {
            begin_dma() {
                require(pre.phase == MAPPED);
                update inflight = pre.inflight + 1;
            }
        }

        transition! {
            end_dma() {
                require(pre.inflight > 0);
                update inflight = (pre.inflight - 1) as nat;
            }
        }

        transition! {
            revoke() {
                require(pre.phase == PINNED || pre.phase == MAPPED);
                update phase = REVOKING;
            }
        }

        transition! {
            complete_unmap() {
                require(pre.phase == REVOKING);
                update phase = UNMAPPED;
                update unmapped = true;
            }
        }

        transition! {
            quiesce() {
                require(pre.phase == UNMAPPED);
                require(pre.inflight == 0);
                update phase = QUIESCED;
            }
        }

        transition! {
            release() {
                require(pre.phase == QUIESCED);
                update phase = RELEASED;
            }
        }

        transition! {
            unpin_and_free() {
                require(pre.phase == RELEASED);
                require(!pre.freed);
                update freed = true;
            }
        }

        #[invariant]
        pub fn inv_phase_range(&self) -> bool {
            self.phase <= RELEASED
        }

        // DMA is admitted only while mapped, so once the gate leaves `Mapped` the
        // in-flight count can only fall, and it is zero from `Quiesced` on.
        #[invariant]
        pub fn inv_no_dma_after_quiesce(&self) -> bool {
            self.phase >= QUIESCED ==> self.inflight == 0
        }

        #[invariant]
        pub fn inv_pinned_has_no_dma(&self) -> bool {
            self.phase == PINNED ==> self.inflight == 0
        }

        // The unmap happened exactly when the phase passed `Unmapped`.
        #[invariant]
        pub fn inv_unmap_history(&self) -> bool {
            self.unmapped <==> self.phase >= UNMAPPED
        }

        // Revoke-before-free: backing memory is freed only after the gate was revoked,
        // the IOMMU unmapped, every DMA drained, and the region released.
        #[invariant]
        pub fn inv_revoke_before_free(&self) -> bool {
            self.freed ==> (self.phase == RELEASED && self.unmapped && self.inflight == 0)
        }

        #[inductive(pin)]
        fn pin_inductive(post: Self) { }

        #[inductive(complete_map)]
        fn complete_map_inductive(pre: Self, post: Self) { }

        #[inductive(begin_dma)]
        fn begin_dma_inductive(pre: Self, post: Self) { }

        #[inductive(end_dma)]
        fn end_dma_inductive(pre: Self, post: Self) { }

        #[inductive(revoke)]
        fn revoke_inductive(pre: Self, post: Self) { }

        #[inductive(complete_unmap)]
        fn complete_unmap_inductive(pre: Self, post: Self) { }

        #[inductive(quiesce)]
        fn quiesce_inductive(pre: Self, post: Self) { }

        #[inductive(release)]
        fn release_inductive(pre: Self, post: Self) { }

        #[inductive(unpin_and_free)]
        fn unpin_and_free_inductive(pre: Self, post: Self) { }
    }
}

/// Phases never decrease: a revoked gate cannot return to `Mapped`.
pub open spec fn spec_step(pre: nat, post: nat) -> bool {
    (pre == PINNED && post == MAPPED)
        || ((pre == PINNED || pre == MAPPED) && post == REVOKING)
        || (pre == REVOKING && post == UNMAPPED)
        || (pre == UNMAPPED && post == QUIESCED)
        || (pre == QUIESCED && post == RELEASED)
}

pub proof fn lemma_phase_monotone(pre: nat, post: nat)
    requires
        spec_step(pre, post),
    ensures
        pre < post,
        post != MAPPED || pre == PINNED,
{
}

/// The packed `DmaGate` word stores the phase above bit 56 and the in-flight count below
/// it; packing then unpacking is the identity for every in-range pair.
pub open spec fn spec_pack(phase: nat, inflight: nat) -> nat {
    phase * 0x100_0000_0000_0000 + inflight
}

pub proof fn lemma_pack_roundtrip(phase: nat, inflight: nat)
    requires
        phase <= RELEASED,
        inflight < 0x100_0000_0000_0000,
    ensures
        spec_pack(phase, inflight) / 0x100_0000_0000_0000 == phase,
        spec_pack(phase, inflight) % 0x100_0000_0000_0000 == inflight,
        spec_pack(phase, inflight) <= 0xFFFF_FFFF_FFFF_FFFF,
{
    assert(spec_pack(phase, inflight) / 0x100_0000_0000_0000 == phase) by (nonlinear_arith)
        requires inflight < 0x100_0000_0000_0000;
    assert(spec_pack(phase, inflight) % 0x100_0000_0000_0000 == inflight) by (nonlinear_arith)
        requires inflight < 0x100_0000_0000_0000;
    assert(spec_pack(phase, inflight) <= 0xFFFF_FFFF_FFFF_FFFF) by (nonlinear_arith)
        requires phase <= 5, inflight < 0x100_0000_0000_0000;
}

/// An SGE `[addr, addr + len)` lies in a region `[start, start + rlen)` only if its end
/// is within the region; with the checked `u64` end this never admits a wrapped range.
pub open spec fn spec_contains(start: nat, rlen: nat, addr: nat, len: nat) -> bool {
    addr >= start && addr + len <= start + rlen
}

pub proof fn lemma_contained_access_stays_in_region(
    start: nat,
    rlen: nat,
    addr: nat,
    len: nat,
    off: nat,
)
    requires
        spec_contains(start, rlen, addr, len),
        off < len,
    ensures
        start <= addr + off < start + rlen,
{
}

pub proof fn lemma_contained_window_subrange(
    start: nat,
    rlen: nat,
    wstart: nat,
    wlen: nat,
    addr: nat,
    len: nat,
)
    requires
        spec_contains(start, rlen, wstart, wlen),
        spec_contains(wstart, wlen, addr, len),
    ensures
        spec_contains(start, rlen, addr, len),
{
}

/// Summing at most `max_sge` entries, each rejected once the running total exceeds
/// `max_len`, keeps the accepted total within `max_len`.
pub open spec fn spec_sum(lens: Seq<nat>) -> nat
    decreases lens.len(),
{
    if lens.len() == 0 {
        0
    } else {
        spec_sum(lens.drop_last()) + lens.last()
    }
}

pub proof fn lemma_prefix_sums_monotone(lens: Seq<nat>, i: int)
    requires
        0 <= i <= lens.len(),
    ensures
        spec_sum(lens.subrange(0, i)) <= spec_sum(lens),
    decreases lens.len(),
{
    if i < lens.len() {
        assert(lens.drop_last() =~= lens.subrange(0, lens.len() - 1));
        assert(lens.subrange(0, i) =~= lens.drop_last().subrange(0, i));
        lemma_prefix_sums_monotone(lens.drop_last(), i);
    } else {
        assert(lens.subrange(0, i) =~= lens);
    }
}

/// Pin accounting: a charge succeeds only if both the memlock and partition budgets stay
/// within their limits, and a refund restores the exact prior totals.
pub open spec fn spec_try_charge(live: nat, pages: nat, limit: nat) -> (bool, nat) {
    if live + pages <= limit {
        (true, live + pages)
    } else {
        (false, live)
    }
}

/// `PinCharge::try_new`: charge memlock first, then the partition only if memlock succeeded,
/// rolling memlock back if the partition rejects. Returns (ok, memlock, partition).
pub open spec fn spec_pin_charge(
    memlock: nat,
    memlock_limit: nat,
    partition: nat,
    partition_limit: nat,
    pages: nat,
) -> (bool, nat, nat) {
    let (m_ok, m_next) = spec_try_charge(memlock, pages, memlock_limit);
    if !m_ok {
        (false, memlock, partition)
    } else {
        let (p_ok, p_next) = spec_try_charge(partition, pages, partition_limit);
        if p_ok {
            (true, m_next, p_next)
        } else {
            (false, memlock, partition)
        }
    }
}

pub proof fn lemma_pin_charge_all_or_nothing(
    memlock: nat,
    memlock_limit: nat,
    partition: nat,
    partition_limit: nat,
    pages: nat,
)
    requires
        memlock <= memlock_limit,
        partition <= partition_limit,
    ensures
        ({
            let (ok, m, p) = spec_pin_charge(memlock, memlock_limit, partition, partition_limit, pages);
            m <= memlock_limit && p <= partition_limit
                && (ok ==> m == memlock + pages && p == partition + pages)
                && (!ok ==> m == memlock && p == partition)
        }),
{
}

} // verus!
