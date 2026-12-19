use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

/// Standard 4 KiB page size matching `libkernel_zswap::PAGE_SIZE`.
pub spec const PAGE_SIZE_BYTES: nat = 4096;

/// Ring bucket index for a generation sequence number.
pub open spec fn gen_ring_index(gen_seq: nat, nr_gens: nat) -> nat {
    gen_seq % nr_gens
}

/// Returns `true` when `max_seq` can advance without colliding with `min_seq`.
pub open spec fn can_advance_max_seq(max_seq: nat, min_seq: nat, nr_gens: nat) -> bool {
    nr_gens >= 2 && nr_gens <= 4 && min_seq <= max_seq && (max_seq - min_seq) < (nr_gens - 1)
}

/// Saturating elapsed time in milliseconds.
pub open spec fn elapsed_ms(now_ms: nat, birth_ms: nat) -> nat {
    if now_ms >= birth_ms {
        (now_ms - birth_ms) as nat
    } else {
        0
    }
}

/// Exact `min_ttl_ms` thrash-protection predicate.
pub open spec fn is_ttl_protected_spec(
    birth_ms: nat,
    now_ms: nat,
    min_ttl_ms: nat,
    emergency: bool,
) -> bool {
    !emergency && min_ttl_ms > 0 && elapsed_ms(now_ms, birth_ms) < min_ttl_ms
}

/// Proves zero modular aliasing inside any active MGLRU generation window:
/// distinct sequences in `[min_seq, max_seq]` with `max_seq - min_seq < nr_gens`
/// always map to distinct ring bucket indices.
proof fn lemma_gen_ring_no_aliasing(
    min_seq: nat,
    max_seq: nat,
    nr_gens: nat,
    a: nat,
    b: nat,
)
    requires
        nr_gens >= 2 && nr_gens <= 4,
        min_seq <= max_seq,
        max_seq - min_seq < nr_gens,
        min_seq <= a && a <= max_seq,
        min_seq <= b && b <= max_seq,
        a != b,
    ensures
        gen_ring_index(a, nr_gens) < nr_gens,
        gen_ring_index(b, nr_gens) < nr_gens,
        gen_ring_index(a, nr_gens) != gen_ring_index(b, nr_gens),
{
    assert(a % nr_gens < nr_gens) by (nonlinear_arith)
        requires
            nr_gens >= 2,
    ;
    assert(b % nr_gens < nr_gens) by (nonlinear_arith)
        requires
            nr_gens >= 2,
    ;
    assert(a % nr_gens != b % nr_gens) by (nonlinear_arith)
        requires
            nr_gens >= 2 && nr_gens <= 4,
            min_seq <= max_seq,
            max_seq - min_seq < nr_gens,
            min_seq <= a && a <= max_seq,
            min_seq <= b && b <= max_seq,
            a != b,
    ;
}

/// Proves TTL thrash protection refuses young non-emergency evictions and
/// emergency mode always overrides the guard.
proof fn lemma_ttl_guard_semantics(birth_ms: nat, now_ms: nat, min_ttl_ms: nat)
    ensures
        !is_ttl_protected_spec(birth_ms, now_ms, min_ttl_ms, true),
        !is_ttl_protected_spec(birth_ms, now_ms, 0, false),
        (min_ttl_ms > 0 && elapsed_ms(now_ms, birth_ms) < min_ttl_ms)
            ==> is_ttl_protected_spec(birth_ms, now_ms, min_ttl_ms, false),
        (elapsed_ms(now_ms, birth_ms) >= min_ttl_ms)
            ==> !is_ttl_protected_spec(birth_ms, now_ms, min_ttl_ms, false),
{
}

tokenized_state_machine! {
    MglruRingProtocol {
        fields {
            #[sharding(constant)]
            pub nr_gens: nat,
            #[sharding(constant)]
            pub min_ttl_ms: nat,
            #[sharding(constant)]
            pub scan_budget: nat,

            #[sharding(variable)]
            pub min_seq: nat,
            #[sharding(variable)]
            pub max_seq: nat,
            #[sharding(variable)]
            pub oldest_birth_ms: nat,
            #[sharding(variable)]
            pub live_entries: nat,
            #[sharding(variable)]
            pub ttl_refusals: nat,
            #[sharding(variable)]
            pub total_evicted: nat,
        }

        init! {
            initialize(nr_gens: nat, min_ttl_ms: nat, scan_budget: nat, init_ms: nat) {
                require(nr_gens >= 2 && nr_gens <= 4);
                require(scan_budget >= 1);
                init nr_gens = nr_gens;
                init min_ttl_ms = min_ttl_ms;
                init scan_budget = scan_budget;
                init min_seq = 0;
                init max_seq = 0;
                init oldest_birth_ms = init_ms;
                init live_entries = 0;
                init ttl_refusals = 0;
                init total_evicted = 0;
            }
        }

        transition! {
            advance_gen() {
                require(can_advance_max_seq(pre.max_seq, pre.min_seq, pre.nr_gens));
                update max_seq = pre.max_seq + 1;
            }
        }

        transition! {
            prune_oldest(new_oldest_birth_ms: nat) {
                require(pre.min_seq < pre.max_seq);
                update min_seq = pre.min_seq + 1;
                update oldest_birth_ms = new_oldest_birth_ms;
            }
        }

        transition! {
            insert_entry() {
                update live_entries = pre.live_entries + 1;
            }
        }

        transition! {
            evict_pass(count: nat, scanned: nat, now_ms: nat, emergency: bool) {
                require(scanned <= pre.scan_budget);
                require(count <= scanned);
                require(count <= pre.live_entries);
                require(
                    !is_ttl_protected_spec(pre.oldest_birth_ms, now_ms, pre.min_ttl_ms, emergency)
                );
                update live_entries = (pre.live_entries - count) as nat;
                update total_evicted = pre.total_evicted + count;
            }
        }

        transition! {
            refuse_young_gen(now_ms: nat) {
                require(
                    is_ttl_protected_spec(pre.oldest_birth_ms, now_ms, pre.min_ttl_ms, false)
                );
                update ttl_refusals = pre.ttl_refusals + 1;
            }
        }

        #[invariant]
        pub fn inv(&self) -> bool {
            &&& self.nr_gens >= 2 && self.nr_gens <= 4
            &&& self.scan_budget >= 1
            &&& self.min_seq <= self.max_seq
            &&& self.max_seq - self.min_seq < self.nr_gens
        }

        #[inductive(initialize)]
        fn initialize_inductive(
            post: Self,
            nr_gens: nat,
            min_ttl_ms: nat,
            scan_budget: nat,
            init_ms: nat,
        ) {
        }

        #[inductive(advance_gen)]
        fn advance_gen_inductive(pre: Self, post: Self) {
        }

        #[inductive(prune_oldest)]
        fn prune_oldest_inductive(pre: Self, post: Self, new_oldest_birth_ms: nat) {
        }

        #[inductive(insert_entry)]
        fn insert_entry_inductive(pre: Self, post: Self) {
        }

        #[inductive(evict_pass)]
        fn evict_pass_inductive(
            pre: Self,
            post: Self,
            count: nat,
            scanned: nat,
            now_ms: nat,
            emergency: bool,
        ) {
        }

        #[inductive(refuse_young_gen)]
        fn refuse_young_gen_inductive(pre: Self, post: Self, now_ms: nat) {
        }
    }
}

/// Pure `accept_threshold_percent` hysteresis transition function.
pub open spec fn next_accepting_spec(
    currently_accepting: bool,
    used_percent: nat,
    accept_pct: nat,
    high_pct: nat,
) -> bool {
    if currently_accepting {
        used_percent < high_pct
    } else {
        used_percent <= accept_pct
    }
}

/// Proves strict deadband invariance: hovering inside `(accept_pct, high_pct)`
/// never flips the accepting state.
proof fn lemma_hysteresis_deadband_no_oscillation(
    currently_accepting: bool,
    used_percent: nat,
    accept_pct: nat,
    high_pct: nat,
)
    requires
        1 <= accept_pct && accept_pct <= high_pct && high_pct <= 100,
        used_percent > accept_pct && used_percent < high_pct,
    ensures
        next_accepting_spec(currently_accepting, used_percent, accept_pct, high_pct)
            == currently_accepting,
{
}

/// Proves monotonic exit/re-entry conditions across the hysteresis band.
proof fn lemma_hysteresis_transition_guards(
    prev: bool,
    used_percent: nat,
    accept_pct: nat,
    high_pct: nat,
)
    requires
        1 <= accept_pct && accept_pct <= high_pct && high_pct <= 100,
        used_percent <= 100,
    ensures
        (prev && !next_accepting_spec(prev, used_percent, accept_pct, high_pct))
            ==> used_percent >= high_pct,
        (!prev && next_accepting_spec(prev, used_percent, accept_pct, high_pct))
            ==> used_percent <= accept_pct,
{
}

tokenized_state_machine! {
    AcceptHysteresisProtocol {
        fields {
            #[sharding(constant)]
            pub accept_pct: nat,
            #[sharding(constant)]
            pub high_pct: nat,

            #[sharding(variable)]
            pub accepting: bool,
            #[sharding(variable)]
            pub last_pct: nat,
            #[sharding(variable)]
            pub transitions_to_reject: nat,
            #[sharding(variable)]
            pub transitions_to_accept: nat,
        }

        init! {
            initialize(accept_pct: nat, high_pct: nat) {
                require(1 <= accept_pct && accept_pct <= high_pct && high_pct <= 100);
                init accept_pct = accept_pct;
                init high_pct = high_pct;
                init accepting = true;
                init last_pct = 0;
                init transitions_to_reject = 0;
                init transitions_to_accept = 0;
            }
        }

        transition! {
            sample(used_pct: nat) {
                require(used_pct <= 100);
                let next = next_accepting_spec(pre.accepting, used_pct, pre.accept_pct, pre.high_pct);
                update accepting = next;
                update last_pct = used_pct;
                update transitions_to_reject =
                    if pre.accepting && !next {
                        pre.transitions_to_reject + 1
                    } else {
                        pre.transitions_to_reject
                    };
                update transitions_to_accept =
                    if !pre.accepting && next {
                        pre.transitions_to_accept + 1
                    } else {
                        pre.transitions_to_accept
                    };
            }
        }

        #[invariant]
        pub fn inv(&self) -> bool {
            &&& 1 <= self.accept_pct && self.accept_pct <= self.high_pct && self.high_pct <= 100
            &&& self.last_pct <= 100
            &&& (if self.accepting {
                self.transitions_to_accept == self.transitions_to_reject
            } else {
                self.transitions_to_reject == self.transitions_to_accept + 1
            })
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, accept_pct: nat, high_pct: nat) {
        }

        #[inductive(sample)]
        fn sample_inductive(pre: Self, post: Self, used_pct: nat) {
        }
    }
}

tokenized_state_machine! {
    ShrinkerBioProtocol {
        fields {
            #[sharding(constant)]
            pub max_pages_per_pass: nat,
            #[sharding(constant)]
            pub max_bio_pages: nat,

            #[sharding(variable)]
            pub cur_bio_start: nat,
            #[sharding(variable)]
            pub cur_bio_pages: nat,
            #[sharding(variable)]
            pub has_open_bio: bool,

            #[sharding(variable)]
            pub bios_issued: nat,
            #[sharding(variable)]
            pub bios_merged: nat,
            #[sharding(variable)]
            pub pages_written: nat,
            #[sharding(variable)]
            pub bytes_written: nat,
            #[sharding(variable)]
            pub compressed_reclaimed: nat,
            #[sharding(variable)]
            pub passes: nat,
            #[sharding(variable)]
            pub last_pass_items: nat,
            #[sharding(variable)]
            pub max_pass_items: nat,
        }

        init! {
            initialize(max_pages_per_pass: nat, max_bio_pages: nat) {
                require(max_pages_per_pass >= 1);
                require(max_bio_pages >= 1);
                init max_pages_per_pass = max_pages_per_pass;
                init max_bio_pages = max_bio_pages;
                init cur_bio_start = 0;
                init cur_bio_pages = 0;
                init has_open_bio = false;
                init bios_issued = 0;
                init bios_merged = 0;
                init pages_written = 0;
                init bytes_written = 0;
                init compressed_reclaimed = 0;
                init passes = 0;
                init last_pass_items = 0;
                init max_pass_items = 0;
            }
        }

        transition! {
            merge_slot(next_slot: nat, compressed_bytes: nat) {
                require(pre.has_open_bio);
                require(pre.cur_bio_pages >= 1 && pre.cur_bio_pages < pre.max_bio_pages);
                require(next_slot == pre.cur_bio_start + pre.cur_bio_pages);
                update cur_bio_pages = pre.cur_bio_pages + 1;
                update bios_merged = pre.bios_merged + 1;
                update pages_written = pre.pages_written + 1;
                update bytes_written = pre.bytes_written + PAGE_SIZE_BYTES;
                update compressed_reclaimed = pre.compressed_reclaimed + compressed_bytes;
            }
        }

        transition! {
            start_bio(slot: nat, compressed_bytes: nat) {
                require(
                    !pre.has_open_bio
                        || pre.cur_bio_pages >= pre.max_bio_pages
                        || slot != pre.cur_bio_start + pre.cur_bio_pages
                );
                update has_open_bio = true;
                update cur_bio_start = slot;
                update cur_bio_pages = 1;
                update bios_issued = pre.bios_issued + 1;
                update pages_written = pre.pages_written + 1;
                update bytes_written = pre.bytes_written + PAGE_SIZE_BYTES;
                update compressed_reclaimed = pre.compressed_reclaimed + compressed_bytes;
            }
        }

        transition! {
            record_pass(pass_items: nat) {
                require(pass_items <= pre.max_pages_per_pass);
                update passes = pre.passes + 1;
                update last_pass_items = pass_items;
                update max_pass_items =
                    if pass_items > pre.max_pass_items {
                        pass_items
                    } else {
                        pre.max_pass_items
                    };
            }
        }

        #[invariant]
        pub fn inv(&self) -> bool {
            &&& self.max_pages_per_pass >= 1
            &&& self.max_bio_pages >= 1
            &&& (if self.has_open_bio {
                self.cur_bio_pages >= 1 && self.cur_bio_pages <= self.max_bio_pages
            } else {
                self.cur_bio_pages == 0
            })
            &&& self.bios_issued + self.bios_merged == self.pages_written
            &&& self.bios_issued <= self.pages_written
            &&& self.bytes_written == self.pages_written * PAGE_SIZE_BYTES
            &&& self.max_pass_items <= self.max_pages_per_pass
            &&& self.last_pass_items <= self.max_pass_items
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, max_pages_per_pass: nat, max_bio_pages: nat) {
        }

        #[inductive(merge_slot)]
        fn merge_slot_inductive(pre: Self, post: Self, next_slot: nat, compressed_bytes: nat) {
        }

        #[inductive(start_bio)]
        fn start_bio_inductive(pre: Self, post: Self, slot: nat, compressed_bytes: nat) {
        }

        #[inductive(record_pass)]
        fn record_pass_inductive(pre: Self, post: Self, pass_items: nat) {
        }
    }
}

/// Proves exact byte and BIO conservation for any coalesced writeback batch.
proof fn lemma_bio_coalescing_conservation(
    pages_written: nat,
    bios_issued: nat,
    bios_merged: nat,
)
    requires
        bios_issued + bios_merged == pages_written,
    ensures
        bios_issued <= pages_written,
        bios_merged <= pages_written,
        pages_written * PAGE_SIZE_BYTES == (bios_issued + bios_merged) * PAGE_SIZE_BYTES,
{
}

fn main() {}

} // verus!
