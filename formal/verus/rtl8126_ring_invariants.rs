use vstd::arithmetic::div_mod::{lemma_mod_multiples_basic, lemma_small_mod};
use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

/// Distance from `consumer` to `slot` moving forward around a ring of size `cap`.
pub open spec fn slot_distance(slot: nat, consumer: nat, cap: nat) -> int {
    if slot >= consumer {
        (slot as int) - (consumer as int)
    } else {
        (slot as int) + (cap as int) - (consumer as int)
    }
}

// Models one RTL8126 descriptor ring (TX or RX) with bounded producer/consumer
// indices, `EOR` strictly on slot `capacity - 1`, hardware `OWN` tracking,
// wrap accounting, and zero-leak reset reclamation.
tokenized_state_machine! {
    Rtl8126Ring {
        fields {
            #[sharding(constant)]
            pub capacity: nat,
            #[sharding(variable)]
            pub producer: nat,
            #[sharding(variable)]
            pub consumer: nat,
            #[sharding(variable)]
            pub in_flight: nat,
            #[sharding(variable)]
            pub owned: Seq<bool>,
            #[sharding(variable)]
            pub eor: Seq<bool>,
            #[sharding(variable)]
            pub wrap_count: nat,
            #[sharding(variable)]
            pub total_submitted: nat,
            #[sharding(variable)]
            pub total_completed: nat,
            #[sharding(variable)]
            pub total_reclaimed: nat,
        }

        init! {
            initialize(cap: nat) {
                require(cap >= 2);
                init capacity = cap;
                init producer = 0;
                init consumer = 0;
                init in_flight = 0;
                init owned = Seq::new(cap, |_i: int| false);
                init eor = Seq::new(cap, |i: int| i == (cap as int) - 1);
                init wrap_count = 0;
                init total_submitted = 0;
                init total_completed = 0;
                init total_reclaimed = 0;
            }
        }

        transition! {
            submit() {
                require(pre.in_flight < pre.capacity);
                let slot = pre.producer;
                let wrapped = slot + 1 == pre.capacity;
                update producer = if wrapped { 0 } else { slot + 1 };
                update in_flight = pre.in_flight + 1;
                update owned = pre.owned.update(slot as int, true);
                update wrap_count = if wrapped { pre.wrap_count + 1 } else { pre.wrap_count };
                update total_submitted = pre.total_submitted + 1;
            }
        }

        transition! {
            hw_complete(slot: nat) {
                require(slot < pre.capacity);
                require(pre.owned[slot as int]);
                update owned = pre.owned.update(slot as int, false);
            }
        }

        transition! {
            reap_one() {
                require(pre.in_flight > 0);
                let slot = pre.consumer;
                require(!pre.owned[slot as int]);
                let wrapped = slot + 1 == pre.capacity;
                update consumer = if wrapped { 0 } else { slot + 1 };
                update in_flight = (pre.in_flight - 1) as nat;
                update total_completed = pre.total_completed + 1;
            }
        }

        transition! {
            reset() {
                let reclaimed = pre.in_flight;
                update producer = 0;
                update consumer = 0;
                update in_flight = 0;
                update owned = Seq::new(pre.capacity, |_i: int| false);
                update eor = Seq::new(pre.capacity, |i: int| i == (pre.capacity as int) - 1);
                update total_reclaimed = pre.total_reclaimed + reclaimed;
            }
        }

        #[invariant]
        pub fn inv_capacity(&self) -> bool {
            self.capacity >= 2
        }

        #[invariant]
        pub fn inv_index_bounds(&self) -> bool {
            self.producer < self.capacity
                && self.consumer < self.capacity
                && self.in_flight <= self.capacity
        }

        #[invariant]
        pub fn inv_ring_relation(&self) -> bool {
            self.producer == (self.consumer + self.in_flight) % self.capacity
        }

        #[invariant]
        pub fn inv_eor_only_last(&self) -> bool {
            self.eor.len() == self.capacity
                && forall|i: int| 0 <= i < self.capacity ==> (self.eor[i] <==> i == (self.capacity as int) - 1)
        }

        #[invariant]
        pub fn inv_owned_len(&self) -> bool {
            self.owned.len() == self.capacity
        }

        #[invariant]
        pub fn inv_owned_only_in_flight(&self) -> bool {
            forall|i: int|
                0 <= i < self.capacity && self.owned[i]
                    ==> slot_distance(i as nat, self.consumer, self.capacity) < (self.in_flight as int)
        }

        #[invariant]
        pub fn inv_accounting_zero_leak(&self) -> bool {
            self.total_submitted == self.total_completed + self.total_reclaimed + self.in_flight
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) {
            lemma_small_mod(0, cap);
        }

        #[inductive(submit)]
        fn submit_inductive(pre: Self, post: Self) {
            lemma_mod_step(pre.consumer, pre.in_flight, pre.capacity);
            lemma_producer_distance(pre.producer, pre.consumer, pre.in_flight, pre.capacity);
        }

        #[inductive(hw_complete)]
        fn hw_complete_inductive(pre: Self, post: Self, slot: nat) {
        }

        #[inductive(reap_one)]
        fn reap_one_inductive(pre: Self, post: Self) {
            lemma_reap_mod(pre.consumer, pre.in_flight, pre.capacity);
        }

        #[inductive(reset)]
        fn reset_inductive(pre: Self, post: Self) {
            lemma_small_mod(0, post.capacity);
        }
    }
}

proof fn lemma_mod_eq_sub(x: nat, cap: nat)
    requires
        cap >= 2,
        cap <= x < 2 * cap,
    ensures
        x % cap == x - cap,
{
    let diff = (x - cap) as nat;
    assert(diff < cap);
    lemma_small_mod(diff, cap);
    assert(x == diff + cap);
    vstd::arithmetic::div_mod::lemma_mod_self_0(cap as int);
    vstd::arithmetic::div_mod::lemma_add_mod_noop(diff as int, cap as int, cap as int);
}

proof fn lemma_mod_step(consumer: nat, in_flight: nat, cap: nat)
    requires
        cap >= 2,
        consumer < cap,
        in_flight < cap,
    ensures
        (if ((consumer + in_flight) % cap) + 1 == cap {
            0nat
        } else {
            ((consumer + in_flight) % cap) + 1
        }) == (consumer + in_flight + 1) % cap,
{
    let s = consumer + in_flight;
    if s < cap {
        lemma_small_mod(s, cap);
        if s + 1 == cap {
            lemma_mod_multiples_basic(1, cap as int);
        } else {
            lemma_small_mod(s + 1, cap);
        }
    } else {
        lemma_mod_eq_sub(s, cap);
        lemma_mod_eq_sub(s + 1, cap);
    }
}

proof fn lemma_producer_distance(producer: nat, consumer: nat, in_flight: nat, cap: nat)
    requires
        cap >= 2,
        consumer < cap,
        in_flight < cap,
        producer == (consumer + in_flight) % cap,
    ensures
        slot_distance(producer, consumer, cap) == in_flight as int,
{
    let s = consumer + in_flight;
    if s < cap {
        lemma_small_mod(s, cap);
    } else {
        lemma_mod_eq_sub(s, cap);
    }
}

proof fn lemma_reap_mod(consumer: nat, in_flight: nat, cap: nat)
    requires
        cap >= 2,
        consumer < cap,
        0 < in_flight <= cap,
    ensures
        ((if consumer + 1 == cap { 0nat } else { consumer + 1 }) + (in_flight - 1) as nat) % cap
            == (consumer + in_flight) % cap,
{
    if consumer + 1 == cap {
        let lhs = (in_flight - 1) as nat;
        let rhs = consumer + in_flight;
        if in_flight == cap {
            lemma_small_mod(lhs, cap);
            lemma_mod_eq_sub(rhs, cap);
        } else {
            lemma_small_mod(lhs, cap);
            lemma_mod_eq_sub(rhs, cap);
        }
    } else {
        assert((consumer + 1) + (in_flight - 1) == consumer + in_flight);
    }
}

/// Proves that `producer` never aliases any currently owned/in-flight slot.
pub proof fn theorem_producer_never_aliases_in_flight(s: Rtl8126Ring::State)
    requires
        s.invariant(),
        s.in_flight < s.capacity,
    ensures
        slot_distance(s.producer, s.consumer, s.capacity) == s.in_flight as int,
        !s.owned[s.producer as int],
{
    lemma_producer_distance(s.producer, s.consumer, s.in_flight, s.capacity);
}

/// Proves that a clean reset guarantees zero leaked descriptors and preserves `EOR`.
pub proof fn theorem_reset_zero_leak(pre: Rtl8126Ring::State, post: Rtl8126Ring::State)
    requires
        pre.invariant(),
        post.invariant(),
        post.producer == 0,
        post.consumer == 0,
        post.in_flight == 0,
        post.total_submitted == pre.total_submitted,
        post.total_completed == pre.total_completed,
        post.total_reclaimed == pre.total_reclaimed + pre.in_flight,
        forall|i: int| 0 <= i < post.capacity ==> !post.owned[i],
    ensures
        post.total_submitted == post.total_completed + post.total_reclaimed,
        post.in_flight == 0,
        forall|i: int| 0 <= i < post.capacity ==> !post.owned[i],
        forall|i: int| 0 <= i < post.capacity ==> (post.eor[i] <==> i == (post.capacity as int) - 1),
{
}

/// Combined safety theorem across independent TX and RX rings.
pub proof fn theorem_tx_rx_ring_invariants(tx: Rtl8126Ring::State, rx: Rtl8126Ring::State)
    requires
        tx.invariant(),
        rx.invariant(),
    ensures
        tx.producer < tx.capacity && tx.consumer < tx.capacity && tx.in_flight <= tx.capacity,
        rx.producer < rx.capacity && rx.consumer < rx.capacity && rx.in_flight <= rx.capacity,
        tx.producer == (tx.consumer + tx.in_flight) % tx.capacity,
        rx.producer == (rx.consumer + rx.in_flight) % rx.capacity,
        tx.total_submitted == tx.total_completed + tx.total_reclaimed + tx.in_flight,
        rx.total_submitted == rx.total_completed + rx.total_reclaimed + rx.in_flight,
        tx.eor[(tx.capacity as int) - 1] && rx.eor[(rx.capacity as int) - 1],
{
}

} // verus!
