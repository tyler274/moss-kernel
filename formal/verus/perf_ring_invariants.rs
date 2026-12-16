use vstd::arithmetic::div_mod::lemma_fundamental_div_mod;
use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

tokenized_state_machine! {
    PerfRingProtocol {
        fields {
            #[sharding(constant)]
            pub capacity: nat,
            #[sharding(variable)]
            pub head: nat,
            #[sharding(variable)]
            pub tail: nat,
            #[sharding(variable)]
            pub produced: Seq<nat>,
            #[sharding(variable)]
            pub consumed: Seq<nat>,
        }

        init! {
            initialize(cap: nat) {
                require(cap > 0);
                init capacity = cap;
                init head = 0;
                init tail = 0;
                init produced = Seq::empty();
                init consumed = Seq::empty();
            }
        }

        transition! {
            push(val: nat) {
                require(pre.head - pre.tail < pre.capacity);
                update head = pre.head + 1;
                update produced = pre.produced.push(val);
            }
        }

        transition! {
            pop() {
                require(pre.tail < pre.head);
                let next_val = pre.produced[pre.tail as int];
                update tail = pre.tail + 1;
                update consumed = pre.consumed.push(next_val);
            }
        }

        #[invariant]
        pub fn inv_cap_nonzero(&self) -> bool {
            self.capacity > 0
        }

        #[invariant]
        pub fn inv_cursor_bounds(&self) -> bool {
            self.tail <= self.head && self.head - self.tail <= self.capacity
        }

        #[invariant]
        pub fn inv_fifo_prefix(&self) -> bool {
            self.produced.len() == self.head
            && self.consumed.len() == self.tail
            && self.consumed =~= self.produced.subrange(0, self.tail as int)
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) { }

        #[inductive(push)]
        fn push_inductive(pre: Self, post: Self, val: nat) {
            assert(post.consumed =~= post.produced.subrange(0, post.tail as int));
        }

        #[inductive(pop)]
        fn pop_inductive(pre: Self, post: Self) {
            assert(post.consumed =~= post.produced.subrange(0, post.tail as int));
        }
    }
}

pub proof fn lemma_unread_slots_never_alias(
    head: nat,
    tail: nat,
    cap: nat,
    i: int,
    j: int,
)
    requires
        cap > 0,
        tail <= head,
        head - tail <= cap,
        tail <= i < j < head,
    ensures
        i % (cap as int) != j % (cap as int),
{
    let diff = j - i;
    assert(0 < diff && diff < (cap as int));
    // If i % cap == j % cap, then (j - i) % cap == 0, impossible since 0 < j - i < cap.
    let q_i = i / (cap as int);
    let q_j = j / (cap as int);
    let r_i = i % (cap as int);
    let r_j = j % (cap as int);
    lemma_fundamental_div_mod(i, cap as int);
    lemma_fundamental_div_mod(j, cap as int);
    assert(i == (cap as int) * q_i + r_i);
    assert(j == (cap as int) * q_j + r_j);
    if r_i == r_j {
        assert(j - i == (q_j - q_i) * (cap as int)) by (nonlinear_arith)
            requires i == (cap as int) * q_i + r_i, j == (cap as int) * q_j + r_j, r_i == r_j;
        if q_j - q_i <= 0 {
            assert((q_j - q_i) * (cap as int) <= 0) by (nonlinear_arith)
                requires q_j - q_i <= 0, cap > 0;
            assert(false);
        } else {
            assert((q_j - q_i) * (cap as int) >= cap as int) by (nonlinear_arith)
                requires q_j - q_i >= 1, cap > 0;
            assert(false);
        }
    }
}

pub proof fn theorem_perf_ring_safety(s: PerfRingProtocol::State, i: int, j: int)
    requires
        s.invariant(),
        s.tail <= i < j < s.head,
    ensures
        s.tail <= s.head,
        s.head - s.tail <= s.capacity,
        s.consumed =~= s.produced.subrange(0, s.tail as int),
        i % (s.capacity as int) != j % (s.capacity as int),
{
    lemma_unread_slots_never_alias(s.head, s.tail, s.capacity, i, j);
}

} // verus!
