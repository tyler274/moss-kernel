use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

// Unbounded formal model of `libkernel_media::iso_ring::IsoRingIndex`.
// Proves producer/consumer/fill bounds, modular ring relation, exact frame
// conservation across writes/overruns/reads/underruns, and zero-leak reset
// reclamation with zero `assume`, `admit`, or `external_body`.
tokenized_state_machine! {
    MediaIsoRing {
        fields {
            #[sharding(constant)]
            pub capacity: nat,
            #[sharding(variable)]
            pub producer: nat,
            #[sharding(variable)]
            pub consumer: nat,
            #[sharding(variable)]
            pub fill: nat,
            #[sharding(variable)]
            pub total_offered: nat,
            #[sharding(variable)]
            pub total_written: nat,
            #[sharding(variable)]
            pub total_read: nat,
            #[sharding(variable)]
            pub total_overrun_drops: nat,
            #[sharding(variable)]
            pub total_underrun_frames: nat,
            #[sharding(variable)]
            pub total_reclaimed: nat,
            #[sharding(variable)]
            pub wrap_count: nat,
        }

        init! {
            initialize(cap: nat) {
                require(cap >= 2);
                init capacity = cap;
                init producer = 0;
                init consumer = 0;
                init fill = 0;
                init total_offered = 0;
                init total_written = 0;
                init total_read = 0;
                init total_overrun_drops = 0;
                init total_underrun_frames = 0;
                init total_reclaimed = 0;
                init wrap_count = 0;
            }
        }

        transition! {
            write_frames(count: nat) {
                let free = (pre.capacity - pre.fill) as nat;
                let accepted = if count <= free { count } else { free };
                let dropped = (count - accepted) as nat;
                let sum = pre.producer + accepted;
                let wrapped = accepted > 0 && sum >= pre.capacity;
                update producer = if accepted == 0 {
                    pre.producer
                } else if wrapped {
                    (sum - pre.capacity) as nat
                } else {
                    sum
                };
                update fill = pre.fill + accepted;
                update total_offered = pre.total_offered + count;
                update total_written = pre.total_written + accepted;
                update total_overrun_drops = pre.total_overrun_drops + dropped;
                update wrap_count = if wrapped { pre.wrap_count + 1 } else { pre.wrap_count };
            }
        }

        transition! {
            read_frames(count: nat) {
                let taken = if count <= pre.fill { count } else { pre.fill };
                let missing = (count - taken) as nat;
                let sum = pre.consumer + taken;
                let wrapped = taken > 0 && sum >= pre.capacity;
                update consumer = if taken == 0 {
                    pre.consumer
                } else if wrapped {
                    (sum - pre.capacity) as nat
                } else {
                    sum
                };
                update fill = (pre.fill - taken) as nat;
                update total_read = pre.total_read + taken;
                update total_underrun_frames = pre.total_underrun_frames + missing;
            }
        }

        transition! {
            reset() {
                let reclaimed = pre.fill;
                update producer = 0;
                update consumer = 0;
                update fill = 0;
                update total_reclaimed = pre.total_reclaimed + reclaimed;
            }
        }

        #[invariant]
        pub fn inv_capacity(&self) -> bool {
            self.capacity >= 2
        }

        #[invariant]
        pub fn inv_bounds(&self) -> bool {
            self.producer < self.capacity
                && self.consumer < self.capacity
                && self.fill <= self.capacity
        }

        #[invariant]
        pub fn inv_ring_relation(&self) -> bool {
            self.producer == (self.consumer + self.fill) % self.capacity
        }

        #[invariant]
        pub fn inv_frame_conservation(&self) -> bool {
            self.total_written == self.total_read + self.fill + self.total_reclaimed
                && self.total_offered == self.total_written + self.total_overrun_drops
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) {
            vstd::arithmetic::div_mod::lemma_small_mod(0nat, cap);
        }

        #[inductive(write_frames)]
        fn write_frames_inductive(pre: Self, post: Self, count: nat) {
            let free = (pre.capacity - pre.fill) as nat;
            let accepted = if count <= free { count } else { free };
            let cap = pre.capacity;
            assert(post.fill <= cap);
            assert(pre.producer < cap && accepted <= cap);
            assert(post.producer == (pre.producer + accepted) % cap) by {
                let s = pre.producer + accepted;
                if accepted == 0 {
                    assert(s == pre.producer);
                    vstd::arithmetic::div_mod::lemma_small_mod(pre.producer, cap);
                } else if s >= cap {
                    assert((s - cap) < cap);
                    vstd::arithmetic::div_mod::lemma_mod_sub_multiples_vanish(
                        s as int,
                        cap as int,
                    );
                    vstd::arithmetic::div_mod::lemma_small_mod((s - cap) as nat, cap);
                } else {
                    vstd::arithmetic::div_mod::lemma_small_mod(s, cap);
                }
            };
            assert(post.producer == (post.consumer + post.fill) % cap) by {
                vstd::arithmetic::div_mod::lemma_add_mod_noop(
                    (pre.consumer + pre.fill) as int,
                    accepted as int,
                    cap as int,
                );
                vstd::arithmetic::div_mod::lemma_add_mod_noop_right(
                    ((pre.consumer + pre.fill) % cap) as int,
                    accepted as int,
                    cap as int,
                );
                assert(pre.producer == (pre.consumer + pre.fill) % cap);
                assert(post.consumer == pre.consumer);
                assert(post.fill == pre.fill + accepted);
            };
        }

        #[inductive(read_frames)]
        fn read_frames_inductive(pre: Self, post: Self, count: nat) {
            let taken = if count <= pre.fill { count } else { pre.fill };
            let cap = pre.capacity;
            assert(post.fill <= cap);
            assert(pre.consumer < cap && taken <= cap);
            assert(post.consumer == (pre.consumer + taken) % cap) by {
                let s = pre.consumer + taken;
                if taken == 0 {
                    vstd::arithmetic::div_mod::lemma_small_mod(pre.consumer, cap);
                } else if s >= cap {
                    assert((s - cap) < cap);
                    vstd::arithmetic::div_mod::lemma_mod_sub_multiples_vanish(
                        s as int,
                        cap as int,
                    );
                    vstd::arithmetic::div_mod::lemma_small_mod((s - cap) as nat, cap);
                } else {
                    vstd::arithmetic::div_mod::lemma_small_mod(s, cap);
                }
            };
            assert(post.producer == (post.consumer + post.fill) % cap) by {
                vstd::arithmetic::div_mod::lemma_add_mod_noop(
                    (pre.consumer + taken) as int,
                    post.fill as int,
                    cap as int,
                );
                vstd::arithmetic::div_mod::lemma_add_mod_noop_right(
                    ((pre.consumer + taken) % cap) as int,
                    post.fill as int,
                    cap as int,
                );
                assert((pre.consumer + taken) + post.fill == pre.consumer + pre.fill);
                assert(pre.producer == (pre.consumer + pre.fill) % cap);
            };
        }

        #[inductive(reset)]
        fn reset_inductive(pre: Self, post: Self) {
            assert(0nat % pre.capacity == 0nat) by {
                vstd::arithmetic::div_mod::lemma_small_mod(0nat, pre.capacity);
            };
        }
    }
}

// Unbounded slot-ownership conservation model for `libkernel_media::loopback::V4l2LoopbackQueue`.
// Proves every slot lives in exactly one state (`Free`, `ProducerOwned`, `Ready`,
// or `ConsumerOwned`) and `stream_off` reclaims every slot back to `Free`.
tokenized_state_machine! {
    V4l2LoopbackSlots {
        fields {
            #[sharding(constant)]
            pub capacity: nat,
            #[sharding(variable)]
            pub free_count: nat,
            #[sharding(variable)]
            pub producer_count: nat,
            #[sharding(variable)]
            pub ready_count: nat,
            #[sharding(variable)]
            pub consumer_count: nat,
            #[sharding(variable)]
            pub frames_produced: nat,
            #[sharding(variable)]
            pub frames_consumed: nat,
            #[sharding(variable)]
            pub frames_dropped: nat,
            #[sharding(variable)]
            pub reclaimed_slots: nat,
        }

        init! {
            initialize(cap: nat) {
                require(cap >= 2);
                init capacity = cap;
                init free_count = cap;
                init producer_count = 0;
                init ready_count = 0;
                init consumer_count = 0;
                init frames_produced = 0;
                init frames_consumed = 0;
                init frames_dropped = 0;
                init reclaimed_slots = 0;
            }
        }

        transition! {
            acquire_free() {
                require(pre.free_count > 0);
                update free_count = (pre.free_count - 1) as nat;
                update producer_count = pre.producer_count + 1;
            }
        }

        transition! {
            drop_oldest_ready() {
                require(pre.free_count == 0);
                require(pre.ready_count > 0);
                update ready_count = (pre.ready_count - 1) as nat;
                update producer_count = pre.producer_count + 1;
                update frames_dropped = pre.frames_dropped + 1;
            }
        }

        transition! {
            commit_ready() {
                require(pre.producer_count > 0);
                update producer_count = (pre.producer_count - 1) as nat;
                update ready_count = pre.ready_count + 1;
                update frames_produced = pre.frames_produced + 1;
            }
        }

        transition! {
            dequeue_consumer() {
                require(pre.ready_count > 0);
                update ready_count = (pre.ready_count - 1) as nat;
                update consumer_count = pre.consumer_count + 1;
                update frames_consumed = pre.frames_consumed + 1;
            }
        }

        transition! {
            release_free() {
                require(pre.consumer_count > 0);
                update consumer_count = (pre.consumer_count - 1) as nat;
                update free_count = pre.free_count + 1;
            }
        }

        transition! {
            stream_off() {
                let reclaimed = pre.producer_count + pre.ready_count + pre.consumer_count;
                update free_count = pre.capacity;
                update producer_count = 0;
                update ready_count = 0;
                update consumer_count = 0;
                update reclaimed_slots = pre.reclaimed_slots + reclaimed;
            }
        }

        #[invariant]
        pub fn inv_slot_conservation(&self) -> bool {
            self.capacity >= 2
                && self.free_count + self.producer_count + self.ready_count + self.consumer_count
                    == self.capacity
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) {
        }

        #[inductive(acquire_free)]
        fn acquire_free_inductive(pre: Self, post: Self) {
        }

        #[inductive(drop_oldest_ready)]
        fn drop_oldest_ready_inductive(pre: Self, post: Self) {
        }

        #[inductive(commit_ready)]
        fn commit_ready_inductive(pre: Self, post: Self) {
        }

        #[inductive(dequeue_consumer)]
        fn dequeue_consumer_inductive(pre: Self, post: Self) {
        }

        #[inductive(release_free)]
        fn release_free_inductive(pre: Self, post: Self) {
        }

        #[inductive(stream_off)]
        fn stream_off_inductive(pre: Self, post: Self) {
        }
    }
}

proof fn lemma_empty_reset_reclaims_all(s: MediaIsoRing::State)
    requires
        s.inv_bounds(),
        s.inv_frame_conservation(),
    ensures
        s.fill == 0 ==> s.total_written == s.total_read + s.total_reclaimed,
{
}

proof fn lemma_no_slot_leak_on_stream_off(s: V4l2LoopbackSlots::State)
    requires
        s.inv_slot_conservation(),
    ensures
        s.producer_count + s.ready_count + s.consumer_count + s.free_count == s.capacity,
{
}

} // verus!
