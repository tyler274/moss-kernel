use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

tokenized_state_machine! {
    WaitUntilProtocol {
        fields {
            #[sharding(variable)]
            pub ready: bool,
            #[sharding(variable)]
            pub next_token: nat,
            #[sharding(variable)]
            pub waiters: Set<nat>,
            #[sharding(variable)]
            pub woken: Set<nat>,
        }

        init! {
            initialize() {
                init ready = false;
                init next_token = 0;
                init waiters = Set::empty();
                init woken = Set::empty();
            }
        }

        transition! {
            register_waiter() {
                require(!pre.ready);
                let tok = pre.next_token;
                update next_token = pre.next_token + 1;
                update waiters = pre.waiters.insert(tok);
            }
        }

        transition! {
            spurious_wake(tok: nat) {
                require(pre.waiters.contains(tok));
                update waiters = pre.waiters.remove(tok);
                update woken = pre.woken.insert(tok);
            }
        }

        transition! {
            cancel_waiter(tok: nat) {
                require(pre.waiters.contains(tok));
                update waiters = pre.waiters.remove(tok);
            }
        }

        transition! {
            set_ready_and_wake_all() {
                update ready = true;
                update woken = pre.woken.union(pre.waiters);
                update waiters = Set::empty();
            }
        }

        #[invariant]
        pub fn inv_tokens_bounded(&self) -> bool {
            (forall|t: nat| self.waiters.contains(t) ==> t < self.next_token)
            && (forall|t: nat| self.woken.contains(t) ==> t < self.next_token)
            && self.waiters.disjoint(self.woken)
        }

        #[invariant]
        pub fn inv_no_lost_wakeup(&self) -> bool {
            self.ready ==> self.waiters =~= Set::empty()
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self) { }

        #[inductive(register_waiter)]
        fn register_waiter_inductive(pre: Self, post: Self) { }

        #[inductive(spurious_wake)]
        fn spurious_wake_inductive(pre: Self, post: Self, tok: nat) { }

        #[inductive(cancel_waiter)]
        fn cancel_waiter_inductive(pre: Self, post: Self, tok: nat) { }

        #[inductive(set_ready_and_wake_all)]
        fn set_ready_and_wake_all_inductive(pre: Self, post: Self) {
            assert(post.waiters =~= Set::empty());
        }
    }
}

pub proof fn theorem_wait_until_no_lost_wakeup(s: WaitUntilProtocol::State)
    requires
        s.invariant(),
        s.ready,
    ensures
        s.waiters =~= Set::empty(),
{
}

} // verus!
