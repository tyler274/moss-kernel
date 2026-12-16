use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

#[derive(PartialEq, Eq)]
pub enum TaskState {
    Running,
    Runnable,
    Sleeping,
    Waking,
}

tokenized_state_machine! {
    SchedStateMachine {
        fields {
            #[sharding(variable)]
            pub tasks: Map<nat, TaskState>,
            #[sharding(variable)]
            pub runqueue: Set<nat>,
            #[sharding(variable)]
            pub kmsg_head: nat,
            #[sharding(variable)]
            pub kmsg_tail: nat,
            #[sharding(variable)]
            pub kmsg_cap: nat,
        }

        init! {
            initialize(kmsg_cap: nat) {
                require(kmsg_cap > 0);
                init tasks = Map::empty();
                init runqueue = Set::empty();
                init kmsg_head = 0;
                init kmsg_tail = 0;
                init kmsg_cap = kmsg_cap;
            }
        }

        transition! {
            spawn_task(tid: nat) {
                require(!pre.tasks.dom().contains(tid));
                update tasks = pre.tasks.insert(tid, TaskState::Runnable);
                update runqueue = pre.runqueue.insert(tid);
            }
        }

        transition! {
            schedule_task(tid: nat) {
                require(pre.tasks.dom().contains(tid));
                require(pre.tasks[tid] == TaskState::Runnable);
                update tasks = pre.tasks.insert(tid, TaskState::Running);
                update runqueue = pre.runqueue.remove(tid);
            }
        }

        transition! {
            mark_sleeping(tid: nat) {
                require(pre.tasks.dom().contains(tid));
                require(pre.tasks[tid] == TaskState::Running);
                update tasks = pre.tasks.insert(tid, TaskState::Sleeping);
            }
        }

        transition! {
            wake_sleeping_task(tid: nat) {
                require(pre.tasks.dom().contains(tid));
                require(pre.tasks[tid] == TaskState::Sleeping);
                update tasks = pre.tasks.insert(tid, TaskState::Runnable);
                update runqueue = pre.runqueue.insert(tid);
            }
        }

        transition! {
            wake_racing_running_task(tid: nat) {
                require(pre.tasks.dom().contains(tid));
                require(pre.tasks[tid] == TaskState::Running);
                update tasks = pre.tasks.insert(tid, TaskState::Waking);
            }
        }

        transition! {
            finish_waking_to_runnable(tid: nat) {
                require(pre.tasks.dom().contains(tid));
                require(pre.tasks[tid] == TaskState::Waking);
                update tasks = pre.tasks.insert(tid, TaskState::Runnable);
                update runqueue = pre.runqueue.insert(tid);
            }
        }

        transition! {
            kmsg_push() {
                require(pre.kmsg_head - pre.kmsg_tail < pre.kmsg_cap);
                update kmsg_head = pre.kmsg_head + 1;
            }
        }

        transition! {
            kmsg_pop() {
                require(pre.kmsg_tail < pre.kmsg_head);
                update kmsg_tail = pre.kmsg_tail + 1;
            }
        }

        #[invariant]
        pub fn inv_runqueue_matches_runnable(&self) -> bool {
            forall|tid: nat| self.runqueue.contains(tid) <==>
                (self.tasks.dom().contains(tid) && self.tasks[tid] == TaskState::Runnable)
        }

        #[invariant]
        pub fn inv_kmsg_ring_bounds(&self) -> bool {
            self.kmsg_cap > 0
            && self.kmsg_tail <= self.kmsg_head
            && (self.kmsg_head - self.kmsg_tail) <= self.kmsg_cap
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, kmsg_cap: nat) { }

        #[inductive(spawn_task)]
        fn spawn_task_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(schedule_task)]
        fn schedule_task_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(mark_sleeping)]
        fn mark_sleeping_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(wake_sleeping_task)]
        fn wake_sleeping_task_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(wake_racing_running_task)]
        fn wake_racing_running_task_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(finish_waking_to_runnable)]
        fn finish_waking_to_runnable_inductive(pre: Self, post: Self, tid: nat) { }

        #[inductive(kmsg_push)]
        fn kmsg_push_inductive(pre: Self, post: Self) { }

        #[inductive(kmsg_pop)]
        fn kmsg_pop_inductive(pre: Self, post: Self) { }
    }
}

pub proof fn theorem_smp_no_lost_wakeup_and_kmsg_bounded(s: SchedStateMachine::State, tid: nat)
    requires
        s.invariant(),
    ensures
        (s.tasks.dom().contains(tid) && s.tasks[tid] == TaskState::Runnable) ==> s.runqueue.contains(tid),
        s.kmsg_tail <= s.kmsg_head && (s.kmsg_head - s.kmsg_tail) <= s.kmsg_cap,
{
}

} // verus!
