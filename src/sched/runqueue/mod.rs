use super::{
    NUM_CONTEXT_SWITCHES,
    sched_task::{RunnableTask, Work, state::TaskState},
};
use crate::{
    arch::{Arch, ArchImpl},
    drivers::timer::{Instant, schedule_preempt},
    process::partition::{CbsDispatch, charge_cbs_runtime},
};
use alloc::{boxed::Box, collections::binary_heap::BinaryHeap, sync::Arc, vec::Vec};
use core::{cmp, ptr, sync::atomic::Ordering};
use libkernel::CpuOps;
use vclock::VClock;

mod vclock;

// Wrapper for the Ineligible Heap (Min-Heap ordered by v_eligible)
struct ByEligible(RunnableTask);

impl PartialEq for ByEligible {
    fn eq(&self, other: &Self) -> bool {
        self.0.v_eligible == other.0.v_eligible
    }
}

impl Eq for ByEligible {}

impl Ord for ByEligible {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        other.0.v_eligible.cmp(&self.0.v_eligible)
    }
}

impl PartialOrd for ByEligible {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// Wrapper for the Eligible Heap (Min-Heap ordered by deadline)
struct ByDeadline(RunnableTask);

impl PartialEq for ByDeadline {
    fn eq(&self, other: &Self) -> bool {
        other.0.compare_with(&self.0) == cmp::Ordering::Equal
    }
}

impl Eq for ByDeadline {}

impl Ord for ByDeadline {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        // Reversed so BinaryHeap acts as a MIN-heap
        other.0.compare_with(&self.0)
    }
}

impl PartialOrd for ByDeadline {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A simple weight-tracking runqueue.
///
/// Invariants:
/// 1. `total_weight` = Sum(queue tasks) + Weight(running_task) (excluding the idle task).
/// 2. `running_task` is NOT in `queue`.
pub struct RunQueue {
    total_weight: u64,
    yield_requested: bool,
    ineligible: BinaryHeap<ByEligible>,
    eligible: BinaryHeap<ByDeadline>,
    // Retain runnable ownership, but exclude throttled work from EEVDF weight.
    throttled: Vec<(Instant, RunnableTask)>,
    next_refill: Option<Instant>,
    pub(super) running_task: Option<RunnableTask>,
    v_clock: VClock,
    idle: RunnableTask,
}

impl RunQueue {
    pub fn new() -> Self {
        let idle = Work::new(Box::new(ArchImpl::create_idle_task())).into_runnable();

        Self {
            total_weight: 0,
            yield_requested: false,
            ineligible: BinaryHeap::new(),
            eligible: BinaryHeap::new(),
            throttled: Vec::new(),
            next_refill: None,
            running_task: None,
            v_clock: VClock::new(),
            idle,
        }
    }

    /// Picks the next task to execute and performs the context switch.
    ///
    /// Returns `RunnableTask`s that must be dropped after the caller releases
    /// `SCHED_STATE`. Dropping inside the borrow can trigger waker calls that
    /// re-enter `SCHED_STATE` and panic.
    pub fn schedule(&mut self, now: Instant) -> Vec<RunnableTask> {
        self.v_clock.advance(now, self.weight());
        let yielding = core::mem::take(&mut self.yield_requested);
        let cpu = ArchImpl::id();

        let mut prev_task = ptr::null();
        let mut next_task = None;
        let mut deferred_drops: Vec<RunnableTask> = Vec::new();

        let changed = &super::SHARED_SCHED_STATE.get().cbs_changed;
        let recheck = changed.load(Ordering::Acquire) && changed.swap(false, Ordering::Acquire);
        if recheck || self.next_refill.is_some_and(|when| when <= now) {
            self.next_refill = None;
            for i in (0..self.throttled.len()).rev() {
                let (when, task) = &mut self.throttled[i];
                // A different partition on this CPU may still be exhausted.
                // Refresh its timer without putting it back into EEVDF.
                if recheck
                    && !task.work.state.is_finished()
                    && let CbsDispatch::Throttled(delay) = charge_cbs_runtime(&task.work.task, 0)
                {
                    *when = now + delay;
                } else if recheck {
                    *when = now;
                }
                let when = *when;
                if when > now {
                    self.next_refill = Some(self.next_refill.map_or(when, |d| d.min(when)));
                    continue;
                }
                let (_, mut task) = self.throttled.swap_remove(i);
                if task.work.state.is_finished() {
                    deferred_drops.push(task);
                } else {
                    task.inserting_into_runqueue(self.v_clock.now());
                    self.total_weight += task.weight() as u64;
                    self.enqueue(task);
                }
            }
        }

        if let Some(mut cur_task) = self.running_task.take() {
            prev_task = Arc::as_ptr(&cur_task.work);
            // Account once per dispatch, including the final interval before
            // sleep or exit. USER_HZ accounting loses sub-tick slices.
            let elapsed = cur_task
                .exec_start
                .map_or(0, |start| (now - start).as_nanos() as u64);
            let cbs = charge_cbs_runtime(&cur_task.work.task, elapsed);
            let state = cur_task.work.state.load(Ordering::Acquire);
            match state {
                TaskState::Running | TaskState::Woken => {
                    cur_task.rt_priority = cur_task.work.task.effective_rt_priority();
                    if cur_task.rt_priority == 100 {
                        let dl_opt = *cur_task.work.task.t_shared.deadline_params.lock_save_irq();
                        if let Some(dl) = dl_opt {
                            cur_task.dl_abs_deadline = dl.abs_deadline;
                            cur_task.dl_remaining_ns = dl.remaining_ns;
                            cur_task.dl_runtime_ns = dl.runtime_ns;
                            cur_task.dl_period_ns = dl.period_ns;
                        }
                    } else {
                        cur_task.dl_abs_deadline = None;
                    }
                    if yielding {
                        cur_task.yield_slice();
                    }
                    let higher_rt_waiting = self.eligible.peek().is_some_and(|top| {
                        libkernel_sched_policy::should_preempt_rt_or_dl(
                            top.0.rt_priority,
                            top.0.dl_abs_deadline,
                            cur_task.rt_priority,
                            cur_task.dl_abs_deadline,
                        )
                    });
                    let requeue = cur_task.tick(now) || higher_rt_waiting;
                    let mg_throttle = if cur_task.rt_priority == 0 {
                        crate::kernel::memguard::best_effort_throttle_delay(cpu)
                    } else {
                        None
                    };
                    match (cbs, mg_throttle) {
                        (CbsDispatch::Throttled(delay), Some(mg)) => {
                            self.throttle(cur_task, now + delay.max(mg));
                        }
                        (CbsDispatch::Throttled(delay), None) => {
                            self.throttle(cur_task, now + delay);
                        }
                        (CbsDispatch::Ready(_), Some(mg)) => self.throttle(cur_task, now + mg),
                        (CbsDispatch::Ready(_), None) if requeue => self.enqueue(cur_task),
                        (CbsDispatch::Ready(limit), None) => next_task = Some((cur_task, limit)),
                    }
                }
                TaskState::PendingSleep | TaskState::PendingStop => {
                    // Task wants to deactivate. Drop the RunnableTask now to
                    // restore sched_data.
                    let work = cur_task.work.clone();
                    cur_task.sched_data.last_cpu = ArchImpl::id();
                    self.total_weight = self.total_weight.saturating_sub(cur_task.weight() as u64);
                    drop(cur_task);

                    if !work.state.finalize_deactivation() && !work.state.is_finished() {
                        // Woken concurrently (and not terminated) — re-enqueue.
                        self.add_work(work);
                    }
                }
                _ => {
                    // Finished — remove weight. Defer the drop.
                    self.total_weight = self.total_weight.saturating_sub(cur_task.weight() as u64);
                    deferred_drops.push(cur_task);
                }
            }
        }

        while next_task.is_none() {
            let Some(task) = self.find_next_task(&mut deferred_drops) else {
                break;
            };
            let mg_throttle = if task.rt_priority == 0 {
                crate::kernel::memguard::best_effort_throttle_delay(cpu)
            } else {
                None
            };
            match (charge_cbs_runtime(&task.work.task, 0), mg_throttle) {
                (CbsDispatch::Throttled(delay), Some(mg)) => {
                    self.throttle(task, now + delay.max(mg));
                }
                (CbsDispatch::Throttled(delay), None) => self.throttle(task, now + delay),
                (CbsDispatch::Ready(_), Some(mg)) => self.throttle(task, now + mg),
                (CbsDispatch::Ready(limit), None) => next_task = Some((task, limit)),
            }
        }

        if let Some((mut next_task, limit)) = next_task {
            let preempt = next_task.about_to_execute(now);
            let slice_end = limit.map_or(preempt, |budget| preempt.min(now + budget));
            schedule_preempt(
                self.next_refill
                    .map_or(slice_end, |when| when.min(slice_end)),
            );

            if Arc::as_ptr(&next_task.work) != prev_task {
                // If we scheduled a different task than before, context switch.
                NUM_CONTEXT_SWITCHES.fetch_add(1, Ordering::Relaxed);

                next_task.switch_context();

                next_task.work.reset_last_account(now);
            }

            self.running_task = Some(next_task);
        } else {
            // No next task.  Go idle.
            if let Some(when) = self.next_refill {
                schedule_preempt(when);
            }
            self.idle.switch_context();
        }

        deferred_drops
    }

    fn throttle(&mut self, task: RunnableTask, when: Instant) {
        task.work.state.mark_runnable();
        self.total_weight = self.total_weight.saturating_sub(task.weight() as u64);
        self.next_refill = Some(self.next_refill.map_or(when, |d| d.min(when)));
        self.throttled.push((when, task));
    }

    /// Pops any tasks that were ineligible which have become eligible from the
    /// ineligible queue.
    fn pop_now_eligible_task(&mut self) -> Option<RunnableTask> {
        let ByEligible(tsk) = self.ineligible.peek()?;

        if self.v_clock.is_task_eligible(tsk) {
            let ByEligible(tsk) = self.ineligible.pop()?;

            Some(tsk)
        } else {
            None
        }
    }

    /// Returns the best task to run next, skipping any Finished tasks.
    ///
    /// Finished tasks found in the heaps are removed and pushed into
    /// `deferred_drops` so they are dropped outside the `SCHED_STATE` borrow.
    ///
    /// # Returns
    /// - `None` when no runnable task can be found (the runqueue is empty).
    /// - `Some(tsk)` when the current task should be replaced with `tsk`.
    fn find_next_task(&mut self, deferred_drops: &mut Vec<RunnableTask>) -> Option<RunnableTask> {
        while let Some(tsk) = self.pop_now_eligible_task() {
            self.eligible.push(ByDeadline(tsk));
        }

        while let Some(ByDeadline(best)) = self.eligible.pop() {
            if best.work.state.load(Ordering::Acquire).is_finished() {
                self.total_weight = self.total_weight.saturating_sub(best.weight() as u64);
                deferred_drops.push(best);
                continue;
            }
            return Some(best);
        }

        // Fast forward logic, if we have non-eligible, don't go idle.
        // Fast-forward vclk to the next earliest `v_eligible`.
        if let Some(ByEligible(tsk)) = self.ineligible.peek() {
            self.v_clock.fast_forward(tsk.v_eligible);
            return self.find_next_task(deferred_drops);
        }

        // The runqueues are completely empty.  Go idle.
        None
    }

    fn enqueue(&mut self, mut task: RunnableTask) {
        task.refresh_priority();
        task.work.state.mark_runnable();

        if self.v_clock.is_task_eligible(&task) {
            self.eligible.push(ByDeadline(task));
        } else {
            self.ineligible.push(ByEligible(task));
        }
    }

    /// Inserts `new_task` into this CPU's run-queue.
    pub fn add_work(&mut self, new_task: Arc<Work>) {
        if new_task.state.is_finished() {
            return;
        }
        let mut new_task = new_task.into_runnable();

        new_task.inserting_into_runqueue(self.v_clock.now());

        self.total_weight = self.total_weight.saturating_add(new_task.weight() as u64);

        self.enqueue(new_task);
    }

    pub fn weight(&self) -> u64 {
        self.total_weight
    }

    pub fn request_yield(&mut self) {
        self.yield_requested = true;
    }

    pub fn yield_requested(&self) -> bool {
        self.yield_requested
    }

    #[allow(clippy::borrowed_box)]
    pub fn current(&self) -> &RunnableTask {
        self.running_task.as_ref().unwrap_or(&self.idle)
    }

    pub fn current_mut(&mut self) -> &mut RunnableTask {
        self.running_task.as_mut().unwrap_or(&mut self.idle)
    }
}
