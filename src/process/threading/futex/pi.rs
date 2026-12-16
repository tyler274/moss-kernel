//! Priority-Inheritance (PI) futex operations (`RT-M1`):
//! `FUTEX_LOCK_PI`, `FUTEX_UNLOCK_PI`, `FUTEX_TRYLOCK_PI`, and `FUTEX_LOCK_PI2`.
//!
//! All user futex-word transitions use hardware atomics (`AtomicU32`) against
//! the pinned backing physical frame in the kernel direct map so kernel slow
//! paths serialize cleanly against userspace `LOCK CMPXCHG` / `LDXR`/`STXR`
//! fast paths on SMP systems.

use alloc::{collections::btree_map::BTreeMap, sync::Arc, vec::Vec};
use core::{
    future::poll_fn,
    sync::atomic::{AtomicU32, Ordering},
    task::{Poll, Waker},
};
use futures::FutureExt;
use libkernel::{
    error::{KernelError, Result},
    memory::{address::TUA, address_space::AccessKind, allocators::phys::PageAllocation},
};

use crate::{
    arch::ArchImpl,
    clock::Deadline,
    memory::PageOffsetTranslator,
    process::{
        Tid, find_task_by_tid,
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::{OnceLock, SpinLock},
};

use super::key::FutexKey;

/// Linux `FUTEX_WAITERS` bit in a PI futex user word.
const FUTEX_WAITERS: u32 = 0x8000_0000;
/// Linux `FUTEX_OWNER_DIED` bit in a PI futex user word.
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
/// Mask extracting the owning thread ID from a PI futex user word.
const FUTEX_TID_MASK: u32 = 0x3FFF_FFFF;

enum WaiterStatus {
    Waiting(Option<Waker>),
    Granted,
    Cancelled,
}

struct PiWaiterCell {
    tid: u32,
    prio: u8,
    status: SpinLock<WaiterStatus>,
}

impl PiWaiterCell {
    fn new(tid: u32, prio: u8, waker: Waker) -> Arc<Self> {
        Arc::new(Self {
            tid,
            prio,
            status: SpinLock::new(WaiterStatus::Waiting(Some(waker))),
        })
    }

    fn is_granted(&self) -> bool {
        matches!(*self.status.lock_save_irq(), WaiterStatus::Granted)
    }

    fn mark_granted(&self) -> Option<Waker> {
        let mut status = self.status.lock_save_irq();
        match core::mem::replace(&mut *status, WaiterStatus::Granted) {
            WaiterStatus::Waiting(waker) => waker,
            WaiterStatus::Granted | WaiterStatus::Cancelled => None,
        }
    }

    fn mark_cancelled(&self) -> bool {
        let mut status = self.status.lock_save_irq();
        match *status {
            WaiterStatus::Granted => true,
            WaiterStatus::Waiting(_) | WaiterStatus::Cancelled => {
                *status = WaiterStatus::Cancelled;
                false
            }
        }
    }
}

#[derive(Default)]
struct PiState {
    owner_tid: Option<u32>,
    waiters: Vec<Arc<PiWaiterCell>>,
}

type PiTable = BTreeMap<FutexKey, Arc<SpinLock<PiState>>>;

static PI_TABLE: OnceLock<SpinLock<PiTable>> = OnceLock::new();

fn pi_table() -> &'static SpinLock<PiTable> {
    PI_TABLE.get_or_init(|| SpinLock::new(BTreeMap::new()))
}

fn get_or_create_pi(key: FutexKey) -> Arc<SpinLock<PiState>> {
    pi_table()
        .lock_save_irq()
        .entry(key)
        .or_insert_with(|| Arc::new(SpinLock::new(PiState::default())))
        .clone()
}

/// Recomputes `tid`'s inherited PI priority boost across all active PI futexes.
///
/// Lock order is always `PI_TABLE` (brief snapshot, dropped) followed by
/// individual `PiState` locks one at a time, so this never nests locks.
fn recompute_pi_boost(tid: u32) {
    let Some(task) = find_task_by_tid(Tid(tid)) else {
        return;
    };

    let states: Vec<Arc<SpinLock<PiState>>> = {
        let table = pi_table().lock_save_irq();
        table.values().cloned().collect()
    };

    let mut max_boost = 0u8;
    for state_arc in states {
        let state = state_arc.lock_save_irq();
        if state.owner_tid == Some(tid) {
            for waiter in &state.waiters {
                max_boost = max_boost.max(waiter.prio);
            }
        }
    }

    task.pi_boost_priority.store(max_boost, Ordering::Release);
}

fn boost_owner_priority(owner_tid: u32, waiter_prio: u8) {
    if waiter_prio == 0 {
        return;
    }
    if let Some(owner) = find_task_by_tid(Tid(owner_tid)) {
        owner
            .pi_boost_priority
            .fetch_max(waiter_prio, Ordering::AcqRel);
    }
}

/// A pinned, 4-byte-aligned userspace futex word accessed atomically via the
/// kernel direct map.
struct PinnedFutexWord {
    page: PageAllocation<'static, ArchImpl>,
    page_offset: usize,
}

impl PinnedFutexWord {
    async fn pin(ctx: &ProcessCtx, uaddr: TUA<u32>) -> Result<Self> {
        if uaddr.is_null() || (uaddr.value() & 3) != 0 {
            return Err(KernelError::InvalidValue);
        }

        // SAFETY: `AccessKind::Write` faults/breaks COW and pins the physical
        // page for the lifetime of `page`. `uaddr` is 4-byte aligned so
        // `page_offset + 4 <= PAGE_SIZE`.
        let page = unsafe {
            ctx.shared()
                .get_page(uaddr.to_untyped(), AccessKind::Write)
                .await?
        };
        let page_offset = uaddr.to_untyped().page_offset();
        Ok(Self { page, page_offset })
    }

    #[inline]
    fn atomic(&self) -> &AtomicU32 {
        // SAFETY: `page` keeps the 4-byte-aligned backing frame resident and
        // mapped in the kernel direct map for the duration of `&self`.
        unsafe {
            &*(self
                .page
                .region()
                .start_address()
                .to_va::<PageOffsetTranslator>()
                .cast::<u8>()
                .add_bytes(self.page_offset)
                .as_ptr() as *const AtomicU32)
        }
    }
}

/// RAII cleanup guard ensuring a cancelled/dropped PI waiter always unregisters
/// from `PiState` and drops any priority boost it contributed.
struct PiWaitGuard {
    pi_arc: Arc<SpinLock<PiState>>,
    cell: Arc<PiWaiterCell>,
    finished: bool,
}

impl PiWaitGuard {
    fn new(pi_arc: Arc<SpinLock<PiState>>, cell: Arc<PiWaiterCell>) -> Self {
        Self {
            pi_arc,
            cell,
            finished: false,
        }
    }

    /// Completes cleanup. Returns `true` if lock ownership was granted to this
    /// waiter (including a race with cancellation/timeout).
    fn finish(&mut self) -> bool {
        if self.finished {
            return self.cell.is_granted();
        }
        self.finished = true;

        let (granted, owner_to_recompute) = {
            let mut pi = self.pi_arc.lock_save_irq();
            if self.cell.mark_cancelled() {
                (true, None)
            } else {
                pi.waiters.retain(|w| !Arc::ptr_eq(w, &self.cell));
                (false, pi.owner_tid)
            }
        };

        if !granted && let Some(owner_tid) = owner_to_recompute {
            recompute_pi_boost(owner_tid);
        }

        granted
    }
}

impl Drop for PiWaitGuard {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

enum LockSetup {
    Acquired,
    Queued(Arc<PiWaiterCell>),
}

/// Implements `FUTEX_TRYLOCK_PI`.
pub async fn futex_trylock_pi(ctx: &ProcessCtx, key: FutexKey, uaddr: TUA<u32>) -> Result<usize> {
    let word = PinnedFutexWord::pin(ctx, uaddr).await?;
    let my_tid = ctx.shared().tid.value() & FUTEX_TID_MASK;
    let pi_arc = get_or_create_pi(key);
    let mut pi = pi_arc.lock_save_irq();

    loop {
        let cur = word.atomic().load(Ordering::Acquire);
        let cur_tid = cur & FUTEX_TID_MASK;
        if cur_tid == my_tid {
            return Err(KernelError::Deadlock);
        }
        if cur_tid == 0 {
            let new_val = my_tid | (cur & FUTEX_OWNER_DIED);
            if word
                .atomic()
                .compare_exchange(cur, new_val, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                pi.owner_tid = Some(my_tid);
                return Ok(0);
            }
            continue;
        }
        return Err(KernelError::TryAgain);
    }
}

/// Implements `FUTEX_LOCK_PI` and `FUTEX_LOCK_PI2`.
pub async fn futex_lock_pi(
    ctx: &ProcessCtx,
    key: FutexKey,
    uaddr: TUA<u32>,
    timeout: Option<Deadline>,
) -> Result<usize> {
    let my_tid = ctx.shared().tid.value() & FUTEX_TID_MASK;
    let my_prio = ctx.shared().effective_rt_priority();
    let pi_arc = get_or_create_pi(key);

    let setup = {
        let word = PinnedFutexWord::pin(ctx, uaddr).await?;
        poll_fn(|cx| {
            let mut pi = pi_arc.lock_save_irq();
            loop {
                let cur = word.atomic().load(Ordering::Acquire);
                let cur_tid = cur & FUTEX_TID_MASK;

                if cur_tid == my_tid {
                    return Poll::Ready(Err(KernelError::Deadlock));
                }

                if cur_tid == 0 {
                    let new_val = my_tid
                        | (cur & FUTEX_OWNER_DIED)
                        | if pi.waiters.is_empty() {
                            0
                        } else {
                            FUTEX_WAITERS
                        };
                    if word
                        .atomic()
                        .compare_exchange(cur, new_val, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        pi.owner_tid = Some(my_tid);
                        return Poll::Ready(Ok(LockSetup::Acquired));
                    }
                    continue;
                }

                // Mark FUTEX_WAITERS atomically so the owner cannot fast-path
                // unlock in userspace without calling FUTEX_UNLOCK_PI.
                if (cur & FUTEX_WAITERS) == 0
                    && word
                        .atomic()
                        .compare_exchange(
                            cur,
                            cur | FUTEX_WAITERS,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_err()
                {
                    continue;
                }

                // If the recorded owner task no longer exists, take ownership
                // immediately and flag FUTEX_OWNER_DIED per Linux semantics.
                if find_task_by_tid(Tid(cur_tid)).is_none() {
                    let expected = cur | FUTEX_WAITERS;
                    let new_val = my_tid
                        | FUTEX_OWNER_DIED
                        | if pi.waiters.is_empty() {
                            0
                        } else {
                            FUTEX_WAITERS
                        };
                    if word
                        .atomic()
                        .compare_exchange(expected, new_val, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        pi.owner_tid = Some(my_tid);
                        return Poll::Ready(Ok(LockSetup::Acquired));
                    }
                    continue;
                }

                pi.owner_tid = Some(cur_tid);
                let cell = PiWaiterCell::new(my_tid, my_prio, cx.waker().clone());
                pi.waiters.push(cell.clone());
                boost_owner_priority(cur_tid, my_prio);
                return Poll::Ready(Ok(LockSetup::Queued(cell)));
            }
        })
        .await?
    };

    let cell = match setup {
        LockSetup::Acquired => return Ok(0),
        LockSetup::Queued(cell) => cell,
    };

    let mut guard = PiWaitGuard::new(pi_arc, cell.clone());

    let wait_outcome = match timeout {
        None => {
            poll_fn(|_| {
                if cell.is_granted() {
                    Poll::Ready(true)
                } else {
                    Poll::Pending
                }
            })
            .interruptable()
            .await
        }
        Some(deadline) => {
            let timed = async {
                let mut wait = poll_fn(|_| {
                    if cell.is_granted() {
                        Poll::Ready(true)
                    } else {
                        Poll::Pending
                    }
                })
                .fuse();
                let sleep_fut = deadline.sleep().fuse();
                let mut sleep_fut = core::pin::pin!(sleep_fut);
                futures::select_biased! {
                    granted = wait => granted,
                    _ = sleep_fut => false,
                }
            };
            timed.interruptable().await
        }
    };

    let granted = guard.finish();
    if granted {
        return Ok(0);
    }

    match wait_outcome {
        InterruptResult::Uninterrupted(true) => Ok(0),
        InterruptResult::Uninterrupted(false) => Err(KernelError::TimedOut),
        InterruptResult::Interrupted => Err(KernelError::Interrupted),
    }
}

/// Implements `FUTEX_UNLOCK_PI`.
pub async fn futex_unlock_pi(ctx: &ProcessCtx, key: FutexKey, uaddr: TUA<u32>) -> Result<usize> {
    let my_tid = ctx.shared().tid.value() & FUTEX_TID_MASK;
    let word = PinnedFutexWord::pin(ctx, uaddr).await?;
    let pi_arc = get_or_create_pi(key);

    let (waker_to_wake, next_owner_boost, should_prune) = {
        let mut pi = pi_arc.lock_save_irq();
        let cur = word.atomic().load(Ordering::Acquire);
        if (cur & FUTEX_TID_MASK) != my_tid {
            return Err(KernelError::NotPermitted);
        }

        // Select the highest-priority waiter (FIFO tie-break for equal prio).
        let best_idx = pi
            .waiters
            .iter()
            .enumerate()
            .max_by(|(idx_a, a), (idx_b, b)| a.prio.cmp(&b.prio).then_with(|| idx_b.cmp(idx_a)))
            .map(|(idx, _)| idx);

        if let Some(idx) = best_idx {
            let next = pi.waiters.remove(idx);
            let has_more = !pi.waiters.is_empty();
            let new_val = next.tid | if has_more { FUTEX_WAITERS } else { 0 };
            word.atomic().store(new_val, Ordering::Release);
            pi.owner_tid = Some(next.tid);
            let waker = next.mark_granted();
            let remaining_max_prio = pi.waiters.iter().map(|w| w.prio).max().unwrap_or(0);
            (waker, Some((next.tid, remaining_max_prio)), false)
        } else {
            word.atomic().store(0, Ordering::Release);
            pi.owner_tid = None;
            (None, None, true)
        }
    };

    // Prune idle PI table entries so PI_TABLE stays O(active PI locks).
    if should_prune {
        let mut table = pi_table().lock_save_irq();
        if let Some(entry) = table.get(&key) {
            let state = entry.lock_save_irq();
            if state.owner_tid.is_none() && state.waiters.is_empty() {
                drop(state);
                table.remove(&key);
            }
        }
    }

    // Restore the unlocking thread's priority outside all PI locks.
    recompute_pi_boost(my_tid);

    if let Some((next_tid, boost_prio)) = next_owner_boost {
        boost_owner_priority(next_tid, boost_prio);
    }

    if let Some(waker) = waker_to_wake {
        waker.wake();
    }

    Ok(0)
}
