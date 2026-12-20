use crate::clock::Deadline;
use crate::clock::timespec::TimeSpec;
use crate::drivers::timer::uptime;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::{OnceLock, SpinLock};
use alloc::vec::Vec;
use alloc::{collections::btree_map::BTreeMap, sync::Arc};
use core::time::Duration;
use key::FutexKey;
use libkernel::{
    error::{KernelError, Result},
    memory::address::TUA,
    sync::waker_set::WakerSet,
};
use wait::{ParsedWaiter, futex_wait_multi};
use waiter::{FutexQueue, WaiterCell};

pub mod futex2;
pub mod key;
pub mod pi;
mod wait;
mod waiter;

use libkernel_futex::{
    FUTEX_LOCK_PI, FUTEX_LOCK_PI2, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI, FUTEX_WAIT,
    FUTEX_WAIT_BITSET, FUTEX_WAKE, FUTEX_WAKE_BITSET, FutexError, decode_legacy_op,
};

type FutexTable = BTreeMap<FutexKey, FutexQueue>;

/// Global futex table mapping a futex key to its wait queue.
#[allow(clippy::type_complexity)]
static FUTEX_TABLE: OnceLock<SpinLock<FutexTable>> = OnceLock::new();

fn futex_table() -> &'static SpinLock<FutexTable> {
    FUTEX_TABLE.get_or_init(|| SpinLock::new(BTreeMap::new()))
}

fn get_or_create_queue(key: FutexKey) -> FutexQueue {
    let table = futex_table();

    table
        .lock_save_irq()
        .entry(key)
        .or_insert_with(|| Arc::new(SpinLock::new(WakerSet::new())))
        .clone()
}

pub fn wake_key(nr_wake: usize, key: FutexKey, mask: u32) -> usize {
    let mut wakers = Vec::new();

    let table = futex_table();

    if let Some(waitq_arc) = table.lock_save_irq().get(&key).cloned() {
        let mut waitq = waitq_arc.lock_save_irq();

        while wakers.len() < nr_wake {
            match waitq.take_if(|cell: &Arc<WaiterCell>| cell.mask & mask != 0) {
                Some((waker, cell)) => {
                    cell.mark_woken();
                    wakers.push(waker);
                }
                None => break,
            }
        }
    }

    // Wake outside the queue lock; a woken task may run immediately and
    // re-take futex locks.
    let woke = wakers.len();
    for waker in wakers {
        waker.wake();
    }

    woke
}

/// Wakes up to `nr_wake` waiters on `key1`, then moves up to `nr_requeue` of
/// the remaining waiters onto `key2`'s queue without waking them.
///
/// Wake masks are ignored, matching Linux requeue semantics. `key1 == key2`
/// (requeue-to-self) is permitted: waiters are woken and the requeue step is a
/// no-op since the survivors already sit on that queue. Returns the total
/// number of waiters woken *plus* requeued, matching Linux's `task_count`.
pub fn requeue_key(key1: FutexKey, key2: FutexKey, nr_wake: usize, nr_requeue: usize) -> usize {
    let mut wakers = Vec::new();
    let mut requeued = 0;

    if key1 == key2 {
        // Single queue: wake up to `nr_wake`; the requeue is a no-op because
        // the remaining waiters are already on this queue.
        let q_arc = get_or_create_queue(key1);
        let mut q = q_arc.lock_save_irq();

        while wakers.len() < nr_wake {
            match q.take_first() {
                Some((waker, cell)) => {
                    cell.mark_woken();
                    wakers.push(waker);
                }
                None => break,
            }
        }

        // Linux counts up to `nr_requeue` of the survivors toward task_count
        // even though they don't move.
        requeued = core::cmp::min(nr_requeue, q.len());
    } else {
        let q1_arc = get_or_create_queue(key1);
        let q2_arc = get_or_create_queue(key2);

        // Lock both queues in key order so concurrent requeues can't
        // deadlock.
        let (mut q1, mut q2) = if key1 < key2 {
            let q1 = q1_arc.lock_save_irq();
            let q2 = q2_arc.lock_save_irq();
            (q1, q2)
        } else {
            let q2 = q2_arc.lock_save_irq();
            let q1 = q1_arc.lock_save_irq();
            (q1, q2)
        };

        while wakers.len() < nr_wake {
            match q1.take_first() {
                Some((waker, cell)) => {
                    cell.mark_woken();
                    wakers.push(waker);
                }
                None => break,
            }
        }

        for _ in 0..nr_requeue {
            match q1.take_first() {
                Some((waker, cell)) => {
                    let token = q2.insert(waker, cell.clone());
                    cell.requeue_to(q2_arc.clone(), token);
                    requeued += 1;
                }
                None => break,
            }
        }
    }

    let woke = wakers.len();
    for waker in wakers {
        waker.wake();
    }

    woke + requeued
}

/// Waits on a single futex word, the common case shared by the legacy
/// `FUTEX_WAIT` ops and futex2 `sys_futex_wait`. Interruption (and recovery of
/// a wake that raced a signal) is handled inside [`futex_wait_multi`].
pub(super) async fn futex_wait_single(
    waiter: ParsedWaiter,
    timeout: Option<Deadline>,
) -> Result<usize> {
    // Return 0 on success.
    futex_wait_multi(core::slice::from_ref(&waiter), timeout)
        .await
        .map(|_| 0)
}

pub async fn sys_futex(
    ctx: &ProcessCtx,
    uaddr: TUA<u32>,
    op: i32,
    val: u32,
    timeout: TUA<TimeSpec>,
    _uaddr2: TUA<u32>,
    val3: u32,
) -> Result<usize> {
    let decoded = decode_legacy_op(op).map_err(|err| match err {
        FutexError::InvalidValue => KernelError::InvalidValue,
        FutexError::NotSupported => KernelError::NotSupported,
        FutexError::Fault => KernelError::Fault,
    })?;
    let cmd = decoded.cmd;
    let use_realtime_clock = decoded.use_realtime_clock;

    let key = if decoded.private {
        FutexKey::new_private(ctx, uaddr)?
    } else {
        FutexKey::new_shared(ctx, uaddr)?
    };

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let timeout = if timeout.is_null() {
                None
            } else {
                let ts = Duration::from(TimeSpec::copy_from_user(timeout).await?);
                if matches!(cmd, FUTEX_WAIT_BITSET) {
                    // FUTEX_WAIT_BITSET uses an absolute deadline. Its default
                    // clock is monotonic unless FUTEX_CLOCK_REALTIME is set.
                    if use_realtime_clock {
                        Some(Deadline::Realtime(ts))
                    } else {
                        Some(Deadline::Monotonic(ts))
                    }
                } else {
                    // FUTEX_WAIT takes a relative timeout on the monotonic
                    // clock; convert to an absolute monotonic deadline.
                    Some(Deadline::Monotonic(uptime() + ts))
                }
            };

            let bitmask = if cmd == FUTEX_WAIT { u32::MAX } else { val3 };

            // A zero bitset can never be matched by any wake, so the waiter
            // would be unwakeable; reject it as Linux does.
            if matches!(cmd, FUTEX_WAIT_BITSET) && bitmask == 0 {
                return Err(KernelError::InvalidValue);
            }

            let waiter = ParsedWaiter {
                key,
                uaddr,
                val,
                mask: bitmask,
            };

            futex_wait_single(waiter, timeout).await
        }

        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let mask = if cmd == FUTEX_WAKE { u32::MAX } else { val3 };

            // A zero bitset matches no waiter; reject it as Linux does.
            if matches!(cmd, FUTEX_WAKE_BITSET) && mask == 0 {
                return Err(KernelError::InvalidValue);
            }

            Ok(wake_key(val as _, key, mask))
        }

        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 => {
            let deadline = if timeout.is_null() {
                None
            } else {
                let ts = Duration::from(TimeSpec::copy_from_user(timeout).await?);
                if cmd == FUTEX_LOCK_PI || use_realtime_clock {
                    Some(Deadline::Realtime(ts))
                } else {
                    Some(Deadline::Monotonic(ts))
                }
            };
            pi::futex_lock_pi(ctx, key, uaddr, deadline).await
        }

        FUTEX_UNLOCK_PI => pi::futex_unlock_pi(ctx, key, uaddr).await,

        FUTEX_TRYLOCK_PI => pi::futex_trylock_pi(ctx, key, uaddr).await,

        _ => {
            log::warn!("Unsupported futex operation: op={op:#x}, cmd={cmd:#x}");
            Err(KernelError::NotSupported)
        }
    }
}
