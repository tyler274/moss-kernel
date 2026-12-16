//! Pure `#![no_std]` SMP concurrency cores for Loom DPOR verification (`M9.3b`).
//!
//! These zero-`unsafe` cores model the kernel's SMP `TaskState` sleep/wake CAS
//! protocol, lock-free `kmsg` ring buffer with wrap-around, and `PiMutex`
//! priority-inheritance handoff.

use alloc::vec::Vec;
use libkernel_core::CpuOps;

use crate::spinlock::SpinLockIrq;
use crate::sync_prim::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Scheduler task lifecycle state for the SMP sleep/wake CAS protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskState {
    /// Currently executing on a CPU.
    Running = 0,
    /// Ready on a runqueue.
    Runnable = 1,
    /// Parked / asleep waiting for an event.
    Sleeping = 2,
    /// Woken concurrently while transitioning to sleep.
    Waking = 3,
}

impl TaskState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Running,
            1 => Self::Runnable,
            2 => Self::Sleeping,
            3 => Self::Waking,
            _ => unreachable!("invalid TaskState discriminant"),
        }
    }
}

/// Atomic `TaskState` cell implementing lost-wakeup-free SMP sleep/wake CAS.
pub struct TaskStateCell {
    state: AtomicU8,
}

impl TaskStateCell {
    /// Creates a new `TaskStateCell` in `initial` state.
    pub fn new(initial: TaskState) -> Self {
        Self {
            state: AtomicU8::new(initial as u8),
        }
    }

    /// Loads the current `TaskState`.
    pub fn load(&self) -> TaskState {
        TaskState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Transitions `Runnable -> Running` when scheduled onto a CPU.
    pub fn schedule(&self) -> bool {
        self.state
            .compare_exchange(
                TaskState::Runnable as u8,
                TaskState::Running as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Attempts to park a `Running` task into `Sleeping`.
    ///
    /// Returns `true` if the task transitioned to `Sleeping`. If a concurrent
    /// `wake_up` raced and moved the state to `Waking`, resets `Waking -> Runnable`
    /// and returns `false` so the caller remains runnable without losing the wakeup.
    pub fn try_sleep(&self) -> bool {
        match self.state.compare_exchange(
            TaskState::Running as u8,
            TaskState::Sleeping as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => true,
            Err(observed) if observed == TaskState::Waking as u8 => {
                let _ = self.state.compare_exchange(
                    TaskState::Waking as u8,
                    TaskState::Runnable as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                false
            }
            Err(_) => false,
        }
    }

    /// Wakes a sleeping or racing-to-sleep task.
    ///
    /// Returns `true` if the caller transitioned `Sleeping -> Runnable` and must
    /// enqueue the task on a runqueue. Returns `false` if the task was `Running`
    /// (marked `Waking` so `try_sleep` aborts) or already `Runnable`/`Waking`.
    pub fn wake_up(&self) -> bool {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur == TaskState::Sleeping as u8 {
                if self
                    .state
                    .compare_exchange(
                        TaskState::Sleeping as u8,
                        TaskState::Runnable as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return true;
                }
            } else if cur == TaskState::Running as u8 {
                if self
                    .state
                    .compare_exchange(
                        TaskState::Running as u8,
                        TaskState::Waking as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return false;
                }
            } else {
                return false;
            }
        }
    }
}

/// Lock-free bounded `kmsg` ring buffer supporting concurrent writers and a
/// wrap-around reader.
///
/// Each slot packs a strictly-positive 48-bit sequence tag in the upper bits
/// and a 16-bit message payload in the lower bits so readers never observe
/// torn, unpublished, or epoch-0-aliased entries, and stale lapped writes
/// never overwrite newer entries.
pub struct KmsgRing<const N: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: [AtomicU64; N],
}

impl<const N: usize> KmsgRing<N> {
    /// Creates an empty `KmsgRing` of capacity `N` (`N > 0`).
    pub fn new() -> Self {
        assert!(N > 0, "KmsgRing capacity must be non-zero");
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Appends a 16-bit payload to the ring, overwriting older entries on wrap
    /// while refusing to clobber a slot already claimed by a newer sequence.
    pub fn push(&self, payload: u16) {
        let idx = self.head.fetch_add(1, Ordering::AcqRel);
        let seq = (idx as u64) + 1;
        let encoded = (seq << 16) | u64::from(payload);
        let slot = &self.slots[idx % N];
        loop {
            let cur = slot.load(Ordering::Acquire);
            if (cur >> 16) > seq {
                // A newer writer already lapped this slot; drop the stale write.
                break;
            }
            if slot
                .compare_exchange(cur, encoded, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
    }

    /// Reads the oldest available payload, advancing `tail` past overwritten
    /// slots if writers lapped the reader.
    pub fn try_pop(&self) -> Option<u16> {
        loop {
            let head = self.head.load(Ordering::Acquire);
            let mut tail = self.tail.load(Ordering::Acquire);
            if tail >= head {
                return None;
            }
            if head - tail > N {
                let wrapped = head - N;
                let _ =
                    self.tail
                        .compare_exchange(tail, wrapped, Ordering::AcqRel, Ordering::Acquire);
                tail = wrapped;
            }
            let expected_seq = (tail as u64) + 1;
            let raw = self.slots[tail % N].load(Ordering::Acquire);
            if (raw >> 16) != expected_seq {
                // Writer reserved `tail` but has not finished storing yet.
                return None;
            }
            if self
                .tail
                .compare_exchange(tail, tail + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some((raw & 0xFFFF) as u16);
            }
        }
    }

    /// Returns `true` when all published entries up to `head` have been consumed.
    pub fn is_empty(&self) -> bool {
        self.tail.load(Ordering::Acquire) >= self.head.load(Ordering::Acquire)
    }
}

impl<const N: usize> Default for KmsgRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

struct PiMutexState {
    owner: Option<(u64, u8)>,
    effective_prio: u8,
    waiters: Vec<(u64, u8)>,
}

/// Priority-Inheritance mutex core tracking owner effective priority and
/// highest-priority waiter handoff.
pub struct PiMutex<CPU: CpuOps> {
    inner: SpinLockIrq<PiMutexState, CPU>,
}

impl<CPU: CpuOps> PiMutex<CPU> {
    /// Creates a new unlocked `PiMutex`.
    pub fn new() -> Self {
        Self {
            inner: SpinLockIrq::new(PiMutexState {
                owner: None,
                effective_prio: 0,
                waiters: Vec::new(),
            }),
        }
    }

    /// Attempts to acquire the mutex for `(tid, base_prio)`.
    ///
    /// If already owned, records `(tid, base_prio)` as a waiter and boosts the
    /// owner's `effective_prio` to `max(effective_prio, base_prio)`.
    pub fn try_lock_or_donate(&self, tid: u64, base_prio: u8) -> bool {
        let mut guard = self.inner.lock_save_irq();
        if guard.owner.is_none() {
            guard.owner = Some((tid, base_prio));
            guard.effective_prio = base_prio;
            true
        } else {
            if !guard.waiters.iter().any(|(w, _)| *w == tid) {
                guard.waiters.push((tid, base_prio));
            }
            if base_prio > guard.effective_prio {
                guard.effective_prio = base_prio;
            }
            false
        }
    }

    /// Releases the mutex and hands ownership to the highest-priority waiter,
    /// returning `Some((next_tid, next_effective_prio))` if a waiter took over.
    pub fn unlock_and_handoff(&self) -> Option<(u64, u8)> {
        let mut guard = self.inner.lock_save_irq();
        if guard.waiters.is_empty() {
            guard.owner = None;
            guard.effective_prio = 0;
            return None;
        }
        let mut best_idx = 0;
        for i in 1..guard.waiters.len() {
            if guard.waiters[i].1 > guard.waiters[best_idx].1 {
                best_idx = i;
            }
        }
        let (next_tid, next_base) = guard.waiters.swap_remove(best_idx);
        let mut max_waiter = 0;
        for &(_, p) in &guard.waiters {
            if p > max_waiter {
                max_waiter = p;
            }
        }
        let eff = next_base.max(max_waiter);
        guard.owner = Some((next_tid, next_base));
        guard.effective_prio = eff;
        Some((next_tid, eff))
    }

    /// Returns the current owner's effective priority (`0` when unlocked).
    pub fn owner_effective_prio(&self) -> u8 {
        self.inner.lock_save_irq().effective_prio
    }
}

impl<CPU: CpuOps> Default for PiMutex<CPU> {
    fn default() -> Self {
        Self::new()
    }
}
