//! Pure-safe LinuxKPI synchronization primitive state machines.

use crate::errno::{EBUSY, EDEADLK, EINVAL, EPERM, LinuxErrno};

/// Sentinel `done` count set by `complete_all` (matches Linux `UINT_MAX / 2`).
pub const COMPLETION_ALL_DONE: u32 = u32::MAX / 2;

/// State model for Linux `struct completion`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    done: u32,
    waiters: u32,
}

impl Default for Completion {
    fn default() -> Self {
        Self::new()
    }
}

impl Completion {
    /// Creates an incomplete `Completion`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            done: 0,
            waiters: 0,
        }
    }

    /// Returns the current completion counter.
    #[must_use]
    pub const fn done_count(self) -> u32 {
        self.done
    }

    /// Returns the number of queued waiters.
    #[must_use]
    pub const fn waiter_count(self) -> u32 {
        self.waiters
    }

    /// Returns `true` when at least one completion signal is available.
    #[must_use]
    pub const fn is_done(self) -> bool {
        self.done > 0
    }

    /// Resets the completion (`reinit_completion`).
    pub fn reinit(&mut self) {
        self.done = 0;
    }

    /// Signals one waiter (`complete`). Saturates at `COMPLETION_ALL_DONE`.
    pub fn complete(&mut self) {
        if self.done < COMPLETION_ALL_DONE {
            self.done = self.done.saturating_add(1).min(COMPLETION_ALL_DONE);
        }
        if self.waiters > 0 {
            self.waiters -= 1;
        }
    }

    /// Signals all current and future waiters until [`Completion::reinit`].
    pub fn complete_all(&mut self) {
        self.done = COMPLETION_ALL_DONE;
        self.waiters = 0;
    }

    /// Attempts to consume one completion without blocking (`try_wait_for_completion`).
    pub fn try_wait(&mut self) -> bool {
        if self.done == 0 {
            return false;
        }
        if self.done != COMPLETION_ALL_DONE {
            self.done -= 1;
        }
        true
    }

    /// Registers a blocking waiter if not yet signaled; returns `true` if the
    /// caller completed immediately without waiting.
    pub fn wait_or_enqueue(&mut self) -> bool {
        if self.try_wait() {
            return true;
        }
        self.waiters = self.waiters.saturating_add(1);
        false
    }
}

/// Ownership state model for Linux `struct mutex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MutexState {
    owner: Option<u32>,
}

impl MutexState {
    /// Creates an unlocked mutex state.
    #[must_use]
    pub const fn new() -> Self {
        Self { owner: None }
    }

    /// Returns the current holder thread/context ID, if locked.
    #[must_use]
    pub const fn owner(self) -> Option<u32> {
        self.owner
    }

    /// Attempts to acquire the mutex for non-zero `caller`.
    pub fn try_lock(&mut self, caller: u32) -> Result<(), LinuxErrno> {
        if caller == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        match self.owner {
            None => {
                self.owner = Some(caller);
                Ok(())
            }
            Some(cur) if cur == caller => Err(LinuxErrno::new(EDEADLK).unwrap()),
            Some(_) => Err(LinuxErrno::new(EBUSY).unwrap()),
        }
    }

    /// Releases the mutex held by `caller`.
    pub fn unlock(&mut self, caller: u32) -> Result<(), LinuxErrno> {
        match self.owner {
            Some(cur) if cur == caller => {
                self.owner = None;
                Ok(())
            }
            _ => Err(LinuxErrno::new(EPERM).unwrap()),
        }
    }
}

/// Ownership state model for Linux `rwlock_t` / `rw_semaphore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RwLockState {
    readers: u32,
    writer: Option<u32>,
}

impl RwLockState {
    /// Creates an unlocked read-write lock state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            readers: 0,
            writer: None,
        }
    }

    /// Current shared reader count.
    #[must_use]
    pub const fn readers(self) -> u32 {
        self.readers
    }

    /// Current exclusive writer owner, if any.
    #[must_use]
    pub const fn writer(self) -> Option<u32> {
        self.writer
    }

    /// Acquires a shared read lock.
    pub fn try_read_lock(&mut self) -> Result<(), LinuxErrno> {
        if self.writer.is_some() {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.readers = self
            .readers
            .checked_add(1)
            .ok_or_else(|| LinuxErrno::new(EBUSY).unwrap())?;
        Ok(())
    }

    /// Releases a shared read lock.
    pub fn read_unlock(&mut self) -> Result<(), LinuxErrno> {
        if self.readers == 0 || self.writer.is_some() {
            return Err(LinuxErrno::new(EPERM).unwrap());
        }
        self.readers -= 1;
        Ok(())
    }

    /// Acquires an exclusive write lock for non-zero `caller`.
    pub fn try_write_lock(&mut self, caller: u32) -> Result<(), LinuxErrno> {
        if caller == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.readers > 0 {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        match self.writer {
            None => {
                self.writer = Some(caller);
                Ok(())
            }
            Some(cur) if cur == caller => Err(LinuxErrno::new(EDEADLK).unwrap()),
            Some(_) => Err(LinuxErrno::new(EBUSY).unwrap()),
        }
    }

    /// Releases the exclusive write lock held by `caller`.
    pub fn write_unlock(&mut self, caller: u32) -> Result<(), LinuxErrno> {
        match self.writer {
            Some(cur) if cur == caller => {
                self.writer = None;
                Ok(())
            }
            _ => Err(LinuxErrno::new(EPERM).unwrap()),
        }
    }
}

/// Fixed-capacity wait queue model (`wait_queue_head_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitQueue<const N: usize> {
    slots: [u32; N],
    len: usize,
}

impl<const N: usize> Default for WaitQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WaitQueue<N> {
    /// Creates an empty wait queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [0; N],
            len: 0,
        }
    }

    /// Number of waiting task IDs currently queued.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no tasks are waiting.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Enqueues a non-zero `waiter_id` if not already queued.
    pub fn enqueue(&mut self, waiter_id: u32) -> Result<(), LinuxErrno> {
        if waiter_id == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let mut i = 0;
        while i < self.len {
            if self.slots[i] == waiter_id {
                return Err(LinuxErrno::new(EBUSY).unwrap());
            }
            i += 1;
        }
        if self.len >= N {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.slots[self.len] = waiter_id;
        self.len += 1;
        Ok(())
    }

    /// Wakes the oldest waiter (`wake_up`).
    pub fn wake_one(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let id = self.slots[0];
        let mut i = 1;
        while i < self.len {
            self.slots[i - 1] = self.slots[i];
            i += 1;
        }
        self.len -= 1;
        self.slots[self.len] = 0;
        Some(id)
    }

    /// Wakes all queued waiters and returns how many were awakened (`wake_up_all`).
    pub fn wake_all(&mut self) -> usize {
        let count = self.len;
        let mut i = 0;
        while i < self.len {
            self.slots[i] = 0;
            i += 1;
        }
        self.len = 0;
        count
    }

    /// Removes a specific waiter if present.
    pub fn remove(&mut self, waiter_id: u32) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.slots[i] == waiter_id {
                let mut j = i + 1;
                while j < self.len {
                    self.slots[j - 1] = self.slots[j];
                    j += 1;
                }
                self.len -= 1;
                self.slots[self.len] = 0;
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_lifecycle() {
        let mut c = Completion::new();
        assert!(!c.is_done());
        assert!(!c.try_wait());
        assert!(!c.wait_or_enqueue());
        assert_eq!(c.waiter_count(), 1);
        c.complete();
        assert_eq!(c.waiter_count(), 0);
        assert!(c.try_wait());
        assert!(!c.try_wait());
        c.complete_all();
        assert!(c.try_wait());
        assert!(c.try_wait());
        assert_eq!(c.done_count(), COMPLETION_ALL_DONE);
        c.reinit();
        assert!(!c.is_done());
    }

    #[test]
    fn mutex_and_rwlock_invariants() {
        let mut m = MutexState::new();
        assert_eq!(m.try_lock(0), Err(LinuxErrno::new(EINVAL).unwrap()));
        assert_eq!(m.try_lock(1), Ok(()));
        assert_eq!(m.try_lock(1), Err(LinuxErrno::new(EDEADLK).unwrap()));
        assert_eq!(m.try_lock(2), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert_eq!(m.unlock(2), Err(LinuxErrno::new(EPERM).unwrap()));
        assert_eq!(m.unlock(1), Ok(()));
        assert_eq!(m.try_lock(2), Ok(()));

        let mut rw = RwLockState::new();
        assert_eq!(rw.try_read_lock(), Ok(()));
        assert_eq!(rw.try_read_lock(), Ok(()));
        assert_eq!(rw.try_write_lock(1), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert_eq!(rw.read_unlock(), Ok(()));
        assert_eq!(rw.read_unlock(), Ok(()));
        assert_eq!(rw.read_unlock(), Err(LinuxErrno::new(EPERM).unwrap()));
        assert_eq!(rw.try_write_lock(9), Ok(()));
        assert_eq!(rw.try_read_lock(), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert_eq!(rw.write_unlock(8), Err(LinuxErrno::new(EPERM).unwrap()));
        assert_eq!(rw.write_unlock(9), Ok(()));
    }

    #[test]
    fn wait_queue_fifo_and_remove() {
        let mut q: WaitQueue<4> = WaitQueue::new();
        assert_eq!(q.enqueue(10), Ok(()));
        assert_eq!(q.enqueue(20), Ok(()));
        assert_eq!(q.enqueue(30), Ok(()));
        assert_eq!(q.enqueue(20), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert!(q.remove(20));
        assert!(!q.remove(20));
        assert_eq!(q.wake_one(), Some(10));
        assert_eq!(q.wake_all(), 1);
        assert!(q.is_empty());
    }
}
