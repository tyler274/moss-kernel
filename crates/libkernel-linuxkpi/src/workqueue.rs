//! Bounded FIFO LinuxKPI `workqueue_struct` state model.

use crate::errno::{EBUSY, EINVAL, ENOSPC, LinuxErrno};

/// Lifecycle state of a work item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkState {
    /// Not queued and not running.
    Idle,
    /// Queued for worker execution.
    Pending,
    /// Currently executing on a worker.
    Running,
}

/// Bounded FIFO work queue model with duplicate suppression and cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkQueue<const N: usize> {
    pending: [u32; N],
    len: usize,
    running: Option<u32>,
    completed: u64,
}

impl<const N: usize> Default for WorkQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WorkQueue<N> {
    /// Creates an empty work queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: [0; N],
            len: 0,
            running: None,
            completed: 0,
        }
    }

    /// Number of pending work items.
    #[must_use]
    pub const fn pending_len(&self) -> usize {
        self.len
    }

    /// Currently running item ID, if any.
    #[must_use]
    pub const fn running_item(&self) -> Option<u32> {
        self.running
    }

    /// Total number of completed work items.
    #[must_use]
    pub const fn completed_count(&self) -> u64 {
        self.completed
    }

    /// Returns the lifecycle state of `item_id`.
    #[must_use]
    pub fn state_of(&self, item_id: u32) -> WorkState {
        if self.running == Some(item_id) {
            return WorkState::Running;
        }
        let mut i = 0;
        while i < self.len {
            if self.pending[i] == item_id {
                return WorkState::Pending;
            }
            i += 1;
        }
        WorkState::Idle
    }

    /// Queues a non-zero `item_id` (`queue_work`). Duplicate pending items
    /// return `Ok(false)` matching Linux semantics.
    pub fn schedule(&mut self, item_id: u32) -> Result<bool, LinuxErrno> {
        if item_id == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let mut i = 0;
        while i < self.len {
            if self.pending[i] == item_id {
                return Ok(false);
            }
            i += 1;
        }
        if self.len >= N {
            return Err(LinuxErrno::new(ENOSPC).unwrap());
        }
        self.pending[self.len] = item_id;
        self.len += 1;
        Ok(true)
    }

    /// Dispatches the oldest pending item when no worker is currently active.
    pub fn pop_next(&mut self) -> Result<Option<u32>, LinuxErrno> {
        if self.running.is_some() {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        if self.len == 0 {
            return Ok(None);
        }
        let id = self.pending[0];
        let mut i = 1;
        while i < self.len {
            self.pending[i - 1] = self.pending[i];
            i += 1;
        }
        self.len -= 1;
        self.pending[self.len] = 0;
        self.running = Some(id);
        Ok(Some(id))
    }

    /// Marks the currently running item as finished.
    pub fn complete(&mut self, item_id: u32) -> Result<(), LinuxErrno> {
        if self.running != Some(item_id) {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.running = None;
        self.completed = self.completed.saturating_add(1);
        Ok(())
    }

    /// Cancels a pending item (`cancel_work`). Fails with `EBUSY` if running.
    pub fn cancel(&mut self, item_id: u32) -> Result<bool, LinuxErrno> {
        if self.running == Some(item_id) {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        let mut i = 0;
        while i < self.len {
            if self.pending[i] == item_id {
                let mut j = i + 1;
                while j < self.len {
                    self.pending[j - 1] = self.pending[j];
                    j += 1;
                }
                self.len -= 1;
                self.pending[self.len] = 0;
                return Ok(true);
            }
            i += 1;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_dedup_dispatch_cancel() {
        let mut wq: WorkQueue<4> = WorkQueue::new();
        assert_eq!(wq.schedule(0), Err(LinuxErrno::new(EINVAL).unwrap()));
        assert_eq!(wq.schedule(1), Ok(true));
        assert_eq!(wq.schedule(1), Ok(false));
        assert_eq!(wq.schedule(2), Ok(true));
        assert_eq!(wq.state_of(1), WorkState::Pending);
        assert_eq!(wq.pop_next(), Ok(Some(1)));
        assert_eq!(wq.state_of(1), WorkState::Running);
        assert_eq!(wq.cancel(1), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert_eq!(wq.cancel(2), Ok(true));
        assert_eq!(wq.cancel(2), Ok(false));
        assert_eq!(wq.complete(1), Ok(()));
        assert_eq!(wq.completed_count(), 1);
        assert_eq!(wq.pop_next(), Ok(None));
    }
}
