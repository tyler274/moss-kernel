//! A thread-safe cell that is initialized exactly once.

use core::fmt;

use libkernel_core::CpuOps;

use super::spinlock::SpinLockIrq;

/// A cell which can be written to only once.
///
/// This is a kernel-safe, no_std equivalent of std::sync::OnceLock, built on
/// top of a SpinLock.
pub struct OnceLock<T, CPU: CpuOps> {
    inner: SpinLockIrq<Option<T>, CPU>,
}

impl<T, CPU: CpuOps> OnceLock<T, CPU> {
    /// Creates a new, empty `OnceLock`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        OnceLock {
            inner: SpinLockIrq::new(None),
        }
    }

    /// Creates a new, empty `OnceLock` (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new() -> Self {
        OnceLock {
            inner: SpinLockIrq::new(None),
        }
    }

    /// Gets a reference to the contained value, if it has been initialized.
    pub fn get(&self) -> Option<&T> {
        let guard = self.inner.lock_save_irq();

        if let Some(value) = guard.as_ref() {
            let ptr: *const T = value;
            // SAFETY: Once `self.inner` holds `Some(T)`, it is never cleared or
            // replaced, so extending the lifetime to `&self` cannot dangle or
            // alias a mutable reference.
            Some(unsafe { &*ptr })
        } else {
            None
        }
    }

    /// Gets a mutable reference to the contained value, if it has been
    /// initialized.
    pub fn get_mut(&mut self) -> Option<&mut T> {
        let mut guard = self.inner.lock_save_irq();

        if let Some(value) = guard.as_mut() {
            let ptr: *mut T = value;
            // SAFETY: Once `self.inner` holds `Some(T)`, it is never cleared or
            // replaced, and `&mut self` guarantees exclusive access to the
            // `OnceLock`, so returning `&mut T` tied to `&mut self` is sound.
            Some(unsafe { &mut *ptr })
        } else {
            None
        }
    }

    /// Gets the contained value, or initializes it with a closure if it is empty.
    pub fn get_or_init<F>(&self, f: F) -> &T
    where
        F: FnOnce() -> T,
    {
        if let Some(value) = self.get() {
            return value;
        }

        // The value was not initialized. We need to acquire a full lock
        // to potentially initialize it.
        self.initialize(f)
    }

    #[cold]
    fn initialize<F>(&self, f: F) -> &T
    where
        F: FnOnce() -> T,
    {
        let mut guard = self.inner.lock_save_irq();

        // We must check again! Between our `get()` call and acquiring the lock,
        // another core could have initialized the value. If we don't check
        // again, we would initialize it a second time.
        let value = match *guard {
            Some(ref value) => value,
            None => {
                // It's still None, so we are the first. We run the closure
                // and set the value.
                let new_value = f();
                guard.insert(new_value) // `insert` places the value and returns a &mut to it
            }
        };

        let ptr: *const T = value;
        // SAFETY: `self.inner` holds `Some(T)` permanently once initialized
        // (no API ever removes or replaces it), so extending the lifetime to
        // `&self` cannot dangle or alias a mutable reference.
        unsafe { &*ptr }
    }

    /// Attempts to set the value of the `OnceLock`.
    ///
    /// If the cell is already initialized, the given value is returned in an
    /// `Err`. This is useful for when initialization might fail and you don't
    /// want to use a closure-based approach.
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut guard = self.inner.lock_save_irq();
        if guard.is_some() {
            Err(value)
        } else {
            *guard = Some(value);
            Ok(())
        }
    }
}

impl<T, CPU: CpuOps> Default for OnceLock<T, CPU> {
    fn default() -> Self {
        Self::new()
    }
}

// Implement Debug for nice printing, if the inner type supports it.
impl<T: fmt::Debug, CPU: CpuOps> fmt::Debug for OnceLock<T, CPU> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnceLock")
            .field("inner", &self.get())
            .finish()
    }
}

// SAFETY: Shared references to `OnceLock` can initialize `T` on one thread and
// expose `&T` on others, so `Sync` requires `T: Send + Sync`.
unsafe impl<T: Sync + Send, CPU: CpuOps> Sync for OnceLock<T, CPU> {}
// SAFETY: Moving a `OnceLock<T, CPU>` transfers ownership of any contained `T`,
// which is sound whenever `T: Send`.
unsafe impl<T: Send, CPU: CpuOps> Send for OnceLock<T, CPU> {}
