//! Pure-safe (`#![forbid(unsafe_code)]`) atomic and spin-gate synchronization shim.
//!
//! Under normal `#![no_std]` and Miri builds (`not(all(test, loom))`), this module uses
//! `core::sync::atomic` and `alloc::sync::Arc` with zero external dependencies and zero `unsafe`.
//! Under `RUSTFLAGS="--cfg loom"` test builds, atomics, `Arc`, and lock gates route to
//! `loom` so DPOR model-checking explores concurrent interleavings deterministically.

#[cfg(not(all(test, loom)))]
mod imp {
    pub(crate) use alloc::sync::Arc;
    pub(crate) use core::hint::spin_loop;
    pub(crate) use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

    /// Pure-safe spinlock gate backed by an `AtomicBool` (`no_std`, zero `unsafe`).
    #[derive(Debug)]
    pub(crate) struct SpinGate {
        locked: AtomicBool,
    }

    impl SpinGate {
        #[must_use]
        pub(crate) const fn new() -> Self {
            Self {
                locked: AtomicBool::new(false),
            }
        }

        pub(crate) fn lock(&self) -> SpinGateGuard<'_> {
            loop {
                if self
                    .locked
                    .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return SpinGateGuard { gate: self };
                }
                while self.locked.load(Ordering::Relaxed) {
                    spin_loop();
                }
            }
        }

        #[allow(dead_code)]
        pub(crate) fn try_lock(&self) -> Option<SpinGateGuard<'_>> {
            if self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                Some(SpinGateGuard { gate: self })
            } else {
                None
            }
        }
    }

    impl Default for SpinGate {
        fn default() -> Self {
            Self::new()
        }
    }

    #[derive(Debug)]
    pub(crate) struct SpinGateGuard<'a> {
        gate: &'a SpinGate,
    }

    impl Drop for SpinGateGuard<'_> {
        fn drop(&mut self) {
            self.gate.locked.store(false, Ordering::Release);
        }
    }

    /// Pure-safe reader-writer gate backed by an `AtomicUsize` (`no_std`, zero `unsafe`).
    #[derive(Debug)]
    pub(crate) struct SpinRwGate {
        state: AtomicUsize,
    }

    const RW_WRITER: usize = 1usize << 30;

    impl SpinRwGate {
        #[must_use]
        pub(crate) const fn new() -> Self {
            Self {
                state: AtomicUsize::new(0),
            }
        }

        pub(crate) fn read(&self) -> SpinReadGuard<'_> {
            loop {
                let cur = self.state.load(Ordering::Relaxed);
                if (cur & RW_WRITER) == 0 && cur < (RW_WRITER - 1) {
                    if self
                        .state
                        .compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        return SpinReadGuard { gate: self };
                    }
                } else {
                    spin_loop();
                }
            }
        }

        pub(crate) fn write(&self) -> SpinWriteGuard<'_> {
            loop {
                if self
                    .state
                    .compare_exchange_weak(0, RW_WRITER, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return SpinWriteGuard { gate: self };
                }
                spin_loop();
            }
        }
    }

    impl Default for SpinRwGate {
        fn default() -> Self {
            Self::new()
        }
    }

    #[derive(Debug)]
    pub(crate) struct SpinReadGuard<'a> {
        gate: &'a SpinRwGate,
    }

    impl Drop for SpinReadGuard<'_> {
        fn drop(&mut self) {
            self.gate.state.fetch_sub(1, Ordering::Release);
        }
    }

    #[derive(Debug)]
    pub(crate) struct SpinWriteGuard<'a> {
        gate: &'a SpinRwGate,
    }

    impl Drop for SpinWriteGuard<'_> {
        fn drop(&mut self) {
            self.gate.state.store(0, Ordering::Release);
        }
    }
}

#[cfg(all(test, loom))]
mod imp {
    pub(crate) use loom::sync::Arc;
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn spin_loop() {
        loom::thread::yield_now();
    }

    /// Loom-backed mutual-exclusion gate eliminating spin-loop state-space explosion.
    #[derive(Debug)]
    pub(crate) struct SpinGate(loom::sync::Mutex<()>);

    impl SpinGate {
        #[must_use]
        pub(crate) fn new() -> Self {
            Self(loom::sync::Mutex::new(()))
        }

        pub(crate) fn lock(&self) -> SpinGateGuard<'_> {
            SpinGateGuard(self.0.lock().expect("loom mutex poisoned"))
        }

        #[allow(dead_code)]
        pub(crate) fn try_lock(&self) -> Option<SpinGateGuard<'_>> {
            self.0.try_lock().ok().map(SpinGateGuard)
        }
    }

    impl Default for SpinGate {
        fn default() -> Self {
            Self::new()
        }
    }

    #[derive(Debug)]
    pub(crate) struct SpinGateGuard<'a>(#[allow(dead_code)] loom::sync::MutexGuard<'a, ()>);

    /// Loom-backed reader-writer gate.
    #[derive(Debug)]
    pub(crate) struct SpinRwGate(loom::sync::RwLock<()>);

    impl SpinRwGate {
        #[must_use]
        pub(crate) fn new() -> Self {
            Self(loom::sync::RwLock::new(()))
        }

        pub(crate) fn read(&self) -> SpinReadGuard<'_> {
            SpinReadGuard(self.0.read().expect("loom rwlock read poisoned"))
        }

        pub(crate) fn write(&self) -> SpinWriteGuard<'_> {
            SpinWriteGuard(self.0.write().expect("loom rwlock write poisoned"))
        }
    }

    impl Default for SpinRwGate {
        fn default() -> Self {
            Self::new()
        }
    }

    #[derive(Debug)]
    pub(crate) struct SpinReadGuard<'a>(#[allow(dead_code)] loom::sync::RwLockReadGuard<'a, ()>);

    #[derive(Debug)]
    pub(crate) struct SpinWriteGuard<'a>(#[allow(dead_code)] loom::sync::RwLockWriteGuard<'a, ()>);
}

#[allow(unused_imports)]
pub(crate) use imp::{
    Arc, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, SpinGate, SpinGateGuard,
    SpinReadGuard, SpinRwGate, SpinWriteGuard, spin_loop,
};
