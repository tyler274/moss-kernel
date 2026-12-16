//! Atomic and interior-mutability shim for `libkernel-sync`.
//!
//! Under normal builds (`not(all(test, loom))`), re-exports `core` primitives
//! with zero overhead (`#![no_std]`). Under `RUSTFLAGS="--cfg loom"`, routes
//! [`SpinLockIrq`] atomics, `UnsafeCell`, and spin-loop hints to `loom` so
//! Loom exhaustively model-checks the production sync primitives.

#[cfg(not(loom))]
mod imp {
    pub(crate) use core::hint::spin_loop;
    pub(crate) use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

    #[repr(transparent)]
    pub(crate) struct UnsafeCell<T: ?Sized>(core::cell::UnsafeCell<T>);

    impl<T> UnsafeCell<T> {
        #[inline]
        pub(crate) const fn new(data: T) -> Self {
            Self(core::cell::UnsafeCell::new(data))
        }

        #[inline]
        pub(crate) fn into_inner(self) -> T {
            self.0.into_inner()
        }
    }

    impl<T: ?Sized> UnsafeCell<T> {
        #[inline]
        pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            f(self.0.get())
        }

        #[inline]
        pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }
}

#[cfg(loom)]
mod imp {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

    #[inline]
    pub(crate) fn spin_loop() {
        loom::thread::yield_now();
    }

    pub(crate) struct UnsafeCell<T: ?Sized>(loom::cell::UnsafeCell<T>);

    impl<T> UnsafeCell<T> {
        #[inline]
        pub(crate) fn new(data: T) -> Self {
            Self(loom::cell::UnsafeCell::new(data))
        }

        #[inline]
        pub(crate) fn into_inner(self) -> T {
            // `loom::cell::UnsafeCell` doesn't expose `into_inner`; move out via `with_mut`.
            // Wait: `loom::cell::UnsafeCell::into_inner` DOES exist in loom 0.7!
            self.0.into_inner()
        }
    }

    impl<T: ?Sized> UnsafeCell<T> {
        #[inline]
        pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            self.0.with(f)
        }

        #[inline]
        pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            self.0.with_mut(f)
        }
    }
}

pub(crate) use imp::{
    AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, UnsafeCell, spin_loop,
};
