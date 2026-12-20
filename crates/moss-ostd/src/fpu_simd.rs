//! Non-`Send`, `!Sync` RAII kernel FPU/SIMD section guard and twin-checked
//! SIMD dispatch macro.
//!
//! [`KernelFpuGuard`] enforces nesting, preemption-disable, and IRQ-context
//! invariants through the pure-safe [`FpuState`] state machine and a mockable
//! [`FpuBackend`]:
//!
//! - The guard carries `PhantomData<*mut ()>`, making it unconditionally
//!   `!Send` and `!Sync` so it cannot migrate across threads or CPUs.
//! - Outermost entry (`nesting: 0 -> 1`) disables preemption, checks IRQ
//!   context, and calls [`FpuBackend::save_fpu`]. If saving fails, state and
//!   preemption are rolled back before returning the error.
//! - Nested entries increment `nesting` without issuing redundant save/restore
//!   calls or inflating the net preemption-disable depth.
//! - Outermost drop (`nesting: 1 -> 0`) calls [`FpuBackend::restore_fpu`] and
//!   re-enables preemption.
//! - Entering from IRQ context (`in_irq() == true` or `irq_depth > 0`) fails
//!   closed with [`KernelError::NotPermitted`].
//!
//! [`simd_dispatch!`] defines a runtime-dispatched function that always names
//! a mandatory `scalar:` reference twin alongside its `simd:` candidate arms.

#![forbid(unsafe_code)]

use core::marker::PhantomData;

use libkernel_core::error::{KernelError, Result};

/// Tracked per-CPU state machine for nested kernel FPU/SIMD sections.
///
/// # Invariants
///
/// When [`check_invariants`](Self::check_invariants) holds:
/// - If `nesting == 0`: `!saved && !preempt_disabled && save_count == restore_count`.
/// - If `nesting > 0`: `saved && preempt_disabled && save_count == restore_count + 1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpuState {
    nesting: usize,
    irq_depth: usize,
    preempt_disabled: bool,
    saved: bool,
    save_count: u64,
    restore_count: u64,
}

impl FpuState {
    /// Creates an idle initial FPU state outside any section or IRQ context.
    #[inline]
    pub const fn new() -> Self {
        Self {
            nesting: 0,
            irq_depth: 0,
            preempt_disabled: false,
            saved: false,
            save_count: 0,
            restore_count: 0,
        }
    }

    /// Current nesting depth of active kernel FPU sections.
    #[inline]
    pub const fn nesting(&self) -> usize {
        self.nesting
    }

    /// Returns `true` if at least one kernel FPU section is active.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.nesting > 0
    }

    /// Returns `true` if preemption is currently disabled by the active FPU
    /// section.
    #[inline]
    pub const fn is_preempt_disabled(&self) -> bool {
        self.preempt_disabled
    }

    /// Current tracked IRQ nesting depth.
    #[inline]
    pub const fn irq_depth(&self) -> usize {
        self.irq_depth
    }

    /// Returns `true` if execution is currently tracked as inside an IRQ.
    #[inline]
    pub const fn in_irq(&self) -> bool {
        self.irq_depth > 0
    }

    /// Returns `true` if an outer FPU register context is currently saved.
    #[inline]
    pub const fn is_saved(&self) -> bool {
        self.saved
    }

    /// Total committed FPU save operations since initialization.
    #[inline]
    pub const fn save_count(&self) -> u64 {
        self.save_count
    }

    /// Total committed FPU restore operations since initialization.
    #[inline]
    pub const fn restore_count(&self) -> u64 {
        self.restore_count
    }

    /// Checks whether all state-machine invariants currently hold.
    #[inline]
    pub const fn check_invariants(&self) -> bool {
        if self.nesting == 0 {
            !self.saved && !self.preempt_disabled && self.save_count == self.restore_count
        } else {
            self.saved
                && self.preempt_disabled
                && match self.restore_count.checked_add(1) {
                    Some(expected) => expected == self.save_count,
                    None => false,
                }
        }
    }

    /// Tracks entry into an IRQ context.
    ///
    /// Fails closed with [`KernelError::Overflow`] if `irq_depth == usize::MAX`.
    #[inline]
    pub fn enter_irq(&mut self) -> Result<()> {
        self.irq_depth = self.irq_depth.checked_add(1).ok_or(KernelError::Overflow)?;
        Ok(())
    }

    /// Tracks exit from an IRQ context.
    ///
    /// Fails closed with [`KernelError::InvalidValue`] if `irq_depth == 0`.
    #[inline]
    pub fn exit_irq(&mut self) -> Result<()> {
        if self.irq_depth == 0 {
            return Err(KernelError::InvalidValue);
        }
        self.irq_depth -= 1;
        Ok(())
    }

    /// Transitions state for entering a kernel FPU section.
    ///
    /// Returns `Ok(true)` if this was the outermost entry (caller must save the
    /// active FPU register file) and `Ok(false)` if nested inside an active
    /// section. Fails closed without mutating state if currently in IRQ
    /// context, if invariants are broken, or if counters would overflow.
    pub fn try_begin(&mut self) -> Result<bool> {
        if self.irq_depth > 0 {
            return Err(KernelError::NotPermitted);
        }
        if !self.check_invariants() {
            return Err(KernelError::InvalidValue);
        }
        if self.nesting == 0 {
            let next_saves = self
                .save_count
                .checked_add(1)
                .ok_or(KernelError::Overflow)?;
            self.nesting = 1;
            self.preempt_disabled = true;
            self.saved = true;
            self.save_count = next_saves;
            Ok(true)
        } else {
            let next_nesting = self.nesting.checked_add(1).ok_or(KernelError::Overflow)?;
            self.nesting = next_nesting;
            Ok(false)
        }
    }

    /// Rolls back an outermost [`try_begin`](Self::try_begin) when saving the
    /// hardware FPU context failed.
    ///
    /// Restores the idle state (`nesting == 0`, `saved == false`,
    /// `preempt_disabled == false`) without incrementing `restore_count`.
    pub fn rollback_outer_begin(&mut self) -> Result<()> {
        if self.nesting != 1 || !self.saved || !self.preempt_disabled || !self.check_invariants() {
            return Err(KernelError::InvalidValue);
        }
        self.nesting = 0;
        self.preempt_disabled = false;
        self.saved = false;
        self.save_count -= 1;
        Ok(())
    }

    /// Transitions state for leaving a kernel FPU section.
    ///
    /// Returns `Ok(true)` if this was the outermost exit (caller must restore
    /// the saved FPU register file and re-enable preemption) and `Ok(false)` if
    /// still nested. Fails closed without mutating state if `nesting == 0` or
    /// invariants are violated.
    pub fn end(&mut self) -> Result<bool> {
        if self.nesting == 0 || !self.check_invariants() {
            return Err(KernelError::InvalidValue);
        }
        if self.nesting == 1 {
            let next_restores = self
                .restore_count
                .checked_add(1)
                .ok_or(KernelError::Overflow)?;
            self.nesting = 0;
            self.preempt_disabled = false;
            self.saved = false;
            self.restore_count = next_restores;
            Ok(true)
        } else {
            self.nesting -= 1;
            Ok(false)
        }
    }
}

/// Architecture backend for per-CPU kernel FPU/SIMD state management.
///
/// Production implementations wrap per-CPU state and architecture instructions
/// (`xsave`/`xrstor` on x86_64, `fpsimd` save/restore on ARM64). Host tests
/// supply pure-safe mock backends.
pub trait FpuBackend {
    /// Returns `true` if the current CPU is executing in an IRQ or exception
    /// context where kernel FPU use is forbidden.
    fn in_irq(&self) -> bool;

    /// Disables preemption on the current CPU.
    fn disable_preempt(&self);

    /// Re-enables preemption on the current CPU.
    fn enable_preempt(&self);

    /// Saves the active FPU/SIMD register state into per-CPU storage.
    fn save_fpu(&self) -> Result<()>;

    /// Restores the previously saved FPU/SIMD register state.
    fn restore_fpu(&self);

    /// Grants exclusive mutable access to this CPU's tracked [`FpuState`].
    fn with_state_mut<R>(&self, f: impl FnOnce(&mut FpuState) -> R) -> R;
}

/// Non-`Send`, `!Sync` RAII guard covering an active kernel FPU/SIMD section.
///
/// Holding this guard guarantees preemption is disabled and the outer FPU
/// context has been saved on the outermost entry. Dropping the outermost guard
/// restores the FPU context and re-enables preemption.
pub struct KernelFpuGuard<'a, B: FpuBackend> {
    backend: &'a B,
    outermost: bool,
    nesting: usize,
    _not_send_sync: PhantomData<*mut ()>,
}

impl<'a, B: FpuBackend> KernelFpuGuard<'a, B> {
    /// Enters a kernel FPU/SIMD section on `backend`.
    ///
    /// Fails closed with [`KernelError::NotPermitted`] if executing in IRQ
    /// context. If [`FpuBackend::save_fpu`] fails on the outermost entry, both
    /// [`FpuState`] and preemption are rolled back before returning the error.
    pub fn begin(backend: &'a B) -> Result<Self> {
        if backend.in_irq() {
            return Err(KernelError::NotPermitted);
        }
        backend.disable_preempt();
        if backend.in_irq() {
            backend.enable_preempt();
            return Err(KernelError::NotPermitted);
        }

        let (outermost, nesting) = match backend.with_state_mut(|state| {
            let is_outer = state.try_begin()?;
            Ok((is_outer, state.nesting()))
        }) {
            Ok(pair) => pair,
            Err(err) => {
                backend.enable_preempt();
                return Err(err);
            }
        };

        if outermost {
            if let Err(err) = backend.save_fpu() {
                let _ = backend.with_state_mut(FpuState::rollback_outer_begin);
                backend.enable_preempt();
                return Err(err);
            }
        } else {
            // The outermost guard already holds the single net preemption
            // disable for the entire nested stack.
            backend.enable_preempt();
        }

        Ok(Self {
            backend,
            outermost,
            nesting,
            _not_send_sync: PhantomData,
        })
    }

    /// Returns `true` if this guard performed the outermost entry and will
    /// restore FPU state and re-enable preemption on drop.
    #[inline]
    pub const fn is_outermost(&self) -> bool {
        self.outermost
    }

    /// Nesting depth observed when this guard was acquired (`1` for outermost).
    #[inline]
    pub const fn nesting(&self) -> usize {
        self.nesting
    }

    /// Returns `true` if `backend` currently has an active kernel FPU section.
    #[inline]
    pub fn in_section(backend: &B) -> bool {
        backend.with_state_mut(|state| state.is_active())
    }
}

impl<B: FpuBackend> Drop for KernelFpuGuard<'_, B> {
    fn drop(&mut self) {
        if let Ok(true) = self.backend.with_state_mut(FpuState::end) {
            self.backend.restore_fpu();
            self.backend.enable_preempt();
        }
    }
}

/// Runs `f` inside a [`KernelFpuGuard`], guaranteeing FPU state restoration on
/// normal return.
#[inline]
pub fn with_kernel_fpu<B: FpuBackend, R>(
    backend: &B,
    f: impl FnOnce(&KernelFpuGuard<'_, B>) -> R,
) -> Result<R> {
    let guard = KernelFpuGuard::begin(backend)?;
    Ok(f(&guard))
}

/// Executes both a scalar reference function and a SIMD candidate on the same
/// `Copy` input, asserting identical output and returning the result.
#[inline]
pub fn assert_simd_matches_scalar<T: Copy, R: PartialEq + core::fmt::Debug>(
    input: T,
    scalar: impl FnOnce(T) -> R,
    simd: impl FnOnce(T) -> R,
) -> R {
    let expected = scalar(input);
    let actual = simd(input);
    assert_eq!(actual, expected, "SIMD output diverged from scalar twin");
    actual
}

/// Declares a runtime-dispatched SIMD function that requires an explicit
/// `scalar:` reference twin.
///
/// The macro evaluates `simd:` predicates in order and invokes the first
/// matching SIMD implementation, falling back to `scalar:` when none match.
/// An optional `args: (...)` clause selects which parameters are forwarded to
/// both the scalar and SIMD implementations (useful when a capability struct is
/// passed solely for dispatch). Adding `twin_check: true` emits a companion
/// `<name>_check_twin` helper that runs both the dispatched path and the scalar
/// twin and asserts equality.
///
/// # Example
///
/// ```
/// use moss_ostd::simd_dispatch;
///
/// fn add_scalar(x: u32) -> u32 { x.wrapping_add(1) }
/// fn add_simd(x: u32) -> u32 { x.wrapping_add(1) }
///
/// simd_dispatch! {
///     /// Increments `x` using SIMD when `use_simd` is true.
///     pub fn add_one(use_simd: bool, x: u32) -> u32 {
///         scalar: add_scalar,
///         simd: [
///             use_simd => add_simd,
///         ],
///         args: (x),
///         twin_check: true,
///     }
/// }
///
/// assert_eq!(add_one(false, 41), 42);
/// assert_eq!(add_one_check_twin(true, 41), 42);
/// ```
#[macro_export]
macro_rules! simd_dispatch {
    (
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> $ret:ty {
            scalar: $scalar:path,
            simd: [ $( $pred:expr => $simd:path ),* $(,)? ] $(,)?
        }
    ) => {
        $crate::simd_dispatch! {
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret {
                scalar: $scalar,
                simd: [ $( $pred => $simd ),* ],
                args: ( $( $arg ),* ),
            }
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> $ret:ty {
            scalar: $scalar:path,
            simd: [ $( $pred:expr => $simd:path ),* $(,)? ],
            args: ( $( $call_arg:expr ),* $(,)? ) $(,)?
        }
    ) => {
        $(#[$meta])*
        #[inline]
        $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret {
            $crate::simd_dispatch!(@select $scalar; ( $( $call_arg ),* ); $( $pred => $simd ),*)
        }
    };
    (@select $scalar:path; $args:tt; $pred:expr => $simd:path $(, $rest_pred:expr => $rest_simd:path)*) => {
        if $pred {
            $crate::simd_dispatch!(@call $simd, $args)
        } else {
            $crate::simd_dispatch!(@select $scalar; $args; $( $rest_pred => $rest_simd ),*)
        }
    };
    (@select $scalar:path; $args:tt;) => {
        $crate::simd_dispatch!(@call $scalar, $args)
    };
    (@call $func:path, ( $( $call_arg:expr ),* $(,)? )) => {
        $func ( $( $call_arg ),* )
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> $ret:ty {
            scalar: $scalar:path,
            simd: [ $( $pred:expr => $simd:path ),* $(,)? ],
            twin_check: true $(,)?
        }
    ) => {
        $crate::simd_dispatch! {
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret {
                scalar: $scalar,
                simd: [ $( $pred => $simd ),* ],
                args: ( $( $arg ),* ),
                twin_check: true,
            }
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> $ret:ty {
            scalar: $scalar:path,
            simd: [ $( $pred:expr => $simd:path ),* $(,)? ],
            args: ( $( $call_arg:expr ),* $(,)? ),
            twin_check: true $(,)?
        }
    ) => {
        $crate::simd_dispatch! {
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret {
                scalar: $scalar,
                simd: [ $( $pred => $simd ),* ],
                args: ( $( $call_arg ),* ),
            }
        }

        $crate::__paste::paste! {
            /// Executes both the dispatched implementation and its scalar
            /// reference twin, asserting identical output.
            #[inline]
            $vis fn [<$name _check_twin>] ( $( $arg : $arg_ty ),* ) -> $ret
            where
                $ret: ::core::cmp::PartialEq + ::core::fmt::Debug,
            {
                let expected = $scalar ( $( $call_arg ),* );
                let actual = $name ( $( $arg ),* );
                ::core::assert_eq!(actual, expected, "SIMD output diverged from scalar twin");
                actual
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};

    struct MockFpuBackend {
        state: RefCell<FpuState>,
        hw_irq: Cell<bool>,
        preempt_depth: Cell<usize>,
        saves: Cell<u64>,
        restores: Cell<u64>,
        fail_save: Cell<bool>,
    }

    impl MockFpuBackend {
        const fn new() -> Self {
            Self {
                state: RefCell::new(FpuState::new()),
                hw_irq: Cell::new(false),
                preempt_depth: Cell::new(0),
                saves: Cell::new(0),
                restores: Cell::new(0),
                fail_save: Cell::new(false),
            }
        }
    }

    impl FpuBackend for MockFpuBackend {
        fn in_irq(&self) -> bool {
            self.hw_irq.get() || self.state.borrow().in_irq()
        }

        fn disable_preempt(&self) {
            self.preempt_depth.set(self.preempt_depth.get() + 1);
        }

        fn enable_preempt(&self) {
            let cur = self.preempt_depth.get();
            assert!(cur > 0, "preempt_depth underflow");
            self.preempt_depth.set(cur - 1);
        }

        fn save_fpu(&self) -> Result<()> {
            if self.fail_save.replace(false) {
                return Err(KernelError::InUse);
            }
            self.saves.set(self.saves.get() + 1);
            Ok(())
        }

        fn restore_fpu(&self) {
            self.restores.set(self.restores.get() + 1);
        }

        fn with_state_mut<R>(&self, f: impl FnOnce(&mut FpuState) -> R) -> R {
            let mut state = self.state.borrow_mut();
            f(&mut state)
        }
    }

    // Zero-dependency compile-time proof that `KernelFpuGuard` is `!Send` and
    // `!Sync`. If the guard ever implemented `Send` or `Sync`, the trait method
    // call would become ambiguous between the blanket `()` impl and the
    // `Invalid` impl and fail to compile.
    #[test]
    fn guard_is_not_send_and_not_sync() {
        struct Invalid;

        trait CheckNotSend<A> {
            fn assert_not_send() {}
        }
        impl<T: ?Sized> CheckNotSend<()> for T {}
        impl<T: ?Sized + Send> CheckNotSend<Invalid> for T {}

        trait CheckNotSync<A> {
            fn assert_not_sync() {}
        }
        impl<T: ?Sized> CheckNotSync<()> for T {}
        impl<T: ?Sized + Sync> CheckNotSync<Invalid> for T {}

        let _ = KernelFpuGuard::<'_, MockFpuBackend>::assert_not_send;
        let _ = KernelFpuGuard::<'_, MockFpuBackend>::assert_not_sync;
    }

    #[test]
    fn nested_guard_saves_and_restores_once_with_balanced_preempt() {
        let backend = MockFpuBackend::new();
        assert!(!KernelFpuGuard::in_section(&backend));
        assert_eq!(backend.preempt_depth.get(), 0);

        {
            let g1 = KernelFpuGuard::begin(&backend).unwrap();
            assert!(g1.is_outermost());
            assert_eq!(g1.nesting(), 1);
            assert!(KernelFpuGuard::in_section(&backend));
            assert_eq!(backend.preempt_depth.get(), 1);
            assert_eq!(backend.saves.get(), 1);
            assert_eq!(backend.restores.get(), 0);

            {
                let g2 = KernelFpuGuard::begin(&backend).unwrap();
                assert!(!g2.is_outermost());
                assert_eq!(g2.nesting(), 2);
                assert_eq!(backend.preempt_depth.get(), 1);
                assert_eq!(backend.saves.get(), 1);
                assert_eq!(backend.restores.get(), 0);

                {
                    let g3 = KernelFpuGuard::begin(&backend).unwrap();
                    assert!(!g3.is_outermost());
                    assert_eq!(g3.nesting(), 3);
                    assert_eq!(backend.preempt_depth.get(), 1);
                    assert_eq!(backend.saves.get(), 1);
                }

                assert_eq!(backend.restores.get(), 0);
                assert_eq!(backend.preempt_depth.get(), 1);
            }

            assert_eq!(backend.restores.get(), 0);
            assert_eq!(backend.preempt_depth.get(), 1);
        }

        assert!(!KernelFpuGuard::in_section(&backend));
        assert_eq!(backend.preempt_depth.get(), 0);
        assert_eq!(backend.saves.get(), 1);
        assert_eq!(backend.restores.get(), 1);
        assert!(backend.with_state_mut(|s| s.check_invariants()));
    }

    #[test]
    fn irq_context_and_save_failure_roll_back_cleanly() {
        let backend = MockFpuBackend::new();

        // Hardware IRQ blocks entry.
        backend.hw_irq.set(true);
        assert_eq!(
            KernelFpuGuard::begin(&backend).err(),
            Some(KernelError::NotPermitted)
        );
        assert_eq!(backend.preempt_depth.get(), 0);
        assert_eq!(backend.saves.get(), 0);
        backend.hw_irq.set(false);

        // State-machine IRQ blocks entry.
        backend.with_state_mut(|s| s.enter_irq().unwrap());
        assert_eq!(
            KernelFpuGuard::begin(&backend).err(),
            Some(KernelError::NotPermitted)
        );
        assert_eq!(backend.preempt_depth.get(), 0);
        assert_eq!(backend.saves.get(), 0);
        backend.with_state_mut(|s| s.exit_irq().unwrap());
        assert_eq!(
            backend.with_state_mut(FpuState::exit_irq),
            Err(KernelError::InvalidValue)
        );

        // Save failure rolls back state and re-enables preemption.
        backend.fail_save.set(true);
        assert_eq!(
            KernelFpuGuard::begin(&backend).err(),
            Some(KernelError::InUse)
        );
        assert_eq!(backend.preempt_depth.get(), 0);
        assert_eq!(backend.saves.get(), 0);
        assert_eq!(backend.restores.get(), 0);
        assert!(backend.with_state_mut(|s| s.check_invariants() && !s.is_active()));
        assert_eq!(backend.with_state_mut(|s| s.save_count()), 0);

        // Subsequent entry succeeds normally.
        let out = with_kernel_fpu(&backend, |g| {
            assert!(g.is_outermost());
            42
        })
        .unwrap();
        assert_eq!(out, 42);
        assert_eq!(backend.saves.get(), 1);
        assert_eq!(backend.restores.get(), 1);
        assert_eq!(backend.preempt_depth.get(), 0);
    }

    #[test]
    fn illegal_state_transitions_fail_closed() {
        let mut s = FpuState::new();
        assert_eq!(s.end(), Err(KernelError::InvalidValue));
        assert_eq!(s.rollback_outer_begin(), Err(KernelError::InvalidValue));
        assert!(s.check_invariants());

        // Nesting overflow rejected without wrapping.
        s.nesting = usize::MAX;
        s.preempt_disabled = true;
        s.saved = true;
        s.save_count = 1;
        assert_eq!(s.try_begin(), Err(KernelError::Overflow));
        assert_eq!(s.nesting(), usize::MAX);
        assert!(s.check_invariants());

        // Save-count overflow rejected at idle.
        let mut s2 = FpuState::new();
        s2.save_count = u64::MAX;
        s2.restore_count = u64::MAX;
        assert_eq!(s2.try_begin(), Err(KernelError::Overflow));
        assert!(!s2.is_active());
        assert!(s2.check_invariants());
    }

    #[derive(Clone, Copy)]
    struct MockCaps {
        fast: bool,
        wide: bool,
    }

    fn fold_xor_scalar(data: &[u8]) -> u8 {
        data.iter().fold(0u8, |acc, &b| acc ^ b)
    }

    fn fold_xor_wide(data: &[u8]) -> u8 {
        data.iter().fold(0u8, |acc, &b| acc ^ b)
    }

    fn fold_xor_fast(data: &[u8]) -> u8 {
        data.iter().fold(0u8, |acc, &b| acc ^ b)
    }

    simd_dispatch! {
        fn fold_xor(caps: MockCaps, data: &[u8]) -> u8 {
            scalar: fold_xor_scalar,
            simd: [
                caps.wide => fold_xor_wide,
                caps.fast => fold_xor_fast,
            ],
            args: (data),
            twin_check: true,
        }
    }

    fn tag_scalar(_x: u8) -> &'static str {
        "scalar"
    }
    fn tag_fast(_x: u8) -> &'static str {
        "fast"
    }
    fn tag_wide(_x: u8) -> &'static str {
        "wide"
    }

    simd_dispatch! {
        fn pick_backend(caps: MockCaps, x: u8) -> &'static str {
            scalar: tag_scalar,
            simd: [
                caps.wide => tag_wide,
                caps.fast => tag_fast,
            ],
            args: (x),
        }
    }

    #[test]
    fn simd_dispatch_macro_and_twin_helper() {
        let sample = [0x12u8, 0x34, 0x56, 0x78];
        for (wide, fast, expected_tag) in [
            (false, false, "scalar"),
            (false, true, "fast"),
            (true, false, "wide"),
            (true, true, "wide"),
        ] {
            let caps = MockCaps { fast, wide };
            assert_eq!(pick_backend(caps, 0), expected_tag);
            let got = fold_xor_check_twin(caps, &sample);
            assert_eq!(got, fold_xor_scalar(&sample));
        }

        let got = assert_simd_matches_scalar(&sample[..], fold_xor_scalar, fold_xor_wide);
        assert_eq!(got, 0x12 ^ 0x34 ^ 0x56 ^ 0x78);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_fpu_state_machine_invariants() {
        let mut state = FpuState::new();
        assert!(state.check_invariants());

        for _ in 0..8 {
            let op_raw: u8 = kani::any();
            match op_raw % 5 {
                0 => {
                    let was_in_irq = state.in_irq();
                    let was_nesting = state.nesting();
                    match state.try_begin() {
                        Ok(is_outer) => {
                            assert!(!was_in_irq);
                            assert_eq!(is_outer, was_nesting == 0);
                            assert_eq!(state.nesting(), was_nesting + 1);
                            assert!(state.is_saved());
                            assert!(state.is_preempt_disabled());
                        }
                        Err(KernelError::NotPermitted) => {
                            assert!(was_in_irq);
                            assert_eq!(state.nesting(), was_nesting);
                        }
                        Err(_) => unreachable!(),
                    }
                }
                1 => {
                    let was_nesting = state.nesting();
                    match state.end() {
                        Ok(is_outer) => {
                            assert!(was_nesting > 0);
                            assert_eq!(is_outer, was_nesting == 1);
                            assert_eq!(state.nesting(), was_nesting - 1);
                        }
                        Err(KernelError::InvalidValue) => {
                            assert_eq!(was_nesting, 0);
                        }
                        Err(_) => unreachable!(),
                    }
                }
                2 => {
                    assert!(state.enter_irq().is_ok());
                }
                3 => {
                    let was_irq = state.irq_depth();
                    let res = state.exit_irq();
                    assert_eq!(res.is_ok(), was_irq > 0);
                }
                _ => {
                    let can_rollback = state.nesting() == 1;
                    let saves_before = state.save_count();
                    let res = state.rollback_outer_begin();
                    assert_eq!(res.is_ok(), can_rollback);
                    if can_rollback {
                        assert_eq!(state.nesting(), 0);
                        assert!(!state.is_saved());
                        assert!(!state.is_preempt_disabled());
                        assert_eq!(state.save_count(), saves_before - 1);
                    }
                }
            }
            assert!(state.check_invariants());
        }
    }

    #[kani::proof]
    fn kani_fpu_state_overflow_guards() {
        let mut nested = FpuState::new();
        nested.nesting = usize::MAX;
        nested.preempt_disabled = true;
        nested.saved = true;
        nested.save_count = 1;
        assert!(nested.check_invariants());
        assert_eq!(nested.try_begin(), Err(KernelError::Overflow));
        assert_eq!(nested.nesting(), usize::MAX);
        assert!(nested.check_invariants());

        let mut saves_full = FpuState::new();
        saves_full.save_count = u64::MAX;
        saves_full.restore_count = u64::MAX;
        assert!(saves_full.check_invariants());
        assert_eq!(saves_full.try_begin(), Err(KernelError::Overflow));
        assert_eq!(saves_full.nesting(), 0);
        assert!(saves_full.check_invariants());
    }
}
