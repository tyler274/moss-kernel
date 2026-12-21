//! Runtime execution policy, `W^X` seal state machine, and JIT image descriptors.
//!
//! Designed for fail-closed gating and direct handoff to `moss-ostd` `W^X` page
//! mappings and `M8.6b` HVCI `VTL1` code-integrity sign-off. No state or
//! transition in this module permits simultaneous write and execute permissions.

use alloc::vec::Vec;
use core::fmt;

use libkernel_bpf::IsaError;

use crate::backend::Relocation;

/// Default maximum emitted JIT machine-code size (256 KiB).
pub const DEFAULT_MAX_JIT_BYTES: usize = 262_144;

/// Default maximum BPF private stack frame size accepted by the JIT (64 KiB).
pub const DEFAULT_MAX_JIT_STACK_SIZE: usize = 65_536;

/// Target architecture identifier for a JIT backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitArch {
    /// AMD64 / x86_64 (primary Zen 5 backend).
    X86_64,
    /// AArch64 / ARM64 (M11 scaffold).
    Aarch64,
    /// RV64GC / RISC-V 64-bit (M11 scaffold).
    Riscv64,
}

impl fmt::Display for JitArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86_64 => write!(f, "x86_64"),
            Self::Aarch64 => write!(f, "aarch64"),
            Self::Riscv64 => write!(f, "riscv64"),
        }
    }
}

/// OpenBSD-style runtime policy governing eBPF execution and JIT hardening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BpfJitPolicy {
    /// Emit native code with CET `ENDBR64`, constant blinding, Spectre v1
    /// `LFENCE` barriers, strict `W^X` sealing, and `VTL1` sign-off metadata.
    #[default]
    Strict,
    /// Emit native code without constant blinding or `LFENCE` barriers for
    /// explicitly trusted workloads. Strict `W^X` sealing still applies.
    Fast,
    /// Never emit native code; execute verified bytecode through the reference
    /// interpreter in `libkernel_bpf::interp`.
    InterpreterOnly,
    /// Fail closed: reject both JIT compilation and interpreter execution.
    Off,
}

impl BpfJitPolicy {
    /// Returns `true` if this policy permits native code emission.
    #[inline]
    pub const fn allows_jit(self) -> bool {
        matches!(self, Self::Strict | Self::Fast)
    }

    /// Returns `true` if this policy permits interpreter execution.
    #[inline]
    pub const fn allows_interpreter(self) -> bool {
        matches!(self, Self::InterpreterOnly)
    }

    /// Returns `true` if CET/blinding/Spectre hardening must be emitted.
    #[inline]
    pub const fn requires_hardening(self) -> bool {
        matches!(self, Self::Strict)
    }

    /// Fail-closed `W^X` + HVCI `VTL1` execution gate.
    ///
    /// Returns `Ok(true)` to allow executing a native JIT image, `Ok(false)` to
    /// run in the pure-safe interpreter, or `Err(JitError::PolicyDisabled)` when
    /// denied by policy, unsealed `W^X` state, or missing `VTL1` attestation.
    #[inline]
    pub const fn evaluate_hvci_gate(
        self,
        hvci_enforced: bool,
        seal_state: WxSealState,
        vtl1_attested: bool,
    ) -> Result<bool, JitError> {
        match self {
            Self::Off => Err(JitError::PolicyDisabled),
            Self::InterpreterOnly => Ok(false),
            Self::Strict | Self::Fast => {
                if !matches!(seal_state, WxSealState::SealedRx) {
                    return Err(JitError::InvalidSealTransition {
                        from: seal_state,
                        to: WxSealState::SealedRx,
                    });
                }
                if hvci_enforced && !vtl1_attested {
                    return Err(JitError::PolicyDisabled);
                }
                Ok(true)
            }
        }
    }
}

/// Page permission summary derived from [`WxSealState`].
///
/// The invariant `!(write && exec)` holds for every reachable state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WxPermissions {
    /// Page is readable.
    pub read: bool,
    /// Page is writable.
    pub write: bool,
    /// Page is executable.
    pub exec: bool,
}

impl WxPermissions {
    /// Returns `true` if permissions satisfy `W^X` (never both writable and executable).
    #[inline]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && self.exec)
    }
}

/// Monotone `W^X` lifecycle state for a [`JitImage`].
///
/// Legal transitions are strictly one-way:
/// - `Writable -> SealedRx` (after code emission and relocation resolution)
/// - `Writable -> Rejected` (aborted prior to sealing)
/// - `SealedRx -> Rejected` (revoked after sealing)
///
/// There is no `RWX` variant, no transition back to `Writable`, and no
/// transition out of `Rejected`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WxSealState {
    /// Code buffer is still being populated (RW, non-executable).
    Writable,
    /// Code buffer is immutable and eligible for RX mapping (RO+X, non-writable).
    SealedRx,
    /// Code buffer has been revoked or failed validation (no access).
    Rejected,
}

impl WxSealState {
    /// Return the page permissions associated with this seal state.
    #[inline]
    pub const fn permissions(self) -> WxPermissions {
        match self {
            Self::Writable => WxPermissions {
                read: true,
                write: true,
                exec: false,
            },
            Self::SealedRx => WxPermissions {
                read: true,
                write: false,
                exec: true,
            },
            Self::Rejected => WxPermissions {
                read: false,
                write: false,
                exec: false,
            },
        }
    }

    /// Returns `true` if the transition `self -> target` is permitted.
    #[inline]
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Writable, Self::SealedRx)
                | (Self::Writable, Self::Rejected)
                | (Self::SealedRx, Self::Rejected)
        )
    }

    /// Validate and apply a monotone `W^X` state transition.
    #[inline]
    pub const fn transition(self, target: Self) -> Result<Self, JitError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(JitError::InvalidSealTransition {
                from: self,
                to: target,
            })
        }
    }

    /// Returns `true` if this state permits executable mapping.
    #[inline]
    pub const fn is_executable(self) -> bool {
        matches!(self, Self::SealedRx)
    }

    /// Returns `true` if this state permits mutation.
    #[inline]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::Writable)
    }
}

/// Errors produced by policy gating, JIT lowering, or `W^X` sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitError {
    /// Runtime policy is [`BpfJitPolicy::Off`] (fail closed).
    PolicyDisabled,
    /// Caller requested compilation on a backend that is not yet implemented.
    UnsupportedArch(JitArch),
    /// Illegal `W^X` seal transition attempted.
    InvalidSealTransition {
        /// Current seal state.
        from: WxSealState,
        /// Requested target state.
        to: WxSealState,
    },
    /// Attempted to seal an image that still has unresolved relocations.
    UnresolvedRelocation {
        /// Index of the unresolved relocation entry.
        index: usize,
    },
    /// Attempted to seal an empty machine-code buffer.
    EmptyCode,
    /// Emitted machine code exceeds the configured maximum size.
    ImageTooLarge {
        /// Emitted code length in bytes.
        len: usize,
        /// Configured byte ceiling.
        max: usize,
    },
    /// Relative branch displacement does not fit in a signed 32-bit immediate.
    BranchOutOfRange {
        /// Source instruction PC.
        pc: usize,
        /// Target instruction PC.
        target: usize,
        /// Computed signed 64-bit byte displacement.
        disp: i64,
    },
    /// Relocation target instruction PC is outside the program length.
    RelocationTargetOutOfRange {
        /// Target instruction PC.
        target_pc: usize,
        /// Total program instruction slot count.
        insn_count: usize,
    },
    /// Instruction passed structural checks but is not supported by this backend.
    UnsupportedInsn {
        /// Instruction slot index.
        pc: usize,
        /// Raw RFC 9669 opcode byte.
        code: u8,
    },
    /// Configured stack frame size is invalid or exceeds the backend limit.
    InvalidStackSize {
        /// Requested stack size in bytes.
        stack_size: usize,
    },
    /// Underlying RFC 9669 structural validation error.
    InvalidInstruction(IsaError),
}

impl fmt::Display for JitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDisabled => write!(f, "eBPF execution disabled by policy (Off)"),
            Self::UnsupportedArch(arch) => write!(f, "unsupported JIT architecture: {arch}"),
            Self::InvalidSealTransition { from, to } => {
                write!(f, "invalid W^X seal transition: {from:?} -> {to:?}")
            }
            Self::UnresolvedRelocation { index } => {
                write!(
                    f,
                    "cannot seal JIT image with unresolved relocation #{index}"
                )
            }
            Self::EmptyCode => write!(f, "cannot seal empty JIT image"),
            Self::ImageTooLarge { len, max } => {
                write!(f, "JIT image size {len} exceeds maximum {max} bytes")
            }
            Self::BranchOutOfRange { pc, target, disp } => {
                write!(
                    f,
                    "pc {pc} -> {target}: branch displacement {disp} out of i32 range"
                )
            }
            Self::RelocationTargetOutOfRange {
                target_pc,
                insn_count,
            } => write!(
                f,
                "relocation target pc {target_pc} out of bounds for length {insn_count}"
            ),
            Self::UnsupportedInsn { pc, code } => {
                write!(f, "pc {pc}: unsupported opcode {code:#04x}")
            }
            Self::InvalidStackSize { stack_size } => {
                write!(f, "invalid JIT stack size {stack_size}")
            }
            Self::InvalidInstruction(err) => write!(f, "invalid BPF instruction: {err}"),
        }
    }
}

/// Caller-supplied compilation configuration for a JIT backend.
///
/// The `blind_seed` is provided explicitly by the caller (e.g. from kernel
/// CSPRNG) with zero hidden global state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JitConfig {
    /// Active OpenBSD-style execution and hardening policy.
    pub policy: BpfJitPolicy,
    /// Deterministic caller-supplied seed for constant blinding in `Strict` mode.
    pub blind_seed: u64,
    /// Private stack frame size in bytes (`0..=DEFAULT_MAX_JIT_STACK_SIZE`).
    pub stack_size: usize,
    /// Initial loop iteration budget for `may_goto` / `timed_may_goto`.
    pub max_may_goto_depth: u32,
    /// Upper bound on emitted native code bytes.
    pub max_jit_bytes: usize,
    /// Require explicit `M8.6b` HVCI `VTL1` sign-off before execution.
    pub vtl1_signoff_required: bool,
}

impl JitConfig {
    /// Build a hardened `Strict` configuration with the supplied blinding seed.
    #[inline]
    pub const fn strict(blind_seed: u64) -> Self {
        Self {
            policy: BpfJitPolicy::Strict,
            blind_seed,
            stack_size: 512,
            max_may_goto_depth: 8_192,
            max_jit_bytes: DEFAULT_MAX_JIT_BYTES,
            vtl1_signoff_required: true,
        }
    }

    /// Build a `Fast` configuration without blinding or `LFENCE` barriers.
    ///
    /// `W^X` sealing remains mandatory.
    #[inline]
    pub const fn fast() -> Self {
        Self {
            policy: BpfJitPolicy::Fast,
            blind_seed: 0,
            stack_size: 512,
            max_may_goto_depth: 8_192,
            max_jit_bytes: DEFAULT_MAX_JIT_BYTES,
            vtl1_signoff_required: false,
        }
    }

    /// Build an `InterpreterOnly` configuration that never emits machine code.
    #[inline]
    pub const fn interpreter_only() -> Self {
        Self {
            policy: BpfJitPolicy::InterpreterOnly,
            blind_seed: 0,
            stack_size: 512,
            max_may_goto_depth: 8_192,
            max_jit_bytes: DEFAULT_MAX_JIT_BYTES,
            vtl1_signoff_required: false,
        }
    }

    /// Build a fail-closed `Off` configuration.
    #[inline]
    pub const fn off() -> Self {
        Self {
            policy: BpfJitPolicy::Off,
            blind_seed: 0,
            stack_size: 512,
            max_may_goto_depth: 8_192,
            max_jit_bytes: DEFAULT_MAX_JIT_BYTES,
            vtl1_signoff_required: true,
        }
    }
}

impl Default for JitConfig {
    fn default() -> Self {
        Self::strict(0)
    }
}

/// Immutable descriptor describing the hardening and layout of a [`JitImage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JitMetadata {
    /// Target architecture of the emitted machine code.
    pub arch: JitArch,
    /// Policy active during compilation.
    pub policy: BpfJitPolicy,
    /// Number of RFC 9669 instruction slots lowered.
    pub insn_count: usize,
    /// Reserved stack frame size in bytes (excluding saved callee-saved GPRs).
    pub stack_size: usize,
    /// True if prologue begins with CET `ENDBR64` (`F3 0F 1E FA`).
    pub has_endbr64: bool,
    /// True if immediate operands were constant-blinded.
    pub constant_blinding: bool,
    /// True if Spectre v1 `LFENCE` (`0F AE E8`) barriers were emitted.
    pub spectre_lfence: bool,
    /// Caller-supplied seed used when `constant_blinding` is enabled (`0` otherwise).
    pub blind_seed: u64,
    /// Configured `may_goto` loop budget loaded in the prologue.
    pub max_may_goto_depth: u32,
    /// Number of relocation entries attached to the image.
    pub reloc_count: usize,
    /// Total emitted machine code length in bytes.
    pub code_len: usize,
    /// True when `M8.6b` HVCI `VTL1` sign-off is required before mapping RX.
    pub vtl1_signoff_required: bool,
}

/// Pure-safe container holding emitted machine code, relocations, and `W^X` state.
///
/// Actual page allocation and `RW -> RX` page-table updates belong in
/// `moss-ostd`; this type carries the verified descriptor across the boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JitImage {
    code: Vec<u8>,
    seal: WxSealState,
    relocs: Vec<Relocation>,
    insn_offsets: Vec<usize>,
    meta: JitMetadata,
    vtl1_signed_off: bool,
}

impl JitImage {
    /// Construct a new writable `JitImage` descriptor.
    pub fn new(
        code: Vec<u8>,
        relocs: Vec<Relocation>,
        insn_offsets: Vec<usize>,
        meta: JitMetadata,
    ) -> Self {
        Self {
            code,
            seal: WxSealState::Writable,
            relocs,
            insn_offsets,
            meta,
            vtl1_signed_off: false,
        }
    }

    /// Current `W^X` seal state.
    #[inline]
    pub const fn seal_state(&self) -> WxSealState {
        self.seal
    }

    /// Effective page permissions implied by the current seal state.
    #[inline]
    pub const fn permissions(&self) -> WxPermissions {
        self.seal.permissions()
    }

    /// Immutable compilation metadata.
    #[inline]
    pub const fn metadata(&self) -> &JitMetadata {
        &self.meta
    }

    /// Mapping from BPF instruction slot index to byte offset in `code`.
    #[inline]
    pub fn insn_offsets(&self) -> &[usize] {
        &self.insn_offsets
    }

    /// Relocation table attached to this image.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocs
    }

    /// Raw emitted machine-code bytes (read-only inspection).
    #[inline]
    pub fn code_bytes(&self) -> &[u8] {
        &self.code
    }

    /// Return the emitted code slice only when sealed `RX` (non-writable).
    #[inline]
    pub fn code_if_sealed(&self) -> Option<&[u8]> {
        if self.seal.is_executable() {
            Some(&self.code)
        } else {
            None
        }
    }

    /// Record external `M8.6b` HVCI `VTL1` attestation sign-off on a sealed image.
    pub fn record_vtl1_signoff(&mut self) -> Result<(), JitError> {
        if !self.seal.is_executable() {
            return Err(JitError::InvalidSealTransition {
                from: self.seal,
                to: WxSealState::SealedRx,
            });
        }
        self.vtl1_signed_off = true;
        Ok(())
    }

    /// Returns `true` when sealed `RX` and any required `VTL1` sign-off is present.
    #[inline]
    pub const fn is_ready_for_exec(&self) -> bool {
        self.seal.is_executable() && (!self.meta.vtl1_signoff_required || self.vtl1_signed_off)
    }

    /// Transition `Writable -> SealedRx` after verifying size and relocations.
    pub fn seal_rx(&mut self, max_jit_bytes: usize) -> Result<(), JitError> {
        if self.code.is_empty() {
            return Err(JitError::EmptyCode);
        }
        if self.code.len() > max_jit_bytes {
            return Err(JitError::ImageTooLarge {
                len: self.code.len(),
                max: max_jit_bytes,
            });
        }
        for (index, reloc) in self.relocs.iter().enumerate() {
            if !reloc.resolved && reloc.requires_seal_resolution() {
                return Err(JitError::UnresolvedRelocation { index });
            }
        }
        let next = self.seal.transition(WxSealState::SealedRx)?;
        self.seal = next;
        self.meta.code_len = self.code.len();
        self.meta.reloc_count = self.relocs.len();
        Ok(())
    }

    /// Permanently revoke this image (`Writable|SealedRx -> Rejected`).
    pub fn reject(&mut self) -> Result<(), JitError> {
        let next = self.seal.transition(WxSealState::Rejected)?;
        self.seal = next;
        self.vtl1_signed_off = false;
        Ok(())
    }
}

/// Trait implemented by `moss-ostd` executable page allocators to back sealed JIT images.
///
/// Enforces a strict two-phase `W^X` protocol: bytes are written while mapped `RW`
/// (`Writable`), then sealed `RO+X` (`SealedRx`) before execution can be queried.
/// Implementations must never expose simultaneous write and execute permissions.
pub trait WxExecPageBackend {
    /// Handle identifying a page-aligned executable code slot.
    type Handle;

    /// Allocate a writable non-executable slot large enough for `len` bytes.
    fn alloc_writable(&mut self, len: usize) -> Result<Self::Handle, JitError>;
    /// Transition an allocated slot strictly from `Writable` to `SealedRx`.
    fn seal_rx(&mut self, handle: &Self::Handle, code: &[u8]) -> Result<(), JitError>;
    /// Permanently revoke and release a slot (`Writable|SealedRx -> Rejected`).
    fn revoke(&mut self, handle: Self::Handle);
}

/// Kernel-side `W^X` slot state wrapping a [`JitImage`] before `moss-ostd` mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WxJitSlot {
    seal: WxSealState,
    code_len: usize,
    vtl1_attested: bool,
}

impl WxJitSlot {
    /// Create a slot descriptor from a [`JitImage`], failing closed if `W^X` is violated.
    pub const fn from_image_state(
        seal: WxSealState,
        code_len: usize,
        vtl1_attested: bool,
    ) -> Result<Self, JitError> {
        if !seal.permissions().is_wx_safe() {
            return Err(JitError::InvalidSealTransition {
                from: seal,
                to: WxSealState::Rejected,
            });
        }
        Ok(Self {
            seal,
            code_len,
            vtl1_attested,
        })
    }

    /// Current `W^X` seal state.
    #[inline]
    pub const fn seal_state(self) -> WxSealState {
        self.seal
    }

    /// Byte length of the code buffer.
    #[inline]
    pub const fn code_len(self) -> usize {
        self.code_len
    }

    /// Evaluate whether `policy` allows executing this slot under `hvci_enforced`.
    #[inline]
    pub const fn check_exec(
        self,
        policy: BpfJitPolicy,
        hvci_enforced: bool,
    ) -> Result<bool, JitError> {
        policy.evaluate_hvci_gate(hvci_enforced, self.seal, self.vtl1_attested)
    }

    /// Permanently revoke this slot (`Writable|SealedRx -> Rejected`).
    pub const fn revoke(&mut self) -> Result<(), JitError> {
        match self.seal.transition(WxSealState::Rejected) {
            Ok(next) => {
                self.seal = next;
                self.vtl1_attested = false;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}
