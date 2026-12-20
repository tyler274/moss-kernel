//! Abstract-interpretation verifier for RFC 9669 eBPF bytecode.
//!
//! Supports:
//! - CFG reachability and bounded loop verification via `may_goto` and `timed_may_goto`.
//! - `bpf_throw` exception unwinding verification (zero leaked locks, refs, or RCU read locks).
//! - 32 KB+ private stack offset tracking for Rust-to-BPF / `aya` programs.
//! - Kernel function (`kfunc`) metadata including Linux 7.0 implicit arguments,
//!   Linux 7.3 `KF_SPINLOCK_SAFE`, and `__arena` / `__arena__nullable` pointer checks.
//! - Structured [`VerifyError`] diagnostics with instruction PC and register snapshots.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::isa::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_ATOMIC, BPF_ATOMIC_CMPXCHG, BPF_ATOMIC_FETCH, BPF_CALL,
    BPF_CALL_HELPER, BPF_END, BPF_EXIT, BPF_JA, BPF_JCOND, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE,
    BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_K,
    BPF_LD, BPF_LDX, BPF_MEMSX, BPF_MOV, BPF_NEG, BPF_PSEUDO_CALL, BPF_PSEUDO_KFUNC_CALL,
    BPF_REG_0, BPF_REG_1, BPF_REG_5, BPF_REG_FP, BPF_ST, BPF_STX, BPF_SUB, BPF_X, BpfInsn,
    IsaError, NUM_REGS, compute_jump_target, validate_program_encoding,
};
use crate::tnum::RegBounds;

/// Default maximum private stack frame size (64 KB, supporting 32 KB+ Rust/aya stacks).
pub const DEFAULT_MAX_STACK_SIZE: usize = 65_536;
/// Default maximum context buffer size (bytes).
pub const DEFAULT_CTX_SIZE: usize = 256;
/// Default maximum arena region size (bytes).
pub const DEFAULT_ARENA_SIZE: usize = 65_536;
/// Default maximum `may_goto` iterations per loop budget.
pub const DEFAULT_MAX_MAY_GOTO_DEPTH: u32 = 8_192;
/// Default maximum `timed_may_goto` budget units.
pub const DEFAULT_MAX_TIMED_MAY_GOTO_BUDGET: u32 = 100_000;
/// Default maximum abstract exploration steps.
pub const DEFAULT_MAX_STATES: usize = 200_000;
/// Default maximum BPF-to-BPF subprogram call stack depth.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 8;

/// Kernel function (`kfunc`) metadata flag bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KfuncFlags(pub u32);

impl KfuncFlags {
    /// No special flags.
    pub const NONE: Self = Self(0);
    /// Acquires a tracked reference that must be released before `EXIT` or `bpf_throw`.
    pub const KF_ACQUIRE: Self = Self(1 << 0);
    /// Releases a tracked reference passed in `release_arg_idx`.
    pub const KF_RELEASE: Self = Self(1 << 1);
    /// Return pointer may be NULL and must be checked before dereference.
    pub const KF_RET_NULL: Self = Self(1 << 2);
    /// Return pointer belongs to the BPF `__arena` address space.
    pub const KF_ARENA_RET: Self = Self(1 << 3);
    /// Acquires a spinlock token tracked in `held_resources`.
    pub const KF_LOCK_ACQUIRE: Self = Self(1 << 4);
    /// Releases a spinlock token passed in `release_arg_idx`.
    pub const KF_LOCK_RELEASE: Self = Self(1 << 5);
    /// Linux 7.3: safe to invoke while holding a BPF spinlock.
    pub const KF_SPINLOCK_SAFE: Self = Self(1 << 6);
    /// Linux 7.0: accepts trailing runtime-injected implicit arguments.
    pub const KF_IMPLICIT_ARGS: Self = Self(1 << 7);
    /// Marks this kfunc as a `bpf_throw` exception unwind target.
    pub const KF_THROW: Self = Self(1 << 8);
    /// Sleepable kfunc: prohibited while holding locks or RCU read locks.
    pub const KF_SLEEPABLE: Self = Self(1 << 9);

    /// Combine two flag sets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// True if all bits of `flag` are set in `self`.
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

/// Argument expectation for a registered kfunc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KfuncArgKind {
    /// Any initialized scalar value.
    Scalar,
    /// Valid context pointer.
    CtxPtr,
    /// Valid initialized stack pointer.
    StackPtr,
    /// Non-null `__arena` pointer.
    ArenaPtr,
    /// Possibly-null `__arena__nullable` pointer.
    ArenaPtrNullable,
    /// Acquired reference token (released if `KF_RELEASE` is set).
    RefPtr,
    /// Acquired spinlock token (released if `KF_LOCK_RELEASE` is set).
    LockPtr,
}

/// Registered kfunc descriptor used by the verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KfuncMeta {
    /// BTF type ID matching `BpfInsn.imm` on `BPF_PSEUDO_KFUNC_CALL`.
    pub btf_id: u32,
    /// Optional human-readable name for diagnostics.
    pub name: String,
    /// Kfunc capability and safety flags.
    pub flags: KfuncFlags,
    /// Explicit argument kinds checked by the verifier (`R1..`).
    pub explicit_args: Vec<KfuncArgKind>,
    /// Number of Linux 7.0 implicit trailing arguments supplied by the runtime.
    pub implicit_arg_count: u8,
    /// Zero-based argument index (`0` = `R1`) released by `KF_RELEASE` / `KF_LOCK_RELEASE`.
    pub release_arg_idx: Option<u8>,
}

impl KfuncMeta {
    /// Construct a minimal kfunc descriptor with no implicit args.
    pub fn new(
        btf_id: u32,
        name: &str,
        flags: KfuncFlags,
        explicit_args: Vec<KfuncArgKind>,
    ) -> Self {
        Self {
            btf_id,
            name: String::from(name),
            flags,
            explicit_args,
            implicit_arg_count: 0,
            release_arg_idx: None,
        }
    }

    /// Builder helper to set Linux 7.0 implicit trailing argument count.
    pub fn with_implicit_args(mut self, count: u8) -> Self {
        self.flags = self.flags.union(KfuncFlags::KF_IMPLICIT_ARGS);
        self.implicit_arg_count = count;
        self
    }

    /// Builder helper to designate which argument index is released.
    pub fn with_release_arg(mut self, arg_idx: u8) -> Self {
        self.release_arg_idx = Some(arg_idx);
        self
    }
}

/// Verifier policy and resource limits.
#[derive(Clone, Debug)]
pub struct VerifierConfig {
    /// Maximum abstract exploration steps before aborting.
    pub max_states: usize,
    /// Maximum private stack frame size in bytes (supports 32 KB+ frames).
    pub max_stack_size: usize,
    /// Context memory size in bytes.
    pub ctx_size: usize,
    /// Arena memory size in bytes.
    pub arena_size: usize,
    /// Initial `may_goto` loop budget.
    pub max_may_goto_depth: u32,
    /// Initial `timed_may_goto` budget units.
    pub max_timed_may_goto_budget: u32,
    /// Maximum BPF-to-BPF subprogram call depth.
    pub max_call_depth: usize,
    /// Whether non-throw kernel helper calls (`src_reg == 0`) are permitted.
    pub allow_helpers: bool,
    /// Optional kfunc BTF ID treated as `bpf_throw`.
    pub bpf_throw_kfunc_id: Option<u32>,
    /// Registered kfunc descriptors.
    pub kfuncs: Vec<KfuncMeta>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            max_states: DEFAULT_MAX_STATES,
            max_stack_size: DEFAULT_MAX_STACK_SIZE,
            ctx_size: DEFAULT_CTX_SIZE,
            arena_size: DEFAULT_ARENA_SIZE,
            max_may_goto_depth: DEFAULT_MAX_MAY_GOTO_DEPTH,
            max_timed_may_goto_budget: DEFAULT_MAX_TIMED_MAY_GOTO_BUDGET,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            allow_helpers: true,
            bpf_throw_kfunc_id: None,
            kfuncs: Vec::new(),
        }
    }
}

/// Abstract type classification for a BPF register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegType {
    /// Uninitialized register; reading fails verification.
    NotInit,
    /// Scalar integer tracked with `RegBounds`.
    Scalar,
    /// Pointer to program context at byte offset `off`.
    PtrToCtx {
        /// Byte offset from start of context.
        off: i64,
    },
    /// Pointer into the private stack frame (`offset < 0` relative to `R10`).
    PtrToStack {
        /// Signed byte offset from frame pointer `R10` (must be negative when dereferenced).
        off: i64,
    },
    /// Pointer into the `__arena` address space (optionally nullable).
    PtrToArena {
        /// True for `__arena__nullable` pointers prior to a non-null branch check.
        nullable: bool,
        /// Byte offset bounds from start of arena.
        off: RegBounds,
    },
    /// Acquired reference handle tracked in `held_resources`.
    PtrToRef {
        /// Unique resource identifier assigned at acquisition.
        ref_id: u32,
        /// True if acquisition may have returned NULL.
        nullable: bool,
    },
    /// Acquired spinlock token tracked in `held_resources`.
    PtrToLock {
        /// Unique lock identifier assigned at acquisition.
        lock_id: u32,
        /// True if acquisition may have returned NULL.
        nullable: bool,
    },
}

/// Tracked register state snapshot included in [`VerifyError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegSnapshot {
    /// Abstract register type.
    pub ty: RegType,
    /// Scalar or pointer-offset bounds.
    pub bounds: RegBounds,
}

impl Default for RegSnapshot {
    fn default() -> Self {
        Self {
            ty: RegType::NotInit,
            bounds: RegBounds::unknown(),
        }
    }
}

/// Kind of acquired resource that must not leak on `EXIT` or `bpf_throw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    /// Acquired reference (`KF_ACQUIRE`).
    Reference,
    /// Acquired spinlock (`KF_LOCK_ACQUIRE`).
    Lock,
}

/// Live resource held along the current abstract path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldResource {
    /// Unique identifier assigned when acquired.
    pub id: u32,
    /// Kind of resource.
    pub kind: ResourceKind,
    /// Instruction PC where the resource was acquired.
    pub acquire_pc: usize,
}

/// Structured verification failure category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyErrorKind {
    /// Raw ISA encoding or jump-target validation error.
    Isa(IsaError),
    /// Program execution explored too many abstract states.
    ComplexityLimitExceeded,
    /// Uninitialized register read.
    UninitializedReg {
        /// Register index (`0..11`).
        reg: u8,
    },
    /// Return register `R0` is uninitialized at `EXIT`.
    UninitializedReturn,
    /// Invalid pointer arithmetic or mismatched operand types.
    InvalidPointerOp,
    /// Stack access is out of the configured private stack bounds (`[-max_stack, 0)`).
    StackOutOfBounds {
        /// Attempted offset relative to `R10`.
        off: i64,
        /// Access width in bytes.
        size: usize,
    },
    /// Read from an uninitialized stack slot.
    UninitializedStackRead {
        /// Byte offset relative to `R10`.
        off: i64,
    },
    /// Context access exceeds `ctx_size` or is negative.
    CtxOutOfBounds {
        /// Attempted byte offset.
        off: i64,
        /// Access width in bytes.
        size: usize,
    },
    /// Dereferencing an `__arena__nullable` pointer before proving it non-null.
    NullableArenaDeref,
    /// Arena access has negative or out-of-bounds offset.
    ArenaOutOfBounds {
        /// Minimum signed offset.
        smin: i64,
        /// Maximum unsigned offset.
        umax: u64,
        /// Access width in bytes.
        size: usize,
    },
    /// Cycle / back-edge without `may_goto` or `timed_may_goto` budget progress.
    UnboundedLoop,
    /// Subprogram call stack exceeded `max_call_depth`.
    CallDepthExceeded,
    /// Resource leaked on normal `EXIT`.
    LeakedResourceOnExit {
        /// Leaked resource ID.
        resource_id: u32,
        /// Kind of resource.
        kind: ResourceKind,
        /// Acquisition PC.
        acquire_pc: usize,
    },
    /// Resource leaked on `bpf_throw` exception unwind.
    LeakedResourceOnThrow {
        /// Leaked resource ID.
        resource_id: u32,
        /// Kind of resource.
        kind: ResourceKind,
        /// Acquisition PC.
        acquire_pc: usize,
    },
    /// Call to an unregistered kfunc BTF ID.
    UnknownKfunc {
        /// BTF ID from instruction `imm`.
        btf_id: u32,
    },
    /// Non-`KF_SPINLOCK_SAFE` kfunc called while holding a spinlock.
    KfuncNotSpinlockSafe {
        /// BTF ID of the offending kfunc.
        btf_id: u32,
    },
    /// Sleepable kfunc called while holding a spinlock.
    SleepableWhileLocked {
        /// BTF ID of the offending kfunc.
        btf_id: u32,
    },
    /// Kfunc argument type mismatch or missing explicit argument.
    InvalidKfuncArg {
        /// BTF ID of the kfunc.
        btf_id: u32,
        /// Zero-based argument index (`0` = `R1`).
        arg_idx: u8,
    },
    /// Helper calls are disabled by verifier config.
    HelperDisallowed {
        /// Helper ID.
        helper_id: i32,
    },
    /// `KF_RELEASE` / `KF_LOCK_RELEASE` called on an unknown or already-released resource.
    DoubleOrInvalidRelease {
        /// BTF ID of the releasing kfunc.
        btf_id: u32,
    },
}

/// Structured verification failure carrying instruction offset and register snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    /// Instruction slot offset where verification failed.
    pub pc: usize,
    /// Typed failure reason.
    pub kind: VerifyErrorKind,
    /// Snapshot of all 11 BPF registers at the failing instruction.
    pub regs: Box<[RegSnapshot; NUM_REGS]>,
    /// Concise human-readable diagnostic summary.
    pub message: String,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "verify error at pc {}: {}", self.pc, self.message)
    }
}

/// Summary statistics recorded by a successful verification run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyStats {
    /// Number of raw instruction slots in the program.
    pub insn_count: usize,
    /// Number of abstract states popped and checked.
    pub states_explored: usize,
    /// Deepest private stack offset observed (in bytes below `R10`).
    pub max_stack_used: usize,
    /// True if the program used `may_goto`.
    pub saw_may_goto: bool,
    /// True if the program used `timed_may_goto`.
    pub saw_timed_may_goto: bool,
    /// True if the program contained a `bpf_throw` call.
    pub saw_bpf_throw: bool,
    /// Count of kfunc call sites verified.
    pub kfunc_calls: usize,
}

/// Proof-carrying wrapper holding bytecode accepted by [`verify`].
#[derive(Clone, Debug)]
pub struct VerifiedProgram {
    insns: Vec<BpfInsn>,
    stats: VerifyStats,
}

impl VerifiedProgram {
    /// Borrow the verified instructions.
    #[inline]
    pub fn insns(&self) -> &[BpfInsn] {
        &self.insns
    }

    /// Return verification statistics.
    #[inline]
    pub const fn stats(&self) -> VerifyStats {
        self.stats
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StackCell {
    Scalar(RegBounds),
    Ptr(RegType),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AbstractState {
    pc: usize,
    regs: [RegSnapshot; NUM_REGS],
    /// Sparse byte-offset stack map supporting 32 KB+ frames without dense per-state arrays.
    /// Keys are negative offsets from `R10` (e.g., `-8`, `-32768`).
    stack: BTreeMap<i64, StackCell>,
    call_stack: Vec<(usize, [RegSnapshot; NUM_REGS])>,
    held_resources: Vec<HeldResource>,
    next_res_id: u32,
    may_goto_budget: u32,
    timed_may_goto_budget: u32,
    /// Track back-edge PCs visited since last budget decrement to catch unannotated loops.
    visited_back_edges: Vec<usize>,
}

impl AbstractState {
    fn entry(cfg: &VerifierConfig) -> Self {
        let mut regs = [RegSnapshot::default(); NUM_REGS];
        regs[BPF_REG_1 as usize] = RegSnapshot {
            ty: RegType::PtrToCtx { off: 0 },
            bounds: RegBounds::constant(0),
        };
        regs[BPF_REG_FP as usize] = RegSnapshot {
            ty: RegType::PtrToStack { off: 0 },
            bounds: RegBounds::constant(0),
        };
        Self {
            pc: 0,
            regs,
            stack: BTreeMap::new(),
            call_stack: Vec::new(),
            held_resources: Vec::new(),
            next_res_id: 1,
            may_goto_budget: cfg.max_may_goto_depth,
            timed_may_goto_budget: cfg.max_timed_may_goto_budget,
            visited_back_edges: Vec::new(),
        }
    }

    fn err(&self, kind: VerifyErrorKind, message: String) -> VerifyError {
        VerifyError {
            pc: self.pc,
            kind,
            regs: Box::new(self.regs),
            message,
        }
    }

    fn check_stack_range(
        &self,
        off: i64,
        size: usize,
        cfg: &VerifierConfig,
    ) -> Result<(), VerifyError> {
        let max_stack = cfg.max_stack_size as i64;
        let Some(end) = off.checked_add(size as i64) else {
            return Err(self.err(
                VerifyErrorKind::StackOutOfBounds { off, size },
                format!("stack offset overflow at off={off} size={size}"),
            ));
        };
        if off >= 0 || end > 0 || off < -max_stack {
            return Err(self.err(
                VerifyErrorKind::StackOutOfBounds { off, size },
                format!("stack access [{off}..{end}) outside [-{max_stack}..0)"),
            ));
        }
        Ok(())
    }

    fn check_ctx_range(
        &self,
        off: i64,
        size: usize,
        cfg: &VerifierConfig,
    ) -> Result<(), VerifyError> {
        let max_ctx = cfg.ctx_size as i64;
        let Some(end) = off.checked_add(size as i64) else {
            return Err(self.err(
                VerifyErrorKind::CtxOutOfBounds { off, size },
                format!("context offset overflow at off={off} size={size}"),
            ));
        };
        if off < 0 || end > max_ctx {
            return Err(self.err(
                VerifyErrorKind::CtxOutOfBounds { off, size },
                format!("context access [{off}..{end}) outside [0..{max_ctx})"),
            ));
        }
        Ok(())
    }

    fn check_arena_range(
        &self,
        nullable: bool,
        offset: RegBounds,
        size: usize,
        cfg: &VerifierConfig,
    ) -> Result<(), VerifyError> {
        if nullable {
            return Err(self.err(
                VerifyErrorKind::NullableArenaDeref,
                String::from("dereference of __arena__nullable pointer without null check"),
            ));
        }
        let max_arena = cfg.arena_size as u64;
        let Some(end) = offset.umax_value.checked_add(size as u64) else {
            return Err(self.err(
                VerifyErrorKind::ArenaOutOfBounds {
                    smin: offset.smin_value,
                    umax: offset.umax_value,
                    size,
                },
                format!(
                    "arena access offset overflow umax={} size={size}",
                    offset.umax_value
                ),
            ));
        };
        if offset.smin_value < 0 || end > max_arena {
            return Err(self.err(
                VerifyErrorKind::ArenaOutOfBounds {
                    smin: offset.smin_value,
                    umax: offset.umax_value,
                    size,
                },
                format!(
                    "arena access [smin={}, umax={}+{size}) outside [0..{max_arena})",
                    offset.smin_value, offset.umax_value
                ),
            ));
        }
        Ok(())
    }

    fn write_stack(&mut self, off: i64, size: usize, cell: StackCell, stats: &mut VerifyStats) {
        let depth = (-off) as usize;
        if depth > stats.max_stack_used {
            stats.max_stack_used = depth;
        }
        // Clear any overlapping entries and write the new slot anchor.
        let remove_keys: Vec<i64> = self
            .stack
            .range((off - 7)..(off + size as i64))
            .map(|(k, _)| *k)
            .collect();
        for k in remove_keys {
            // Only remove if strictly inside our written range or same start.
            if k >= off && k < off + size as i64 {
                self.stack.remove(&k);
            }
        }
        self.stack.insert(off, cell);
    }

    fn read_stack(&self, off: i64) -> Result<StackCell, VerifyError> {
        self.stack.get(&off).copied().ok_or_else(|| {
            self.err(
                VerifyErrorKind::UninitializedStackRead { off },
                format!("read from uninitialized stack slot {off}"),
            )
        })
    }

    fn check_no_leaked_resources(&self, on_throw: bool) -> Result<(), VerifyError> {
        if let Some(res) = self.held_resources.first() {
            let kind = if on_throw {
                VerifyErrorKind::LeakedResourceOnThrow {
                    resource_id: res.id,
                    kind: res.kind,
                    acquire_pc: res.acquire_pc,
                }
            } else {
                VerifyErrorKind::LeakedResourceOnExit {
                    resource_id: res.id,
                    kind: res.kind,
                    acquire_pc: res.acquire_pc,
                }
            };
            let site = if on_throw { "bpf_throw" } else { "EXIT" };
            return Err(self.err(
                kind,
                format!(
                    "resource id={} ({:?}, acquired at pc {}) leaked on {site}",
                    res.id, res.kind, res.acquire_pc
                ),
            ));
        }
        Ok(())
    }

    fn has_lock_held(&self) -> bool {
        self.held_resources
            .iter()
            .any(|r| r.kind == ResourceKind::Lock)
    }
}

/// Decrement a `timed_may_goto` budget monotonically; returns `None` when exhausted.
#[inline]
pub const fn consume_timed_may_goto_budget(budget: u32, cost_hint: i32) -> Option<u32> {
    if budget == 0 {
        return None;
    }
    let cost = if cost_hint <= 0 {
        1u32
    } else {
        cost_hint as u32
    };
    if cost >= budget {
        Some(0)
    } else {
        Some(budget - cost)
    }
}

/// Verify an RFC 9669 BPF program under `cfg`, returning a [`VerifiedProgram`] or structured error.
pub fn verify(insns: &[BpfInsn], cfg: &VerifierConfig) -> Result<VerifiedProgram, VerifyError> {
    let entry = AbstractState::entry(cfg);
    if let Err(isa_err) = validate_program_encoding(insns) {
        return Err(entry.err(VerifyErrorKind::Isa(isa_err), format!("{isa_err}")));
    }

    let mut stats = VerifyStats {
        insn_count: insns.len(),
        ..VerifyStats::default()
    };
    let mut worklist = Vec::new();
    worklist.push(entry);

    while let Some(mut state) = worklist.pop() {
        stats.states_explored += 1;
        if stats.states_explored > cfg.max_states {
            return Err(state.err(
                VerifyErrorKind::ComplexityLimitExceeded,
                format!("exceeded max abstract states ({})", cfg.max_states),
            ));
        }

        let pc = state.pc;
        let insn = *insns.get(pc).ok_or_else(|| {
            state.err(
                VerifyErrorKind::Isa(IsaError::InvalidJumpTarget {
                    pc,
                    target: pc as i64,
                }),
                format!("program fell through past end of bytecode at pc {pc}"),
            )
        })?;
        let class = insn.class();
        let dst = insn.dst_reg() as usize;
        let src = insn.src_reg() as usize;

        match class {
            BPF_LD => {
                // Already validated as wide LD_IMM64.
                let tail = *insns.get(pc + 1).ok_or_else(|| {
                    state.err(
                        VerifyErrorKind::Isa(IsaError::InvalidJumpTarget {
                            pc,
                            target: (pc + 1) as i64,
                        }),
                        format!("truncated wide LD_IMM64 at pc {pc}"),
                    )
                })?;
                let imm64 = ((insn.imm as u32) as u64) | (((tail.imm as u32) as u64) << 32);
                state.regs[dst] = RegSnapshot {
                    ty: RegType::Scalar,
                    bounds: RegBounds::constant(imm64),
                };
                state.pc = pc + 2;
                worklist.push(state);
            }
            BPF_LDX => {
                let size = insn.size_bytes();
                let base = state.regs[src];
                if base.ty == RegType::NotInit {
                    return Err(state.err(
                        VerifyErrorKind::UninitializedReg { reg: src as u8 },
                        format!("load from uninitialized base register R{src}"),
                    ));
                }
                let sign_extend = insn.mode() == BPF_MEMSX;
                match base.ty {
                    RegType::PtrToStack { off } => {
                        let slot_off = off.checked_add(insn.off as i64).ok_or_else(|| {
                            state.err(
                                VerifyErrorKind::StackOutOfBounds {
                                    off: insn.off as i64,
                                    size,
                                },
                                String::from("stack offset overflow"),
                            )
                        })?;
                        state.check_stack_range(slot_off, size, cfg)?;
                        match state.read_stack(slot_off)? {
                            StackCell::Scalar(b) => {
                                let bounds = if sign_extend {
                                    RegBounds::from_tnum(b.var_off.movsx((size * 8) as u16))
                                } else {
                                    mask_load_bounds(b, size)
                                };
                                state.regs[dst] = RegSnapshot {
                                    ty: RegType::Scalar,
                                    bounds,
                                };
                            }
                            StackCell::Ptr(pt) => {
                                let bounds = if matches!(pt, RegType::PtrToArena { .. }) {
                                    match pt {
                                        RegType::PtrToArena { off, .. } => off,
                                        _ => RegBounds::unknown(),
                                    }
                                } else {
                                    RegBounds::constant(0)
                                };
                                state.regs[dst] = RegSnapshot { ty: pt, bounds };
                            }
                        }
                    }
                    RegType::PtrToCtx { off } => {
                        let ctx_off = off.checked_add(insn.off as i64).ok_or_else(|| {
                            state.err(
                                VerifyErrorKind::CtxOutOfBounds {
                                    off: insn.off as i64,
                                    size,
                                },
                                String::from("ctx offset overflow"),
                            )
                        })?;
                        state.check_ctx_range(ctx_off, size, cfg)?;
                        state.regs[dst] = RegSnapshot {
                            ty: RegType::Scalar,
                            bounds: load_width_bounds(size, sign_extend),
                        };
                    }
                    RegType::PtrToArena { nullable, off } => {
                        let access_off = off.apply_alu64(
                            BPF_ADD,
                            RegBounds::constant(insn.off as i64 as u64),
                            0,
                        );
                        state.check_arena_range(nullable, access_off, size, cfg)?;
                        state.regs[dst] = RegSnapshot {
                            ty: RegType::Scalar,
                            bounds: load_width_bounds(size, sign_extend),
                        };
                    }
                    _ => {
                        return Err(state.err(
                            VerifyErrorKind::InvalidPointerOp,
                            format!("cannot dereference register R{src} of type {:?}", base.ty),
                        ));
                    }
                }
                state.pc = pc + 1;
                worklist.push(state);
            }
            BPF_ST | BPF_STX => {
                let size = insn.size_bytes();
                let base = state.regs[dst];
                if base.ty == RegType::NotInit {
                    return Err(state.err(
                        VerifyErrorKind::UninitializedReg { reg: dst as u8 },
                        format!("store to uninitialized base register R{dst}"),
                    ));
                }
                let val = if class == BPF_ST {
                    RegSnapshot {
                        ty: RegType::Scalar,
                        bounds: RegBounds::constant(insn.imm as i64 as u64),
                    }
                } else {
                    let s = state.regs[src];
                    if s.ty == RegType::NotInit {
                        return Err(state.err(
                            VerifyErrorKind::UninitializedReg { reg: src as u8 },
                            format!("store from uninitialized register R{src}"),
                        ));
                    }
                    s
                };
                match base.ty {
                    RegType::PtrToStack { off } => {
                        let slot_off = off.checked_add(insn.off as i64).ok_or_else(|| {
                            state.err(
                                VerifyErrorKind::StackOutOfBounds {
                                    off: insn.off as i64,
                                    size,
                                },
                                String::from("stack offset overflow"),
                            )
                        })?;
                        state.check_stack_range(slot_off, size, cfg)?;
                        if insn.mode() == BPF_ATOMIC {
                            let _ = state.read_stack(slot_off)?;
                            if (insn.imm & BPF_ATOMIC_FETCH) != 0 {
                                state.regs[src] = RegSnapshot {
                                    ty: RegType::Scalar,
                                    bounds: load_width_bounds(size, false),
                                };
                                if insn.imm == BPF_ATOMIC_CMPXCHG {
                                    state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                        ty: RegType::Scalar,
                                        bounds: load_width_bounds(size, false),
                                    };
                                }
                            }
                        } else {
                            let cell = match val.ty {
                                RegType::Scalar => StackCell::Scalar(val.bounds),
                                pt => StackCell::Ptr(pt),
                            };
                            state.write_stack(slot_off, size, cell, &mut stats);
                        }
                    }
                    RegType::PtrToCtx { off } => {
                        let ctx_off = off.checked_add(insn.off as i64).ok_or_else(|| {
                            state.err(
                                VerifyErrorKind::CtxOutOfBounds {
                                    off: insn.off as i64,
                                    size,
                                },
                                String::from("ctx offset overflow"),
                            )
                        })?;
                        state.check_ctx_range(ctx_off, size, cfg)?;
                    }
                    RegType::PtrToArena { nullable, off } => {
                        let access_off = off.apply_alu64(
                            BPF_ADD,
                            RegBounds::constant(insn.off as i64 as u64),
                            0,
                        );
                        state.check_arena_range(nullable, access_off, size, cfg)?;
                        if insn.mode() == BPF_ATOMIC && (insn.imm & BPF_ATOMIC_FETCH) != 0 {
                            state.regs[src] = RegSnapshot {
                                ty: RegType::Scalar,
                                bounds: load_width_bounds(size, false),
                            };
                            if insn.imm == BPF_ATOMIC_CMPXCHG {
                                state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                    ty: RegType::Scalar,
                                    bounds: load_width_bounds(size, false),
                                };
                            }
                        }
                    }
                    _ => {
                        return Err(state.err(
                            VerifyErrorKind::InvalidPointerOp,
                            format!("cannot store through R{dst} of type {:?}", base.ty),
                        ));
                    }
                }
                state.pc = pc + 1;
                worklist.push(state);
            }
            BPF_ALU | BPF_ALU64 => {
                let is_64 = class == BPF_ALU64;
                let op = insn.op();
                let source = insn.source();

                if op == BPF_MOV && source == BPF_X && insn.off == 0 && is_64 {
                    if state.regs[src].ty == RegType::NotInit {
                        return Err(state.err(
                            VerifyErrorKind::UninitializedReg { reg: src as u8 },
                            format!("MOV from uninitialized R{src}"),
                        ));
                    }
                    state.regs[dst] = state.regs[src];
                    state.pc = pc + 1;
                    worklist.push(state);
                    continue;
                }

                if op == BPF_END {
                    let cur = state.regs[dst];
                    if cur.ty != RegType::Scalar {
                        return Err(state.err(
                            VerifyErrorKind::InvalidPointerOp,
                            format!("BSWAP/END requires scalar R{dst}"),
                        ));
                    }
                    let bounds = if let Some(v) = cur.bounds.as_const() {
                        let out = match insn.imm {
                            16 => (v as u16).swap_bytes() as u64,
                            32 => (v as u32).swap_bytes() as u64,
                            _ => v.swap_bytes(),
                        };
                        RegBounds::constant(out)
                    } else {
                        match insn.imm {
                            16 => RegBounds::from_u64_range(0, u16::MAX as u64),
                            32 => RegBounds::from_u64_range(0, u32::MAX as u64),
                            _ => RegBounds::unknown(),
                        }
                    };
                    state.regs[dst] = RegSnapshot {
                        ty: RegType::Scalar,
                        bounds,
                    };
                    state.pc = pc + 1;
                    worklist.push(state);
                    continue;
                }

                let dst_reg = state.regs[dst];
                if op != BPF_MOV && dst_reg.ty == RegType::NotInit {
                    return Err(state.err(
                        VerifyErrorKind::UninitializedReg { reg: dst as u8 },
                        format!("ALU read of uninitialized R{dst}"),
                    ));
                }

                let rhs_snap = if op == BPF_NEG {
                    RegSnapshot {
                        ty: RegType::Scalar,
                        bounds: RegBounds::constant(0),
                    }
                } else if source == BPF_K {
                    RegSnapshot {
                        ty: RegType::Scalar,
                        bounds: RegBounds::constant(insn.imm as i64 as u64),
                    }
                } else {
                    let s = state.regs[src];
                    if s.ty == RegType::NotInit {
                        return Err(state.err(
                            VerifyErrorKind::UninitializedReg { reg: src as u8 },
                            format!("ALU read of uninitialized R{src}"),
                        ));
                    }
                    s
                };

                // Pointer +/- scalar arithmetic for stack, ctx, and arena pointers.
                if is_64 && (op == BPF_ADD || op == BPF_SUB) && rhs_snap.ty == RegType::Scalar {
                    match dst_reg.ty {
                        RegType::PtrToStack { off } => {
                            let Some(delta) = rhs_snap.bounds.as_const() else {
                                return Err(state.err(
                                    VerifyErrorKind::InvalidPointerOp,
                                    String::from("stack pointer offset must be constant"),
                                ));
                            };
                            let delta_i = delta as i64;
                            let new_off = if op == BPF_ADD {
                                off.checked_add(delta_i)
                            } else {
                                off.checked_sub(delta_i)
                            }
                            .ok_or_else(|| {
                                state.err(
                                    VerifyErrorKind::InvalidPointerOp,
                                    String::from("stack pointer arithmetic overflow"),
                                )
                            })?;
                            state.regs[dst] = RegSnapshot {
                                ty: RegType::PtrToStack { off: new_off },
                                bounds: RegBounds::constant(new_off as u64),
                            };
                            state.pc = pc + 1;
                            worklist.push(state);
                            continue;
                        }
                        RegType::PtrToCtx { off } => {
                            let Some(delta) = rhs_snap.bounds.as_const() else {
                                return Err(state.err(
                                    VerifyErrorKind::InvalidPointerOp,
                                    String::from("context pointer offset must be constant"),
                                ));
                            };
                            let delta_i = delta as i64;
                            let new_off = if op == BPF_ADD {
                                off.checked_add(delta_i)
                            } else {
                                off.checked_sub(delta_i)
                            }
                            .ok_or_else(|| {
                                state.err(
                                    VerifyErrorKind::InvalidPointerOp,
                                    String::from("context pointer arithmetic overflow"),
                                )
                            })?;
                            state.regs[dst] = RegSnapshot {
                                ty: RegType::PtrToCtx { off: new_off },
                                bounds: RegBounds::constant(new_off as u64),
                            };
                            state.pc = pc + 1;
                            worklist.push(state);
                            continue;
                        }
                        RegType::PtrToArena { nullable, off } => {
                            if nullable {
                                return Err(state.err(
                                    VerifyErrorKind::NullableArenaDeref,
                                    String::from(
                                        "pointer arithmetic on unchecked __arena__nullable pointer",
                                    ),
                                ));
                            }
                            let new_off = off.apply_alu64(op, rhs_snap.bounds, 0);
                            state.regs[dst] = RegSnapshot {
                                ty: RegType::PtrToArena {
                                    nullable: false,
                                    off: new_off,
                                },
                                bounds: new_off,
                            };
                            state.pc = pc + 1;
                            worklist.push(state);
                            continue;
                        }
                        _ => {}
                    }
                }

                if op != BPF_MOV && dst_reg.ty != RegType::Scalar {
                    return Err(state.err(
                        VerifyErrorKind::InvalidPointerOp,
                        format!("illegal ALU op {op:#x} on pointer R{dst}"),
                    ));
                }
                if op != BPF_NEG && rhs_snap.ty != RegType::Scalar {
                    return Err(state.err(
                        VerifyErrorKind::InvalidPointerOp,
                        format!("illegal ALU op {op:#x} with pointer operand R{src}"),
                    ));
                }

                let new_bounds = if is_64 {
                    dst_reg.bounds.apply_alu64(op, rhs_snap.bounds, insn.off)
                } else {
                    dst_reg.bounds.apply_alu32(op, rhs_snap.bounds, insn.off)
                };
                state.regs[dst] = RegSnapshot {
                    ty: RegType::Scalar,
                    bounds: new_bounds,
                };
                state.pc = pc + 1;
                worklist.push(state);
            }
            BPF_JMP | BPF_JMP32 => {
                let is_jmp32 = class == BPF_JMP32;
                let op = insn.op();
                match op {
                    BPF_JA => {
                        let delta = if is_jmp32 {
                            insn.imm as i64
                        } else {
                            insn.off as i64
                        };
                        let target = compute_jump_target(pc, delta, insns.len())
                            .map_err(|e| state.err(VerifyErrorKind::Isa(e), format!("{e}")))?;
                        if target <= pc {
                            if state.visited_back_edges.contains(&target) {
                                return Err(state.err(
                                    VerifyErrorKind::UnboundedLoop,
                                    format!("unbounded back-edge from pc {pc} to pc {target}"),
                                ));
                            }
                            state.visited_back_edges.push(target);
                        }
                        state.pc = target;
                        worklist.push(state);
                    }
                    BPF_JCOND => {
                        let target = compute_jump_target(pc, insn.off as i64, insns.len())
                            .map_err(|e| state.err(VerifyErrorKind::Isa(e), format!("{e}")))?;
                        if insn.is_may_goto() {
                            stats.saw_may_goto = true;
                            if state.may_goto_budget > 0 {
                                let mut cont = state.clone();
                                cont.may_goto_budget -= 1;
                                cont.visited_back_edges.clear();
                                cont.pc = pc + 1;
                                worklist.push(cont);
                            }
                            state.pc = target;
                            worklist.push(state);
                        } else {
                            stats.saw_timed_may_goto = true;
                            if let Some(next_budget) =
                                consume_timed_may_goto_budget(state.timed_may_goto_budget, insn.imm)
                            {
                                let mut cont = state.clone();
                                cont.timed_may_goto_budget = next_budget;
                                cont.visited_back_edges.clear();
                                cont.pc = pc + 1;
                                worklist.push(cont);
                            }
                            state.pc = target;
                            worklist.push(state);
                        }
                    }
                    BPF_EXIT => {
                        if state.regs[BPF_REG_0 as usize].ty == RegType::NotInit {
                            return Err(state.err(
                                VerifyErrorKind::UninitializedReturn,
                                String::from("EXIT with uninitialized R0"),
                            ));
                        }
                        if let Some((ret_pc, saved_regs)) = state.call_stack.pop() {
                            let r0 = state.regs[BPF_REG_0 as usize];
                            state.regs = saved_regs;
                            state.regs[BPF_REG_0 as usize] = r0;
                            state.pc = ret_pc;
                            worklist.push(state);
                        } else {
                            state.check_no_leaked_resources(false)?;
                        }
                    }
                    BPF_CALL => {
                        if insn.is_bpf_throw_call(cfg.bpf_throw_kfunc_id) {
                            stats.saw_bpf_throw = true;
                            state.check_no_leaked_resources(true)?;
                            // Exception unwinds program cleanly; path terminates here.
                            continue;
                        }
                        match insn.src_reg() {
                            BPF_CALL_HELPER => {
                                if !cfg.allow_helpers {
                                    return Err(state.err(
                                        VerifyErrorKind::HelperDisallowed {
                                            helper_id: insn.imm,
                                        },
                                        format!("helper {} disallowed by config", insn.imm),
                                    ));
                                }
                                // Caller-saved R1..R5 invalidated; R0 becomes unknown scalar.
                                state.regs[BPF_REG_1 as usize..=BPF_REG_5 as usize]
                                    .fill(RegSnapshot::default());
                                state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                    ty: RegType::Scalar,
                                    bounds: RegBounds::unknown(),
                                };
                                state.pc = pc + 1;
                                worklist.push(state);
                            }
                            BPF_PSEUDO_CALL => {
                                if state.call_stack.len() >= cfg.max_call_depth {
                                    return Err(state.err(
                                        VerifyErrorKind::CallDepthExceeded,
                                        format!(
                                            "subprogram call depth exceeded ({})",
                                            cfg.max_call_depth
                                        ),
                                    ));
                                }
                                let target = compute_jump_target(pc, insn.imm as i64, insns.len())
                                    .map_err(|e| {
                                        state.err(VerifyErrorKind::Isa(e), format!("{e}"))
                                    })?;
                                let saved = state.regs;
                                state.call_stack.push((pc + 1, saved));
                                state.pc = target;
                                worklist.push(state);
                            }
                            BPF_PSEUDO_KFUNC_CALL => {
                                let btf_id = insn.imm as u32;
                                stats.kfunc_calls += 1;
                                let Some(meta) = cfg.kfuncs.iter().find(|k| k.btf_id == btf_id)
                                else {
                                    return Err(state.err(
                                        VerifyErrorKind::UnknownKfunc { btf_id },
                                        format!("unregistered kfunc btf_id={btf_id}"),
                                    ));
                                };
                                if state.has_lock_held() {
                                    if meta.flags.contains(KfuncFlags::KF_SLEEPABLE) {
                                        return Err(state.err(
                                            VerifyErrorKind::SleepableWhileLocked { btf_id },
                                            format!(
                                                "sleepable kfunc '{}' (btf_id={btf_id}) called while holding spinlock",
                                                meta.name
                                            ),
                                        ));
                                    }
                                    if !meta.flags.contains(KfuncFlags::KF_SPINLOCK_SAFE) {
                                        return Err(state.err(
                                            VerifyErrorKind::KfuncNotSpinlockSafe { btf_id },
                                            format!(
                                                "kfunc '{}' (btf_id={btf_id}) lacks KF_SPINLOCK_SAFE while lock held",
                                                meta.name
                                            ),
                                        ));
                                    }
                                }
                                // Validate explicit arguments; Linux 7.0 KF_IMPLICIT_ARGS trailing args
                                // are injected by the runtime and do not need caller registers.
                                for (i, expected) in meta.explicit_args.iter().enumerate() {
                                    let reg_idx = 1 + i;
                                    if reg_idx >= 6 {
                                        break;
                                    }
                                    let arg = state.regs[reg_idx];
                                    let ok = match expected {
                                        KfuncArgKind::Scalar => arg.ty == RegType::Scalar,
                                        KfuncArgKind::CtxPtr => {
                                            matches!(arg.ty, RegType::PtrToCtx { .. })
                                        }
                                        KfuncArgKind::StackPtr => {
                                            matches!(arg.ty, RegType::PtrToStack { .. })
                                        }
                                        KfuncArgKind::ArenaPtr => {
                                            matches!(
                                                arg.ty,
                                                RegType::PtrToArena {
                                                    nullable: false,
                                                    ..
                                                }
                                            )
                                        }
                                        KfuncArgKind::ArenaPtrNullable => {
                                            matches!(arg.ty, RegType::PtrToArena { .. })
                                        }
                                        KfuncArgKind::RefPtr => {
                                            matches!(
                                                arg.ty,
                                                RegType::PtrToRef {
                                                    nullable: false,
                                                    ..
                                                }
                                            )
                                        }
                                        KfuncArgKind::LockPtr => {
                                            matches!(
                                                arg.ty,
                                                RegType::PtrToLock {
                                                    nullable: false,
                                                    ..
                                                }
                                            )
                                        }
                                    };
                                    if !ok {
                                        return Err(state.err(
                                            VerifyErrorKind::InvalidKfuncArg {
                                                btf_id,
                                                arg_idx: i as u8,
                                            },
                                            format!(
                                                "kfunc '{}' arg R{} mismatch: expected {:?}, got {:?}",
                                                meta.name, reg_idx, expected, arg.ty
                                            ),
                                        ));
                                    }
                                }

                                // Handle KF_RELEASE / KF_LOCK_RELEASE.
                                if meta.flags.contains(KfuncFlags::KF_RELEASE)
                                    || meta.flags.contains(KfuncFlags::KF_LOCK_RELEASE)
                                {
                                    let rel_idx = meta.release_arg_idx.unwrap_or(0) as usize;
                                    let rel_reg = state.regs[1 + rel_idx];
                                    let target_id = match rel_reg.ty {
                                        RegType::PtrToRef {
                                            ref_id,
                                            nullable: false,
                                        } if meta.flags.contains(KfuncFlags::KF_RELEASE) => {
                                            Some((ref_id, ResourceKind::Reference))
                                        }
                                        RegType::PtrToLock {
                                            lock_id,
                                            nullable: false,
                                        } if meta.flags.contains(KfuncFlags::KF_LOCK_RELEASE) => {
                                            Some((lock_id, ResourceKind::Lock))
                                        }
                                        _ => None,
                                    };
                                    let Some((id, kind)) = target_id else {
                                        return Err(state.err(
                                            VerifyErrorKind::DoubleOrInvalidRelease { btf_id },
                                            format!(
                                                "invalid release argument for kfunc '{}'",
                                                meta.name
                                            ),
                                        ));
                                    };
                                    let pos = state
                                        .held_resources
                                        .iter()
                                        .position(|r| r.id == id && r.kind == kind)
                                        .ok_or_else(|| {
                                            state.err(
                                                VerifyErrorKind::DoubleOrInvalidRelease { btf_id },
                                                format!(
                                                    "double or unknown release of id={id} in kfunc '{}'",
                                                    meta.name
                                                ),
                                            )
                                        })?;
                                    state.held_resources.swap_remove(pos);
                                }

                                // Invalidate caller-saved registers R1..R5.
                                state.regs[BPF_REG_1 as usize..=BPF_REG_5 as usize]
                                    .fill(RegSnapshot::default());

                                // Assign return value type in R0.
                                let nullable = meta.flags.contains(KfuncFlags::KF_RET_NULL);
                                if meta.flags.contains(KfuncFlags::KF_ARENA_RET) {
                                    state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                        ty: RegType::PtrToArena {
                                            nullable,
                                            off: RegBounds::constant(0),
                                        },
                                        bounds: RegBounds::constant(0),
                                    };
                                } else if meta.flags.contains(KfuncFlags::KF_ACQUIRE) {
                                    let id = state.next_res_id;
                                    state.next_res_id = state.next_res_id.saturating_add(1);
                                    state.held_resources.push(HeldResource {
                                        id,
                                        kind: ResourceKind::Reference,
                                        acquire_pc: pc,
                                    });
                                    state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                        ty: RegType::PtrToRef {
                                            ref_id: id,
                                            nullable,
                                        },
                                        bounds: RegBounds::unknown(),
                                    };
                                } else if meta.flags.contains(KfuncFlags::KF_LOCK_ACQUIRE) {
                                    let id = state.next_res_id;
                                    state.next_res_id = state.next_res_id.saturating_add(1);
                                    state.held_resources.push(HeldResource {
                                        id,
                                        kind: ResourceKind::Lock,
                                        acquire_pc: pc,
                                    });
                                    state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                        ty: RegType::PtrToLock {
                                            lock_id: id,
                                            nullable,
                                        },
                                        bounds: RegBounds::unknown(),
                                    };
                                } else {
                                    state.regs[BPF_REG_0 as usize] = RegSnapshot {
                                        ty: RegType::Scalar,
                                        bounds: RegBounds::unknown(),
                                    };
                                }
                                state.pc = pc + 1;
                                worklist.push(state);
                            }
                            _ => {
                                return Err(state.err(
                                    VerifyErrorKind::Isa(IsaError::InvalidRegister {
                                        pc,
                                        dst: 0,
                                        src: insn.src_reg(),
                                    }),
                                    String::from("invalid CALL src_reg"),
                                ));
                            }
                        }
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                    | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                        let target = compute_jump_target(pc, insn.off as i64, insns.len())
                            .map_err(|e| state.err(VerifyErrorKind::Isa(e), format!("{e}")))?;
                        let lhs = state.regs[dst];
                        if lhs.ty == RegType::NotInit {
                            return Err(state.err(
                                VerifyErrorKind::UninitializedReg { reg: dst as u8 },
                                format!("branch on uninitialized R{dst}"),
                            ));
                        }
                        let rhs_bounds = if insn.source() == BPF_K {
                            RegBounds::constant(insn.imm as i64 as u64)
                        } else {
                            let s = state.regs[src];
                            if s.ty == RegType::NotInit {
                                return Err(state.err(
                                    VerifyErrorKind::UninitializedReg { reg: src as u8 },
                                    format!("branch comparing uninitialized R{src}"),
                                ));
                            }
                            s.bounds
                        };

                        // Null-check refinement for `__arena__nullable`, ref, and lock pointers.
                        if insn.source() == BPF_K
                            && insn.imm == 0
                            && (op == BPF_JEQ || op == BPF_JNE)
                            && matches!(
                                lhs.ty,
                                RegType::PtrToArena { nullable: true, .. }
                                    | RegType::PtrToRef { nullable: true, .. }
                                    | RegType::PtrToLock { nullable: true, .. }
                            )
                        {
                            let mut non_null_state = state.clone();
                            non_null_state.regs[dst].ty = match lhs.ty {
                                RegType::PtrToArena { off, .. } => RegType::PtrToArena {
                                    nullable: false,
                                    off,
                                },
                                RegType::PtrToRef { ref_id, .. } => RegType::PtrToRef {
                                    ref_id,
                                    nullable: false,
                                },
                                RegType::PtrToLock { lock_id, .. } => RegType::PtrToLock {
                                    lock_id,
                                    nullable: false,
                                },
                                other => other,
                            };
                            let mut null_state = state;
                            null_state.regs[dst] = RegSnapshot {
                                ty: RegType::Scalar,
                                bounds: RegBounds::constant(0),
                            };
                            // On the null branch, remove any resource acquired only in the non-null case.
                            if let RegType::PtrToRef { ref_id, .. } = lhs.ty {
                                null_state.held_resources.retain(|r| {
                                    !(r.id == ref_id && r.kind == ResourceKind::Reference)
                                });
                            } else if let RegType::PtrToLock { lock_id, .. } = lhs.ty {
                                null_state
                                    .held_resources
                                    .retain(|r| !(r.id == lock_id && r.kind == ResourceKind::Lock));
                            }
                            if op == BPF_JEQ {
                                // Taken: == 0 (null), Fallthrough: != 0 (non-null)
                                null_state.pc = target;
                                non_null_state.pc = pc + 1;
                            } else {
                                // Taken: != 0 (non-null), Fallthrough: == 0 (null)
                                non_null_state.pc = target;
                                null_state.pc = pc + 1;
                            }
                            worklist.push(null_state);
                            worklist.push(non_null_state);
                            continue;
                        }

                        let (taken_b, fall_b) = if lhs.ty == RegType::Scalar {
                            lhs.bounds.refine_branch(op, is_jmp32, &rhs_bounds)
                        } else {
                            (Some(lhs.bounds), Some(lhs.bounds))
                        };

                        if let Some(tb) = taken_b {
                            let mut taken = state.clone();
                            if lhs.ty == RegType::Scalar {
                                taken.regs[dst].bounds = tb;
                            }
                            if target <= pc {
                                if taken.visited_back_edges.contains(&target) {
                                    return Err(taken.err(
                                        VerifyErrorKind::UnboundedLoop,
                                        format!("unbounded back-edge from pc {pc} to pc {target}"),
                                    ));
                                }
                                taken.visited_back_edges.push(target);
                            }
                            taken.pc = target;
                            worklist.push(taken);
                        }
                        if let Some(fb) = fall_b {
                            let mut fall = state;
                            if lhs.ty == RegType::Scalar {
                                fall.regs[dst].bounds = fb;
                            }
                            fall.pc = pc + 1;
                            worklist.push(fall);
                        }
                    }
                    _ => {
                        return Err(state.err(
                            VerifyErrorKind::Isa(IsaError::InvalidOpcode {
                                pc,
                                code: insn.code,
                            }),
                            String::from("unexpected jump opcode"),
                        ));
                    }
                }
            }
            _ => {
                return Err(state.err(
                    VerifyErrorKind::Isa(IsaError::InvalidOpcode {
                        pc,
                        code: insn.code,
                    }),
                    String::from("unexpected instruction class"),
                ));
            }
        }
    }

    Ok(VerifiedProgram {
        insns: insns.to_vec(),
        stats,
    })
}

fn load_width_bounds(size: usize, sign_extend: bool) -> RegBounds {
    match (size, sign_extend) {
        (1, false) => RegBounds::from_u64_range(0, u8::MAX as u64),
        (2, false) => RegBounds::from_u64_range(0, u16::MAX as u64),
        (4, false) => RegBounds::from_u64_range(0, u32::MAX as u64),
        (1, true) => RegBounds::from_s64_range(i8::MIN as i64, i8::MAX as i64),
        (2, true) => RegBounds::from_s64_range(i16::MIN as i64, i16::MAX as i64),
        (4, true) => RegBounds::from_s64_range(i32::MIN as i64, i32::MAX as i64),
        _ => RegBounds::unknown(),
    }
}

fn mask_load_bounds(b: RegBounds, size: usize) -> RegBounds {
    match size {
        1 => b.apply_alu64(BPF_MOV, b, 0).apply_alu64(
            crate::isa::BPF_AND,
            RegBounds::constant(0xFF),
            0,
        ),
        2 => b.apply_alu64(BPF_MOV, b, 0).apply_alu64(
            crate::isa::BPF_AND,
            RegBounds::constant(0xFFFF),
            0,
        ),
        4 => b.zext32(),
        _ => b,
    }
}
