//! Pure-safe `#![no_std]` Proof-Carrying Code (PCC) certificate format and single-pass
//! linear checker for RFC 9669 eBPF bytecode (`M7.12g`).
//!
//! An offline prover emits a [`PccCertificate`] binding:
//! - the program length and SHA-256 bytecode digest,
//! - per-instruction pre-state register, stack-depth, and live-resource invariants,
//! - explicit helper/kfunc signature IDs authorized for each `BPF_CALL` site, and
//! - a strictly decreasing well-founded termination rank (plus explicit `may_goto` /
//!   `timed_may_goto` loop-exit witnesses for backward edges).
//!
//! [`check_pcc_certificate`] validates all invariants in a single **O(N)** linear pass
//! with zero abstract-interpretation fixpoint loops, zero worklists, and fail-closed
//! rejection on any missing, truncated, tampered, digest-mismatched, or unsound fact.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::isa::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_ATOMIC, BPF_ATOMIC_CMPXCHG, BPF_ATOMIC_FETCH, BPF_CALL,
    BPF_CALL_HELPER, BPF_END, BPF_EXIT, BPF_FUNC_THROW, BPF_JA, BPF_JCOND, BPF_JEQ, BPF_JGE,
    BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE,
    BPF_JSLT, BPF_K, BPF_LD, BPF_LDX, BPF_MEMSX, BPF_MOV, BPF_NEG, BPF_PSEUDO_CALL,
    BPF_PSEUDO_KFUNC_CALL, BPF_REG_0, BPF_REG_1, BPF_REG_FP, BPF_ST, BPF_STX, BPF_SUB, BPF_X,
    BpfInsn, IsaError, NUM_REGS, compute_jump_target, validate_program_encoding,
};
use crate::tnum::RegBounds;
use crate::verifier::{
    DEFAULT_ARENA_SIZE, DEFAULT_CTX_SIZE, DEFAULT_MAX_MAY_GOTO_DEPTH, DEFAULT_MAX_STACK_SIZE,
};

/// 8-byte wire magic identifying a serialized Moss PCC certificate.
pub const PCC_MAGIC: [u8; 8] = *b"MOSSPCC1";
/// Supported PCC certificate format version.
pub const PCC_VERSION: u32 = 1;
/// Hard ceiling on instruction slots accepted by the PCC checker.
pub const PCC_MAX_PROGRAM_LEN: usize = 65_536;
/// Hard ceiling on entries in `allowed_helper_ids`.
pub const PCC_MAX_HELPERS: usize = 1_024;

/// Fixed wire size of a serialized [`PccCertificate`] header (bytes).
pub const PCC_CERT_HEADER_LEN: usize = 8 + 4 + 4 + 32 + 4 + 4 + 4 + 4 + 4;
/// Fixed wire size of a serialized [`PccRegFact`] (bytes).
pub const PCC_REG_FACT_WIRE_LEN: usize = 48;
/// Fixed wire size of a serialized [`PccInsnAnnotation`] (bytes).
pub const PCC_ANN_WIRE_LEN: usize = 40 + (NUM_REGS * PCC_REG_FACT_WIRE_LEN);

// ---------------------------------------------------------------------------
// Policy Configuration
// ---------------------------------------------------------------------------

/// Policy limits enforced by [`check_pcc_certificate_with_config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccConfig {
    /// Maximum private stack frame size in bytes (supports 32 KB+ frames).
    pub max_stack_size: u32,
    /// Maximum context buffer size in bytes.
    pub ctx_size: u32,
    /// Maximum `__arena` region size in bytes.
    pub arena_size: u32,
    /// Maximum loop iteration witness bound for `may_goto` / `timed_may_goto`.
    pub max_may_goto_depth: u32,
    /// Whether non-throw helper calls (`src_reg == 0`) are allowed.
    pub allow_helpers: bool,
}

impl Default for PccConfig {
    fn default() -> Self {
        Self {
            max_stack_size: DEFAULT_MAX_STACK_SIZE as u32,
            ctx_size: DEFAULT_CTX_SIZE as u32,
            arena_size: DEFAULT_ARENA_SIZE as u32,
            max_may_goto_depth: DEFAULT_MAX_MAY_GOTO_DEPTH,
            allow_helpers: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate Data Model
// ---------------------------------------------------------------------------

/// Abstract type tag carried in a [`PccRegFact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PccRegKind {
    /// Uninitialized register (cannot be read, dereferenced, or returned in `R0`).
    NotInit,
    /// Scalar integer bounded by `[umin, umax]` and `[smin, smax]`.
    Scalar,
    /// Context pointer at byte offset `off`.
    PtrToCtx,
    /// Private stack pointer at signed byte offset `off` relative to `R10`.
    PtrToStack,
    /// `__arena` address-space pointer (optionally nullable).
    PtrToArena {
        /// True for `__arena__nullable` pointers prior to a non-null check.
        nullable: bool,
    },
    /// Acquired reference token.
    PtrToRef {
        /// Resource identifier assigned at acquisition.
        ref_id: u32,
        /// True if acquisition may have returned NULL.
        nullable: bool,
    },
    /// Acquired spinlock token.
    PtrToLock {
        /// Lock identifier assigned at acquisition.
        lock_id: u32,
        /// True if acquisition may have returned NULL.
        nullable: bool,
    },
}

/// Per-register invariant stored inside a [`PccInsnAnnotation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccRegFact {
    /// Register type classification.
    pub kind: PccRegKind,
    /// Constant byte offset for `PtrToCtx` / `PtrToStack` (0 for non-offset kinds).
    pub off: i64,
    /// Unsigned minimum value / arena offset.
    pub umin: u64,
    /// Unsigned maximum value / arena offset.
    pub umax: u64,
    /// Signed minimum value / arena offset.
    pub smin: i64,
    /// Signed maximum value / arena offset.
    pub smax: i64,
}

impl Default for PccRegFact {
    fn default() -> Self {
        Self::not_init()
    }
}

impl PccRegFact {
    /// Uninitialized register fact.
    #[inline]
    pub const fn not_init() -> Self {
        Self {
            kind: PccRegKind::NotInit,
            off: 0,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
        }
    }

    /// Fully unconstrained scalar fact.
    #[inline]
    pub const fn scalar_unknown() -> Self {
        Self {
            kind: PccRegKind::Scalar,
            off: 0,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
        }
    }

    /// Constant scalar fact equal to `val`.
    #[inline]
    pub const fn scalar_const(val: u64) -> Self {
        let s = val as i64;
        Self {
            kind: PccRegKind::Scalar,
            off: 0,
            umin: val,
            umax: val,
            smin: s,
            smax: s,
        }
    }

    /// Scalar fact derived from [`RegBounds`].
    #[inline]
    pub const fn scalar_from_bounds(b: RegBounds) -> Self {
        Self {
            kind: PccRegKind::Scalar,
            off: 0,
            umin: b.umin_value,
            umax: b.umax_value,
            smin: b.smin_value,
            smax: b.smax_value,
        }
    }

    /// Convert scalar bounds into [`RegBounds`] for exact transfer checks.
    #[inline]
    pub fn to_reg_bounds(self) -> RegBounds {
        RegBounds::from_u64_range(self.umin, self.umax)
    }

    /// Context pointer at byte offset `off`.
    #[inline]
    pub const fn ptr_to_ctx(off: i64) -> Self {
        Self {
            kind: PccRegKind::PtrToCtx,
            off,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
        }
    }

    /// Stack pointer at signed byte offset `off` relative to `R10`.
    #[inline]
    pub const fn ptr_to_stack(off: i64) -> Self {
        Self {
            kind: PccRegKind::PtrToStack,
            off,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
        }
    }

    /// Arena pointer with optional nullability and offset bounds.
    #[inline]
    pub const fn ptr_to_arena(nullable: bool, umin: u64, umax: u64, smin: i64, smax: i64) -> Self {
        Self {
            kind: PccRegKind::PtrToArena { nullable },
            off: 0,
            umin,
            umax,
            smin,
            smax,
        }
    }

    /// Check internal consistency of this register fact (O(1), fail-closed).
    #[inline]
    pub const fn is_well_formed(&self) -> bool {
        if self.umin > self.umax || self.smin > self.smax {
            return false;
        }
        match self.kind {
            PccRegKind::NotInit => true,
            PccRegKind::Scalar => {
                // Reject contradictory non-negative signed/unsigned ranges.
                if self.smin >= 0 && self.smax >= 0 {
                    let su_min = self.smin as u64;
                    let su_max = self.smax as u64;
                    if su_min > self.umax || self.umin > su_max {
                        return false;
                    }
                }
                true
            }
            PccRegKind::PtrToCtx => self.off >= 0,
            PccRegKind::PtrToStack => self.off <= 0,
            PccRegKind::PtrToArena { .. } => true,
            PccRegKind::PtrToRef { ref_id, .. } => ref_id != 0,
            PccRegKind::PtrToLock { lock_id, .. } => lock_id != 0,
        }
    }

    /// Returns `true` if `self` is a sound over-approximation of `other` (`other <= self`).
    ///
    /// Widening to [`PccRegKind::NotInit`] is always sound because any subsequent read of a
    /// `NotInit` register is rejected by the checker. Narrowing nullable to non-null or
    /// shrinking bounds below `other` is rejected.
    #[inline]
    pub const fn subsumes(&self, other: &Self) -> bool {
        match (self.kind, other.kind) {
            (PccRegKind::NotInit, _) => true,
            (PccRegKind::Scalar, PccRegKind::Scalar) => {
                self.umin <= other.umin
                    && other.umax <= self.umax
                    && self.smin <= other.smin
                    && other.smax <= self.smax
            }
            (PccRegKind::PtrToCtx, PccRegKind::PtrToCtx) => self.off == other.off,
            (PccRegKind::PtrToStack, PccRegKind::PtrToStack) => self.off == other.off,
            (
                PccRegKind::PtrToArena { nullable: s_null },
                PccRegKind::PtrToArena { nullable: o_null },
            ) => {
                (!o_null || s_null)
                    && self.umin <= other.umin
                    && other.umax <= self.umax
                    && self.smin <= other.smin
                    && other.smax <= self.smax
            }
            (
                PccRegKind::PtrToRef {
                    ref_id: s_id,
                    nullable: s_null,
                },
                PccRegKind::PtrToRef {
                    ref_id: o_id,
                    nullable: o_null,
                },
            ) => s_id == o_id && (!o_null || s_null),
            (
                PccRegKind::PtrToLock {
                    lock_id: s_id,
                    nullable: s_null,
                },
                PccRegKind::PtrToLock {
                    lock_id: o_id,
                    nullable: o_null,
                },
            ) => s_id == o_id && (!o_null || s_null),
            _ => false,
        }
    }

    /// Least upper bound of two well-formed register facts.
    pub const fn join(self, other: Self) -> Self {
        match (self.kind, other.kind) {
            (PccRegKind::NotInit, _) | (_, PccRegKind::NotInit) => Self::not_init(),
            (PccRegKind::Scalar, PccRegKind::Scalar) => Self {
                kind: PccRegKind::Scalar,
                off: 0,
                umin: if self.umin < other.umin {
                    self.umin
                } else {
                    other.umin
                },
                umax: if self.umax > other.umax {
                    self.umax
                } else {
                    other.umax
                },
                smin: if self.smin < other.smin {
                    self.smin
                } else {
                    other.smin
                },
                smax: if self.smax > other.smax {
                    self.smax
                } else {
                    other.smax
                },
            },
            (PccRegKind::PtrToCtx, PccRegKind::PtrToCtx) if self.off == other.off => self,
            (PccRegKind::PtrToStack, PccRegKind::PtrToStack) if self.off == other.off => self,
            (PccRegKind::PtrToArena { nullable: a }, PccRegKind::PtrToArena { nullable: b }) => {
                Self {
                    kind: PccRegKind::PtrToArena { nullable: a || b },
                    off: 0,
                    umin: if self.umin < other.umin {
                        self.umin
                    } else {
                        other.umin
                    },
                    umax: if self.umax > other.umax {
                        self.umax
                    } else {
                        other.umax
                    },
                    smin: if self.smin < other.smin {
                        self.smin
                    } else {
                        other.smin
                    },
                    smax: if self.smax > other.smax {
                        self.smax
                    } else {
                        other.smax
                    },
                }
            }
            (
                PccRegKind::PtrToRef {
                    ref_id: a_id,
                    nullable: a_null,
                },
                PccRegKind::PtrToRef {
                    ref_id: b_id,
                    nullable: b_null,
                },
            ) if a_id == b_id => Self {
                kind: PccRegKind::PtrToRef {
                    ref_id: a_id,
                    nullable: a_null || b_null,
                },
                off: 0,
                umin: 0,
                umax: u64::MAX,
                smin: i64::MIN,
                smax: i64::MAX,
            },
            (
                PccRegKind::PtrToLock {
                    lock_id: a_id,
                    nullable: a_null,
                },
                PccRegKind::PtrToLock {
                    lock_id: b_id,
                    nullable: b_null,
                },
            ) if a_id == b_id => Self {
                kind: PccRegKind::PtrToLock {
                    lock_id: a_id,
                    nullable: a_null || b_null,
                },
                off: 0,
                umin: 0,
                umax: u64::MAX,
                smin: i64::MIN,
                smax: i64::MAX,
            },
            _ => Self::not_init(),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let (tag, nullable, res_id) = match self.kind {
            PccRegKind::NotInit => (0u8, 0u8, 0u32),
            PccRegKind::Scalar => (1u8, 0u8, 0u32),
            PccRegKind::PtrToCtx => (2u8, 0u8, 0u32),
            PccRegKind::PtrToStack => (3u8, 0u8, 0u32),
            PccRegKind::PtrToArena { nullable } => (4u8, nullable as u8, 0u32),
            PccRegKind::PtrToRef { ref_id, nullable } => (5u8, nullable as u8, ref_id),
            PccRegKind::PtrToLock { lock_id, nullable } => (6u8, nullable as u8, lock_id),
        };
        out.push(tag);
        out.push(nullable);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&res_id.to_le_bytes());
        out.extend_from_slice(&self.off.to_le_bytes());
        out.extend_from_slice(&self.umin.to_le_bytes());
        out.extend_from_slice(&self.umax.to_le_bytes());
        out.extend_from_slice(&self.smin.to_le_bytes());
        out.extend_from_slice(&self.smax.to_le_bytes());
    }

    fn decode_from(bytes: &[u8]) -> Result<Self, PccError> {
        if bytes.len() < PCC_REG_FACT_WIRE_LEN {
            return Err(PccError::TruncatedCertificate);
        }
        let tag = bytes[0];
        let nullable_raw = bytes[1];
        if bytes[2] != 0 || bytes[3] != 0 || nullable_raw > 1 {
            return Err(PccError::MalformedEncoding);
        }
        let nullable = nullable_raw != 0;
        let res_id = read_u32_le(bytes, 4)?;
        let off = read_i64_le(bytes, 8)?;
        let umin = read_u64_le(bytes, 16)?;
        let umax = read_u64_le(bytes, 24)?;
        let smin = read_i64_le(bytes, 32)?;
        let smax = read_i64_le(bytes, 40)?;
        let kind = match tag {
            0 if !nullable && res_id == 0 => PccRegKind::NotInit,
            1 if !nullable && res_id == 0 => PccRegKind::Scalar,
            2 if !nullable && res_id == 0 => PccRegKind::PtrToCtx,
            3 if !nullable && res_id == 0 => PccRegKind::PtrToStack,
            4 if res_id == 0 => PccRegKind::PtrToArena { nullable },
            5 => PccRegKind::PtrToRef {
                ref_id: res_id,
                nullable,
            },
            6 => PccRegKind::PtrToLock {
                lock_id: res_id,
                nullable,
            },
            _ => return Err(PccError::MalformedEncoding),
        };
        Ok(Self {
            kind,
            off,
            umin,
            umax,
            smin,
            smax,
        })
    }
}

/// Loop-exit witness attached to a backward jump instruction inside a bounded loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccLoopWitness {
    /// Instruction PC of a `may_goto` / `timed_may_goto` guard inside `[target, pc]`.
    pub exit_pc: u32,
    /// Certified finite upper bound on loop iterations (`1..=max_loop_bound`).
    pub bound: u32,
}

/// Per-instruction pre-state annotation verified in O(1) per slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccInsnAnnotation {
    /// Instruction slot index (must match the slot index in the program slice).
    pub pc: u32,
    /// Pre-state abstract facts for `R0..=R10`.
    pub regs: [PccRegFact; NUM_REGS],
    /// Maximum private stack bytes used (relative to `R10`).
    pub max_stack_depth: u32,
    /// Number of acquired locks/references live at `pc`.
    pub held_resources: u32,
    /// Certified helper ID or kfunc BTF ID expected at a `BPF_CALL` instruction.
    pub helper_sig_id: Option<u32>,
    /// Optional loop-exit witness required for any backward edge (`target <= pc`).
    pub loop_witness: Option<PccLoopWitness>,
    /// Strictly decreasing well-founded termination rank.
    pub rank: u64,
}

impl PccInsnAnnotation {
    /// Create a blank annotation at `pc` with `NotInit` registers and rank `rank`.
    pub const fn blank(pc: u32, rank: u64) -> Self {
        Self {
            pc,
            regs: [PccRegFact::not_init(); NUM_REGS],
            max_stack_depth: 0,
            held_resources: 0,
            helper_sig_id: None,
            loop_witness: None,
            rank,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.pc.to_le_bytes());
        out.extend_from_slice(&self.max_stack_depth.to_le_bytes());
        out.extend_from_slice(&self.held_resources.to_le_bytes());
        let flags: u32 =
            (self.helper_sig_id.is_some() as u32) | ((self.loop_witness.is_some() as u32) << 1);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&self.helper_sig_id.unwrap_or(0).to_le_bytes());
        let (exit_pc, bound) = match self.loop_witness {
            Some(w) => (w.exit_pc, w.bound),
            None => (0, 0),
        };
        out.extend_from_slice(&exit_pc.to_le_bytes());
        out.extend_from_slice(&bound.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved padding (must be 0)
        out.extend_from_slice(&self.rank.to_le_bytes());
        for reg in &self.regs {
            reg.encode_into(out);
        }
    }

    fn decode_from(bytes: &[u8]) -> Result<Self, PccError> {
        if bytes.len() < PCC_ANN_WIRE_LEN {
            return Err(PccError::TruncatedCertificate);
        }
        let pc = read_u32_le(bytes, 0)?;
        let max_stack_depth = read_u32_le(bytes, 4)?;
        let held_resources = read_u32_le(bytes, 8)?;
        let flags = read_u32_le(bytes, 12)?;
        if (flags & !0x03) != 0 {
            return Err(PccError::MalformedEncoding);
        }
        let helper_sig_raw = read_u32_le(bytes, 16)?;
        let exit_pc = read_u32_le(bytes, 20)?;
        let bound = read_u32_le(bytes, 24)?;
        let reserved = read_u32_le(bytes, 28)?;
        if reserved != 0 {
            return Err(PccError::MalformedEncoding);
        }
        let rank = read_u64_le(bytes, 32)?;

        let helper_sig_id = if (flags & 0x01) != 0 {
            Some(helper_sig_raw)
        } else if helper_sig_raw == 0 {
            None
        } else {
            return Err(PccError::MalformedEncoding);
        };
        let loop_witness = if (flags & 0x02) != 0 {
            Some(PccLoopWitness { exit_pc, bound })
        } else if exit_pc == 0 && bound == 0 {
            None
        } else {
            return Err(PccError::MalformedEncoding);
        };

        let mut regs = [PccRegFact::not_init(); NUM_REGS];
        for (i, slot) in regs.iter_mut().enumerate() {
            let start = 40 + i * PCC_REG_FACT_WIRE_LEN;
            *slot = PccRegFact::decode_from(&bytes[start..start + PCC_REG_FACT_WIRE_LEN])?;
        }

        Ok(Self {
            pc,
            regs,
            max_stack_depth,
            held_resources,
            helper_sig_id,
            loop_witness,
            rank,
        })
    }
}

/// Complete offline-generated Proof-Carrying Code certificate for an eBPF program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PccCertificate {
    /// Magic tag (`PCC_MAGIC`).
    pub magic: [u8; 8],
    /// Certificate format version (`PCC_VERSION`).
    pub version: u32,
    /// Instruction slot count of the certified program.
    pub prog_len: u32,
    /// SHA-256 digest of the canonical RFC 9669 wire encoding of the program.
    pub prog_digest: [u8; 32],
    /// Certified private stack frame limit (bytes).
    pub max_stack_size: u32,
    /// Certified context buffer size (bytes).
    pub ctx_size: u32,
    /// Certified arena size (bytes).
    pub arena_size: u32,
    /// Certified maximum loop iteration witness bound.
    pub max_loop_bound: u32,
    /// Sorted/allow-listed helper and kfunc IDs authorized by the certificate.
    pub allowed_helper_ids: Vec<u32>,
    /// One pre-state annotation per instruction slot (`len == prog_len`).
    pub annotations: Vec<PccInsnAnnotation>,
}

impl PccCertificate {
    /// Serialize this certificate into canonical little-endian wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let cap = PCC_CERT_HEADER_LEN
            + self.allowed_helper_ids.len() * 4
            + self.annotations.len() * PCC_ANN_WIRE_LEN;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.prog_len.to_le_bytes());
        out.extend_from_slice(&self.prog_digest);
        out.extend_from_slice(&self.max_stack_size.to_le_bytes());
        out.extend_from_slice(&self.ctx_size.to_le_bytes());
        out.extend_from_slice(&self.arena_size.to_le_bytes());
        out.extend_from_slice(&self.max_loop_bound.to_le_bytes());
        out.extend_from_slice(&(self.allowed_helper_ids.len() as u32).to_le_bytes());
        for id in &self.allowed_helper_ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        for ann in &self.annotations {
            ann.encode_into(&mut out);
        }
        out
    }

    /// Decode a serialized certificate, failing closed on truncation or trailing junk.
    pub fn decode(bytes: &[u8]) -> Result<Self, PccError> {
        let hdr = validate_cert_wire_header(bytes)?;
        let mut offset = PCC_CERT_HEADER_LEN;
        let mut allowed_helper_ids = Vec::with_capacity(hdr.helper_count);
        for _ in 0..hdr.helper_count {
            allowed_helper_ids.push(read_u32_le(bytes, offset)?);
            offset += 4;
        }
        let mut annotations = Vec::with_capacity(hdr.prog_len as usize);
        for _ in 0..(hdr.prog_len as usize) {
            annotations.push(PccInsnAnnotation::decode_from(
                &bytes[offset..offset + PCC_ANN_WIRE_LEN],
            )?);
            offset += PCC_ANN_WIRE_LEN;
        }

        Ok(Self {
            magic: hdr.magic,
            version: hdr.version,
            prog_len: hdr.prog_len,
            prog_digest: hdr.prog_digest,
            max_stack_size: hdr.max_stack_size,
            ctx_size: hdr.ctx_size,
            arena_size: hdr.arena_size,
            max_loop_bound: hdr.max_loop_bound,
            allowed_helper_ids,
            annotations,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodedCertHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub prog_len: u32,
    pub prog_digest: [u8; 32],
    pub max_stack_size: u32,
    pub ctx_size: u32,
    pub arena_size: u32,
    pub max_loop_bound: u32,
    pub helper_count: usize,
}

pub(crate) fn validate_cert_wire_header(bytes: &[u8]) -> Result<DecodedCertHeader, PccError> {
    if bytes.len() < PCC_CERT_HEADER_LEN {
        return Err(PccError::TruncatedCertificate);
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&bytes[0..8]);
    if magic != PCC_MAGIC {
        return Err(PccError::InvalidMagic);
    }
    let version = read_u32_le(bytes, 8)?;
    if version != PCC_VERSION {
        return Err(PccError::UnsupportedVersion { version });
    }
    let prog_len = read_u32_le(bytes, 12)?;
    if (prog_len as usize) > PCC_MAX_PROGRAM_LEN {
        return Err(PccError::ConfigLimitExceeded);
    }
    let mut prog_digest = [0u8; 32];
    prog_digest.copy_from_slice(&bytes[16..48]);
    let max_stack_size = read_u32_le(bytes, 48)?;
    let ctx_size = read_u32_le(bytes, 52)?;
    let arena_size = read_u32_le(bytes, 56)?;
    let max_loop_bound = read_u32_le(bytes, 60)?;
    let helper_count = read_u32_le(bytes, 64)? as usize;
    if helper_count > PCC_MAX_HELPERS {
        return Err(PccError::ConfigLimitExceeded);
    }

    let helpers_bytes = helper_count
        .checked_mul(4)
        .ok_or(PccError::MalformedEncoding)?;
    let anns_bytes = (prog_len as usize)
        .checked_mul(PCC_ANN_WIRE_LEN)
        .ok_or(PccError::MalformedEncoding)?;
    let expected_len = PCC_CERT_HEADER_LEN
        .checked_add(helpers_bytes)
        .and_then(|v| v.checked_add(anns_bytes))
        .ok_or(PccError::MalformedEncoding)?;
    if bytes.len() < expected_len {
        return Err(PccError::TruncatedCertificate);
    }
    if bytes.len() > expected_len {
        return Err(PccError::MalformedEncoding);
    }
    Ok(DecodedCertHeader {
        magic,
        version,
        prog_len,
        prog_digest,
        max_stack_size,
        ctx_size,
        arena_size,
        max_loop_bound,
        helper_count,
    })
}

/// Summary returned after [`check_pcc_certificate`] accepts a program and certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccSummary {
    /// Number of instruction slots validated.
    pub insn_count: usize,
    /// Verified SHA-256 digest of the program bytecode.
    pub prog_digest: [u8; 32],
    /// Maximum private stack bytes observed across all annotations.
    pub max_stack_used: u32,
    /// Entry termination rank at `pc = 0`.
    pub initial_rank: u64,
    /// Number of helper calls validated.
    pub helper_calls: usize,
    /// Number of kfunc calls validated.
    pub kfunc_calls: usize,
    /// Number of backward edges accepted via certified loop-exit witnesses.
    pub loop_back_edges: usize,
}

/// Fail-closed error returned by [`check_pcc_certificate`] or certificate decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PccError {
    /// Program contains zero instructions.
    EmptyProgram,
    /// Certificate magic header does not match [`PCC_MAGIC`].
    InvalidMagic,
    /// Certificate version is not supported.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Serialized certificate ended before all expected bytes were present.
    TruncatedCertificate,
    /// Certificate encoding contains invalid tags, flags, padding, or trailing bytes.
    MalformedEncoding,
    /// Certificate `prog_len` or `annotations.len()` does not match `prog.len()`.
    ProgramLengthMismatch {
        /// Actual program slot count.
        prog_len: usize,
        /// Certificate slot count.
        cert_len: usize,
    },
    /// Computed SHA-256 program digest does not match `cert.prog_digest`.
    DigestMismatch,
    /// Certificate exceeds configured runtime resource limits.
    ConfigLimitExceeded,
    /// Annotation `pc` field does not equal its slot index.
    AnnotationPcMismatch {
        /// Expected slot index.
        expected: usize,
        /// Observed `ann.pc`.
        found: u32,
    },
    /// `R10` is not `PtrToStack { off: 0 }`.
    InvalidFramePointer {
        /// Instruction PC.
        pc: usize,
    },
    /// Entry precondition at `pc = 0` violated.
    InvalidEntryState,
    /// Register fact fails internal well-formedness invariants.
    UnsoundRegFact {
        /// Instruction PC.
        pc: usize,
        /// Register index (`0..11`).
        reg: u8,
    },
    /// Stack usage or access exceeds certified or configured stack limit.
    StackOverflow {
        /// Instruction PC.
        pc: usize,
        /// Observed stack bytes required.
        used: u32,
        /// Active stack limit in bytes.
        limit: u32,
    },
    /// Invalid or out-of-bounds memory access through a pointer register.
    InvalidMemoryAccess {
        /// Instruction PC.
        pc: usize,
        /// Base register index.
        reg: u8,
        /// Computed byte offset.
        off: i64,
        /// Access width in bytes.
        size: usize,
    },
    /// Dereference of a possibly-null `__arena__nullable` pointer.
    NullableArenaDeref {
        /// Instruction PC.
        pc: usize,
        /// Base register index.
        reg: u8,
    },
    /// `__arena` access is negative or exceeds `arena_size`.
    ArenaOutOfBounds {
        /// Instruction PC.
        pc: usize,
        /// Base register index.
        reg: u8,
        /// Access width in bytes.
        size: usize,
    },
    /// Read from an uninitialized register.
    UninitializedReg {
        /// Instruction PC.
        pc: usize,
        /// Register index.
        reg: u8,
    },
    /// `R0` is uninitialized at `BPF_EXIT`.
    UninitializedReturn {
        /// Instruction PC.
        pc: usize,
    },
    /// Non-zero `held_resources` at `BPF_EXIT`.
    LeakedResourceOnExit {
        /// Instruction PC.
        pc: usize,
        /// Remaining live resource count.
        held: u32,
    },
    /// Non-zero `held_resources` at `bpf_throw`.
    LeakedResourceOnThrow {
        /// Instruction PC.
        pc: usize,
        /// Remaining live resource count.
        held: u32,
    },
    /// Termination rank did not strictly decrease across a control-flow edge.
    NonDecreasingRank {
        /// Source instruction PC.
        pc: usize,
        /// Target instruction PC.
        target: usize,
        /// Rank at source.
        cur_rank: u64,
        /// Rank at target.
        target_rank: u64,
    },
    /// Backward edge lacks a valid `may_goto` / `timed_may_goto` loop-exit witness.
    InvalidLoopExitWitness {
        /// Source back-edge instruction PC.
        pc: usize,
        /// Back-edge target header PC.
        target: usize,
    },
    /// `helper_sig_id` annotation does not match the `BPF_CALL` instruction immediate.
    HelperSignatureMismatch {
        /// Call instruction PC.
        pc: usize,
        /// Certified helper/kfunc ID in the annotation.
        expected: Option<u32>,
        /// Instruction immediate.
        found: i32,
    },
    /// `BPF_CALL` target is not authorized by `cert.allowed_helper_ids` or policy.
    HelperNotAllowed {
        /// Call instruction PC.
        pc: usize,
        /// Disallowed helper/kfunc ID.
        id: u32,
    },
    /// Successor annotation does not soundly subsume the instruction's post-state.
    PostStateMismatch {
        /// Instruction PC.
        pc: usize,
        /// Register index (or `u8::MAX` for resource/stack metadata mismatch).
        reg: u8,
    },
    /// Raw RFC 9669 encoding or jump-target validation failed.
    Isa(IsaError),
}

impl fmt::Display for PccError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

// ---------------------------------------------------------------------------
// Single-Pass Linear PCC Checker
// ---------------------------------------------------------------------------

/// Verify `prog` against `cert` using default [`PccConfig`] limits in a single O(N) linear pass.
#[inline]
pub fn check_pcc_certificate(
    prog: &[BpfInsn],
    cert: &PccCertificate,
) -> Result<PccSummary, PccError> {
    check_pcc_certificate_with_config(prog, cert, &PccConfig::default())
}

pub(crate) fn validate_cert_envelope(
    prog_len: usize,
    cert: &PccCertificate,
    cfg: &PccConfig,
) -> Result<(), PccError> {
    if prog_len == 0 {
        return Err(PccError::EmptyProgram);
    }
    if cert.magic != PCC_MAGIC {
        return Err(PccError::InvalidMagic);
    }
    if cert.version != PCC_VERSION {
        return Err(PccError::UnsupportedVersion {
            version: cert.version,
        });
    }
    if prog_len > PCC_MAX_PROGRAM_LEN || cert.allowed_helper_ids.len() > PCC_MAX_HELPERS {
        return Err(PccError::ConfigLimitExceeded);
    }
    if (cert.prog_len as usize) != prog_len || cert.annotations.len() != prog_len {
        return Err(PccError::ProgramLengthMismatch {
            prog_len,
            cert_len: cert.annotations.len(),
        });
    }
    if cert.max_stack_size > cfg.max_stack_size
        || cert.ctx_size > cfg.ctx_size
        || cert.arena_size > cfg.arena_size
        || cert.max_loop_bound > cfg.max_may_goto_depth
    {
        return Err(PccError::ConfigLimitExceeded);
    }
    Ok(())
}

pub(crate) fn verify_digest_binding(
    computed: &[u8; 32],
    certified: &[u8; 32],
) -> Result<(), PccError> {
    if computed != certified {
        return Err(PccError::DigestMismatch);
    }
    Ok(())
}

/// Verify `prog` against `cert` and `cfg` in a single **O(N)** linear pass with zero
/// abstract-interpretation fixpoint loops.
///
/// Fails closed on any missing, mismatched, truncated, tampered, non-decreasing-rank,
/// stack-overflowing, or unsound register annotation.
pub fn check_pcc_certificate_with_config(
    prog: &[BpfInsn],
    cert: &PccCertificate,
    cfg: &PccConfig,
) -> Result<PccSummary, PccError> {
    validate_cert_envelope(prog.len(), cert, cfg)?;

    // 1. Validate canonical instruction encoding & jump alignment.
    validate_program_encoding(prog).map_err(PccError::Isa)?;

    // 2. Verify SHA-256 digest binding between bytecode and certificate.
    let prog_digest = sha256_program(prog);
    verify_digest_binding(&prog_digest, &cert.prog_digest)?;

    // 3. Validate entry precondition at pc = 0.
    let entry = &cert.annotations[0];
    if entry.pc != 0 {
        return Err(PccError::AnnotationPcMismatch {
            expected: 0,
            found: entry.pc,
        });
    }
    if entry.regs[BPF_REG_1 as usize] != PccRegFact::ptr_to_ctx(0)
        || entry.regs[BPF_REG_FP as usize] != PccRegFact::ptr_to_stack(0)
        || entry.max_stack_depth != 0
        || entry.held_resources != 0
    {
        return Err(PccError::InvalidEntryState);
    }
    for (r, reg) in entry.regs.iter().enumerate() {
        if r != (BPF_REG_1 as usize)
            && r != (BPF_REG_FP as usize)
            && reg.kind != PccRegKind::NotInit
        {
            return Err(PccError::InvalidEntryState);
        }
    }

    let anns = &cert.annotations;
    let mut max_stack_used = 0u32;
    let mut helper_calls = 0usize;
    let mut kfunc_calls = 0usize;
    let mut loop_back_edges = 0usize;

    // 4. Pre-validate per-slot annotation well-formedness so diagnostics pinpoint tampered slots.
    for (slot_pc, ann) in anns.iter().enumerate() {
        if (ann.pc as usize) != slot_pc {
            return Err(PccError::AnnotationPcMismatch {
                expected: slot_pc,
                found: ann.pc,
            });
        }
        if ann.max_stack_depth > cert.max_stack_size {
            return Err(PccError::StackOverflow {
                pc: slot_pc,
                used: ann.max_stack_depth,
                limit: cert.max_stack_size,
            });
        }
        if ann.regs[BPF_REG_FP as usize] != PccRegFact::ptr_to_stack(0) {
            return Err(PccError::InvalidFramePointer { pc: slot_pc });
        }
        for (r, reg) in ann.regs.iter().enumerate() {
            if !reg.is_well_formed() {
                return Err(PccError::UnsoundRegFact {
                    pc: slot_pc,
                    reg: r as u8,
                });
            }
        }
    }

    // 5. Single linear O(N) pass across instruction slots.
    let mut pc = 0usize;
    while pc < prog.len() {
        let insn = prog[pc];
        let ann = &anns[pc];

        if ann.max_stack_depth > max_stack_used {
            max_stack_used = ann.max_stack_depth;
        }

        let class = insn.class();
        let dst = insn.dst_reg() as usize;
        let src = insn.src_reg() as usize;
        let stride = if insn.is_wide() { 2 } else { 1 };

        match class {
            BPF_LD if insn.is_ld_imm64() => {
                let next_pc = pc + 2;
                if next_pc >= prog.len() {
                    return Err(PccError::Isa(IsaError::TruncatedWideInsn { pc }));
                }
                let hi_insn = prog[pc + 1];
                let imm64 = ((insn.imm as u32) as u64) | (((hi_insn.imm as u32) as u64) << 32);
                let succ = &anns[next_pc];
                check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;
                let mut post = ann.regs;
                post[dst] = PccRegFact::scalar_const(imm64);
                check_state_subsumed(pc, succ, &post, ann.max_stack_depth, ann.held_resources)?;
            }
            BPF_LDX => {
                let next_pc = pc + 1;
                if next_pc >= prog.len() {
                    return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                        pc,
                        target: next_pc as i64,
                    }));
                }
                let size = insn.size_bytes();
                let base = ann.regs[src];
                let needed_stack = check_mem_access(pc, src as u8, base, insn.off, size, cert)?;
                if needed_stack > ann.max_stack_depth {
                    return Err(PccError::StackOverflow {
                        pc,
                        used: needed_stack,
                        limit: ann.max_stack_depth,
                    });
                }
                let succ = &anns[next_pc];
                check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;
                let mut post = ann.regs;
                let sign_ext = insn.mode() == BPF_MEMSX;
                post[dst] = PccRegFact::scalar_from_bounds(load_width_bounds(size, sign_ext));
                check_state_subsumed(pc, succ, &post, ann.max_stack_depth, ann.held_resources)?;
            }
            BPF_ST | BPF_STX => {
                let next_pc = pc + 1;
                if next_pc >= prog.len() {
                    return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                        pc,
                        target: next_pc as i64,
                    }));
                }
                let size = insn.size_bytes();
                let base = ann.regs[dst];
                let needed_stack = check_mem_access(pc, dst as u8, base, insn.off, size, cert)?;
                if class == BPF_STX && ann.regs[src].kind == PccRegKind::NotInit {
                    return Err(PccError::UninitializedReg { pc, reg: src as u8 });
                }
                if needed_stack > cert.max_stack_size {
                    return Err(PccError::StackOverflow {
                        pc,
                        used: needed_stack,
                        limit: cert.max_stack_size,
                    });
                }
                let succ = &anns[next_pc];
                check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;
                let mut post = ann.regs;
                if class == BPF_STX
                    && insn.mode() == BPF_ATOMIC
                    && (insn.imm & BPF_ATOMIC_FETCH) != 0
                {
                    post[src] = PccRegFact::scalar_from_bounds(load_width_bounds(size, false));
                    if insn.imm == BPF_ATOMIC_CMPXCHG {
                        post[BPF_REG_0 as usize] =
                            PccRegFact::scalar_from_bounds(load_width_bounds(size, false));
                    }
                }
                let required_stack = ann.max_stack_depth.max(needed_stack);
                check_state_subsumed(pc, succ, &post, required_stack, ann.held_resources)?;
            }
            BPF_ALU | BPF_ALU64 => {
                let next_pc = pc + 1;
                if next_pc >= prog.len() {
                    return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                        pc,
                        target: next_pc as i64,
                    }));
                }
                let is_64 = class == BPF_ALU64;
                let op = insn.op();
                let post_dst = compute_alu_post(pc, insn, is_64, &ann.regs)?;
                let _ = op;
                let succ = &anns[next_pc];
                check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;
                let mut post = ann.regs;
                post[dst] = post_dst;
                check_state_subsumed(pc, succ, &post, ann.max_stack_depth, ann.held_resources)?;
            }
            BPF_JMP | BPF_JMP32 => {
                let is_jmp32 = class == BPF_JMP32;
                let op = insn.op();
                match op {
                    BPF_EXIT => {
                        if ann.regs[BPF_REG_0 as usize].kind == PccRegKind::NotInit {
                            return Err(PccError::UninitializedReturn { pc });
                        }
                        if ann.held_resources != 0 {
                            return Err(PccError::LeakedResourceOnExit {
                                pc,
                                held: ann.held_resources,
                            });
                        }
                    }
                    BPF_JA => {
                        let delta = if is_jmp32 {
                            insn.imm as i64
                        } else {
                            insn.off as i64
                        };
                        let target =
                            compute_jump_target(pc, delta, prog.len()).map_err(PccError::Isa)?;
                        check_rank_edge(prog, cert, pc, target, anns, &mut loop_back_edges)?;
                        check_state_subsumed(
                            pc,
                            &anns[target],
                            &ann.regs,
                            ann.max_stack_depth,
                            ann.held_resources,
                        )?;
                    }
                    BPF_JCOND => {
                        if insn.is_timed_may_goto() && insn.imm < 1 {
                            return Err(PccError::InvalidLoopExitWitness {
                                pc,
                                target: compute_jump_target(pc, insn.off as i64, prog.len())
                                    .unwrap_or(pc),
                            });
                        }
                        let target = compute_jump_target(pc, insn.off as i64, prog.len())
                            .map_err(PccError::Isa)?;
                        let next_pc = pc + 1;
                        if next_pc >= prog.len() {
                            return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                                pc,
                                target: next_pc as i64,
                            }));
                        }
                        check_rank_edge(prog, cert, pc, target, anns, &mut loop_back_edges)?;
                        check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;
                        check_state_subsumed(
                            pc,
                            &anns[target],
                            &ann.regs,
                            ann.max_stack_depth,
                            ann.held_resources,
                        )?;
                        check_state_subsumed(
                            pc,
                            &anns[next_pc],
                            &ann.regs,
                            ann.max_stack_depth,
                            ann.held_resources,
                        )?;
                    }
                    BPF_CALL => {
                        match insn.src_reg() {
                            BPF_CALL_HELPER => {
                                if insn.imm == BPF_FUNC_THROW {
                                    if ann.held_resources != 0 {
                                        return Err(PccError::LeakedResourceOnThrow {
                                            pc,
                                            held: ann.held_resources,
                                        });
                                    }
                                    if let Some(sig) = ann.helper_sig_id
                                        && sig != (BPF_FUNC_THROW as u32)
                                    {
                                        return Err(PccError::HelperSignatureMismatch {
                                            pc,
                                            expected: Some(sig),
                                            found: insn.imm,
                                        });
                                    }
                                } else {
                                    if !cfg.allow_helpers {
                                        return Err(PccError::HelperNotAllowed {
                                            pc,
                                            id: insn.imm as u32,
                                        });
                                    }
                                    let expected_id = insn.imm as u32;
                                    if ann.helper_sig_id != Some(expected_id) {
                                        return Err(PccError::HelperSignatureMismatch {
                                            pc,
                                            expected: ann.helper_sig_id,
                                            found: insn.imm,
                                        });
                                    }
                                    if !cert.allowed_helper_ids.contains(&expected_id) {
                                        return Err(PccError::HelperNotAllowed {
                                            pc,
                                            id: expected_id,
                                        });
                                    }
                                    helper_calls += 1;
                                    let next_pc = pc + 1;
                                    if next_pc >= prog.len() {
                                        return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                                            pc,
                                            target: next_pc as i64,
                                        }));
                                    }
                                    check_rank_edge(
                                        prog,
                                        cert,
                                        pc,
                                        next_pc,
                                        anns,
                                        &mut loop_back_edges,
                                    )?;
                                    check_call_post_state(pc, ann, &anns[next_pc])?;
                                }
                            }
                            BPF_PSEUDO_KFUNC_CALL => {
                                let expected_id = insn.imm as u32;
                                if ann.helper_sig_id != Some(expected_id) {
                                    return Err(PccError::HelperSignatureMismatch {
                                        pc,
                                        expected: ann.helper_sig_id,
                                        found: insn.imm,
                                    });
                                }
                                if !cert.allowed_helper_ids.contains(&expected_id) {
                                    return Err(PccError::HelperNotAllowed {
                                        pc,
                                        id: expected_id,
                                    });
                                }
                                kfunc_calls += 1;
                                let next_pc = pc + 1;
                                if next_pc >= prog.len() {
                                    return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                                        pc,
                                        target: next_pc as i64,
                                    }));
                                }
                                check_rank_edge(
                                    prog,
                                    cert,
                                    pc,
                                    next_pc,
                                    anns,
                                    &mut loop_back_edges,
                                )?;
                                check_call_post_state(pc, ann, &anns[next_pc])?;
                            }
                            BPF_PSEUDO_CALL => {
                                // Local subprogram calls are not modeled by the flat linear PCC format.
                                return Err(PccError::HelperNotAllowed {
                                    pc,
                                    id: insn.imm as u32,
                                });
                            }
                            _ => {
                                return Err(PccError::Isa(IsaError::InvalidRegister {
                                    pc,
                                    dst: 0,
                                    src: insn.src_reg(),
                                }));
                            }
                        }
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                    | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                        let lhs = ann.regs[dst];
                        if lhs.kind == PccRegKind::NotInit {
                            return Err(PccError::UninitializedReg { pc, reg: dst as u8 });
                        }
                        if insn.source() == BPF_X && ann.regs[src].kind == PccRegKind::NotInit {
                            return Err(PccError::UninitializedReg { pc, reg: src as u8 });
                        }
                        let target = compute_jump_target(pc, insn.off as i64, prog.len())
                            .map_err(PccError::Isa)?;
                        let next_pc = pc + 1;
                        if next_pc >= prog.len() {
                            return Err(PccError::Isa(IsaError::InvalidJumpTarget {
                                pc,
                                target: next_pc as i64,
                            }));
                        }
                        check_rank_edge(prog, cert, pc, target, anns, &mut loop_back_edges)?;
                        check_rank_edge(prog, cert, pc, next_pc, anns, &mut loop_back_edges)?;

                        let (taken_regs, fall_regs) =
                            refine_branch_regs(insn, is_jmp32, &ann.regs, dst, src);
                        check_state_subsumed(
                            pc,
                            &anns[target],
                            &taken_regs,
                            ann.max_stack_depth,
                            ann.held_resources,
                        )?;
                        check_state_subsumed(
                            pc,
                            &anns[next_pc],
                            &fall_regs,
                            ann.max_stack_depth,
                            ann.held_resources,
                        )?;
                    }
                    _ => {
                        return Err(PccError::Isa(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        }));
                    }
                }
            }
            _ => {
                return Err(PccError::Isa(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                }));
            }
        }

        pc += stride;
    }

    Ok(PccSummary {
        insn_count: prog.len(),
        prog_digest,
        max_stack_used,
        initial_rank: entry.rank,
        helper_calls,
        kfunc_calls,
        loop_back_edges,
    })
}

pub(crate) fn check_rank_edge(
    prog: &[BpfInsn],
    cert: &PccCertificate,
    pc: usize,
    target: usize,
    anns: &[PccInsnAnnotation],
    loop_back_edges: &mut usize,
) -> Result<(), PccError> {
    let cur_rank = anns[pc].rank;
    let target_rank = anns[target].rank;
    if target > pc {
        if target_rank >= cur_rank {
            return Err(PccError::NonDecreasingRank {
                pc,
                target,
                cur_rank,
                target_rank,
            });
        }
        return Ok(());
    }

    // Backward edge (target <= pc): require a certified `may_goto` / `timed_may_goto`
    // loop-exit witness inside `[target, pc]` whose forward exit strictly decreases rank.
    let Some(w) = anns[pc].loop_witness else {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    };
    if w.bound == 0 || w.bound > cert.max_loop_bound {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    }
    let exit_pc = w.exit_pc as usize;
    if exit_pc < target || exit_pc > pc || exit_pc >= prog.len() {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    }
    let guard = prog[exit_pc];
    if !guard.is_may_goto() && !guard.is_timed_may_goto() {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    }
    if guard.is_timed_may_goto() && guard.imm < 1 {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    }
    let exit_target = compute_jump_target(exit_pc, guard.off as i64, prog.len())
        .map_err(|_| PccError::InvalidLoopExitWitness { pc, target })?;
    if exit_target <= pc {
        return Err(PccError::InvalidLoopExitWitness { pc, target });
    }
    let exit_rank = anns[exit_target].rank;
    if exit_rank >= target_rank {
        return Err(PccError::NonDecreasingRank {
            pc: target,
            target: exit_target,
            cur_rank: target_rank,
            target_rank: exit_rank,
        });
    }
    *loop_back_edges += 1;
    Ok(())
}

fn check_state_subsumed(
    pc: usize,
    succ: &PccInsnAnnotation,
    post_regs: &[PccRegFact; NUM_REGS],
    required_stack_depth: u32,
    required_held_resources: u32,
) -> Result<(), PccError> {
    if succ.max_stack_depth < required_stack_depth || succ.held_resources < required_held_resources
    {
        return Err(PccError::PostStateMismatch { pc, reg: u8::MAX });
    }
    for (r, post) in post_regs.iter().enumerate() {
        if !succ.regs[r].subsumes(post) {
            return Err(PccError::PostStateMismatch { pc, reg: r as u8 });
        }
    }
    Ok(())
}

fn check_call_post_state(
    pc: usize,
    cur: &PccInsnAnnotation,
    succ: &PccInsnAnnotation,
) -> Result<(), PccError> {
    if succ.max_stack_depth < cur.max_stack_depth || succ.held_resources < cur.held_resources {
        return Err(PccError::PostStateMismatch { pc, reg: u8::MAX });
    }
    // Callee-saved registers R6..=R10 must be preserved soundly across calls.
    for r in 6..NUM_REGS {
        if !succ.regs[r].subsumes(&cur.regs[r]) {
            return Err(PccError::PostStateMismatch { pc, reg: r as u8 });
        }
    }
    Ok(())
}

fn check_mem_access(
    pc: usize,
    reg: u8,
    base: PccRegFact,
    insn_off: i16,
    size: usize,
    cert: &PccCertificate,
) -> Result<u32, PccError> {
    match base.kind {
        PccRegKind::PtrToStack => {
            let slot_off =
                base.off
                    .checked_add(insn_off as i64)
                    .ok_or(PccError::InvalidMemoryAccess {
                        pc,
                        reg,
                        off: insn_off as i64,
                        size,
                    })?;
            let size_i = size as i64;
            let end_off = slot_off
                .checked_add(size_i)
                .ok_or(PccError::InvalidMemoryAccess {
                    pc,
                    reg,
                    off: slot_off,
                    size,
                })?;
            let max_stack_i = cert.max_stack_size as i64;
            if size == 0 || slot_off >= 0 || end_off > 0 || slot_off < -max_stack_i {
                return Err(PccError::StackOverflow {
                    pc,
                    used: slot_off.unsigned_abs().min(u32::MAX as u64) as u32,
                    limit: cert.max_stack_size,
                });
            }
            Ok((-slot_off) as u32)
        }
        PccRegKind::PtrToCtx => {
            let ctx_off =
                base.off
                    .checked_add(insn_off as i64)
                    .ok_or(PccError::InvalidMemoryAccess {
                        pc,
                        reg,
                        off: insn_off as i64,
                        size,
                    })?;
            let end_off =
                ctx_off
                    .checked_add(size as i64)
                    .ok_or(PccError::InvalidMemoryAccess {
                        pc,
                        reg,
                        off: ctx_off,
                        size,
                    })?;
            if size == 0 || ctx_off < 0 || end_off > (cert.ctx_size as i64) {
                return Err(PccError::InvalidMemoryAccess {
                    pc,
                    reg,
                    off: ctx_off,
                    size,
                });
            }
            Ok(0)
        }
        PccRegKind::PtrToArena { nullable } => {
            if nullable {
                return Err(PccError::NullableArenaDeref { pc, reg });
            }
            let access = base.to_reg_bounds().apply_alu64(
                BPF_ADD,
                RegBounds::constant(insn_off as i64 as u64),
                0,
            );
            let Some(end) = access.umax_value.checked_add(size as u64) else {
                return Err(PccError::ArenaOutOfBounds { pc, reg, size });
            };
            if access.smin_value < 0 || end > (cert.arena_size as u64) {
                return Err(PccError::ArenaOutOfBounds { pc, reg, size });
            }
            Ok(0)
        }
        PccRegKind::NotInit => Err(PccError::UninitializedReg { pc, reg }),
        _ => Err(PccError::InvalidMemoryAccess {
            pc,
            reg,
            off: insn_off as i64,
            size,
        }),
    }
}

fn compute_alu_post(
    pc: usize,
    insn: BpfInsn,
    is_64: bool,
    regs: &[PccRegFact; NUM_REGS],
) -> Result<PccRegFact, PccError> {
    let dst = insn.dst_reg() as usize;
    let src = insn.src_reg() as usize;
    let op = insn.op();
    let source = insn.source();

    if op == BPF_MOV && source == BPF_X && insn.off == 0 && is_64 {
        let s = regs[src];
        if s.kind == PccRegKind::NotInit {
            return Err(PccError::UninitializedReg { pc, reg: src as u8 });
        }
        return Ok(s);
    }

    if op == BPF_END {
        let cur = regs[dst];
        if cur.kind != PccRegKind::Scalar {
            return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
        }
        let b = cur.to_reg_bounds();
        let out = if let Some(v) = b.as_const() {
            let swapped = match insn.imm {
                16 => (v as u16).swap_bytes() as u64,
                32 => (v as u32).swap_bytes() as u64,
                _ => v.swap_bytes(),
            };
            RegBounds::constant(swapped)
        } else {
            match insn.imm {
                16 => RegBounds::from_u64_range(0, u16::MAX as u64),
                32 => RegBounds::from_u64_range(0, u32::MAX as u64),
                _ => RegBounds::unknown(),
            }
        };
        return Ok(PccRegFact::scalar_from_bounds(out));
    }

    let cur = regs[dst];
    if op != BPF_MOV && cur.kind == PccRegKind::NotInit {
        return Err(PccError::UninitializedReg { pc, reg: dst as u8 });
    }

    let rhs = if op == BPF_NEG {
        PccRegFact::scalar_const(0)
    } else if source == BPF_K {
        PccRegFact::scalar_const(insn.imm as i64 as u64)
    } else {
        let s = regs[src];
        if s.kind == PccRegKind::NotInit {
            return Err(PccError::UninitializedReg { pc, reg: src as u8 });
        }
        s
    };

    // Pointer +/- scalar offset arithmetic (64-bit only).
    if is_64 && (op == BPF_ADD || op == BPF_SUB) && rhs.kind == PccRegKind::Scalar {
        match cur.kind {
            PccRegKind::PtrToStack => {
                if rhs.umin != rhs.umax {
                    return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
                }
                let delta = rhs.umin as i64;
                let new_off = if op == BPF_ADD {
                    cur.off.checked_add(delta)
                } else {
                    cur.off.checked_sub(delta)
                }
                .ok_or(PccError::UnsoundRegFact { pc, reg: dst as u8 })?;
                if new_off > 0 {
                    return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
                }
                return Ok(PccRegFact::ptr_to_stack(new_off));
            }
            PccRegKind::PtrToCtx => {
                if rhs.umin != rhs.umax {
                    return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
                }
                let delta = rhs.umin as i64;
                let new_off = if op == BPF_ADD {
                    cur.off.checked_add(delta)
                } else {
                    cur.off.checked_sub(delta)
                }
                .ok_or(PccError::UnsoundRegFact { pc, reg: dst as u8 })?;
                if new_off < 0 {
                    return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
                }
                return Ok(PccRegFact::ptr_to_ctx(new_off));
            }
            PccRegKind::PtrToArena { nullable } => {
                let res_b = cur.to_reg_bounds().apply_alu64(op, rhs.to_reg_bounds(), 0);
                return Ok(PccRegFact::ptr_to_arena(
                    nullable,
                    res_b.umin_value,
                    res_b.umax_value,
                    res_b.smin_value,
                    res_b.smax_value,
                ));
            }
            _ => {}
        }
    }

    if rhs.kind != PccRegKind::Scalar || (op != BPF_MOV && cur.kind != PccRegKind::Scalar) {
        return Err(PccError::UnsoundRegFact { pc, reg: dst as u8 });
    }

    let lhs_b = if op == BPF_MOV {
        RegBounds::constant(0)
    } else {
        cur.to_reg_bounds()
    };
    let rhs_b = rhs.to_reg_bounds();
    let res_b = if is_64 {
        lhs_b.apply_alu64(op, rhs_b, insn.off)
    } else {
        lhs_b.apply_alu32(op, rhs_b, insn.off)
    };
    Ok(PccRegFact::scalar_from_bounds(res_b))
}

fn refine_branch_regs(
    insn: BpfInsn,
    is_jmp32: bool,
    regs: &[PccRegFact; NUM_REGS],
    dst: usize,
    src: usize,
) -> ([PccRegFact; NUM_REGS], [PccRegFact; NUM_REGS]) {
    let mut taken = *regs;
    let mut fall = *regs;
    let op = insn.op();
    let lhs = regs[dst];

    if insn.source() == BPF_K && insn.imm == 0 && (op == BPF_JEQ || op == BPF_JNE) {
        match lhs.kind {
            PccRegKind::PtrToArena { nullable: true } => {
                let non_null =
                    PccRegFact::ptr_to_arena(false, lhs.umin, lhs.umax, lhs.smin, lhs.smax);
                let null_val = PccRegFact::scalar_const(0);
                if op == BPF_JEQ {
                    taken[dst] = null_val;
                    fall[dst] = non_null;
                } else {
                    taken[dst] = non_null;
                    fall[dst] = null_val;
                }
                return (taken, fall);
            }
            PccRegKind::PtrToRef {
                ref_id,
                nullable: true,
            } => {
                let non_null = PccRegFact {
                    kind: PccRegKind::PtrToRef {
                        ref_id,
                        nullable: false,
                    },
                    ..lhs
                };
                let null_val = PccRegFact::scalar_const(0);
                if op == BPF_JEQ {
                    taken[dst] = null_val;
                    fall[dst] = non_null;
                } else {
                    taken[dst] = non_null;
                    fall[dst] = null_val;
                }
                return (taken, fall);
            }
            PccRegKind::PtrToLock {
                lock_id,
                nullable: true,
            } => {
                let non_null = PccRegFact {
                    kind: PccRegKind::PtrToLock {
                        lock_id,
                        nullable: false,
                    },
                    ..lhs
                };
                let null_val = PccRegFact::scalar_const(0);
                if op == BPF_JEQ {
                    taken[dst] = null_val;
                    fall[dst] = non_null;
                } else {
                    taken[dst] = non_null;
                    fall[dst] = null_val;
                }
                return (taken, fall);
            }
            _ => {}
        }
    }

    if lhs.kind == PccRegKind::Scalar {
        let rhs_b = if insn.source() == BPF_K {
            RegBounds::constant(insn.imm as i64 as u64)
        } else {
            regs[src].to_reg_bounds()
        };
        let (tb, fb) = lhs.to_reg_bounds().refine_branch(op, is_jmp32, &rhs_b);
        if let Some(b) = tb {
            taken[dst] = PccRegFact::scalar_from_bounds(b);
        }
        if let Some(b) = fb {
            fall[dst] = PccRegFact::scalar_from_bounds(b);
        }
    }

    (taken, fall)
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

// ---------------------------------------------------------------------------
// Deterministic Certificate Emitter (Straight-Line & Forward-Branch DAGs)
// ---------------------------------------------------------------------------

/// Emit a valid [`PccCertificate`] for a straight-line or forward-branch acyclic eBPF program.
///
/// Rejects backward edges (use an offline prover with loop-exit witnesses for cyclic programs).
pub fn emit_pcc_certificate_for_linear_prog(
    prog: &[BpfInsn],
    cfg: &PccConfig,
) -> Result<PccCertificate, PccError> {
    if prog.is_empty() {
        return Err(PccError::EmptyProgram);
    }
    if prog.len() > PCC_MAX_PROGRAM_LEN {
        return Err(PccError::ConfigLimitExceeded);
    }
    validate_program_encoding(prog).map_err(PccError::Isa)?;

    let n = prog.len();
    let mut joined_regs: Vec<Option<[PccRegFact; NUM_REGS]>> = vec![None; n];
    let mut joined_stack: Vec<u32> = vec![0; n];
    let mut joined_held: Vec<u32> = vec![0; n];

    let mut entry_regs = [PccRegFact::not_init(); NUM_REGS];
    entry_regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
    entry_regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(0);
    joined_regs[0] = Some(entry_regs);

    let mut annotations: Vec<PccInsnAnnotation> = (0..n)
        .map(|pc| PccInsnAnnotation::blank(pc as u32, (n - pc) as u64))
        .collect();
    let mut allowed_helper_ids: Vec<u32> = Vec::new();
    let cert_limits = PccCertificate {
        magic: PCC_MAGIC,
        version: PCC_VERSION,
        prog_len: n as u32,
        prog_digest: sha256_program(prog),
        max_stack_size: cfg.max_stack_size,
        ctx_size: cfg.ctx_size,
        arena_size: cfg.arena_size,
        max_loop_bound: cfg.max_may_goto_depth,
        allowed_helper_ids: Vec::new(),
        annotations: Vec::new(),
    };

    let merge_into = |target: usize,
                      regs: &[PccRegFact; NUM_REGS],
                      stack: u32,
                      held: u32,
                      jr: &mut [Option<[PccRegFact; NUM_REGS]>],
                      js: &mut [u32],
                      jh: &mut [u32]| {
        if let Some(existing) = jr[target].as_mut() {
            for r in 0..NUM_REGS {
                existing[r] = existing[r].join(regs[r]);
            }
            js[target] = js[target].max(stack);
            jh[target] = jh[target].max(held);
        } else {
            jr[target] = Some(*regs);
            js[target] = stack;
            jh[target] = held;
        }
    };

    let mut pc = 0usize;
    while pc < n {
        let insn = prog[pc];
        let stride = if insn.is_wide() { 2 } else { 1 };
        let Some(regs) = joined_regs[pc] else {
            // Unreachable slot: emit a valid frame pointer so per-slot well-formedness holds.
            annotations[pc].regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(0);
            pc += stride;
            continue;
        };
        let stack_used = joined_stack[pc];
        let held = joined_held[pc];

        annotations[pc].regs = regs;
        annotations[pc].max_stack_depth = stack_used;
        annotations[pc].held_resources = held;

        let class = insn.class();
        let dst = insn.dst_reg() as usize;
        let src = insn.src_reg() as usize;

        match class {
            BPF_LD if insn.is_ld_imm64() => {
                let next_pc = pc + 2;
                let hi_insn = prog[pc + 1];
                let imm64 = ((insn.imm as u32) as u64) | (((hi_insn.imm as u32) as u64) << 32);
                let mut post = regs;
                post[dst] = PccRegFact::scalar_const(imm64);
                merge_into(
                    next_pc,
                    &post,
                    stack_used,
                    held,
                    &mut joined_regs,
                    &mut joined_stack,
                    &mut joined_held,
                );
                // Keep tail slot well-formed.
                annotations[pc + 1].regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(0);
            }
            BPF_LDX => {
                let size = insn.size_bytes();
                let needed =
                    check_mem_access(pc, src as u8, regs[src], insn.off, size, &cert_limits)?;
                if needed > stack_used {
                    return Err(PccError::StackOverflow {
                        pc,
                        used: needed,
                        limit: stack_used,
                    });
                }
                let mut post = regs;
                let sign_ext = insn.mode() == BPF_MEMSX;
                post[dst] = PccRegFact::scalar_from_bounds(load_width_bounds(size, sign_ext));
                merge_into(
                    pc + 1,
                    &post,
                    stack_used,
                    held,
                    &mut joined_regs,
                    &mut joined_stack,
                    &mut joined_held,
                );
            }
            BPF_ST | BPF_STX => {
                let size = insn.size_bytes();
                let needed =
                    check_mem_access(pc, dst as u8, regs[dst], insn.off, size, &cert_limits)?;
                let mut post = regs;
                if class == BPF_STX
                    && insn.mode() == BPF_ATOMIC
                    && (insn.imm & BPF_ATOMIC_FETCH) != 0
                {
                    post[src] = PccRegFact::scalar_from_bounds(load_width_bounds(size, false));
                    if insn.imm == BPF_ATOMIC_CMPXCHG {
                        post[BPF_REG_0 as usize] =
                            PccRegFact::scalar_from_bounds(load_width_bounds(size, false));
                    }
                }
                let next_stack = stack_used.max(needed);
                merge_into(
                    pc + 1,
                    &post,
                    next_stack,
                    held,
                    &mut joined_regs,
                    &mut joined_stack,
                    &mut joined_held,
                );
            }
            BPF_ALU | BPF_ALU64 => {
                let is_64 = class == BPF_ALU64;
                let post_dst = compute_alu_post(pc, insn, is_64, &regs)?;
                let mut post = regs;
                post[dst] = post_dst;
                merge_into(
                    pc + 1,
                    &post,
                    stack_used,
                    held,
                    &mut joined_regs,
                    &mut joined_stack,
                    &mut joined_held,
                );
            }
            BPF_JMP | BPF_JMP32 => {
                let is_jmp32 = class == BPF_JMP32;
                let op = insn.op();
                match op {
                    BPF_EXIT => {
                        if regs[BPF_REG_0 as usize].kind == PccRegKind::NotInit {
                            return Err(PccError::UninitializedReturn { pc });
                        }
                    }
                    BPF_JA => {
                        let delta = if is_jmp32 {
                            insn.imm as i64
                        } else {
                            insn.off as i64
                        };
                        let target = compute_jump_target(pc, delta, n).map_err(PccError::Isa)?;
                        if target <= pc {
                            return Err(PccError::InvalidLoopExitWitness { pc, target });
                        }
                        merge_into(
                            target,
                            &regs,
                            stack_used,
                            held,
                            &mut joined_regs,
                            &mut joined_stack,
                            &mut joined_held,
                        );
                    }
                    BPF_JCOND => {
                        let target =
                            compute_jump_target(pc, insn.off as i64, n).map_err(PccError::Isa)?;
                        if target <= pc {
                            return Err(PccError::InvalidLoopExitWitness { pc, target });
                        }
                        merge_into(
                            target,
                            &regs,
                            stack_used,
                            held,
                            &mut joined_regs,
                            &mut joined_stack,
                            &mut joined_held,
                        );
                        merge_into(
                            pc + 1,
                            &regs,
                            stack_used,
                            held,
                            &mut joined_regs,
                            &mut joined_stack,
                            &mut joined_held,
                        );
                    }
                    BPF_CALL => {
                        if insn.src_reg() == BPF_CALL_HELPER && insn.imm == BPF_FUNC_THROW {
                            annotations[pc].helper_sig_id = Some(BPF_FUNC_THROW as u32);
                        } else if insn.src_reg() == BPF_CALL_HELPER
                            || insn.src_reg() == BPF_PSEUDO_KFUNC_CALL
                        {
                            let id = insn.imm as u32;
                            annotations[pc].helper_sig_id = Some(id);
                            if !allowed_helper_ids.contains(&id) {
                                allowed_helper_ids.push(id);
                            }
                            let mut post = regs;
                            post[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
                            for slot in &mut post[1..=5] {
                                *slot = PccRegFact::not_init();
                            }
                            merge_into(
                                pc + 1,
                                &post,
                                stack_used,
                                held,
                                &mut joined_regs,
                                &mut joined_stack,
                                &mut joined_held,
                            );
                        } else {
                            return Err(PccError::HelperNotAllowed {
                                pc,
                                id: insn.imm as u32,
                            });
                        }
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                    | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                        let target =
                            compute_jump_target(pc, insn.off as i64, n).map_err(PccError::Isa)?;
                        if target <= pc {
                            return Err(PccError::InvalidLoopExitWitness { pc, target });
                        }
                        let (taken, fall) = refine_branch_regs(insn, is_jmp32, &regs, dst, src);
                        merge_into(
                            target,
                            &taken,
                            stack_used,
                            held,
                            &mut joined_regs,
                            &mut joined_stack,
                            &mut joined_held,
                        );
                        merge_into(
                            pc + 1,
                            &fall,
                            stack_used,
                            held,
                            &mut joined_regs,
                            &mut joined_stack,
                            &mut joined_held,
                        );
                    }
                    _ => {
                        return Err(PccError::Isa(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        }));
                    }
                }
            }
            _ => {
                return Err(PccError::Isa(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                }));
            }
        }

        pc += stride;
    }

    allowed_helper_ids.sort_unstable();
    Ok(PccCertificate {
        magic: PCC_MAGIC,
        version: PCC_VERSION,
        prog_len: n as u32,
        prog_digest: cert_limits.prog_digest,
        max_stack_size: cfg.max_stack_size,
        ctx_size: cfg.ctx_size,
        arena_size: cfg.arena_size,
        max_loop_bound: cfg.max_may_goto_depth,
        allowed_helper_ids,
        annotations,
    })
}

// ---------------------------------------------------------------------------
// Pure-Safe SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        let mut off = 0;
        while off < data.len() {
            let take = (64 - self.buf_len).min(data.len() - off);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[off..off + take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 64 {
                self.compress();
                self.buf_len = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            self.compress();
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        self.compress();

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let b = i * 4;
            *slot = u32::from_be_bytes([
                self.buf[b],
                self.buf[b + 1],
                self.buf[b + 2],
                self.buf[b + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Compute the FIPS 180-4 SHA-256 digest of an arbitrary byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Compute the canonical SHA-256 digest of an RFC 9669 BPF instruction slice.
pub fn sha256_program(prog: &[BpfInsn]) -> [u8; 32] {
    let mut h = Sha256::new();
    for insn in prog {
        h.update(&insn.encode_bytes());
    }
    h.finalize()
}

// ---------------------------------------------------------------------------
// Wire Decoding Helpers
// ---------------------------------------------------------------------------

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, PccError> {
    let end = off.checked_add(4).ok_or(PccError::TruncatedCertificate)?;
    let slice = bytes.get(off..end).ok_or(PccError::TruncatedCertificate)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, PccError> {
    let end = off.checked_add(8).ok_or(PccError::TruncatedCertificate)?;
    let slice = bytes.get(off..end).ok_or(PccError::TruncatedCertificate)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn read_i64_le(bytes: &[u8], off: usize) -> Result<i64, PccError> {
    Ok(read_u64_le(bytes, off)? as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::{BPF_DW, BPF_LDX, BPF_MEM, BPF_REG_2, BPF_ST};

    #[test]
    fn sha256_matches_fips_180_4_vector() {
        let got = sha256_bytes(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(got, expected);
    }

    #[test]
    fn emit_encode_decode_and_check_linear_prog() {
        let prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 10),
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_FP, 0, -8, 42),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_2, BPF_REG_FP, -8, 0),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::exit(),
        ];
        let cfg = PccConfig::default();
        let cert = emit_pcc_certificate_for_linear_prog(&prog, &cfg).unwrap();
        let wire = cert.encode();
        let decoded = PccCertificate::decode(&wire).unwrap();
        assert_eq!(decoded, cert);

        let summary = check_pcc_certificate(&prog, &decoded).unwrap();
        assert_eq!(summary.insn_count, prog.len());
        assert_eq!(summary.max_stack_used, 8);
        assert_eq!(summary.initial_rank, prog.len() as u64);

        // Truncated wire bytes must fail closed.
        assert_eq!(
            PccCertificate::decode(&wire[..wire.len() - 1]),
            Err(PccError::TruncatedCertificate)
        );
        assert_eq!(
            PccCertificate::decode(&wire[..8]),
            Err(PccError::TruncatedCertificate)
        );
    }

    #[test]
    fn check_accepts_bounded_may_goto_loop_with_witness() {
        let prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            // pc = 1: loop header, timed_may_goto exits forward to pc = 4
            BpfInsn::timed_may_goto(2, 1),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 1),
            // pc = 3: backward jump to pc = 1
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -3, 0),
            BpfInsn::exit(),
        ];
        let mut anns = [PccInsnAnnotation::blank(0, 0); 5];
        for (pc, ann) in anns.iter_mut().enumerate() {
            ann.pc = pc as u32;
            ann.regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(0);
        }
        // Entry at pc=0.
        anns[0].regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        anns[0].rank = 100;
        // pc=1 (loop header): R0 scalar unknown (widened loop invariant), R1 ctx.
        anns[1].regs[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
        anns[1].regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        anns[1].rank = 50;
        // pc=2 (loop body).
        anns[2].regs[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
        anns[2].regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        anns[2].rank = 40;
        // pc=3 (back-edge to pc=1 with witness pointing to timed_may_goto at pc=1).
        anns[3].regs[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
        anns[3].regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        anns[3].loop_witness = Some(PccLoopWitness {
            exit_pc: 1,
            bound: 64,
        });
        anns[3].rank = 30;
        // pc=4 (exit): rank strictly below loop header rank (50).
        anns[4].regs[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
        anns[4].regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        anns[4].rank = 10;

        let cert = PccCertificate {
            magic: PCC_MAGIC,
            version: PCC_VERSION,
            prog_len: prog.len() as u32,
            prog_digest: sha256_program(&prog),
            max_stack_size: DEFAULT_MAX_STACK_SIZE as u32,
            ctx_size: DEFAULT_CTX_SIZE as u32,
            arena_size: DEFAULT_ARENA_SIZE as u32,
            max_loop_bound: 1024,
            allowed_helper_ids: Vec::new(),
            annotations: anns.to_vec(),
        };
        let summary = check_pcc_certificate(&prog, &cert).unwrap();
        assert_eq!(summary.loop_back_edges, 1);

        // Tamper: drop witness -> fail closed.
        let mut bad = cert.clone();
        bad.annotations[3].loop_witness = None;
        assert_eq!(
            check_pcc_certificate(&prog, &bad),
            Err(PccError::InvalidLoopExitWitness { pc: 3, target: 1 })
        );

        // Tamper: non-decreasing exit rank (exit >= header) -> fail closed.
        let mut bad_rank = cert.clone();
        bad_rank.annotations[4].rank = 50;
        assert!(matches!(
            check_pcc_certificate(&prog, &bad_rank),
            Err(PccError::NonDecreasingRank { .. })
        ));
    }
}
