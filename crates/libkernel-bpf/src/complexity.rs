//! Pure-safe `#![no_std]` integrated cut-rank static complexity pre-checker and
//! Proof-Carrying Code (PCC) geometric cost certificate verifier (`DAB-584`).
//!
//! # Non-TCB Verification Contract
//! No unrefereed asymptotic theorem is trusted as an axiom. Every emitted or
//! supplied [`GeoCostCertificate`] carries finite-dimensional integer witnesses
//! (SHA-256 bytecode digest, block count, per-cut 11-bit register live masks,
//! cut-rank bounds, Q16.16 mean cut width, and path/state upper bounds) that
//! [`verify_geo_cost_certificate`] independently recomputes and checks in
//! `#![forbid(unsafe_code)]` checked integer arithmetic (zero floats, zero
//! recursion, fail-closed on any overflow or under-statement).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::isa::{
    BPF_ALU, BPF_ALU64, BPF_ATOMIC, BPF_CALL, BPF_EXIT, BPF_FUNC_THROW, BPF_JA, BPF_JCOND, BPF_JEQ,
    BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT,
    BPF_JSLE, BPF_JSLT, BPF_LD, BPF_LDX, BPF_MOV, BPF_PSEUDO_CALL, BPF_PSEUDO_KFUNC_CALL,
    BPF_REG_0, BPF_REG_1, BPF_REG_FP, BPF_ST, BPF_STX, BPF_X, BpfInsn, IsaError, NUM_REGS,
    compute_jump_target, validate_program_encoding,
};
use crate::pcc::sha256_program;

/// 8-byte wire magic identifying a serialized geometric cost certificate.
pub const GEO_COST_MAGIC: [u8; 8] = *b"MOSSGEO1";
/// Supported geometric cost certificate wire version.
pub const GEO_COST_VERSION: u32 = 1;
/// Fixed header size of a serialized [`GeoCostCertificate`] (bytes).
pub const GEO_COST_HEADER_LEN: usize = 8 + 4 + 4 + 32 + 4 + 4 + 8 + 4 + 8 + 8 + 4 + 4;
/// Bitmask of valid BPF register bits (`R0..=R10`, 11 bits).
pub const VALID_REG_MASK: u16 = (1u16 << NUM_REGS) - 1;
/// Hard ceiling on basic blocks accepted during cut-rank analysis.
pub const GEO_MAX_BLOCKS: usize = 16_384;
/// Hard ceiling on instructions accepted during complexity pre-check.
pub const GEO_MAX_INSNS: usize = 65_536;
/// Fixed-point fractional shift used for `mean_cut_width_q16` (zero floats).
pub const Q16_SHIFT: u32 = 16;

/// Policy bounds enforced by [`precheck_complexity`] and [`verify_geo_cost_certificate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComplexityConfig {
    /// Maximum accepted raw instruction slots.
    pub max_insns: usize,
    /// Maximum accepted basic blocks.
    pub max_blocks: usize,
    /// Maximum allowed single-cut rank (`cf_cut + back_cut + reg_live_cut`).
    pub max_cut_rank: u32,
    /// Maximum allowed Q16.16 mean cut width across all sequential block cuts.
    pub max_mean_width_q16: u32,
    /// Maximum estimated abstract-interpreter state/path visits.
    pub max_estimated_states: u64,
    /// Maximum assumed iterations for loops guarded by `may_goto` / `timed_may_goto`.
    pub max_loop_iters: u32,
    /// Whether backward edges without a `may_goto` / `timed_may_goto` guard are rejected.
    pub reject_unbounded_cycles: bool,
}

impl Default for ComplexityConfig {
    fn default() -> Self {
        Self {
            max_insns: 16_384,
            max_blocks: 4_096,
            max_cut_rank: 256,
            max_mean_width_q16: 64 << Q16_SHIFT,
            max_estimated_states: 16_384,
            max_loop_iters: 64,
            reject_unbounded_cycles: true,
        }
    }
}

/// Errors produced by cut-rank pre-checking or geometric cost certificate verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComplexityError {
    /// Input bytecode failed RFC 9669 structural encoding validation.
    Isa(IsaError),
    /// Program exceeds configured instruction limit.
    TooManyInsns {
        /// Actual instruction count.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Program exceeds configured basic-block limit.
    TooManyBlocks {
        /// Actual block count.
        blocks: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Detected a reachable back-edge without a `may_goto` / `timed_may_goto` loop guard.
    UnboundedCycle {
        /// Source block start PC.
        from_pc: usize,
        /// Target block start PC.
        to_pc: usize,
    },
    /// Peak cut-rank exceeded policy limit.
    CutRankExceeded {
        /// Observed maximum cut rank.
        actual: u32,
        /// Configured ceiling.
        max: u32,
    },
    /// Q16.16 mean cut width exceeded policy limit.
    MeanWidthExceeded {
        /// Observed Q16.16 mean cut width.
        actual_q16: u32,
        /// Configured ceiling.
        max_q16: u32,
    },
    /// Estimated path/state count exceeded policy limit (e.g., exponential diamond chain).
    StateExplosion {
        /// Lower-bounded or exact estimated state count.
        estimated: u64,
        /// Configured ceiling.
        max: u64,
    },
    /// Wire certificate magic mismatch.
    BadMagic,
    /// Wire certificate version mismatch.
    UnsupportedVersion(u32),
    /// Wire certificate buffer truncated or has unexpected trailing bytes.
    InvalidWireLength,
    /// Certificate contains a reserved bit in a register live mask (`>= 1 << 11`).
    InvalidRegMask(u16),
    /// Certificate program length does not match bytecode length.
    ProgramLengthMismatch {
        /// Length recorded in certificate.
        cert_len: u32,
        /// Actual bytecode length.
        actual_len: usize,
    },
    /// Certificate SHA-256 digest does not match bytecode.
    DigestMismatch,
    /// Certificate block or cut-mask count does not match recomputed CFG.
    BlockCountMismatch {
        /// Count recorded in certificate.
        cert_blocks: u32,
        /// Recomputed block count.
        actual_blocks: u32,
    },
    /// Certificate omitted at least one register live across a sequential block cut.
    UnsoundLiveMask {
        /// Zero-based cut boundary index (`cut_index = block_idx - 1`).
        cut_index: usize,
        /// Register bits recorded by certificate.
        cert_mask: u16,
        /// Register bits recomputed from CFG.
        actual_mask: u16,
    },
    /// Certificate under-stated a required geometric cost or path/state bound.
    UnderstatedBound(&'static str),
    /// Checked integer arithmetic overflow during cost composition.
    Overflow,
}

impl fmt::Display for ComplexityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Isa(e) => write!(f, "ISA error: {e}"),
            Self::TooManyInsns { len, max } => write!(f, "too many insns ({len} > {max})"),
            Self::TooManyBlocks { blocks, max } => {
                write!(f, "too many basic blocks ({blocks} > {max})")
            }
            Self::UnboundedCycle { from_pc, to_pc } => {
                write!(f, "unbounded cycle pc {from_pc} -> {to_pc}")
            }
            Self::CutRankExceeded { actual, max } => {
                write!(f, "cut rank exceeded ({actual} > {max})")
            }
            Self::MeanWidthExceeded {
                actual_q16,
                max_q16,
            } => write!(
                f,
                "mean cut width exceeded ({actual_q16} > {max_q16} Q16.16)"
            ),
            Self::StateExplosion { estimated, max } => {
                write!(f, "state explosion ({estimated} > {max})")
            }
            Self::BadMagic => write!(f, "invalid geometric cost certificate magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported certificate version {v}"),
            Self::InvalidWireLength => write!(f, "invalid certificate wire length"),
            Self::InvalidRegMask(m) => write!(f, "reserved bits in register live mask {m:#x}"),
            Self::ProgramLengthMismatch {
                cert_len,
                actual_len,
            } => write!(
                f,
                "program length mismatch (cert={cert_len}, actual={actual_len})"
            ),
            Self::DigestMismatch => write!(f, "program SHA-256 digest mismatch"),
            Self::BlockCountMismatch {
                cert_blocks,
                actual_blocks,
            } => write!(
                f,
                "block count mismatch (cert={cert_blocks}, actual={actual_blocks})"
            ),
            Self::UnsoundLiveMask {
                cut_index,
                cert_mask,
                actual_mask,
            } => write!(
                f,
                "unsound live mask at cut {cut_index}: cert={cert_mask:#x}, actual={actual_mask:#x}"
            ),
            Self::UnderstatedBound(field) => write!(f, "understated certificate bound: {field}"),
            Self::Overflow => write!(f, "arithmetic overflow in complexity check"),
        }
    }
}

/// Summary metrics produced by cut-rank pre-checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComplexityReport {
    /// Raw BPF instruction slot count.
    pub insn_count: u32,
    /// Number of basic blocks in the partitioned CFG.
    pub block_count: u32,
    /// Number of sequential cuts (`block_count.saturating_sub(1)`).
    pub cut_count: u32,
    /// Peak forward control-flow edges crossing any single cut.
    pub max_cf_cut: u32,
    /// Peak register live-across count (`0..=NUM_REGS`) at any single cut.
    pub max_reg_live_cut: u32,
    /// Peak combined cut rank (`cf_cut + back_cut + reg_live_cut`).
    pub max_cut_rank: u32,
    /// Sum of cut ranks across all sequential cuts (`1..block_count`).
    pub integrated_cut_rank: u64,
    /// Mean cut width encoded as Q16.16 fixed-point integer (zero floats).
    pub mean_cut_width_q16: u32,
    /// Count of back-edges detected (`target_start <= source_start`).
    pub back_edge_count: u32,
    /// Estimated worst-case path/state exploration bound.
    pub estimated_states: u64,
    /// Estimated worst-case instruction visits.
    pub estimated_insns: u64,
}

/// Proof-carrying geometric cost certificate binding bytecode to finite-dimensional
/// cut-rank, live-register, and state-bound witnesses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoCostCertificate {
    /// Raw BPF instruction slot count.
    pub program_len: u32,
    /// SHA-256 digest of the canonical little-endian instruction stream.
    pub program_sha256: [u8; 32],
    /// Exact basic-block count of the partitioned CFG.
    pub block_count: u32,
    /// Certified upper bound on single-cut rank.
    pub max_cut_rank: u32,
    /// Certified upper bound on integrated cut rank.
    pub integrated_cut_rank: u64,
    /// Certified upper bound on Q16.16 mean cut width.
    pub mean_cut_width_q16: u32,
    /// Certified upper bound on worst-case verifier states/paths.
    pub certified_states: u64,
    /// Certified upper bound on worst-case instruction visits.
    pub certified_insns: u64,
    /// Maximum loop iteration bound used when bounding guarded back-edges.
    pub max_loop_iters: u32,
    /// Per-cut 11-bit register live-across witness masks (`len == block_count.saturating_sub(1)`).
    pub cut_live_masks: Vec<u16>,
}

/// Validate a 11-bit BPF register live mask (`R0..=R10`, bits `11..15` must be zero).
#[inline]
pub const fn validate_reg_mask(mask: u16) -> Result<u16, ComplexityError> {
    if (mask & !VALID_REG_MASK) != 0 {
        Err(ComplexityError::InvalidRegMask(mask))
    } else {
        Ok(mask)
    }
}

/// Validate the fixed header prefix of a serialized [`GeoCostCertificate`].
///
/// Returns `(program_len, block_count, mask_count)` on success.
pub fn validate_geo_cost_header(raw: &[u8]) -> Result<(u32, u32, usize), ComplexityError> {
    if raw.len() < GEO_COST_HEADER_LEN {
        return Err(ComplexityError::InvalidWireLength);
    }
    let mut i = 0;
    while i < 8 {
        if raw[i] != GEO_COST_MAGIC[i] {
            return Err(ComplexityError::BadMagic);
        }
        i += 1;
    }
    let version = read_u32(raw, 8)?;
    if version != GEO_COST_VERSION {
        return Err(ComplexityError::UnsupportedVersion(version));
    }
    let program_len = read_u32(raw, 12)?;
    let block_count = read_u32(raw, 48)?;
    if (block_count as usize) > GEO_MAX_BLOCKS {
        return Err(ComplexityError::TooManyBlocks {
            blocks: block_count as usize,
            max: GEO_MAX_BLOCKS,
        });
    }
    let mask_count = read_u32(raw, 88)? as usize;
    if mask_count != (block_count as usize).saturating_sub(1) {
        return Err(ComplexityError::InvalidWireLength);
    }
    let expected_len = mask_count
        .checked_mul(2)
        .and_then(|n| GEO_COST_HEADER_LEN.checked_add(n))
        .ok_or(ComplexityError::Overflow)?;
    if raw.len() != expected_len {
        return Err(ComplexityError::InvalidWireLength);
    }
    Ok((program_len, block_count, mask_count))
}

impl GeoCostCertificate {
    /// Serialize this certificate to its canonical little-endian wire format.
    pub fn encode_le(&self) -> Result<Vec<u8>, ComplexityError> {
        let mask_bytes = self
            .cut_live_masks
            .len()
            .checked_mul(2)
            .ok_or(ComplexityError::Overflow)?;
        let total = GEO_COST_HEADER_LEN
            .checked_add(mask_bytes)
            .ok_or(ComplexityError::Overflow)?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&GEO_COST_MAGIC);
        out.extend_from_slice(&GEO_COST_VERSION.to_le_bytes());
        out.extend_from_slice(&self.program_len.to_le_bytes());
        out.extend_from_slice(&self.program_sha256);
        out.extend_from_slice(&self.block_count.to_le_bytes());
        out.extend_from_slice(&self.max_cut_rank.to_le_bytes());
        out.extend_from_slice(&self.integrated_cut_rank.to_le_bytes());
        out.extend_from_slice(&self.mean_cut_width_q16.to_le_bytes());
        out.extend_from_slice(&self.certified_states.to_le_bytes());
        out.extend_from_slice(&self.certified_insns.to_le_bytes());
        out.extend_from_slice(&self.max_loop_iters.to_le_bytes());
        let mask_len =
            u32::try_from(self.cut_live_masks.len()).map_err(|_| ComplexityError::Overflow)?;
        out.extend_from_slice(&mask_len.to_le_bytes());
        for &m in &self.cut_live_masks {
            if (m & !VALID_REG_MASK) != 0 {
                return Err(ComplexityError::InvalidRegMask(m));
            }
            out.extend_from_slice(&m.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode and structurally validate a serialized little-endian certificate.
    pub fn decode_le(raw: &[u8]) -> Result<Self, ComplexityError> {
        let (program_len, block_count, mask_count) = validate_geo_cost_header(raw)?;
        let mut program_sha256 = [0u8; 32];
        program_sha256.copy_from_slice(&raw[16..48]);
        let max_cut_rank = read_u32(raw, 52)?;
        let integrated_cut_rank = read_u64(raw, 56)?;
        let mean_cut_width_q16 = read_u32(raw, 64)?;
        let certified_states = read_u64(raw, 68)?;
        let certified_insns = read_u64(raw, 76)?;
        let max_loop_iters = read_u32(raw, 84)?;
        let mut cut_live_masks = Vec::with_capacity(mask_count);
        for i in 0..mask_count {
            let off = GEO_COST_HEADER_LEN + i * 2;
            let m = validate_reg_mask(u16::from_le_bytes([raw[off], raw[off + 1]]))?;
            cut_live_masks.push(m);
        }
        Ok(Self {
            program_len,
            program_sha256,
            block_count,
            max_cut_rank,
            integrated_cut_rank,
            mean_cut_width_q16,
            certified_states,
            certified_insns,
            max_loop_iters,
            cut_live_masks,
        })
    }
}

fn read_u32(raw: &[u8], off: usize) -> Result<u32, ComplexityError> {
    let slice = raw
        .get(off..off + 4)
        .ok_or(ComplexityError::InvalidWireLength)?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| ComplexityError::InvalidWireLength)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(raw: &[u8], off: usize) -> Result<u64, ComplexityError> {
    let slice = raw
        .get(off..off + 8)
        .ok_or(ComplexityError::InvalidWireLength)?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| ComplexityError::InvalidWireLength)?;
    Ok(u64::from_le_bytes(arr))
}

/// Combine control-flow crossing count, back-edge crossing count, and live register
/// mask into a single finite cut-rank value using saturating checked addition.
///
/// The register contribution is `live_mask.count_ones()` restricted to `R0..=R10`,
/// which is strictly bounded by `NUM_REGS` (`11`) and subadditive under mask union.
#[inline]
pub const fn combine_cut_rank(cf_cut: u32, back_cut: u32, live_mask: u16) -> u32 {
    let regs = (live_mask & VALID_REG_MASK).count_ones();
    cf_cut.saturating_add(back_cut).saturating_add(regs)
}

/// Compute the Q16.16 fixed-point mean cut width (`integrated_cut_rank / cut_count`).
///
/// Returns `0` when `cut_count == 0` or `integrated_cut_rank == 0`. Uses saturating
/// clamping to `u32::MAX` if the result exceeds Q16.16 range; never panics or divides by zero.
#[inline]
pub const fn mean_cut_width_q16(integrated_cut_rank: u64, cut_count: u32) -> u32 {
    if cut_count == 0 || integrated_cut_rank == 0 {
        return 0;
    }
    let scaled = integrated_cut_rank.saturating_mul(1u64 << Q16_SHIFT);
    let q = scaled / (cut_count as u64);
    if q > u32::MAX as u64 {
        u32::MAX
    } else {
        q as u32
    }
}

#[derive(Clone, Debug)]
struct BlockInfo {
    start_pc: usize,
    insn_count: u32,
    defs_mask: u16,
    uses_mask: u16,
    succs: Vec<usize>,
    has_may_goto: bool,
}

struct Analysis {
    report: ComplexityReport,
    cut_live_masks: Vec<u16>,
}

fn reg_bit(reg: u8) -> u16 {
    if (reg as usize) < NUM_REGS {
        1u16 << reg
    } else {
        0
    }
}

fn insn_uses_defs(insn: BpfInsn) -> (u16, u16) {
    let class = insn.class();
    let dst = insn.dst_reg();
    let src = insn.src_reg();
    match class {
        BPF_LD => (0, reg_bit(dst)),
        BPF_LDX => (reg_bit(src), reg_bit(dst)),
        BPF_ST => (reg_bit(dst), 0),
        BPF_STX => {
            if insn.mode() == BPF_ATOMIC {
                (reg_bit(dst) | reg_bit(src), reg_bit(src))
            } else {
                (reg_bit(dst) | reg_bit(src), 0)
            }
        }
        BPF_ALU | BPF_ALU64 => {
            let uses = if insn.op() == BPF_MOV {
                if insn.source() == BPF_X {
                    reg_bit(src)
                } else {
                    0
                }
            } else if insn.source() == BPF_X {
                reg_bit(dst) | reg_bit(src)
            } else {
                reg_bit(dst)
            };
            (uses, reg_bit(dst))
        }
        BPF_JMP | BPF_JMP32 => match insn.op() {
            BPF_EXIT => (reg_bit(BPF_REG_0), 0),
            BPF_CALL => {
                let args = reg_bit(BPF_REG_1) | reg_bit(2) | reg_bit(3) | reg_bit(4) | reg_bit(5);
                if insn.src_reg() == BPF_PSEUDO_KFUNC_CALL && insn.imm == BPF_FUNC_THROW {
                    (reg_bit(BPF_REG_1), 0)
                } else {
                    (
                        args,
                        reg_bit(BPF_REG_0)
                            | reg_bit(BPF_REG_1)
                            | reg_bit(2)
                            | reg_bit(3)
                            | reg_bit(4)
                            | reg_bit(5),
                    )
                }
            }
            BPF_JA | BPF_JCOND => (0, 0),
            BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE | BPF_JLT
            | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                let uses = if insn.source() == BPF_X {
                    reg_bit(dst) | reg_bit(src)
                } else {
                    reg_bit(dst)
                };
                (uses, 0)
            }
            _ => (0, 0),
        },
        _ => (0, 0),
    }
}

fn analyze_program(insns: &[BpfInsn], cfg: &ComplexityConfig) -> Result<Analysis, ComplexityError> {
    if insns.len() > cfg.max_insns || insns.len() > GEO_MAX_INSNS {
        return Err(ComplexityError::TooManyInsns {
            len: insns.len(),
            max: cfg.max_insns.min(GEO_MAX_INSNS),
        });
    }
    validate_program_encoding(insns).map_err(ComplexityError::Isa)?;

    let n = insns.len();
    let mut is_leader = vec![false; n];
    is_leader[0] = true;

    // Pass 1: discover basic-block leaders.
    let mut pc = 0usize;
    while pc < n {
        let insn = insns[pc];
        let stride = if insn.is_wide() { 2 } else { 1 };
        let class = insn.class();
        if class == BPF_JMP || class == BPF_JMP32 {
            let op = insn.op();
            match op {
                BPF_JA => {
                    let delta = if class == BPF_JMP {
                        insn.off as i64
                    } else {
                        insn.imm as i64
                    };
                    let t = compute_jump_target(pc, delta, n).map_err(ComplexityError::Isa)?;
                    is_leader[t] = true;
                    if pc + stride < n {
                        is_leader[pc + stride] = true;
                    }
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE | BPF_JCOND => {
                    let t = compute_jump_target(pc, insn.off as i64, n)
                        .map_err(ComplexityError::Isa)?;
                    is_leader[t] = true;
                    if pc + stride < n {
                        is_leader[pc + stride] = true;
                    }
                }
                BPF_CALL if insn.src_reg() == BPF_PSEUDO_CALL => {
                    let t = compute_jump_target(pc, insn.imm as i64, n)
                        .map_err(ComplexityError::Isa)?;
                    is_leader[t] = true;
                    if pc + stride < n {
                        is_leader[pc + stride] = true;
                    }
                }
                BPF_EXIT if pc + stride < n => {
                    is_leader[pc + stride] = true;
                }
                _ => {}
            }
        }
        pc += stride;
    }

    let mut leaders = Vec::new();
    for (idx, &flag) in is_leader.iter().enumerate() {
        if flag {
            leaders.push(idx);
        }
    }
    let bcount = leaders.len();
    if bcount > cfg.max_blocks || bcount > GEO_MAX_BLOCKS {
        return Err(ComplexityError::TooManyBlocks {
            blocks: bcount,
            max: cfg.max_blocks.min(GEO_MAX_BLOCKS),
        });
    }

    let mut pc_to_block = vec![0usize; n];
    for (bi, &start) in leaders.iter().enumerate() {
        let end = leaders.get(bi + 1).copied().unwrap_or(n);
        for slot in &mut pc_to_block[start..end] {
            *slot = bi;
        }
    }

    // Pass 2: build block summaries and CFG edges.
    let mut blocks = Vec::with_capacity(bcount);
    let mut back_edge_count = 0u32;
    for (bi, &start) in leaders.iter().enumerate() {
        let end = leaders.get(bi + 1).copied().unwrap_or(n);
        let mut defs_mask = reg_bit(BPF_REG_1) | reg_bit(BPF_REG_FP);
        let mut uses_mask = 0u16;
        let mut insn_count = 0u32;
        let mut has_may_goto = false;
        let mut succs = Vec::new();
        let mut terminated = false;

        let mut cur = start;
        while cur < end {
            let insn = insns[cur];
            let stride = if insn.is_wide() { 2 } else { 1 };
            let (u, d) = insn_uses_defs(insn);
            uses_mask |= u;
            defs_mask |= d;
            insn_count = insn_count.saturating_add(1);

            let class = insn.class();
            if class == BPF_JMP || class == BPF_JMP32 {
                match insn.op() {
                    BPF_JCOND => {
                        has_may_goto = true;
                        let t = compute_jump_target(cur, insn.off as i64, n)
                            .map_err(ComplexityError::Isa)?;
                        succs.push(pc_to_block[t]);
                        if cur + stride < n {
                            succs.push(pc_to_block[cur + stride]);
                        }
                        terminated = true;
                    }
                    BPF_JA => {
                        let delta = if class == BPF_JMP {
                            insn.off as i64
                        } else {
                            insn.imm as i64
                        };
                        let t = compute_jump_target(cur, delta, n).map_err(ComplexityError::Isa)?;
                        succs.push(pc_to_block[t]);
                        terminated = true;
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                    | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                        let t = compute_jump_target(cur, insn.off as i64, n)
                            .map_err(ComplexityError::Isa)?;
                        succs.push(pc_to_block[t]);
                        if cur + stride < n {
                            succs.push(pc_to_block[cur + stride]);
                        }
                        terminated = true;
                    }
                    BPF_CALL if insn.src_reg() == BPF_PSEUDO_CALL => {
                        let t = compute_jump_target(cur, insn.imm as i64, n)
                            .map_err(ComplexityError::Isa)?;
                        succs.push(pc_to_block[t]);
                        if cur + stride < n {
                            succs.push(pc_to_block[cur + stride]);
                        }
                        terminated = true;
                    }
                    BPF_CALL
                        if insn.src_reg() == BPF_PSEUDO_KFUNC_CALL
                            && insn.imm == BPF_FUNC_THROW =>
                    {
                        terminated = true;
                    }
                    BPF_EXIT => {
                        terminated = true;
                    }
                    _ => {}
                }
            }
            cur += stride;
        }
        if !terminated && end < n {
            succs.push(pc_to_block[end]);
        }
        // Only count defs from non-entry blocks strictly? Keeping entry live R1/R10 is sound.
        if bi > 0 {
            defs_mask &= !(reg_bit(BPF_REG_1) | reg_bit(BPF_REG_FP));
            // Re-include explicit defs from this block.
            let mut cur2 = start;
            while cur2 < end {
                let insn = insns[cur2];
                let stride = if insn.is_wide() { 2 } else { 1 };
                let (_, d) = insn_uses_defs(insn);
                defs_mask |= d;
                cur2 += stride;
            }
        }
        blocks.push(BlockInfo {
            start_pc: start,
            insn_count,
            defs_mask: defs_mask & VALID_REG_MASK,
            uses_mask: uses_mask & VALID_REG_MASK,
            succs,
            has_may_goto,
        });
    }

    // Pass 3: compute cut crossing counts via difference arrays (O(B + E)).
    let cut_count = bcount.saturating_sub(1);
    let mut cf_diff = vec![0i64; cut_count + 1];
    let mut back_diff = vec![0i64; cut_count + 1];
    let any_may_goto = blocks.iter().any(|b| b.has_may_goto);

    for (u, b) in blocks.iter().enumerate() {
        for &v in &b.succs {
            if v > u {
                // Edge crosses cuts (u + 1)..=v -> diff indices u..v.
                cf_diff[u] += 1;
                cf_diff[v] -= 1;
            } else {
                back_edge_count = back_edge_count.saturating_add(1);
                if cfg.reject_unbounded_cycles && !any_may_goto {
                    return Err(ComplexityError::UnboundedCycle {
                        from_pc: b.start_pc,
                        to_pc: blocks[v].start_pc,
                    });
                }
                if v < u {
                    back_diff[v] += 1;
                    back_diff[u] -= 1;
                }
            }
        }
    }

    // Prefix defined-register OR and suffix used-register OR for conservative live-across masks.
    let mut prefix_defs = vec![0u16; bcount];
    let mut suffix_uses = vec![0u16; bcount];
    let mut acc_d = 0u16;
    for (i, b) in blocks.iter().enumerate() {
        acc_d |= b.defs_mask;
        prefix_defs[i] = acc_d;
    }
    let mut acc_u = 0u16;
    for i in (0..bcount).rev() {
        acc_u |= blocks[i].uses_mask;
        suffix_uses[i] = acc_u;
    }

    let mut cut_live_masks = Vec::with_capacity(cut_count);
    let mut max_cf_cut = 0u32;
    let mut max_reg_live_cut = 0u32;
    let mut max_cut_rank = 0u32;
    let mut integrated_cut_rank = 0u64;
    let mut cur_cf = 0i64;
    let mut cur_back = 0i64;

    for c in 0..cut_count {
        cur_cf += cf_diff[c];
        cur_back += back_diff[c];
        let cf_u32 = cur_cf.max(0) as u32;
        let back_u32 = cur_back.max(0) as u32;
        let live_mask = (prefix_defs[c] & suffix_uses[c + 1]) & VALID_REG_MASK;
        let rank = combine_cut_rank(cf_u32, back_u32, live_mask);
        let reg_live = live_mask.count_ones();
        if cf_u32 > max_cf_cut {
            max_cf_cut = cf_u32;
        }
        if reg_live > max_reg_live_cut {
            max_reg_live_cut = reg_live;
        }
        if rank > max_cut_rank {
            max_cut_rank = rank;
        }
        integrated_cut_rank = integrated_cut_rank.saturating_add(rank as u64);
        cut_live_masks.push(live_mask);
    }

    let mean_q16 = mean_cut_width_q16(integrated_cut_rank, cut_count as u32);

    // Pass 4: DAG path/state bound via forward DP with checked multiplication for guarded loops.
    let mut paths = vec![0u64; bcount];
    paths[0] = 1;
    let mut estimated_states = 0u64;
    let mut estimated_insns = 0u64;
    for u in 0..bcount {
        let p = paths[u];
        estimated_states = estimated_states.saturating_add(p);
        estimated_insns =
            estimated_insns.saturating_add(p.saturating_mul(blocks[u].insn_count as u64));
        if estimated_states > cfg.max_estimated_states {
            return Err(ComplexityError::StateExplosion {
                estimated: estimated_states,
                max: cfg.max_estimated_states,
            });
        }
        for &v in &blocks[u].succs {
            if v > u {
                paths[v] = paths[v].saturating_add(p);
            }
        }
    }

    if back_edge_count > 0 {
        let loop_factor = (cfg.max_loop_iters as u64).saturating_add(1);
        estimated_states = estimated_states.saturating_mul(loop_factor);
        estimated_insns = estimated_insns.saturating_mul(loop_factor);
        if estimated_states > cfg.max_estimated_states {
            return Err(ComplexityError::StateExplosion {
                estimated: estimated_states,
                max: cfg.max_estimated_states,
            });
        }
    }

    if max_cut_rank > cfg.max_cut_rank {
        return Err(ComplexityError::CutRankExceeded {
            actual: max_cut_rank,
            max: cfg.max_cut_rank,
        });
    }
    if mean_q16 > cfg.max_mean_width_q16 {
        return Err(ComplexityError::MeanWidthExceeded {
            actual_q16: mean_q16,
            max_q16: cfg.max_mean_width_q16,
        });
    }

    Ok(Analysis {
        report: ComplexityReport {
            insn_count: n as u32,
            block_count: bcount as u32,
            cut_count: cut_count as u32,
            max_cf_cut,
            max_reg_live_cut,
            max_cut_rank,
            integrated_cut_rank,
            mean_cut_width_q16: mean_q16,
            back_edge_count,
            estimated_states,
            estimated_insns,
        },
        cut_live_masks,
    })
}

/// Run the fast O(N + E) integrated cut-rank complexity pre-checker before `verify()`.
pub fn precheck_complexity(
    insns: &[BpfInsn],
    cfg: &ComplexityConfig,
) -> Result<ComplexityReport, ComplexityError> {
    analyze_program(insns, cfg).map(|a| a.report)
}

/// Emit a [`GeoCostCertificate`] binding `insns` to its recomputed finite-dimensional
/// cut-rank, live-register, and state-bound witnesses.
pub fn emit_geo_cost_certificate(
    insns: &[BpfInsn],
    cfg: &ComplexityConfig,
) -> Result<GeoCostCertificate, ComplexityError> {
    let analysis = analyze_program(insns, cfg)?;
    let r = analysis.report;
    Ok(GeoCostCertificate {
        program_len: r.insn_count,
        program_sha256: sha256_program(insns),
        block_count: r.block_count,
        max_cut_rank: r.max_cut_rank,
        integrated_cut_rank: r.integrated_cut_rank,
        mean_cut_width_q16: r.mean_cut_width_q16,
        certified_states: r.estimated_states,
        certified_insns: r.estimated_insns,
        max_loop_iters: cfg.max_loop_iters,
        cut_live_masks: analysis.cut_live_masks,
    })
}

/// Independently verify a [`GeoCostCertificate`] against `insns` and `cfg`.
///
/// Fails closed if the digest, program length, block count, any live register mask,
/// or any certified cost/state upper bound is tampered or under-stated.
pub fn verify_geo_cost_certificate(
    insns: &[BpfInsn],
    cert: &GeoCostCertificate,
    cfg: &ComplexityConfig,
) -> Result<ComplexityReport, ComplexityError> {
    if (cert.program_len as usize) != insns.len() {
        return Err(ComplexityError::ProgramLengthMismatch {
            cert_len: cert.program_len,
            actual_len: insns.len(),
        });
    }
    if sha256_program(insns) != cert.program_sha256 {
        return Err(ComplexityError::DigestMismatch);
    }
    let analysis = analyze_program(insns, cfg)?;
    let r = analysis.report;
    if cert.block_count != r.block_count {
        return Err(ComplexityError::BlockCountMismatch {
            cert_blocks: cert.block_count,
            actual_blocks: r.block_count,
        });
    }
    if cert.cut_live_masks.len() != analysis.cut_live_masks.len() {
        return Err(ComplexityError::BlockCountMismatch {
            cert_blocks: cert.cut_live_masks.len() as u32,
            actual_blocks: analysis.cut_live_masks.len() as u32,
        });
    }
    for (idx, (&cm, &am)) in cert
        .cut_live_masks
        .iter()
        .zip(analysis.cut_live_masks.iter())
        .enumerate()
    {
        if (cm & !VALID_REG_MASK) != 0 {
            return Err(ComplexityError::InvalidRegMask(cm));
        }
        if (cm & am) != am {
            return Err(ComplexityError::UnsoundLiveMask {
                cut_index: idx,
                cert_mask: cm,
                actual_mask: am,
            });
        }
    }
    if cert.max_cut_rank < r.max_cut_rank {
        return Err(ComplexityError::UnderstatedBound("max_cut_rank"));
    }
    if cert.integrated_cut_rank < r.integrated_cut_rank {
        return Err(ComplexityError::UnderstatedBound("integrated_cut_rank"));
    }
    if cert.mean_cut_width_q16 < r.mean_cut_width_q16 {
        return Err(ComplexityError::UnderstatedBound("mean_cut_width_q16"));
    }
    if cert.certified_states < r.estimated_states {
        return Err(ComplexityError::UnderstatedBound("certified_states"));
    }
    if cert.certified_insns < r.estimated_insns {
        return Err(ComplexityError::UnderstatedBound("certified_insns"));
    }
    if cert.max_cut_rank > cfg.max_cut_rank {
        return Err(ComplexityError::CutRankExceeded {
            actual: cert.max_cut_rank,
            max: cfg.max_cut_rank,
        });
    }
    if cert.mean_cut_width_q16 > cfg.max_mean_width_q16 {
        return Err(ComplexityError::MeanWidthExceeded {
            actual_q16: cert.mean_cut_width_q16,
            max_q16: cfg.max_mean_width_q16,
        });
    }
    if cert.certified_states > cfg.max_estimated_states {
        return Err(ComplexityError::StateExplosion {
            estimated: cert.certified_states,
            max: cfg.max_estimated_states,
        });
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::isa::{
        BPF_ADD, BPF_ALU64, BPF_EXIT, BPF_JA, BPF_JEQ, BPF_JMP, BPF_K, BPF_MOV, BPF_REG_0,
        BPF_REG_1, BPF_REG_2,
    };

    use super::*;

    fn make_diamond_chain(diamonds: usize) -> Vec<BpfInsn> {
        // Each diamond is 4 insns:
        //   jeq r1, 0, +2  (pc+0 -> pc+3)
        //   add r0, 1      (pc+1)
        //   ja +1          (pc+2 -> pc+4)
        //   add r0, 2      (pc+3)
        let mut prog = Vec::new();
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            0,
        ));
        for _ in 0..diamonds {
            prog.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_1, 0, 2, 0));
            prog.push(BpfInsn::new(
                BPF_ALU64 | BPF_ADD | BPF_K,
                BPF_REG_0,
                0,
                0,
                1,
            ));
            prog.push(BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, 1, 0));
            prog.push(BpfInsn::new(
                BPF_ALU64 | BPF_ADD | BPF_K,
                BPF_REG_0,
                0,
                0,
                2,
            ));
        }
        prog.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
        prog
    }

    #[test]
    fn linear_program_and_geo_cert_roundtrip() {
        let prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 7),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let cfg = ComplexityConfig::default();
        let report = precheck_complexity(&prog, &cfg).unwrap();
        assert_eq!(report.block_count, 1);
        assert_eq!(report.cut_count, 0);
        assert_eq!(report.mean_cut_width_q16, 0);
        assert_eq!(report.estimated_states, 1);

        let cert = emit_geo_cost_certificate(&prog, &cfg).unwrap();
        let wire = cert.encode_le().unwrap();
        let decoded = GeoCostCertificate::decode_le(&wire).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(
            verify_geo_cost_certificate(&prog, &decoded, &cfg).unwrap(),
            report
        );
    }

    #[test]
    fn diamond_chain_detects_exponential_state_explosion() {
        let small = make_diamond_chain(2);
        let cfg = ComplexityConfig::default();
        let cert = emit_geo_cost_certificate(&small, &cfg).unwrap();
        assert!(cert.block_count >= 5);
        assert!(cert.max_cut_rank >= 2);
        assert!(cert.mean_cut_width_q16 > 0);
        let wire = cert.encode_le().unwrap();
        let decoded = GeoCostCertificate::decode_le(&wire).unwrap();
        verify_geo_cost_certificate(&small, &decoded, &cfg).unwrap();

        // 16 cascaded diamonds -> 2^16 = 65536 paths > default 16384 ceiling.
        let huge = make_diamond_chain(16);
        assert!(matches!(
            precheck_complexity(&huge, &cfg),
            Err(ComplexityError::StateExplosion { .. })
        ));
    }

    #[test]
    fn rejects_unbounded_cycle_and_tampered_certificates() {
        let loop_prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -1, 0),
        ];
        let cfg = ComplexityConfig::default();
        assert!(matches!(
            precheck_complexity(&loop_prog, &cfg),
            Err(ComplexityError::UnboundedCycle { .. })
        ));

        let prog = make_diamond_chain(2);
        let cert = emit_geo_cost_certificate(&prog, &cfg).unwrap();

        // Tampered digest.
        let mut bad = cert.clone();
        bad.program_sha256[0] ^= 0xFF;
        assert_eq!(
            verify_geo_cost_certificate(&prog, &bad, &cfg),
            Err(ComplexityError::DigestMismatch)
        );

        // Under-stated state bound.
        let mut bad = cert.clone();
        bad.certified_states = 1;
        assert_eq!(
            verify_geo_cost_certificate(&prog, &bad, &cfg),
            Err(ComplexityError::UnderstatedBound("certified_states"))
        );

        // Omitted live register bit in cut_live_masks.
        let mut bad = cert.clone();
        let nz = bad.cut_live_masks.iter().position(|&m| m != 0).unwrap();
        bad.cut_live_masks[nz] = 0;
        assert!(matches!(
            verify_geo_cost_certificate(&prog, &bad, &cfg),
            Err(ComplexityError::UnsoundLiveMask { .. })
        ));

        // Reserved register bit >= (1 << 11) rejected on decode.
        let mut wire = cert.encode_le().unwrap();
        let off = GEO_COST_HEADER_LEN;
        wire[off..off + 2].copy_from_slice(&(1u16 << 12).to_le_bytes());
        assert_eq!(
            GeoCostCertificate::decode_le(&wire),
            Err(ComplexityError::InvalidRegMask(1u16 << 12))
        );

        // Bad magic rejected on decode.
        let mut bad_magic = cert.encode_le().unwrap();
        bad_magic[0] = b'X';
        assert_eq!(
            GeoCostCertificate::decode_le(&bad_magic),
            Err(ComplexityError::BadMagic)
        );
    }
}
