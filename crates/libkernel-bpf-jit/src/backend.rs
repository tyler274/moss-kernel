//! NetBSD `bpfjit`-decoupled backend trait, relocation records, and blinding helpers.

use libkernel_bpf::{BpfInsn, VerifiedProgram};

use crate::policy::{JitArch, JitConfig, JitError, JitImage};

/// Kind of patch site emitted by a [`JitBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// Intra-program signed 32-bit PC-relative branch displacement.
    BranchRel32,
    /// Intra-program signed 32-bit PC-relative local subprogram call.
    CallSubprogRel32,
    /// External kernel helper call keyed by `symbol_id`.
    CallHelperRel32,
    /// External kernel kfunc call keyed by BTF ID in `symbol_id`.
    CallKfuncRel32,
    /// Conditional branch taken when `may_goto` / `timed_may_goto` budget expires.
    MayGotoExitRel32,
    /// Exception unwind call targeting `bpf_throw`.
    ThrowUnwindRel32,
}

/// Relocation or branch fixup entry associated with emitted machine code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// Byte offset of the 32-bit displacement field inside `JitImage::code`.
    pub offset: usize,
    /// Relocation classification.
    pub kind: RelocKind,
    /// Target BPF instruction slot index (for intra-program fixups).
    pub target_pc: usize,
    /// External symbol identifier (helper ID or kfunc BTF ID; `0` if unused).
    pub symbol_id: i32,
    /// Optional signed addend.
    pub addend: i32,
    /// True once the backend has patched the displacement in-place.
    pub resolved: bool,
}

impl Relocation {
    /// Returns `true` if this relocation must be resolved before sealing `RX`.
    #[inline]
    pub const fn requires_seal_resolution(&self) -> bool {
        matches!(
            self.kind,
            RelocKind::BranchRel32 | RelocKind::CallSubprogRel32 | RelocKind::MayGotoExitRel32
        )
    }
}

/// Architecture-neutral trait for lowering verified RFC 9669 programs to native code.
pub trait JitBackend {
    /// Target architecture implemented by this backend.
    fn arch(&self) -> JitArch;

    /// Compile a verifier-certified program according to `cfg`.
    fn compile_verified(
        &self,
        prog: &VerifiedProgram,
        cfg: &JitConfig,
    ) -> Result<JitImage, JitError> {
        self.compile_insns(prog.insns(), cfg)
    }

    /// Lower an RFC 9669 instruction slice according to `cfg`.
    ///
    /// Implementations must validate structural encoding and honor `cfg.policy`.
    fn compile_insns(&self, insns: &[BpfInsn], cfg: &JitConfig) -> Result<JitImage, JitError>;
}

/// Validate that `target_pc` lies strictly inside `0..insn_count`.
#[inline]
pub const fn validate_reloc_target_pc(target_pc: usize, insn_count: usize) -> Result<(), JitError> {
    if target_pc < insn_count {
        Ok(())
    } else {
        Err(JitError::RelocationTargetOutOfRange {
            target_pc,
            insn_count,
        })
    }
}

/// Compute a signed 32-bit relative displacement `to - from_end` with overflow checks.
#[inline]
pub const fn validate_branch_disp_i32(
    pc: usize,
    target: usize,
    from_end: usize,
    to: usize,
) -> Result<i32, JitError> {
    let disp = (to as i128) - (from_end as i128);
    if disp >= (i32::MIN as i128) && disp <= (i32::MAX as i128) {
        Ok(disp as i32)
    } else {
        Err(JitError::BranchOutOfRange {
            pc,
            target,
            disp: disp as i64,
        })
    }
}

/// Derive a deterministic 64-bit blinding mask from a caller-supplied seed,
/// instruction slot index, and original immediate value.
///
/// Uses a pure splitmix64 finalizer with zero hidden global state.
#[inline]
pub const fn derive_blind_u64(seed: u64, pc: usize, imm: u64) -> u64 {
    let mut z = seed
        .wrapping_add((pc as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(imm.rotate_left(17));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mixed = z ^ (z >> 31);
    // Avoid a zero mask so blinded immediates differ from raw operands.
    if mixed == 0 {
        0xA5A5_5A5A_5A5A_A5A5
    } else {
        mixed
    }
}

/// Derive a non-zero deterministic 32-bit blinding mask.
#[inline]
pub const fn derive_blind_u32(seed: u64, pc: usize, imm: u32) -> u32 {
    let m = derive_blind_u64(seed, pc, imm as u64) as u32;
    if m == 0 { 0xA5A5_5A5A } else { m }
}

/// Apply XOR constant blinding to a 32-bit immediate, returning `(blinded, blind)`.
#[inline]
pub const fn blind_imm32_xor(imm: u32, blind: u32) -> (u32, u32) {
    (imm ^ blind, blind)
}

/// Recover the original 32-bit immediate from an XOR-blinded pair.
#[inline]
pub const fn unblind_imm32_xor(blinded: u32, blind: u32) -> u32 {
    blinded ^ blind
}

/// Apply additive constant blinding to a 32-bit immediate, returning `(imm - blind, blind)`.
#[inline]
pub const fn blind_imm32_add(imm: u32, blind: u32) -> (u32, u32) {
    (imm.wrapping_sub(blind), blind)
}

/// Recover the original 32-bit immediate from an additively blinded pair.
#[inline]
pub const fn unblind_imm32_add(blinded: u32, blind: u32) -> u32 {
    blinded.wrapping_add(blind)
}

/// Apply XOR constant blinding to a 64-bit immediate, returning `(blinded, blind)`.
#[inline]
pub const fn blind_imm64_xor(imm: u64, blind: u64) -> (u64, u64) {
    (imm ^ blind, blind)
}

/// Recover the original 64-bit immediate from an XOR-blinded pair.
#[inline]
pub const fn unblind_imm64_xor(blinded: u64, blind: u64) -> u64 {
    blinded ^ blind
}
