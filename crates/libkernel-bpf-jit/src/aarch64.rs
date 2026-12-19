//! AArch64 (ARM64) eBPF JIT backend scaffold (`M11`).
//!
//! Compiles on all targets so multi-arch wiring is verified continuously;
//! returns [`JitError::UnsupportedArch`] until native lowering is implemented.

use libkernel_bpf::BpfInsn;

use crate::backend::JitBackend;
use crate::policy::{JitArch, JitConfig, JitError, JitImage};

/// Canonical AArch64 Branch Target Identification landing pad (`bti c`).
pub const BTI_C_INSN: u32 = 0xD503_245F;

/// Canonical AArch64 subroutine return instruction (`ret`).
pub const RET_INSN: u32 = 0xD65F_03C0;

/// Emit a minimal BTI-protected `ret` stub byte sequence (little-endian).
#[inline]
pub const fn emit_bti_ret_stub() -> [u8; 8] {
    let bti = BTI_C_INSN.to_le_bytes();
    let ret = RET_INSN.to_le_bytes();
    [
        bti[0], bti[1], bti[2], bti[3], ret[0], ret[1], ret[2], ret[3],
    ]
}

/// Multi-arch scaffold backend for AArch64 (`M11`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64JitBackend;

impl Aarch64JitBackend {
    /// Create a new AArch64 scaffold backend.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl JitBackend for Aarch64JitBackend {
    #[inline]
    fn arch(&self) -> JitArch {
        JitArch::Aarch64
    }

    fn compile_insns(&self, _insns: &[BpfInsn], cfg: &JitConfig) -> Result<JitImage, JitError> {
        if !cfg.policy.allows_jit() {
            return Err(JitError::PolicyDisabled);
        }
        Err(JitError::UnsupportedArch(JitArch::Aarch64))
    }
}
