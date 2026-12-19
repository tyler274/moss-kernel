//! RISC-V 64-bit (`RV64GC`) eBPF JIT backend scaffold (`M11`).
//!
//! Compiles on all targets so multi-arch wiring is verified continuously;
//! returns [`JitError::UnsupportedArch`] until native lowering is implemented.

use libkernel_bpf::BpfInsn;

use crate::backend::JitBackend;
use crate::policy::{JitArch, JitConfig, JitError, JitImage};

/// Canonical RV64 Zicfilp landing pad encoding (`lpad 0`, encoded over `AUIPC`).
pub const LPAD_0_INSN: u32 = 0x0000_0017;

/// Canonical RV64 subroutine return encoding (`jalr zero, ra, 0`).
pub const RET_INSN: u32 = 0x0000_8067;

/// Emit a minimal Zicfilp `lpad 0; ret` stub byte sequence (little-endian).
#[inline]
pub const fn emit_lpad_ret_stub() -> [u8; 8] {
    let lpad = LPAD_0_INSN.to_le_bytes();
    let ret = RET_INSN.to_le_bytes();
    [
        lpad[0], lpad[1], lpad[2], lpad[3], ret[0], ret[1], ret[2], ret[3],
    ]
}

/// Multi-arch scaffold backend for RV64GC (`M11`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Riscv64JitBackend;

impl Riscv64JitBackend {
    /// Create a new RISC-V 64-bit scaffold backend.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl JitBackend for Riscv64JitBackend {
    #[inline]
    fn arch(&self) -> JitArch {
        JitArch::Riscv64
    }

    fn compile_insns(&self, _insns: &[BpfInsn], cfg: &JitConfig) -> Result<JitImage, JitError> {
        if !cfg.policy.allows_jit() {
            return Err(JitError::PolicyDisabled);
        }
        Err(JitError::UnsupportedArch(JitArch::Riscv64))
    }
}
