//! Pure-safe `#![no_std]` eBPF JIT compiler for Moss (`M7.12b`).
//!
//! Decoupled from `moss-ostd` following the NetBSD `bpfjit` model:
//! - [`policy`]: OpenBSD-style [`BpfJitPolicy`] (`Strict`, `Fast`, `InterpreterOnly`, `Off`),
//!   monotone [`WxSealState`] (`Writable -> SealedRx -> Rejected`, never `RWX`),
//!   and [`JitImage`] descriptors ready for `moss-ostd` `W^X` and `M8.6b` HVCI `VTL1`.
//! - [`backend`]: architecture-neutral [`JitBackend`] trait, relocation records,
//!   branch-displacement bounds checks, and deterministic constant-blinding helpers.
//! - [`x86_64`]: primary Zen 5 AMD64 backend emitting CET `ENDBR64`, constant blinding,
//!   Spectre v1 `LFENCE` barriers, and System V AMD64 ABI compliant frames.
//! - [`aarch64`] / [`riscv64`]: multi-arch scaffold backends (`M11`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod aarch64;
pub mod backend;
pub mod policy;
pub mod riscv64;
pub mod x86_64;

#[cfg(kani)]
mod kani_proofs;

pub use aarch64::Aarch64JitBackend;
pub use backend::{
    JitBackend, RelocKind, Relocation, blind_imm32_add, blind_imm32_xor, blind_imm64_xor,
    derive_blind_u32, derive_blind_u64, unblind_imm32_add, unblind_imm32_xor, unblind_imm64_xor,
    validate_branch_disp_i32, validate_reloc_target_pc,
};
use libkernel_bpf::VerifiedProgram;
pub use policy::{
    BpfJitPolicy, DEFAULT_MAX_JIT_BYTES, DEFAULT_MAX_JIT_STACK_SIZE, JitArch, JitConfig, JitError,
    JitImage, JitMetadata, WxExecPageBackend, WxJitSlot, WxPermissions, WxSealState,
};
pub use riscv64::Riscv64JitBackend;
pub use x86_64::{ENDBR64_BYTES, LFENCE_BYTES, X86_64JitBackend};

/// Execution plan selected by [`compile_or_select`] under a [`BpfJitPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchPlan {
    /// Execute a sealed `RX` native [`JitImage`] (after any required `VTL1` sign-off).
    Jit(JitImage),
    /// Execute verified bytecode via `libkernel_bpf::interp::execute`.
    Interpreter,
}

/// Enforce `cfg.policy` and either emit a sealed `JitImage` or select the interpreter.
///
/// - [`BpfJitPolicy::Off`] fails closed with [`JitError::PolicyDisabled`].
/// - [`BpfJitPolicy::InterpreterOnly`] returns [`DispatchPlan::Interpreter`] without
///   invoking `backend`.
/// - [`BpfJitPolicy::Strict`] / [`BpfJitPolicy::Fast`] compile via `backend` and
///   confirm the resulting image is sealed [`WxSealState::SealedRx`].
pub fn compile_or_select(
    prog: &VerifiedProgram,
    backend: &dyn JitBackend,
    cfg: &JitConfig,
) -> Result<DispatchPlan, JitError> {
    match cfg.policy {
        BpfJitPolicy::Off => Err(JitError::PolicyDisabled),
        BpfJitPolicy::InterpreterOnly => Ok(DispatchPlan::Interpreter),
        BpfJitPolicy::Strict | BpfJitPolicy::Fast => {
            let image = backend.compile_verified(prog, cfg)?;
            if image.seal_state() != WxSealState::SealedRx {
                return Err(JitError::InvalidSealTransition {
                    from: image.seal_state(),
                    to: WxSealState::SealedRx,
                });
            }
            if !image.permissions().is_wx_safe() {
                return Err(JitError::InvalidSealTransition {
                    from: image.seal_state(),
                    to: WxSealState::Rejected,
                });
            }
            Ok(DispatchPlan::Jit(image))
        }
    }
}

/// Convenience wrapper selecting the built-in backend for `arch`.
pub fn compile_for_arch(
    prog: &VerifiedProgram,
    arch: JitArch,
    cfg: &JitConfig,
) -> Result<DispatchPlan, JitError> {
    match arch {
        JitArch::X86_64 => {
            let b = X86_64JitBackend::new();
            compile_or_select(prog, &b, cfg)
        }
        JitArch::Aarch64 => {
            let b = Aarch64JitBackend::new();
            compile_or_select(prog, &b, cfg)
        }
        JitArch::Riscv64 => {
            let b = Riscv64JitBackend::new();
            compile_or_select(prog, &b, cfg)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use libkernel_bpf::isa::{
        BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_B, BPF_DIV, BPF_DW, BPF_END, BPF_H,
        BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET,
        BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_K, BPF_LDX, BPF_LSH, BPF_MEM, BPF_MEMSX,
        BPF_MOD, BPF_MOV, BPF_MUL, BPF_NEG, BPF_OR, BPF_REG_0, BPF_REG_1, BPF_REG_2, BPF_REG_3,
        BPF_REG_4, BPF_REG_FP, BPF_RSH, BPF_ST, BPF_STX, BPF_SUB, BPF_TO_BE, BPF_TO_LE, BPF_W,
        BPF_X, BPF_XOR, BpfInsn,
    };
    use libkernel_bpf::{ExecContext, ExecResult, NoopDispatcher, VerifierConfig, execute, verify};

    use super::*;

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn verify_prog(insns: &[BpfInsn]) -> VerifiedProgram {
        verify(insns, &VerifierConfig::default()).expect("program should verify")
    }

    /// Minimal pure-safe x86_64 decoder/micro-executor used for Jitterbug-inspired
    /// equivalence testing of emitted machine code bytes without executable mappings.
    struct X86Sim {
        regs: [u64; 16],
        mem: Vec<u8>,
        stack_top: usize,
        zf: bool,
        cf: bool,
        sf: bool,
        of: bool,
    }

    impl X86Sim {
        fn new(ctx_ptr_val: u64, stack_size: usize) -> Self {
            let mem_len = stack_size + 256;
            let stack_top = stack_size + 128;
            let mut regs = [0u64; 16];
            regs[4] = stack_top as u64; // RSP
            regs[5] = 0xDEAD_BEEF_0000_0005; // caller RBP (must be preserved)
            regs[3] = 0xDEAD_BEEF_0000_0003; // caller RBX
            regs[12] = 0xDEAD_BEEF_0000_0012; // caller R12
            regs[13] = 0xDEAD_BEEF_0000_0013; // caller R13
            regs[14] = 0xDEAD_BEEF_0000_0014; // caller R14
            regs[15] = 0xDEAD_BEEF_0000_0015; // caller R15
            regs[7] = ctx_ptr_val; // RDI = arg1 (ctx)
            Self {
                regs,
                mem: vec![0u8; mem_len],
                stack_top,
                zf: false,
                cf: false,
                sf: false,
                of: false,
            }
        }

        fn push(&mut self, v: u64) {
            self.regs[4] -= 8;
            let off = self.regs[4] as usize;
            self.mem[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }

        fn pop(&mut self) -> u64 {
            let off = self.regs[4] as usize;
            let v = u64::from_le_bytes(self.mem[off..off + 8].try_into().unwrap());
            self.regs[4] += 8;
            v
        }

        fn read_mem(&self, addr: u64, size: usize) -> u64 {
            let off = addr as usize;
            match size {
                1 => self.mem[off] as u64,
                2 => u16::from_le_bytes(self.mem[off..off + 2].try_into().unwrap()) as u64,
                4 => u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap()) as u64,
                8 => u64::from_le_bytes(self.mem[off..off + 8].try_into().unwrap()),
                _ => panic!("bad read size {size}"),
            }
        }

        fn write_mem(&mut self, addr: u64, size: usize, val: u64) {
            let off = addr as usize;
            match size {
                1 => self.mem[off] = val as u8,
                2 => self.mem[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes()),
                4 => self.mem[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes()),
                8 => self.mem[off..off + 8].copy_from_slice(&val.to_le_bytes()),
                _ => panic!("bad write size {size}"),
            }
        }

        fn set_reg(&mut self, reg: u8, is_64: bool, val: u64) {
            self.regs[reg as usize] = if is_64 { val } else { val as u32 as u64 };
        }

        fn get_reg(&self, reg: u8, is_64: bool) -> u64 {
            if is_64 {
                self.regs[reg as usize]
            } else {
                self.regs[reg as usize] as u32 as u64
            }
        }

        fn update_flags_sub(&mut self, is_64: bool, a: u64, b: u64) {
            if is_64 {
                let res = a.wrapping_sub(b);
                self.zf = res == 0;
                self.cf = a < b;
                self.sf = (res as i64) < 0;
                self.of = ((a ^ b) & (a ^ res) & (1u64 << 63)) != 0;
            } else {
                let a32 = a as u32;
                let b32 = b as u32;
                let res = a32.wrapping_sub(b32);
                self.zf = res == 0;
                self.cf = a32 < b32;
                self.sf = (res as i32) < 0;
                self.of = ((a32 ^ b32) & (a32 ^ res) & (1u32 << 31)) != 0;
            }
        }

        fn update_flags_logic(&mut self, is_64: bool, res: u64) {
            if is_64 {
                self.zf = res == 0;
                self.sf = (res as i64) < 0;
            } else {
                let r = res as u32;
                self.zf = r == 0;
                self.sf = (r as i32) < 0;
            }
            self.cf = false;
            self.of = false;
        }

        fn cond_holds(&self, cc: u8) -> bool {
            match cc {
                0x2 => self.cf,                          // B
                0x3 => !self.cf,                         // AE
                0x4 => self.zf,                          // E
                0x5 => !self.zf,                         // NE
                0x6 => self.cf || self.zf,               // BE
                0x7 => !self.cf && !self.zf,             // A
                0xC => self.sf != self.of,               // L
                0xD => self.sf == self.of,               // GE
                0xE => self.zf || (self.sf != self.of),  // LE
                0xF => !self.zf && (self.sf == self.of), // G
                _ => panic!("unsupported cc {cc:#x}"),
            }
        }

        fn decode_mem(&self, code: &[u8], ip: &mut usize, rex_b: u8) -> (u8, u64) {
            let modrm = code[*ip];
            *ip += 1;
            let md = (modrm >> 6) & 3;
            let reg = (modrm >> 3) & 7;
            let rm_lo = modrm & 7;
            let base = rm_lo | (rex_b << 3);
            assert_ne!(md, 3, "expected memory operand");
            if rm_lo == 4 {
                let sib = code[*ip];
                *ip += 1;
                assert_eq!(sib & 0xF8, 0x20, "only plain [base] SIB supported");
            }
            let disp: i64 = match md {
                0 => 0,
                1 => {
                    let d = code[*ip] as i8 as i64;
                    *ip += 1;
                    d
                }
                2 => {
                    let d = i32::from_le_bytes(code[*ip..*ip + 4].try_into().unwrap()) as i64;
                    *ip += 4;
                    d
                }
                _ => unreachable!(),
            };
            let addr = (self.regs[base as usize] as i64).wrapping_add(disp) as u64;
            (reg, addr)
        }

        fn run(&mut self, code: &[u8]) -> u64 {
            // Sentinel return address.
            self.push(u64::MAX);
            let mut ip = 0usize;
            let mut steps = 0usize;
            while steps < 200_000 {
                steps += 1;
                if ip == code.len() {
                    panic!("fell off end of code");
                }
                // Check ENDBR64 prefix (F3 0F 1E FA).
                if code[ip..].starts_with(&ENDBR64_BYTES) {
                    ip += 4;
                    continue;
                }
                let mut operand_16 = false;
                let mut lock_prefix = false;
                while matches!(code[ip], 0x66 | 0xF0) {
                    if code[ip] == 0x66 {
                        operand_16 = true;
                    }
                    if code[ip] == 0xF0 {
                        lock_prefix = true;
                    }
                    ip += 1;
                }
                let _ = lock_prefix;

                let (rex_w, rex_r, rex_b) = if (0x40..=0x4F).contains(&code[ip]) {
                    let r = code[ip];
                    ip += 1;
                    ((r & 8) != 0, (r >> 2) & 1, r & 1)
                } else {
                    (false, 0, 0)
                };
                let op = code[ip];
                ip += 1;
                match op {
                    0x90 => {} // nop
                    0xC3 => {
                        // ret
                        let ret_addr = self.pop();
                        assert_eq!(ret_addr, u64::MAX);
                        // Verify callee-saved GPR preservation.
                        assert_eq!(self.regs[5], 0xDEAD_BEEF_0000_0005);
                        assert_eq!(self.regs[3], 0xDEAD_BEEF_0000_0003);
                        assert_eq!(self.regs[12], 0xDEAD_BEEF_0000_0012);
                        assert_eq!(self.regs[13], 0xDEAD_BEEF_0000_0013);
                        assert_eq!(self.regs[14], 0xDEAD_BEEF_0000_0014);
                        assert_eq!(self.regs[15], 0xDEAD_BEEF_0000_0015);
                        assert_eq!(self.regs[4], self.stack_top as u64);
                        return self.regs[0];
                    }
                    0x50..=0x57 => self.push(self.regs[((op - 0x50) | (rex_b << 3)) as usize]),
                    0x58..=0x5F => {
                        let v = self.pop();
                        self.regs[((op - 0x58) | (rex_b << 3)) as usize] = v;
                    }
                    0xB8..=0xBF => {
                        let reg = (op - 0xB8) | (rex_b << 3);
                        if rex_w {
                            let imm = u64::from_le_bytes(code[ip..ip + 8].try_into().unwrap());
                            ip += 8;
                            self.regs[reg as usize] = imm;
                        } else {
                            let imm = u32::from_le_bytes(code[ip..ip + 4].try_into().unwrap());
                            ip += 4;
                            self.regs[reg as usize] = imm as u64;
                        }
                    }
                    0x89 => {
                        let peek = code[ip];
                        if (peek >> 6) == 3 {
                            ip += 1;
                            let src = ((peek >> 3) & 7) | (rex_r << 3);
                            let dst = (peek & 7) | (rex_b << 3);
                            let v = self.get_reg(src, rex_w);
                            self.set_reg(dst, rex_w, v);
                        } else {
                            let (reg_lo, addr) = self.decode_mem(code, &mut ip, rex_b);
                            let src = reg_lo | (rex_r << 3);
                            let sz = if operand_16 {
                                2
                            } else if rex_w {
                                8
                            } else {
                                4
                            };
                            self.write_mem(addr, sz, self.regs[src as usize]);
                        }
                    }
                    0x88 => {
                        let (reg_lo, addr) = self.decode_mem(code, &mut ip, rex_b);
                        let src = reg_lo | (rex_r << 3);
                        self.write_mem(addr, 1, self.regs[src as usize]);
                    }
                    0x8B => {
                        let (reg_lo, addr) = self.decode_mem(code, &mut ip, rex_b);
                        let dst = reg_lo | (rex_r << 3);
                        let sz = if rex_w { 8 } else { 4 };
                        let v = self.read_mem(addr, sz);
                        self.set_reg(dst, rex_w, v);
                    }
                    0x63 => {
                        // movsxd
                        let peek = code[ip];
                        if (peek >> 6) == 3 {
                            ip += 1;
                            let dst = ((peek >> 3) & 7) | (rex_r << 3);
                            let src = (peek & 7) | (rex_b << 3);
                            let v = (self.regs[src as usize] as i32) as i64 as u64;
                            self.regs[dst as usize] = v;
                        } else {
                            let (reg_lo, addr) = self.decode_mem(code, &mut ip, rex_b);
                            let dst = reg_lo | (rex_r << 3);
                            let v = (self.read_mem(addr, 4) as i32) as i64 as u64;
                            self.regs[dst as usize] = v;
                        }
                    }
                    0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 | 0x85 => {
                        let modrm = code[ip];
                        ip += 1;
                        assert_eq!(modrm >> 6, 3);
                        let src = ((modrm >> 3) & 7) | (rex_r << 3);
                        let dst = (modrm & 7) | (rex_b << 3);
                        let a = self.get_reg(dst, rex_w);
                        let b = self.get_reg(src, rex_w);
                        match op {
                            0x01 => self.set_reg(dst, rex_w, a.wrapping_add(b)),
                            0x09 => {
                                let r = a | b;
                                self.set_reg(dst, rex_w, r);
                                self.update_flags_logic(rex_w, r);
                            }
                            0x21 => {
                                let r = a & b;
                                self.set_reg(dst, rex_w, r);
                                self.update_flags_logic(rex_w, r);
                            }
                            0x29 => {
                                let r = a.wrapping_sub(b);
                                self.set_reg(dst, rex_w, r);
                                self.update_flags_sub(rex_w, a, b);
                            }
                            0x31 => {
                                let r = a ^ b;
                                self.set_reg(dst, rex_w, r);
                                self.update_flags_logic(rex_w, r);
                            }
                            0x39 => self.update_flags_sub(rex_w, a, b),
                            0x85 => self.update_flags_logic(rex_w, a & b),
                            _ => unreachable!(),
                        }
                    }
                    0x81 => {
                        let modrm = code[ip];
                        ip += 1;
                        let ext = (modrm >> 3) & 7;
                        let dst = (modrm & 7) | (rex_b << 3);
                        let imm =
                            i32::from_le_bytes(code[ip..ip + 4].try_into().unwrap()) as i64 as u64;
                        ip += 4;
                        assert_eq!(ext, 5); // sub
                        let a = self.get_reg(dst, rex_w);
                        self.set_reg(dst, rex_w, a.wrapping_sub(imm));
                        self.update_flags_sub(rex_w, a, imm);
                    }
                    0x83 => {
                        let modrm = code[ip];
                        ip += 1;
                        let ext = (modrm >> 3) & 7;
                        let dst = (modrm & 7) | (rex_b << 3);
                        let imm = code[ip] as i8 as i64 as u64;
                        ip += 1;
                        let a = self.get_reg(dst, rex_w);
                        match ext {
                            5 => {
                                self.set_reg(dst, rex_w, a.wrapping_sub(imm));
                                self.update_flags_sub(rex_w, a, imm);
                            }
                            7 => self.update_flags_sub(rex_w, a, imm),
                            _ => panic!("unsupported 0x83 ext {ext}"),
                        }
                    }
                    0xF7 => {
                        let modrm = code[ip];
                        ip += 1;
                        let ext = (modrm >> 3) & 7;
                        let rm = (modrm & 7) | (rex_b << 3);
                        match ext {
                            3 => {
                                let v = self.get_reg(rm, rex_w);
                                self.set_reg(rm, rex_w, v.wrapping_neg());
                            }
                            6 => {
                                if rex_w {
                                    let num =
                                        ((self.regs[2] as u128) << 64) | (self.regs[0] as u128);
                                    let den = self.regs[rm as usize] as u128;
                                    self.regs[0] = (num / den) as u64;
                                    self.regs[2] = (num % den) as u64;
                                } else {
                                    let num = ((self.regs[2] as u32 as u64) << 32)
                                        | (self.regs[0] as u32 as u64);
                                    let den = self.regs[rm as usize] as u32 as u64;
                                    self.regs[0] = (num / den) as u32 as u64;
                                    self.regs[2] = (num % den) as u32 as u64;
                                }
                            }
                            7 => {
                                if rex_w {
                                    let num = ((self.regs[2] as i128) << 64)
                                        | (self.regs[0] as u128 as i128);
                                    let den = self.regs[rm as usize] as i64 as i128;
                                    self.regs[0] = (num / den) as i64 as u64;
                                    self.regs[2] = (num % den) as i64 as u64;
                                } else {
                                    let num = ((self.regs[2] as i32 as i64) << 32)
                                        | (self.regs[0] as u32 as u64 as i64);
                                    let den = self.regs[rm as usize] as i32 as i64;
                                    self.regs[0] = (num / den) as i32 as u32 as u64;
                                    self.regs[2] = (num % den) as i32 as u32 as u64;
                                }
                            }
                            _ => panic!("unsupported 0xF7 ext {ext}"),
                        }
                    }
                    0x99 => {
                        if rex_w {
                            self.regs[2] = if (self.regs[0] as i64) < 0 {
                                u64::MAX
                            } else {
                                0
                            };
                        } else {
                            self.regs[2] = if (self.regs[0] as i32) < 0 {
                                u32::MAX as u64
                            } else {
                                0
                            };
                        }
                    }
                    0xC1 | 0xD3 => {
                        let modrm = code[ip];
                        ip += 1;
                        let ext = (modrm >> 3) & 7;
                        let dst = (modrm & 7) | (rex_b << 3);
                        let sh = if op == 0xC1 {
                            let b = code[ip];
                            ip += 1;
                            b as u32
                        } else {
                            self.regs[1] as u32
                        };
                        let sh_m = if rex_w { sh & 63 } else { sh & 31 };
                        let a = self.get_reg(dst, rex_w);
                        let r = match (rex_w, ext) {
                            (true, 4) => a.wrapping_shl(sh_m),
                            (true, 5) => a.wrapping_shr(sh_m),
                            (true, 7) => ((a as i64).wrapping_shr(sh_m)) as u64,
                            (false, 4) => (a as u32).wrapping_shl(sh_m) as u64,
                            (false, 5) => (a as u32).wrapping_shr(sh_m) as u64,
                            (false, 7) => ((a as i32).wrapping_shr(sh_m)) as u32 as u64,
                            _ => panic!("unsupported shift ext {ext}"),
                        };
                        self.set_reg(dst, rex_w, r);
                    }
                    0xEB => {
                        let disp = code[ip] as i8 as isize;
                        ip = ((ip + 1) as isize + disp) as usize;
                    }
                    0xE9 => {
                        let disp =
                            i32::from_le_bytes(code[ip..ip + 4].try_into().unwrap()) as isize;
                        ip = ((ip + 4) as isize + disp) as usize;
                    }
                    0x70..=0x7F => {
                        let disp = code[ip] as i8 as isize;
                        ip += 1;
                        if self.cond_holds(op & 0x0F) {
                            ip = (ip as isize + disp) as usize;
                        }
                    }
                    0x0F => {
                        let op2 = code[ip];
                        ip += 1;
                        match op2 {
                            0xAE => {
                                let m = code[ip];
                                ip += 1;
                                assert_eq!(m, 0xE8, "expected LFENCE");
                            }
                            0x80..=0x8F => {
                                let disp = i32::from_le_bytes(code[ip..ip + 4].try_into().unwrap())
                                    as isize;
                                ip += 4;
                                if self.cond_holds(op2 & 0x0F) {
                                    ip = (ip as isize + disp) as usize;
                                }
                            }
                            0xAF => {
                                let modrm = code[ip];
                                ip += 1;
                                let dst = ((modrm >> 3) & 7) | (rex_r << 3);
                                let src = (modrm & 7) | (rex_b << 3);
                                let a = self.get_reg(dst, rex_w);
                                let b = self.get_reg(src, rex_w);
                                self.set_reg(dst, rex_w, a.wrapping_mul(b));
                            }
                            0xB6 | 0xB7 | 0xBE | 0xBF => {
                                let peek = code[ip];
                                let is_mem = (peek >> 6) != 3;
                                let (dst, raw) = if is_mem {
                                    let (reg_lo, addr) = self.decode_mem(code, &mut ip, rex_b);
                                    let dst = reg_lo | (rex_r << 3);
                                    let sz = if matches!(op2, 0xB6 | 0xBE) { 1 } else { 2 };
                                    (dst, self.read_mem(addr, sz))
                                } else {
                                    ip += 1;
                                    let dst = ((peek >> 3) & 7) | (rex_r << 3);
                                    let src = (peek & 7) | (rex_b << 3);
                                    (dst, self.regs[src as usize])
                                };
                                let v = match op2 {
                                    0xB6 => (raw as u8) as u64,
                                    0xB7 => (raw as u16) as u64,
                                    0xBE => (raw as i8) as i64 as u64,
                                    0xBF => (raw as i16) as i64 as u64,
                                    _ => unreachable!(),
                                };
                                self.set_reg(dst, rex_w, v);
                            }
                            0xC8..=0xCF => {
                                let dst = (op2 - 0xC8) | (rex_b << 3);
                                let v = if rex_w {
                                    self.regs[dst as usize].swap_bytes()
                                } else {
                                    (self.regs[dst as usize] as u32).swap_bytes() as u64
                                };
                                self.set_reg(dst, rex_w, v);
                            }
                            _ => panic!("unsupported 0F {op2:#04x}"),
                        }
                    }
                    _ => panic!("unsupported opcode {op:#04x} at ip {}", ip - 1),
                }
            }
            panic!("simulation exceeded step limit");
        }
    }

    fn assert_equiv(insns: &[BpfInsn], cfg: &JitConfig, ctx_bytes: &mut [u8]) {
        let verified = verify_prog(insns);
        let backend = X86_64JitBackend::new();
        let plan = compile_or_select(&verified, &backend, cfg).expect("compile should succeed");
        let DispatchPlan::Jit(image) = plan else {
            panic!("expected Jit plan");
        };
        assert_eq!(image.seal_state(), WxSealState::SealedRx);
        assert!(image.permissions().is_wx_safe());

        // Reference interpreter execution.
        let mut ctx_interp = ctx_bytes.to_vec();
        let mut arena = vec![0u8; 64];
        let mut env = ExecContext::new(&mut ctx_interp, &mut arena);
        env.stack_size = cfg.stack_size;
        env.may_goto_budget = cfg.max_may_goto_depth;
        env.timed_may_goto_budget = cfg.max_may_goto_depth;
        let expected = match execute(verified.insns(), &mut env, &mut NoopDispatcher)
            .expect("interpreter should succeed")
        {
            ExecResult::Returned(v) => v,
            ExecResult::Threw(v) => v,
        };

        // Decode and simulate actual emitted x86_64 bytes.
        let mut sim = X86Sim::new(0, cfg.stack_size);
        for (i, b) in ctx_bytes.iter().enumerate() {
            sim.mem[i] = *b;
        }
        let actual = sim.run(image.code_if_sealed().expect("image must be sealed"));
        assert_eq!(
            actual, expected,
            "JIT vs interpreter mismatch (policy={:?}): jit={actual:#x} interp={expected:#x}",
            cfg.policy
        );
    }

    #[test]
    fn policy_gating_and_wx_seal_invariants() {
        let prog = verify_prog(&[
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 42),
            BpfInsn::exit(),
        ]);
        let x86 = X86_64JitBackend::new();

        // Off fails closed.
        assert_eq!(
            compile_or_select(&prog, &x86, &JitConfig::off()),
            Err(JitError::PolicyDisabled)
        );
        // InterpreterOnly never compiles native code.
        assert_eq!(
            compile_or_select(&prog, &x86, &JitConfig::interpreter_only()),
            Ok(DispatchPlan::Interpreter)
        );
        // Strict emits ENDBR64 + blinding + LFENCE metadata and requires VTL1 sign-off.
        let strict_cfg = JitConfig::strict(0x1234_5678_9ABC_DEF0);
        let DispatchPlan::Jit(mut strict_img) =
            compile_or_select(&prog, &x86, &strict_cfg).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert_eq!(strict_img.seal_state(), WxSealState::SealedRx);
        assert!(strict_img.code_bytes().starts_with(&ENDBR64_BYTES));
        assert!(strict_img.metadata().has_endbr64);
        assert!(strict_img.metadata().constant_blinding);
        assert!(strict_img.metadata().spectre_lfence);
        assert!(strict_img.metadata().vtl1_signoff_required);
        assert!(!strict_img.is_ready_for_exec());
        strict_img.record_vtl1_signoff().unwrap();
        assert!(strict_img.is_ready_for_exec());

        // SealedRx cannot revert to Writable; Rejected is terminal.
        assert!(
            WxSealState::SealedRx
                .transition(WxSealState::Writable)
                .is_err()
        );
        strict_img.reject().unwrap();
        assert_eq!(strict_img.seal_state(), WxSealState::Rejected);
        assert!(!strict_img.is_ready_for_exec());
        assert!(strict_img.code_if_sealed().is_none());
        assert!(strict_img.reject().is_err());

        // Fast omits ENDBR64, blinding, and LFENCE but remains strictly W^X sealed.
        let DispatchPlan::Jit(fast_img) =
            compile_or_select(&prog, &x86, &JitConfig::fast()).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert!(!fast_img.code_bytes().starts_with(&ENDBR64_BYTES));
        assert!(!fast_img.metadata().constant_blinding);
        assert!(!fast_img.metadata().spectre_lfence);
        assert_eq!(fast_img.seal_state(), WxSealState::SealedRx);
        assert!(fast_img.is_ready_for_exec());
    }

    #[test]
    fn constant_blinding_hides_raw_immediate_in_strict_mode() {
        let sentinel: u32 = 0xCAFE_BABE;
        let prog = verify_prog(&[
            BpfInsn::new(
                BPF_ALU64 | BPF_MOV | BPF_K,
                BPF_REG_0,
                0,
                0,
                sentinel as i32,
            ),
            BpfInsn::exit(),
        ]);
        let x86 = X86_64JitBackend::new();

        let DispatchPlan::Jit(strict_img) =
            compile_or_select(&prog, &x86, &JitConfig::strict(0x55AA_1234_9988_7766)).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert!(!find_subslice(
            strict_img.code_bytes(),
            &sentinel.to_le_bytes()
        ));

        let DispatchPlan::Jit(fast_img) =
            compile_or_select(&prog, &x86, &JitConfig::fast()).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert!(find_subslice(
            fast_img.code_bytes(),
            &sentinel.to_le_bytes()
        ));
    }

    #[test]
    fn spectre_lfence_present_in_strict_mode_only() {
        let prog = verify_prog(&[
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 1, 1),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 2),
            BpfInsn::exit(),
        ]);
        let x86 = X86_64JitBackend::new();

        let DispatchPlan::Jit(strict_img) =
            compile_or_select(&prog, &x86, &JitConfig::strict(0x42)).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert!(find_subslice(strict_img.code_bytes(), &LFENCE_BYTES));

        let DispatchPlan::Jit(fast_img) =
            compile_or_select(&prog, &x86, &JitConfig::fast()).unwrap()
        else {
            panic!("expected Jit plan");
        };
        assert!(!find_subslice(fast_img.code_bytes(), &LFENCE_BYTES));
    }

    #[test]
    fn jitterbug_equiv_alu64_and_alu32_strict_and_fast() {
        let [lo, hi] = BpfInsn::ld_imm64(BPF_REG_2, 0x0102_0304_0506_0708);
        let prog = [
            lo,
            hi,
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 100),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 23),
            BpfInsn::new(BPF_ALU64 | BPF_SUB | BPF_K, BPF_REG_0, 0, 0, 10),
            BpfInsn::new(BPF_ALU64 | BPF_MUL | BPF_K, BPF_REG_0, 0, 0, 7),
            BpfInsn::new(BPF_ALU64 | BPF_OR | BPF_K, BPF_REG_0, 0, 0, 0x0F),
            BpfInsn::new(BPF_ALU64 | BPF_AND | BPF_K, BPF_REG_0, 0, 0, 0x3FF),
            BpfInsn::new(BPF_ALU64 | BPF_XOR | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_LSH | BPF_K, BPF_REG_0, 0, 0, 3),
            BpfInsn::new(BPF_ALU64 | BPF_RSH | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::new(BPF_ALU64 | BPF_ARSH | BPF_K, BPF_REG_0, 0, 0, 2),
            BpfInsn::new(BPF_ALU64 | BPF_NEG, BPF_REG_0, 0, 0, 0),
            // ALU32 zero-extension check
            BpfInsn::new(BPF_ALU | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 0x1234),
            BpfInsn::new(BPF_ALU | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 5),
            BpfInsn::new(BPF_ALU | BPF_LSH | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
            BpfInsn::new(BPF_ALU | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 3),
            BpfInsn::new(BPF_ALU | BPF_RSH | BPF_X, BPF_REG_4, BPF_REG_4, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_XOR | BPF_X, BPF_REG_0, BPF_REG_4, 0, 0),
            BpfInsn::exit(),
        ];
        for cfg in [JitConfig::strict(0xBEEF_1337), JitConfig::fast()] {
            assert_equiv(&prog, &cfg, &mut [0u8; 64]);
        }
    }

    #[test]
    fn jitterbug_equiv_div_mod_signed_and_edge_cases() {
        let [min_lo, min_hi] = BpfInsn::ld_imm64(BPF_REG_2, i64::MIN as u64);
        let prog = [
            min_lo,
            min_hi,
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 0),
            // Unsigned div/mod by zero
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 77),
            BpfInsn::new(BPF_ALU64 | BPF_MOD | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_K, BPF_REG_0, 0, 0, 7),
            BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
            // Signed MIN / -1 and MIN % -1
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_K, BPF_REG_0, 0, 1, -1),
            BpfInsn::new(BPF_ALU64 | BPF_MOD | BPF_K, BPF_REG_2, 0, 1, -1),
            BpfInsn::new(BPF_ALU64 | BPF_OR | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            // Signed non-trivial div and mod (10 / -3, 10 % -3)
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 10),
            BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_K, BPF_REG_3, 0, 1, -3),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 10),
            BpfInsn::new(BPF_ALU64 | BPF_MOD | BPF_K, BPF_REG_4, 0, 1, -3),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_3, BPF_REG_4, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_XOR | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
            BpfInsn::exit(),
        ];
        for cfg in [JitConfig::strict(0x0123_4567), JitConfig::fast()] {
            assert_equiv(&prog, &cfg, &mut [0u8; 64]);
        }
    }

    #[test]
    fn jitterbug_equiv_movsx_bswap_and_memory() {
        let mut ctx = [0u8; 64];
        ctx[0] = 0x80; // -128 i8
        ctx[2..4].copy_from_slice(&0xFF80u16.to_le_bytes()); // -128 i16
        ctx[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let prog = [
            // ST/STX/LDX/MEMSX against stack and ctx
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_FP, 0, -8, -42),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_2, BPF_REG_FP, -8, 0),
            BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, BPF_REG_FP, BPF_REG_2, -16, 0),
            BpfInsn::new(BPF_LDX | BPF_MEMSX | BPF_B, BPF_REG_3, BPF_REG_1, 0, 0),
            BpfInsn::new(BPF_LDX | BPF_MEMSX | BPF_H, BPF_REG_4, BPF_REG_1, 2, 0),
            BpfInsn::new(BPF_LDX | BPF_MEMSX | BPF_W, BPF_REG_0, BPF_REG_1, 4, 0),
            // MOVSX 8/16/32
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_0, BPF_REG_3, 8, 0),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_0, BPF_REG_4, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_2, 16, 0),
            BpfInsn::new(BPF_ALU64 | BPF_XOR | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_0, 32, 0),
            // BSWAP / END 16/32/64
            BpfInsn::new(BPF_ALU64 | BPF_END | BPF_TO_LE, BPF_REG_3, 0, 0, 64),
            BpfInsn::new(BPF_ALU | BPF_END | BPF_TO_BE, BPF_REG_3, 0, 0, 32),
            BpfInsn::new(BPF_ALU | BPF_END | BPF_TO_BE, BPF_REG_3, 0, 0, 16),
            BpfInsn::new(BPF_ALU | BPF_END | BPF_TO_LE, BPF_REG_3, 0, 0, 16),
            BpfInsn::new(BPF_ALU64 | BPF_XOR | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
            BpfInsn::exit(),
        ];
        for cfg in [JitConfig::strict(0xABCD_EF01), JitConfig::fast()] {
            assert_equiv(&prog, &cfg, &mut ctx);
        }
    }

    #[test]
    fn jitterbug_equiv_branches_and_may_goto_loop() {
        let prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 5),
            // Loop using may_goto
            BpfInsn::may_goto(3),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_SUB | BPF_K, BPF_REG_2, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JGT | BPF_K, BPF_REG_2, 0, -4, 0),
            // Exercise remaining branch conditions
            BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 999),
            BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, 1, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 888),
            BpfInsn::new(BPF_JMP | BPF_JSET | BPF_K, BPF_REG_0, 0, 1, 1),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 777),
            BpfInsn::new(BPF_JMP32 | BPF_JGE | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 666),
            BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, BPF_REG_0, 0, 1, 16),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 555),
            BpfInsn::new(BPF_JMP | BPF_JLE | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 444),
            BpfInsn::new(BPF_JMP | BPF_JSGT | BPF_K, BPF_REG_0, 0, 1, -1),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 333),
            BpfInsn::new(BPF_JMP | BPF_JSGE | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 222),
            BpfInsn::new(BPF_JMP | BPF_JSLT | BPF_K, BPF_REG_0, 0, 1, 16),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 111),
            BpfInsn::new(BPF_JMP | BPF_JSLE | BPF_K, BPF_REG_0, 0, 1, 15),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1000),
            BpfInsn::exit(),
        ];
        for cfg in [JitConfig::strict(0x7777_8888), JitConfig::fast()] {
            assert_equiv(&prog, &cfg, &mut [0u8; 64]);
        }
    }

    #[test]
    fn multi_arch_scaffolds_fail_cleanly() {
        let prog = verify_prog(&[
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::exit(),
        ]);

        assert_eq!(
            compile_for_arch(&prog, JitArch::Aarch64, &JitConfig::strict(1)),
            Err(JitError::UnsupportedArch(JitArch::Aarch64))
        );
        assert_eq!(
            compile_for_arch(&prog, JitArch::Riscv64, &JitConfig::strict(1)),
            Err(JitError::UnsupportedArch(JitArch::Riscv64))
        );
        assert_eq!(
            compile_for_arch(&prog, JitArch::Aarch64, &JitConfig::off()),
            Err(JitError::PolicyDisabled)
        );
        assert_eq!(
            compile_for_arch(&prog, JitArch::Riscv64, &JitConfig::interpreter_only()),
            Ok(DispatchPlan::Interpreter)
        );
        assert_eq!(aarch64::emit_bti_ret_stub().len(), 8);
        assert_eq!(riscv64::emit_lpad_ret_stub().len(), 8);
    }

    #[test]
    fn seal_rejects_unresolved_reloc_and_empty_code() {
        let meta = JitMetadata {
            arch: JitArch::X86_64,
            policy: BpfJitPolicy::Strict,
            insn_count: 1,
            stack_size: 0,
            has_endbr64: true,
            constant_blinding: true,
            spectre_lfence: true,
            blind_seed: 1,
            max_may_goto_depth: 8,
            reloc_count: 0,
            code_len: 0,
            vtl1_signoff_required: true,
        };
        let mut empty = JitImage::new(Vec::new(), Vec::new(), Vec::new(), meta);
        assert_eq!(empty.seal_rx(1024), Err(JitError::EmptyCode));

        let unresolved = Relocation {
            offset: 1,
            kind: RelocKind::BranchRel32,
            target_pc: 0,
            symbol_id: 0,
            addend: 0,
            resolved: false,
        };
        let mut img = JitImage::new(vec![0xE9, 0, 0, 0, 0], vec![unresolved], vec![0], meta);
        assert_eq!(
            img.seal_rx(1024),
            Err(JitError::UnresolvedRelocation { index: 0 })
        );
    }
}
