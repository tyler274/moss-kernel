//! AMD64 / x86_64 (Zen 5) backend for `libkernel-bpf-jit`.
//!
//! Emits System V AMD64 ABI compliant machine code (`rdi` = context pointer):
//!
//! | BPF reg | x86_64 reg | Notes |
//! | --- | --- | --- |
//! | `R0` | `rax` | Return value |
//! | `R1` | `rdi` | First argument (context pointer) |
//! | `R2` | `rsi` | Second argument |
//! | `R3` | `rdx` | Third argument |
//! | `R4` | `rcx` | Fourth argument |
//! | `R5` | `r8` | Fifth argument |
//! | `R6` | `rbx` | Callee-saved |
//! | `R7` | `r13` | Callee-saved |
//! | `R8` | `r14` | Callee-saved |
//! | `R9` | `r15` | Callee-saved |
//! | `R10` | `rbp` | Read-only frame pointer (callee-saved) |
//! | scratch | `r10`, `r11` | Blinding masks, immediates, div/shift temps |
//! | loop cnt | `r12` | Callee-saved `may_goto` / `timed_may_goto` budget |
//!
//! In [`BpfJitPolicy::Strict`] mode:
//! - Prologue starts with CET `ENDBR64` (`F3 0F 1E FA`).
//! - Immediate operands are XOR-blinded using caller-supplied `cfg.blind_seed`.
//! - Spectre v1 `LFENCE` (`0F AE E8`) barriers are emitted after conditional
//!   branches and before non-FP memory loads.

use alloc::vec;
use alloc::vec::Vec;

use libkernel_bpf::isa::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_ATOMIC, BPF_ATOMIC_ADD, BPF_ATOMIC_AND,
    BPF_ATOMIC_CMPXCHG, BPF_ATOMIC_FETCH, BPF_ATOMIC_OR, BPF_ATOMIC_XCHG, BPF_ATOMIC_XOR, BPF_B,
    BPF_CALL, BPF_CALL_HELPER, BPF_DIV, BPF_DW, BPF_END, BPF_EXIT, BPF_H, BPF_JA, BPF_JCOND,
    BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET, BPF_JSGE,
    BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_K, BPF_LD, BPF_LDX, BPF_LSH, BPF_MEM, BPF_MEMSX, BPF_MOD,
    BPF_MOV, BPF_MUL, BPF_NEG, BPF_OR, BPF_PSEUDO_CALL, BPF_PSEUDO_KFUNC_CALL, BPF_RSH, BPF_ST,
    BPF_STX, BPF_SUB, BPF_TO_BE, BPF_W, BPF_X, BPF_XOR, BpfInsn, compute_jump_target,
    validate_program_encoding,
};

use crate::backend::{
    JitBackend, RelocKind, Relocation, blind_imm32_xor, blind_imm64_xor, derive_blind_u32,
    derive_blind_u64, validate_branch_disp_i32, validate_reloc_target_pc,
};
use crate::policy::{
    BpfJitPolicy, DEFAULT_MAX_JIT_STACK_SIZE, JitArch, JitConfig, JitError, JitImage, JitMetadata,
};

/// Intel/AMD CET Indirect Branch Tracking landing pad (`ENDBR64`).
pub const ENDBR64_BYTES: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xFA];

/// Serializing speculation barrier (`LFENCE`).
pub const LFENCE_BYTES: [u8; 3] = [0x0F, 0xAE, 0xE8];

// Physical x86_64 register encodings.
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R8: u8 = 8;
const R10: u8 = 10; // scratch 2 (blind mask / dividend copy)
const R11: u8 = 11; // scratch 1 (blinded immediate / divisor copy)
const R12: u8 = 12; // callee-saved may_goto loop counter
const R13: u8 = 13;
const R14: u8 = 14;
const R15: u8 = 15;

// Conditional jump encodings (`0x0F 0x80 | cc`).
const CC_B: u8 = 0x2; // unsigned <
const CC_AE: u8 = 0x3; // unsigned >=
const CC_E: u8 = 0x4; // ==
const CC_NE: u8 = 0x5; // !=
const CC_BE: u8 = 0x6; // unsigned <=
const CC_A: u8 = 0x7; // unsigned >
const CC_L: u8 = 0xC; // signed <
const CC_GE: u8 = 0xD; // signed >=
const CC_LE: u8 = 0xE; // signed <=
const CC_G: u8 = 0xF; // signed >

/// Map a BPF register index (`0..=10`) to its System V AMD64 physical register.
#[inline]
const fn bpf_reg(reg: u8) -> u8 {
    match reg {
        0 => RAX,
        1 => RDI,
        2 => RSI,
        3 => RDX,
        4 => RCX,
        5 => R8,
        6 => RBX,
        7 => R13,
        8 => R14,
        9 => R15,
        10 => RBP,
        _ => R11,
    }
}

/// Align `size` up to a 16-byte boundary.
#[inline]
const fn align_up_16(size: usize) -> usize {
    (size + 15) & !15
}

/// Primary AMD64 / x86_64 (Zen 5) JIT backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct X86_64JitBackend;

impl X86_64JitBackend {
    /// Create a new x86_64 backend instance.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl JitBackend for X86_64JitBackend {
    #[inline]
    fn arch(&self) -> JitArch {
        JitArch::X86_64
    }

    fn compile_insns(&self, insns: &[BpfInsn], cfg: &JitConfig) -> Result<JitImage, JitError> {
        if !cfg.policy.allows_jit() {
            return Err(JitError::PolicyDisabled);
        }
        if cfg.stack_size > DEFAULT_MAX_JIT_STACK_SIZE {
            return Err(JitError::InvalidStackSize {
                stack_size: cfg.stack_size,
            });
        }
        validate_program_encoding(insns).map_err(JitError::InvalidInstruction)?;

        let strict = cfg.policy.requires_hardening();
        let mut em = Emitter {
            code: Vec::with_capacity(insns.len().saturating_mul(16).saturating_add(64)),
            relocs: Vec::new(),
            strict,
            blind_seed: cfg.blind_seed,
            max_may_goto_depth: cfg.max_may_goto_depth,
            stack_size: cfg.stack_size,
            epilogue_fixups: Vec::new(),
        };

        em.emit_prologue();

        let mut insn_offsets = vec![0usize; insns.len()];
        let mut pc = 0usize;
        while pc < insns.len() {
            insn_offsets[pc] = em.code.len();
            let insn = insns[pc];
            let stride = em.emit_insn(insns, pc, insn)?;
            if stride == 2 && pc + 1 < insns.len() {
                insn_offsets[pc + 1] = em.code.len();
            }
            pc += stride;
        }

        let epilogue_off = em.code.len();
        em.emit_epilogue();

        // Resolve epilogue jumps emitted by `BPF_EXIT`.
        for patch_off in core::mem::take(&mut em.epilogue_fixups) {
            let from_end = patch_off + 4;
            let disp = validate_branch_disp_i32(0, insns.len(), from_end, epilogue_off)?;
            em.patch_i32(patch_off, disp);
        }

        // Resolve all intra-program branch / subprogram call relocations.
        for i in 0..em.relocs.len() {
            let reloc = em.relocs[i];
            if !reloc.requires_seal_resolution() {
                continue;
            }
            validate_reloc_target_pc(reloc.target_pc, insns.len())?;
            let target_off = insn_offsets[reloc.target_pc];
            let from_end = reloc.offset + 4;
            let disp =
                validate_branch_disp_i32(reloc.target_pc, reloc.target_pc, from_end, target_off)?;
            em.patch_i32(reloc.offset, disp);
            em.relocs[i].resolved = true;
        }

        let code_len = em.code.len();
        let reloc_count = em.relocs.len();
        let meta = JitMetadata {
            arch: JitArch::X86_64,
            policy: cfg.policy,
            insn_count: insns.len(),
            stack_size: cfg.stack_size,
            has_endbr64: strict,
            constant_blinding: strict,
            spectre_lfence: strict,
            blind_seed: if strict { cfg.blind_seed } else { 0 },
            max_may_goto_depth: cfg.max_may_goto_depth,
            reloc_count,
            code_len,
            vtl1_signoff_required: cfg.vtl1_signoff_required && cfg.policy == BpfJitPolicy::Strict,
        };

        let mut image = JitImage::new(em.code, em.relocs, insn_offsets, meta);
        image.seal_rx(cfg.max_jit_bytes)?;
        Ok(image)
    }
}

struct Emitter {
    code: Vec<u8>,
    relocs: Vec<Relocation>,
    strict: bool,
    blind_seed: u64,
    max_may_goto_depth: u32,
    stack_size: usize,
    epilogue_fixups: Vec<usize>,
}

impl Emitter {
    #[inline]
    fn emit_u8(&mut self, b: u8) {
        self.code.push(b);
    }

    #[inline]
    fn emit_bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    #[inline]
    fn emit_i32(&mut self, v: i32) {
        self.emit_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn emit_u32(&mut self, v: u32) {
        self.emit_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn emit_u64(&mut self, v: u64) {
        self.emit_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn patch_i32(&mut self, off: usize, v: i32) {
        self.code[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[inline]
    fn emit_rex(&mut self, w: bool, reg: u8, rm: u8, force: bool) {
        let mut rex = 0x40u8;
        if w {
            rex |= 0x08;
        }
        if reg >= 8 {
            rex |= 0x04;
        }
        if rm >= 8 {
            rex |= 0x01;
        }
        if rex != 0x40 || force {
            self.emit_u8(rex);
        }
    }

    #[inline]
    fn emit_modrm_reg(&mut self, reg: u8, rm: u8) {
        self.emit_u8(0xC0 | ((reg & 7) << 3) | (rm & 7));
    }

    fn emit_modrm_mem(&mut self, reg: u8, base: u8, disp: i32) {
        let base_lo = base & 7;
        let reg_lo = (reg & 7) << 3;
        if disp == 0 && base_lo != 5 {
            self.emit_u8(reg_lo | base_lo);
            if base_lo == 4 {
                self.emit_u8(0x24);
            }
        } else if (i8::MIN as i32..=i8::MAX as i32).contains(&disp) {
            self.emit_u8(0x40 | reg_lo | base_lo);
            if base_lo == 4 {
                self.emit_u8(0x24);
            }
            self.emit_u8(disp as i8 as u8);
        } else {
            self.emit_u8(0x80 | reg_lo | base_lo);
            if base_lo == 4 {
                self.emit_u8(0x24);
            }
            self.emit_i32(disp);
        }
    }

    #[inline]
    fn emit_lfence(&mut self) {
        if self.strict {
            self.emit_bytes(&LFENCE_BYTES);
        }
    }

    #[inline]
    fn emit_push(&mut self, reg: u8) {
        if reg >= 8 {
            self.emit_u8(0x41);
        }
        self.emit_u8(0x50 + (reg & 7));
    }

    #[inline]
    fn emit_pop(&mut self, reg: u8) {
        if reg >= 8 {
            self.emit_u8(0x41);
        }
        self.emit_u8(0x58 + (reg & 7));
    }

    #[inline]
    fn emit_mov_rr(&mut self, is_64: bool, dst: u8, src: u8) {
        if dst == src && is_64 {
            return;
        }
        self.emit_rex(is_64, src, dst, false);
        self.emit_u8(0x89);
        self.emit_modrm_reg(src, dst);
    }

    #[inline]
    fn emit_mov_ri32_raw(&mut self, dst: u8, imm: u32) {
        if dst >= 8 {
            self.emit_u8(0x41);
        }
        self.emit_u8(0xB8 + (dst & 7));
        self.emit_u32(imm);
    }

    #[inline]
    fn emit_mov_ri64_raw(&mut self, dst: u8, imm: u64) {
        let rex = 0x48 | if dst >= 8 { 0x01 } else { 0x00 };
        self.emit_u8(rex);
        self.emit_u8(0xB8 + (dst & 7));
        self.emit_u64(imm);
    }

    /// Load a 32-bit immediate into `dst`, applying XOR constant blinding in `Strict` mode.
    fn emit_load_imm32(&mut self, pc: usize, dst: u8, imm: u32) {
        if self.strict {
            let blind = derive_blind_u32(self.blind_seed, pc, imm);
            let (blinded, mask) = blind_imm32_xor(imm, blind);
            // Put `mask` in R10 and `blinded` in `dst` (clobbers R10 only).
            debug_assert_ne!(dst, R10);
            self.emit_mov_ri32_raw(dst, blinded);
            self.emit_mov_ri32_raw(R10, mask);
            self.emit_rex(false, R10, dst, false);
            self.emit_u8(0x31); // xor dst32, r10d
            self.emit_modrm_reg(R10, dst);
        } else {
            self.emit_mov_ri32_raw(dst, imm);
        }
    }

    /// Load a 64-bit immediate into `dst`, applying XOR constant blinding in `Strict` mode.
    fn emit_load_imm64(&mut self, pc: usize, dst: u8, imm: u64) {
        if self.strict {
            let blind = derive_blind_u64(self.blind_seed, pc, imm);
            let (blinded, mask) = blind_imm64_xor(imm, blind);
            debug_assert_ne!(dst, R10);
            self.emit_mov_ri64_raw(dst, blinded);
            self.emit_mov_ri64_raw(R10, mask);
            self.emit_rex(true, R10, dst, false);
            self.emit_u8(0x31); // xor dst64, r10
            self.emit_modrm_reg(R10, dst);
        } else {
            self.emit_mov_ri64_raw(dst, imm);
        }
    }

    #[inline]
    fn emit_xor_zero(&mut self, dst: u8) {
        self.emit_rex(false, dst, dst, false);
        self.emit_u8(0x31);
        self.emit_modrm_reg(dst, dst);
    }

    #[inline]
    fn emit_alu_rr(&mut self, is_64: bool, opcode: u8, dst: u8, src: u8) {
        self.emit_rex(is_64, src, dst, false);
        self.emit_u8(opcode);
        self.emit_modrm_reg(src, dst);
    }

    #[inline]
    fn emit_imul_rr(&mut self, is_64: bool, dst: u8, src: u8) {
        self.emit_rex(is_64, dst, src, false);
        self.emit_bytes(&[0x0F, 0xAF]);
        self.emit_modrm_reg(dst, src);
    }

    #[inline]
    fn emit_neg(&mut self, is_64: bool, dst: u8) {
        self.emit_rex(is_64, 0, dst, false);
        self.emit_u8(0xF7);
        self.emit_modrm_reg(3, dst);
    }

    #[inline]
    fn emit_shift_cl(&mut self, is_64: bool, ext: u8, dst: u8) {
        self.emit_rex(is_64, 0, dst, false);
        self.emit_u8(0xD3);
        self.emit_modrm_reg(ext, dst);
    }

    #[inline]
    fn emit_shift_imm(&mut self, is_64: bool, ext: u8, dst: u8, imm: u8) {
        self.emit_rex(is_64, 0, dst, false);
        self.emit_u8(0xC1);
        self.emit_modrm_reg(ext, dst);
        self.emit_u8(imm);
    }

    #[inline]
    fn emit_cmp_rr(&mut self, is_64: bool, lhs: u8, rhs: u8) {
        self.emit_rex(is_64, rhs, lhs, false);
        self.emit_u8(0x39);
        self.emit_modrm_reg(rhs, lhs);
    }

    #[inline]
    fn emit_test_rr(&mut self, is_64: bool, lhs: u8, rhs: u8) {
        self.emit_rex(is_64, rhs, lhs, false);
        self.emit_u8(0x85);
        self.emit_modrm_reg(rhs, lhs);
    }

    #[inline]
    fn emit_cmp_ri8(&mut self, is_64: bool, dst: u8, imm: i8) {
        self.emit_rex(is_64, 0, dst, false);
        self.emit_u8(0x83);
        self.emit_modrm_reg(7, dst);
        self.emit_u8(imm as u8);
    }

    #[inline]
    fn emit_sub_ri32(&mut self, is_64: bool, dst: u8, imm: i32) {
        self.emit_rex(is_64, 0, dst, false);
        self.emit_u8(0x81);
        self.emit_modrm_reg(5, dst);
        self.emit_i32(imm);
    }

    #[inline]
    fn emit_jmp_rel32_placeholder(&mut self) -> usize {
        self.emit_u8(0xE9);
        let off = self.code.len();
        self.emit_i32(0);
        off
    }

    #[inline]
    fn emit_jcc_rel32_placeholder(&mut self, cc: u8) -> usize {
        self.emit_u8(0x0F);
        self.emit_u8(0x80 | cc);
        let off = self.code.len();
        self.emit_i32(0);
        off
    }

    #[inline]
    fn emit_jmp_short_placeholder(&mut self) -> usize {
        self.emit_u8(0xEB);
        let off = self.code.len();
        self.emit_u8(0);
        off
    }

    #[inline]
    fn emit_jcc_short_placeholder(&mut self, cc: u8) -> usize {
        self.emit_u8(0x70 | cc);
        let off = self.code.len();
        self.emit_u8(0);
        off
    }

    #[inline]
    fn patch_short(&mut self, off: usize, target: usize) {
        let disp = (target as isize) - ((off + 1) as isize);
        debug_assert!((i8::MIN as isize..=i8::MAX as isize).contains(&disp));
        self.code[off] = disp as i8 as u8;
    }

    fn emit_prologue(&mut self) {
        if self.strict {
            self.emit_bytes(&ENDBR64_BYTES);
        }
        // System V AMD64 callee-saved registers.
        self.emit_push(RBP);
        self.emit_push(RBX);
        self.emit_push(R12);
        self.emit_push(R13);
        self.emit_push(R14);
        self.emit_push(R15);
        // Set BPF R10 = frame top pointer.
        self.emit_mov_rr(true, RBP, RSP);
        // Allocate 16-byte-aligned private stack frame plus 8 bytes to maintain
        // 16-byte stack alignment at outbound CALL sites (entry RSP % 16 == 8).
        let frame_bytes = align_up_16(self.stack_size).saturating_add(8);
        self.emit_sub_ri32(true, RSP, frame_bytes as i32);
        // Initialize dedicated `may_goto` / `timed_may_goto` loop counter.
        self.emit_load_imm32(usize::MAX, R12, self.max_may_goto_depth);
    }

    fn emit_epilogue(&mut self) {
        // Restore host stack pointer to saved callee-saved area.
        self.emit_mov_rr(true, RSP, RBP);
        self.emit_pop(R15);
        self.emit_pop(R14);
        self.emit_pop(R13);
        self.emit_pop(R12);
        self.emit_pop(RBX);
        self.emit_pop(RBP);
        self.emit_u8(0xC3); // ret
    }

    fn emit_insn(
        &mut self,
        insns: &[BpfInsn],
        pc: usize,
        insn: BpfInsn,
    ) -> Result<usize, JitError> {
        let class = insn.class();
        match class {
            BPF_LD => {
                if insn.is_ld_imm64() {
                    let tail = insns[pc + 1];
                    let imm = (insn.imm as u32 as u64) | ((tail.imm as u32 as u64) << 32);
                    let dst = bpf_reg(insn.dst_reg());
                    self.emit_load_imm64(pc, dst, imm);
                    Ok(2)
                } else {
                    Err(JitError::UnsupportedInsn {
                        pc,
                        code: insn.code,
                    })
                }
            }
            BPF_ALU | BPF_ALU64 => {
                let is_64 = class == BPF_ALU64;
                self.emit_alu(pc, insn, is_64)?;
                Ok(1)
            }
            BPF_LDX => {
                self.emit_ldx(pc, insn)?;
                Ok(1)
            }
            BPF_ST => {
                self.emit_st(pc, insn)?;
                Ok(1)
            }
            BPF_STX => {
                self.emit_stx(pc, insn)?;
                Ok(1)
            }
            BPF_JMP | BPF_JMP32 => {
                let is_64 = class == BPF_JMP;
                self.emit_jmp(insns, pc, insn, is_64)?;
                Ok(1)
            }
            _ => Err(JitError::UnsupportedInsn {
                pc,
                code: insn.code,
            }),
        }
    }

    fn emit_alu(&mut self, pc: usize, insn: BpfInsn, is_64: bool) -> Result<(), JitError> {
        let op = insn.op();
        let src_kind = insn.source();
        let dst = bpf_reg(insn.dst_reg());
        let src_reg = bpf_reg(insn.src_reg());

        if op == BPF_NEG {
            self.emit_neg(is_64, dst);
            return Ok(());
        }

        if op == BPF_END {
            let is_be = src_kind == BPF_TO_BE || is_64;
            match (is_be, insn.imm) {
                (false, 16) => {
                    // movzx dst32, dst16
                    self.emit_rex(false, dst, dst, false);
                    self.emit_bytes(&[0x0F, 0xB7]);
                    self.emit_modrm_reg(dst, dst);
                }
                (false, 32) => {
                    // mov dst32, dst32 (zero-extends upper 32 bits)
                    self.emit_mov_rr(false, dst, dst);
                }
                (false, 64) => {
                    self.emit_u8(0x90); // nop on little-endian x86_64
                }
                (true, 16) => {
                    // bswap dst32; shr dst32, 16
                    self.emit_rex(false, 0, dst, false);
                    self.emit_u8(0x0F);
                    self.emit_u8(0xC8 + (dst & 7));
                    self.emit_shift_imm(false, 5, dst, 16);
                }
                (true, 32) => {
                    self.emit_rex(false, 0, dst, false);
                    self.emit_u8(0x0F);
                    self.emit_u8(0xC8 + (dst & 7));
                }
                (true, 64) => {
                    self.emit_rex(true, 0, dst, false);
                    self.emit_u8(0x0F);
                    self.emit_u8(0xC8 + (dst & 7));
                }
                _ => {
                    return Err(JitError::UnsupportedInsn {
                        pc,
                        code: insn.code,
                    });
                }
            }
            return Ok(());
        }

        // Load immediate operand into R11 (blinded in `Strict` mode).
        let rhs = if src_kind == BPF_K {
            if is_64 {
                self.emit_load_imm64(pc, R11, (insn.imm as i64) as u64);
            } else {
                self.emit_load_imm32(pc, R11, insn.imm as u32);
            }
            R11
        } else {
            src_reg
        };

        match op {
            BPF_MOV => {
                if src_kind == BPF_X && insn.off != 0 {
                    match insn.off {
                        8 => {
                            // Force REX if rhs >= 4 so sil/dil/bpl/spl are not decoded as ah..bh.
                            self.emit_rex(is_64, dst, rhs, rhs >= 4);
                            self.emit_bytes(&[0x0F, 0xBE]);
                            self.emit_modrm_reg(dst, rhs);
                        }
                        16 => {
                            self.emit_rex(is_64, dst, rhs, false);
                            self.emit_bytes(&[0x0F, 0xBF]);
                            self.emit_modrm_reg(dst, rhs);
                        }
                        32 if is_64 => {
                            self.emit_rex(true, dst, rhs, false);
                            self.emit_u8(0x63); // movsxd dst64, rhs32
                            self.emit_modrm_reg(dst, rhs);
                        }
                        _ => {
                            return Err(JitError::UnsupportedInsn {
                                pc,
                                code: insn.code,
                            });
                        }
                    }
                } else if src_kind == BPF_K {
                    self.emit_mov_rr(is_64, dst, R11);
                } else {
                    self.emit_mov_rr(is_64, dst, rhs);
                }
            }
            BPF_ADD => self.emit_alu_rr(is_64, 0x01, dst, rhs),
            BPF_OR => self.emit_alu_rr(is_64, 0x09, dst, rhs),
            BPF_AND => self.emit_alu_rr(is_64, 0x21, dst, rhs),
            BPF_SUB => self.emit_alu_rr(is_64, 0x29, dst, rhs),
            BPF_XOR => self.emit_alu_rr(is_64, 0x31, dst, rhs),
            BPF_MUL => self.emit_imul_rr(is_64, dst, rhs),
            BPF_LSH | BPF_RSH | BPF_ARSH => {
                let ext = match op {
                    BPF_LSH => 4,
                    BPF_RSH => 5,
                    _ => 7,
                };
                if src_kind == BPF_K && !self.strict {
                    let mask = if is_64 { 63 } else { 31 };
                    self.emit_shift_imm(is_64, ext, dst, (insn.imm as u8) & mask);
                } else {
                    // Use R10/RCX safely to eliminate aliasing when dst or rhs is RCX.
                    self.emit_mov_rr(is_64, R10, dst);
                    if rhs != R11 {
                        self.emit_mov_rr(is_64, R11, rhs);
                    }
                    self.emit_push(RCX);
                    self.emit_mov_rr(is_64, RCX, R11);
                    self.emit_shift_cl(is_64, ext, R10);
                    self.emit_pop(RCX);
                    self.emit_mov_rr(is_64, dst, R10);
                }
            }
            BPF_DIV | BPF_MOD => {
                let is_mod = op == BPF_MOD;
                let is_signed = insn.off == 1;
                self.emit_div_mod(is_64, dst, rhs, is_mod, is_signed);
            }
            _ => {
                return Err(JitError::UnsupportedInsn {
                    pc,
                    code: insn.code,
                });
            }
        }
        Ok(())
    }

    fn emit_div_mod(&mut self, is_64: bool, dst: u8, rhs: u8, is_mod: bool, is_signed: bool) {
        // Snapshot dividend in R10 and divisor in R11 before touching RAX/RDX.
        self.emit_mov_rr(is_64, R10, dst);
        if rhs != R11 {
            self.emit_mov_rr(is_64, R11, rhs);
        }

        // Guard divisor == 0 (RFC 9669: DIV -> 0, MOD -> dst unchanged).
        self.emit_test_rr(is_64, R11, R11);
        let jnz_nonzero = self.emit_jcc_short_placeholder(CC_NE);
        if !is_mod {
            self.emit_xor_zero(dst);
        }
        let jmp_zero_done = self.emit_jmp_short_placeholder();

        let nonzero_pos = self.code.len();
        self.patch_short(jnz_nonzero, nonzero_pos);

        // Guard signed divisor == -1 (prevents #DE on MIN / -1).
        let jmp_neg1_done = if is_signed {
            self.emit_cmp_ri8(is_64, R11, -1);
            let jne_hw = self.emit_jcc_short_placeholder(CC_NE);
            if is_mod {
                self.emit_xor_zero(dst);
            } else {
                self.emit_neg(is_64, dst);
            }
            let jmp_done = self.emit_jmp_short_placeholder();
            let hw_pos = self.code.len();
            self.patch_short(jne_hw, hw_pos);
            Some(jmp_done)
        } else {
            None
        };

        self.emit_push(RAX);
        self.emit_push(RDX);
        self.emit_mov_rr(is_64, RAX, R10);
        if is_signed {
            if is_64 {
                self.emit_bytes(&[0x48, 0x99]); // cqo
            } else {
                self.emit_u8(0x99); // cdq
            }
            self.emit_rex(is_64, 0, R11, false);
            self.emit_u8(0xF7);
            self.emit_modrm_reg(7, R11); // idiv r11
        } else {
            self.emit_xor_zero(RDX);
            self.emit_rex(is_64, 0, R11, false);
            self.emit_u8(0xF7);
            self.emit_modrm_reg(6, R11); // div r11
        }
        self.emit_mov_rr(is_64, R10, if is_mod { RDX } else { RAX });
        self.emit_pop(RDX);
        self.emit_pop(RAX);
        self.emit_mov_rr(is_64, dst, R10);

        let done_pos = self.code.len();
        self.patch_short(jmp_zero_done, done_pos);
        if let Some(p) = jmp_neg1_done {
            self.patch_short(p, done_pos);
        }
    }

    fn emit_ldx(&mut self, pc: usize, insn: BpfInsn) -> Result<(), JitError> {
        let mode = insn.mode();
        let size = insn.size();
        let dst = bpf_reg(insn.dst_reg());
        let src = bpf_reg(insn.src_reg());
        let off = insn.off as i32;

        // Spectre v1 mitigation: serialize non-FP loads in `Strict` mode.
        if insn.src_reg() != 10 {
            self.emit_lfence();
        }

        match (mode, size) {
            (BPF_MEM, BPF_B) => {
                self.emit_rex(false, dst, src, false);
                self.emit_bytes(&[0x0F, 0xB6]);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEM, BPF_H) => {
                self.emit_rex(false, dst, src, false);
                self.emit_bytes(&[0x0F, 0xB7]);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEM, BPF_W) => {
                self.emit_rex(false, dst, src, false);
                self.emit_u8(0x8B);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEM, BPF_DW) => {
                self.emit_rex(true, dst, src, false);
                self.emit_u8(0x8B);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEMSX, BPF_B) => {
                self.emit_rex(true, dst, src, false);
                self.emit_bytes(&[0x0F, 0xBE]);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEMSX, BPF_H) => {
                self.emit_rex(true, dst, src, false);
                self.emit_bytes(&[0x0F, 0xBF]);
                self.emit_modrm_mem(dst, src, off);
            }
            (BPF_MEMSX, BPF_W) => {
                self.emit_rex(true, dst, src, false);
                self.emit_u8(0x63);
                self.emit_modrm_mem(dst, src, off);
            }
            _ => {
                return Err(JitError::UnsupportedInsn {
                    pc,
                    code: insn.code,
                });
            }
        }
        Ok(())
    }

    fn emit_st(&mut self, pc: usize, insn: BpfInsn) -> Result<(), JitError> {
        if insn.mode() != BPF_MEM {
            return Err(JitError::UnsupportedInsn {
                pc,
                code: insn.code,
            });
        }
        let dst = bpf_reg(insn.dst_reg());
        let off = insn.off as i32;
        if insn.size() == BPF_DW {
            self.emit_load_imm64(pc, R11, (insn.imm as i64) as u64);
        } else {
            self.emit_load_imm32(pc, R11, insn.imm as u32);
        }
        self.emit_store_reg(insn.size(), dst, off, R11)
    }

    fn emit_stx(&mut self, pc: usize, insn: BpfInsn) -> Result<(), JitError> {
        let mode = insn.mode();
        let size = insn.size();
        let dst = bpf_reg(insn.dst_reg());
        let src = bpf_reg(insn.src_reg());
        let off = insn.off as i32;

        if mode == BPF_MEM {
            return self.emit_store_reg(size, dst, off, src);
        }
        if mode == BPF_ATOMIC {
            let is_64 = size == BPF_DW;
            match insn.imm {
                BPF_ATOMIC_ADD => {
                    self.emit_u8(0xF0); // lock
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_u8(0x01);
                    self.emit_modrm_mem(src, dst, off);
                }
                BPF_ATOMIC_OR => {
                    self.emit_u8(0xF0);
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_u8(0x09);
                    self.emit_modrm_mem(src, dst, off);
                }
                BPF_ATOMIC_AND => {
                    self.emit_u8(0xF0);
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_u8(0x21);
                    self.emit_modrm_mem(src, dst, off);
                }
                BPF_ATOMIC_XOR => {
                    self.emit_u8(0xF0);
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_u8(0x31);
                    self.emit_modrm_mem(src, dst, off);
                }
                imm if imm == (BPF_ATOMIC_ADD | BPF_ATOMIC_FETCH) => {
                    self.emit_u8(0xF0);
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_bytes(&[0x0F, 0xC1]); // lock xadd [dst+off], src
                    self.emit_modrm_mem(src, dst, off);
                }
                BPF_ATOMIC_XCHG => {
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_u8(0x87); // xchg [dst+off], src (implicit lock)
                    self.emit_modrm_mem(src, dst, off);
                }
                BPF_ATOMIC_CMPXCHG => {
                    self.emit_u8(0xF0);
                    self.emit_rex(is_64, src, dst, false);
                    self.emit_bytes(&[0x0F, 0xB1]); // lock cmpxchg [dst+off], src
                    self.emit_modrm_mem(src, dst, off);
                }
                _ => {
                    return Err(JitError::UnsupportedInsn {
                        pc,
                        code: insn.code,
                    });
                }
            }
            return Ok(());
        }

        Err(JitError::UnsupportedInsn {
            pc,
            code: insn.code,
        })
    }

    fn emit_store_reg(&mut self, size: u8, dst: u8, off: i32, src: u8) -> Result<(), JitError> {
        match size {
            BPF_B => {
                self.emit_rex(false, src, dst, src >= 4);
                self.emit_u8(0x88);
                self.emit_modrm_mem(src, dst, off);
            }
            BPF_H => {
                self.emit_u8(0x66);
                self.emit_rex(false, src, dst, false);
                self.emit_u8(0x89);
                self.emit_modrm_mem(src, dst, off);
            }
            BPF_W => {
                self.emit_rex(false, src, dst, false);
                self.emit_u8(0x89);
                self.emit_modrm_mem(src, dst, off);
            }
            BPF_DW => {
                self.emit_rex(true, src, dst, false);
                self.emit_u8(0x89);
                self.emit_modrm_mem(src, dst, off);
            }
            _ => {
                return Err(JitError::UnsupportedInsn {
                    pc: 0,
                    code: BPF_STX | size,
                });
            }
        }
        Ok(())
    }

    fn emit_jmp(
        &mut self,
        insns: &[BpfInsn],
        pc: usize,
        insn: BpfInsn,
        is_64: bool,
    ) -> Result<(), JitError> {
        let op = insn.op();
        match op {
            BPF_JA => {
                let delta = if is_64 {
                    insn.off as i64
                } else {
                    insn.imm as i64
                };
                let target_pc = compute_jump_target(pc, delta, insns.len())
                    .map_err(JitError::InvalidInstruction)?;
                let rel_off = self.emit_jmp_rel32_placeholder();
                self.relocs.push(Relocation {
                    offset: rel_off,
                    kind: RelocKind::BranchRel32,
                    target_pc,
                    symbol_id: 0,
                    addend: 0,
                    resolved: false,
                });
            }
            BPF_EXIT => {
                let rel_off = self.emit_jmp_rel32_placeholder();
                self.epilogue_fixups.push(rel_off);
            }
            BPF_JCOND => {
                let target_pc = compute_jump_target(pc, insn.off as i64, insns.len())
                    .map_err(JitError::InvalidInstruction)?;
                // test r12d, r12d; jz target_pc
                self.emit_test_rr(false, R12, R12);
                let rel_off = self.emit_jcc_rel32_placeholder(CC_E);
                self.relocs.push(Relocation {
                    offset: rel_off,
                    kind: RelocKind::MayGotoExitRel32,
                    target_pc,
                    symbol_id: 0,
                    addend: 0,
                    resolved: false,
                });
                if insn.is_may_goto() {
                    // sub r12d, 1
                    self.emit_rex(false, 0, R12, false);
                    self.emit_u8(0x83);
                    self.emit_modrm_reg(5, R12);
                    self.emit_u8(1);
                } else {
                    // Saturating subtraction by cost_hint (`max(cost_hint, 1)`).
                    let cost = if insn.imm <= 0 { 1u32 } else { insn.imm as u32 };
                    self.emit_load_imm32(pc, R11, cost);
                    self.emit_alu_rr(false, 0x29, R12, R11); // sub r12d, r11d
                    let jae_ok = self.emit_jcc_short_placeholder(CC_AE); // CF==0 means no underflow
                    self.emit_xor_zero(R12);
                    let ok_pos = self.code.len();
                    self.patch_short(jae_ok, ok_pos);
                }
                self.emit_lfence();
            }
            BPF_CALL => match insn.src_reg() {
                BPF_PSEUDO_CALL => {
                    let target_pc = compute_jump_target(pc, insn.imm as i64, insns.len())
                        .map_err(JitError::InvalidInstruction)?;
                    self.emit_u8(0xE8);
                    let rel_off = self.code.len();
                    self.emit_i32(0);
                    self.relocs.push(Relocation {
                        offset: rel_off,
                        kind: RelocKind::CallSubprogRel32,
                        target_pc,
                        symbol_id: 0,
                        addend: 0,
                        resolved: false,
                    });
                }
                BPF_CALL_HELPER => {
                    self.emit_u8(0xE8);
                    let rel_off = self.code.len();
                    self.emit_i32(0);
                    let kind = if insn.is_bpf_throw_call(None) {
                        RelocKind::ThrowUnwindRel32
                    } else {
                        RelocKind::CallHelperRel32
                    };
                    self.relocs.push(Relocation {
                        offset: rel_off,
                        kind,
                        target_pc: 0,
                        symbol_id: insn.imm,
                        addend: 0,
                        resolved: false,
                    });
                }
                BPF_PSEUDO_KFUNC_CALL => {
                    self.emit_u8(0xE8);
                    let rel_off = self.code.len();
                    self.emit_i32(0);
                    self.relocs.push(Relocation {
                        offset: rel_off,
                        kind: RelocKind::CallKfuncRel32,
                        target_pc: 0,
                        symbol_id: insn.imm,
                        addend: insn.off as i32,
                        resolved: false,
                    });
                }
                _ => {
                    return Err(JitError::UnsupportedInsn {
                        pc,
                        code: insn.code,
                    });
                }
            },
            BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE | BPF_JLT
            | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                let target_pc = compute_jump_target(pc, insn.off as i64, insns.len())
                    .map_err(JitError::InvalidInstruction)?;
                let dst = bpf_reg(insn.dst_reg());
                let rhs = if insn.source() == BPF_K {
                    if is_64 {
                        self.emit_load_imm64(pc, R11, (insn.imm as i64) as u64);
                    } else {
                        self.emit_load_imm32(pc, R11, insn.imm as u32);
                    }
                    R11
                } else {
                    bpf_reg(insn.src_reg())
                };
                if op == BPF_JSET {
                    self.emit_test_rr(is_64, dst, rhs);
                } else {
                    self.emit_cmp_rr(is_64, dst, rhs);
                }
                let cc = match op {
                    BPF_JEQ => CC_E,
                    BPF_JNE | BPF_JSET => CC_NE,
                    BPF_JGT => CC_A,
                    BPF_JGE => CC_AE,
                    BPF_JLT => CC_B,
                    BPF_JLE => CC_BE,
                    BPF_JSGT => CC_G,
                    BPF_JSGE => CC_GE,
                    BPF_JSLT => CC_L,
                    BPF_JSLE => CC_LE,
                    _ => unreachable!(),
                };
                let rel_off = self.emit_jcc_rel32_placeholder(cc);
                self.relocs.push(Relocation {
                    offset: rel_off,
                    kind: RelocKind::BranchRel32,
                    target_pc,
                    symbol_id: 0,
                    addend: 0,
                    resolved: false,
                });
                // Spectre v1 speculation barrier on the fall-through branch path.
                self.emit_lfence();
            }
            _ => {
                return Err(JitError::UnsupportedInsn {
                    pc,
                    code: insn.code,
                });
            }
        }
        Ok(())
    }
}
