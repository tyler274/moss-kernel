//! IETF RFC 9669 (BPF ISA v4) instruction encoding, decoding, and validation.

use alloc::vec::Vec;
use core::fmt;

/// Number of general-purpose BPF registers (`R0` through `R10`).
pub const NUM_REGS: usize = 11;
/// Read-only frame pointer register (`R10`).
pub const BPF_REG_FP: u8 = 10;
/// Return value register (`R0`).
pub const BPF_REG_0: u8 = 0;
/// First argument register (`R1`).
pub const BPF_REG_1: u8 = 1;
/// Second argument register (`R2`).
pub const BPF_REG_2: u8 = 2;
/// Third argument register (`R3`).
pub const BPF_REG_3: u8 = 3;
/// Fourth argument register (`R4`).
pub const BPF_REG_4: u8 = 4;
/// Fifth argument register (`R5`).
pub const BPF_REG_5: u8 = 5;

// Instruction class mask and classes (low 3 bits of opcode).
/// Mask selecting the instruction class.
pub const BPF_CLASS_MASK: u8 = 0x07;
/// Legacy load class (`BPF_LD`).
pub const BPF_LD: u8 = 0x00;
/// Load from memory class (`BPF_LDX`).
pub const BPF_LDX: u8 = 0x01;
/// Store immediate class (`BPF_ST`).
pub const BPF_ST: u8 = 0x02;
/// Store register class (`BPF_STX`).
pub const BPF_STX: u8 = 0x03;
/// 32-bit ALU class (`BPF_ALU`).
pub const BPF_ALU: u8 = 0x04;
/// 64-bit jump class (`BPF_JMP`).
pub const BPF_JMP: u8 = 0x05;
/// 32-bit jump class (`BPF_JMP32`), also hosting `GOTOL` (`JA`).
pub const BPF_JMP32: u8 = 0x06;
/// 64-bit ALU class (`BPF_ALU64`).
pub const BPF_ALU64: u8 = 0x07;

// Source operand bit (bit 3 of opcode for ALU/JMP).
/// Mask selecting the source operand kind.
pub const BPF_SRC_MASK: u8 = 0x08;
/// Immediate operand (`imm`).
pub const BPF_K: u8 = 0x00;
/// Register operand (`src_reg`).
pub const BPF_X: u8 = 0x08;

// Byte-swap endianness direction (bit 3 of opcode for `BPF_END`).
/// Convert to little-endian (or `BSWAP` when class is `BPF_ALU64`).
pub const BPF_TO_LE: u8 = 0x00;
/// Convert to big-endian.
pub const BPF_TO_BE: u8 = 0x08;

// Memory size modifier (bits 3..=4).
/// Mask selecting the memory operand size.
pub const BPF_SIZE_MASK: u8 = 0x18;
/// 32-bit word (4 bytes).
pub const BPF_W: u8 = 0x00;
/// 16-bit half-word (2 bytes).
pub const BPF_H: u8 = 0x08;
/// 8-bit byte (1 byte).
pub const BPF_B: u8 = 0x10;
/// 64-bit double-word (8 bytes).
pub const BPF_DW: u8 = 0x18;

// Memory mode modifier (bits 5..=7).
/// Mask selecting the memory addressing mode.
pub const BPF_MODE_MASK: u8 = 0xE0;
/// 64-bit immediate load (`LD_IMM64`).
pub const BPF_IMM: u8 = 0x00;
/// Legacy direct packet access.
pub const BPF_ABS: u8 = 0x20;
/// Legacy indirect packet access.
pub const BPF_IND: u8 = 0x40;
/// Regular memory load/store.
pub const BPF_MEM: u8 = 0x60;
/// Sign-extending memory load (RFC 9669).
pub const BPF_MEMSX: u8 = 0x80;
/// Atomic memory read-modify-write.
pub const BPF_ATOMIC: u8 = 0xC0;

// Operation code mask (high 4 bits for ALU/JMP).
/// Mask selecting the ALU or JMP operation.
pub const BPF_OP_MASK: u8 = 0xF0;

// ALU / ALU64 operations.
/// Addition (`dst += src`).
pub const BPF_ADD: u8 = 0x00;
/// Subtraction (`dst -= src`).
pub const BPF_SUB: u8 = 0x10;
/// Multiplication (`dst *= src`).
pub const BPF_MUL: u8 = 0x20;
/// Unsigned (or signed with `off == 1`) division.
pub const BPF_DIV: u8 = 0x30;
/// Bitwise OR.
pub const BPF_OR: u8 = 0x40;
/// Bitwise AND.
pub const BPF_AND: u8 = 0x50;
/// Logical left shift.
pub const BPF_LSH: u8 = 0x60;
/// Logical right shift.
pub const BPF_RSH: u8 = 0x70;
/// Two's complement negation.
pub const BPF_NEG: u8 = 0x80;
/// Unsigned (or signed with `off == 1`) modulo.
pub const BPF_MOD: u8 = 0x90;
/// Bitwise XOR.
pub const BPF_XOR: u8 = 0xA0;
/// Move (or sign-extending move with `off` in `{8, 16, 32}`).
pub const BPF_MOV: u8 = 0xB0;
/// Arithmetic right shift.
pub const BPF_ARSH: u8 = 0xC0;
/// Endianness conversion / unconditional `BSWAP` (when `BPF_ALU64`).
pub const BPF_END: u8 = 0xD0;

// Atomic operation flags (encoded in `imm` of `BPF_STX | BPF_ATOMIC`).
/// Atomic add.
pub const BPF_ATOMIC_ADD: i32 = 0x00;
/// Atomic OR.
pub const BPF_ATOMIC_OR: i32 = 0x40;
/// Atomic AND.
pub const BPF_ATOMIC_AND: i32 = 0x50;
/// Atomic XOR.
pub const BPF_ATOMIC_XOR: i32 = 0xA0;
/// Fetch-before-update modifier for atomic RMW ops.
pub const BPF_ATOMIC_FETCH: i32 = 0x01;
/// Atomic exchange (always fetches).
pub const BPF_ATOMIC_XCHG: i32 = 0xE1;
/// Atomic compare-and-exchange (compares with `R0`, always fetches).
pub const BPF_ATOMIC_CMPXCHG: i32 = 0xF1;

// Jump operations.
/// Unconditional relative jump (`JA` with `off` in `JMP`, `GOTOL` with `imm` in `JMP32`).
pub const BPF_JA: u8 = 0x00;
/// Jump if equal.
pub const BPF_JEQ: u8 = 0x10;
/// Jump if greater than (unsigned).
pub const BPF_JGT: u8 = 0x20;
/// Jump if greater or equal (unsigned).
pub const BPF_JGE: u8 = 0x30;
/// Jump if bitwise AND is non-zero.
pub const BPF_JSET: u8 = 0x40;
/// Jump if not equal.
pub const BPF_JNE: u8 = 0x50;
/// Jump if greater than (signed).
pub const BPF_JSGT: u8 = 0x60;
/// Jump if greater or equal (signed).
pub const BPF_JSGE: u8 = 0x70;
/// Helper, local subprogram, or kfunc call.
pub const BPF_CALL: u8 = 0x80;
/// Exit current function / program.
pub const BPF_EXIT: u8 = 0x90;
/// Jump if less than (unsigned).
pub const BPF_JLT: u8 = 0xA0;
/// Jump if less or equal (unsigned).
pub const BPF_JLE: u8 = 0xB0;
/// Jump if less than (signed).
pub const BPF_JSLT: u8 = 0xC0;
/// Jump if less or equal (signed).
pub const BPF_JSLE: u8 = 0xD0;
/// Conditional loop-progress pseudo-instruction (`may_goto` / `timed_may_goto`).
pub const BPF_JCOND: u8 = 0xE0;

// `BPF_JCOND` `src_reg` discriminants.
/// Loop-termination hint (`may_goto`), decrements loop counter per iteration.
pub const BPF_JCOND_MAY_GOTO: u8 = 0;
/// Time/cost-bounded loop-termination hint (`timed_may_goto`), strictly decrements budget.
pub const BPF_JCOND_TIMED_MAY_GOTO: u8 = 1;

// `BPF_CALL` `src_reg` discriminants.
/// Call kernel helper function by numeric helper ID in `imm`.
pub const BPF_CALL_HELPER: u8 = 0;
/// Call local BPF subprogram at `pc + 1 + imm`.
pub const BPF_PSEUDO_CALL: u8 = 1;
/// Call kernel kfunc by BTF type ID in `imm` (with optional module offset in `off`).
pub const BPF_PSEUDO_KFUNC_CALL: u8 = 2;

/// Reserved helper ID sentinel representing `bpf_throw` exception unwinding.
pub const BPF_FUNC_THROW: i32 = 0x7FFF_0001;

/// Raw 8-byte RFC 9669 BPF instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfInsn {
    /// Opcode byte (class, source/size, mode/operation).
    pub code: u8,
    /// Packed destination register (low nibble) and source register (high nibble).
    pub regs: u8,
    /// Signed 16-bit offset (jump target or memory/ALU modifier).
    pub off: i16,
    /// Signed 32-bit immediate value.
    pub imm: i32,
}

impl BpfInsn {
    /// Construct a new instruction, packing `dst` into the low nibble and `src` into the high nibble.
    #[inline]
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst & 0x0F) | ((src & 0x0F) << 4),
            off,
            imm,
        }
    }

    /// Construct a `may_goto` conditional loop-progress instruction.
    #[inline]
    pub const fn may_goto(off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JCOND | BPF_K, 0, BPF_JCOND_MAY_GOTO, off, 0)
    }

    /// Construct a `timed_may_goto` instruction with a positive per-iteration cost hint.
    #[inline]
    pub const fn timed_may_goto(off: i16, cost_hint: i32) -> Self {
        Self::new(
            BPF_JMP | BPF_JCOND | BPF_K,
            0,
            BPF_JCOND_TIMED_MAY_GOTO,
            off,
            cost_hint,
        )
    }

    /// Construct an RFC 9669 `GOTOL` long unconditional jump (`BPF_JMP32 | BPF_JA`).
    #[inline]
    pub const fn gotol(imm: i32) -> Self {
        Self::new(BPF_JMP32 | BPF_JA | BPF_K, 0, 0, 0, imm)
    }

    /// Construct a `bpf_throw` helper call instruction.
    #[inline]
    pub const fn bpf_throw() -> Self {
        Self::new(BPF_JMP | BPF_CALL, 0, BPF_CALL_HELPER, 0, BPF_FUNC_THROW)
    }

    /// Construct a `BPF_EXIT` instruction.
    #[inline]
    pub const fn exit() -> Self {
        Self::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
    }

    /// Construct a pair of slots encoding a 64-bit immediate load (`LD_IMM64`).
    #[inline]
    pub const fn ld_imm64(dst: u8, value: u64) -> [Self; 2] {
        [
            Self::new(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, value as i32),
            Self::new(0, 0, 0, 0, (value >> 32) as i32),
        ]
    }

    /// Destination register index (low nibble).
    #[inline]
    pub const fn dst_reg(self) -> u8 {
        self.regs & 0x0F
    }

    /// Source register index (high nibble).
    #[inline]
    pub const fn src_reg(self) -> u8 {
        (self.regs >> 4) & 0x0F
    }

    /// Instruction class (`code & 0x07`).
    #[inline]
    pub const fn class(self) -> u8 {
        self.code & BPF_CLASS_MASK
    }

    /// Source operand kind (`BPF_K` or `BPF_X`).
    #[inline]
    pub const fn source(self) -> u8 {
        self.code & BPF_SRC_MASK
    }

    /// Memory operand size (`BPF_B`, `BPF_H`, `BPF_W`, or `BPF_DW`).
    #[inline]
    pub const fn size(self) -> u8 {
        self.code & BPF_SIZE_MASK
    }

    /// Memory addressing mode (`BPF_IMM`, `BPF_ABS`, `BPF_IND`, `BPF_MEM`, `BPF_MEMSX`, `BPF_ATOMIC`).
    #[inline]
    pub const fn mode(self) -> u8 {
        self.code & BPF_MODE_MASK
    }

    /// ALU or JMP operation code (`code & 0xF0`).
    #[inline]
    pub const fn op(self) -> u8 {
        self.code & BPF_OP_MASK
    }

    /// Byte width of a memory access instruction (`1`, `2`, `4`, or `8`).
    #[inline]
    pub const fn size_bytes(self) -> usize {
        match self.size() {
            BPF_B => 1,
            BPF_H => 2,
            BPF_W => 4,
            BPF_DW => 8,
            _ => 0,
        }
    }

    /// True if this instruction is a 16-byte wide `LD_IMM64` slot head.
    #[inline]
    pub const fn is_ld_imm64(self) -> bool {
        self.code == (BPF_LD | BPF_DW | BPF_IMM)
    }

    /// True if this instruction occupies two 8-byte slots.
    #[inline]
    pub const fn is_wide(self) -> bool {
        self.is_ld_imm64()
    }

    /// True if this instruction is an RFC 9669 `GOTOL` (`BPF_JMP32 | BPF_JA | BPF_K`).
    #[inline]
    pub const fn is_gotol(self) -> bool {
        self.code == (BPF_JMP32 | BPF_JA | BPF_K)
    }

    /// True if this instruction is a `may_goto` loop-progress marker.
    #[inline]
    pub const fn is_may_goto(self) -> bool {
        self.class() == BPF_JMP
            && self.op() == BPF_JCOND
            && self.source() == BPF_K
            && self.src_reg() == BPF_JCOND_MAY_GOTO
    }

    /// True if this instruction is a `timed_may_goto` loop-progress marker.
    #[inline]
    pub const fn is_timed_may_goto(self) -> bool {
        self.class() == BPF_JMP
            && self.op() == BPF_JCOND
            && self.source() == BPF_K
            && self.src_reg() == BPF_JCOND_TIMED_MAY_GOTO
    }

    /// True if this instruction calls the `bpf_throw` helper or configured kfunc ID.
    #[inline]
    pub const fn is_bpf_throw_call(self, throw_kfunc_id: Option<u32>) -> bool {
        if self.code != (BPF_JMP | BPF_CALL) {
            return false;
        }
        match self.src_reg() {
            BPF_CALL_HELPER => self.imm == BPF_FUNC_THROW,
            BPF_PSEUDO_KFUNC_CALL => match throw_kfunc_id {
                Some(id) => (self.imm as u32) == id,
                None => false,
            },
            _ => false,
        }
    }

    /// Encode this instruction to little-endian RFC 9669 wire bytes.
    #[inline]
    pub const fn encode_bytes(self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [
            self.code, self.regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3],
        ]
    }

    /// Decode an instruction from little-endian RFC 9669 wire bytes.
    #[inline]
    pub const fn decode_bytes(bytes: &[u8; 8]) -> Self {
        let off = i16::from_le_bytes([bytes[2], bytes[3]]);
        let imm = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self {
            code: bytes[0],
            regs: bytes[1],
            off,
            imm,
        }
    }
}

/// Structural instruction decoding or validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsaError {
    /// Byte slice length is not a multiple of 8 bytes.
    UnalignedBytecode {
        /// Observed byte length.
        len: usize,
    },
    /// Program contains zero instructions.
    EmptyProgram,
    /// Unrecognized or disallowed opcode byte.
    InvalidOpcode {
        /// Instruction slot index.
        pc: usize,
        /// Raw opcode byte.
        code: u8,
    },
    /// Register index outside `0..11`, or write targeting read-only `R10`.
    InvalidRegister {
        /// Instruction slot index.
        pc: usize,
        /// Destination register index.
        dst: u8,
        /// Source register index.
        src: u8,
    },
    /// Invalid `off` modifier for this opcode.
    InvalidOffset {
        /// Instruction slot index.
        pc: usize,
        /// Observed offset.
        off: i16,
    },
    /// Invalid `imm` value for this opcode (e.g., invalid `BSWAP` width or shift count).
    InvalidImmediate {
        /// Instruction slot index.
        pc: usize,
        /// Observed immediate.
        imm: i32,
    },
    /// Wide 16-byte `LD_IMM64` missing its second slot.
    TruncatedWideInsn {
        /// Instruction slot index.
        pc: usize,
    },
    /// Second slot of a wide `LD_IMM64` has non-zero reserved fields.
    InvalidWideTail {
        /// Slot index of the tail slot.
        pc: usize,
    },
    /// Jump or local call target is out of bounds or lands inside a wide instruction.
    InvalidJumpTarget {
        /// Instruction slot index.
        pc: usize,
        /// Computed target slot index.
        target: i64,
    },
    /// Unsupported atomic operation code.
    InvalidAtomicOp {
        /// Instruction slot index.
        pc: usize,
        /// Raw immediate specifying the atomic op.
        imm: i32,
    },
}

impl fmt::Display for IsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnalignedBytecode { len } => {
                write!(f, "bytecode length {len} not divisible by 8")
            }
            Self::EmptyProgram => write!(f, "empty BPF program"),
            Self::InvalidOpcode { pc, code } => {
                write!(f, "pc {pc}: invalid opcode {code:#04x}")
            }
            Self::InvalidRegister { pc, dst, src } => {
                write!(f, "pc {pc}: invalid register dst={dst} src={src}")
            }
            Self::InvalidOffset { pc, off } => write!(f, "pc {pc}: invalid offset {off}"),
            Self::InvalidImmediate { pc, imm } => write!(f, "pc {pc}: invalid immediate {imm}"),
            Self::TruncatedWideInsn { pc } => write!(f, "pc {pc}: truncated LD_IMM64"),
            Self::InvalidWideTail { pc } => write!(f, "pc {pc}: non-zero LD_IMM64 tail fields"),
            Self::InvalidJumpTarget { pc, target } => {
                write!(f, "pc {pc}: invalid jump target {target}")
            }
            Self::InvalidAtomicOp { pc, imm } => write!(f, "pc {pc}: invalid atomic op {imm:#x}"),
        }
    }
}

/// Decode a byte slice into a vector of [`BpfInsn`].
pub fn decode_program(bytes: &[u8]) -> Result<Vec<BpfInsn>, IsaError> {
    if !bytes.len().is_multiple_of(8) {
        return Err(IsaError::UnalignedBytecode { len: bytes.len() });
    }
    if bytes.is_empty() {
        return Err(IsaError::EmptyProgram);
    }
    let mut out = Vec::with_capacity(bytes.len() / 8);
    let mut i = 0;
    while i < bytes.len() {
        let chunk: &[u8; 8] = bytes[i..i + 8]
            .try_into()
            .map_err(|_| IsaError::UnalignedBytecode { len: bytes.len() })?;
        out.push(BpfInsn::decode_bytes(chunk));
        i += 8;
    }
    Ok(out)
}

/// Encode a slice of [`BpfInsn`] into little-endian RFC 9669 wire bytes.
pub fn encode_program(insns: &[BpfInsn]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insns.len().saturating_mul(8));
    for insn in insns {
        out.extend_from_slice(&insn.encode_bytes());
    }
    out
}

/// Compute a validated jump target slot index for `pc + 1 + delta`.
pub fn compute_jump_target(pc: usize, delta: i64, prog_len: usize) -> Result<usize, IsaError> {
    let base = (pc as i64)
        .checked_add(1)
        .ok_or(IsaError::InvalidJumpTarget { pc, target: -1 })?;
    let target = base
        .checked_add(delta)
        .ok_or(IsaError::InvalidJumpTarget { pc, target: -1 })?;
    if target < 0 || (target as usize) >= prog_len {
        return Err(IsaError::InvalidJumpTarget { pc, target });
    }
    Ok(target as usize)
}

/// Return true if `imm` encodes a supported RFC 9669 atomic operation.
pub const fn is_valid_atomic_op(imm: i32) -> bool {
    const ADD_FETCH: i32 = BPF_ATOMIC_ADD | BPF_ATOMIC_FETCH;
    const OR_FETCH: i32 = BPF_ATOMIC_OR | BPF_ATOMIC_FETCH;
    const AND_FETCH: i32 = BPF_ATOMIC_AND | BPF_ATOMIC_FETCH;
    const XOR_FETCH: i32 = BPF_ATOMIC_XOR | BPF_ATOMIC_FETCH;
    matches!(
        imm,
        BPF_ATOMIC_ADD
            | BPF_ATOMIC_OR
            | BPF_ATOMIC_AND
            | BPF_ATOMIC_XOR
            | ADD_FETCH
            | OR_FETCH
            | AND_FETCH
            | XOR_FETCH
            | BPF_ATOMIC_XCHG
            | BPF_ATOMIC_CMPXCHG
    )
}

/// Validate one instruction at `pc` and return the slot stride (`1`, or `2` for `LD_IMM64`).
pub fn validate_instruction(insns: &[BpfInsn], pc: usize) -> Result<usize, IsaError> {
    let insn = *insns.get(pc).ok_or(IsaError::EmptyProgram)?;
    let dst = insn.dst_reg();
    let src = insn.src_reg();
    let class = insn.class();

    if (dst as usize) >= NUM_REGS || (src as usize) >= NUM_REGS {
        return Err(IsaError::InvalidRegister { pc, dst, src });
    }

    match class {
        BPF_LD => {
            if !insn.is_ld_imm64() {
                return Err(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                });
            }
            if dst == BPF_REG_FP {
                return Err(IsaError::InvalidRegister { pc, dst, src });
            }
            if src != 0 {
                return Err(IsaError::InvalidRegister { pc, dst, src });
            }
            if insn.off != 0 {
                return Err(IsaError::InvalidOffset { pc, off: insn.off });
            }
            let tail = insns
                .get(pc + 1)
                .ok_or(IsaError::TruncatedWideInsn { pc })?;
            if tail.code != 0 || tail.regs != 0 || tail.off != 0 {
                return Err(IsaError::InvalidWideTail { pc: pc + 1 });
            }
            Ok(2)
        }
        BPF_LDX => {
            if insn.mode() != BPF_MEM && insn.mode() != BPF_MEMSX {
                return Err(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                });
            }
            if insn.mode() == BPF_MEMSX && insn.size() == BPF_DW {
                return Err(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                });
            }
            if dst == BPF_REG_FP {
                return Err(IsaError::InvalidRegister { pc, dst, src });
            }
            Ok(1)
        }
        BPF_ST => {
            if insn.mode() != BPF_MEM {
                return Err(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                });
            }
            if src != 0 {
                return Err(IsaError::InvalidRegister { pc, dst, src });
            }
            Ok(1)
        }
        BPF_STX => {
            let mode = insn.mode();
            if mode == BPF_MEM {
                return Ok(1);
            }
            if mode == BPF_ATOMIC {
                let size = insn.size();
                if size != BPF_W && size != BPF_DW {
                    return Err(IsaError::InvalidOpcode {
                        pc,
                        code: insn.code,
                    });
                }
                if !is_valid_atomic_op(insn.imm) {
                    return Err(IsaError::InvalidAtomicOp { pc, imm: insn.imm });
                }
                if (insn.imm & BPF_ATOMIC_FETCH) != 0 && src == BPF_REG_FP {
                    return Err(IsaError::InvalidRegister { pc, dst, src });
                }
                return Ok(1);
            }
            Err(IsaError::InvalidOpcode {
                pc,
                code: insn.code,
            })
        }
        BPF_ALU | BPF_ALU64 => {
            let is_64 = class == BPF_ALU64;
            let op = insn.op();
            let source = insn.source();
            if dst == BPF_REG_FP {
                return Err(IsaError::InvalidRegister { pc, dst, src });
            }
            match op {
                BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => {
                    if insn.off != 0 {
                        return Err(IsaError::InvalidOffset { pc, off: insn.off });
                    }
                    if source == BPF_K && src != 0 {
                        return Err(IsaError::InvalidRegister { pc, dst, src });
                    }
                }
                BPF_LSH | BPF_RSH | BPF_ARSH => {
                    if insn.off != 0 {
                        return Err(IsaError::InvalidOffset { pc, off: insn.off });
                    }
                    if source == BPF_K {
                        if src != 0 {
                            return Err(IsaError::InvalidRegister { pc, dst, src });
                        }
                        let limit = if is_64 { 64 } else { 32 };
                        if insn.imm < 0 || insn.imm >= limit {
                            return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                        }
                    }
                }
                BPF_DIV | BPF_MOD => {
                    if insn.off != 0 && insn.off != 1 {
                        return Err(IsaError::InvalidOffset { pc, off: insn.off });
                    }
                    if source == BPF_K && src != 0 {
                        return Err(IsaError::InvalidRegister { pc, dst, src });
                    }
                }
                BPF_MOV => {
                    if source == BPF_K {
                        if src != 0 || insn.off != 0 {
                            return Err(IsaError::InvalidOffset { pc, off: insn.off });
                        }
                    } else {
                        let valid_off = insn.off == 0
                            || insn.off == 8
                            || insn.off == 16
                            || (is_64 && insn.off == 32);
                        if !valid_off {
                            return Err(IsaError::InvalidOffset { pc, off: insn.off });
                        }
                    }
                }
                BPF_NEG => {
                    if source != BPF_K || src != 0 || insn.off != 0 || insn.imm != 0 {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                }
                BPF_END => {
                    if src != 0 || insn.off != 0 {
                        return Err(IsaError::InvalidOffset { pc, off: insn.off });
                    }
                    if is_64 && source != BPF_TO_LE {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                    if !matches!(insn.imm, 16 | 32 | 64) {
                        return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                    }
                }
                _ => {
                    return Err(IsaError::InvalidOpcode {
                        pc,
                        code: insn.code,
                    });
                }
            }
            Ok(1)
        }
        BPF_JMP | BPF_JMP32 => {
            let is_64 = class == BPF_JMP;
            let op = insn.op();
            let source = insn.source();
            match op {
                BPF_JA => {
                    if source != BPF_K || dst != 0 || src != 0 {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                    let delta = if is_64 {
                        if insn.imm != 0 {
                            return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                        }
                        insn.off as i64
                    } else {
                        if insn.off != 0 {
                            return Err(IsaError::InvalidOffset { pc, off: insn.off });
                        }
                        insn.imm as i64
                    };
                    let _ = compute_jump_target(pc, delta, insns.len())?;
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE => {
                    if source == BPF_K && src != 0 {
                        return Err(IsaError::InvalidRegister { pc, dst, src });
                    }
                    let _ = compute_jump_target(pc, insn.off as i64, insns.len())?;
                }
                BPF_CALL => {
                    if !is_64 || source != BPF_K || dst != 0 {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                    match src {
                        BPF_CALL_HELPER => {
                            if insn.off != 0 {
                                return Err(IsaError::InvalidOffset { pc, off: insn.off });
                            }
                        }
                        BPF_PSEUDO_CALL => {
                            if insn.off != 0 {
                                return Err(IsaError::InvalidOffset { pc, off: insn.off });
                            }
                            let _ = compute_jump_target(pc, insn.imm as i64, insns.len())?;
                        }
                        BPF_PSEUDO_KFUNC_CALL => {
                            // `off` may encode an optional BTF module offset; `imm` is BTF ID.
                            if insn.imm <= 0 {
                                return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                            }
                        }
                        _ => {
                            return Err(IsaError::InvalidRegister { pc, dst, src });
                        }
                    }
                }
                BPF_EXIT => {
                    if !is_64 || source != BPF_K || dst != 0 || src != 0 || insn.off != 0 {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                    if insn.imm != 0 {
                        return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                    }
                }
                BPF_JCOND => {
                    if !is_64 || source != BPF_K || dst != 0 {
                        return Err(IsaError::InvalidOpcode {
                            pc,
                            code: insn.code,
                        });
                    }
                    if src != BPF_JCOND_MAY_GOTO && src != BPF_JCOND_TIMED_MAY_GOTO {
                        return Err(IsaError::InvalidRegister { pc, dst, src });
                    }
                    if src == BPF_JCOND_MAY_GOTO && insn.imm != 0 {
                        return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                    }
                    if src == BPF_JCOND_TIMED_MAY_GOTO && insn.imm < 0 {
                        return Err(IsaError::InvalidImmediate { pc, imm: insn.imm });
                    }
                    let _ = compute_jump_target(pc, insn.off as i64, insns.len())?;
                }
                _ => {
                    return Err(IsaError::InvalidOpcode {
                        pc,
                        code: insn.code,
                    });
                }
            }
            Ok(1)
        }
        _ => Err(IsaError::InvalidOpcode {
            pc,
            code: insn.code,
        }),
    }
}

/// Validate encoding, wide instruction integrity, and jump target alignment across a program.
pub fn validate_program_encoding(insns: &[BpfInsn]) -> Result<(), IsaError> {
    if insns.is_empty() {
        return Err(IsaError::EmptyProgram);
    }
    let mut is_head = alloc::vec![false; insns.len()];
    let mut pc = 0;
    while pc < insns.len() {
        is_head[pc] = true;
        let stride = validate_instruction(insns, pc)?;
        pc += stride;
    }

    // Second pass: ensure no branch/call lands in the middle of a wide LD_IMM64 slot.
    let mut pc = 0;
    while pc < insns.len() {
        let insn = insns[pc];
        let class = insn.class();
        if class == BPF_JMP || class == BPF_JMP32 {
            let op = insn.op();
            let target = match op {
                BPF_JA => {
                    let delta = if class == BPF_JMP {
                        insn.off as i64
                    } else {
                        insn.imm as i64
                    };
                    Some(compute_jump_target(pc, delta, insns.len())?)
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET | BPF_JNE | BPF_JSGT | BPF_JSGE
                | BPF_JLT | BPF_JLE | BPF_JSLT | BPF_JSLE | BPF_JCOND => {
                    Some(compute_jump_target(pc, insn.off as i64, insns.len())?)
                }
                BPF_CALL if insn.src_reg() == BPF_PSEUDO_CALL => {
                    Some(compute_jump_target(pc, insn.imm as i64, insns.len())?)
                }
                _ => None,
            };
            if let Some(t) = target
                && !is_head[t]
            {
                return Err(IsaError::InvalidJumpTarget {
                    pc,
                    target: t as i64,
                });
            }
        }
        pc += if insn.is_wide() { 2 } else { 1 };
    }
    Ok(())
}
