//! Bounded, pure-safe RFC 9669 reference interpreter over eBPF bytecode.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::isa::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_ATOMIC, BPF_ATOMIC_ADD, BPF_ATOMIC_AND,
    BPF_ATOMIC_CMPXCHG, BPF_ATOMIC_FETCH, BPF_ATOMIC_OR, BPF_ATOMIC_XCHG, BPF_ATOMIC_XOR, BPF_CALL,
    BPF_CALL_HELPER, BPF_DIV, BPF_DW, BPF_END, BPF_EXIT, BPF_JA, BPF_JCOND, BPF_JEQ, BPF_JGE,
    BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JMP32, BPF_JNE, BPF_JSET, BPF_JSGE, BPF_JSGT, BPF_JSLE,
    BPF_JSLT, BPF_K, BPF_LD, BPF_LDX, BPF_LSH, BPF_MEMSX, BPF_MOD, BPF_MOV, BPF_MUL, BPF_NEG,
    BPF_OR, BPF_PSEUDO_CALL, BPF_PSEUDO_KFUNC_CALL, BPF_REG_0, BPF_REG_1, BPF_REG_FP, BPF_RSH,
    BPF_ST, BPF_STX, BPF_SUB, BPF_TO_BE, BPF_XOR, BpfInsn, IsaError, NUM_REGS, compute_jump_target,
    validate_program_encoding,
};
use crate::verifier::{
    DEFAULT_MAX_MAY_GOTO_DEPTH, DEFAULT_MAX_STACK_SIZE, DEFAULT_MAX_TIMED_MAY_GOTO_BUDGET,
    consume_timed_may_goto_budget,
};

/// Default execution fuel (instruction steps).
pub const DEFAULT_EXEC_FUEL: u64 = 1_000_000;

/// Tagged runtime register value keeping pointer regions disjoint and bounds-checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegValue {
    /// 64-bit integer scalar.
    Scalar(u64),
    /// Byte offset inside the context slice.
    CtxPtr(i64),
    /// Signed negative byte offset relative to the top of the private stack (`R10`).
    StackPtr(i64),
    /// Byte offset inside the arena slice.
    ArenaPtr(i64),
}

impl RegValue {
    /// Extract the underlying integer representation (for comparisons and helper arguments).
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Scalar(v) => v,
            Self::CtxPtr(off) | Self::StackPtr(off) | Self::ArenaPtr(off) => off as u64,
        }
    }
}

/// Result of executing a BPF program to completion or exception unwind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecResult {
    /// Program exited normally with `R0`.
    Returned(u64),
    /// Program unwound via `bpf_throw` with cookie/error code `R1`.
    Threw(u64),
}

/// Runtime interpreter error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterpError {
    /// Bytecode failed structural ISA validation.
    Isa(IsaError),
    /// Execution exhausted the configured step fuel limit.
    OutOfFuel,
    /// Memory access fell outside stack, context, or arena bounds.
    MemoryFault {
        /// Faulting instruction PC.
        pc: usize,
        /// Attempted offset.
        off: i64,
        /// Access width in bytes.
        size: usize,
    },
    /// Attempted an illegal operation on a tagged pointer register.
    InvalidPointerOp {
        /// Faulting instruction PC.
        pc: usize,
    },
    /// Subprogram call stack exceeded its limit.
    CallStackOverflow {
        /// Faulting instruction PC.
        pc: usize,
    },
    /// Dispatcher rejected or did not implement a helper call.
    UnknownHelper {
        /// Helper ID.
        helper_id: i32,
    },
    /// Dispatcher rejected or did not implement a kfunc call.
    UnknownKfunc {
        /// Kfunc BTF ID.
        btf_id: u32,
    },
    /// Custom error returned by a [`KfuncDispatcher`].
    DispatchFailed(i32),
}

impl fmt::Display for InterpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Isa(e) => write!(f, "ISA error: {e}"),
            Self::OutOfFuel => write!(f, "execution exceeded fuel limit"),
            Self::MemoryFault { pc, off, size } => {
                write!(f, "pc {pc}: memory fault off={off} size={size}")
            }
            Self::InvalidPointerOp { pc } => write!(f, "pc {pc}: invalid pointer op"),
            Self::CallStackOverflow { pc } => write!(f, "pc {pc}: call stack overflow"),
            Self::UnknownHelper { helper_id } => write!(f, "unknown helper {helper_id}"),
            Self::UnknownKfunc { btf_id } => write!(f, "unknown kfunc {btf_id}"),
            Self::DispatchFailed(code) => write!(f, "dispatcher failed with code {code}"),
        }
    }
}

/// Dispatch trait allowing host/kernel callers to handle helper and kfunc invocations.
pub trait KfuncDispatcher {
    /// Invoke a BPF helper function by numeric ID with arguments `R1..=R5`.
    fn call_helper(&mut self, helper_id: i32, args: [u64; 5]) -> Result<u64, InterpError> {
        let _ = args;
        Err(InterpError::UnknownHelper { helper_id })
    }

    /// Invoke a BPF kfunc by BTF type ID with arguments `R1..=R5`.
    fn call_kfunc(&mut self, btf_id: u32, args: [u64; 5]) -> Result<u64, InterpError> {
        let _ = args;
        Err(InterpError::UnknownKfunc { btf_id })
    }
}

/// Default dispatcher that rejects all external helper and kfunc calls.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDispatcher;

impl KfuncDispatcher for NoopDispatcher {}

/// Runtime execution environment for [`execute`].
pub struct ExecContext<'a> {
    /// Mutable program context slice (pointed to by initial `R1`).
    pub ctx: &'a mut [u8],
    /// Mutable BPF `__arena` memory slice.
    pub arena: &'a mut [u8],
    /// Private stack size in bytes (supports 32 KB+ stacks).
    pub stack_size: usize,
    /// Maximum number of instruction steps allowed.
    pub fuel: u64,
    /// Loop budget for `may_goto`.
    pub may_goto_budget: u32,
    /// Loop budget for `timed_may_goto`.
    pub timed_may_goto_budget: u32,
    /// Optional kfunc BTF ID recognized as `bpf_throw`.
    pub bpf_throw_kfunc_id: Option<u32>,
    /// Maximum BPF-to-BPF subprogram call depth.
    pub max_call_depth: usize,
}

impl<'a> ExecContext<'a> {
    /// Create a default execution context wrapping `ctx` and `arena`.
    pub fn new(ctx: &'a mut [u8], arena: &'a mut [u8]) -> Self {
        Self {
            ctx,
            arena,
            stack_size: DEFAULT_MAX_STACK_SIZE,
            fuel: DEFAULT_EXEC_FUEL,
            may_goto_budget: DEFAULT_MAX_MAY_GOTO_DEPTH,
            timed_may_goto_budget: DEFAULT_MAX_TIMED_MAY_GOTO_BUDGET,
            bpf_throw_kfunc_id: None,
            max_call_depth: 8,
        }
    }
}

fn read_le(
    buf: &[u8],
    off: i64,
    size: usize,
    sign_extend: bool,
    pc: usize,
) -> Result<u64, InterpError> {
    if off < 0 {
        return Err(InterpError::MemoryFault { pc, off, size });
    }
    let start = off as usize;
    let end = start
        .checked_add(size)
        .ok_or(InterpError::MemoryFault { pc, off, size })?;
    let slice = buf
        .get(start..end)
        .ok_or(InterpError::MemoryFault { pc, off, size })?;
    let val = match size {
        1 => {
            if sign_extend {
                (slice[0] as i8) as i64 as u64
            } else {
                slice[0] as u64
            }
        }
        2 => {
            let v = u16::from_le_bytes([slice[0], slice[1]]);
            if sign_extend {
                (v as i16) as i64 as u64
            } else {
                v as u64
            }
        }
        4 => {
            let v = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if sign_extend {
                (v as i32) as i64 as u64
            } else {
                v as u64
            }
        }
        8 => u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]),
        _ => return Err(InterpError::MemoryFault { pc, off, size }),
    };
    Ok(val)
}

fn write_le(buf: &mut [u8], off: i64, size: usize, val: u64, pc: usize) -> Result<(), InterpError> {
    if off < 0 {
        return Err(InterpError::MemoryFault { pc, off, size });
    }
    let start = off as usize;
    let end = start
        .checked_add(size)
        .ok_or(InterpError::MemoryFault { pc, off, size })?;
    let slice = buf
        .get_mut(start..end)
        .ok_or(InterpError::MemoryFault { pc, off, size })?;
    match size {
        1 => slice[0] = val as u8,
        2 => slice.copy_from_slice(&(val as u16).to_le_bytes()),
        4 => slice.copy_from_slice(&(val as u32).to_le_bytes()),
        8 => slice.copy_from_slice(&val.to_le_bytes()),
        _ => return Err(InterpError::MemoryFault { pc, off, size }),
    }
    Ok(())
}

fn eval_alu64(op: u8, dst: u64, src: u64, off: i16) -> u64 {
    match op {
        BPF_ADD => dst.wrapping_add(src),
        BPF_SUB => dst.wrapping_sub(src),
        BPF_MUL => dst.wrapping_mul(src),
        BPF_DIV => {
            if src == 0 {
                0
            } else if off == 1 {
                let a = dst as i64;
                let b = src as i64;
                if a == i64::MIN && b == -1 {
                    i64::MIN as u64
                } else {
                    (a / b) as u64
                }
            } else {
                dst / src
            }
        }
        BPF_MOD => {
            if src == 0 {
                dst
            } else if off == 1 {
                let a = dst as i64;
                let b = src as i64;
                if a == i64::MIN && b == -1 {
                    0
                } else {
                    (a % b) as u64
                }
            } else {
                dst % src
            }
        }
        BPF_OR => dst | src,
        BPF_AND => dst & src,
        BPF_XOR => dst ^ src,
        BPF_LSH => dst.wrapping_shl((src & 63) as u32),
        BPF_RSH => dst.wrapping_shr((src & 63) as u32),
        BPF_ARSH => ((dst as i64).wrapping_shr((src & 63) as u32)) as u64,
        BPF_NEG => dst.wrapping_neg(),
        BPF_MOV => match off {
            8 => (src as i8) as i64 as u64,
            16 => (src as i16) as i64 as u64,
            32 => (src as i32) as i64 as u64,
            _ => src,
        },
        _ => dst,
    }
}

fn eval_alu32(op: u8, dst64: u64, src64: u64, off: i16) -> u64 {
    let dst = dst64 as u32;
    let src = src64 as u32;
    let res: u32 = match op {
        BPF_ADD => dst.wrapping_add(src),
        BPF_SUB => dst.wrapping_sub(src),
        BPF_MUL => dst.wrapping_mul(src),
        BPF_DIV => {
            if src == 0 {
                0
            } else if off == 1 {
                let a = dst as i32;
                let b = src as i32;
                if a == i32::MIN && b == -1 {
                    i32::MIN as u32
                } else {
                    (a / b) as u32
                }
            } else {
                dst / src
            }
        }
        BPF_MOD => {
            if src == 0 {
                dst
            } else if off == 1 {
                let a = dst as i32;
                let b = src as i32;
                if a == i32::MIN && b == -1 {
                    0
                } else {
                    (a % b) as u32
                }
            } else {
                dst % src
            }
        }
        BPF_OR => dst | src,
        BPF_AND => dst & src,
        BPF_XOR => dst ^ src,
        BPF_LSH => dst.wrapping_shl(src & 31),
        BPF_RSH => dst.wrapping_shr(src & 31),
        BPF_ARSH => ((dst as i32).wrapping_shr(src & 31)) as u32,
        BPF_NEG => dst.wrapping_neg(),
        BPF_MOV => match off {
            8 => (src as i8) as i32 as u32,
            16 => (src as i16) as i32 as u32,
            _ => src,
        },
        _ => dst,
    };
    res as u64
}

fn eval_cond(op: u8, is_jmp32: bool, a64: u64, b64: u64) -> bool {
    if is_jmp32 {
        let a = a64 as u32;
        let b = b64 as u32;
        match op {
            BPF_JEQ => a == b,
            BPF_JNE => a != b,
            BPF_JGT => a > b,
            BPF_JGE => a >= b,
            BPF_JLT => a < b,
            BPF_JLE => a <= b,
            BPF_JSGT => (a as i32) > (b as i32),
            BPF_JSGE => (a as i32) >= (b as i32),
            BPF_JSLT => (a as i32) < (b as i32),
            BPF_JSLE => (a as i32) <= (b as i32),
            BPF_JSET => (a & b) != 0,
            _ => false,
        }
    } else {
        match op {
            BPF_JEQ => a64 == b64,
            BPF_JNE => a64 != b64,
            BPF_JGT => a64 > b64,
            BPF_JGE => a64 >= b64,
            BPF_JLT => a64 < b64,
            BPF_JLE => a64 <= b64,
            BPF_JSGT => (a64 as i64) > (b64 as i64),
            BPF_JSGE => (a64 as i64) >= (b64 as i64),
            BPF_JSLT => (a64 as i64) < (b64 as i64),
            BPF_JSLE => (a64 as i64) <= (b64 as i64),
            BPF_JSET => (a64 & b64) != 0,
            _ => false,
        }
    }
}

/// Execute an RFC 9669 BPF program with bounded fuel, loop budgets, and kfunc dispatch.
pub fn execute<D: KfuncDispatcher>(
    insns: &[BpfInsn],
    env: &mut ExecContext<'_>,
    dispatcher: &mut D,
) -> Result<ExecResult, InterpError> {
    validate_program_encoding(insns).map_err(InterpError::Isa)?;

    let mut stack = vec![0u8; env.stack_size];
    let mut regs = [RegValue::Scalar(0); NUM_REGS];
    regs[BPF_REG_1 as usize] = RegValue::CtxPtr(0);
    regs[BPF_REG_FP as usize] = RegValue::StackPtr(0);

    let mut call_stack: Vec<(usize, [RegValue; NUM_REGS])> = Vec::new();
    let mut may_goto_budget = env.may_goto_budget;
    let mut timed_may_goto_budget = env.timed_may_goto_budget;
    let mut remaining_fuel = env.fuel;
    let mut pc = 0usize;

    loop {
        if remaining_fuel == 0 {
            return Err(InterpError::OutOfFuel);
        }
        remaining_fuel -= 1;

        let insn = *insns
            .get(pc)
            .ok_or(InterpError::Isa(IsaError::InvalidJumpTarget {
                pc,
                target: pc as i64,
            }))?;
        let class = insn.class();
        let dst = insn.dst_reg() as usize;
        let src = insn.src_reg() as usize;

        match class {
            BPF_LD => {
                let tail =
                    *insns
                        .get(pc + 1)
                        .ok_or(InterpError::Isa(IsaError::InvalidJumpTarget {
                            pc,
                            target: (pc + 1) as i64,
                        }))?;
                let imm64 = ((insn.imm as u32) as u64) | (((tail.imm as u32) as u64) << 32);
                regs[dst] = RegValue::Scalar(imm64);
                pc += 2;
            }
            BPF_LDX => {
                let size = insn.size_bytes();
                let sign_extend = insn.mode() == BPF_MEMSX;
                let off_delta = insn.off as i64;
                let val = match regs[src] {
                    RegValue::CtxPtr(base) => {
                        let off = base
                            .checked_add(off_delta)
                            .ok_or(InterpError::MemoryFault {
                                pc,
                                off: off_delta,
                                size,
                            })?;
                        read_le(env.ctx, off, size, sign_extend, pc)?
                    }
                    RegValue::ArenaPtr(base) => {
                        let off = base
                            .checked_add(off_delta)
                            .ok_or(InterpError::MemoryFault {
                                pc,
                                off: off_delta,
                                size,
                            })?;
                        read_le(env.arena, off, size, sign_extend, pc)?
                    }
                    RegValue::StackPtr(base) => {
                        let rel = base
                            .checked_add(off_delta)
                            .ok_or(InterpError::MemoryFault {
                                pc,
                                off: off_delta,
                                size,
                            })?;
                        let buf_off = (env.stack_size as i64)
                            .checked_add(rel)
                            .ok_or(InterpError::MemoryFault { pc, off: rel, size })?;
                        read_le(&stack, buf_off, size, sign_extend, pc)?
                    }
                    RegValue::Scalar(_) => return Err(InterpError::InvalidPointerOp { pc }),
                };
                regs[dst] = RegValue::Scalar(val);
                pc += 1;
            }
            BPF_ST | BPF_STX => {
                let size = insn.size_bytes();
                let off_delta = insn.off as i64;
                let src_val = if class == BPF_ST {
                    insn.imm as i64 as u64
                } else {
                    regs[src].as_u64()
                };
                let target = regs[dst];
                if insn.mode() == BPF_ATOMIC {
                    let is_w = insn.size() != BPF_DW;
                    let apply_atomic =
                        |buf: &mut [u8], off: i64| -> Result<(u64, u64), InterpError> {
                            let old = read_le(buf, off, size, false, pc)?;
                            let mask = if is_w { 0xFFFF_FFFF } else { u64::MAX };
                            let old_m = old & mask;
                            let src_m = src_val & mask;
                            let new_val = match insn.imm {
                                BPF_ATOMIC_ADD | 0x01 => old_m.wrapping_add(src_m),
                                BPF_ATOMIC_OR | 0x41 => old_m | src_m,
                                BPF_ATOMIC_AND | 0x51 => old_m & src_m,
                                BPF_ATOMIC_XOR | 0xA1 => old_m ^ src_m,
                                BPF_ATOMIC_XCHG => src_m,
                                BPF_ATOMIC_CMPXCHG => {
                                    let cmp = regs[BPF_REG_0 as usize].as_u64() & mask;
                                    if old_m == cmp { src_m } else { old_m }
                                }
                                _ => return Err(InterpError::InvalidPointerOp { pc }),
                            } & mask;
                            write_le(buf, off, size, new_val, pc)?;
                            Ok((old_m, new_val))
                        };
                    let (old, _) = match target {
                        RegValue::CtxPtr(base) => {
                            let off =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            apply_atomic(env.ctx, off)?
                        }
                        RegValue::ArenaPtr(base) => {
                            let off =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            apply_atomic(env.arena, off)?
                        }
                        RegValue::StackPtr(base) => {
                            let rel =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            let buf_off = (env.stack_size as i64)
                                .checked_add(rel)
                                .ok_or(InterpError::MemoryFault { pc, off: rel, size })?;
                            apply_atomic(&mut stack, buf_off)?
                        }
                        RegValue::Scalar(_) => return Err(InterpError::InvalidPointerOp { pc }),
                    };
                    if insn.imm == BPF_ATOMIC_CMPXCHG {
                        regs[BPF_REG_0 as usize] = RegValue::Scalar(old);
                    } else if (insn.imm & BPF_ATOMIC_FETCH) != 0 {
                        regs[src] = RegValue::Scalar(old);
                    }
                } else {
                    match target {
                        RegValue::CtxPtr(base) => {
                            let off =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            write_le(env.ctx, off, size, src_val, pc)?;
                        }
                        RegValue::ArenaPtr(base) => {
                            let off =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            write_le(env.arena, off, size, src_val, pc)?;
                        }
                        RegValue::StackPtr(base) => {
                            let rel =
                                base.checked_add(off_delta)
                                    .ok_or(InterpError::MemoryFault {
                                        pc,
                                        off: off_delta,
                                        size,
                                    })?;
                            let buf_off = (env.stack_size as i64)
                                .checked_add(rel)
                                .ok_or(InterpError::MemoryFault { pc, off: rel, size })?;
                            write_le(&mut stack, buf_off, size, src_val, pc)?;
                        }
                        RegValue::Scalar(_) => return Err(InterpError::InvalidPointerOp { pc }),
                    }
                }
                pc += 1;
            }
            BPF_ALU | BPF_ALU64 => {
                let is_64 = class == BPF_ALU64;
                let op = insn.op();
                if op == BPF_MOV && insn.source() == BPF_K && is_64 {
                    regs[dst] = RegValue::Scalar(insn.imm as i64 as u64);
                } else if op == BPF_MOV
                    && insn.source() == crate::isa::BPF_X
                    && insn.off == 0
                    && is_64
                {
                    regs[dst] = regs[src];
                } else if op == BPF_END {
                    let v = regs[dst].as_u64();
                    let is_be = insn.source() == BPF_TO_BE;
                    let res = match (is_64, is_be, insn.imm) {
                        (true, _, 16) => (v as u16).swap_bytes() as u64,
                        (true, _, 32) => (v as u32).swap_bytes() as u64,
                        (true, _, 64) => v.swap_bytes(),
                        (false, false, 16) => (v as u16).to_le() as u64,
                        (false, false, 32) => (v as u32).to_le() as u64,
                        (false, false, 64) => v.to_le(),
                        (false, true, 16) => (v as u16).to_be() as u64,
                        (false, true, 32) => (v as u32).to_be() as u64,
                        (false, true, 64) => v.to_be(),
                        _ => v,
                    };
                    regs[dst] = RegValue::Scalar(res);
                } else {
                    let rhs_val = if op == BPF_NEG {
                        0
                    } else if insn.source() == BPF_K {
                        insn.imm as i64 as u64
                    } else {
                        regs[src].as_u64()
                    };
                    if is_64 && (op == BPF_ADD || op == BPF_SUB) {
                        match regs[dst] {
                            RegValue::CtxPtr(base) => {
                                let d = rhs_val as i64;
                                let next = if op == BPF_ADD {
                                    base.checked_add(d)
                                } else {
                                    base.checked_sub(d)
                                }
                                .ok_or(InterpError::InvalidPointerOp { pc })?;
                                regs[dst] = RegValue::CtxPtr(next);
                                pc += 1;
                                continue;
                            }
                            RegValue::StackPtr(base) => {
                                let d = rhs_val as i64;
                                let next = if op == BPF_ADD {
                                    base.checked_add(d)
                                } else {
                                    base.checked_sub(d)
                                }
                                .ok_or(InterpError::InvalidPointerOp { pc })?;
                                regs[dst] = RegValue::StackPtr(next);
                                pc += 1;
                                continue;
                            }
                            RegValue::ArenaPtr(base) => {
                                let d = rhs_val as i64;
                                let next = if op == BPF_ADD {
                                    base.checked_add(d)
                                } else {
                                    base.checked_sub(d)
                                }
                                .ok_or(InterpError::InvalidPointerOp { pc })?;
                                regs[dst] = RegValue::ArenaPtr(next);
                                pc += 1;
                                continue;
                            }
                            RegValue::Scalar(_) => {}
                        }
                    }
                    let dst_val = regs[dst].as_u64();
                    let res = if is_64 {
                        eval_alu64(op, dst_val, rhs_val, insn.off)
                    } else {
                        eval_alu32(op, dst_val, rhs_val, insn.off)
                    };
                    regs[dst] = RegValue::Scalar(res);
                }
                pc += 1;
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
                        pc = compute_jump_target(pc, delta, insns.len())
                            .map_err(InterpError::Isa)?;
                    }
                    BPF_JCOND => {
                        let target = compute_jump_target(pc, insn.off as i64, insns.len())
                            .map_err(InterpError::Isa)?;
                        if insn.is_may_goto() {
                            if may_goto_budget > 0 {
                                may_goto_budget -= 1;
                                pc += 1;
                            } else {
                                pc = target;
                            }
                        } else if let Some(next_b) =
                            consume_timed_may_goto_budget(timed_may_goto_budget, insn.imm)
                        {
                            timed_may_goto_budget = next_b;
                            pc += 1;
                        } else {
                            pc = target;
                        }
                    }
                    BPF_EXIT => {
                        if let Some((ret_pc, saved)) = call_stack.pop() {
                            let r0 = regs[BPF_REG_0 as usize];
                            regs = saved;
                            regs[BPF_REG_0 as usize] = r0;
                            pc = ret_pc;
                        } else {
                            return Ok(ExecResult::Returned(regs[BPF_REG_0 as usize].as_u64()));
                        }
                    }
                    BPF_CALL => {
                        if insn.is_bpf_throw_call(env.bpf_throw_kfunc_id) {
                            return Ok(ExecResult::Threw(regs[BPF_REG_1 as usize].as_u64()));
                        }
                        let args = [
                            regs[1].as_u64(),
                            regs[2].as_u64(),
                            regs[3].as_u64(),
                            regs[4].as_u64(),
                            regs[5].as_u64(),
                        ];
                        match insn.src_reg() {
                            BPF_CALL_HELPER => {
                                let res = dispatcher.call_helper(insn.imm, args)?;
                                regs[BPF_REG_0 as usize] = RegValue::Scalar(res);
                                pc += 1;
                            }
                            BPF_PSEUDO_KFUNC_CALL => {
                                let res = dispatcher.call_kfunc(insn.imm as u32, args)?;
                                regs[BPF_REG_0 as usize] = RegValue::Scalar(res);
                                pc += 1;
                            }
                            BPF_PSEUDO_CALL => {
                                if call_stack.len() >= env.max_call_depth {
                                    return Err(InterpError::CallStackOverflow { pc });
                                }
                                let target = compute_jump_target(pc, insn.imm as i64, insns.len())
                                    .map_err(InterpError::Isa)?;
                                call_stack.push((pc + 1, regs));
                                pc = target;
                            }
                            _ => return Err(InterpError::InvalidPointerOp { pc }),
                        }
                    }
                    _ => {
                        let rhs = if insn.source() == BPF_K {
                            insn.imm as i64 as u64
                        } else {
                            regs[src].as_u64()
                        };
                        if eval_cond(op, is_jmp32, regs[dst].as_u64(), rhs) {
                            pc = compute_jump_target(pc, insn.off as i64, insns.len())
                                .map_err(InterpError::Isa)?;
                        } else {
                            pc += 1;
                        }
                    }
                }
            }
            _ => {
                return Err(InterpError::Isa(IsaError::InvalidOpcode {
                    pc,
                    code: insn.code,
                }));
            }
        }
    }
}
