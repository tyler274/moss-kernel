//! Pure `#![no_std]` `#![forbid(unsafe_code)]` cBPF `seccomp` filter verifier,
//! monotone filter-stacking evaluator, and ABI-confusion guard (`M7.8e-part2`).

use crate::SecurityError;

/// Maximum cBPF instructions per seccomp filter (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;
/// Number of 32-bit cBPF scratch memory words (`BPF_MEMWORDS`).
pub const BPF_MEMWORDS: usize = 16;
/// Size of Linux `struct seccomp_data` in bytes.
pub const SECCOMP_DATA_LEN: u32 = 64;

/// `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// x86_64 x32 ABI syscall flag (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// cBPF instruction classes.
pub const BPF_LD: u16 = 0x00;
/// cBPF load into index register `X`.
pub const BPF_LDX: u16 = 0x01;
/// cBPF store from accumulator `A`.
pub const BPF_ST: u16 = 0x02;
/// cBPF store from index register `X`.
pub const BPF_STX: u16 = 0x03;
/// cBPF arithmetic/logic class.
pub const BPF_ALU: u16 = 0x04;
/// cBPF jump class.
pub const BPF_JMP: u16 = 0x05;
/// cBPF return class.
pub const BPF_RET: u16 = 0x06;
/// cBPF misc class (`TAX` / `TXA`).
pub const BPF_MISC: u16 = 0x07;

/// cBPF 32-bit word operand size.
pub const BPF_W: u16 = 0x00;
/// cBPF immediate addressing mode.
pub const BPF_IMM: u16 = 0x00;
/// cBPF absolute packet/data offset mode.
pub const BPF_ABS: u16 = 0x20;
/// cBPF indirect offset mode.
pub const BPF_IND: u16 = 0x40;
/// cBPF scratch memory mode.
pub const BPF_MEM: u16 = 0x60;
/// cBPF data length mode.
pub const BPF_LEN: u16 = 0x80;

/// ALU add.
pub const BPF_ADD: u16 = 0x00;
/// ALU subtract.
pub const BPF_SUB: u16 = 0x10;
/// ALU multiply.
pub const BPF_MUL: u16 = 0x20;
/// ALU divide.
pub const BPF_DIV: u16 = 0x30;
/// ALU bitwise OR.
pub const BPF_OR: u16 = 0x40;
/// ALU bitwise AND.
pub const BPF_AND: u16 = 0x50;
/// ALU left shift.
pub const BPF_LSH: u16 = 0x60;
/// ALU right shift.
pub const BPF_RSH: u16 = 0x70;
/// ALU negate.
pub const BPF_NEG: u16 = 0x80;
/// ALU modulo.
pub const BPF_MOD: u16 = 0x90;
/// ALU bitwise XOR.
pub const BPF_XOR: u16 = 0xA0;

/// Jump always.
pub const BPF_JA: u16 = 0x00;
/// Jump if equal.
pub const BPF_JEQ: u16 = 0x10;
/// Jump if greater than.
pub const BPF_JGT: u16 = 0x20;
/// Jump if greater or equal.
pub const BPF_JGE: u16 = 0x30;
/// Jump if bitwise AND non-zero.
pub const BPF_JSET: u16 = 0x40;

/// Operand source: immediate `k`.
pub const BPF_K: u16 = 0x00;
/// Operand source: index register `X`.
pub const BPF_X: u16 = 0x08;
/// Return source: accumulator `A`.
pub const BPF_A: u16 = 0x10;

/// Misc `X = A`.
pub const BPF_TAX: u16 = 0x00;
/// Misc `A = X`.
pub const BPF_TXA: u16 = 0x80;

/// Seccomp return action mask.
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000;
/// Seccomp return data mask.
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;
/// Kill entire process immediately.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Kill offending thread.
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
/// Deliver `SIGSYS`.
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
/// Return `-errno` (`k & 0xFFFF`).
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// Notify userspace supervisor.
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7FC0_0000;
/// Notify ptrace tracer.
pub const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
/// Allow and log syscall.
pub const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
/// Allow syscall.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// One classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    /// Opcode (`class | size/op | mode/src`).
    pub code: u16,
    /// Jump-true relative offset.
    pub jt: u8,
    /// Jump-false relative offset.
    pub jf: u8,
    /// 32-bit immediate / offset / jump constant.
    pub k: u32,
}

/// Linux `struct seccomp_data` passed to cBPF filters (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    /// System call number.
    pub nr: i32,
    /// `AUDIT_ARCH_*` architecture identifier.
    pub arch: u32,
    /// User instruction pointer at syscall entry.
    pub instruction_pointer: u64,
    /// Up to 6 system call register arguments.
    pub args: [u64; 6],
}

impl SeccompData {
    /// Reads a 4-byte-aligned 32-bit word at `offset` (`0..64`) in little-endian order.
    #[inline]
    pub const fn read_word(&self, offset: u32) -> Option<u32> {
        if offset >= SECCOMP_DATA_LEN || (offset & 0x3) != 0 {
            return None;
        }
        let val = match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.instruction_pointer as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            16 => self.args[0] as u32,
            20 => (self.args[0] >> 32) as u32,
            24 => self.args[1] as u32,
            28 => (self.args[1] >> 32) as u32,
            32 => self.args[2] as u32,
            36 => (self.args[2] >> 32) as u32,
            40 => self.args[3] as u32,
            44 => (self.args[3] >> 32) as u32,
            48 => self.args[4] as u32,
            52 => (self.args[4] >> 32) as u32,
            56 => self.args[5] as u32,
            60 => (self.args[5] >> 32) as u32,
            _ => return None,
        };
        Some(val)
    }
}

/// Validates a raw `(raw_arch, raw_nr)` against `expected_arch`, rejecting
/// architecture mismatches, non-zero upper 32-bit syscall bits, and x32
/// (`__X32_SYSCALL_BIT`) ABI confusion on `x86_64`.
#[inline]
pub const fn validate_abi_syscall(
    expected_arch: u32,
    raw_arch: u32,
    raw_nr: u64,
) -> Result<u32, SecurityError> {
    if expected_arch != AUDIT_ARCH_X86_64 && expected_arch != AUDIT_ARCH_AARCH64 {
        return Err(SecurityError::Eperm);
    }
    if raw_arch != expected_arch {
        return Err(SecurityError::Eperm);
    }
    if raw_nr > (u32::MAX as u64) {
        return Err(SecurityError::Eperm);
    }
    let nr = raw_nr as u32;
    if (nr & X32_SYSCALL_BIT) != 0 {
        return Err(SecurityError::Eperm);
    }
    Ok(nr)
}

/// Structured representation of a seccomp/cBPF filter verdict.
///
/// Unknown action bits fail closed to [`Self::KillProcess`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompAction {
    /// Terminate the entire process (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
    /// Terminate the offending thread (`SECCOMP_RET_KILL_THREAD`).
    KillThread,
    /// Deliver `SIGSYS` (`SECCOMP_RET_TRAP | data`).
    Trap(u16),
    /// Return `-errno` (`SECCOMP_RET_ERRNO | errno`).
    Errno(u16),
    /// Notify userspace supervisor (`SECCOMP_RET_USER_NOTIF`).
    UserNotif,
    /// Notify ptrace tracer (`SECCOMP_RET_TRACE | data`).
    Trace(u16),
    /// Allow and audit-log (`SECCOMP_RET_LOG`).
    Log,
    /// Allow unconditionally (`SECCOMP_RET_ALLOW`).
    Allow,
}

impl SeccompAction {
    /// Decodes a raw `SECCOMP_RET_*` word, failing closed to
    /// [`Self::KillProcess`] for any unknown action bits.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        let data = (raw & SECCOMP_RET_DATA) as u16;
        match raw & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_KILL_PROCESS => Self::KillProcess,
            SECCOMP_RET_KILL_THREAD => Self::KillThread,
            SECCOMP_RET_TRAP => Self::Trap(data),
            SECCOMP_RET_ERRNO => Self::Errno(data),
            SECCOMP_RET_USER_NOTIF => Self::UserNotif,
            SECCOMP_RET_TRACE => Self::Trace(data),
            SECCOMP_RET_LOG => Self::Log,
            SECCOMP_RET_ALLOW => Self::Allow,
            _ => Self::KillProcess,
        }
    }

    /// Encodes this verdict back into a raw `SECCOMP_RET_*` word.
    #[inline]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::KillThread => SECCOMP_RET_KILL_THREAD,
            Self::Trap(data) => SECCOMP_RET_TRAP | (data as u32),
            Self::Errno(errno) => SECCOMP_RET_ERRNO | (errno as u32),
            Self::UserNotif => SECCOMP_RET_USER_NOTIF,
            Self::Trace(data) => SECCOMP_RET_TRACE | (data as u32),
            Self::Log => SECCOMP_RET_LOG,
            Self::Allow => SECCOMP_RET_ALLOW,
        }
    }

    /// Returns the privilege rank of this action (`0` = most restrictive).
    #[inline]
    pub const fn rank(self) -> u8 {
        action_rank(self.to_raw())
    }

    /// Returns `true` if this action permits execution (`Allow` or `Log`).
    #[inline]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow | Self::Log)
    }

    /// Combines two actions monotonically, keeping the more restrictive verdict.
    #[inline]
    pub const fn stack(self, other: Self) -> Self {
        Self::from_raw(stack_results(self.to_raw(), other.to_raw()))
    }
}

/// Returns the privilege rank of a raw seccomp verdict (`0` = most restrictive
/// `KILL_PROCESS`, `7` = least restrictive `ALLOW`). Unknown actions rank `0`.
#[inline]
pub const fn action_rank(raw: u32) -> u8 {
    match raw & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS => 0,
        SECCOMP_RET_KILL_THREAD => 1,
        SECCOMP_RET_TRAP => 2,
        SECCOMP_RET_ERRNO => 3,
        SECCOMP_RET_USER_NOTIF => 4,
        SECCOMP_RET_TRACE => 5,
        SECCOMP_RET_LOG => 6,
        SECCOMP_RET_ALLOW => 7,
        _ => 0,
    }
}

/// Combines two stacked seccomp filter verdicts monotonically, strictly picking
/// the minimum-privilege (most restrictive) action.
#[inline]
pub const fn stack_results(a: u32, b: u32) -> u32 {
    let ra = action_rank(a);
    let rb = action_rank(b);
    if ra < rb {
        a
    } else if rb < ra {
        b
    } else if a <= b {
        a
    } else {
        b
    }
}

/// Validates a cBPF seccomp program for:
/// - non-empty length `<= BPF_MAXINSNS` (`4096`),
/// - only valid cBPF opcodes & `SeccompData` 4-byte-aligned bounds,
/// - forward-only acyclic jumps strictly within `0..insns.len()`,
/// - guaranteed `BPF_RET` termination on every reachable path,
/// - scratch register (`M[0..16]`) initialized on all reaching paths before read.
pub fn validate_program(insns: &[SockFilter]) -> Result<(), SecurityError> {
    if insns.is_empty() || insns.len() > BPF_MAXINSNS {
        return Err(SecurityError::Einval);
    }

    let mut reachable = [0u64; BPF_MAXINSNS / 64];
    let mut init_masks = [0xFFFFu16; BPF_MAXINSNS];
    reachable[0] |= 1u64;
    init_masks[0] = 0;

    let mut pc = 0usize;
    while pc < insns.len() {
        let is_reachable = (reachable[pc >> 6] & (1u64 << (pc & 63))) != 0;
        if !is_reachable {
            // Still validate unreachable instruction encoding so dead code cannot
            // hide malformed opcodes or out-of-range jumps.
            validate_insn_encoding(pc, insns[pc], insns.len())?;
            pc += 1;
            continue;
        }

        let insn = insns[pc];
        validate_insn_encoding(pc, insn, insns.len())?;

        let mut out_mask = init_masks[pc];
        let class = insn.code & 0x07;

        match class {
            BPF_LD | BPF_LDX => {
                let mode = insn.code & 0xE0;
                if mode == BPF_MEM {
                    let slot = insn.k as usize;
                    if (out_mask & (1u16 << slot)) == 0 {
                        return Err(SecurityError::Einval);
                    }
                }
                let next = pc + 1;
                if next >= insns.len() {
                    return Err(SecurityError::Einval);
                }
                reachable[next >> 6] |= 1u64 << (next & 63);
                init_masks[next] &= out_mask;
            }
            BPF_ST | BPF_STX => {
                out_mask |= 1u16 << (insn.k as usize);
                let next = pc + 1;
                if next >= insns.len() {
                    return Err(SecurityError::Einval);
                }
                reachable[next >> 6] |= 1u64 << (next & 63);
                init_masks[next] &= out_mask;
            }
            BPF_ALU | BPF_MISC => {
                let next = pc + 1;
                if next >= insns.len() {
                    return Err(SecurityError::Einval);
                }
                reachable[next >> 6] |= 1u64 << (next & 63);
                init_masks[next] &= out_mask;
            }
            BPF_JMP => {
                let op = insn.code & 0xF0;
                if op == BPF_JA {
                    let target = pc + 1 + (insn.k as usize);
                    reachable[target >> 6] |= 1u64 << (target & 63);
                    init_masks[target] &= out_mask;
                } else {
                    let t = pc + 1 + (insn.jt as usize);
                    let f = pc + 1 + (insn.jf as usize);
                    reachable[t >> 6] |= 1u64 << (t & 63);
                    init_masks[t] &= out_mask;
                    reachable[f >> 6] |= 1u64 << (f & 63);
                    init_masks[f] &= out_mask;
                }
            }
            BPF_RET => {}
            _ => return Err(SecurityError::Einval),
        }

        pc += 1;
    }

    Ok(())
}

const fn validate_insn_encoding(
    pc: usize,
    insn: SockFilter,
    total_len: usize,
) -> Result<(), SecurityError> {
    if (insn.code & !0xFF) != 0 {
        return Err(SecurityError::Einval);
    }
    let class = insn.code & 0x07;
    match class {
        BPF_LD | BPF_LDX => {
            let size = insn.code & 0x18;
            let mode = insn.code & 0xE0;
            if size != BPF_W {
                return Err(SecurityError::Einval);
            }
            match mode {
                BPF_IMM | BPF_LEN => Ok(()),
                BPF_ABS => {
                    if class == BPF_LDX || insn.k >= SECCOMP_DATA_LEN || (insn.k & 0x3) != 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                BPF_MEM => {
                    if (insn.k as usize) >= BPF_MEMWORDS {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                BPF_IND => Err(SecurityError::Einval),
                _ => Err(SecurityError::Einval),
            }
        }
        BPF_ST | BPF_STX => {
            if insn.code != class || (insn.k as usize) >= BPF_MEMWORDS {
                Err(SecurityError::Einval)
            } else {
                Ok(())
            }
        }
        BPF_ALU => {
            let op = insn.code & 0xF0;
            let src = insn.code & 0x08;
            match op {
                BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => Ok(()),
                BPF_LSH | BPF_RSH => {
                    if src == BPF_K && insn.k >= 32 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                BPF_NEG => {
                    if src != 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                BPF_DIV | BPF_MOD => {
                    if src == BPF_K && insn.k == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                _ => Err(SecurityError::Einval),
            }
        }
        BPF_JMP => {
            let op = insn.code & 0xF0;
            let src = insn.code & 0x08;
            match op {
                BPF_JA => {
                    if src != 0 {
                        return Err(SecurityError::Einval);
                    }
                    let Some(next) = pc.checked_add(1) else {
                        return Err(SecurityError::Einval);
                    };
                    let Some(target) = next.checked_add(insn.k as usize) else {
                        return Err(SecurityError::Einval);
                    };
                    if target >= total_len {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                    let t = pc + 1 + (insn.jt as usize);
                    let f = pc + 1 + (insn.jf as usize);
                    if t >= total_len || f >= total_len {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                }
                _ => Err(SecurityError::Einval),
            }
        }
        BPF_RET => {
            let src = insn.code & 0x18;
            if (insn.code & !0x1F) != 0 || (src != BPF_K && src != BPF_A) {
                Err(SecurityError::Einval)
            } else {
                Ok(())
            }
        }
        BPF_MISC => {
            if insn.code == (BPF_MISC | BPF_TAX) || insn.code == (BPF_MISC | BPF_TXA) {
                Ok(())
            } else {
                Err(SecurityError::Einval)
            }
        }
        _ => Err(SecurityError::Einval),
    }
}

/// A pre-validated cBPF seccomp program that can be evaluated per syscall with
/// O(1) kernel stack (no re-validation on the hot syscall path).
#[derive(Clone, Copy, Debug)]
pub struct ValidatedSeccompProgram<'a> {
    insns: &'a [SockFilter],
}

impl<'a> ValidatedSeccompProgram<'a> {
    /// Validates `insns` once and wraps it for O(1)-stack syscall evaluation.
    pub fn validate_and_wrap(insns: &'a [SockFilter]) -> Result<Self, SecurityError> {
        validate_program(insns)?;
        Ok(Self { insns })
    }

    /// Evaluates the pre-validated cBPF program against `data` using O(1) stack.
    pub fn eval(&self, data: &SeccompData) -> Result<u32, SecurityError> {
        eval_validated(self.insns, data)
    }
}

/// Validates and executes a cBPF seccomp program against `data`.
pub fn run_program(insns: &[SockFilter], data: &SeccompData) -> Result<u32, SecurityError> {
    ValidatedSeccompProgram::validate_and_wrap(insns)?.eval(data)
}

fn eval_validated(insns: &[SockFilter], data: &SeccompData) -> Result<u32, SecurityError> {
    let mut a = 0u32;
    let mut x = 0u32;
    let mut mem = [0u32; BPF_MEMWORDS];
    let mut pc = 0usize;

    while pc < insns.len() {
        let insn = insns[pc];
        let class = insn.code & 0x07;
        match class {
            BPF_LD => {
                a = match insn.code & 0xE0 {
                    BPF_IMM => insn.k,
                    BPF_ABS => data.read_word(insn.k).ok_or(SecurityError::Einval)?,
                    BPF_MEM => mem[insn.k as usize],
                    BPF_LEN => SECCOMP_DATA_LEN,
                    _ => return Err(SecurityError::Einval),
                };
                pc += 1;
            }
            BPF_LDX => {
                x = match insn.code & 0xE0 {
                    BPF_IMM => insn.k,
                    BPF_MEM => mem[insn.k as usize],
                    BPF_LEN => SECCOMP_DATA_LEN,
                    _ => return Err(SecurityError::Einval),
                };
                pc += 1;
            }
            BPF_ST => {
                mem[insn.k as usize] = a;
                pc += 1;
            }
            BPF_STX => {
                mem[insn.k as usize] = x;
                pc += 1;
            }
            BPF_ALU => {
                let rhs = if (insn.code & 0x08) == BPF_X {
                    x
                } else {
                    insn.k
                };
                a = match insn.code & 0xF0 {
                    BPF_ADD => a.wrapping_add(rhs),
                    BPF_SUB => a.wrapping_sub(rhs),
                    BPF_MUL => a.wrapping_mul(rhs),
                    BPF_DIV => {
                        if rhs == 0 {
                            return Ok(SECCOMP_RET_KILL_PROCESS);
                        }
                        a / rhs
                    }
                    BPF_MOD => {
                        if rhs == 0 {
                            return Ok(SECCOMP_RET_KILL_PROCESS);
                        }
                        a % rhs
                    }
                    BPF_OR => a | rhs,
                    BPF_AND => a & rhs,
                    BPF_LSH => a.wrapping_shl(rhs & 31),
                    BPF_RSH => a.wrapping_shr(rhs & 31),
                    BPF_XOR => a ^ rhs,
                    BPF_NEG => a.wrapping_neg(),
                    _ => return Err(SecurityError::Einval),
                };
                pc += 1;
            }
            BPF_JMP => {
                let op = insn.code & 0xF0;
                if op == BPF_JA {
                    pc += 1 + (insn.k as usize);
                } else {
                    let rhs = if (insn.code & 0x08) == BPF_X {
                        x
                    } else {
                        insn.k
                    };
                    let take = match op {
                        BPF_JEQ => a == rhs,
                        BPF_JGT => a > rhs,
                        BPF_JGE => a >= rhs,
                        BPF_JSET => (a & rhs) != 0,
                        _ => return Err(SecurityError::Einval),
                    };
                    pc += 1 + if take {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
            }
            BPF_RET => {
                return Ok(if (insn.code & 0x18) == BPF_A {
                    a
                } else {
                    insn.k
                });
            }
            BPF_MISC => {
                if insn.code == (BPF_MISC | BPF_TAX) {
                    x = a;
                } else {
                    a = x;
                }
                pc += 1;
            }
            _ => return Err(SecurityError::Einval),
        }
    }

    Err(SecurityError::Einval)
}
