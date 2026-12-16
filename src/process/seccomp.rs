//! Linux `seccomp(2)` classic BPF (`cBPF`) syscall filtering.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use libkernel::{
    error::{KernelError, Result},
    memory::address::{TUA, UA},
    proc::caps::CapabilitiesFlags,
};

use crate::{
    memory::uaccess::{UserCopyable, copy_from_user, copy_from_user_slice},
    sched::syscall_ctx::ProcessCtx,
};

pub const SECCOMP_MODE_DISABLED: u8 = 0;
pub const SECCOMP_MODE_STRICT: u8 = 1;
pub const SECCOMP_MODE_FILTER: u8 = 2;

const SECCOMP_SET_MODE_STRICT: usize = 0;
const SECCOMP_SET_MODE_FILTER: usize = 1;
const SECCOMP_GET_ACTION_AVAIL: usize = 2;

const SECCOMP_FILTER_FLAG_TSYNC: usize = 1 << 0;
const SECCOMP_FILTER_FLAG_SPEC_ALLOW: usize = 1 << 2;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: usize = 1 << 3;

const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const BPF_MAXINSNS: usize = 4096;
const MAX_INSNS_PER_PATH: usize = 32_768;
const BPF_MEMWORDS: usize = 16;
const SECCOMP_DATA_LEN: usize = 64;

// cBPF instruction classes & modes (`<linux/bpf_common.h>` / `<linux/filter.h>`).
const BPF_CLASS_MASK: u16 = 0x07;
const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;

const BPF_SIZE_MASK: u16 = 0x18;
const BPF_W: u16 = 0x00;
const BPF_MODE_MASK: u16 = 0xe0;
const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_MEM: u16 = 0x60;
const BPF_LEN: u16 = 0x80;

const BPF_SRC_MASK: u16 = 0x08;
const BPF_K: u16 = 0x00;
const BPF_X: u16 = 0x08;
const BPF_A: u16 = 0x10;

const BPF_OP_MASK: u16 = 0xf0;
const BPF_ADD: u16 = 0x00;
const BPF_SUB: u16 = 0x10;
const BPF_MUL: u16 = 0x20;
const BPF_DIV: u16 = 0x30;
const BPF_OR: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_LSH: u16 = 0x60;
const BPF_RSH: u16 = 0x70;
const BPF_NEG: u16 = 0x80;
const BPF_MOD: u16 = 0x90;
const BPF_XOR: u16 = 0xa0;

const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;

const BPF_TAX: u16 = 0x00;
const BPF_TXA: u16 = 0x80;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

unsafe impl UserCopyable for SockFilter {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFprog {
    pub len: u16,
    pub _pad: [u16; 3],
    pub filter: TUA<SockFilter>,
}

unsafe impl UserCopyable for SockFprog {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompVerdict {
    Allow,
    Errno(u32),
    Trap,
    KillThread,
    KillProcess,
}

#[derive(Clone, Copy)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub ip: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    fn read_word(&self, offset: u32) -> u32 {
        match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.ip as u32,
            12 => (self.ip >> 32) as u32,
            16..=60 if offset.is_multiple_of(4) => {
                let idx = ((offset - 16) / 8) as usize;
                let hi = ((offset - 16) % 8) != 0;
                let v = self.args[idx];
                if hi { (v >> 32) as u32 } else { v as u32 }
            }
            _ => 0,
        }
    }
}

fn action_precedence(raw: u32) -> u32 {
    match raw & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS => 0,
        SECCOMP_RET_KILL_THREAD => 1,
        SECCOMP_RET_TRAP => 2,
        SECCOMP_RET_ERRNO => 3,
        SECCOMP_RET_TRACE => 4,
        SECCOMP_RET_LOG => 5,
        SECCOMP_RET_ALLOW => 6,
        _ => 1,
    }
}

fn validate_filter(insns: &[SockFilter]) -> Result<()> {
    if insns.is_empty() || insns.len() > BPF_MAXINSNS {
        return Err(KernelError::InvalidValue);
    }

    for (pc, insn) in insns.iter().enumerate() {
        let class = insn.code & BPF_CLASS_MASK;
        match class {
            BPF_LD => {
                let mode = insn.code & BPF_MODE_MASK;
                let size = insn.code & BPF_SIZE_MASK;
                if size != BPF_W {
                    return Err(KernelError::InvalidValue);
                }
                match mode {
                    BPF_ABS => {
                        if insn.k as usize >= SECCOMP_DATA_LEN || !insn.k.is_multiple_of(4) {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    BPF_MEM => {
                        if insn.k as usize >= BPF_MEMWORDS {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    BPF_IMM | BPF_LEN => {}
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            BPF_LDX => {
                let mode = insn.code & BPF_MODE_MASK;
                let size = insn.code & BPF_SIZE_MASK;
                if size != BPF_W {
                    return Err(KernelError::InvalidValue);
                }
                match mode {
                    BPF_MEM if (insn.k as usize) < BPF_MEMWORDS => {}
                    BPF_IMM | BPF_LEN => {}
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            BPF_ST | BPF_STX => {
                if insn.code != class || insn.k as usize >= BPF_MEMWORDS {
                    return Err(KernelError::InvalidValue);
                }
            }
            BPF_ALU => {
                let op = insn.code & BPF_OP_MASK;
                let src = insn.code & BPF_SRC_MASK;
                if (insn.code & !(BPF_CLASS_MASK | BPF_OP_MASK | BPF_SRC_MASK)) != 0 {
                    return Err(KernelError::InvalidValue);
                }
                match op {
                    BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => {}
                    BPF_DIV | BPF_MOD => {
                        if src == BPF_K && insn.k == 0 {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    BPF_LSH | BPF_RSH => {
                        if src == BPF_K && insn.k >= 32 {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    BPF_NEG => {}
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            BPF_JMP => {
                let op = insn.code & BPF_OP_MASK;
                match op {
                    BPF_JA => {
                        let target = pc
                            .checked_add(1)
                            .and_then(|p| p.checked_add(insn.k as usize))
                            .ok_or(KernelError::InvalidValue)?;
                        if target >= insns.len() {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                        let t1 = pc + 1 + insn.jt as usize;
                        let t2 = pc + 1 + insn.jf as usize;
                        if t1 >= insns.len() || t2 >= insns.len() {
                            return Err(KernelError::InvalidValue);
                        }
                    }
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            BPF_RET => {
                let rval = insn.code & 0x18;
                if rval != BPF_K && rval != BPF_A {
                    return Err(KernelError::InvalidValue);
                }
            }
            BPF_MISC => {
                let mop = insn.code & 0xf8;
                if mop != BPF_TAX && mop != BPF_TXA {
                    return Err(KernelError::InvalidValue);
                }
            }
            _ => return Err(KernelError::InvalidValue),
        }
    }

    if (insns[insns.len() - 1].code & BPF_CLASS_MASK) != BPF_RET {
        return Err(KernelError::InvalidValue);
    }

    Ok(())
}

fn run_bpf(insns: &[SockFilter], data: &SeccompData) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS];
    let mut pc: usize = 0;

    while let Some(&insn) = insns.get(pc) {
        let class = insn.code & BPF_CLASS_MASK;
        match class {
            BPF_LD => {
                a = match insn.code & BPF_MODE_MASK {
                    BPF_ABS => data.read_word(insn.k),
                    BPF_IMM => insn.k,
                    BPF_LEN => SECCOMP_DATA_LEN as u32,
                    BPF_MEM => mem[insn.k as usize],
                    _ => return SECCOMP_RET_KILL_PROCESS,
                };
            }
            BPF_LDX => {
                x = match insn.code & BPF_MODE_MASK {
                    BPF_IMM => insn.k,
                    BPF_LEN => SECCOMP_DATA_LEN as u32,
                    BPF_MEM => mem[insn.k as usize],
                    _ => return SECCOMP_RET_KILL_PROCESS,
                };
            }
            BPF_ST => mem[insn.k as usize] = a,
            BPF_STX => mem[insn.k as usize] = x,
            BPF_ALU => {
                let rhs = if (insn.code & BPF_SRC_MASK) == BPF_X {
                    x
                } else {
                    insn.k
                };
                a = match insn.code & BPF_OP_MASK {
                    BPF_ADD => a.wrapping_add(rhs),
                    BPF_SUB => a.wrapping_sub(rhs),
                    BPF_MUL => a.wrapping_mul(rhs),
                    BPF_DIV => {
                        if rhs == 0 {
                            return SECCOMP_RET_KILL_PROCESS;
                        }
                        a / rhs
                    }
                    BPF_MOD => {
                        if rhs == 0 {
                            return SECCOMP_RET_KILL_PROCESS;
                        }
                        a % rhs
                    }
                    BPF_OR => a | rhs,
                    BPF_AND => a & rhs,
                    BPF_LSH => {
                        if rhs >= 32 {
                            return SECCOMP_RET_KILL_PROCESS;
                        }
                        a.wrapping_shl(rhs)
                    }
                    BPF_RSH => {
                        if rhs >= 32 {
                            return SECCOMP_RET_KILL_PROCESS;
                        }
                        a.wrapping_shr(rhs)
                    }
                    BPF_NEG => a.wrapping_neg(),
                    BPF_XOR => a ^ rhs,
                    _ => return SECCOMP_RET_KILL_PROCESS,
                };
            }
            BPF_JMP => {
                let op = insn.code & BPF_OP_MASK;
                if op == BPF_JA {
                    pc += 1 + insn.k as usize;
                    continue;
                }
                let rhs = if (insn.code & BPF_SRC_MASK) == BPF_X {
                    x
                } else {
                    insn.k
                };
                let cond = match op {
                    BPF_JEQ => a == rhs,
                    BPF_JGT => a > rhs,
                    BPF_JGE => a >= rhs,
                    BPF_JSET => (a & rhs) != 0,
                    _ => return SECCOMP_RET_KILL_PROCESS,
                };
                pc += 1 + if cond { insn.jt } else { insn.jf } as usize;
                continue;
            }
            BPF_RET => {
                return if (insn.code & 0x18) == BPF_A {
                    a
                } else {
                    insn.k
                };
            }
            BPF_MISC => {
                if (insn.code & 0xf8) == BPF_TAX {
                    x = a;
                } else {
                    a = x;
                }
            }
            _ => return SECCOMP_RET_KILL_PROCESS,
        }
        pc += 1;
    }

    SECCOMP_RET_KILL_PROCESS
}

fn is_strict_allowed_syscall(nr: i32) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        matches!(nr, 0 | 1 | 15 | 60 | 231)
    }
    #[cfg(target_arch = "aarch64")]
    {
        matches!(nr, 63 | 64 | 93 | 94 | 139)
    }
}

/// Evaluates any seccomp mode/filters active on the current task.
pub fn evaluate(ctx: &ProcessCtx, data: SeccompData) -> SeccompVerdict {
    let task = ctx.shared();
    let mode = task.seccomp_mode.load(Ordering::Acquire);
    match mode {
        SECCOMP_MODE_DISABLED => SeccompVerdict::Allow,
        SECCOMP_MODE_STRICT => {
            if is_strict_allowed_syscall(data.nr) {
                SeccompVerdict::Allow
            } else {
                SeccompVerdict::KillThread
            }
        }
        SECCOMP_MODE_FILTER => {
            let filters = task.seccomp_filters.lock_save_irq().clone();
            let mut winning = SECCOMP_RET_ALLOW;
            for filter in &filters {
                let res = run_bpf(filter, &data);
                if action_precedence(res) < action_precedence(winning) {
                    winning = res;
                }
            }
            match winning & SECCOMP_RET_ACTION_FULL {
                SECCOMP_RET_ALLOW | SECCOMP_RET_LOG | SECCOMP_RET_TRACE => SeccompVerdict::Allow,
                SECCOMP_RET_ERRNO => SeccompVerdict::Errno(winning & SECCOMP_RET_DATA),
                SECCOMP_RET_TRAP => SeccompVerdict::Trap,
                SECCOMP_RET_KILL_PROCESS => SeccompVerdict::KillProcess,
                _ => SeccompVerdict::KillThread,
            }
        }
        _ => SeccompVerdict::KillProcess,
    }
}

pub fn enable_strict_mode(ctx: &ProcessCtx) -> Result<()> {
    let task = ctx.shared();
    let cur = task.seccomp_mode.load(Ordering::Acquire);
    if cur != SECCOMP_MODE_DISABLED && cur != SECCOMP_MODE_STRICT {
        return Err(KernelError::InvalidValue);
    }
    task.seccomp_mode
        .store(SECCOMP_MODE_STRICT, Ordering::Release);
    Ok(())
}

pub async fn install_filter_from_user(ctx: &ProcessCtx, prog_ptr: TUA<SockFprog>) -> Result<()> {
    if prog_ptr.is_null() {
        return Err(KernelError::Fault);
    }

    let task = ctx.shared();
    let has_privs = {
        let nnp = task.no_new_privs.load(Ordering::Acquire);
        let cap_admin = task
            .creds
            .lock_save_irq()
            .caps()
            .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
        nnp || cap_admin
    };
    if !has_privs {
        return Err(KernelError::NotPermitted);
    }

    let mode = task.seccomp_mode.load(Ordering::Acquire);
    if mode == SECCOMP_MODE_STRICT {
        return Err(KernelError::InvalidValue);
    }

    let prog = copy_from_user(prog_ptr).await?;
    let count = prog.len as usize;
    if count == 0 || count > BPF_MAXINSNS || prog.filter.is_null() {
        return Err(KernelError::InvalidValue);
    }

    let byte_len = count * core::mem::size_of::<SockFilter>();
    let mut raw = alloc::vec![0u8; byte_len];
    copy_from_user_slice(UA::from_value(prog.filter.value()), &mut raw).await?;

    let mut insns = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<{ core::mem::size_of::<SockFilter>() }>().0 {
        insns.push(SockFilter {
            code: u16::from_ne_bytes([chunk[0], chunk[1]]),
            jt: chunk[2],
            jf: chunk[3],
            k: u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
        });
    }

    validate_filter(&insns)?;

    let mut filters = task.seccomp_filters.lock_save_irq();
    let total_insns: usize = filters.iter().map(|f| f.len()).sum::<usize>() + insns.len();
    if total_insns > MAX_INSNS_PER_PATH {
        return Err(KernelError::NoMemory);
    }
    filters.push(Arc::new(insns));
    task.seccomp_mode
        .store(SECCOMP_MODE_FILTER, Ordering::Release);
    Ok(())
}

pub async fn sys_seccomp(
    ctx: &ProcessCtx,
    operation: usize,
    flags: usize,
    args: usize,
) -> Result<usize> {
    match operation {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args != 0 {
                return Err(KernelError::InvalidValue);
            }
            enable_strict_mode(ctx)?;
            Ok(0)
        }
        SECCOMP_SET_MODE_FILTER => {
            if (flags & !(SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_SPEC_ALLOW)) != 0
                || (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0
            {
                return Err(KernelError::InvalidValue);
            }
            install_filter_from_user(ctx, TUA::from_value(args)).await?;
            Ok(0)
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 || args == 0 {
                return Err(KernelError::InvalidValue);
            }
            let action = copy_from_user(TUA::<u32>::from_value(args)).await?;
            match action {
                SECCOMP_RET_KILL_PROCESS
                | SECCOMP_RET_KILL_THREAD
                | SECCOMP_RET_TRAP
                | SECCOMP_RET_ERRNO
                | SECCOMP_RET_TRACE
                | SECCOMP_RET_LOG
                | SECCOMP_RET_ALLOW => Ok(0),
                _ => Err(KernelError::NotSupported),
            }
        }
        _ => Err(KernelError::InvalidValue),
    }
}
