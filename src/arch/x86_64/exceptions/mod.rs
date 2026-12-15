//! x86_64 exception and syscall saved register frame.

use core::fmt::Display;

/// Saved CPU register state across x86_64 interrupts, exceptions, and syscalls.
///
/// Layout mirrors the Linux x86_64 `pt_regs` convention so signal frames and
/// ptrace regsets map directly onto it.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct X86_64ExceptionState {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
}

const _: () = {
    assert!(size_of::<X86_64ExceptionState>().is_multiple_of(16));
};

impl crate::arch::UserContextOps for X86_64ExceptionState {
    fn set_return_value(&mut self, val: usize) {
        self.rax = val as u64;
    }

    fn set_tls(&mut self, tls: usize) {
        self.fs_base = tls as u64;
    }

    fn set_stack_pointer(&mut self, sp: usize) {
        self.rsp = sp as u64;
    }
}

impl Display for X86_64ExceptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "RAX: 0x{:016x}, RBX: 0x{:016x}", self.rax, self.rbx)?;
        writeln!(f, "RCX: 0x{:016x}, RDX: 0x{:016x}", self.rcx, self.rdx)?;
        writeln!(f, "RSI: 0x{:016x}, RDI: 0x{:016x}", self.rsi, self.rdi)?;
        writeln!(f, "RBP: 0x{:016x}, RSP: 0x{:016x}", self.rbp, self.rsp)?;
        writeln!(f, "R8:  0x{:016x}, R9:  0x{:016x}", self.r8, self.r9)?;
        writeln!(f, "R10: 0x{:016x}, R11: 0x{:016x}", self.r10, self.r11)?;
        writeln!(f, "R12: 0x{:016x}, R13: 0x{:016x}", self.r12, self.r13)?;
        writeln!(f, "R14: 0x{:016x}, R15: 0x{:016x}", self.r14, self.r15)?;
        writeln!(
            f,
            "RIP: 0x{:016x}, CS: 0x{:04x}, RFLAGS: 0x{:016x}, SS: 0x{:04x}",
            self.rip, self.cs, self.rflags, self.ss
        )
    }
}
