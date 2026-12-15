//! x86_64 Linux `user_regs_struct` layout for `PTRACE_GETREGSET`.

use crate::memory::uaccess::UserCopyable;

use super::exceptions::X86_64ExceptionState;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct X86_64PtraceGpRegs {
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
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

const _: () = {
    assert!(size_of::<X86_64PtraceGpRegs>() == 27 * 8);
};

// SAFETY: `X86_64PtraceGpRegs` is `#[repr(C)]` with exclusively `u64` fields
// and no padding bytes, matching the Linux x86_64 `user_regs_struct` ABI.
unsafe impl UserCopyable for X86_64PtraceGpRegs {}

impl From<&X86_64ExceptionState> for X86_64PtraceGpRegs {
    fn from(value: &X86_64ExceptionState) -> Self {
        Self {
            r15: value.r15,
            r14: value.r14,
            r13: value.r13,
            r12: value.r12,
            rbp: value.rbp,
            rbx: value.rbx,
            r11: value.r11,
            r10: value.r10,
            r9: value.r9,
            r8: value.r8,
            rax: value.rax,
            rcx: value.rcx,
            rdx: value.rdx,
            rsi: value.rsi,
            rdi: value.rdi,
            orig_rax: value.orig_rax,
            rip: value.rip,
            cs: value.cs,
            eflags: value.rflags,
            rsp: value.rsp,
            ss: value.ss,
            fs_base: value.fs_base,
            gs_base: 0,
            ds: 0,
            es: 0,
            fs: 0,
            gs: 0,
        }
    }
}
