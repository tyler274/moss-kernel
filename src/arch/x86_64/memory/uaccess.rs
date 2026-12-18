//! x86_64 async fault-catching `uaccess` (`copy_from_user`, `copy_to_user`,
//! `copy_strn_from_user`, `try_copy_from_user`) backed by `.exception_fixups`.

use alloc::boxed::Box;
use core::{
    arch::{asm, global_asm},
    future::Future,
    mem::transmute,
    pin::Pin,
    task::{Context, Poll},
};

use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
};
use log::error;

global_asm!(include_str!("uaccess.S"), options(att_syntax));

/// Exclusive upper bound of canonical 48-bit lower-half user virtual addresses.
pub const USER_VA_LIMIT: usize = 0x0000_8000_0000_0000;

type Fut = dyn Future<Output = Result<()>> + Send;

/// Returns `true` iff `[addr, addr + len)` lies completely within canonical user space.
#[inline]
pub fn user_range_valid(addr: usize, len: usize) -> bool {
    if addr == 0 && len == 0 {
        return true;
    }
    libkernel_security::uaccess::validate_user_slice(addr as u64, len).is_ok()
}

#[derive(Debug)]
pub enum UAccessResult {
    Ok = 0,
    AbortDenied = 1,
    AbortDeferred = 2,
}

impl From<u64> for UAccessResult {
    fn from(value: u64) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::AbortDenied,
            2 => Self::AbortDeferred,
            v => {
                error!("Unknown exit status from x86_64 uaccess fault handler: {v}");
                Self::AbortDenied
            }
        }
    }
}

fn poll_uaccess<F>(
    deferred_fault: &mut Option<Pin<Box<Fut>>>,
    bytes_copied: &mut usize,
    cx: &mut Context<'_>,
    mut do_copy: F,
) -> Poll<Result<usize>>
where
    F: FnMut(usize) -> (UAccessResult, usize, usize, usize),
{
    loop {
        if let Some(mut fut) = deferred_fault.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Err(_)) => return Poll::Ready(Err(KernelError::Fault)),
                Poll::Ready(Ok(())) => {}
                Poll::Pending => {
                    *deferred_fault = Some(fut);
                    return Poll::Pending;
                }
            }
        }

        let (status, work_ptr, work_vtable, new_bytes_copied) = do_copy(*bytes_copied);
        match status {
            UAccessResult::Ok => return Poll::Ready(Ok(new_bytes_copied)),
            UAccessResult::AbortDenied => return Poll::Ready(Err(KernelError::Fault)),
            UAccessResult::AbortDeferred => {
                *bytes_copied = new_bytes_copied;
                let ptr: *mut Fut =
                    unsafe { transmute((work_ptr as *mut (), work_vtable as *const ())) };
                *deferred_fault = Some(unsafe { Box::into_pin(Box::from_raw(ptr)) });
            }
        }
    }
}

fn do_copy_from_user(
    src: UA,
    dst: *mut (),
    len: usize,
    mut bytes_copied: usize,
) -> (UAccessResult, usize, usize, usize) {
    if !user_range_valid(src.value(), len) {
        return (UAccessResult::AbortDenied, 0, 0, bytes_copied);
    }

    super::tlb::flush_if_pending();

    let status: u64;
    let work_ptr: usize;
    let work_vtable: usize;

    unsafe {
        asm!(
            "call __x86_64_copy_from_user",
            inout("rdi") src.value() => work_ptr,
            inout("rsi") dst.addr() => work_vtable,
            inout("rdx") bytes_copied,
            inout("rcx") len => _,
            lateout("rax") status,
            out("r8") _,
            out("r9") _,
            out("r10") _,
        );
    }

    (
        UAccessResult::from(status),
        work_ptr,
        work_vtable,
        bytes_copied,
    )
}

pub fn try_copy_from_user(src: UA, dst: *mut (), len: usize) -> Result<()> {
    let (status, work_ptr, work_vtable, _) = do_copy_from_user(src, dst, len, 0);
    match status {
        UAccessResult::Ok => Ok(()),
        UAccessResult::AbortDenied => Err(KernelError::Fault),
        UAccessResult::AbortDeferred => {
            // SAFETY: When the page-fault fixup returns `AbortDeferred`, it boxed a
            // deferred fault `Fut` and returned its raw pointer + vtable in
            // `(work_ptr, work_vtable)`. Reconstruct and drop it so it never leaks.
            let ptr: *mut Fut =
                unsafe { transmute((work_ptr as *mut (), work_vtable as *const ())) };
            drop(unsafe { Box::from_raw(ptr) });
            Err(KernelError::Fault)
        }
    }
}

pub struct X86_64CopyFromUser {
    src: UA,
    dst: *mut (),
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

unsafe impl Send for X86_64CopyFromUser {}

impl X86_64CopyFromUser {
    pub fn new(src: UA, dst: *mut (), len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyFromUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
            cx,
            |bytes_copied| do_copy_from_user(this.src, this.dst, this.len, bytes_copied),
        )
        .map(|r| r.map(|_| ()))
    }
}

pub struct X86_64CopyStrnFromUser {
    src: UA,
    dst: *mut u8,
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

unsafe impl Send for X86_64CopyStrnFromUser {}

impl X86_64CopyStrnFromUser {
    pub fn new(src: UA, dst: *mut u8, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyStrnFromUser {
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
            cx,
            |mut bytes_copied| {
                // Clamp max copy length to stay strictly inside lower-half user space.
                if this.src.value() == 0 || this.src.value() >= USER_VA_LIMIT {
                    return (UAccessResult::AbortDenied, 0, 0, bytes_copied);
                }
                super::tlb::flush_if_pending();
                let max_len = this.len.min(USER_VA_LIMIT - this.src.value());
                let status: u64;
                let work_ptr: usize;
                let work_vtable: usize;

                unsafe {
                    asm!(
                        "call __x86_64_copy_from_user_halt_nul",
                        inout("rdi") this.src.value() => work_ptr,
                        inout("rsi") this.dst.addr() => work_vtable,
                        inout("rdx") bytes_copied,
                        inout("rcx") max_len => _,
                        lateout("rax") status,
                        out("r8") _,
                        out("r9") _,
                        out("r10") _,
                    );
                }

                (
                    UAccessResult::from(status),
                    work_ptr,
                    work_vtable,
                    bytes_copied,
                )
            },
        )
    }
}

pub struct X86_64CopyToUser {
    src: *const (),
    dst: UA,
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

unsafe impl Send for X86_64CopyToUser {}

impl X86_64CopyToUser {
    pub fn new(src: *const (), dst: UA, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyToUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
            cx,
            |mut bytes_copied| {
                if !user_range_valid(this.dst.value(), this.len) {
                    return (UAccessResult::AbortDenied, 0, 0, bytes_copied);
                }

                super::tlb::flush_if_pending();

                let status: u64;
                let work_ptr: usize;
                let work_vtable: usize;

                unsafe {
                    asm!(
                        "call __x86_64_copy_to_user",
                        inout("rdi") this.src.addr() => work_ptr,
                        inout("rsi") this.dst.value() => work_vtable,
                        inout("rdx") bytes_copied,
                        inout("rcx") this.len => _,
                        lateout("rax") status,
                        out("r8") _,
                        out("r9") _,
                        out("r10") _,
                    );
                }

                (
                    UAccessResult::from(status),
                    work_ptr,
                    work_vtable,
                    bytes_copied,
                )
            },
        )
        .map(|r| r.map(|_| ()))
    }
}
