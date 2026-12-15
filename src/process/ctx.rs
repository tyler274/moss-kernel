use crate::arch::{Arch, ArchImpl};
use alloc::boxed::Box;
use core::{pin::Pin, ptr};
use libkernel::error::Result;

pub type SignalWork = Pin<Box<dyn Future<Output = Result<UserCtx>>>>;
pub type KernelWork = Pin<Box<dyn Future<Output = ()>>>;
pub type UserCtx = <ArchImpl as Arch>::UserContext;

pub struct Context {
    signal: Option<SignalWork>,
    kernel: Option<KernelWork>,
    user: UserCtx,
}

impl Context {
    pub fn from_user_ctx(user_ctx: UserCtx) -> Self {
        Self {
            signal: None,
            kernel: None,
            user: user_ctx,
        }
    }

    pub fn user(&self) -> <ArchImpl as Arch>::UserContextRef<'_> {
        &self.user
    }

    pub fn user_mut(&mut self) -> &mut UserCtx {
        &mut self.user
    }

    pub fn save_user_ctx(&mut self, ctx: *const UserCtx) {
        unsafe { ptr::copy_nonoverlapping(ctx, &raw mut self.user, 1) };
    }

    pub fn restore_user_ctx(&self, ctx: *mut UserCtx) {
        unsafe {
            ptr::copy_nonoverlapping(&raw const self.user, ctx, 1);
        }
    }

    /// Pin and store an async signal-delivery future (AFIT/Pin ergonomics).
    pub fn set_signal_future(&mut self, fut: impl Future<Output = Result<UserCtx>> + 'static) {
        self.put_signal_work(Box::pin(fut));
    }

    pub fn put_signal_work(&mut self, work: SignalWork) {
        // We should never double-schedule signal work.
        debug_assert!(self.signal.is_none());

        self.signal = Some(work);
    }

    pub fn take_signal_work(&mut self) -> Option<SignalWork> {
        self.signal.take()
    }

    /// Pin and store an async kernel-work future (AFIT/Pin ergonomics).
    pub fn set_kernel_future(&mut self, fut: impl Future<Output = ()> + 'static + Send) {
        self.put_kernel_work(Box::pin(fut));
    }

    pub fn put_kernel_work(&mut self, work: KernelWork) {
        // We should never double-schedule kernel work.
        debug_assert!(self.kernel.is_none());

        self.kernel = Some(work);
    }

    pub fn take_kernel_work(&mut self) -> Option<KernelWork> {
        self.kernel.take()
    }
}
