use core::mem::MaybeUninit;

use crate::arch::{Arch, ArchImpl};
use crate::fs::syscalls::iov::IoVec;
use alloc::vec::Vec;
use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};
use libkernel_security::{
    SecurityError,
    uaccess::{UserIovec, validate_user_iovecs, validate_user_slice},
};

pub mod cstr;

pub(crate) fn map_sec_err(err: SecurityError) -> KernelError {
    match err {
        SecurityError::Efault => KernelError::Fault,
        SecurityError::Einval => KernelError::InvalidValue,
        SecurityError::Eperm => KernelError::NotPermitted,
    }
}

/// Validates a userspace buffer range `[addr, addr + len)` via
/// `libkernel_security::uaccess::validate_user_slice` before reading or writing.
#[inline]
pub fn validate_user_buf(addr: UA, len: usize) -> Result<()> {
    if addr.is_null() && len == 0 {
        return Ok(());
    }
    validate_user_slice(addr.value() as u64, len)
        .map(|_| ())
        .map_err(map_sec_err)
}

/// Validates a userspace `iovec` scatter-gather array via
/// `libkernel_security::uaccess::validate_user_iovecs`.
pub fn validate_user_iovs(iovs: &[IoVec]) -> Result<()> {
    let mut mapped = Vec::with_capacity(iovs.len());
    for iov in iovs {
        mapped.push(UserIovec {
            base: iov.iov_base.value() as u64,
            len: iov.iov_len,
        });
    }
    validate_user_iovecs(&mapped)
        .map(|_| ())
        .map_err(map_sec_err)
}

/// A marker trait for types that are safe to copy to or from userspace.
///
/// # Safety
///
/// Implementing this trait is `unsafe` because the developer must guarantee
/// that the type meets the following criteria:
///
/// 1. No sensitive information: The type must not contain any data that could
///    reveal kernel memory layouts, kernel pointers, or other sensitive
///    information.
///
/// 2. Stable representation: The type should have a stable memory layout that
///    is understood by both the kernel and userspace. Use `#[repr(C)]` or
///    `#[repr(transparent)]`.
///
/// This trait is a contract that ensures a type is fundamentally "plain old
/// data" (POD) and is safe to treat as a simple bag of bytes for user/kernel
/// communication.
pub unsafe trait UserCopyable: Copy {}

pub async fn copy_to_user<T: UserCopyable>(dst: TUA<T>, obj: T) -> Result<()> {
    unsafe {
        ArchImpl::copy_to_user(
            (&raw const obj).cast(),
            dst.to_untyped(),
            core::mem::size_of::<T>(),
        )
        .await
    }
}

pub async fn copy_from_user<T: UserCopyable>(src: TUA<T>) -> Result<T> {
    let mut uninit: MaybeUninit<T> = MaybeUninit::uninit();

    unsafe {
        ArchImpl::copy_from_user(
            src.to_untyped(),
            uninit.as_mut_ptr().cast(),
            core::mem::size_of::<T>(),
        )
        .await?;
    };

    // SAFETY: If the future completed successfully, then the copy from
    // userspace completed.
    Ok(unsafe { uninit.assume_init() })
}

pub fn try_copy_from_user<T: UserCopyable>(src: TUA<T>) -> Result<T> {
    let mut uninit: MaybeUninit<T> = MaybeUninit::uninit();

    unsafe {
        ArchImpl::try_copy_from_user(
            src.to_untyped(),
            uninit.as_mut_ptr().cast(),
            core::mem::size_of::<T>(),
        )
    }?;

    // SAFETY: If the `try_copy_from_user` completed successfully, then the copy
    // from userspace completed.
    Ok(unsafe { uninit.assume_init() })
}

pub async fn copy_obj_array_from_user<T: UserCopyable>(
    mut src: TUA<T>,
    len: usize,
) -> Result<Vec<T>> {
    let mut ret = Vec::with_capacity(len);

    for _ in 0..len {
        ret.push(copy_from_user(src).await?);
        src = src.add_objs(1);
    }

    Ok(ret)
}

pub async fn copy_objs_to_user<T: UserCopyable>(src: &[T], mut dst: TUA<T>) -> Result<()> {
    for obj in src {
        copy_to_user(dst, *obj).await?;
        dst = dst.add_objs(1);
    }

    Ok(())
}

pub async fn copy_from_user_slice(src: UA, dst: &mut [u8]) -> Result<()> {
    unsafe { ArchImpl::copy_from_user(src, dst.as_mut_ptr().cast(), dst.len()).await }
}

pub async fn copy_to_user_slice(src: &[u8], dst: UA) -> Result<()> {
    unsafe { ArchImpl::copy_to_user(src.as_ptr().cast(), dst, src.len()).await }
}

macro_rules! impl_user_copyable_for_primitives {
    ($($t:ty),*) => {
        $(
            // SAFETY: Primitive types are POD, have no padding bytes,
            // and contain no sensitive information. They are safe to
            // copy between userspace and kernel.
            unsafe impl UserCopyable for $t {}
        )*
    };
}

impl_user_copyable_for_primitives! {
    u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize, f32, f64, bool, char
}

// SAFETY: An array [T; N] is a contiguous sequence of N elements of type T. If
// the type T is itself safe to copy, then a contiguous block of them is also
// safe to copy.
unsafe impl<T: UserCopyable, const N: usize> UserCopyable for [T; N] {}

// Copying a pointer to another pointer which points to a `UserCopyable` type is
// safe to copy.
unsafe impl<T: UserCopyable> UserCopyable for TUA<T> {}

// SAFETY: `IoVec` is a `#[repr(C)]` pair of `(UA, usize)` matching POSIX
// `struct iovec`; both fields are plain integers with no padding or kernel
// pointers.
unsafe impl UserCopyable for IoVec {}

/// Implements [`UserCopyable`] for one or more types proven to be `Pod + Copy`
/// (typically via `#[derive(Pod)]`), keeping the `unsafe impl` centralized in
/// this audited module.
#[macro_export]
macro_rules! impl_user_copyable_pod {
    ($($ty:ty),+ $(,)?) => {
        $(
            const _: () = {
                const fn __assert_pod_copy<T: ::libkernel::pod::Pod + ::core::marker::Copy>() {}
                __assert_pod_copy::<$ty>();
            };
            // SAFETY: The const assertion above enforces `T: Pod + Copy`
            // (stable `#[repr(C)]`/`#[repr(transparent)]` layout, no padding
            // bytes, all bit patterns valid, no interior mutability).
            unsafe impl $crate::memory::uaccess::UserCopyable for $ty {}
        )+
    };
}
