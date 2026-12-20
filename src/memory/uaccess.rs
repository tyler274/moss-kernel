use core::mem::MaybeUninit;

use crate::arch::{Arch, ArchImpl};
use crate::fs::syscalls::iov::IoVec;
use alloc::vec::Vec;
use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};
use libkernel_security::{
    SecurityError,
    uaccess::{USER_VA_MAX, UserIovec, validate_user_iovecs},
};
use moss_ostd::uaccess::{USER_MAX_X86_64, UserRange};

const _: () = assert!(USER_MAX_X86_64 == USER_VA_MAX);

pub mod cstr;

pub(crate) fn map_sec_err(err: SecurityError) -> KernelError {
    match err {
        SecurityError::Efault => KernelError::Fault,
        SecurityError::Einval => KernelError::InvalidValue,
        SecurityError::Eperm => KernelError::NotPermitted,
    }
}

/// Validates a userspace buffer range `[addr, addr + len)` via
/// [`moss_ostd::uaccess::UserRange::new`] before reading or writing.
#[inline]
pub fn validate_user_buf(addr: UA, len: usize) -> Result<()> {
    if addr.is_null() && len == 0 {
        return Ok(());
    }
    UserRange::new(addr.value() as u64, len).map(|_| ())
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
    validate_user_buf(dst.to_untyped(), core::mem::size_of::<T>())?;
    if core::mem::size_of::<T>() == 0 {
        return Ok(());
    }
    // SAFETY: `dst` has been validated as a canonical non-overflowing user
    // range of `size_of::<T>()` bytes, and `obj` is a live `UserCopyable` value
    // of the same size.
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
    validate_user_buf(src.to_untyped(), core::mem::size_of::<T>())?;
    let mut uninit: MaybeUninit<T> = MaybeUninit::uninit();

    // SAFETY: `src` has been validated as a canonical non-overflowing user
    // range of `size_of::<T>()` bytes, and `uninit` provides writable storage
    // of the same size.
    unsafe {
        ArchImpl::copy_from_user(
            src.to_untyped(),
            uninit.as_mut_ptr().cast(),
            core::mem::size_of::<T>(),
        )
        .await?;
    };

    // SAFETY: If the future completed successfully, then the copy from
    // userspace completed and fully initialized `uninit`.
    Ok(unsafe { uninit.assume_init() })
}

pub fn try_copy_from_user<T: UserCopyable>(src: TUA<T>) -> Result<T> {
    validate_user_buf(src.to_untyped(), core::mem::size_of::<T>())?;
    let mut uninit: MaybeUninit<T> = MaybeUninit::uninit();

    // SAFETY: `src` has been validated as a canonical non-overflowing user
    // range of `size_of::<T>()` bytes, and `uninit` provides writable storage
    // of the same size.
    unsafe {
        ArchImpl::try_copy_from_user(
            src.to_untyped(),
            uninit.as_mut_ptr().cast(),
            core::mem::size_of::<T>(),
        )
    }?;

    // SAFETY: If the `try_copy_from_user` completed successfully, then the copy
    // from userspace completed and fully initialized `uninit`.
    Ok(unsafe { uninit.assume_init() })
}

pub async fn copy_obj_array_from_user<T: UserCopyable>(
    mut src: TUA<T>,
    len: usize,
) -> Result<Vec<T>> {
    let total = len
        .checked_mul(core::mem::size_of::<T>())
        .ok_or(KernelError::Fault)?;
    validate_user_buf(src.to_untyped(), total)?;

    let mut ret = Vec::with_capacity(len);

    for _ in 0..len {
        ret.push(copy_from_user(src).await?);
        src = src.add_objs(1);
    }

    Ok(ret)
}

pub async fn copy_objs_to_user<T: UserCopyable>(src: &[T], mut dst: TUA<T>) -> Result<()> {
    let total = src
        .len()
        .checked_mul(core::mem::size_of::<T>())
        .ok_or(KernelError::Fault)?;
    validate_user_buf(dst.to_untyped(), total)?;

    for obj in src {
        copy_to_user(dst, *obj).await?;
        dst = dst.add_objs(1);
    }

    Ok(())
}

pub async fn copy_from_user_slice(src: UA, dst: &mut [u8]) -> Result<()> {
    validate_user_buf(src, dst.len())?;
    if dst.is_empty() {
        return Ok(());
    }
    // SAFETY: `src..src + dst.len()` was validated as a canonical user range
    // and `dst` is uniquely borrowed writable storage of `dst.len()` bytes.
    unsafe { ArchImpl::copy_from_user(src, dst.as_mut_ptr().cast(), dst.len()).await }
}

pub async fn copy_to_user_slice(src: &[u8], dst: UA) -> Result<()> {
    validate_user_buf(dst, src.len())?;
    if src.is_empty() {
        return Ok(());
    }
    // SAFETY: `dst..dst + src.len()` was validated as a canonical user range
    // and `src` is a live readable slice of `src.len()` bytes.
    unsafe { ArchImpl::copy_to_user(src.as_ptr().cast(), dst, src.len()).await }
}

macro_rules! impl_user_copyable_for_primitives {
    ($($t:ty),*) => {
        $(
            // SAFETY: Integer and floating-point primitives are POD, have no
            // padding bytes, accept every bit pattern, and contain no sensitive
            // kernel information.
            unsafe impl UserCopyable for $t {}
        )*
    };
}

// `bool` and `char` are intentionally excluded because arbitrary bytes from
// userspace are not valid bit patterns for them.
impl_user_copyable_for_primitives! {
    u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize, f32, f64
}

// SAFETY: An array [T; N] is a contiguous sequence of N elements of type T. If
// the type T is itself safe to copy, then a contiguous block of them is also
// safe to copy.
unsafe impl<T: UserCopyable, const N: usize> UserCopyable for [T; N] {}

// SAFETY: `TUA<T>` is a `#[repr(transparent)]` userspace address wrapper with
// no invalid bit patterns and no kernel pointer leakage.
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
