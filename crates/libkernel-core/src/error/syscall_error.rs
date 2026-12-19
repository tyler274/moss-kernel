//! Maps [`KernelError`] variants to POSIX `errno` values
//! for returning results to user-space system calls.

#![allow(missing_docs)]

use crate::error::FsError;

use super::KernelError;

pub const EPERM: isize = -1;
pub const ENOENT: isize = -2;
pub const ESRCH: isize = -3;
pub const EINTR: isize = -4;
pub const EIO: isize = -5;
pub const ENXIO: isize = -6;
pub const E2BIG: isize = -7;
pub const ENOEXEC: isize = -8;
pub const EBADF: isize = -9;
pub const ECHILD: isize = -10;
pub const EAGAIN: isize = -11;
pub const ENOMEM: isize = -12;
pub const EACCES: isize = -13;
pub const EFAULT: isize = -14;
pub const ENOTBLK: isize = -15;
pub const EBUSY: isize = -16;
pub const EEXIST: isize = -17;
pub const EXDEV: isize = -18;
pub const ENODEV: isize = -19;
pub const ENOTDIR: isize = -20;
pub const EISDIR: isize = -21;
pub const EINVAL: isize = -22;
pub const ENFILE: isize = -23;
pub const EMFILE: isize = -24;
pub const ENOTTY: isize = -25;
pub const ETXTBSY: isize = -26;
pub const EFBIG: isize = -27;
pub const ENOSPC: isize = -28;
pub const ESPIPE: isize = -29;
pub const EROFS: isize = -30;
pub const EMLINK: isize = -31;
pub const EPIPE: isize = -32;
pub const EDOM: isize = -33;
pub const ERANGE: isize = -34;
pub const EDEADLK: isize = -35;
pub const EWOULDBLOCK: isize = -EAGAIN;
pub const ENAMETOOLONG: isize = -36;
pub const ENOSYS: isize = -38;
pub const ENOTEMPTY: isize = -39;
pub const ELOOP: isize = -40;
pub const EAFNOSUPPORT: isize = -97;
pub const EOPNOTSUPP: isize = -95;
pub const EOVERFLOW: isize = -75;
pub const ETIMEDOUT: isize = -110;
pub const EOWNERDEAD: isize = -130;
pub const ECANCELED: isize = -125;
/// Capsicum errnos, numbered as in the Linux Capsicum port.
pub const ECAPMODE: isize = -134;
pub const ENOTCAPABLE: isize = -135;

pub fn kern_err_to_syscall(err: KernelError) -> isize {
    match err {
        KernelError::BadFd => EBADF,
        KernelError::InvalidValue => EINVAL,
        KernelError::TooLarge => E2BIG,
        KernelError::Fault => EFAULT,
        KernelError::TryAgain => EAGAIN,
        KernelError::BrokenPipe => EPIPE,
        KernelError::InUse => EBUSY,
        KernelError::NotPermitted => EPERM,
        KernelError::BufferFull | KernelError::NameTooLong => ENAMETOOLONG,
        KernelError::Fs(FsError::NotFound) => ENOENT,
        KernelError::Fs(FsError::IsADirectory) => EISDIR,
        KernelError::Fs(FsError::NotADirectory) => ENOTDIR,
        KernelError::Fs(FsError::AlreadyExists) => EEXIST,
        KernelError::Fs(FsError::DirectoryNotEmpty) => ENOTEMPTY,
        KernelError::Fs(FsError::Busy) => EBUSY,
        KernelError::Fs(FsError::InvalidInput) => EINVAL, // TODO: Is this right?
        KernelError::Fs(FsError::PermissionDenied) => EACCES,
        KernelError::Fs(FsError::ReadOnlyFilesystem) => EROFS,
        KernelError::Fs(FsError::Io) => EIO,
        KernelError::Fs(FsError::TooManyFiles) => EMFILE,
        KernelError::Fs(FsError::NoDevice) => ENODEV,
        KernelError::Fs(FsError::Loop) => ELOOP,
        KernelError::NotATty => ENOTTY,
        KernelError::SeekPipe => ESPIPE,
        KernelError::NotSupported => ENOSYS,
        KernelError::NoMemory => ENOMEM,
        KernelError::TimedOut => ETIMEDOUT,
        KernelError::RangeError => ERANGE,
        KernelError::NoChildProcess => ECHILD,
        KernelError::OpNotSupported => EOPNOTSUPP,
        KernelError::Interrupted => EINTR,
        KernelError::NoProcess => ESRCH,
        KernelError::AddressFamilyNotSupported => EAFNOSUPPORT,
        KernelError::Cancelled => ECANCELED,
        KernelError::Deadlock => EDEADLK,
        KernelError::CapMode => ECAPMODE,
        KernelError::NotCapable => ENOTCAPABLE,
        KernelError::NoSpace => ENOSPC,
        KernelError::Overflow => EOVERFLOW,
        KernelError::OwnerDead => EOWNERDEAD,
        e => todo!("{e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_filesystem_maps_to_erofs() {
        assert_eq!(
            kern_err_to_syscall(KernelError::Fs(FsError::ReadOnlyFilesystem)),
            EROFS
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Fs(FsError::PermissionDenied)),
            EACCES
        );
    }

    #[test]
    fn fs_io_maps_to_eio() {
        assert_eq!(EIO, -5);
        assert_eq!(kern_err_to_syscall(KernelError::Fs(FsError::Io)), EIO);
    }

    #[test]
    fn existing_fs_and_invalid_value_errnos_unchanged() {
        let cases = [
            (KernelError::InvalidValue, EINVAL),
            (KernelError::Fs(FsError::NotFound), ENOENT),
            (KernelError::Fs(FsError::IsADirectory), EISDIR),
            (KernelError::Fs(FsError::NotADirectory), ENOTDIR),
            (KernelError::Fs(FsError::AlreadyExists), EEXIST),
            (KernelError::Fs(FsError::DirectoryNotEmpty), ENOTEMPTY),
            (KernelError::Fs(FsError::Busy), EBUSY),
            (KernelError::Fs(FsError::InvalidInput), EINVAL),
            (KernelError::Fs(FsError::PermissionDenied), EACCES),
            (KernelError::Fs(FsError::ReadOnlyFilesystem), EROFS),
            (KernelError::Fs(FsError::TooManyFiles), EMFILE),
            (KernelError::Fs(FsError::NoDevice), ENODEV),
            (KernelError::Fs(FsError::Loop), ELOOP),
        ];
        for (err, expected) in cases {
            assert_eq!(kern_err_to_syscall(err), expected);
        }
    }
}
