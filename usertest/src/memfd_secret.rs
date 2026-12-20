//! Live tests for `memfd_secret(2)` (syscall `447`), `mprotect`/`mseal`
//! enforcement, and multi-VMA `UFFDIO_REGISTER` rejection on `[anon:secret]`
//! and sealed VMAs (`DAB-250`, `DAB-301`, `DAB-305`, `DAB-308`).

use crate::register_test;
use std::ptr;

const SYS_MEMFD_SECRET: libc::c_long = 447;
const SYS_MSEAL: libc::c_long = 462;
const MEMFD_SECRET_MAX_SIZE: libc::off_t = 64 * 1024 * 1024;

const UFFD_API: u64 = 0xAA;
const UFFD_USER_MODE_ONLY: u32 = 1;
const UFFDIO_API: libc::c_ulong = 0xC018_AA3F;
const UFFDIO_REGISTER: libc::c_ulong = 0xC020_AA00;
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

fn page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(sz > 0);
    sz as usize
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn memfd_secret(flags: u32) -> i32 {
    // SAFETY: Direct syscall with scalar `flags`.
    unsafe { libc::syscall(SYS_MEMFD_SECRET, flags as libc::c_ulong) as i32 }
}

fn mseal(addr: *mut u8, len: usize, flags: u64) -> i32 {
    // SAFETY: Kernel validates `[addr, addr + len)` and `flags`.
    unsafe { libc::syscall(SYS_MSEAL, addr, len, flags) as i32 }
}

fn open_uffd() -> i32 {
    let flags = (libc::O_CLOEXEC as u32) | UFFD_USER_MODE_ONLY;
    // SAFETY: Direct syscall with scalar `flags`.
    let fd = unsafe { libc::syscall(libc::SYS_userfaultfd, flags as libc::c_ulong) as i32 };
    assert!(fd >= 0, "userfaultfd failed: errno={}", last_errno());

    let mut api = UffdioApi {
        api: UFFD_API,
        features: 0,
        ioctls: 0,
    };
    // SAFETY: `fd` is a valid `userfaultfd` and `api` is a live `UffdioApi`.
    let rc = unsafe { libc::ioctl(fd, UFFDIO_API as _, &mut api) };
    assert_eq!(rc, 0, "UFFDIO_API failed: errno={}", last_errno());
    fd
}

fn uffd_register(fd: i32, start: *mut u8, len: usize) -> i32 {
    let mut reg = UffdioRegister {
        range: UffdioRange {
            start: start as u64,
            len: len as u64,
        },
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    // SAFETY: `fd` is a valid `userfaultfd` and `reg` is a live `UffdioRegister`.
    unsafe { libc::ioctl(fd, UFFDIO_REGISTER as _, &mut reg) }
}

fn test_memfd_secret_lifecycle_and_policies() {
    let page = page_size();

    // Unknown create flags fail with EINVAL.
    assert_eq!(memfd_secret(1), -1);
    assert_eq!(last_errno(), libc::EINVAL);

    // Valid O_CLOEXEC descriptor sets FD_CLOEXEC.
    let fd = memfd_secret(libc::O_CLOEXEC as u32);
    assert!(fd >= 0, "memfd_secret failed: errno={}", last_errno());
    // SAFETY: `fd` is valid and owned by this test.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(fd_flags >= 0);
    assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);

    // Secret descriptors are mmap-only: read/write fail with EINVAL.
    let mut buf = [0u8; 16];
    // SAFETY: `fd` is valid and `buf` is a live 16-byte buffer.
    assert_eq!(unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 16) }, -1);
    assert_eq!(last_errno(), libc::EINVAL);
    // SAFETY: `fd` is valid and `buf` is a live 16-byte buffer.
    assert_eq!(unsafe { libc::write(fd, buf.as_ptr().cast(), 16) }, -1);
    assert_eq!(last_errno(), libc::EINVAL);

    // Truncate enforces the explicit 64 MiB upper cap with EINVAL.
    // SAFETY: `fd` is valid.
    assert_eq!(
        unsafe { libc::ftruncate(fd, MEMFD_SECRET_MAX_SIZE + 1) },
        -1
    );
    assert_eq!(last_errno(), libc::EINVAL);

    // Sizing to one page succeeds.
    // SAFETY: `fd` is valid.
    assert_eq!(unsafe { libc::ftruncate(fd, page as libc::off_t) }, 0);

    // MAP_SHARED, PROT_EXEC, and MAP_STACK are all rejected with EPERM.
    for (prot, flags, label) in [
        (
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            "MAP_SHARED",
        ),
        (
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            "PROT_EXEC",
        ),
        (
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_STACK,
            "MAP_STACK",
        ),
    ] {
        // SAFETY: Testing rejection of disallowed `mmap` flags on `fd`.
        let p = unsafe { libc::mmap(ptr::null_mut(), page, prot, flags, fd, 0) };
        assert_eq!(p, libc::MAP_FAILED, "{label} must be rejected");
        assert_eq!(last_errno(), libc::EPERM, "{label} must return EPERM");
    }

    // Valid private RW mapping works and survives `close(fd)`.
    // SAFETY: `fd` is sized to `page` bytes and valid.
    let secret = unsafe {
        libc::mmap(
            ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            fd,
            0,
        )
    };
    assert_ne!(secret, libc::MAP_FAILED, "mmap failed: {}", last_errno());
    let ptr = secret.cast::<u8>();
    // SAFETY: `secret` is a live writable `page`-byte private mapping.
    unsafe {
        ptr::write_volatile(ptr, 0xA5);
        ptr::write_volatile(ptr.add(page - 1), 0x5A);
        assert_eq!(libc::close(fd), 0);
        assert_eq!(ptr::read_volatile(ptr), 0xA5);
        assert_eq!(ptr::read_volatile(ptr.add(page - 1)), 0x5A);
    }

    // mprotect cannot alter protection flags on `[anon:secret]`.
    // SAFETY: `secret` is a live `page`-byte `[anon:secret]` mapping.
    assert_eq!(unsafe { libc::mprotect(secret, page, libc::PROT_READ) }, -1);
    assert_eq!(last_errno(), libc::EPERM);

    // SAFETY: `secret` is an unsealed `[anon:secret]` mapping owned by this test.
    assert_eq!(unsafe { libc::munmap(secret, page) }, 0);
}

register_test!(test_memfd_secret_lifecycle_and_policies);

fn test_uffd_multi_vma_rejects_secret_and_sealed() {
    let page = page_size();

    // Reserve two contiguous anonymous pages.
    // SAFETY: Standard anonymous `mmap`.
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "base mmap failed");
    let base_u8 = base.cast::<u8>();
    // SAFETY: `base` covers `2 * page` bytes.
    let second = unsafe { base_u8.add(page) };

    // Replace page 1 with `[anon:secret]` while page 0 remains normal anon.
    let secret_fd = memfd_secret(libc::O_CLOEXEC as u32);
    assert!(secret_fd >= 0);
    // SAFETY: `secret_fd` is valid and `second` is page-aligned inside `base`.
    unsafe {
        assert_eq!(libc::ftruncate(secret_fd, page as libc::off_t), 0);
        let mapped = libc::mmap(
            second.cast(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            secret_fd,
            0,
        );
        assert_ne!(mapped, libc::MAP_FAILED);
        assert_eq!(mapped.cast::<u8>(), second);
        assert_eq!(libc::close(secret_fd), 0);
    }

    let uffd_secret = open_uffd();
    // Multi-VMA range starting in unsealed page 0 and overlapping `[anon:secret]` must fail.
    assert_eq!(uffd_register(uffd_secret, base_u8, page * 2), -1);
    assert_eq!(last_errno(), libc::EPERM);
    // Unsealed page 0 alone succeeds.
    assert_eq!(
        uffd_register(uffd_secret, base_u8, page),
        0,
        "unsealed page UFFDIO_REGISTER failed: errno={}",
        last_errno()
    );
    // SAFETY: `uffd_secret` is valid.
    unsafe { assert_eq!(libc::close(uffd_secret), 0) };

    // Replace page 1 with a normal anon page and seal it via `mseal(2)`.
    // SAFETY: `second` is unsealed `[anon:secret]` inside `base`.
    let replaced = unsafe {
        libc::mmap(
            second.cast(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    assert_ne!(replaced, libc::MAP_FAILED);
    assert_eq!(mseal(second, page, 0), 0, "mseal failed: {}", last_errno());

    let uffd_sealed = open_uffd();
    // Multi-VMA range overlapping the `mseal`'d page must fail with EPERM.
    assert_eq!(uffd_register(uffd_sealed, base_u8, page * 2), -1);
    assert_eq!(last_errno(), libc::EPERM);
    // SAFETY: `uffd_sealed` is valid.
    unsafe { assert_eq!(libc::close(uffd_sealed), 0) };

    // Sealed page rejects `mprotect` and `munmap` with EPERM.
    // SAFETY: `second` is a live sealed page.
    assert_eq!(
        unsafe { libc::mprotect(second.cast(), page, libc::PROT_READ) },
        -1
    );
    assert_eq!(last_errno(), libc::EPERM);
    // SAFETY: `second` is a live sealed page.
    assert_eq!(unsafe { libc::munmap(second.cast(), page) }, -1);
    assert_eq!(last_errno(), libc::EPERM);

    // Unmap unsealed page 0; sealed page 1 remains sealed until process exit.
    // SAFETY: `base_u8` page 0 is unsealed.
    assert_eq!(unsafe { libc::munmap(base_u8.cast(), page) }, 0);
}

register_test!(test_uffd_multi_vma_rejects_secret_and_sealed);
