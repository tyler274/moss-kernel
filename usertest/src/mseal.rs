//! Tests for `mseal(2)`, following the core cases of Linux
//! `tools/testing/selftests/mm/mseal_test.c`. libc has no wrapper, so the
//! syscall is issued raw.

use crate::register_test;
use std::ptr;

const SYS_MSEAL: libc::c_long = 462;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

fn page() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

fn mseal(addr: *mut u8, len: usize, flags: u64) -> i32 {
    unsafe { libc::syscall(SYS_MSEAL, addr, len, flags) as i32 }
}

fn map(pages: usize, prot: i32) -> *mut u8 {
    let p = unsafe {
        libc::mmap(
            ptr::null_mut(),
            pages * page(),
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap failed: {}", errno());
    p.cast()
}

fn at(base: *mut u8, page_index: usize) -> *mut u8 {
    base.wrapping_add(page_index * page())
}

/// Asserts that a raw syscall result is `-1` with `EPERM`.
fn assert_eperm(ret: i64, what: &str) {
    assert_eq!(ret, -1, "{what} on a sealed range succeeded");
    assert_eq!(errno(), libc::EPERM, "{what} on a sealed range");
}

/// Returns whether the page at `addr` is still mapped, via `mincore`.
fn is_mapped(addr: *mut u8) -> bool {
    let mut vec = 0u8;
    unsafe { libc::mincore(addr.cast(), page(), &mut vec) == 0 }
}

fn test_mseal_basic_and_args() {
    let base = map(4, libc::PROT_READ | libc::PROT_WRITE);

    // Flags are reserved and an unaligned start is invalid.
    assert_eq!(mseal(base, page(), 1), -1);
    assert_eq!(errno(), libc::EINVAL);
    assert_eq!(mseal(base.wrapping_add(1), page(), 0), -1);
    assert_eq!(errno(), libc::EINVAL);

    // A zero length succeeds and seals nothing.
    assert_eq!(mseal(base, 0, 0), 0);
    assert_eq!(unsafe { libc::munmap(base.cast(), page()) }, 0);

    // A range with a hole gives ENOMEM and seals nothing.
    assert_eq!(mseal(base, 4 * page(), 0), -1);
    assert_eq!(errno(), libc::ENOMEM);
    assert_eq!(unsafe { libc::munmap(at(base, 1).cast(), page()) }, 0);

    // A fully mapped range seals, and sealing again is a no-op success.
    assert_eq!(mseal(at(base, 2), 2 * page(), 0), 0, "{}", errno());
    assert_eq!(mseal(at(base, 2), 2 * page(), 0), 0, "{}", errno());
}

register_test!(test_mseal_basic_and_args);

fn test_mseal_blocks_munmap_mprotect_and_mmap_fixed() {
    let base = map(4, libc::PROT_READ | libc::PROT_WRITE);
    unsafe { at(base, 1).write(0x5a) };
    assert_eq!(mseal(at(base, 1), 2 * page(), 0), 0, "{}", errno());

    unsafe {
        assert_eperm(libc::munmap(at(base, 1).cast(), page()) as i64, "munmap");
        // A range that also covers unsealed pages fails as a whole.
        assert_eperm(libc::munmap(base.cast(), 4 * page()) as i64, "munmap");
        assert_eperm(
            libc::mprotect(at(base, 1).cast(), page(), libc::PROT_READ) as i64,
            "mprotect",
        );
        assert_eperm(
            libc::mprotect(base.cast(), 2 * page(), libc::PROT_READ) as i64,
            "mprotect",
        );
        let p = libc::mmap(
            base.cast(),
            4 * page(),
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
        assert_eq!(
            p,
            libc::MAP_FAILED,
            "MAP_FIXED over a sealed range succeeded"
        );
        assert_eq!(errno(), libc::EPERM);

        // Nothing changed: every page is mapped, writable and keeps its data.
        for i in 0..4 {
            assert!(is_mapped(at(base, i)), "page {i} lost");
            at(base, i).add(8).write(i as u8);
        }
        assert_eq!(at(base, 1).read(), 0x5a);

        // Unsealed neighbours stay mutable.
        assert_eq!(libc::mprotect(base.cast(), page(), libc::PROT_READ), 0);
        assert_eq!(libc::munmap(at(base, 3).cast(), page()), 0);
    }
}

register_test!(test_mseal_blocks_munmap_mprotect_and_mmap_fixed);

fn test_mseal_blocks_mremap() {
    let base = map(2, libc::PROT_READ | libc::PROT_WRITE);
    assert_eq!(mseal(base, 2 * page(), 0), 0, "{}", errno());
    let other = map(1, libc::PROT_READ | libc::PROT_WRITE);

    unsafe {
        let shrink = libc::mremap(base.cast(), 2 * page(), page(), 0);
        assert_eq!(shrink, libc::MAP_FAILED, "mremap shrink succeeded");
        assert_eq!(errno(), libc::EPERM);

        let expand = libc::mremap(base.cast(), 2 * page(), 4 * page(), libc::MREMAP_MAYMOVE);
        assert_eq!(expand, libc::MAP_FAILED, "mremap expand succeeded");
        assert_eq!(errno(), libc::EPERM);

        let moved = libc::mremap(
            base.cast(),
            page(),
            page(),
            libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
            other,
        );
        assert_eq!(moved, libc::MAP_FAILED, "mremap move succeeded");
        assert_eq!(errno(), libc::EPERM);

        // Moving another mapping onto the sealed range fails as well.
        let onto = libc::mremap(
            other.cast(),
            page(),
            page(),
            libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
            base,
        );
        assert_eq!(
            onto,
            libc::MAP_FAILED,
            "mremap onto a sealed range succeeded"
        );
        assert_eq!(errno(), libc::EPERM);

        assert!(is_mapped(base) && is_mapped(at(base, 1)) && is_mapped(other.cast()));
    }
}

register_test!(test_mseal_blocks_mremap);

fn test_mseal_blocks_discard_of_readonly_anon() {
    unsafe {
        let ro = map(1, libc::PROT_READ | libc::PROT_WRITE);
        ro.write(0x77);
        assert_eq!(libc::mprotect(ro.cast(), page(), libc::PROT_READ), 0);
        assert_eq!(mseal(ro, page(), 0), 0, "{}", errno());
        assert_eperm(
            libc::madvise(ro.cast(), page(), libc::MADV_DONTNEED) as i64,
            "madvise(MADV_DONTNEED)",
        );
        assert_eq!(ro.read(), 0x77, "sealed read-only page was discarded");

        // Writable sealed memory may still be discarded, as on Linux.
        let rw = map(1, libc::PROT_READ | libc::PROT_WRITE);
        rw.write(0x11);
        assert_eq!(mseal(rw, page(), 0), 0, "{}", errno());
        assert_eq!(libc::madvise(rw.cast(), page(), libc::MADV_DONTNEED), 0);
        assert_eq!(rw.read(), 0);
    }
}

register_test!(test_mseal_blocks_discard_of_readonly_anon);

fn test_mseal_survives_fork() {
    let base = map(1, libc::PROT_READ | libc::PROT_WRITE);
    assert_eq!(mseal(base, page(), 0), 0, "{}", errno());

    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let sealed = libc::munmap(base.cast(), page()) == -1 && errno() == libc::EPERM;
            libc::_exit(if sealed { 0 } else { 1 });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0, "seal not inherited by child");
    }
}

register_test!(test_mseal_survives_fork);
