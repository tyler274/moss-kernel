use crate::register_test;
use std::ffi::CString;

const DRM_IOCTL_VERSION: libc::Ioctl = 0xC040_6400u32 as libc::Ioctl;
const DRM_IOCTL_GET_CAP: libc::Ioctl = 0xC010_640Cu32 as libc::Ioctl;
const DRM_IOCTL_PRIME_HANDLE_TO_FD: libc::Ioctl = 0xC00C_642Du32 as libc::Ioctl;
const DRM_IOCTL_PRIME_FD_TO_HANDLE: libc::Ioctl = 0xC00C_642Eu32 as libc::Ioctl;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::Ioctl = 0xC020_64B2u32 as libc::Ioctl;
const DRM_IOCTL_MODE_MAP_DUMB: libc::Ioctl = 0xC010_64B3u32 as libc::Ioctl;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::Ioctl = 0xC004_64B4u32 as libc::Ioctl;
const DRM_IOCTL_GEM_CLOSE: libc::Ioctl = 0x4008_6409u32 as libc::Ioctl;

const DRM_CAP_PRIME: u64 = 5;
const DRM_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
const DRM_RDWR: u32 = libc::O_RDWR as u32;

#[repr(C)]
#[derive(Default)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    _pad0: u32,
    name_len: usize,
    name: usize,
    date_len: usize,
    date: usize,
    desc_len: usize,
    desc: usize,
}

#[repr(C)]
#[derive(Default)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Default)]
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

unsafe fn open_card() -> i32 {
    let path = CString::new("/dev/dri/card0").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(fd >= 0, "open /dev/dri/card0: errno {}", errno());
    fd
}

unsafe fn export(card: i32, handle: u32, flags: u32) -> i32 {
    let mut req = DrmPrimeHandle {
        handle,
        flags,
        fd: -1,
    };
    let rc = unsafe { libc::ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut req) };
    assert_eq!(rc, 0, "PRIME_HANDLE_TO_FD: errno {}", errno());
    assert!(req.fd >= 0);
    req.fd
}

/// Returns the handle, or `Err(errno)`.
unsafe fn import(card: i32, fd: i32) -> Result<u32, i32> {
    let mut req = DrmPrimeHandle {
        fd,
        ..Default::default()
    };
    if unsafe { libc::ioctl(card, DRM_IOCTL_PRIME_FD_TO_HANDLE, &raw mut req) } == 0 {
        Ok(req.handle)
    } else {
        Err(errno())
    }
}

unsafe fn map(fd: i32, len: usize, prot: i32, offset: u64) -> *mut u32 {
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            prot,
            libc::MAP_SHARED,
            fd,
            offset as libc::off_t,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap: errno {}", errno());
    p.cast()
}

unsafe fn map_handle(card: i32, handle: u32, len: usize) -> *mut u32 {
    let mut req = DrmModeMapDumb {
        handle,
        ..Default::default()
    };
    assert_eq!(
        unsafe { libc::ioctl(card, DRM_IOCTL_MODE_MAP_DUMB, &raw mut req) },
        0
    );
    unsafe { map(card, len, libc::PROT_READ | libc::PROT_WRITE, req.offset) }
}

fn test_drm_prime_dma_buf_export_import() {
    if !std::path::Path::new("/dev/dri/card0").exists() {
        unsafe { libc::_exit(77) };
    }
    unsafe {
        let card = open_card();
        let mut name_buf = [0u8; 32];
        let mut date_buf = [0u8; 32];
        let mut desc_buf = [0u8; 64];
        let mut ver = DrmVersion {
            name_len: name_buf.len(),
            name: name_buf.as_mut_ptr() as usize,
            date_len: date_buf.len(),
            date: date_buf.as_mut_ptr() as usize,
            desc_len: desc_buf.len(),
            desc: desc_buf.as_mut_ptr() as usize,
            ..Default::default()
        };
        assert_eq!(libc::ioctl(card, DRM_IOCTL_VERSION, &raw mut ver), 0);
        assert!(ver.name_len > 0 && ver.desc_len > 0);

        let mut cap = DrmGetCap {
            capability: DRM_CAP_PRIME,
            value: 0,
        };
        assert_eq!(libc::ioctl(card, DRM_IOCTL_GET_CAP, &raw mut cap), 0);
        assert_eq!(cap.value, 3, "PRIME import and export");

        let mut dumb = DrmModeCreateDumb {
            height: 64,
            width: 64,
            bpp: 32,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_CREATE_DUMB, &raw mut dumb),
            0
        );
        let len = dumb.size as usize;
        let words = len / 4;
        let gem = map_handle(card, dumb.handle, len);
        for i in 0..words {
            *gem.add(i) = 0xD0D0_0000 ^ i as u32;
        }

        // Invalid flags and handles are rejected.
        let mut bad = DrmPrimeHandle {
            handle: dumb.handle,
            flags: 0x1,
            fd: -1,
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut bad),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);
        bad = DrmPrimeHandle {
            handle: 0xFFFF,
            flags: DRM_CLOEXEC,
            fd: -1,
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut bad),
            -1
        );
        assert_eq!(errno(), libc::ENOENT);
        bad = DrmPrimeHandle {
            handle: 0,
            flags: DRM_CLOEXEC,
            fd: -1,
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut bad),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);

        let dmabuf = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);
        assert_eq!(
            libc::fcntl(dmabuf, libc::F_GETFD) & libc::FD_CLOEXEC,
            libc::FD_CLOEXEC
        );
        assert_eq!(libc::lseek(dmabuf, 0, libc::SEEK_END), dumb.size as i64);
        assert_eq!(libc::lseek(dmabuf, 1, libc::SEEK_CUR), -1);
        assert_eq!(errno(), libc::EINVAL);

        // The dma-buf maps the same pages as the GEM object.
        let shared = map(dmabuf, len, libc::PROT_READ | libc::PROT_WRITE, 0);
        assert_eq!(*shared.add(words - 1), 0xD0D0_0000 ^ (words as u32 - 1));
        *shared.add(7) = 0x1234_5678;
        assert_eq!(*gem.add(7), 0x1234_5678);
        let past_end = libc::mmap(
            core::ptr::null_mut(),
            len + 4096,
            libc::PROT_READ,
            libc::MAP_SHARED,
            dmabuf,
            0,
        );
        assert_eq!(past_end, libc::MAP_FAILED);

        // A read-only export refuses writable shared mappings.
        let ro = export(card, dumb.handle, DRM_CLOEXEC);
        let w = libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            ro,
            0,
        );
        assert_eq!(w, libc::MAP_FAILED);
        let ro_map = map(ro, len, libc::PROT_READ, 0);
        // Nor can mprotect upgrade a read-only mapping of it.
        assert_eq!(
            libc::mprotect(ro_map.cast(), len, libc::PROT_READ | libc::PROT_WRITE),
            -1
        );
        assert_eq!(errno(), libc::EACCES);
        libc::munmap(ro_map.cast(), len);
        libc::close(ro);

        // Importing into the exporting file returns the existing handle,
        // including across a second export of the same GEM object.
        assert_eq!(import(card, dmabuf), Ok(dumb.handle));
        let dmabuf2 = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);
        assert_ne!(dmabuf2, dmabuf);
        assert_eq!(import(card, dmabuf2), Ok(dumb.handle));
        assert_eq!(libc::close(dmabuf2), 0);

        // Foreign / non-dmabuf fds and invalid fds are rejected.
        assert_eq!(import(card, card), Err(libc::EINVAL));
        assert_eq!(import(card, -1), Err(libc::EBADF));
        assert_eq!(import(card, 9999), Err(libc::EBADF));
        let devnull_path = CString::new("/dev/null").unwrap();
        let devnull = libc::open(devnull_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(devnull >= 0);
        assert_eq!(import(card, devnull), Err(libc::EINVAL));
        assert_eq!(libc::close(devnull), 0);
        let mut pipe_fds = [-1i32; 2];
        assert_eq!(libc::pipe(pipe_fds.as_mut_ptr()), 0);
        assert_eq!(import(card, pipe_fds[0]), Err(libc::EINVAL));
        assert_eq!(import(card, pipe_fds[1]), Err(libc::EINVAL));
        assert_eq!(libc::close(pipe_fds[0]), 0);
        assert_eq!(libc::close(pipe_fds[1]), 0);

        // The pages outlive the GEM handle and the exporting DRM file.
        libc::munmap(gem.cast(), len);
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const dumb.handle),
            0
        );
        libc::close(card);
        assert_eq!(*shared.add(7), 0x1234_5678);

        // Another process imports the dma-buf through its own DRM file, closes
        // the exported fd, and confirms the imported handle stays alive until
        // explicitly closed.
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let card = open_card();
            let Ok(handle) = import(card, dmabuf) else {
                libc::_exit(2);
            };
            if import(card, dmabuf) != Ok(handle) {
                libc::_exit(3);
            }
            if libc::close(dmabuf) != 0 || import(card, dmabuf) != Err(libc::EBADF) {
                libc::_exit(5);
            }
            let view = map_handle(card, handle, len);
            if *view.add(7) != 0x1234_5678 || *view.add(8) != 0xD0D0_0008 {
                libc::_exit(4);
            }
            *view.add(9) = 0xCAFE_F00D;
            libc::munmap(view.cast(), len);
            let mut close = DrmGemClose { handle, pad: 0 };
            if libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut close) != 0 {
                libc::_exit(6);
            }
            if libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut close) != -1
                || errno() != libc::EINVAL
            {
                libc::_exit(7);
            }
            libc::_exit(0);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "import child status={status:#x}"
        );
        assert_eq!(*shared.add(9), 0xCAFE_F00D);

        libc::munmap(shared.cast(), len);
        libc::close(dmabuf);
    }
}

fn test_drm_prime_close_fd_before_handle() {
    if !std::path::Path::new("/dev/dri/card0").exists() {
        unsafe { libc::_exit(77) };
    }
    unsafe {
        let card = open_card();
        let mut dumb = DrmModeCreateDumb {
            height: 16,
            width: 16,
            bpp: 32,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_CREATE_DUMB, &raw mut dumb),
            0
        );
        let len = dumb.size as usize;
        let gem = map_handle(card, dumb.handle, len);
        *gem.add(3) = 0xA5A5_0003;

        // Closing the dma-buf first leaves the GEM handle usable, and reusing
        // the closed fd slot with a non-dmabuf file must still fail import.
        let dmabuf = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);
        assert_eq!(libc::close(dmabuf), 0);
        assert_eq!(import(card, dmabuf), Err(libc::EBADF));
        let devnull_path = CString::new("/dev/null").unwrap();
        let reused = libc::open(devnull_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(reused >= 0);
        assert_eq!(import(card, reused), Err(libc::EINVAL));
        assert_eq!(libc::close(reused), 0);
        assert_eq!(*gem.add(3), 0xA5A5_0003);
        let again = map_handle(card, dumb.handle, len);
        assert_eq!(*again.add(3), 0xA5A5_0003);
        libc::munmap(again.cast(), len);

        // Two exported fds stay valid after GEM_CLOSE until both are closed.
        let keep_a = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);
        let keep_b = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);

        // Handle 0 is rejected by GEM_CLOSE.
        let mut zero_close = DrmGemClose { handle: 0, pad: 0 };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut zero_close),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);

        // A closed handle cannot be mapped, exported, destroyed, or closed again.
        libc::munmap(gem.cast(), len);
        let mut close = DrmGemClose {
            handle: dumb.handle,
            pad: 0,
        };
        assert_eq!(libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut close), 0);
        let mut map_closed = DrmModeMapDumb {
            handle: dumb.handle,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_MAP_DUMB, &raw mut map_closed),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const dumb.handle),
            -1
        );
        assert_eq!(errno(), libc::EINVAL);
        let mut stale = DrmPrimeHandle {
            handle: dumb.handle,
            flags: DRM_CLOEXEC,
            fd: -1,
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut stale),
            -1
        );
        assert_eq!(errno(), libc::ENOENT);
        assert_eq!(libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut close), -1);
        assert_eq!(errno(), libc::EINVAL);

        // Both exported fds still map the original buffer after GEM_CLOSE.
        let view_a = map(keep_a, len, libc::PROT_READ | libc::PROT_WRITE, 0);
        assert_eq!(*view_a.add(3), 0xA5A5_0003);
        *view_a.add(4) = 0x5A5A_0004;
        libc::munmap(view_a.cast(), len);
        assert_eq!(libc::close(keep_a), 0);
        let view_b = map(keep_b, len, libc::PROT_READ, 0);
        assert_eq!(*view_b.add(4), 0x5A5A_0004);
        libc::munmap(view_b.cast(), len);
        assert_eq!(libc::close(keep_b), 0);

        libc::close(card);
    }
}

register_test!(
    test_drm_prime_close_fd_before_handle,
    skip_if_unavailable: "no /dev/dri/card0 display backend"
);

register_test!(
    test_drm_prime_dma_buf_export_import,
    skip_if_unavailable: "no /dev/dri/card0 display backend"
);
