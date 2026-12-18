use crate::register_test;
use std::ffi::CString;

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
        libc::munmap(map(ro, len, libc::PROT_READ, 0).cast(), len);
        libc::close(ro);

        // Importing into the exporting file returns the existing handle.
        assert_eq!(import(card, dmabuf), Ok(dumb.handle));
        assert_eq!(import(card, card), Err(libc::EINVAL));
        assert_eq!(import(card, 9999), Err(libc::EBADF));

        // The pages outlive the GEM handle and the exporting DRM file.
        libc::munmap(gem.cast(), len);
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const dumb.handle),
            0
        );
        libc::close(card);
        assert_eq!(*shared.add(7), 0x1234_5678);

        // Another process imports the dma-buf through its own DRM file.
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
            let view = map_handle(card, handle, len);
            if *view.add(7) != 0x1234_5678 || *view.add(8) != 0xD0D0_0008 {
                libc::_exit(4);
            }
            *view.add(9) = 0xCAFE_F00D;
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

        // Closing the dma-buf first leaves the GEM handle usable.
        let dmabuf = export(card, dumb.handle, DRM_CLOEXEC | DRM_RDWR);
        assert_eq!(libc::close(dmabuf), 0);
        assert_eq!(import(card, dmabuf), Err(libc::EBADF));
        assert_eq!(*gem.add(3), 0xA5A5_0003);
        let again = map_handle(card, dumb.handle, len);
        assert_eq!(*again.add(3), 0xA5A5_0003);
        libc::munmap(again.cast(), len);

        // A closed handle cannot be exported or closed again.
        libc::munmap(gem.cast(), len);
        let mut close = DrmGemClose {
            handle: dumb.handle,
            pad: 0,
        };
        assert_eq!(libc::ioctl(card, DRM_IOCTL_GEM_CLOSE, &raw mut close), 0);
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
