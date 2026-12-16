use crate::register_test;
use std::ffi::{CStr, CString};
use std::mem::size_of;
use std::path::PathBuf;

const UI_DEV_CREATE: libc::c_ulong = 0x5501;
const UI_DEV_DESTROY: libc::c_ulong = 0x5502;
const UI_SET_EVBIT: libc::c_ulong = 0x4004_5564;
const UI_SET_KEYBIT: libc::c_ulong = 0x4004_5565;

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const SYN_REPORT: u16 = 0x00;
const KEY_A: u16 = 30;
const BTN_SOUTH: u16 = 0x130;

const EVIOCGNAME_128: libc::c_ulong = 0x8080_4506;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UinputUserDev {
    name: [u8; 80],
    id: InputId,
    ff_effects_max: u32,
    absmax: [i32; 64],
    absmin: [i32; 64],
    absfuzz: [i32; 64],
    absflat: [i32; 64],
}

impl Default for UinputUserDev {
    fn default() -> Self {
        Self {
            name: [0; 80],
            id: InputId::default(),
            ff_effects_max: 0,
            absmax: [0; 64],
            absmin: [0; 64],
            absfuzz: [0; 64],
            absflat: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    ev_type: u16,
    code: u16,
    value: i32,
}

fn find_event_dev(target_name: &str) -> Option<(i32, PathBuf)> {
    let entries = std::fs::read_dir("/dev/input").ok()?;
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("event") {
            continue;
        }
        let path = ent.path();
        let cpath = CString::new(path.to_str()?).ok()?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            continue;
        }
        let mut buf = [0u8; 128];
        let rc = unsafe { libc::ioctl(fd, EVIOCGNAME_128 as _, buf.as_mut_ptr()) };
        if rc >= 0 {
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(cstr) = CStr::from_bytes_with_nul(&buf[..=nul.min(buf.len() - 1)])
                && cstr.to_str() == Ok(target_name)
            {
                return Some((fd, path));
            }
        }
        unsafe { libc::close(fd) };
    }
    None
}

fn test_uinput_evdev_roundtrip() {
    let cpath = CString::new("/dev/uinput").unwrap();
    let ufd = unsafe { libc::open(cpath.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    assert!(ufd >= 0, "open /dev/uinput failed");

    unsafe {
        assert_eq!(libc::ioctl(ufd, UI_SET_EVBIT as _, EV_KEY as usize), 0);
        assert_eq!(libc::ioctl(ufd, UI_SET_EVBIT as _, EV_SYN as usize), 0);
        assert_eq!(libc::ioctl(ufd, UI_SET_KEYBIT as _, KEY_A as usize), 0);
        assert_eq!(libc::ioctl(ufd, UI_SET_KEYBIT as _, BTN_SOUTH as usize), 0);
    }

    let mut udev = UinputUserDev::default();
    let label = b"moss-usertest-gamepad";
    udev.name[..label.len()].copy_from_slice(label);
    udev.id = InputId {
        bustype: 3,
        vendor: 0x1234,
        product: 0x5678,
        version: 1,
    };
    let written = unsafe {
        libc::write(
            ufd,
            (&raw const udev).cast::<libc::c_void>(),
            size_of::<UinputUserDev>(),
        )
    };
    assert_eq!(written, size_of::<UinputUserDev>() as isize);
    assert_eq!(unsafe { libc::ioctl(ufd, UI_DEV_CREATE as _) }, 0);

    let (efd, ev_path) =
        find_event_dev("moss-usertest-gamepad").expect("created uinput evdev missing");

    let evs = [
        InputEvent {
            ev_type: EV_KEY,
            code: KEY_A,
            value: 1,
            ..Default::default()
        },
        InputEvent {
            ev_type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
            ..Default::default()
        },
    ];
    let ew = unsafe { libc::write(ufd, evs.as_ptr().cast::<libc::c_void>(), size_of_val(&evs)) };
    assert_eq!(ew, size_of_val(&evs) as isize);

    let mut pfd = libc::pollfd {
        fd: efd,
        events: libc::POLLIN,
        revents: 0,
    };
    let prc = unsafe { libc::poll(&mut pfd, 1, 500) };
    assert!(prc > 0 && (pfd.revents & libc::POLLIN) != 0);

    let mut rx = [InputEvent::default(); 4];
    let er = unsafe {
        libc::read(
            efd,
            rx.as_mut_ptr().cast::<libc::c_void>(),
            size_of_val(&rx),
        )
    };
    assert_eq!(er, size_of_val(&evs) as isize);
    assert_eq!(rx[0].ev_type, EV_KEY);
    assert_eq!(rx[0].code, KEY_A);
    assert_eq!(rx[0].value, 1);
    assert_eq!(rx[1].ev_type, EV_SYN);

    unsafe {
        libc::close(efd);
        assert_eq!(libc::ioctl(ufd, UI_DEV_DESTROY as _), 0);
        libc::close(ufd);
    }
    assert!(
        !ev_path.exists(),
        "event node {:?} should be unlinked after UI_DEV_DESTROY",
        ev_path
    );
}

register_test!(test_uinput_evdev_roundtrip);
