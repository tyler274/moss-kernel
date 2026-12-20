//! `/dev/snd/*` ALSA PCM and `/dev/video*` V4L2 binary ioctl smoke tests
//! (`M6.8e` / `DAB-228`).
//!
//! Gracefully returns when no media device node is present (headless microVM
//! boots with zero attached audio/video hardware). When nodes exist, verifies:
//! - ALSA PCM `PVERSION`, `INFO`, `HW_PARAMS`, `PREPARE`, `START`, `write`,
//!   `DROP` (confirming queued frames drain so `DELAY == 0`), and `HW_FREE`.
//! - V4L2 `QUERYCAP`, `G_FMT`, `S_FMT`, `REQBUFS`, `QBUF`, `STREAMON`, `DQBUF`,
//!   `STREAMOFF`, and `REQBUFS(0)`.

use crate::register_test;
use std::ffi::CString;

const SNDRV_PCM_VERSION: u32 = 0x0002_0012;
const SNDRV_PCM_IOCTL_PVERSION: libc::Ioctl = 0x8004_4100_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_INFO: libc::Ioctl = 0x8120_4101_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_HW_PARAMS: libc::Ioctl = 0xc260_4111_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_HW_FREE: libc::Ioctl = 0x0000_4112_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_DELAY: libc::Ioctl = 0x8008_4121_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_PREPARE: libc::Ioctl = 0x0000_4140_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_START: libc::Ioctl = 0x0000_4142_u32 as libc::Ioctl;
const SNDRV_PCM_IOCTL_DROP: libc::Ioctl = 0x0000_4143_u32 as libc::Ioctl;

const VIDIOC_QUERYCAP: libc::Ioctl = 0x8068_5600_u32 as libc::Ioctl;
const VIDIOC_G_FMT: libc::Ioctl = 0xc0d0_5604_u32 as libc::Ioctl;
const VIDIOC_S_FMT: libc::Ioctl = 0xc0d0_5605_u32 as libc::Ioctl;
const VIDIOC_REQBUFS: libc::Ioctl = 0xc014_5608_u32 as libc::Ioctl;
const VIDIOC_QBUF: libc::Ioctl = 0xc058_560f_u32 as libc::Ioctl;
const VIDIOC_DQBUF: libc::Ioctl = 0xc058_5611_u32 as libc::Ioctl;
const VIDIOC_STREAMON: libc::Ioctl = 0x4004_5612_u32 as libc::Ioctl;
const VIDIOC_STREAMOFF: libc::Ioctl = 0x4004_5613_u32 as libc::Ioctl;

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;

fn open_rw(path: &str) -> Option<i32> {
    let cpath = CString::new(path).unwrap();
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        if err == Some(libc::ENOENT) {
            return None;
        }
        panic!("open({path}) failed unexpectedly: {err:?}");
    }
    Some(fd)
}

fn test_media_alsa_pcm_drain_on_drop() {
    let Some(fd) = open_rw("/dev/snd/pcmC0D0p") else {
        return;
    };

    let mut ver: u32 = 0;
    assert_eq!(
        unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PVERSION, &mut ver) },
        0
    );
    assert_eq!(ver, SNDRV_PCM_VERSION);

    let mut info = [0u8; 288];
    assert_eq!(
        unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_INFO, info.as_mut_ptr()) },
        0
    );

    let mut hw = [0u8; 608];
    assert_eq!(
        unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, hw.as_mut_ptr()) },
        0
    );
    assert_eq!(unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE, 0) }, 0);
    assert_eq!(unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_START, 0) }, 0);

    let pcm_frames = [0x1122_3344u32; 8];
    let written = unsafe {
        libc::write(
            fd,
            pcm_frames.as_ptr().cast(),
            core::mem::size_of_val(&pcm_frames),
        )
    };
    assert_eq!(written, core::mem::size_of_val(&pcm_frames) as isize);

    assert_eq!(unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_DROP, 0) }, 0);

    let mut delay: i64 = -1;
    assert_eq!(
        unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_DELAY, &mut delay) },
        0
    );
    assert_eq!(delay, 0, "DROP must drain queued frames from IsoPcmRing");

    assert_eq!(unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_FREE, 0) }, 0);
    unsafe { libc::close(fd) };
}

register_test!(test_media_alsa_pcm_drain_on_drop);

fn test_media_v4l2_reqbufs_qbuf_dqbuf_roundtrip() {
    let Some(fd) = open_rw("/dev/video0") else {
        return;
    };

    let mut cap = [0u8; 104];
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_QUERYCAP, cap.as_mut_ptr()) },
        0
    );

    let mut fmt = [0u8; 208];
    fmt[0..4].copy_from_slice(&V4L2_BUF_TYPE_VIDEO_CAPTURE.to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_G_FMT, fmt.as_mut_ptr()) },
        0
    );
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_S_FMT, fmt.as_mut_ptr()) },
        0
    );

    let mut req = [0u8; 20];
    req[0..4].copy_from_slice(&2u32.to_le_bytes());
    req[4..8].copy_from_slice(&V4L2_BUF_TYPE_VIDEO_CAPTURE.to_le_bytes());
    req[8..12].copy_from_slice(&V4L2_MEMORY_MMAP.to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_REQBUFS, req.as_mut_ptr()) },
        0
    );
    assert!(u32::from_le_bytes(req[0..4].try_into().unwrap()) >= 1);

    let mut qbuf = [0u8; 88];
    qbuf[0..4].copy_from_slice(&0u32.to_le_bytes());
    qbuf[4..8].copy_from_slice(&V4L2_BUF_TYPE_VIDEO_CAPTURE.to_le_bytes());
    qbuf[8..12].copy_from_slice(&64u32.to_le_bytes());
    qbuf[60..64].copy_from_slice(&V4L2_MEMORY_MMAP.to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_QBUF, qbuf.as_mut_ptr()) },
        0
    );
    let qflags = u32::from_le_bytes(qbuf[12..16].try_into().unwrap());
    assert_ne!(qflags & V4L2_BUF_FLAG_QUEUED, 0);

    let mut stream_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_STREAMON, &mut stream_type) },
        0
    );

    let mut dqbuf = [0u8; 88];
    dqbuf[4..8].copy_from_slice(&V4L2_BUF_TYPE_VIDEO_CAPTURE.to_le_bytes());
    dqbuf[60..64].copy_from_slice(&V4L2_MEMORY_MMAP.to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_DQBUF, dqbuf.as_mut_ptr()) },
        0
    );
    let dqflags = u32::from_le_bytes(dqbuf[12..16].try_into().unwrap());
    assert_ne!(dqflags & V4L2_BUF_FLAG_DONE, 0);
    assert_eq!(u32::from_le_bytes(dqbuf[8..12].try_into().unwrap()), 64);

    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_STREAMOFF, &mut stream_type) },
        0
    );
    req[0..4].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, VIDIOC_REQBUFS, req.as_mut_ptr()) },
        0
    );
    unsafe { libc::close(fd) };
}

register_test!(test_media_v4l2_reqbufs_qbuf_dqbuf_roundtrip);
