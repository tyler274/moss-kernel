use crate::register_test;
use std::ffi::CString;

const DRM_IOCTL_MODE_GETRESOURCES: libc::Ioctl = 0xC040_64A0u32 as libc::Ioctl;
const DRM_IOCTL_MODE_GETCRTC: libc::Ioctl = 0xC068_64A1u32 as libc::Ioctl;
const DRM_IOCTL_MODE_SETCRTC: libc::Ioctl = 0xC068_64A2u32 as libc::Ioctl;
const DRM_IOCTL_MODE_GETENCODER: libc::Ioctl = 0xC014_64A6u32 as libc::Ioctl;
const DRM_IOCTL_MODE_GETCONNECTOR: libc::Ioctl = 0xC050_64A7u32 as libc::Ioctl;
const DRM_IOCTL_MODE_ADDFB: libc::Ioctl = 0xC01C_64AEu32 as libc::Ioctl;
const DRM_IOCTL_MODE_RMFB: libc::Ioctl = 0xC004_64AFu32 as libc::Ioctl;
const DRM_IOCTL_MODE_PAGE_FLIP: libc::Ioctl = 0xC018_64B0u32 as libc::Ioctl;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::Ioctl = 0xC020_64B2u32 as libc::Ioctl;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::Ioctl = 0xC004_64B4u32 as libc::Ioctl;
const DRM_IOCTL_MODE_ADDFB2: libc::Ioctl = 0xC068_64B8u32 as libc::Ioctl;

const DRM_FORMAT_XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

#[repr(C)]
#[derive(Default)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    mode_type: u32,
    name: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeInfo,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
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
#[derive(Default)]
struct DrmModeFbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeFbCmd2 {
    fb_id: u32,
    width: u32,
    height: u32,
    pixel_format: u32,
    flags: u32,
    handles: [u32; 4],
    pitches: [u32; 4],
    offsets: [u32; 4],
    _pad: u32,
    modifier: [u64; 4],
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCrtcPageFlip {
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    reserved: u32,
    user_data: u64,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

unsafe fn open_card() -> i32 {
    let path = CString::new("/dev/dri/card0").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 && errno() == libc::ENOENT {
        unsafe { libc::_exit(77) };
    }
    assert!(fd >= 0, "open /dev/dri/card0: errno {}", errno());
    fd
}

fn test_drm_kms_addfb_setcrtc_page_flip_rmfb() {
    unsafe {
        let card = open_card();

        // 1. Discover resources.
        let mut res = DrmModeCardRes::default();
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETRESOURCES, &raw mut res),
            0,
            "GETRESOURCES probe: errno {}",
            errno()
        );
        assert!(res.count_crtcs >= 1);
        assert!(res.count_connectors >= 1);
        assert!(res.count_encoders >= 1);
        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut conns = vec![0u32; res.count_connectors as usize];
        let mut encs = vec![0u32; res.count_encoders as usize];
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = conns.as_mut_ptr() as u64;
        res.encoder_id_ptr = encs.as_mut_ptr() as u64;
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETRESOURCES, &raw mut res),
            0,
            "GETRESOURCES fill: errno {}",
            errno()
        );
        let crtc_id = crtcs[0];
        let conn_id = conns[0];
        let enc_id = encs[0];

        // 2. Query encoder & connector (and reject bogus object IDs).
        let mut enc = DrmModeGetEncoder {
            encoder_id: enc_id,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETENCODER, &raw mut enc),
            0
        );
        let mut bad_enc = DrmModeGetEncoder {
            encoder_id: 9999,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETENCODER, &raw mut bad_enc),
            -1
        );
        assert_eq!(errno(), libc::ENOENT);

        let mut conn = DrmModeGetConnector {
            connector_id: conn_id,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETCONNECTOR, &raw mut conn),
            0
        );
        let mut mode = DrmModeModeInfo::default();
        if conn.count_modes >= 1 {
            conn.modes_ptr = &raw mut mode as u64;
            assert_eq!(
                libc::ioctl(card, DRM_IOCTL_MODE_GETCONNECTOR, &raw mut conn),
                0
            );
        }

        // 3. Create two dumb buffers matching the active resolution (or 640x480).
        let (w, h) = if mode.hdisplay > 0 && mode.vdisplay > 0 {
            (u32::from(mode.hdisplay), u32::from(mode.vdisplay))
        } else {
            mode = DrmModeModeInfo {
                clock: 25_175,
                hdisplay: 640,
                hsync_start: 656,
                hsync_end: 752,
                htotal: 800,
                vdisplay: 480,
                vsync_start: 490,
                vsync_end: 492,
                vtotal: 525,
                ..Default::default()
            };
            (640, 480)
        };
        let mut dumb1 = DrmModeCreateDumb {
            width: w,
            height: h,
            bpp: 32,
            ..Default::default()
        };
        let mut dumb2 = DrmModeCreateDumb {
            width: w,
            height: h,
            bpp: 32,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_CREATE_DUMB, &raw mut dumb1),
            0
        );
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_CREATE_DUMB, &raw mut dumb2),
            0
        );

        // 4. Register FB1 via ADDFB and FB2 via ADDFB2, plus reject invalid handle.
        let mut bad_fb = DrmModeFbCmd {
            width: w,
            height: h,
            pitch: dumb1.pitch,
            bpp: 32,
            depth: 24,
            handle: 0xDEAD,
            ..Default::default()
        };
        assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_ADDFB, &raw mut bad_fb), -1);
        assert_eq!(errno(), libc::ENOENT);

        let mut fb1 = DrmModeFbCmd {
            width: w,
            height: h,
            pitch: dumb1.pitch,
            bpp: 32,
            depth: 24,
            handle: dumb1.handle,
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_ADDFB, &raw mut fb1),
            0,
            "ADDFB: errno {}",
            errno()
        );
        assert!(fb1.fb_id != 0);

        let mut fb2 = DrmModeFbCmd2 {
            width: w,
            height: h,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [dumb2.handle, 0, 0, 0],
            pitches: [dumb2.pitch, 0, 0, 0],
            ..Default::default()
        };
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_ADDFB2, &raw mut fb2),
            0,
            "ADDFB2: errno {}",
            errno()
        );
        assert!(fb2.fb_id != 0 && fb2.fb_id != fb1.fb_id);

        // 5. Verify GETRESOURCES reports both registered framebuffers.
        let mut res_fbs = DrmModeCardRes::default();
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_GETRESOURCES, &raw mut res_fbs),
            0
        );
        assert_eq!(res_fbs.count_fbs, 2);

        // 6. When connected, test SETCRTC -> GETCRTC -> PAGE_FLIP -> GETCRTC -> disable.
        if conn.connection == 1 {
            let mut conn_arr = [conn_id];
            let mut set = DrmModeCrtc {
                set_connectors_ptr: conn_arr.as_mut_ptr() as u64,
                count_connectors: 1,
                crtc_id,
                fb_id: fb1.fb_id,
                mode_valid: 1,
                mode,
                ..Default::default()
            };
            assert_eq!(
                libc::ioctl(card, DRM_IOCTL_MODE_SETCRTC, &raw mut set),
                0,
                "SETCRTC: errno {}",
                errno()
            );

            let mut cur = DrmModeCrtc {
                crtc_id,
                ..Default::default()
            };
            assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_GETCRTC, &raw mut cur), 0);
            assert_eq!(cur.fb_id, fb1.fb_id);
            assert_eq!(cur.mode_valid, 1);

            let mut flip = DrmModeCrtcPageFlip {
                crtc_id,
                fb_id: fb2.fb_id,
                flags: 0,
                ..Default::default()
            };
            assert_eq!(
                libc::ioctl(card, DRM_IOCTL_MODE_PAGE_FLIP, &raw mut flip),
                0,
                "PAGE_FLIP: errno {}",
                errno()
            );

            let mut after = DrmModeCrtc {
                crtc_id,
                ..Default::default()
            };
            assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_GETCRTC, &raw mut after), 0);
            assert_eq!(after.fb_id, fb2.fb_id);

            // Disable CRTC with fb_id = 0 and confirm page flip now fails closed.
            let mut off = DrmModeCrtc {
                crtc_id,
                fb_id: 0,
                mode_valid: 0,
                ..Default::default()
            };
            assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_SETCRTC, &raw mut off), 0);
            assert_eq!(
                libc::ioctl(card, DRM_IOCTL_MODE_PAGE_FLIP, &raw mut flip),
                -1
            );
            assert_eq!(errno(), libc::EINVAL);
        }

        // 7. Tear down framebuffers (plus reject double RMFB) and dumb buffers.
        let mut rm1 = fb1.fb_id;
        let mut rm2 = fb2.fb_id;
        assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_RMFB, &raw mut rm1), 0);
        assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_RMFB, &raw mut rm1), -1);
        assert_eq!(errno(), libc::ENOENT);
        assert_eq!(libc::ioctl(card, DRM_IOCTL_MODE_RMFB, &raw mut rm2), 0);

        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const dumb1.handle),
            0
        );
        assert_eq!(
            libc::ioctl(card, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const dumb2.handle),
            0
        );
        libc::close(card);
    }
}

register_test!(
    test_drm_kms_addfb_setcrtc_page_flip_rmfb,
    skip_if_unavailable: "no /dev/dri/card0 display backend"
);
