use crate::register_test;
use std::ffi::CString;

const DM_IOCTL_TYPE: usize = 0xFD;
const DM_IOCTL_SIZE: usize = 312;
const DM_TARGET_SPEC_SIZE: usize = 40;

const fn dm_iowr(nr: usize) -> libc::c_ulong {
    ((3usize << 30) | (DM_IOCTL_SIZE << 16) | (DM_IOCTL_TYPE << 8) | nr) as libc::c_ulong
}

const DM_VERSION: libc::c_ulong = dm_iowr(0);
const DM_DEV_CREATE: libc::c_ulong = dm_iowr(3);
const DM_DEV_REMOVE: libc::c_ulong = dm_iowr(4);
const DM_DEV_SUSPEND: libc::c_ulong = dm_iowr(6);
const DM_DEV_STATUS: libc::c_ulong = dm_iowr(7);
const DM_TABLE_LOAD: libc::c_ulong = dm_iowr(9);
const DM_TABLE_CLEAR: libc::c_ulong = dm_iowr(10);

const DM_SUSPEND_FLAG: u32 = 1 << 1;
const DM_ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
const DM_INACTIVE_PRESENT_FLAG: u32 = 1 << 6;

const NAME_OFF: usize = 48;
const DEV_OFF: usize = 40;
const FLAGS_OFF: usize = 28;
const TARGET_COUNT_OFF: usize = 20;
const DATA_START_OFF: usize = 16;
const DATA_SIZE_OFF: usize = 12;

fn init_dm_header(buf: &mut [u8], name: &str, total_size: usize) {
    assert!(buf.len() >= total_size && total_size >= DM_IOCTL_SIZE);
    buf[..total_size].fill(0);
    // version = [4, 0, 0]
    buf[0..4].copy_from_slice(&4u32.to_le_bytes());
    buf[DATA_SIZE_OFF..DATA_SIZE_OFF + 4].copy_from_slice(&(total_size as u32).to_le_bytes());
    let nb = name.as_bytes();
    assert!(nb.len() < 128);
    buf[NAME_OFF..NAME_OFF + nb.len()].copy_from_slice(nb);
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn build_table_load_buf(name: &str, sectors: u64, target_type: &str, params: &str) -> Vec<u8> {
    let param_bytes = params.as_bytes();
    let payload_len = DM_TARGET_SPEC_SIZE + param_bytes.len() + 1;
    let total_len = DM_IOCTL_SIZE + payload_len;
    let mut buf = vec![0u8; total_len];
    init_dm_header(&mut buf, name, total_len);
    buf[DATA_START_OFF..DATA_START_OFF + 4].copy_from_slice(&(DM_IOCTL_SIZE as u32).to_le_bytes());
    buf[TARGET_COUNT_OFF..TARGET_COUNT_OFF + 4].copy_from_slice(&1u32.to_le_bytes());

    let spec = &mut buf[DM_IOCTL_SIZE..DM_IOCTL_SIZE + DM_TARGET_SPEC_SIZE];
    spec[8..16].copy_from_slice(&sectors.to_le_bytes());
    let tb = target_type.as_bytes();
    assert!(tb.len() < 16);
    spec[24..24 + tb.len()].copy_from_slice(tb);

    let pstart = DM_IOCTL_SIZE + DM_TARGET_SPEC_SIZE;
    buf[pstart..pstart + param_bytes.len()].copy_from_slice(param_bytes);
    buf
}

fn synthetic_xts_key_hex(same_halves: bool) -> String {
    let mut hex = String::with_capacity(128);
    for i in 0u8..64u8 {
        let byte = if same_halves {
            i & 31
        } else {
            i.wrapping_add(1)
        };
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn test_dm_crypt_control_lifecycle() {
    unsafe {
        let path = CString::new("/dev/mapper/control").unwrap();
        let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(
            fd >= 0,
            "open /dev/mapper/control failed: {:?}",
            std::io::Error::last_os_error()
        );

        let mut hdr = [0u8; DM_IOCTL_SIZE];

        // 1. DM_VERSION returns major version 4.
        init_dm_header(&mut hdr, "", DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_VERSION as _, hdr.as_mut_ptr()), 0);
        assert_eq!(read_u32_le(&hdr, 0), 4);
        assert!(read_u32_le(&hdr, 4) >= 48);

        // 2. DM_DEV_CREATE allocates a non-zero minor device number.
        let dev_name = "moss-crypt-test";
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_CREATE as _, hdr.as_mut_ptr()), 0);
        assert!(read_u64_le(&hdr, DEV_OFF) > 0);

        // Duplicate create must fail with EBUSY/EEXIST-class error.
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_CREATE as _, hdr.as_mut_ptr()), -1);

        // 3. DM_TABLE_LOAD rejects weak identical XTS key halves (K1 == K2) and bad ciphers.
        let weak_params = format!(
            "aes-xts-plain64 {} 0 /dev/null 0",
            synthetic_xts_key_hex(true)
        );
        let mut weak_buf = build_table_load_buf(dev_name, 16, "crypt", &weak_params);
        assert_eq!(
            libc::ioctl(fd, DM_TABLE_LOAD as _, weak_buf.as_mut_ptr()),
            -1
        );

        let bad_cipher_params = format!(
            "aes-ecb-null {} 0 /dev/null 0",
            synthetic_xts_key_hex(false)
        );
        let mut bad_cipher_buf = build_table_load_buf(dev_name, 16, "crypt", &bad_cipher_params);
        assert_eq!(
            libc::ioctl(fd, DM_TABLE_LOAD as _, bad_cipher_buf.as_mut_ptr()),
            -1
        );

        // 4. Valid DM_TABLE_LOAD stages an inactive table.
        let valid_params = format!(
            "aes-xts-plain64 {} 0 /dev/null 0 sector_size:512",
            synthetic_xts_key_hex(false)
        );
        let mut load_buf = build_table_load_buf(dev_name, 16, "crypt", &valid_params);
        assert_eq!(
            libc::ioctl(fd, DM_TABLE_LOAD as _, load_buf.as_mut_ptr()),
            0
        );
        let flags = read_u32_le(&load_buf, FLAGS_OFF);
        assert_ne!(flags & DM_INACTIVE_PRESENT_FLAG, 0);
        assert_eq!(flags & DM_ACTIVE_PRESENT_FLAG, 0);

        // 5. DM_DEV_SUSPEND (suspend then resume) atomically activates the table.
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        hdr[FLAGS_OFF..FLAGS_OFF + 4].copy_from_slice(&DM_SUSPEND_FLAG.to_le_bytes());
        assert_eq!(libc::ioctl(fd, DM_DEV_SUSPEND as _, hdr.as_mut_ptr()), 0);
        assert_ne!(read_u32_le(&hdr, FLAGS_OFF) & DM_SUSPEND_FLAG, 0);

        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_SUSPEND as _, hdr.as_mut_ptr()), 0);
        let active_flags = read_u32_le(&hdr, FLAGS_OFF);
        assert_eq!(active_flags & DM_SUSPEND_FLAG, 0);
        assert_ne!(active_flags & DM_ACTIVE_PRESENT_FLAG, 0);
        assert_eq!(active_flags & DM_INACTIVE_PRESENT_FLAG, 0);

        // 6. DM_DEV_STATUS reflects the active table.
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_STATUS as _, hdr.as_mut_ptr()), 0);
        assert_ne!(read_u32_le(&hdr, FLAGS_OFF) & DM_ACTIVE_PRESENT_FLAG, 0);

        // 7. DM_TABLE_CLEAR zeroizes and clears active/inactive tables.
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_TABLE_CLEAR as _, hdr.as_mut_ptr()), 0);

        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_STATUS as _, hdr.as_mut_ptr()), 0);
        assert_eq!(read_u32_le(&hdr, FLAGS_OFF) & DM_ACTIVE_PRESENT_FLAG, 0);

        // 8. DM_DEV_REMOVE removes the device; subsequent status fails closed.
        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_REMOVE as _, hdr.as_mut_ptr()), 0);

        init_dm_header(&mut hdr, dev_name, DM_IOCTL_SIZE);
        assert_eq!(libc::ioctl(fd, DM_DEV_STATUS as _, hdr.as_mut_ptr()), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODEV)
        );

        libc::close(fd);
    }
}

register_test!(test_dm_crypt_control_lifecycle);
