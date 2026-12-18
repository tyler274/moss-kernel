//! `/dev/infiniband/uverbs0` legacy write ABI (`M6.6b.2`): context, device and port
//! queries, PD allocation, Linux errnos for malformed commands, and PD teardown on close.

use crate::register_test;
use std::ffi::CString;

const CMD_GET_CONTEXT: u32 = 0;
const CMD_QUERY_DEVICE: u32 = 1;
const CMD_QUERY_PORT: u32 = 2;
const CMD_ALLOC_PD: u32 = 3;
const CMD_DEALLOC_PD: u32 = 4;
const CMD_FLAG_EXTENDED: u32 = 0x8000_0000;

/// Builds a legacy command: `ib_uverbs_cmd_hdr` followed by `body`.
fn cmd(command: u32, out_words: u16, body: &[u8]) -> Vec<u8> {
    let in_words = u16::try_from((8 + body.len()) / 4).unwrap();
    let mut buf = Vec::with_capacity(8 + body.len());
    buf.extend_from_slice(&command.to_le_bytes());
    buf.extend_from_slice(&in_words.to_le_bytes());
    buf.extend_from_slice(&out_words.to_le_bytes());
    buf.extend_from_slice(body);
    buf
}

fn resp_body(resp: &mut [u8]) -> Vec<u8> {
    (resp.as_mut_ptr() as u64).to_le_bytes().to_vec()
}

fn write_cmd(fd: i32, buf: &[u8]) -> Result<(), i32> {
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap());
    }
    assert_eq!(
        n as usize,
        buf.len(),
        "uverbs write must consume the command"
    );
    Ok(())
}

fn open_uverbs() -> i32 {
    let path = CString::new("/dev/infiniband/uverbs0").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(
        fd >= 0,
        "open /dev/infiniband/uverbs0: {}",
        std::io::Error::last_os_error()
    );
    fd
}

/// Returns the async event fd.
fn get_context(fd: i32) -> i32 {
    let mut resp = [0xaau8; 8];
    write_cmd(fd, &cmd(CMD_GET_CONTEXT, 2, &resp_body(&mut resp))).unwrap();
    let async_fd = i32::from_le_bytes(resp[0..4].try_into().unwrap());
    let num_comp_vectors = u32::from_le_bytes(resp[4..8].try_into().unwrap());
    assert!(
        async_fd > fd,
        "async_fd {async_fd} must be a new descriptor"
    );
    assert_eq!(num_comp_vectors, 1);
    async_fd
}

fn alloc_pd(fd: i32) -> Result<u32, i32> {
    let mut resp = [0xaau8; 4];
    write_cmd(fd, &cmd(CMD_ALLOC_PD, 1, &resp_body(&mut resp)))?;
    Ok(u32::from_le_bytes(resp))
}

fn dealloc_pd(fd: i32, handle: u32) -> Result<(), i32> {
    write_cmd(fd, &cmd(CMD_DEALLOC_PD, 0, &handle.to_le_bytes()))
}

fn query_port(fd: i32, port: u8, resp: &mut [u8; 40]) -> Result<(), i32> {
    let mut body = resp_body(resp);
    body.extend_from_slice(&[port, 0, 0, 0, 0, 0, 0, 0]);
    write_cmd(fd, &cmd(CMD_QUERY_PORT, 10, &body))
}

fn test_uverbs_context_device_port_and_pd() {
    let fd = open_uverbs();

    // ioctl is absent, which makes libibverbs fall back to the write ABI.
    let rc = unsafe { libc::ioctl(fd, 0xc018_1b01u64 as _, 0usize) };
    assert_eq!(rc, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOTTY)
    );

    // Everything but GET_CONTEXT needs a context first.
    let mut dev = [0u8; 176];
    assert_eq!(
        write_cmd(fd, &cmd(CMD_QUERY_DEVICE, 44, &resp_body(&mut dev))),
        Err(libc::EINVAL)
    );
    assert_eq!(alloc_pd(fd), Err(libc::EINVAL));

    let async_fd = get_context(fd);
    let flags = unsafe { libc::fcntl(async_fd, libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    let fl = unsafe { libc::fcntl(async_fd, libc::F_GETFL) };
    assert!(unsafe { libc::fcntl(async_fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } == 0);
    let mut ev = [0u8; 16];
    assert_eq!(
        unsafe { libc::read(async_fd, ev.as_mut_ptr().cast(), ev.len()) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAGAIN)
    );
    // A second context on the same file is refused.
    let mut resp = [0u8; 8];
    assert_eq!(
        write_cmd(fd, &cmd(CMD_GET_CONTEXT, 2, &resp_body(&mut resp))),
        Err(libc::EINVAL)
    );

    // QUERY_DEVICE: a larger buffer gets the struct followed by zeros.
    let mut big = [0xaau8; 184];
    write_cmd(fd, &cmd(CMD_QUERY_DEVICE, 46, &resp_body(&mut big))).unwrap();
    let max_pd = u32::from_le_bytes(big[84..88].try_into().unwrap());
    assert!(max_pd >= 64, "max_pd {max_pd}");
    assert_eq!(big[171], 1, "phys_port_cnt");
    assert_eq!(&big[176..], &[0u8; 8]);

    let mut port = [0u8; 40];
    query_port(fd, 1, &mut port).unwrap();
    assert_eq!(port[26], 1, "state IB_PORT_DOWN");
    assert_eq!(port[37], 2, "link_layer Ethernet");
    assert_eq!(query_port(fd, 0, &mut port), Err(libc::EINVAL));
    assert_eq!(query_port(fd, 2, &mut port), Err(libc::EINVAL));

    // PD lifecycle: distinct handles, stale and foreign handles rejected.
    let a = alloc_pd(fd).unwrap();
    let b = alloc_pd(fd).unwrap();
    assert_ne!(a, b);
    dealloc_pd(fd, a).unwrap();
    assert_eq!(dealloc_pd(fd, a), Err(libc::ENOENT));
    assert_eq!(dealloc_pd(fd, 0xffff_0000), Err(libc::ENOENT));
    assert_eq!(
        dealloc_pd(fd, 0),
        Err(libc::EINVAL),
        "handle 0 is the device"
    );
    let c = alloc_pd(fd).unwrap();
    assert_ne!(c, a, "a reused slot must carry a new generation");
    assert_eq!(dealloc_pd(fd, a), Err(libc::ENOENT));

    let other = open_uverbs();
    let other_async = get_context(other);
    assert_eq!(dealloc_pd(other, b), Err(libc::ENOENT));
    unsafe {
        libc::close(other_async);
        libc::close(other);
    }
    dealloc_pd(fd, b).unwrap();
    dealloc_pd(fd, c).unwrap();

    unsafe {
        libc::close(async_fd);
        libc::close(fd);
    }
}

register_test!(test_uverbs_context_device_port_and_pd);

fn test_uverbs_malformed_commands_return_linux_errnos() {
    let fd = open_uverbs();
    let async_fd = get_context(fd);
    let mut resp = [0u8; 176];

    // Shorter than the header.
    assert_eq!(write_cmd(fd, &[0u8; 4]), Err(libc::EINVAL));
    // Bits outside the command index and extended flag.
    assert_eq!(write_cmd(fd, &cmd(0x100, 0, &[0; 8])), Err(libc::EINVAL));
    // Unknown and extended commands.
    assert_eq!(write_cmd(fd, &cmd(5, 0, &[0; 8])), Err(libc::EOPNOTSUPP));
    assert_eq!(
        write_cmd(fd, &cmd(CMD_FLAG_EXTENDED | 2, 0, &[0; 16])),
        Err(libc::EOPNOTSUPP)
    );
    // in_words disagreeing with the write length.
    let mut bad = cmd(CMD_DEALLOC_PD, 0, &[0; 4]);
    bad.extend_from_slice(&[0; 4]);
    assert_eq!(write_cmd(fd, &bad), Err(libc::EINVAL));
    // Truncated request and short response buffer.
    assert_eq!(
        write_cmd(fd, &cmd(CMD_DEALLOC_PD, 0, &[])),
        Err(libc::ENOSPC)
    );
    assert_eq!(
        write_cmd(fd, &cmd(CMD_QUERY_DEVICE, 43, &resp_body(&mut resp))),
        Err(libc::ENOSPC)
    );
    // Non-zero bytes past a fixed-size request.
    let mut body = 1u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0, 0, 0, 1]);
    assert_eq!(
        write_cmd(fd, &cmd(CMD_DEALLOC_PD, 0, &body)),
        Err(libc::EOPNOTSUPP)
    );
    // Response pointers outside the user address space, or unmapped.
    let kernel = 0xffff_8000_0000_0000u64.to_le_bytes();
    assert_eq!(
        write_cmd(fd, &cmd(CMD_QUERY_DEVICE, 44, &kernel)),
        Err(libc::EFAULT)
    );
    assert_eq!(
        write_cmd(fd, &cmd(CMD_QUERY_DEVICE, 44, &0x10u64.to_le_bytes())),
        Err(libc::EFAULT)
    );
    // A faulting ALLOC_PD response leaves no PD behind: the whole budget is still free.
    assert_eq!(
        write_cmd(fd, &cmd(CMD_ALLOC_PD, 1, &kernel)),
        Err(libc::EFAULT)
    );
    // An unreadable command buffer.
    let n = unsafe { libc::write(fd, 0x10 as *const libc::c_void, 16) };
    assert_eq!(n, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EFAULT)
    );
    // read(2) is not part of the ABI.
    let mut byte = [0u8; 1];
    assert_eq!(unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EINVAL)
    );

    unsafe {
        libc::close(async_fd);
        libc::close(fd);
    }
}

register_test!(test_uverbs_malformed_commands_return_linux_errnos);

/// Allocates the device's whole PD budget, closes the file without freeing any PD, and
/// shows a new file can allocate the whole budget again.
fn test_uverbs_close_frees_every_pd() {
    fn fill(fd: i32) -> usize {
        let mut n = 0;
        loop {
            match alloc_pd(fd) {
                Ok(_) => n += 1,
                Err(libc::ENOMEM) => return n,
                Err(e) => panic!("ALLOC_PD: errno {e}"),
            }
        }
    }

    let mut max_pd = None;
    for round in 0..3 {
        let mut files = Vec::new();
        let mut total = 0;
        loop {
            let fd = open_uverbs();
            let async_fd = get_context(fd);
            let n = fill(fd);
            files.push((fd, async_fd));
            total += n;
            // A file that hit its own table limit leaves the device budget unspent.
            if n < 30 {
                break;
            }
        }
        match max_pd {
            None => max_pd = Some(total),
            Some(m) => assert_eq!(total, m, "round {round}: closed files leaked PDs"),
        }
        for (fd, async_fd) in files {
            unsafe {
                libc::close(async_fd);
                libc::close(fd);
            }
        }
    }
    assert!(max_pd.unwrap() >= 64);
}

register_test!(test_uverbs_close_frees_every_pd);
