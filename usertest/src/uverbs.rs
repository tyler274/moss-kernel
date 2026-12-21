//! `/dev/infiniband/uverbs0` legacy write ABI (`M6.6b.2`): context, device and port
//! queries, PD allocation, Linux errnos for malformed commands, and PD teardown on close.

use crate::register_test;
use std::ffi::CString;

const CMD_GET_CONTEXT: u32 = 0;
const CMD_QUERY_DEVICE: u32 = 1;
const CMD_QUERY_PORT: u32 = 2;
const CMD_ALLOC_PD: u32 = 3;
const CMD_DEALLOC_PD: u32 = 4;
const CMD_REG_MR: u32 = 9;
const CMD_DEREG_MR: u32 = 13;
const CMD_CREATE_CQ: u32 = 18;
const CMD_DESTROY_CQ: u32 = 20;
const CMD_POLL_CQ: u32 = 21;
const CMD_CREATE_QP: u32 = 23;
const CMD_QUERY_QP: u32 = 24;
const CMD_MODIFY_QP: u32 = 25;
const CMD_DESTROY_QP: u32 = 26;
const CMD_POST_SEND: u32 = 27;
const CMD_POST_RECV: u32 = 28;
const CMD_CREATE_SRQ: u32 = 31;
const CMD_MODIFY_SRQ: u32 = 32;
const CMD_QUERY_SRQ: u32 = 33;
const CMD_DESTROY_SRQ: u32 = 34;
const CMD_POST_SRQ_RECV: u32 = 35;
const CMD_FLAG_EXTENDED: u32 = 0x8000_0000;
const CMD_EX_REG_DMABUF_MR: u32 = CMD_FLAG_EXTENDED | 0x45;

const IB_SRQ_MAX_WR: u32 = 1 << 0;
const IB_SRQ_LIMIT: u32 = 1 << 1;

const DRM_IOCTL_PRIME_HANDLE_TO_FD: libc::Ioctl = 0xC00C_642Du32 as libc::Ioctl;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::Ioctl = 0xC020_64B2u32 as libc::Ioctl;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::Ioctl = 0xC004_64B4u32 as libc::Ioctl;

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
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

#[repr(C)]
struct DrmModeDestroyDumb {
    handle: u32,
}

const IB_ACCESS_LOCAL_WRITE: u32 = 1 << 0;
const IB_ACCESS_REMOTE_WRITE: u32 = 1 << 1;
const IB_ACCESS_REMOTE_READ: u32 = 1 << 2;

const IB_QPT_RC: u8 = 2;
const IB_QPS_INIT: u8 = 1;
const IB_QPS_RTR: u8 = 2;
const IB_QPS_RTS: u8 = 3;
const IB_QP_STATE: u32 = 1 << 0;
const IB_QP_PORT: u32 = 1 << 5;
const IB_QP_DEST_QPN: u32 = 1 << 11;

const IB_WR_RDMA_WRITE: u32 = 0;
const IB_WR_SEND: u32 = 2;
const IB_WR_SEND_WITH_IMM: u32 = 3;
const IB_WR_RDMA_READ: u32 = 4;
const IB_SEND_SIGNALED: u32 = 1 << 1;

const IB_WC_SUCCESS: u32 = 0;
const IB_WC_SEND: u32 = 0;
const IB_WC_RDMA_WRITE: u32 = 1;
const IB_WC_RDMA_READ: u32 = 2;
const IB_WC_RECV: u32 = 1 << 7;
const IB_WC_WITH_IMM: u32 = 1 << 1;
const SEND_WR_SIZE: usize = 56;
const RECV_WR_SIZE: usize = 16;
const WC_SIZE: usize = 48;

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

    // RDMA_VERBS_IOCTL (0xc018_1b01) with null pointer returns EFAULT; unknown ioctl returns ENOTTY.
    let rc = unsafe { libc::ioctl(fd, 0xc018_1b01u64 as _, 0usize) };
    assert_eq!(rc, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EFAULT)
    );
    let rc = unsafe { libc::ioctl(fd, 0xc018_1b99u64 as _, 0usize) };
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

/// Allocates PDs until the file, user or device limit refuses one.
fn fill(fd: i32) -> usize {
    let mut n = 0;
    loop {
        match alloc_pd(fd) {
            Ok(_) => n += 1,
            Err(libc::ENOMEM | libc::EAGAIN) => return n,
            Err(e) => panic!("ALLOC_PD: errno {e}"),
        }
    }
}

/// Opens files and fills each until a limit other than the per-file table stops it.
/// Returns the open `(fd, async_fd)` pairs and the PDs they hold.
fn flood() -> (Vec<(i32, i32)>, usize) {
    let mut files = Vec::new();
    let mut total = 0;
    loop {
        let fd = open_uverbs();
        let async_fd = get_context(fd);
        let n = fill(fd);
        files.push((fd, async_fd));
        total += n;
        // A file that hit its own table limit leaves the user and device budgets unspent.
        if n < 30 {
            return (files, total);
        }
    }
}

fn close_all(files: Vec<(i32, i32)>) {
    for (fd, async_fd) in files {
        unsafe {
            libc::close(async_fd);
            libc::close(fd);
        }
    }
}

/// Allocates the caller's whole PD quota, closes the files without freeing any PD, and
/// shows new files can allocate the whole quota again.
fn test_uverbs_close_frees_every_pd() {
    let mut max_pd = None;
    for round in 0..3 {
        let (files, total) = flood();
        match max_pd {
            None => max_pd = Some(total),
            Some(m) => assert_eq!(total, m, "round {round}: closed files leaked PDs"),
        }
        close_all(files);
    }
    assert!(max_pd.unwrap() >= 64);
}

register_test!(test_uverbs_close_frees_every_pd);

/// Lowest descriptor number `open` would hand out now.
fn lowest_free_fd() -> i32 {
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(fd >= 0);
    unsafe { libc::close(fd) };
    fd
}

fn fd_is_open(fd: i32) -> bool {
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// A `GET_CONTEXT` whose response copy faults on a `PROT_NONE` page fails with `EFAULT`,
/// publishes no async fd, and never closes a descriptor another thread opened meanwhile.
fn test_uverbs_faulting_get_context_leaves_other_fds_untouched() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // A mapped page with no access: the copy faults, and unlike an unmapped page no later
    // mmap (such as a thread stack) can take the address.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    let faulting = (page as u64).to_le_bytes();

    let fd = open_uverbs();
    let keep = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(keep >= 0);
    let free = lowest_free_fd();
    assert_eq!(
        write_cmd(fd, &cmd(CMD_GET_CONTEXT, 2, &faulting)),
        Err(libc::EFAULT)
    );
    assert!(fd_is_open(fd) && fd_is_open(keep));
    assert!(!fd_is_open(free), "no async fd was published");
    assert_eq!(lowest_free_fd(), free, "the reserved number was released");

    // Another thread opens files while faulting GET_CONTEXTs run. Closing the async fd by
    // number on the error path would close one of these; reserving the number never does.
    let stop = Arc::new(AtomicBool::new(false));
    let racer = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut checked = 0u32;
            while !stop.load(Ordering::Acquire) {
                let mine =
                    unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                assert!(mine >= 0);
                unsafe { libc::sched_yield() };
                assert!(fd_is_open(mine), "fd {mine} was closed by another thread");
                unsafe { libc::close(mine) };
                checked += 1;
            }
            checked
        })
    };
    for _ in 0..200 {
        let other = open_uverbs();
        assert_eq!(
            write_cmd(other, &cmd(CMD_GET_CONTEXT, 2, &faulting)),
            Err(libc::EFAULT)
        );
        unsafe { libc::close(other) };
    }
    stop.store(true, Ordering::Release);
    assert!(racer.join().unwrap() > 0);
    assert!(fd_is_open(fd) && fd_is_open(keep));

    // The file whose GET_CONTEXT faulted can open its context afterwards.
    let async_fd = get_context(fd);
    unsafe {
        libc::close(async_fd);
        libc::close(keep);
        libc::close(fd);
        libc::munmap(page, 4096);
    }
}

register_test!(test_uverbs_faulting_get_context_leaves_other_fds_untouched);

/// Runs `f` in a child switched to `uid` and returns its exit status.
fn as_user(uid: u32, f: impl FnOnce() -> i32) -> libc::pid_t {
    unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            if libc::setgid(uid) != 0 || libc::setuid(uid) != 0 {
                libc::_exit(100);
            }
            libc::_exit(f());
        }
        child
    }
}

fn wait_ok(child: libc::pid_t, what: &str) {
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "{what}: status {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "{what} failed");
}

/// One unprivileged user flooding PDs stops at its own quota with `EAGAIN`, while a second
/// user still allocates its whole quota.
fn test_uverbs_pd_flood_does_not_block_another_user() {
    let mut ready = [0i32; 2];
    let mut done = [0i32; 2];
    assert_eq!(
        unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    assert_eq!(
        unsafe { libc::pipe2(done.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );

    let flooder = as_user(1000, || {
        let (files, total) = flood();
        let fd = files.last().unwrap().0;
        let step = if total != 256 {
            1
        } else if alloc_pd(fd) != Err(libc::EAGAIN) {
            2
        } else {
            0
        };
        // Hold every PD until the second user has finished.
        let byte = [step as u8];
        unsafe { libc::write(ready[1], byte.as_ptr().cast(), 1) };
        let mut wait = [0u8; 1];
        unsafe { libc::read(done[0], wait.as_mut_ptr().cast(), 1) };
        close_all(files);
        step
    });
    let mut step = [0u8; 1];
    assert_eq!(
        unsafe { libc::read(ready[0], step.as_mut_ptr().cast(), 1) },
        1
    );
    assert_eq!(step[0], 0, "flooder step {} failed", step[0]);

    let second = as_user(1001, || {
        let (files, total) = flood();
        close_all(files);
        if total == 256 { 0 } else { 1 }
    });
    wait_ok(second, "second user");
    unsafe { libc::write(done[1], [0u8].as_ptr().cast(), 1) };
    wait_ok(flooder, "flooder");
    for fd in ready.into_iter().chain(done) {
        unsafe { libc::close(fd) };
    }
}

register_test!(test_uverbs_pd_flood_does_not_block_another_user);

fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn ex_cmd(command: u32, resp: &mut [u8], body: &[u8]) -> Vec<u8> {
    assert_eq!(body.len() % 8, 0);
    assert_eq!(resp.len() % 8, 0);
    let in_words = u16::try_from(body.len() / 8).unwrap();
    let out_words = u16::try_from(resp.len() / 8).unwrap();
    let mut buf = Vec::with_capacity(24 + body.len());
    buf.extend_from_slice(&command.to_le_bytes());
    buf.extend_from_slice(&in_words.to_le_bytes());
    buf.extend_from_slice(&out_words.to_le_bytes());
    buf.extend_from_slice(&(resp.as_mut_ptr() as u64).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // provider_in_words
    buf.extend_from_slice(&0u16.to_le_bytes()); // provider_out_words
    buf.extend_from_slice(&0u32.to_le_bytes()); // cmd_hdr_reserved
    buf.extend_from_slice(body);
    buf
}

fn reg_mr(fd: i32, pd: u32, addr: u64, len: u64, access: u32) -> Result<u32, i32> {
    let mut resp = [0u8; 12];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&addr.to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&addr.to_le_bytes()); // hca_va
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&access.to_le_bytes());
    write_cmd(fd, &cmd(CMD_REG_MR, 3, &body))?;
    let handle = u32_le(&resp, 0);
    assert_eq!(u32_le(&resp, 4), handle);
    assert_eq!(u32_le(&resp, 8), handle);
    Ok(handle)
}

fn dereg_mr(fd: i32, mr: u32) -> Result<(), i32> {
    write_cmd(fd, &cmd(CMD_DEREG_MR, 0, &mr.to_le_bytes()))
}

fn create_cq(fd: i32, cqe: u32) -> Result<u32, i32> {
    let mut resp = [0u8; 8];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&0u64.to_le_bytes()); // user_handle
    body.extend_from_slice(&cqe.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // comp_vector
    body.extend_from_slice(&(-1i32).to_le_bytes()); // comp_channel
    body.extend_from_slice(&0u32.to_le_bytes()); // reserved
    write_cmd(fd, &cmd(CMD_CREATE_CQ, 2, &body))?;
    Ok(u32_le(&resp, 0))
}

fn destroy_cq(fd: i32, cq: u32) -> Result<(), i32> {
    let mut resp = [0u8; 8];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&cq.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_DESTROY_CQ, 2, &body))
}

fn create_srq(fd: i32, pd: u32, max_wr: u32, max_sge: u32) -> Result<u32, i32> {
    let mut resp = [0u8; 16];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&0u64.to_le_bytes()); // user_handle
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&max_wr.to_le_bytes());
    body.extend_from_slice(&max_sge.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // srq_limit
    write_cmd(fd, &cmd(CMD_CREATE_SRQ, 4, &body))?;
    Ok(u32_le(&resp, 0))
}

fn destroy_srq(fd: i32, srq: u32) -> Result<(), i32> {
    let mut resp = [0u8; 4];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&srq.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_DESTROY_SRQ, 1, &body))
}

fn create_qp(
    fd: i32,
    pd: u32,
    send_cq: u32,
    recv_cq: u32,
    srq: Option<u32>,
) -> Result<(u32, u32), i32> {
    let mut resp = [0u8; 32];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&0u64.to_le_bytes()); // user_handle
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&send_cq.to_le_bytes());
    body.extend_from_slice(&recv_cq.to_le_bytes());
    body.extend_from_slice(&srq.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&16u32.to_le_bytes()); // max_send_wr
    body.extend_from_slice(&16u32.to_le_bytes()); // max_recv_wr
    body.extend_from_slice(&4u32.to_le_bytes()); // max_send_sge
    body.extend_from_slice(&4u32.to_le_bytes()); // max_recv_sge
    body.extend_from_slice(&0u32.to_le_bytes()); // max_inline_data
    body.push(0); // sq_sig_all
    body.push(IB_QPT_RC);
    body.push(u8::from(srq.is_some()));
    body.push(0); // reserved
    write_cmd(fd, &cmd(CMD_CREATE_QP, 8, &body))?;
    Ok((u32_le(&resp, 0), u32_le(&resp, 4)))
}

fn destroy_qp(fd: i32, qp: u32) -> Result<(), i32> {
    let mut resp = [0u8; 4];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&qp.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_DESTROY_QP, 1, &body))
}

fn modify_qp(fd: i32, qp: u32, attr_mask: u32, qp_state: u8, dest_qpn: u32) -> Result<(), i32> {
    let mut body = vec![0u8; 112];
    body[64..68].copy_from_slice(&qp.to_le_bytes());
    body[68..72].copy_from_slice(&attr_mask.to_le_bytes());
    body[84..88].copy_from_slice(&dest_qpn.to_le_bytes());
    body[96] = qp_state;
    body[104] = 1; // port_num
    write_cmd(fd, &cmd(CMD_MODIFY_QP, 0, &body))
}

fn transition_qp_to_rts(fd: i32, qp: u32, dest_qpn: u32) {
    modify_qp(fd, qp, IB_QP_STATE | IB_QP_PORT, IB_QPS_INIT, 0).unwrap();
    let rtr_mask = IB_QP_STATE | if dest_qpn != 0 { IB_QP_DEST_QPN } else { 0 };
    modify_qp(fd, qp, rtr_mask, IB_QPS_RTR, dest_qpn).unwrap();
    modify_qp(fd, qp, IB_QP_STATE, IB_QPS_RTS, 0).unwrap();
}

fn post_recv_cmd(
    fd: i32,
    cmd_id: u32,
    handle: u32,
    wr_id: u64,
    addr: u64,
    len: u32,
    lkey: u32,
) -> Result<(), i32> {
    let mut resp = [0u8; 4];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&handle.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // wr_count
    body.extend_from_slice(&1u32.to_le_bytes()); // sge_count
    body.extend_from_slice(&(RECV_WR_SIZE as u32).to_le_bytes());
    body.extend_from_slice(&wr_id.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // num_sge
    body.extend_from_slice(&0u32.to_le_bytes()); // reserved
    body.extend_from_slice(&addr.to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&lkey.to_le_bytes());
    write_cmd(fd, &cmd(cmd_id, 1, &body))
}

fn post_send_one(
    fd: i32,
    qp: u32,
    wr_id: u64,
    opcode: u32,
    imm: u32,
    remote: (u64, u32),
    local: (u64, u32, u32),
) -> Result<(), i32> {
    let mut resp = [0u8; 4];
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&qp.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // wr_count
    body.extend_from_slice(&1u32.to_le_bytes()); // sge_count
    body.extend_from_slice(&(SEND_WR_SIZE as u32).to_le_bytes());
    body.extend_from_slice(&wr_id.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // num_sge
    body.extend_from_slice(&opcode.to_le_bytes());
    body.extend_from_slice(&IB_SEND_SIGNALED.to_le_bytes());
    body.extend_from_slice(&imm.to_le_bytes());
    body.extend_from_slice(&remote.0.to_le_bytes());
    body.extend_from_slice(&remote.1.to_le_bytes());
    body.extend_from_slice(&[0u8; 20]);
    body.extend_from_slice(&local.0.to_le_bytes());
    body.extend_from_slice(&local.1.to_le_bytes());
    body.extend_from_slice(&local.2.to_le_bytes());
    write_cmd(fd, &cmd(CMD_POST_SEND, 1, &body))
}

fn poll_cq(fd: i32, cq: u32, ne: u32) -> Vec<u8> {
    let mut resp = vec![0u8; 8 + ne as usize * WC_SIZE];
    let out_words = u16::try_from(resp.len() / 4).unwrap();
    let mut body = resp_body(&mut resp);
    body.extend_from_slice(&cq.to_le_bytes());
    body.extend_from_slice(&ne.to_le_bytes());
    write_cmd(fd, &cmd(CMD_POLL_CQ, out_words, &body)).unwrap();
    resp
}

fn reg_dmabuf_mr(fd: i32, pd: u32, dmabuf_fd: i32, len: u64) -> Result<u32, i32> {
    let mut resp = [0u8; 16];
    let mut body = Vec::with_capacity(40);
    body.extend_from_slice(&0u64.to_le_bytes()); // offset
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&0x10_0000u64.to_le_bytes()); // iova
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&dmabuf_fd.to_le_bytes());
    body.extend_from_slice(&(IB_ACCESS_LOCAL_WRITE | IB_ACCESS_REMOTE_READ).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // reserved
    write_cmd(fd, &ex_cmd(CMD_EX_REG_DMABUF_MR, &mut resp, &body))?;
    Ok(u32_le(&resp, 0))
}

/// Live QEMU E2E test over `/dev/infiniband/uverbs0`: exercises MR, CQ, QP state machine,
/// `POST_SEND`/`POST_RECV` (`SEND_WITH_IMM`, `RDMA_WRITE`, `RDMA_READ`), `SRQ`, `POLL_CQ`
/// byte-for-byte loopback, DAG `EBUSY` checks, and `CMD_EX_REG_DMABUF_MR` validation.
fn test_uverbs_mr_cq_qp_modify_post_send_recv_srq_loopback() {
    let fd = open_uverbs();
    let async_fd = get_context(fd);
    let pd = alloc_pd(fd).unwrap();
    let send_cq = create_cq(fd, 16).unwrap();
    let recv_cq = create_cq(fd, 16).unwrap();

    let tx_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    let rx_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(tx_ptr, libc::MAP_FAILED);
    assert_ne!(rx_ptr, libc::MAP_FAILED);

    let pattern: [u8; 32] = core::array::from_fn(|i| 0x40u8.wrapping_add(i as u8));
    unsafe {
        std::ptr::copy_nonoverlapping(pattern.as_ptr(), tx_ptr.cast::<u8>(), pattern.len());
        std::ptr::write_bytes(rx_ptr.cast::<u8>(), 0, 4096);
    }

    let rw = IB_ACCESS_LOCAL_WRITE | IB_ACCESS_REMOTE_READ | IB_ACCESS_REMOTE_WRITE;
    let tx_addr = tx_ptr as u64;
    let rx_addr = rx_ptr as u64;
    let tx_mr = reg_mr(fd, pd, tx_addr, 4096, rw).unwrap();
    let rx_mr = reg_mr(fd, pd, rx_addr, 4096, rw).unwrap();
    assert_eq!(dealloc_pd(fd, pd), Err(libc::EBUSY));

    let (qp1, _qpn1) = create_qp(fd, pd, send_cq, recv_cq, None).unwrap();
    let (qp2, qpn2) = create_qp(fd, pd, send_cq, recv_cq, None).unwrap();
    assert_eq!(destroy_cq(fd, send_cq), Err(libc::EBUSY));
    assert_eq!(destroy_cq(fd, recv_cq), Err(libc::EBUSY));

    // Illegal transitions and pre-INIT/pre-RTS work requests are rejected.
    assert_eq!(
        post_send_one(fd, qp1, 1, IB_WR_SEND, 0, (0, 0), (tx_addr, 32, tx_mr)),
        Err(libc::EINVAL)
    );
    assert_eq!(
        modify_qp(fd, qp1, IB_QP_STATE, IB_QPS_RTS, 0),
        Err(libc::EINVAL)
    );
    assert_eq!(
        post_recv_cmd(fd, CMD_POST_RECV, qp2, 0x201, rx_addr, 32, rx_mr),
        Err(libc::EINVAL)
    );

    transition_qp_to_rts(fd, qp1, qpn2);
    transition_qp_to_rts(fd, qp2, 0);

    // 1. Two-QP SEND_WITH_IMM -> POST_RECV loopback.
    post_recv_cmd(fd, CMD_POST_RECV, qp2, 0x201, rx_addr, 32, rx_mr).unwrap();
    post_send_one(
        fd,
        qp1,
        0x101,
        IB_WR_SEND_WITH_IMM,
        0x51a7_cafe,
        (0, 0),
        (tx_addr, 32, tx_mr),
    )
    .unwrap();
    let scq = poll_cq(fd, send_cq, 4);
    assert_eq!(u32_le(&scq, 0), 1);
    assert_eq!(u64_le(&scq, 8), 0x101);
    assert_eq!(u32_le(&scq, 16), IB_WC_SUCCESS);
    assert_eq!(u32_le(&scq, 20), IB_WC_SEND);
    assert_eq!(u32_le(&scq, 28), 32);

    let rcq = poll_cq(fd, recv_cq, 4);
    assert_eq!(u32_le(&rcq, 0), 1);
    assert_eq!(u64_le(&rcq, 8), 0x201);
    assert_eq!(u32_le(&rcq, 16), IB_WC_SUCCESS);
    assert_eq!(u32_le(&rcq, 20), IB_WC_RECV);
    assert_eq!(u32_le(&rcq, 28), 32);
    assert_eq!(u32_le(&rcq, 32), 0x51a7_cafe);
    assert_eq!(u32_le(&rcq, 44), IB_WC_WITH_IMM);
    let mut got = [0u8; 32];
    unsafe { std::ptr::copy_nonoverlapping(rx_ptr.cast::<u8>(), got.as_mut_ptr(), 32) };
    assert_eq!(got, pattern);

    // 2. RDMA_WRITE (tx[0..32] -> rx[64..96]) and RDMA_READ (rx[64..96] -> tx[128..160]).
    post_send_one(
        fd,
        qp1,
        0x102,
        IB_WR_RDMA_WRITE,
        0,
        (rx_addr + 64, rx_mr),
        (tx_addr, 32, tx_mr),
    )
    .unwrap();
    post_send_one(
        fd,
        qp1,
        0x103,
        IB_WR_RDMA_READ,
        0,
        (rx_addr + 64, rx_mr),
        (tx_addr + 128, 32, tx_mr),
    )
    .unwrap();
    let scq2 = poll_cq(fd, send_cq, 4);
    assert_eq!(u32_le(&scq2, 0), 2);
    assert_eq!(u64_le(&scq2, 8), 0x102);
    assert_eq!(u32_le(&scq2, 20), IB_WC_RDMA_WRITE);
    assert_eq!(u64_le(&scq2, 8 + WC_SIZE), 0x103);
    assert_eq!(u32_le(&scq2, 20 + WC_SIZE), IB_WC_RDMA_READ);
    unsafe {
        std::ptr::copy_nonoverlapping(rx_ptr.cast::<u8>().add(64), got.as_mut_ptr(), 32);
    }
    assert_eq!(got, pattern);
    unsafe {
        std::ptr::copy_nonoverlapping(tx_ptr.cast::<u8>().add(128), got.as_mut_ptr(), 32);
    }
    assert_eq!(got, pattern);

    // 3. SRQ-backed QP receive loopback + MODIFY_SRQ / QUERY_SRQ + QUERY_QP.
    let srq = create_srq(fd, pd, 8, 4).unwrap();
    let mut qsrq = [0u8; 16];
    let mut qsrq_body = resp_body(&mut qsrq);
    qsrq_body.extend_from_slice(&srq.to_le_bytes());
    qsrq_body.extend_from_slice(&0u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_QUERY_SRQ, 4, &qsrq_body)).unwrap();
    assert_eq!(u32_le(&qsrq, 0), 8);
    assert_eq!(u32_le(&qsrq, 4), 4);
    assert_eq!(u32_le(&qsrq, 8), 0);

    let mut msrq = Vec::new();
    msrq.extend_from_slice(&srq.to_le_bytes());
    msrq.extend_from_slice(&(IB_SRQ_MAX_WR | IB_SRQ_LIMIT).to_le_bytes());
    msrq.extend_from_slice(&16u32.to_le_bytes());
    msrq.extend_from_slice(&3u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_MODIFY_SRQ, 0, &msrq)).unwrap();
    let mut qsrq2 = [0u8; 16];
    let mut qsrq2_body = resp_body(&mut qsrq2);
    qsrq2_body.extend_from_slice(&srq.to_le_bytes());
    qsrq2_body.extend_from_slice(&0u32.to_le_bytes());
    write_cmd(fd, &cmd(CMD_QUERY_SRQ, 4, &qsrq2_body)).unwrap();
    assert_eq!(u32_le(&qsrq2, 0), 16);
    assert_eq!(u32_le(&qsrq2, 8), 3);

    let (qp_srq, qpn_srq) = create_qp(fd, pd, send_cq, recv_cq, Some(srq)).unwrap();
    assert_eq!(destroy_srq(fd, srq), Err(libc::EBUSY));
    transition_qp_to_rts(fd, qp_srq, 0);
    modify_qp(fd, qp1, IB_QP_DEST_QPN, IB_QPS_RTS, qpn_srq).unwrap();

    let mut qqp = [0u8; 128];
    let mut qqp_body = resp_body(&mut qqp);
    qqp_body.extend_from_slice(&qp1.to_le_bytes());
    qqp_body.extend_from_slice(&(IB_QP_STATE | IB_QP_DEST_QPN).to_le_bytes());
    write_cmd(fd, &cmd(CMD_QUERY_QP, 32, &qqp_body)).unwrap();
    assert_eq!(qqp[108], IB_QPS_RTS, "QUERY_QP state RTS");
    assert_eq!(u32_le(&qqp, 96), qpn_srq, "QUERY_QP dest_qp_num");
    assert_eq!(qqp[116], 1, "QUERY_QP port_num");

    post_recv_cmd(fd, CMD_POST_SRQ_RECV, srq, 0x301, rx_addr + 256, 32, rx_mr).unwrap();
    post_send_one(fd, qp1, 0x104, IB_WR_SEND, 0, (0, 0), (tx_addr, 32, tx_mr)).unwrap();
    let rcq_srq = poll_cq(fd, recv_cq, 4);
    assert_eq!(u32_le(&rcq_srq, 0), 1);
    assert_eq!(u64_le(&rcq_srq, 8), 0x301);
    assert_eq!(u32_le(&rcq_srq, 20), IB_WC_RECV);
    assert_eq!(u32_le(&rcq_srq, 28), 32);
    unsafe {
        std::ptr::copy_nonoverlapping(rx_ptr.cast::<u8>().add(256), got.as_mut_ptr(), 32);
    }
    assert_eq!(got, pattern);

    // 4. Negative CMD_EX_REG_DMABUF_MR checks: non-dmabuf fd and negative fd return EINVAL.
    let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(null_fd >= 0);
    assert_eq!(reg_dmabuf_mr(fd, pd, null_fd, 4096), Err(libc::EINVAL));
    assert_eq!(reg_dmabuf_mr(fd, pd, -1, 4096), Err(libc::EINVAL));
    unsafe { libc::close(null_fd) };

    // 5. Positive live CMD_EX_REG_DMABUF_MR check against an exported DRM PRIME dma-buf fd.
    // Headless targets without a DRM display node return ENOENT; skip step 5 honestly.
    let card_fd = unsafe { libc::open(c"/dev/dri/card0".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if card_fd < 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        assert_eq!(
            err,
            Some(libc::ENOENT),
            "open /dev/dri/card0 for dma-buf export: errno {err:?}"
        );
        println!("skipping positive dma-buf MR check: /dev/dri/card0 absent (ENOENT)");
    } else {
        let mut dumb = DrmModeCreateDumb {
            width: 64,
            height: 64,
            bpp: 32,
            ..Default::default()
        };
        assert_eq!(
            unsafe { libc::ioctl(card_fd, DRM_IOCTL_MODE_CREATE_DUMB, &raw mut dumb) },
            0
        );
        assert!(dumb.size >= 4096);
        let mut prime = DrmPrimeHandle {
            handle: dumb.handle,
            flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            fd: -1,
        };
        assert_eq!(
            unsafe { libc::ioctl(card_fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &raw mut prime) },
            0
        );
        assert!(prime.fd >= 0);
        // Oversized length fails closed with EINVAL.
        assert_eq!(
            reg_dmabuf_mr(fd, pd, prime.fd, dumb.size + 4096),
            Err(libc::EINVAL)
        );
        let dmabuf_mr = reg_dmabuf_mr(fd, pd, prime.fd, 4096).unwrap();
        // Closing the exported fd keeps the dma-buf alive while the MR is registered.
        unsafe { libc::close(prime.fd) };
        assert_eq!(dealloc_pd(fd, pd), Err(libc::EBUSY));
        dereg_mr(fd, dmabuf_mr).unwrap();
        let destroy = DrmModeDestroyDumb {
            handle: dumb.handle,
        };
        assert_eq!(
            unsafe { libc::ioctl(card_fd, DRM_IOCTL_MODE_DESTROY_DUMB, &raw const destroy) },
            0
        );
        unsafe { libc::close(card_fd) };
    }

    // Tear down in DAG order.
    destroy_qp(fd, qp_srq).unwrap();
    destroy_qp(fd, qp2).unwrap();
    destroy_qp(fd, qp1).unwrap();
    destroy_srq(fd, srq).unwrap();
    destroy_cq(fd, send_cq).unwrap();
    destroy_cq(fd, recv_cq).unwrap();
    dereg_mr(fd, tx_mr).unwrap();
    dereg_mr(fd, rx_mr).unwrap();
    dealloc_pd(fd, pd).unwrap();
    unsafe {
        libc::close(async_fd);
        libc::close(fd);
        libc::munmap(tx_ptr, 4096);
        libc::munmap(rx_ptr, 4096);
    }
}

register_test!(test_uverbs_mr_cq_qp_modify_post_send_recv_srq_loopback);

/// Live E2E test for `rdma-core` discovery surfaces (`/sys/class/infiniband*`,
/// `RDMA_VERBS_IOCTL` + Linux `v7.4` `query_comp_cntr_caps`, `NETLINK_RDMA`
/// `RDMA_NLDEV_CMD_GET`, and `/dev/infiniband/rdma_cm` `CREATE_ID`/`DESTROY_ID`).
fn test_rdma_core_sysfs_ioctl_netlink_and_rdma_cm() {
    // 1. sysfs class attributes.
    if let Ok(abi) = std::fs::read_to_string("/sys/class/infiniband_verbs/uverbs0/abi_version") {
        assert_eq!(abi, "6\n");
        assert_eq!(
            std::fs::read_to_string("/sys/class/infiniband_verbs/uverbs0/ibdev").unwrap(),
            "moss0\n"
        );
        assert_eq!(
            std::fs::read_to_string("/sys/class/infiniband/moss0/node_type").unwrap(),
            "1: CA\n"
        );
        assert_eq!(
            std::fs::read_to_string("/sys/class/infiniband/moss0/ports/1/state").unwrap(),
            "1: DOWN\n"
        );
        assert_eq!(
            std::fs::read_to_string("/sys/class/infiniband/moss0/ports/1/link_layer").unwrap(),
            "Ethernet\n"
        );
    }

    // 2. RDMA_VERBS_IOCTL: QUERY_CONTEXT and Linux v7.4 QUERY_COMP_CNTR_CAPS.
    let fd = open_uverbs();
    let mut num_comp_vectors = 0u32;
    let mut ioctl_buf = [0u8; 24 + 16];
    let ioctl_len = ioctl_buf.len() as u16;
    ioctl_buf[0..2].copy_from_slice(&ioctl_len.to_le_bytes());
    ioctl_buf[2..4].copy_from_slice(&0u16.to_le_bytes()); // UVERBS_OBJECT_DEVICE
    ioctl_buf[4..6].copy_from_slice(&4u16.to_le_bytes()); // UVERBS_METHOD_QUERY_CONTEXT
    ioctl_buf[6..8].copy_from_slice(&1u16.to_le_bytes()); // num_attrs
    ioctl_buf[24..26].copy_from_slice(&0u16.to_le_bytes()); // NUM_COMP_VECTORS
    ioctl_buf[26..28].copy_from_slice(&4u16.to_le_bytes()); // len
    ioctl_buf[32..40].copy_from_slice(&((&raw mut num_comp_vectors) as u64).to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, 0xc018_1b01u64 as _, ioctl_buf.as_mut_ptr()) },
        0
    );
    assert_eq!(num_comp_vectors, 1);
    let out_flags = u16::from_le_bytes([ioctl_buf[28], ioctl_buf[29]]);
    assert_ne!(out_flags & 2, 0, "UVERBS_ATTR_F_VALID_OUTPUT must be set");

    let mut max_counters = 99u32;
    ioctl_buf[4..6].copy_from_slice(&8u16.to_le_bytes()); // UVERBS_METHOD_QUERY_COMP_CNTR_CAPS
    ioctl_buf[28..30].copy_from_slice(&0u16.to_le_bytes());
    ioctl_buf[32..40].copy_from_slice(&((&raw mut max_counters) as u64).to_le_bytes());
    assert_eq!(
        unsafe { libc::ioctl(fd, 0xc018_1b01u64 as _, ioctl_buf.as_mut_ptr()) },
        0
    );
    assert_eq!(max_counters, 0);
    unsafe { libc::close(fd) };

    // 3. NETLINK_RDMA (20) RDMA_NLDEV_CMD_GET dump.
    let nl = unsafe {
        libc::socket(
            16, /* AF_NETLINK */
            libc::SOCK_RAW,
            20, /* NETLINK_RDMA */
        )
    };
    assert!(nl >= 0, "socket(AF_NETLINK, NETLINK_RDMA) failed");
    let mut req = [0u8; 16];
    req[0..4].copy_from_slice(&16u32.to_le_bytes());
    let nlmsg_type: u16 = (5 << 10) | 1; // RDMA_NL_NLDEV | RDMA_NLDEV_CMD_GET
    req[4..6].copy_from_slice(&nlmsg_type.to_le_bytes());
    req[8..12].copy_from_slice(&7u32.to_le_bytes());
    let sent = unsafe { libc::send(nl, req.as_ptr().cast(), req.len(), 0) };
    assert_eq!(sent, 16);
    let mut rx = [0u8; 256];
    let n = unsafe { libc::recv(nl, rx.as_mut_ptr().cast(), rx.len(), 0) };
    assert!(n > 16);
    assert!(rx[..n as usize].windows(5).any(|w| w == b"moss0"));
    unsafe { libc::close(nl) };

    // 4. /dev/infiniband/rdma_cm CREATE_ID / DESTROY_ID.
    let cm_path = CString::new("/dev/infiniband/rdma_cm").unwrap();
    let cm_fd = unsafe { libc::open(cm_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(cm_fd >= 0, "open /dev/infiniband/rdma_cm failed");
    let mut cm_id = 0u32;
    let mut create_cmd = [0u8; 8 + 24];
    create_cmd[0..4].copy_from_slice(&0u32.to_le_bytes()); // CREATE_ID
    create_cmd[4..6].copy_from_slice(&24u16.to_le_bytes());
    create_cmd[6..8].copy_from_slice(&4u16.to_le_bytes());
    create_cmd[8..16].copy_from_slice(&0x1234u64.to_le_bytes()); // uid
    create_cmd[16..24].copy_from_slice(&((&raw mut cm_id) as u64).to_le_bytes());
    create_cmd[24..26].copy_from_slice(&0x0106u16.to_le_bytes()); // RDMA_PS_TCP
    create_cmd[26] = 2; // IB_QPT_RC
    assert_eq!(
        unsafe { libc::write(cm_fd, create_cmd.as_ptr().cast(), create_cmd.len()) },
        create_cmd.len() as isize
    );
    assert!(cm_id > 0);
    let mut events = 99u32;
    let mut destroy_cmd = [0u8; 8 + 16];
    destroy_cmd[0..4].copy_from_slice(&1u32.to_le_bytes()); // DESTROY_ID
    destroy_cmd[4..6].copy_from_slice(&16u16.to_le_bytes());
    destroy_cmd[6..8].copy_from_slice(&4u16.to_le_bytes());
    destroy_cmd[8..16].copy_from_slice(&((&raw mut events) as u64).to_le_bytes());
    destroy_cmd[16..20].copy_from_slice(&cm_id.to_le_bytes());
    assert_eq!(
        unsafe { libc::write(cm_fd, destroy_cmd.as_ptr().cast(), destroy_cmd.len()) },
        destroy_cmd.len() as isize
    );
    assert_eq!(events, 0);
    unsafe { libc::close(cm_fd) };
}

register_test!(test_rdma_core_sysfs_ioctl_netlink_and_rdma_cm);
