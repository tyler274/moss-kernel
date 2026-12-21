//! End-to-end userspace tests for `sys_bpf(2)` dispatch, maps, verifier,
//! `BPF_PROG_TEST_RUN`, `bpffs` pinning, `bpf_stream`, `BPF_MAP_TYPE_ARENA`
//! `MAP_SHARED` `mmap`, and `LSM` / `sched_ext` policy gates.

use crate::register_test;
use std::ffi::CString;
use std::ptr;

#[cfg(target_arch = "x86_64")]
const SYS_BPF: libc::c_long = 321;
#[cfg(target_arch = "aarch64")]
const SYS_BPF: libc::c_long = 280;

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_DELETE_ELEM: u32 = 3;
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
const BPF_PROG_LOAD: u32 = 5;
const BPF_OBJ_PIN: u32 = 6;
const BPF_OBJ_GET: u32 = 7;
const BPF_PROG_RUN: u32 = 10;
const BPF_PROG_STREAM_READ_BY_FD: u32 = 37;
const BPF_PROG_STREAM_OPEN: u32 = 39;
const BPF_F_STREAM_NONBLOCK: u32 = 1 << 0;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARENA: u32 = 33;

const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;
const BPF_PROG_TYPE_LSM: u32 = 29;

const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;
const BPF_STREAM_STDOUT: u32 = 1;

const PAGE_SIZE: usize = 4096;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

fn sys_bpf(cmd: u32, attr: &[u8]) -> isize {
    unsafe { libc::syscall(SYS_BPF, cmd as usize, attr.as_ptr(), attr.len()) as isize }
}

fn sys_bpf_mut(cmd: u32, attr: &mut [u8]) -> isize {
    unsafe { libc::syscall(SYS_BPF, cmd as usize, attr.as_mut_ptr(), attr.len()) as isize }
}

fn encode_insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = code;
    b[1] = (dst & 0x0f) | ((src & 0x0f) << 4);
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn map_create(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_extra: u64,
) -> i32 {
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key_size);
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, max_entries);
    put_u64(&mut attr, 64, map_extra);
    let fd = sys_bpf(BPF_MAP_CREATE, &attr);
    assert!(fd >= 0, "BPF_MAP_CREATE failed: errno={}", errno());
    fd as i32
}

fn test_bpf_hash_map_crud_and_iter() {
    let fd = map_create(BPF_MAP_TYPE_HASH, 4, 8, 16, 0);

    let key: u32 = 42;
    let val: u64 = 0x1122_3344_5566_7788;
    let mut upd = [0u8; 32];
    put_u32(&mut upd, 0, fd as u32);
    put_u64(&mut upd, 8, (&raw const key) as u64);
    put_u64(&mut upd, 16, (&raw const val) as u64);
    put_u64(&mut upd, 24, BPF_ANY);
    assert_eq!(sys_bpf(BPF_MAP_UPDATE_ELEM, &upd), 0, "errno={}", errno());

    // BPF_NOEXIST on an existing key must fail with EEXIST.
    put_u64(&mut upd, 24, BPF_NOEXIST);
    assert_eq!(sys_bpf(BPF_MAP_UPDATE_ELEM, &upd), -1);
    assert_eq!(errno(), libc::EEXIST);

    // Lookup returns stored value.
    let mut out_val: u64 = 0;
    let mut lkp = [0u8; 32];
    put_u32(&mut lkp, 0, fd as u32);
    put_u64(&mut lkp, 8, (&raw const key) as u64);
    put_u64(&mut lkp, 16, (&raw mut out_val) as u64);
    assert_eq!(sys_bpf(BPF_MAP_LOOKUP_ELEM, &lkp), 0, "errno={}", errno());
    assert_eq!(out_val, val);

    // GET_NEXT_KEY with null key returns first key.
    let mut next_key: u32 = 0;
    let mut gnk = [0u8; 32];
    put_u32(&mut gnk, 0, fd as u32);
    put_u64(&mut gnk, 8, 0);
    put_u64(&mut gnk, 16, (&raw mut next_key) as u64);
    assert_eq!(sys_bpf(BPF_MAP_GET_NEXT_KEY, &gnk), 0, "errno={}", errno());
    assert_eq!(next_key, key);

    // Delete and confirm ENOENT on subsequent lookup.
    let mut del = [0u8; 32];
    put_u32(&mut del, 0, fd as u32);
    put_u64(&mut del, 8, (&raw const key) as u64);
    assert_eq!(sys_bpf(BPF_MAP_DELETE_ELEM, &del), 0, "errno={}", errno());
    assert_eq!(sys_bpf(BPF_MAP_LOOKUP_ELEM, &lkp), -1);
    assert_eq!(errno(), libc::ENOENT);

    assert_eq!(unsafe { libc::close(fd) }, 0);
}

register_test!(test_bpf_hash_map_crud_and_iter);

fn test_bpf_prog_load_verify_and_test_run() {
    // mov64 r0, 77; exit
    let mut valid_prog = Vec::new();
    valid_prog.extend_from_slice(&encode_insn(0xb7, 0, 0, 0, 77));
    valid_prog.extend_from_slice(&encode_insn(0x95, 0, 0, 0, 0));

    let license = CString::new("GPL").unwrap();
    let mut load_attr = [0u8; 80];
    put_u32(&mut load_attr, 0, BPF_PROG_TYPE_SOCKET_FILTER);
    put_u32(&mut load_attr, 4, 2);
    put_u64(&mut load_attr, 8, valid_prog.as_ptr() as u64);
    put_u64(&mut load_attr, 16, license.as_ptr() as u64);

    let prog_fd = sys_bpf(BPF_PROG_LOAD, &load_attr);
    assert!(prog_fd >= 0, "BPF_PROG_LOAD failed: errno={}", errno());
    let prog_fd = prog_fd as i32;

    // Run under default InterpreterOnly gate via BPF_PROG_TEST_RUN.
    let mut run_attr = [0u8; 64];
    put_u32(&mut run_attr, 0, prog_fd as u32);
    put_u32(&mut run_attr, 32, 3); // repeat = 3
    assert_eq!(
        sys_bpf_mut(BPF_PROG_RUN, &mut run_attr),
        0,
        "errno={}",
        errno()
    );
    assert_eq!(get_u32(&run_attr, 4), 77);

    // Zero-length stream read (cmd 37) succeeds and returns 0.
    let mut sr_attr = [0u8; 24];
    put_u32(&mut sr_attr, 0, BPF_STREAM_STDOUT);
    put_u32(&mut sr_attr, 4, prog_fd as u32);
    assert_eq!(sys_bpf(BPF_PROG_STREAM_READ_BY_FD, &sr_attr), 0);

    // Linux v7.4 BPF_PROG_STREAM_OPEN (cmd 39): valid open + read 0 + close,
    // plus bad stream_id and reserved flag rejections.
    let mut open_attr = [0u8; 12];
    put_u32(&mut open_attr, 0, prog_fd as u32);
    put_u32(&mut open_attr, 4, BPF_STREAM_STDOUT);
    put_u32(&mut open_attr, 8, BPF_F_STREAM_NONBLOCK);
    let sfd = sys_bpf(BPF_PROG_STREAM_OPEN, &open_attr);
    assert!(sfd >= 0, "BPF_PROG_STREAM_OPEN failed: errno={}", errno());
    let mut sbuf = [0u8; 16];
    let nread = unsafe { libc::read(sfd as i32, sbuf.as_mut_ptr().cast(), sbuf.len()) };
    assert_eq!(nread, 0);
    assert_eq!(unsafe { libc::close(sfd as i32) }, 0);

    let mut bad_open = open_attr;
    put_u32(&mut bad_open, 4, 99);
    assert_eq!(sys_bpf(BPF_PROG_STREAM_OPEN, &bad_open), -1);
    assert_eq!(errno(), libc::EINVAL);

    let mut bad_flags = open_attr;
    put_u32(&mut bad_flags, 8, 1 << 5);
    assert_eq!(sys_bpf(BPF_PROG_STREAM_OPEN, &bad_flags), -1);
    assert_eq!(errno(), libc::EINVAL);

    // Unterminated / invalid program (no exit) must fail verification and populate log_buf.
    let bad_prog = encode_insn(0xb7, 0, 0, 0, 1);
    let mut log_buf = [0u8; 256];
    let mut bad_load = [0u8; 80];
    put_u32(&mut bad_load, 0, BPF_PROG_TYPE_SOCKET_FILTER);
    put_u32(&mut bad_load, 4, 1);
    put_u64(&mut bad_load, 8, bad_prog.as_ptr() as u64);
    put_u64(&mut bad_load, 16, license.as_ptr() as u64);
    put_u32(&mut bad_load, 28, log_buf.len() as u32);
    put_u64(&mut bad_load, 32, log_buf.as_mut_ptr() as u64);
    assert_eq!(sys_bpf(BPF_PROG_LOAD, &bad_load), -1);
    assert_eq!(errno(), libc::EINVAL);
    assert_ne!(log_buf[0], 0, "expected verifier diagnostic in log_buf");

    // LSM program with attach_btf_id == 0 must be rejected fail-closed.
    let mut bad_lsm = load_attr;
    put_u32(&mut bad_lsm, 0, BPF_PROG_TYPE_LSM);
    put_u32(&mut bad_lsm, 72, 0);
    assert_eq!(sys_bpf(BPF_PROG_LOAD, &bad_lsm), -1);
    assert!(errno() == libc::EINVAL || errno() == libc::EPERM);

    // struct_ops program with non-zero reserved prog_flags must be rejected.
    let mut bad_scx = load_attr;
    put_u32(&mut bad_scx, 0, BPF_PROG_TYPE_STRUCT_OPS);
    put_u32(&mut bad_scx, 44, 1);
    assert_eq!(sys_bpf(BPF_PROG_LOAD, &bad_scx), -1);
    assert!(errno() == libc::EINVAL || errno() == libc::EPERM);

    assert_eq!(unsafe { libc::close(prog_fd) }, 0);
}

register_test!(test_bpf_prog_load_verify_and_test_run);

fn test_bpf_obj_pin_get_and_traversal_reject() {
    let map_fd = map_create(BPF_MAP_TYPE_HASH, 4, 4, 8, 0);

    let pin_path = CString::new("/sys/fs/bpf/usertest_map").unwrap();
    let mut pin_attr = [0u8; 24];
    put_u64(&mut pin_attr, 0, pin_path.as_ptr() as u64);
    put_u32(&mut pin_attr, 8, map_fd as u32);
    assert_eq!(sys_bpf(BPF_OBJ_PIN, &pin_attr), 0, "errno={}", errno());

    let mut get_attr = [0u8; 24];
    put_u64(&mut get_attr, 0, pin_path.as_ptr() as u64);
    let reopened = sys_bpf(BPF_OBJ_GET, &get_attr);
    assert!(reopened >= 0, "BPF_OBJ_GET failed: errno={}", errno());

    // Path traversal (`..`) must be rejected.
    let bad_path = CString::new("/sys/fs/bpf/../escape").unwrap();
    let mut bad_pin = [0u8; 24];
    put_u64(&mut bad_pin, 0, bad_path.as_ptr() as u64);
    put_u32(&mut bad_pin, 8, map_fd as u32);
    assert_eq!(sys_bpf(BPF_OBJ_PIN, &bad_pin), -1);
    assert_eq!(errno(), libc::EINVAL);

    assert_eq!(unsafe { libc::close(reopened as i32) }, 0);
    assert_eq!(unsafe { libc::close(map_fd) }, 0);
}

register_test!(test_bpf_obj_pin_get_and_traversal_reject);

fn test_bpf_arena_mmap_shared_and_bounds() {
    // 4-page (16 KiB) BPF_MAP_TYPE_ARENA.
    let arena_len = 4 * PAGE_SIZE;
    let fd = map_create(BPF_MAP_TYPE_ARENA, 0, 0, 4, arena_len as u64);

    // MAP_PRIVATE must be rejected with EINVAL.
    let priv_ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            PAGE_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            fd,
            0,
        )
    };
    assert_eq!(priv_ptr, libc::MAP_FAILED);
    assert_eq!(errno(), libc::EINVAL);

    // Out-of-bounds MAP_SHARED must fail with EFAULT.
    let oob_ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            PAGE_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            arena_len as libc::off_t,
        )
    };
    assert_eq!(oob_ptr, libc::MAP_FAILED);
    assert_eq!(errno(), libc::EFAULT);

    // Valid MAP_SHARED read/write is visible across two mappings of the same arena page.
    let p1 = unsafe {
        libc::mmap(
            ptr::null_mut(),
            arena_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    assert_ne!(p1, libc::MAP_FAILED, "arena mmap failed: {}", errno());
    let p2 = unsafe {
        libc::mmap(
            ptr::null_mut(),
            PAGE_SIZE,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            PAGE_SIZE as libc::off_t,
        )
    };
    assert_ne!(
        p2,
        libc::MAP_FAILED,
        "arena second mmap failed: {}",
        errno()
    );

    unsafe {
        let write_ptr = (p1 as *mut u8).add(PAGE_SIZE);
        ptr::write_volatile(write_ptr, 0x5a);
        assert_eq!(ptr::read_volatile(p2 as *const u8), 0x5a);
        assert_eq!(libc::munmap(p2, PAGE_SIZE), 0);
        assert_eq!(libc::munmap(p1, arena_len), 0);
    }
    assert_eq!(unsafe { libc::close(fd) }, 0);
}

register_test!(test_bpf_arena_mmap_shared_and_bounds);
