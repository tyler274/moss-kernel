//! Live `AF_NETLINK` (`NETLINK_NETFILTER` / `NFNL_SUBSYS_NFTABLES`) stateful firewall
//! control-plane tests (`DAB-523` / `DAB-245`).

use crate::register_test;

const AF_NETLINK: i32 = 16;
const NETLINK_NETFILTER: i32 = 12;
const SOCK_RAW: i32 = 3;
const SOCK_DGRAM: i32 = 2;

const NLMSG_ERROR: u16 = 2;
const NLMSG_ERROR_LEN: usize = 36;
const NFNL_SUBSYS_NONE: u8 = 0;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFPROTO_INET: u8 = 1;

const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_DELRULE: u16 = 8;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NLA_F_NET_BYTEORDER: u16 = 1 << 14;

const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

#[repr(C)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn build_header(msg_type: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[16] = NFPROTO_INET;
    buf[20..].copy_from_slice(payload);
    buf
}

fn build_batch_msg(cmd: u16, seq: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 20];
    let msg_type = ((NFNL_SUBSYS_NONE as u16) << 8) | cmd;
    buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[18..20].copy_from_slice(&(NFNL_SUBSYS_NFTABLES as u16).to_be_bytes());
    buf
}

fn push_cstr_attr(out: &mut Vec<u8>, attr_type: u16, value: &str) {
    let raw_len = 4 + value.len() + 1;
    let padded = align4(raw_len);
    let start = out.len();
    out.resize(start + padded, 0);
    out[start..start + 2].copy_from_slice(&(raw_len as u16).to_ne_bytes());
    out[start + 2..start + 4].copy_from_slice(&attr_type.to_ne_bytes());
    out[start + 4..start + 4 + value.len()].copy_from_slice(value.as_bytes());
}

fn push_be_u64_attr(out: &mut Vec<u8>, attr_type: u16, value: u64) {
    let start = out.len();
    out.resize(start + 12, 0);
    out[start..start + 2].copy_from_slice(&12u16.to_ne_bytes());
    out[start + 2..start + 4].copy_from_slice(&(attr_type | NLA_F_NET_BYTEORDER).to_ne_bytes());
    out[start + 4..start + 12].copy_from_slice(&value.to_be_bytes());
}

fn push_raw_attr(out: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let raw_len = 4 + data.len();
    let padded = align4(raw_len);
    let start = out.len();
    out.resize(start + padded, 0);
    out[start..start + 2].copy_from_slice(&(raw_len as u16).to_ne_bytes());
    out[start + 2..start + 4].copy_from_slice(&attr_type.to_ne_bytes());
    out[start + 4..start + 4 + data.len()].copy_from_slice(data);
}

fn nft_msg_type(cmd: u16) -> u16 {
    ((NFNL_SUBSYS_NFTABLES as u16) << 8) | cmd
}

fn send_and_read_errno(fd: i32, msg: &[u8]) -> (u32, i32) {
    let sent = unsafe { libc::write(fd, msg.as_ptr() as *const libc::c_void, msg.len()) };
    assert_eq!(sent, msg.len() as isize, "write(netlink) failed");

    let mut reply = [0u8; NLMSG_ERROR_LEN];
    let recvd = unsafe { libc::read(fd, reply.as_mut_ptr() as *mut libc::c_void, reply.len()) };
    assert_eq!(
        recvd, NLMSG_ERROR_LEN as isize,
        "read(netlink) reply failed"
    );

    let msg_type = u16::from_ne_bytes([reply[4], reply[5]]);
    assert_eq!(msg_type, NLMSG_ERROR);
    let seq = u32::from_ne_bytes([reply[8], reply[9], reply[10], reply[11]]);
    let err = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    (seq, err)
}

fn test_netlink_netfilter_batch_and_rollback() {
    let fd = unsafe { libc::socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
    assert!(
        fd >= 0,
        "socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) failed"
    );

    let fd_dgram = unsafe { libc::socket(AF_NETLINK, SOCK_DGRAM, NETLINK_NETFILTER) };
    assert!(
        fd_dgram >= 0,
        "socket(AF_NETLINK, SOCK_DGRAM, NETLINK_NETFILTER) failed"
    );
    unsafe { libc::close(fd_dgram) };

    let addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: std::process::id(),
        nl_groups: 0,
    };
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const SockAddrNl as *const libc::sockaddr,
            std::mem::size_of::<SockAddrNl>() as u32,
        )
    };
    assert_eq!(rc, 0, "bind(AF_NETLINK) failed");

    // Malformed truncated message returns -EINVAL without closing socket.
    let (seq, err) = send_and_read_errno(fd, &[0u8; 4]);
    assert_eq!(seq, 0);
    assert_eq!(err, -EINVAL);

    // Atomic batch commit: table + chain + empty-expr rule (handle 101).
    let (seq, err) = send_and_read_errno(fd, &build_batch_msg(NFNL_MSG_BATCH_BEGIN, 1));
    assert_eq!((seq, err), (1, 0));

    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_TABLE_NAME, "ut_fw");
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_NEWTABLE), 2, &attrs));
    assert_eq!((seq, err), (2, 0));

    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_CHAIN_TABLE, "ut_fw");
    push_cstr_attr(&mut attrs, NFTA_CHAIN_NAME, "ut_in");
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_NEWCHAIN), 3, &attrs));
    assert_eq!((seq, err), (3, 0));

    // Unparsed raw rule expression fails closed with -EOPNOTSUPP.
    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_RULE_TABLE, "ut_fw");
    push_cstr_attr(&mut attrs, NFTA_RULE_CHAIN, "ut_in");
    push_raw_attr(&mut attrs, NFTA_RULE_EXPRESSIONS, &[1, 2, 3, 4]);
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_NEWRULE), 4, &attrs));
    assert_eq!((seq, err), (4, -EOPNOTSUPP));

    // Empty-expression handle reservation succeeds.
    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_RULE_TABLE, "ut_fw");
    push_cstr_attr(&mut attrs, NFTA_RULE_CHAIN, "ut_in");
    push_be_u64_attr(&mut attrs, NFTA_RULE_HANDLE, 101);
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_NEWRULE), 5, &attrs));
    assert_eq!((seq, err), (5, 0));

    let (seq, err) = send_and_read_errno(fd, &build_batch_msg(NFNL_MSG_BATCH_END, 6));
    assert_eq!((seq, err), (6, 0));

    // DELRULE by handle succeeds once and returns -ENOENT on repeat.
    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_RULE_TABLE, "ut_fw");
    push_be_u64_attr(&mut attrs, NFTA_RULE_HANDLE, 101);
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_DELRULE), 7, &attrs));
    assert_eq!((seq, err), (7, 0));
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_DELRULE), 8, &attrs));
    assert_eq!((seq, err), (8, -ENOENT));

    // Clean up temporary table.
    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_TABLE_NAME, "ut_fw");
    let (seq, err) =
        send_and_read_errno(fd, &build_header(nft_msg_type(NFT_MSG_DELTABLE), 9, &attrs));
    assert_eq!((seq, err), (9, 0));

    // Uncommitted batch deleting "cyrene" rolls back automatically on close(fd).
    let (seq, err) = send_and_read_errno(fd, &build_batch_msg(NFNL_MSG_BATCH_BEGIN, 10));
    assert_eq!((seq, err), (10, 0));
    let mut attrs = Vec::new();
    push_cstr_attr(&mut attrs, NFTA_TABLE_NAME, "cyrene");
    let (seq, err) = send_and_read_errno(
        fd,
        &build_header(nft_msg_type(NFT_MSG_DELTABLE), 11, &attrs),
    );
    assert_eq!((seq, err), (11, 0));
    unsafe { libc::close(fd) };

    // Reopen socket and confirm "cyrene" still exists (batch was rolled back).
    let fd2 = unsafe { libc::socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
    assert!(fd2 >= 0);
    let (seq, err) = send_and_read_errno(fd2, &build_batch_msg(NFNL_MSG_BATCH_BEGIN, 12));
    assert_eq!((seq, err), (12, 0));
    let (seq, err) = send_and_read_errno(
        fd2,
        &build_header(nft_msg_type(NFT_MSG_DELTABLE), 13, &attrs),
    );
    assert_eq!((seq, err), (13, 0));
    // Close without BATCH_END so "cyrene" stays live for the rest of the boot.
    unsafe { libc::close(fd2) };
}

register_test!(test_netlink_netfilter_batch_and_rollback);
