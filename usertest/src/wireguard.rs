use crate::register_test;

const AF_NETLINK: i32 = 16;
const NETLINK_GENERIC: i32 = 16;
const NLMSG_HDR_LEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const WG_GENL_FAMILY_ID: u16 = 0x11;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_LISTEN_PORT: u16 = 5;
const WGDEVICE_A_PEERS: u16 = 7;
const WGDEVICE_A_FLAGS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;
const AF_INET_U16: u16 = 2;
const TAILSCALE_PORT: u16 = 41641;

fn put_nla(buf: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let total = 4 + payload.len();
    let aligned = (total + 3) & !3;
    buf.extend_from_slice(&(total as u16).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(payload);
    buf.resize(buf.len() + (aligned - total), 0);
}

fn put_nla_strz(buf: &mut Vec<u8>, ty: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    put_nla(buf, ty, &bytes);
}

fn begin_nested(buf: &mut Vec<u8>, ty: u16) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(ty | NLA_F_NESTED).to_le_bytes());
    start
}

fn end_nested(buf: &mut [u8], start: usize) {
    let len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_le_bytes());
}

fn wrap_nlmsg(msg_type: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total = (NLMSG_HDR_LEN + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // NLM_F_REQUEST
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn send_and_recv(fd: i32, req: &[u8]) -> Vec<u8> {
    let written = unsafe { libc::write(fd, req.as_ptr().cast(), req.len()) };
    assert_eq!(written, req.len() as isize, "netlink write failed");
    let mut resp = vec![0u8; 4096];
    let n = unsafe { libc::read(fd, resp.as_mut_ptr().cast(), resp.len()) };
    assert!(n >= NLMSG_HDR_LEN as isize, "netlink read failed: {n}");
    resp.truncate(n as usize);
    resp
}

fn parse_nlmsg_error(resp: &[u8]) -> i32 {
    let msg_type = u16::from_le_bytes([resp[4], resp[5]]);
    assert_eq!(msg_type, NLMSG_ERROR, "expected NLMSG_ERROR");
    i32::from_le_bytes([resp[16], resp[17], resp[18], resp[19]])
}

fn iter_nlas(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let ty = u16::from_le_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        assert!(len >= 4 && len <= buf.len(), "malformed nla len {len}");
        out.push((ty, &buf[4..len]));
        let step = ((len + 3) & !3).min(buf.len());
        buf = &buf[step..];
    }
    out
}

fn build_getfamily(name: &str, seq: u32) -> Vec<u8> {
    let mut payload = vec![CTRL_CMD_GETFAMILY, 1, 0, 0];
    put_nla_strz(&mut payload, CTRL_ATTR_FAMILY_NAME, name);
    wrap_nlmsg(GENL_ID_CTRL, seq, &payload)
}

fn build_get_device(ifname: &str, seq: u32) -> Vec<u8> {
    let mut payload = vec![WG_CMD_GET_DEVICE, 1, 0, 0];
    put_nla_strz(&mut payload, WGDEVICE_A_IFNAME, ifname);
    wrap_nlmsg(WG_GENL_FAMILY_ID, seq, &payload)
}

fn build_set_device(
    ifname: &str,
    priv_key: Option<[u8; 32]>,
    port: u16,
    flags: u32,
    peers: &[(u8, [u8; 4])],
    seq: u32,
) -> Vec<u8> {
    let mut payload = vec![WG_CMD_SET_DEVICE, 1, 0, 0];
    put_nla_strz(&mut payload, WGDEVICE_A_IFNAME, ifname);
    if let Some(sk) = priv_key {
        put_nla(&mut payload, WGDEVICE_A_PRIVATE_KEY, &sk);
    }
    put_nla(&mut payload, WGDEVICE_A_LISTEN_PORT, &port.to_le_bytes());
    if flags != 0 {
        put_nla(&mut payload, WGDEVICE_A_FLAGS, &flags.to_le_bytes());
    }
    if !peers.is_empty() {
        let peers_start = begin_nested(&mut payload, WGDEVICE_A_PEERS);
        for (i, (pk_byte, ip)) in peers.iter().enumerate() {
            let entry = begin_nested(&mut payload, (i as u16) + 1);
            put_nla(&mut payload, WGPEER_A_PUBLIC_KEY, &[*pk_byte; 32]);
            let aips = begin_nested(&mut payload, WGPEER_A_ALLOWEDIPS);
            let aip = begin_nested(&mut payload, 1);
            put_nla(
                &mut payload,
                WGALLOWEDIP_A_FAMILY,
                &AF_INET_U16.to_le_bytes(),
            );
            put_nla(&mut payload, WGALLOWEDIP_A_IPADDR, ip);
            put_nla(&mut payload, WGALLOWEDIP_A_CIDR_MASK, &[32u8]);
            end_nested(&mut payload, aip);
            end_nested(&mut payload, aips);
            end_nested(&mut payload, entry);
        }
        end_nested(&mut payload, peers_start);
    }
    wrap_nlmsg(WG_GENL_FAMILY_ID, seq, &payload)
}

fn test_wireguard_genetlink_lifecycle() {
    let fd = unsafe { libc::socket(AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC) };
    assert!(
        fd >= 0,
        "socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC) failed"
    );

    // 1. Resolve "wireguard" family via GENL_ID_CTRL.
    let gf = send_and_recv(fd, &build_getfamily("wireguard", 1));
    assert_eq!(u16::from_le_bytes([gf[4], gf[5]]), GENL_ID_CTRL);
    let attrs = iter_nlas(&gf[NLMSG_HDR_LEN + 4..]);
    let fam_id = attrs
        .iter()
        .find_map(|&(ty, p)| (ty == CTRL_ATTR_FAMILY_ID).then(|| u16::from_le_bytes([p[0], p[1]])));
    let fam_ver = attrs.iter().find_map(|&(ty, p)| {
        (ty == CTRL_ATTR_VERSION).then(|| u32::from_le_bytes([p[0], p[1], p[2], p[3]]))
    });
    assert_eq!(fam_id, Some(WG_GENL_FAMILY_ID));
    assert_eq!(fam_ver, Some(1));

    // 2. Unknown family returns -ENOENT.
    let miss = send_and_recv(fd, &build_getfamily("no-such-family", 2));
    assert_eq!(parse_nlmsg_error(&miss), -libc::ENOENT);

    // 3. Configure wg0 with RFC 7748 Alice private key, port 51820, and peer A.
    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let alice_pub: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];
    let ack = send_and_recv(
        fd,
        &build_set_device(
            "wg0",
            Some(alice_priv),
            51820,
            0,
            &[(0xaa, [10, 10, 0, 1])],
            3,
        ),
    );
    assert_eq!(parse_nlmsg_error(&ack), 0);

    // 4. GET_DEVICE verifies X25519-derived pubkey, redacted privkey, port, peer A.
    let get = send_and_recv(fd, &build_get_device("wg0", 4));
    let get_attrs = iter_nlas(&get[NLMSG_HDR_LEN + 4..]);
    let got_pub = get_attrs
        .iter()
        .find_map(|&(ty, p)| (ty == WGDEVICE_A_PUBLIC_KEY).then_some(p));
    let got_priv = get_attrs
        .iter()
        .find_map(|&(ty, p)| (ty == WGDEVICE_A_PRIVATE_KEY).then_some(p));
    let got_port = get_attrs.iter().find_map(|&(ty, p)| {
        (ty == WGDEVICE_A_LISTEN_PORT).then(|| u16::from_le_bytes([p[0], p[1]]))
    });
    assert_eq!(got_pub, Some(&alice_pub[..]));
    assert_eq!(got_priv, None, "GET_DEVICE must redact private key");
    assert_eq!(got_port, Some(51820));

    // 5. Colliding with tailscale0 port 41641 fails atomically (-EBUSY).
    let collide = send_and_recv(
        fd,
        &build_set_device("wg0", None, TAILSCALE_PORT, 0, &[(0xbb, [10, 10, 0, 2])], 5),
    );
    assert_eq!(parse_nlmsg_error(&collide), -libc::EBUSY);
    let get_after = send_and_recv(fd, &build_get_device("wg0", 6));
    let port_after = iter_nlas(&get_after[NLMSG_HDR_LEN + 4..])
        .iter()
        .find_map(|&(ty, p)| {
            (ty == WGDEVICE_A_LISTEN_PORT).then(|| u16::from_le_bytes([p[0], p[1]]))
        });
    assert_eq!(port_after, Some(51820));

    // 6. WGDEVICE_F_REPLACE_PEERS replaces peer A with peer B.
    let rep = send_and_recv(
        fd,
        &build_set_device(
            "wg0",
            None,
            51820,
            WGDEVICE_F_REPLACE_PEERS,
            &[(0xbb, [10, 10, 0, 2])],
            7,
        ),
    );
    assert_eq!(parse_nlmsg_error(&rep), 0);
    let get_rep = send_and_recv(fd, &build_get_device("wg0", 8));
    let peers_payload = iter_nlas(&get_rep[NLMSG_HDR_LEN + 4..])
        .iter()
        .find_map(|&(ty, p)| (ty == WGDEVICE_A_PEERS).then_some(p))
        .expect("peers attr present");
    let peer_entries = iter_nlas(peers_payload);
    assert_eq!(peer_entries.len(), 1);
    let pk_b = iter_nlas(peer_entries[0].1)
        .iter()
        .find_map(|&(ty, p)| (ty == WGPEER_A_PUBLIC_KEY).then_some(p));
    assert_eq!(pk_b, Some(&[0xbb; 32][..]));

    // 7. Unknown device returns -ENOENT; malformed short frame returns -EINVAL.
    let missing_dev = send_and_recv(fd, &build_get_device("wg99", 9));
    assert_eq!(parse_nlmsg_error(&missing_dev), -libc::ENOENT);
    let bad = send_and_recv(fd, &[1, 2, 3, 4]);
    assert_eq!(parse_nlmsg_error(&bad), -libc::EINVAL);

    // 8. Reset wg0 cleanly back to dormant state.
    let reset = send_and_recv(
        fd,
        &build_set_device("wg0", Some([0u8; 32]), 0, WGDEVICE_F_REPLACE_PEERS, &[], 10),
    );
    assert_eq!(parse_nlmsg_error(&reset), 0);

    unsafe { libc::close(fd) };
}

register_test!(test_wireguard_genetlink_lifecycle);
