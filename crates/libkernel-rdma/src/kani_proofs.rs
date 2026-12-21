//! Bounded Kani proofs for `libkernel-rdma`.

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, ObjectKind, kind};
use crate::pin::{DmaGate, PinPhase};
use crate::sge::{IovaRange, MAX_MSG_LEN, MAX_SGE, Sge, decode_sge_list};
use alloc::sync::Arc;
use libkernel_security::toctou::CopyOnceSlice;

#[kani::proof]
fn kani_key_roundtrip_is_exact() {
    let raw: u32 = kani::any();
    let h = Handle::<kind::Mr>::from_key(Key(raw));
    assert_eq!(h.key(), Key(raw));
    assert_eq!(u32::from(h.index()) << 16 | u32::from(h.generation()), raw);
}

#[kani::proof]
fn kani_iova_contains_never_overflows_and_is_exact() {
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let addr: u64 = kani::any();
    let alen: u64 = kani::any();
    match IovaRange::new(start, len) {
        Ok(range) => {
            assert!(len > 0);
            let expect = u128::from(addr) >= u128::from(start)
                && u128::from(addr) + u128::from(alen) <= u128::from(start) + u128::from(len);
            assert_eq!(range.contains(addr, alen), expect);
            assert!(range.pages() >= 1);
        }
        Err(err) => {
            assert_eq!(err, RdmaError::OutOfBounds);
            assert!(len == 0 || start.checked_add(len).is_none());
        }
    }
}

#[kani::proof]
fn kani_sge_end_rejects_wraparound() {
    let sge = Sge {
        addr: kani::any(),
        length: kani::any(),
        lkey: Key(kani::any()),
    };
    match sge.end() {
        Ok(end) => assert_eq!(
            u128::from(end),
            u128::from(sge.addr) + u128::from(sge.length)
        ),
        Err(_) => assert!(u128::from(sge.addr) + u128::from(sge.length) > u128::from(u64::MAX)),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_sge_list_total_is_bounded() {
    let bytes: [u8; 32] = kani::any();
    let num_sge: u32 = kani::any();
    kani::assume(num_sge <= 3 || num_sge > MAX_SGE as u32);
    let mut out = [Sge {
        addr: 0,
        length: 0,
        lkey: Key(0),
    }; MAX_SGE];
    let mut src = CopyOnceSlice::from_kernel_snapshot(&bytes);
    if let Ok((count, total)) = decode_sge_list(&mut src, num_sge, &mut out) {
        assert!(count <= 2);
        assert!(total <= MAX_MSG_LEN);
        let mut sum: u64 = 0;
        for sge in out.iter().take(count) {
            assert!(sge.end().is_ok());
            sum += u64::from(sge.length);
        }
        assert_eq!(sum, total);
    }
}

#[kani::proof]
fn kani_access_decode_enforces_local_write_for_remote_write() {
    let raw: u32 = kani::any();
    if let Ok(access) = Access::decode(raw) {
        assert_eq!(access.bits(), raw);
        if access.intersects(Access::REMOTE_WRITE | Access::REMOTE_ATOMIC) {
            assert!(access.contains(Access::LOCAL_WRITE));
        }
    }
}

/// Any sequence of gate operations keeps the phase monotone, never admits DMA outside
/// `Mapped`, and reaches `Quiesced`/`Released` only with no DMA in flight.
#[kani::proof]
#[kani::unwind(6)]
fn kani_dma_gate_revoke_before_free() {
    let gate = Arc::new(DmaGate::new());
    let mut tickets: [Option<crate::pin::DmaTicket>; 2] = [None, None];
    let mut last = PinPhase::Pinned;
    for _ in 0..5 {
        let op: u8 = kani::any();
        let slot: bool = kani::any();
        let slot = usize::from(slot);
        let before = gate.phase();
        match op % 6 {
            0 => {
                let _ = gate.complete_map();
            }
            1 => {
                if tickets[slot].is_none()
                    && let Ok(t) = gate.try_begin_dma()
                {
                    assert_eq!(before, PinPhase::Mapped);
                    tickets[slot] = Some(t);
                }
            }
            2 => tickets[slot] = None,
            3 => {
                let won = gate.revoke();
                assert_eq!(won, before <= PinPhase::Mapped);
            }
            4 => {
                let _ = gate.complete_unmap();
            }
            _ => {
                if gate.try_quiesce().is_ok() {
                    assert!(tickets.iter().all(Option::is_none));
                }
                let _ = gate.release();
            }
        }
        let phase = gate.phase();
        assert!(phase >= last);
        last = phase;
        let live = tickets.iter().filter(|t| t.is_some()).count() as u64;
        assert_eq!(gate.inflight(), live);
        if phase >= PinPhase::Quiesced {
            assert_eq!(live, 0);
        }
    }
}

/// Every edge the resource table can create points from a lower-ranked parent to a
/// higher-ranked child, so no sequence of creations can close a cycle.
#[kani::proof]
fn kani_dag_edges_strictly_increase_rank() {
    const KINDS: [ObjectKind; 10] = [
        ObjectKind::Device,
        ObjectKind::Context,
        ObjectKind::Pd,
        ObjectKind::Mr,
        ObjectKind::Mw,
        ObjectKind::Cq,
        ObjectKind::Srq,
        ObjectKind::Ah,
        ObjectKind::Job,
        ObjectKind::Qp,
    ];
    let parent = KINDS[kani::any::<usize>() % KINDS.len()];
    let child = KINDS[kani::any::<usize>() % KINDS.len()];
    let edge = matches!(
        (parent, child),
        (ObjectKind::Device, ObjectKind::Context)
            | (ObjectKind::Context, ObjectKind::Pd | ObjectKind::Cq)
            | (
                ObjectKind::Pd,
                ObjectKind::Mr
                    | ObjectKind::Mw
                    | ObjectKind::Cq
                    | ObjectKind::Srq
                    | ObjectKind::Ah
                    | ObjectKind::Job
                    | ObjectKind::Qp
            )
            | (
                ObjectKind::Cq | ObjectKind::Srq | ObjectKind::Job,
                ObjectKind::Qp
            )
            | (ObjectKind::Mr, ObjectKind::Mw)
    );
    if edge {
        assert!(parent.rank() < child.rank());
    }
}

/// The write decoder never reads past the snapshot: any input either fails with a
/// Linux errno or yields provider data that is a suffix of the supplied bytes. Inputs
/// up to 20 bytes reach every header check, DEALLOC_PD, and udata on GET_CONTEXT and
/// ALLOC_PD; the proptests cover the longer QUERY_PORT and QUERY_DEVICE requests.
#[kani::proof]
#[kani::unwind(21)]
fn kani_uverbs_decode_stays_in_bounds() {
    let bytes: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let buf = &bytes[..len];
    match crate::uapi::decode_write(buf) {
        Ok(cmd) => {
            assert_eq!(usize::from(u16::from_le_bytes([buf[4], buf[5]])) * 4, len);
            if let crate::uapi::Command::GetContext { udata, .. }
            | crate::uapi::Command::AllocPd { udata, .. } = cmd.command
            {
                assert_eq!(udata.inbuf.len(), len - 16);
            }
        }
        Err(err) => assert!(matches!(err.errno(), 14 | 22 | 28 | 95)),
    }
}

/// Accepted extended headers account for exactly the bytes written, and a response
/// area exists only with a valid user response pointer.
#[kani::proof]
fn kani_uverbs_ex_header_lengths_are_exact() {
    use crate::uapi::{CmdHdr, ExCmdHdr, method, verify_ex};
    let hdr = CmdHdr {
        command: crate::uapi::CMD_FLAG_EXTENDED,
        in_words: kani::any(),
        out_words: kani::any(),
    };
    let ex = ExCmdHdr {
        response: kani::any(),
        provider_in_words: kani::any(),
        provider_out_words: kani::any(),
        cmd_hdr_reserved: kani::any(),
    };
    let count: usize = kani::any();
    let m = method(crate::uapi::CMD_ALLOC_PD).unwrap();
    if let Ok(len) = verify_ex(hdr, ex, count, m) {
        assert_eq!(24 + len.core_in + len.driver_in, count);
        assert!(len.core_in >= m.req_size);
        assert_eq!(ex.cmd_hdr_reserved, 0);
        if len.core_out + len.driver_out != 0 {
            assert!(len.core_out >= m.resp_size);
            assert!(
                libkernel_security::uaccess::validate_user_slice(
                    ex.response,
                    len.core_out + len.driver_out
                )
                .is_ok()
            );
        }
    }
}

/// Zero-`assume` proof: RoCEv2 `BTH` and `RETH` headers round-trip exactly for all valid
/// fields, and `next_psn` stays strictly within 24 bits.
#[kani::proof]
fn kani_roce_bth_reth_roundtrip_and_psn_bounds() {
    use crate::loopback::{BthHeader, PSN_MASK, RethHeader, RoceOpcode, next_psn};
    const OPS: [RoceOpcode; 11] = [
        RoceOpcode::RcSendOnly,
        RoceOpcode::RcSendOnlyWithImm,
        RoceOpcode::RcRdmaWriteOnly,
        RoceOpcode::RcRdmaWriteOnlyWithImm,
        RoceOpcode::RcRdmaReadRequest,
        RoceOpcode::UcSendOnly,
        RoceOpcode::UcSendOnlyWithImm,
        RoceOpcode::UcRdmaWriteOnly,
        RoceOpcode::UcRdmaWriteOnlyWithImm,
        RoceOpcode::UdSendOnly,
        RoceOpcode::UdSendOnlyWithImm,
    ];
    let opcode = OPS[kani::any::<usize>() % OPS.len()];
    let bth = BthHeader {
        opcode,
        solicited: kani::any(),
        pad_count: kani::any::<u8>() & 0x03,
        pkey: kani::any(),
        dest_qp: kani::any::<u32>() & PSN_MASK,
        ack_req: kani::any(),
        psn: kani::any::<u32>() & PSN_MASK,
    };
    assert_eq!(BthHeader::decode(bth.encode()), Some(bth));
    assert!(next_psn(kani::any()) <= PSN_MASK);

    let reth = RethHeader {
        vaddr: kani::any(),
        rkey: kani::any(),
        dma_len: kani::any(),
    };
    assert_eq!(RethHeader::decode(reth.encode()), reth);
}

/// Zero-`assume` proof: `validate_post_send_layout` never overflows and enforces both
/// `CVE-2026-45856` (`wqe_size >= 56`) and `CVE-2024-57890` (exact overflow-free size).
#[kani::proof]
fn kani_post_send_layout_enforces_cve_bounds() {
    use crate::loopback::{MAX_QP_WR, SEND_WR_SIZE, validate_post_send_layout};
    use crate::sge::{MAX_SGE, UVERBS_SGE_SIZE};
    let wr_count: u32 = kani::any();
    let sge_count: u32 = kani::any();
    let wqe_size: u32 = kani::any();
    let payload_len: usize = kani::any();
    if let Ok(total) = validate_post_send_layout(wr_count, sge_count, wqe_size, payload_len) {
        assert!(wqe_size >= SEND_WR_SIZE as u32);
        assert!(wr_count <= MAX_QP_WR);
        assert!(u64::from(sge_count) <= u64::from(wr_count) * MAX_SGE as u64);
        assert_eq!(total, payload_len);
        assert_eq!(
            (wr_count as u128) * (wqe_size as u128)
                + (sge_count as u128) * (UVERBS_SGE_SIZE as u128),
            total as u128
        );
    }
}

/// Zero-`assume` proof: `poll_cq_max_wc` never overflows and fits within `out_bytes`.
#[kani::proof]
fn kani_poll_cq_max_wc_never_overflows() {
    use crate::loopback::{MAX_POLL_WC, POLL_CQ_RESP_HDR_SIZE, WC_SIZE, poll_cq_max_wc};
    let ne: u32 = kani::any();
    let out_bytes: usize = kani::any();
    match poll_cq_max_wc(ne, out_bytes) {
        Ok(max_wc) => {
            assert!(out_bytes >= POLL_CQ_RESP_HDR_SIZE);
            assert!(max_wc <= ne as usize);
            assert!(max_wc <= MAX_POLL_WC as usize);
            assert!(
                (POLL_CQ_RESP_HDR_SIZE as u128) + (max_wc as u128) * (WC_SIZE as u128)
                    <= out_bytes as u128
            );
        }
        Err(_) => assert!(out_bytes < POLL_CQ_RESP_HDR_SIZE),
    }
}

/// Zero-`assume` proof: `WorkCompletion::encode` preserves all primary fields without truncation.
#[kani::proof]
fn kani_work_completion_encode_exact() {
    use crate::loopback::{WC_SIZE, WorkCompletion};
    let wc = WorkCompletion {
        wr_id: kani::any(),
        status: kani::any(),
        opcode: kani::any(),
        vendor_err: kani::any(),
        byte_len: kani::any(),
        ex: kani::any(),
        qp_num: kani::any(),
        src_qp: kani::any(),
        wc_flags: kani::any(),
        pkey_index: kani::any(),
        slid: kani::any(),
        sl: kani::any(),
        dlid_path_bits: kani::any(),
        port_num: kani::any(),
        reserved: kani::any(),
    };
    let enc = wc.encode();
    assert_eq!(enc.len(), WC_SIZE);
    assert_eq!(
        u64::from_le_bytes([
            enc[0], enc[1], enc[2], enc[3], enc[4], enc[5], enc[6], enc[7]
        ]),
        wc.wr_id
    );
    assert_eq!(
        u32::from_le_bytes([enc[8], enc[9], enc[10], enc[11]]),
        wc.status
    );
    assert_eq!(
        u32::from_le_bytes([enc[12], enc[13], enc[14], enc[15]]),
        wc.opcode
    );
    assert_eq!(
        u32::from_le_bytes([enc[20], enc[21], enc[22], enc[23]]),
        wc.byte_len
    );
    assert_eq!(
        u32::from_le_bytes([enc[28], enc[29], enc[30], enc[31]]),
        wc.qp_num
    );
    assert_eq!(enc[46], wc.port_num);
}

/// Zero-`assume` proof: QP state machine transitions reject out-of-range states, always
/// permit `RESET`/`ERR` from valid states, allow `POST_SEND` only in `RTS`, and reject
/// `POST_RECV` in `RESET`/`ERR`.
#[kani::proof]
fn kani_qp_state_machine_sound() {
    use crate::loopback::{
        IB_QPS_ERR, IB_QPS_INIT, IB_QPS_RESET, IB_QPS_RTS, is_valid_qp_transition,
        qp_allows_post_recv, qp_allows_post_send,
    };
    let cur: u8 = kani::any();
    let next: u8 = kani::any();
    let valid = is_valid_qp_transition(cur, next);
    if valid {
        assert!(cur <= IB_QPS_ERR && next <= IB_QPS_ERR);
    }
    if cur <= IB_QPS_ERR {
        assert!(is_valid_qp_transition(cur, IB_QPS_RESET));
        assert!(is_valid_qp_transition(cur, IB_QPS_ERR));
    }
    if cur == IB_QPS_RESET {
        assert!(!is_valid_qp_transition(cur, IB_QPS_RTS));
        assert!(!qp_allows_post_recv(cur));
    }
    if cur == IB_QPS_INIT {
        assert!(!is_valid_qp_transition(cur, IB_QPS_RTS));
    }
    if qp_allows_post_send(cur) {
        assert_eq!(cur, IB_QPS_RTS);
        assert!(qp_allows_post_recv(cur));
    }
    if cur == IB_QPS_ERR {
        assert!(!qp_allows_post_recv(cur));
        assert!(!qp_allows_post_send(cur));
    }
}

/// Zero-`assume` proof: `validate_post_recv_layout` never overflows and enforces
/// `wqe_size >= 16` plus exact byte accounting.
#[kani::proof]
fn kani_post_recv_layout_enforces_bounds() {
    use crate::loopback::{MAX_QP_WR, RECV_WR_SIZE, validate_post_recv_layout};
    use crate::sge::{MAX_SGE, UVERBS_SGE_SIZE};
    let wr_count: u32 = kani::any();
    let sge_count: u32 = kani::any();
    let wqe_size: u32 = kani::any();
    let payload_len: usize = kani::any();
    if let Ok(total) = validate_post_recv_layout(wr_count, sge_count, wqe_size, payload_len) {
        assert!(wqe_size >= RECV_WR_SIZE as u32);
        assert!(wr_count <= MAX_QP_WR);
        assert!(u64::from(sge_count) <= u64::from(wr_count) * MAX_SGE as u64);
        assert_eq!(total, payload_len);
        assert_eq!(
            (wr_count as u128) * (wqe_size as u128)
                + (sge_count as u128) * (UVERBS_SGE_SIZE as u128),
            total as u128
        );
    }
}

/// Zero-`assume` proof: `validate_dmabuf_range` never overflows and matches exact `u128`
/// bounds against both `dmabuf_size` and `MAX_LOOPBACK_MSG_LEN`.
#[kani::proof]
fn kani_dmabuf_mr_range_and_offset_no_overflow() {
    use crate::loopback::MAX_LOOPBACK_MSG_LEN;
    use crate::uapi::validate_dmabuf_range;
    let offset: u64 = kani::any();
    let length: u64 = kani::any();
    let dmabuf_size: u64 = kani::any();
    let end = (offset as u128) + (length as u128);
    let expected_ok = length > 0
        && length <= MAX_LOOPBACK_MSG_LEN as u64
        && end <= (u64::MAX as u128)
        && end <= (dmabuf_size as u128);
    assert_eq!(
        validate_dmabuf_range(offset, length, dmabuf_size).is_ok(),
        expected_ok
    );
}

/// Zero-`assume` proof: `validate_modify_srq` rejects unknown attribute mask bits,
/// out-of-range `max_wr`, shrinking below queued WRs, and `srq_limit > effective_max_wr`.
#[kani::proof]
fn kani_modify_srq_bounds_and_mask_enforced() {
    use crate::loopback::{IB_SRQ_LIMIT, IB_SRQ_MAX_WR, MAX_SRQ_WR, validate_modify_srq};
    let attr_mask: u32 = kani::any();
    let cur_max_wr: u32 = kani::any();
    let cur_limit: u32 = kani::any();
    let queued_len: usize = kani::any();
    let new_max_wr: u32 = kani::any();
    let new_limit: u32 = kani::any();
    let res = validate_modify_srq(
        attr_mask, cur_max_wr, cur_limit, queued_len, new_max_wr, new_limit,
    );
    match res {
        Ok((eff_max, eff_lim)) => {
            assert!(attr_mask & !(IB_SRQ_MAX_WR | IB_SRQ_LIMIT) == 0);
            if attr_mask & IB_SRQ_MAX_WR != 0 {
                assert!(eff_max == new_max_wr);
                assert!(eff_max >= 1 && eff_max <= MAX_SRQ_WR);
                assert!((eff_max as usize) >= queued_len);
            } else {
                assert!(eff_max == cur_max_wr);
            }
            if attr_mask & IB_SRQ_LIMIT != 0 {
                assert!(eff_lim == new_limit);
                assert!(eff_lim <= eff_max);
            } else {
                assert!(eff_lim == cur_limit);
            }
        }
        Err(_) => {
            let bad_mask = attr_mask & !(IB_SRQ_MAX_WR | IB_SRQ_LIMIT) != 0;
            let bad_max = (attr_mask & IB_SRQ_MAX_WR != 0)
                && (new_max_wr == 0
                    || new_max_wr > MAX_SRQ_WR
                    || (new_max_wr as usize) < queued_len);
            let eff_max = if attr_mask & IB_SRQ_MAX_WR != 0 {
                new_max_wr
            } else {
                cur_max_wr
            };
            let bad_lim = (attr_mask & IB_SRQ_LIMIT != 0) && new_limit > eff_max;
            assert!(bad_mask || bad_max || bad_lim);
        }
    }
}

/// Zero-`assume` proof: `validate_rcq_qp_flags` fails closed when unsupported, missing
/// `IONIC_CTX_CMASK_IONIC_FLAGS`, or given invalid sign bits / windows / flag bits.
#[kani::proof]
fn kani_rcq_flags_and_sign_bit_fail_closed() {
    use crate::rdma_core::{
        IONIC_CTX_CMASK_IONIC_FLAGS, MAX_RCQ_WINDOW, RcqCapabilities, validate_rcq_qp_flags,
    };
    let caps = RcqCapabilities {
        supported: kani::any(),
        sign_bit: kani::any(),
        comp_mask: kani::any(),
        max_reorder_window: kani::any(),
    };
    let qp_flags: u32 = kani::any();
    let expected_ok = qp_flags == 0
        || (caps.supported
            && (caps.comp_mask & IONIC_CTX_CMASK_IONIC_FLAGS) != 0
            && caps.sign_bit < 64
            && caps.max_reorder_window >= 1
            && caps.max_reorder_window <= MAX_RCQ_WINDOW
            && (qp_flags & !1u32) == 0);
    assert_eq!(validate_rcq_qp_flags(caps, qp_flags).is_ok(), expected_ok);
}

/// Zero-`assume` proof: `ucma_transition` rejects illegal state jumps and only enters
/// `Connected` from `RouteResolved`.
#[kani::proof]
fn kani_ucma_state_transitions_sound() {
    use crate::rdma_core::{
        RDMA_USER_CM_CMD_CONNECT, RDMA_USER_CM_CMD_DISCONNECT, UcmaState, ucma_transition,
    };
    let state_id: u8 = kani::any();
    let cur = match state_id % 7 {
        0 => UcmaState::Idle,
        1 => UcmaState::Bound,
        2 => UcmaState::AddrResolved,
        3 => UcmaState::RouteResolved,
        4 => UcmaState::Listening,
        5 => UcmaState::Connected,
        _ => UcmaState::Disconnected,
    };
    let cmd: u32 = kani::any();
    if let Ok(next) = ucma_transition(cur, cmd) {
        if next == UcmaState::Connected {
            assert_eq!(cur, UcmaState::RouteResolved);
            assert_eq!(cmd, RDMA_USER_CM_CMD_CONNECT);
        }
        if next == UcmaState::Disconnected {
            assert_eq!(cur, UcmaState::Connected);
            assert_eq!(cmd, RDMA_USER_CM_CMD_DISCONNECT);
        }
    }
}

/// Zero-`assume` proof: `decode_ioctl_hdr` never overflows and enforces reserved-zero
/// fields, `MAX_IOCTL_ATTRS`, and exact minimum length.
#[kani::proof]
fn kani_ioctl_hdr_decode_bounds_safe() {
    use crate::rdma_core::{IOCTL_ATTR_SIZE, IOCTL_HDR_SIZE, MAX_IOCTL_ATTRS, decode_ioctl_hdr};
    let buf: [u8; IOCTL_HDR_SIZE] = kani::any();
    if let Ok(hdr) = decode_ioctl_hdr(&buf) {
        assert_eq!(hdr.reserved1, 0);
        assert_eq!(hdr.reserved2, 0);
        assert!(usize::from(hdr.num_attrs) <= MAX_IOCTL_ATTRS);
        assert!(
            usize::from(hdr.length)
                >= IOCTL_HDR_SIZE + usize::from(hdr.num_attrs) * IOCTL_ATTR_SIZE
        );
    }
}
