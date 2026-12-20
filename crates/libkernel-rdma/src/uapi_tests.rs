//! Unit tests and proptests for the uverbs write-ABI decoder.

extern crate alloc;

use crate::uapi::{
    AllocPdResp, CMD_ALLOC_PD, CMD_CREATE_CQ, CMD_CREATE_QP, CMD_CREATE_SRQ, CMD_DEALLOC_PD,
    CMD_DEREG_MR, CMD_DESTROY_CQ, CMD_DESTROY_QP, CMD_DESTROY_SRQ, CMD_EX_REG_DMABUF_MR,
    CMD_FLAG_EXTENDED, CMD_GET_CONTEXT, CMD_MODIFY_QP, CMD_MODIFY_SRQ, CMD_POLL_CQ, CMD_POST_RECV,
    CMD_POST_SEND, CMD_POST_SRQ_RECV, CMD_QUERY_DEVICE, CMD_QUERY_PORT, CMD_QUERY_QP,
    CMD_QUERY_SRQ, CMD_REG_MR, CmdHdr, Command, ExCmdHdr, GetContextResp, Lengths, ModifySrqReq,
    QueryDeviceResp, QueryPortResp, QueryQpReq, QueryQpResp, QuerySrqReq, QuerySrqResp,
    RegDmabufMrReq, RegDmabufMrResp, ResponseCopy, Udata, UverbsError, decode_write, method,
    response_copy, verify_ex,
};
use alloc::vec::Vec;

const RESP: u64 = 0x7000_0000;

fn write(command: u32, out_words: u16, body: &[u8]) -> Vec<u8> {
    let in_words = u16::try_from((8 + body.len()) / 4).unwrap();
    let mut buf = Vec::new();
    buf.extend_from_slice(&command.to_le_bytes());
    buf.extend_from_slice(&in_words.to_le_bytes());
    buf.extend_from_slice(&out_words.to_le_bytes());
    buf.extend_from_slice(body);
    buf
}

fn errno(buf: &[u8]) -> i32 {
    decode_write(buf).unwrap_err().errno()
}

#[test]
fn decodes_each_command() {
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&[1, 2, 3, 4]);
    let buf = write(CMD_GET_CONTEXT, 4, &body);
    let cmd = decode_write(&buf).unwrap();
    assert_eq!(
        cmd.command,
        Command::GetContext {
            response: RESP,
            udata: Udata {
                inbuf: &[1, 2, 3, 4],
                outlen: 8,
            },
        }
    );
    assert_eq!(cmd.core_out, 8);

    let buf = write(CMD_QUERY_DEVICE, 44, &RESP.to_le_bytes());
    let cmd = decode_write(&buf).unwrap();
    assert_eq!(cmd.command, Command::QueryDevice { response: RESP });
    assert_eq!(cmd.core_out, 176);

    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&[1, 0xaa, 0xbb, 0, 0, 0, 0, 0]);
    let buf = write(CMD_QUERY_PORT, 10, &body);
    assert_eq!(
        decode_write(&buf).unwrap().command,
        Command::QueryPort {
            response: RESP,
            port_num: 1,
        }
    );

    let buf = write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes());
    let cmd = decode_write(&buf).unwrap();
    assert_eq!(
        cmd.command,
        Command::AllocPd {
            response: RESP,
            udata: Udata {
                inbuf: &[],
                outlen: 0,
            },
        }
    );
    assert_eq!(cmd.core_out, 4);

    let buf = write(CMD_DEALLOC_PD, 0, &7u32.to_le_bytes());
    let cmd = decode_write(&buf).unwrap();
    assert_eq!(cmd.command, Command::DeallocPd { pd_handle: 7 });
    assert_eq!(cmd.core_out, 0);
}

#[test]
fn header_errors_match_linux() {
    assert_eq!(errno(&[0; 7]), 22);
    // Bits outside the index and extended flag.
    assert_eq!(errno(&write(0x100, 0, &[0; 4])), 22);
    // Extended and unknown commands.
    assert_eq!(errno(&write(CMD_FLAG_EXTENDED, 0, &[0; 8])), 95);
    assert_eq!(errno(&write(5, 0, &[0; 8])), 95);
    // in_words disagreeing with the write length.
    let mut buf = write(CMD_DEALLOC_PD, 0, &[0; 4]);
    buf.push(0);
    assert_eq!(errno(&buf), 22);
    // Truncated request and short response buffer.
    assert_eq!(errno(&write(CMD_QUERY_PORT, 10, &[0; 12])), 28);
    assert_eq!(errno(&write(CMD_QUERY_DEVICE, 43, &[0; 8])), 28);
    assert_eq!(errno(&write(CMD_DEALLOC_PD, 0, &[])), 28);
}

#[test]
fn decodes_mr_cq_qp_post_send_poll_cq_and_rejects_cve_bounds() {
    use crate::loopback::{
        BthHeader, RethHeader, RoceFrame, RoceOpcode, SEND_WR_SIZE, WC_SIZE, WorkCompletion,
        compute_icrc, decode_send_wrs, next_psn, poll_cq_max_wc, validate_post_send_layout,
    };

    // REG_MR + DEREG_MR
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&0x1000u64.to_le_bytes());
    body.extend_from_slice(&4096u64.to_le_bytes());
    body.extend_from_slice(&0x2000u64.to_le_bytes());
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&7u32.to_le_bytes());
    body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let binding = write(CMD_REG_MR, 5, &body);
    let cmd = decode_write(&binding).unwrap();
    match cmd.command {
        Command::RegMr { req, udata } => {
            assert_eq!(req.start, 0x1000);
            assert_eq!(req.length, 4096);
            assert_eq!(req.hca_va, 0x2000);
            assert_eq!(req.pd_handle, 3);
            assert_eq!(req.access_flags, 7);
            assert_eq!(udata.inbuf, &[0xaa, 0xbb, 0xcc, 0xdd]);
            assert_eq!(udata.outlen, 8);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        decode_write(&write(CMD_DEREG_MR, 0, &42u32.to_le_bytes()))
            .unwrap()
            .command,
        Command::DeregMr { mr_handle: 42 }
    );

    // CREATE_CQ, DESTROY_CQ, POLL_CQ
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&99u64.to_le_bytes());
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&(-1i32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_CREATE_CQ, 2, &body)).unwrap().command,
        Command::CreateCq { req, .. } if req.cqe == 16 && req.comp_channel == -1
    ));
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&5u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_DESTROY_CQ, 2, &body))
            .unwrap()
            .command,
        Command::DestroyCq { cq_handle: 5, .. }
    ));
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&5u32.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_POLL_CQ, 2, &body)).unwrap().command,
        Command::PollCq {
            cq_handle: 5,
            ne: 4,
            ..
        }
    ));

    // CREATE_QP, DESTROY_QP
    let mut body = vec![0u8; 56];
    body[0..8].copy_from_slice(&RESP.to_le_bytes());
    body[53] = 2; // IB_QPT_RC
    assert!(matches!(
        decode_write(&write(CMD_CREATE_QP, 8, &body)).unwrap().command,
        Command::CreateQp { req, .. } if req.qp_type == 2
    ));
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&7u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_DESTROY_QP, 1, &body))
            .unwrap()
            .command,
        Command::DestroyQp { qp_handle: 7, .. }
    ));

    // CVE-2026-45856: wqe_size < 56 rejected.
    assert!(validate_post_send_layout(1, 0, SEND_WR_SIZE as u32 - 1, 55).is_err());
    assert!(validate_post_send_layout(1, 0, 1, 1).is_err());
    // CVE-2024-57890: wrapping multiplication rejected.
    assert!(validate_post_send_layout(128, u32::MAX, u32::MAX, 0).is_err());
    // POST_SEND with short wqe_size rejected directly in decode_write.
    let mut bad = Vec::new();
    bad.extend_from_slice(&RESP.to_le_bytes());
    bad.extend_from_slice(&1u32.to_le_bytes());
    bad.extend_from_slice(&1u32.to_le_bytes());
    bad.extend_from_slice(&0u32.to_le_bytes());
    bad.extend_from_slice(&16u32.to_le_bytes()); // wqe_size = 16 < 56
    bad.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        decode_write(&write(CMD_POST_SEND, 1, &bad)),
        Err(UverbsError::Inval)
    );

    // Valid POST_SEND round-trip with 1 WR and 1 SGE.
    let mut ps = Vec::new();
    ps.extend_from_slice(&RESP.to_le_bytes());
    ps.extend_from_slice(&9u32.to_le_bytes());
    ps.extend_from_slice(&1u32.to_le_bytes());
    ps.extend_from_slice(&1u32.to_le_bytes());
    ps.extend_from_slice(&(SEND_WR_SIZE as u32).to_le_bytes());
    ps.extend_from_slice(&0xfeed_face_u64.to_le_bytes());
    ps.extend_from_slice(&1u32.to_le_bytes()); // num_sge
    ps.extend_from_slice(&2u32.to_le_bytes()); // IB_WR_SEND
    ps.extend_from_slice(&2u32.to_le_bytes()); // IB_SEND_SIGNALED
    ps.extend_from_slice(&0u32.to_le_bytes());
    ps.extend_from_slice(&[0u8; 32]); // union wr
    ps.extend_from_slice(&0x4000u64.to_le_bytes());
    ps.extend_from_slice(&128u32.to_le_bytes());
    ps.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    let binding = write(CMD_POST_SEND, 1, &ps);
    let Command::PostSend { req, payload } = decode_write(&binding).unwrap().command else {
        panic!("expected PostSend");
    };
    let wrs = decode_send_wrs(payload, req.wr_count, req.sge_count, req.wqe_size).unwrap();
    assert_eq!(wrs.len(), 1);
    assert_eq!(wrs[0].wr_id, 0xfeed_face);
    assert_eq!(wrs[0].total_len, 128);

    // RoCEv2 BTH, RETH, ICRC, PSN wrap, poll_cq_max_wc, WorkCompletion encode.
    let bth = BthHeader {
        opcode: RoceOpcode::RcRdmaWriteOnly,
        solicited: true,
        pad_count: 2,
        pkey: 0xffff,
        dest_qp: 0x00ab_cdef,
        ack_req: true,
        psn: 0x00ff_ffff,
    };
    assert_eq!(BthHeader::decode(bth.encode()), Some(bth));
    assert_eq!(next_psn(0x00ff_ffff), 0);
    let reth = RethHeader {
        vaddr: 0x1234_5678_9abc_def0,
        rkey: 0x0002_0003,
        dma_len: 512,
    };
    assert_eq!(RethHeader::decode(reth.encode()), reth);
    let frame = RoceFrame::build(
        RoceOpcode::RcRdmaWriteOnly,
        42,
        7,
        false,
        Some(reth),
        b"hello rocev2",
    );
    assert!(frame.verify_icrc(b"hello rocev2"));
    assert!(!frame.verify_icrc(b"hello rocev3"));
    let mut raw_bth = frame.bth.encode();
    raw_bth[4] = 0x5a; // FECN/BECN variant bits masked out by Annex A17.
    let altered = BthHeader::decode(raw_bth).unwrap();
    assert_eq!(
        compute_icrc(altered, Some(reth), b"hello rocev2"),
        frame.icrc
    );

    assert!(poll_cq_max_wc(4, 7).is_err());
    assert_eq!(poll_cq_max_wc(4, 8 + 2 * WC_SIZE).unwrap(), 2);
    assert_eq!(poll_cq_max_wc(u32::MAX, usize::MAX).unwrap(), 256);

    let wc = WorkCompletion {
        wr_id: 0x1122_3344_5566_7788,
        status: 0,
        opcode: 1,
        byte_len: 64,
        qp_num: 3,
        port_num: 1,
        ..WorkCompletion::default()
    };
    let enc = wc.encode();
    assert_eq!(enc.len(), WC_SIZE);
    assert_eq!(&enc[0..8], &0x1122_3344_5566_7788_u64.to_le_bytes());
    assert_eq!(enc[46], 1);
}

#[test]
fn decodes_modify_qp_post_recv_and_srq_commands() {
    use crate::loopback::{RECV_WR_SIZE, decode_recv_wrs, validate_post_recv_layout};

    let mut mqp = alloc::vec![0u8; 112];
    mqp[64..68].copy_from_slice(&5u32.to_le_bytes());
    mqp[68..72].copy_from_slice(&1u32.to_le_bytes());
    mqp[84..88].copy_from_slice(&9u32.to_le_bytes());
    mqp[96] = 3; // IB_QPS_RTS
    mqp[104] = 1;
    let b = write(CMD_MODIFY_QP, 0, &mqp);
    assert!(matches!(
        decode_write(&b).unwrap().command,
        Command::ModifyQp { req, .. } if req.qp_handle == 5 && req.qp_state == 3 && req.dest_qp_num == 9
    ));

    // CREATE_SRQ / DESTROY_SRQ
    let mut csrq = Vec::new();
    csrq.extend_from_slice(&RESP.to_le_bytes());
    csrq.extend_from_slice(&0xaa_u64.to_le_bytes());
    csrq.extend_from_slice(&2u32.to_le_bytes());
    csrq.extend_from_slice(&16u32.to_le_bytes());
    csrq.extend_from_slice(&4u32.to_le_bytes());
    csrq.extend_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_CREATE_SRQ, 4, &csrq)).unwrap().command,
        Command::CreateSrq { req, .. } if req.pd_handle == 2 && req.max_wr == 16 && req.max_sge == 4
    ));
    let mut dsrq = RESP.to_le_bytes().to_vec();
    dsrq.extend_from_slice(&7u32.to_le_bytes());
    dsrq.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        decode_write(&write(CMD_DESTROY_SRQ, 1, &dsrq))
            .unwrap()
            .command,
        Command::DestroySrq { srq_handle: 7, .. }
    ));

    // POST_RECV & POST_SRQ_RECV decode + bounds rejection.
    assert!(validate_post_recv_layout(1, 0, RECV_WR_SIZE as u32 - 1, 15).is_err());
    assert!(validate_post_recv_layout(128, u32::MAX, u32::MAX, 0).is_err());
    let mut pr = Vec::new();
    pr.extend_from_slice(&RESP.to_le_bytes());
    pr.extend_from_slice(&4u32.to_le_bytes());
    pr.extend_from_slice(&1u32.to_le_bytes());
    pr.extend_from_slice(&1u32.to_le_bytes());
    pr.extend_from_slice(&(RECV_WR_SIZE as u32).to_le_bytes());
    pr.extend_from_slice(&0x1234_5678_u64.to_le_bytes());
    pr.extend_from_slice(&1u32.to_le_bytes());
    pr.extend_from_slice(&0u32.to_le_bytes());
    pr.extend_from_slice(&0x2000_u64.to_le_bytes());
    pr.extend_from_slice(&256u32.to_le_bytes());
    pr.extend_from_slice(&0x0001_0000_u32.to_le_bytes());

    let b1 = write(CMD_POST_RECV, 1, &pr);
    let Command::PostRecv { req, payload } = decode_write(&b1).unwrap().command else {
        panic!("expected PostRecv");
    };
    let wrs = decode_recv_wrs(payload, req.wr_count, req.sge_count, req.wqe_size).unwrap();
    assert_eq!(wrs.len(), 1);
    assert_eq!(wrs[0].wr_id, 0x1234_5678);
    assert_eq!(wrs[0].total_len, 256);

    let b2 = write(CMD_POST_SRQ_RECV, 1, &pr);
    assert!(matches!(
        decode_write(&b2).unwrap().command,
        Command::PostSrqRecv { .. }
    ));
}

#[test]
fn oversized_request_must_be_zero_padded() {
    let mut body = 9u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0; 8]);
    let buf = write(CMD_DEALLOC_PD, 0, &body);
    assert_eq!(
        decode_write(&buf).unwrap().command,
        Command::DeallocPd { pd_handle: 9 }
    );
    *body.last_mut().unwrap() = 1;
    assert_eq!(errno(&write(CMD_DEALLOC_PD, 0, &body)), 95);
    // QUERY_PORT's own reserved bytes are ignored, as in Linux.
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&[2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert!(decode_write(&write(CMD_QUERY_PORT, 10, &body)).is_ok());
}

#[test]
fn extended_header_errors_match_linux() {
    let m = method(CMD_GET_CONTEXT).unwrap();
    let hdr = CmdHdr {
        command: CMD_FLAG_EXTENDED,
        in_words: 1,
        out_words: 1,
    };
    let ex = ExCmdHdr {
        response: RESP,
        provider_in_words: 1,
        provider_out_words: 2,
        cmd_hdr_reserved: 0,
    };
    assert_eq!(
        verify_ex(hdr, ex, 40, m),
        Ok(Lengths {
            core_in: 8,
            core_out: 8,
            driver_in: 8,
            driver_out: 16,
        })
    );
    assert_eq!(verify_ex(hdr, ex, 23, m), Err(UverbsError::Inval));
    assert_eq!(verify_ex(hdr, ex, 48, m), Err(UverbsError::Inval));
    let reserved = ExCmdHdr {
        cmd_hdr_reserved: 1,
        ..ex
    };
    assert_eq!(verify_ex(hdr, reserved, 40, m), Err(UverbsError::Inval));
    let no_core = CmdHdr { in_words: 0, ..hdr };
    let ex_in = ExCmdHdr {
        provider_in_words: 2,
        ..ex
    };
    assert_eq!(verify_ex(no_core, ex_in, 40, m), Err(UverbsError::NoSpc));
    let no_out = CmdHdr {
        out_words: 0,
        ..hdr
    };
    let ex_none = ExCmdHdr {
        provider_out_words: 0,
        ..ex
    };
    assert_eq!(verify_ex(no_out, ex_none, 40, m), Err(UverbsError::Inval));
    assert_eq!(verify_ex(no_out, ex, 40, m), Err(UverbsError::NoSpc));
    let kernel = ExCmdHdr {
        response: 0xffff_8000_0000_0000,
        ..ex
    };
    assert_eq!(verify_ex(hdr, kernel, 40, m), Err(UverbsError::Fault));
    let no_resp = ExCmdHdr { response: 0, ..ex };
    assert_eq!(verify_ex(hdr, no_resp, 40, m), Err(UverbsError::Inval));
}

#[test]
fn responses_encode_at_linux_offsets() {
    let ctx = GetContextResp {
        async_fd: 3,
        num_comp_vectors: 1,
    }
    .encode();
    assert_eq!(ctx, [3, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(AllocPdResp { pd_handle: 5 }.encode(), [5, 0, 0, 0]);

    let dev = QueryDeviceResp {
        fw_ver: 1,
        node_guid: 0x0102_0304_0506_0708,
        vendor_id: 0x15b3,
        atomic_cap: 2,
        max_srq_sge: 9,
        max_pkeys: 0x80,
        local_ca_ack_delay: 16,
        phys_port_cnt: 1,
        ..QueryDeviceResp::default()
    }
    .encode();
    assert_eq!(dev[0], 1);
    assert_eq!(dev[8..16], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(dev[40..44], 0x15b3u32.to_le_bytes());
    assert_eq!(dev[108], 2);
    assert_eq!(dev[164], 9);
    assert_eq!(dev[168..170], [0x80, 0]);
    assert_eq!(dev[170..172], [16, 1]);

    let port = QueryPortResp {
        gid_tbl_len: 16,
        pkey_tbl_len: 1,
        state: 4,
        link_layer: 2,
        reserved: 0,
        ..QueryPortResp::default()
    }
    .encode();
    assert_eq!(port[16], 16);
    assert_eq!(port[20], 1);
    assert_eq!(port[26], 4);
    assert_eq!(port[37], 2);
}

#[test]
fn response_copy_truncates_or_zero_fills() {
    assert_eq!(response_copy(8, 4), ResponseCopy { copy: 4, zero: 0 });
    assert_eq!(response_copy(8, 8), ResponseCopy { copy: 8, zero: 0 });
    assert_eq!(response_copy(8, 20), ResponseCopy { copy: 8, zero: 12 });
}

#[test]
fn decodes_ex_reg_dmabuf_mr_and_rejects_bad_headers() {
    let build_ex =
        |resp: u64, pin: u16, pout: u16, ex_res: u32, req: &RegDmabufMrReq, extra: &[u8]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&CMD_EX_REG_DMABUF_MR.to_le_bytes());
            buf.extend_from_slice(&5u16.to_le_bytes()); // in_words = 40 / 8
            buf.extend_from_slice(&2u16.to_le_bytes()); // out_words = 16 / 8
            buf.extend_from_slice(&resp.to_le_bytes());
            buf.extend_from_slice(&pin.to_le_bytes());
            buf.extend_from_slice(&pout.to_le_bytes());
            buf.extend_from_slice(&ex_res.to_le_bytes());
            buf.extend_from_slice(&req.offset.to_le_bytes());
            buf.extend_from_slice(&req.length.to_le_bytes());
            buf.extend_from_slice(&req.iova.to_le_bytes());
            buf.extend_from_slice(&req.pd_handle.to_le_bytes());
            buf.extend_from_slice(&req.fd.to_le_bytes());
            buf.extend_from_slice(&req.access_flags.to_le_bytes());
            buf.extend_from_slice(&req.reserved.to_le_bytes());
            buf.extend_from_slice(extra);
            buf
        };

    let req = RegDmabufMrReq {
        offset: 4096,
        length: 8192,
        iova: 0x20_0000,
        pd_handle: 5,
        fd: 9,
        access_flags: 7,
        reserved: 0,
    };
    let good = build_ex(RESP, 1, 1, 0, &req, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let cmd = decode_write(&good).unwrap();
    assert_eq!(cmd.core_out, 16);
    assert_eq!(
        cmd.command,
        Command::RegDmabufMr {
            response: RESP,
            req,
            udata: Udata {
                inbuf: &[1, 2, 3, 4, 5, 6, 7, 8],
                outlen: 8,
            },
        }
    );

    // Non-zero reserved in request, negative fd, zero response, and bad ExCmdHdr.
    let bad_reserved = RegDmabufMrReq { reserved: 1, ..req };
    assert_eq!(
        decode_write(&build_ex(RESP, 0, 0, 0, &bad_reserved, &[])).unwrap_err(),
        UverbsError::Inval
    );
    let bad_fd = RegDmabufMrReq { fd: -1, ..req };
    assert_eq!(
        decode_write(&build_ex(RESP, 0, 0, 0, &bad_fd, &[])).unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        decode_write(&build_ex(0, 0, 0, 0, &req, &[])).unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        decode_write(&build_ex(RESP, 0, 0, 1, &req, &[])).unwrap_err(),
        UverbsError::Inval
    );
    // Short extended header.
    assert_eq!(decode_write(&good[..20]).unwrap_err(), UverbsError::Inval);
    // Wire encoding of RegDmabufMrResp.
    let resp = RegDmabufMrResp {
        mr_handle: 0x11,
        lkey: 0x22,
        rkey: 0x33,
        reserved: 0,
    };
    assert_eq!(
        resp.encode(),
        [0x11, 0, 0, 0, 0x22, 0, 0, 0, 0x33, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn decodes_query_qp_modify_srq_and_query_srq() {
    // QUERY_QP
    let mut b = Vec::new();
    b.extend_from_slice(&RESP.to_le_bytes());
    b.extend_from_slice(&12u32.to_le_bytes());
    b.extend_from_slice(&0x8021u32.to_le_bytes());
    let binding = write(CMD_QUERY_QP, 32, &b);
    let cmd = decode_write(&binding).unwrap();
    assert_eq!(cmd.core_out, 128);
    assert_eq!(
        cmd.command,
        Command::QueryQp {
            req: QueryQpReq {
                response: RESP,
                qp_handle: 12,
                attr_mask: 0x8021,
            },
            udata: Udata {
                inbuf: &[],
                outlen: 0,
            },
        }
    );

    let qqp_resp = QueryQpResp {
        max_send_wr: 16,
        dest_qp_num: 42,
        qp_state: 3,
        port_num: 1,
        sq_sig_all: 1,
        ..QueryQpResp::default()
    };
    let enc = qqp_resp.encode();
    assert_eq!(enc.len(), 128);
    assert_eq!(u32::from_le_bytes(enc[64..68].try_into().unwrap()), 16);
    assert_eq!(u32::from_le_bytes(enc[96..100].try_into().unwrap()), 42);
    assert_eq!(enc[108], 3);
    assert_eq!(enc[116], 1);
    assert_eq!(enc[122], 1);

    // MODIFY_SRQ
    let mut b = Vec::new();
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&32u32.to_le_bytes());
    b.extend_from_slice(&4u32.to_le_bytes());
    let binding = write(CMD_MODIFY_SRQ, 0, &b);
    let cmd = decode_write(&binding).unwrap();
    assert_eq!(cmd.core_out, 0);
    assert_eq!(
        cmd.command,
        Command::ModifySrq {
            req: ModifySrqReq {
                srq_handle: 7,
                attr_mask: 3,
                max_wr: 32,
                srq_limit: 4,
            },
            udata: Udata {
                inbuf: &[],
                outlen: 0,
            },
        }
    );

    // QUERY_SRQ
    let mut b = Vec::new();
    b.extend_from_slice(&RESP.to_le_bytes());
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    let binding = write(CMD_QUERY_SRQ, 4, &b);
    let cmd = decode_write(&binding).unwrap();
    assert_eq!(cmd.core_out, 16);
    assert_eq!(
        cmd.command,
        Command::QuerySrq {
            req: QuerySrqReq {
                response: RESP,
                srq_handle: 7,
                reserved: 0,
            },
            udata: Udata {
                inbuf: &[],
                outlen: 0,
            },
        }
    );
    let qsrq = QuerySrqResp {
        max_wr: 32,
        max_sge: 4,
        srq_limit: 5,
        reserved: 0,
    };
    assert_eq!(
        qsrq.encode(),
        [32, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[cfg(not(any(target_os = "none", miri)))]
mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn decoder_errors_are_linux_errnos(buf in proptest::collection::vec(any::<u8>(), 0..96)) {
            match decode_write(&buf) {
                Ok(cmd) => {
                    let in_words = u16::from_le_bytes([buf[4], buf[5]]);
                    prop_assert_eq!(usize::from(in_words) * 4, buf.len());
                    let out_words = u16::from_le_bytes([buf[6], buf[7]]);
                    prop_assert!(cmd.core_out <= usize::from(out_words) * 4);
                    if let Command::GetContext { udata, .. } | Command::AllocPd { udata, .. } = cmd.command {
                        prop_assert_eq!(udata.inbuf, &buf[16..]);
                        prop_assert_eq!(cmd.core_out + udata.outlen, usize::from(out_words) * 4);
                    }
                }
                Err(err) => prop_assert!([14, 22, 28, 95].contains(&err.errno())),
            }
        }

        #[test]
        fn well_formed_requests_roundtrip(
            response in any::<u64>(),
            pd in any::<u32>(),
            port in any::<u8>(),
            udata in proptest::collection::vec(any::<u32>(), 0..5),
            extra_out in 0u16..8,
            pad in 0usize..3,
        ) {
            let mut body = response.to_le_bytes().to_vec();
            body.extend(udata.iter().flat_map(|w| w.to_le_bytes()));
            let buf = write(CMD_ALLOC_PD, 1 + extra_out, &body);
            prop_assert_eq!(decode_write(&buf).unwrap().command, Command::AllocPd {
                response,
                udata: Udata { inbuf: &body[8..], outlen: usize::from(extra_out) * 4 },
            });

            let mut body = response.to_le_bytes().to_vec();
            body.push(port);
            body.extend(core::iter::repeat_n(0, 7 + pad * 4));
            let buf = write(CMD_QUERY_PORT, 10 + extra_out, &body);
            prop_assert_eq!(
                decode_write(&buf).unwrap().command,
                Command::QueryPort { response, port_num: port }
            );

            let mut body = pd.to_le_bytes().to_vec();
            body.extend(core::iter::repeat_n(0, pad * 4));
            let buf = write(CMD_DEALLOC_PD, extra_out, &body);
            prop_assert_eq!(
                decode_write(&buf).unwrap().command,
                Command::DeallocPd { pd_handle: pd }
            );
        }

        #[test]
        fn nonzero_trailing_request_is_eopnotsupp(pd in any::<u32>(), junk in 1u32..) {
            let mut body = pd.to_le_bytes().to_vec();
            body.extend_from_slice(&junk.to_le_bytes());
            prop_assert_eq!(errno(&write(CMD_DEALLOC_PD, 0, &body)), 95);
        }

        #[test]
        fn extended_lengths_fit_the_write(
            in_words in any::<u16>(),
            out_words in any::<u16>(),
            pin in any::<u16>(),
            pout in any::<u16>(),
            response in prop_oneof![Just(0u64), Just(RESP), any::<u64>()],
            count in 0usize..0x10_0000,
        ) {
            let m = method(CMD_ALLOC_PD).unwrap();
            let hdr = CmdHdr { command: CMD_FLAG_EXTENDED, in_words, out_words };
            let ex = ExCmdHdr { response, provider_in_words: pin, provider_out_words: pout, cmd_hdr_reserved: 0 };
            if let Ok(len) = verify_ex(hdr, ex, count, m) {
                prop_assert_eq!(24 + len.core_in + len.driver_in, count);
                prop_assert!(len.core_in >= m.req_size);
                prop_assert_eq!(response == 0, len.core_out + len.driver_out == 0);
            }
        }
    }
}
