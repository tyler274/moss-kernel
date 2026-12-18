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
            | (ObjectKind::Context, ObjectKind::Pd)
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
