//! Bounded Kani CBMC verification proofs for `libkernel-wireless` (`M6.8f`).
//!
//! Zero `kani::assume` calls: every harness uses total domains, masking, or
//! explicit early returns so CBMC completes quickly.

use crate::btmtk::{
    HciCommand, HciEvent, PatchPhase, PatchStateMachine, WMT_HCI_EVENT_CODE, WMT_MAX_PATCH_CHUNK,
    WmtEvent, pack_opcode, unpack_opcode,
};
use crate::mt7925::{
    FW_HEADER_BYTES, FirmwareHeader, MCU_HEADER_BYTES, McuHeader, McuPacketType, MloConfig,
    SetQuery, StationState, StationStateMachine, WfdmaDesc, WfdmaRing, validate_firmware_region,
};
use crate::nl80211::{ConnectRequest, Nl80211Session, ScanRequest, Ssid};
use crate::rfkill::{
    EffectiveRadioState, RFKILL_EVENT_SIZE_V1, RadioKind, RfkillBroadcastRing, RfkillController,
    RfkillEvent,
};

#[kani::proof]
fn verify_mcu_header_roundtrip() {
    let payload_len = kani::any::<u8>() & 0x0f;
    let pkt_type = if kani::any() {
        McuPacketType::Command
    } else {
        McuPacketType::Event
    };
    let set_query = if kani::any() {
        SetQuery::Query
    } else {
        SetQuery::Set
    };
    let hdr = McuHeader {
        payload_len: u16::from(payload_len),
        pq_id: kani::any(),
        cid: kani::any(),
        ext_cid: kani::any(),
        pkt_type,
        set_query,
        seq: kani::any(),
        s2d_index: kani::any(),
        need_rsp: kani::any(),
        option: kani::any(),
    };
    let payload = [0xa5u8; 15];
    let slice = &payload[..usize::from(payload_len)];
    let mut out = [0u8; MCU_HEADER_BYTES + 15];
    let n = hdr.encode_frame(slice, &mut out).unwrap();
    assert!(n == MCU_HEADER_BYTES + usize::from(payload_len));
    let (dec, dec_payload) = McuHeader::decode_frame(&out[..n]).unwrap();
    assert!(dec.payload_len == hdr.payload_len);
    assert!(dec.pq_id == hdr.pq_id);
    assert!(dec.cid == hdr.cid);
    assert!(dec.ext_cid == hdr.ext_cid);
    assert!(dec.seq == hdr.seq);
    assert!(dec.s2d_index == hdr.s2d_index);
    assert!(dec.need_rsp == hdr.need_rsp);
    assert!(dec.option == hdr.option);
    assert!(dec_payload.len() == slice.len());
}

#[kani::proof]
fn verify_wfdma_desc_and_ring_invariants() {
    let buf0: u32 = kani::any();
    let len: u16 = kani::any();
    let last_sec: bool = kani::any();
    let info: u32 = kani::any();
    let desc = WfdmaDesc::new(buf0, len, last_sec, info);
    let dec = WfdmaDesc::from_bytes(desc.to_bytes());
    assert!(dec.buf0 == buf0);
    assert!(dec.len0() == len);
    assert!(dec.is_last_sec0() == last_sec);
    assert!(!dec.is_dma_done());
    assert!(dec.info == info);

    let mut ring = WfdmaRing::<4>::new();
    let ops: [bool; 6] = kani::any();
    for push in ops {
        let before_len = ring.len();
        if push {
            if let Ok(idx) = ring.enqueue(desc) {
                assert!(idx < 4);
                assert!(ring.len() == before_len + 1);
            } else {
                assert!(before_len == 4);
            }
        } else if let Ok(done) = ring.complete_next() {
            assert!(done.is_dma_done());
            assert!(ring.len() + 1 == before_len);
        } else {
            assert!(before_len == 0);
        }
        assert!(ring.len() <= 4);
        assert!(ring.free_slots() == 4 - ring.len());
        assert!(ring.head() < 4 && ring.tail() < 4);
    }
}

#[kani::proof]
fn verify_firmware_header_and_region_no_panic() {
    let bytes: [u8; FW_HEADER_BYTES] = kani::any();
    let actual_len: usize = kani::any();
    let _ = FirmwareHeader::parse_and_validate(&bytes, actual_len);

    let total: u32 = kani::any();
    let offset: u32 = kani::any();
    let size: u32 = kani::any();
    if validate_firmware_region(total, offset, size).is_ok() {
        assert!(offset >= FW_HEADER_BYTES as u32);
        assert!(size > 0);
        assert!(offset.checked_add(size).unwrap() <= total);
    }
}

#[kani::proof]
fn verify_station_rfkill_blocks_tx() {
    let mut sm = StationStateMachine::new();
    let mask: u8 = kani::any();
    let primary: u8 = kani::any();
    let radio_allowed: bool = kani::any();
    if let Ok(mlo) = MloConfig::new(mask, primary) {
        assert!(mask != 0 && (mask & !0b111) == 0);
        assert!(primary < 3 && (mask & (1 << primary)) != 0);
        if !radio_allowed {
            assert!(sm.start_fw_load(false).is_err());
            assert!(sm.state() == StationState::Down);
            return;
        }
        sm.start_fw_load(true).unwrap();
        sm.finish_fw_load().unwrap();
        sm.begin_auth(true).unwrap();
        sm.begin_assoc().unwrap();
        sm.begin_handshake().unwrap();
        sm.complete_connection(mlo, true).unwrap();
        assert!(sm.is_connected());
        sm.enforce_rfkill_block();
        assert!(!sm.is_connected());
    }
}

#[kani::proof]
fn verify_btmtk_opcode_and_hci_roundtrip() {
    let ogf = kani::any::<u8>() & 0x3f;
    let ocf = kani::any::<u16>() & 0x03ff;
    let opcode = pack_opcode(ogf, ocf);
    let (u_ogf, u_ocf) = unpack_opcode(opcode);
    assert!(u_ogf == ogf && u_ocf == ocf);

    let len = kani::any::<u8>() & 0x07;
    let cmd = HciCommand {
        opcode,
        param_len: len,
    };
    let params = [0x5au8; 7];
    let mut buf = [0u8; 16];
    let n = cmd.encode(&params[..usize::from(len)], &mut buf).unwrap();
    let (dec, dp) = HciCommand::decode(&buf[..n]).unwrap();
    assert!(dec.opcode == opcode && dec.param_len == len && dp.len() == usize::from(len));

    let ev_params: [u8; 5] = kani::any();
    let ev = HciEvent {
        event_code: WMT_HCI_EVENT_CODE,
        param_len: 5,
    };
    let m = ev.encode(&ev_params, &mut buf).unwrap();
    let (dec_ev, dec_p) = HciEvent::decode(&buf[..m]).unwrap();
    let _ = WmtEvent::parse(&dec_ev, dec_p);
}

#[kani::proof]
fn verify_btmtk_patch_bounds() {
    let total = u32::from(kani::any::<u16>()) + 1;
    let c0 = usize::from(kani::any::<u8>());
    let c1 = usize::from(kani::any::<u8>());
    let mut sm = PatchStateMachine::new();
    sm.begin_query_version().unwrap();
    sm.begin_download(total).unwrap();

    for (seq, chunk_len) in [(0u16, c0), (1u16, c1)] {
        if sm.push_chunk(seq, chunk_len).is_ok() {
            assert!(chunk_len > 0 && chunk_len <= WMT_MAX_PATCH_CHUNK);
            if let PatchPhase::Downloading {
                total_bytes,
                sent_bytes,
                ..
            } = sm.phase()
            {
                assert!(sent_bytes <= total_bytes);
            }
        }
    }
    if sm.activate_patch().is_ok() {
        assert!(sm.phase() == PatchPhase::Activating);
    }
}

#[kani::proof]
fn verify_rfkill_lattice_dominance() {
    let mut ctrl = RfkillController::new();
    let w_soft: bool = kani::any();
    let w_hard: bool = kani::any();
    let b_soft: bool = kani::any();
    let b_hard: bool = kani::any();

    assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
    assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));

    ctrl.set_soft_block(RadioKind::Wifi, w_soft);
    ctrl.set_hard_block(RadioKind::Wifi, w_hard);
    ctrl.set_soft_block(RadioKind::Bluetooth, b_soft);
    ctrl.set_hard_block(RadioKind::Bluetooth, b_hard);

    if w_hard {
        assert!(ctrl.effective(RadioKind::Wifi) == EffectiveRadioState::HardBlocked);
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
    } else if w_soft {
        assert!(ctrl.effective(RadioKind::Wifi) == EffectiveRadioState::SoftBlocked);
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
    } else {
        assert!(ctrl.effective(RadioKind::Wifi) == EffectiveRadioState::Unblocked);
        assert!(ctrl.is_tx_allowed(RadioKind::Wifi));
    }

    if b_hard {
        assert!(ctrl.effective(RadioKind::Bluetooth) == EffectiveRadioState::HardBlocked);
        assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));
    } else if b_soft {
        assert!(ctrl.effective(RadioKind::Bluetooth) == EffectiveRadioState::SoftBlocked);
        assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));
    } else {
        assert!(ctrl.effective(RadioKind::Bluetooth) == EffectiveRadioState::Unblocked);
        assert!(ctrl.is_tx_allowed(RadioKind::Bluetooth));
    }
}

#[kani::proof]
fn verify_rfkill_event_codec_and_hard_block_immutable() {
    let raw: [u8; RFKILL_EVENT_SIZE_V1] = kani::any();
    let hard_wifi: bool = kani::any();
    let hard_bt: bool = kani::any();

    if let Ok(ev) = RfkillEvent::decode(&raw) {
        assert!(ev.encode() == raw);

        let mut ctrl = RfkillController::new();
        ctrl.set_hard_block(RadioKind::Wifi, hard_wifi);
        ctrl.set_hard_block(RadioKind::Bluetooth, hard_bt);

        if let Ok((wifi_blocked, bt_blocked)) = ctrl.apply_write_event(&ev) {
            assert!(ctrl.state(RadioKind::Wifi).hard_blocked == hard_wifi);
            assert!(ctrl.state(RadioKind::Bluetooth).hard_blocked == hard_bt);
            assert!(wifi_blocked == !ctrl.is_tx_allowed(RadioKind::Wifi));
            assert!(bt_blocked == !ctrl.is_tx_allowed(RadioKind::Bluetooth));
            if hard_wifi {
                assert!(wifi_blocked);
            }
            if hard_bt {
                assert!(bt_blocked);
            }
        }
    }
}

#[kani::proof]
fn verify_nl80211_rfkill_and_connect_bounds() {
    let ssid_raw: [u8; 4] = kani::any();
    let ssid_len = usize::from(kani::any::<u8>() % 5);
    let bssid: [u8; 6] = kani::any();
    let band_mask: u8 = kani::any();
    let mlo_mask: u8 = kani::any();
    let mlo_primary: u8 = kani::any();
    let radio_allowed: bool = kani::any();

    let ssid = Ssid::from_bytes(&ssid_raw[..ssid_len]).unwrap();
    let mut session = Nl80211Session::new();

    if !radio_allowed {
        assert!(session.start_fw_load(false).is_err());
        assert!(session.station_state() == StationState::Down);
        return;
    }

    session.start_fw_load(true).unwrap();
    session.finish_fw_load(true).unwrap();

    let scan = ScanRequest {
        ssid,
        band_mask,
        passive: kani::any(),
    };
    if session.trigger_scan(scan, true).is_ok() {
        assert!(band_mask != 0 && (band_mask & !0b111) == 0);
        assert!(session.station_state() == StationState::Scanning);
        session.finish_scan().unwrap();
    }

    if let Ok(mlo) = MloConfig::new(mlo_mask, mlo_primary) {
        let req = ConnectRequest { ssid, bssid, mlo };
        if session.connect(req, true).is_ok() {
            assert!(session.is_connected());
            assert!(ssid.len() >= 1 && ssid.len() <= 32);
            assert!((bssid[0] & 0x01) == 0);
            session.enforce_rfkill_block();
            assert!(!session.is_connected());
            assert!(session.connected_ssid().is_none());
            assert!(session.scan_result_count() == 0);
        }
    }
}

#[kani::proof]
fn verify_rfkill_broadcast_ring_cursors_and_bounds() {
    let mut ring = RfkillBroadcastRing::<4>::new();
    let mut c1 = ring.subscribe();
    let mut c2 = ring.subscribe();

    let pushes = usize::from(kani::any::<u8>() % 7);
    for i in 0..6 {
        if i >= pushes {
            break;
        }
        let ev = RfkillEvent {
            idx: kani::any(),
            kind: crate::rfkill::RfkillType::Wlan,
            op: crate::rfkill::RfkillOp::Change,
            soft: kani::any(),
            hard: false,
        };
        ring.push(ev);
        assert!(ring.retained_len() <= 4);
        assert!(ring.oldest_seq() <= ring.next_seq());
    }

    let p1 = ring.pending_for(c1);
    assert!(p1 <= 4);
    let mut read1 = 0usize;
    for _ in 0..4 {
        if let Some((_ev, dropped)) = ring.read_next(&mut c1) {
            if pushes > 4 && read1 == 0 {
                assert!(dropped);
            }
            read1 += 1;
            assert!(c1 <= ring.next_seq());
        } else {
            break;
        }
    }
    assert!(ring.read_next(&mut c1).is_none());
    assert!(read1 == p1);
    assert!(ring.pending_for(c1) == 0);
    assert!(ring.pending_for(c2) == p1);
}
