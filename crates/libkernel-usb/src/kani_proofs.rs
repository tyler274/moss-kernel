//! Bounded Kani CBMC verification proofs for `libkernel-usb` (`M6.8c`).
//!
//! Zero `kani::assume` calls: every harness uses total domains, masking, or
//! explicit early returns. Uses direct field assertions instead of full-enum
//! `PartialEq`/`Debug` formatting so CBMC keeps every harness well under 25s.

use crate::hid::{
    KEY_ERR_ROLL_OVER, KeyEvent, KeyboardReport, KeyboardState, MAX_KEY_EVENTS, MAX_MOUSE_EVENTS,
    MouseReport, MouseState, hid_modifier_to_linux_key, hid_usage_to_linux_key, key_event_to_linux,
    lookup_cyrene_hid,
};
use crate::quirks::{
    CYRENE_USB4_HOST_ROUTER_ID, CYRENE_XHCI_CONTROLLER_COUNT, expected_total_xhci_instances,
    is_usb4_host_router, lookup_quirks, requires_iommu_dma_guard,
};
use crate::xhci::{
    CompletionCode, ERDP_EHB_BIT, EndpointContext, EventRing, ProducerRing, RawTrb, SlotContext,
    TransferType, Trb, TrbType, UsbSpeed, XhciError, endpoint_id,
};

fn any_speed() -> UsbSpeed {
    match kani::any::<u8>() & 0x07 {
        0 => UsbSpeed::FullSpeed,
        1 => UsbSpeed::LowSpeed,
        2 => UsbSpeed::HighSpeed,
        3 => UsbSpeed::SuperSpeed,
        _ => UsbSpeed::SuperSpeedPlus,
    }
}

#[kani::proof]
fn verify_trb_normal_roundtrip() {
    let data_ptr: u64 = kani::any();
    let len = kani::any::<u32>() & 0x1_ffff;
    let td_size = kani::any::<u8>() & 0x1f;
    let interrupter = kani::any::<u16>() & 0x3ff;
    let ioc: bool = kani::any();
    let isp: bool = kani::any();
    let chain: bool = kani::any();
    let idt: bool = kani::any();
    let cycle: bool = kani::any();

    let trb = Trb::Normal {
        data_ptr,
        len,
        td_size,
        interrupter,
        ioc,
        isp,
        chain,
        idt,
    };
    let raw = trb.encode(cycle).unwrap();
    let (decoded, decoded_cycle) = Trb::decode(&RawTrb::from_bytes(&raw.to_bytes())).unwrap();
    assert!(decoded_cycle == cycle);
    match decoded {
        Trb::Normal {
            data_ptr: dp,
            len: l,
            td_size: ts,
            interrupter: irq,
            ioc: io,
            isp: is,
            chain: ch,
            idt: id,
        } => {
            assert!(dp == data_ptr);
            assert!(l == len);
            assert!(ts == td_size);
            assert!(irq == interrupter);
            assert!(io == ioc);
            assert!(is == isp);
            assert!(ch == chain);
            assert!(id == idt);
        }
        _ => assert!(false),
    }
}

#[kani::proof]
fn verify_trb_setup_roundtrip() {
    let cycle: bool = kani::any();
    let bm_request_type: u8 = kani::any();
    let b_request: u8 = kani::any();
    let w_value: u16 = kani::any();
    let w_index: u16 = kani::any();
    let w_length: u16 = kani::any();
    let trt = match kani::any::<u8>() & 0x03 {
        0 => TransferType::NoData,
        2 => TransferType::OutData,
        _ => TransferType::InData,
    };
    let interrupter = kani::any::<u16>() & 0x3ff;
    let ioc: bool = kani::any();

    let setup = Trb::SetupStage {
        bm_request_type,
        b_request,
        w_value,
        w_index,
        w_length,
        trt,
        interrupter,
        ioc,
    };
    let (decoded, decoded_cycle) = Trb::decode(&setup.encode(cycle).unwrap()).unwrap();
    assert!(decoded_cycle == cycle);
    match decoded {
        Trb::SetupStage {
            bm_request_type: rt,
            b_request: req,
            w_value: val,
            w_index: idx,
            w_length: len,
            trt: t,
            interrupter: irq,
            ioc: io,
        } => {
            assert!(rt == bm_request_type);
            assert!(req == b_request);
            assert!(val == w_value);
            assert!(idx == w_index);
            assert!(len == w_length);
            assert!(t as u8 == trt as u8);
            assert!(irq == interrupter);
            assert!(io == ioc);
        }
        _ => assert!(false),
    }
}

#[kani::proof]
fn verify_trb_link_roundtrip() {
    let cycle: bool = kani::any();
    let segment_ptr = kani::any::<u64>() & !0x0f;
    let interrupter = kani::any::<u16>() & 0x3ff;
    let toggle_cycle: bool = kani::any();
    let chain: bool = kani::any();
    let ioc: bool = kani::any();

    let link = Trb::Link {
        segment_ptr,
        interrupter,
        toggle_cycle,
        chain,
        ioc,
    };
    let (decoded, decoded_cycle) = Trb::decode(&link.encode(cycle).unwrap()).unwrap();
    assert!(decoded_cycle == cycle);
    match decoded {
        Trb::Link {
            segment_ptr: sp,
            interrupter: irq,
            toggle_cycle: tc,
            chain: ch,
            ioc: io,
        } => {
            assert!(sp == segment_ptr);
            assert!(irq == interrupter);
            assert!(tc == toggle_cycle);
            assert!(ch == chain);
            assert!(io == ioc);
        }
        _ => assert!(false),
    }
}

#[kani::proof]
fn verify_trb_transfer_event_roundtrip() {
    let cycle: bool = kani::any();
    let trb_ptr: u64 = kani::any();
    let transfer_len = kani::any::<u32>() & 0x00ff_ffff;
    let cc_raw: u8 = kani::any();
    let completion_code = CompletionCode::from_u8(cc_raw);
    let event_data: bool = kani::any();
    let ep_id = kani::any::<u8>() & 0x1f;
    let slot_id: u8 = kani::any();

    let te = Trb::TransferEvent {
        trb_ptr,
        transfer_len,
        completion_code,
        event_data,
        endpoint_id: ep_id,
        slot_id,
    };
    let (decoded, decoded_cycle) = Trb::decode(&te.encode(cycle).unwrap()).unwrap();
    assert!(decoded_cycle == cycle);
    match decoded {
        Trb::TransferEvent {
            trb_ptr: tp,
            transfer_len: tl,
            completion_code: cc,
            event_data: ed,
            endpoint_id: ep,
            slot_id: sl,
        } => {
            assert!(tp == trb_ptr);
            assert!(tl == transfer_len);
            assert!(cc.as_u8() == cc_raw);
            assert!(ed == event_data);
            assert!(ep == ep_id);
            assert!(sl == slot_id);
        }
        _ => assert!(false),
    }
}

#[kani::proof]
fn verify_producer_ring_wrap_cycle_parity() {
    let mut ring = ProducerRing::<3>::new(0x10_0000).unwrap();
    let mut step = 0usize;
    while step < 4 {
        if kani::any::<bool>() {
            let before_pcs = ring.pcs();
            let before_enq = ring.enqueue_idx();
            let res = ring.enqueue(Trb::EnableSlot { slot_type: 0 });
            if let Ok(phys) = res {
                assert!(phys == 0x10_0000 + (before_enq as u64) * 16);
                assert!(ring.slot(before_enq).unwrap().cycle_bit() == before_pcs);
                if before_enq + 1 == ring.usable_slots() {
                    assert!(ring.enqueue_idx() == 0);
                    assert!(ring.pcs() == !before_pcs);
                    let link = ring.slot(2).unwrap();
                    assert!(link.trb_type() == Some(TrbType::Link));
                    assert!(link.toggle_cycle());
                } else {
                    assert!(ring.enqueue_idx() == before_enq + 1);
                    assert!(ring.pcs() == before_pcs);
                }
            } else {
                assert!(matches!(res, Err(XhciError::RingFull)));
                assert!(ring.is_full());
            }
        } else {
            let _ = ring.complete_one();
        }
        assert!(ring.in_flight() < ring.usable_slots());
        assert!(ring.enqueue_idx() < ring.usable_slots());
        assert!(ring.dequeue_idx() < ring.usable_slots());
        assert!(ring.pcs() == ring.wrap_count().is_multiple_of(2));
        step += 1;
    }

    ring.reset();
    assert!(ring.in_flight() == 0);
    assert!(ring.enqueue_idx() == 0);
    assert!(ring.dequeue_idx() == 0);
    assert!(ring.pcs());
    assert!(ring.wrap_count() == 0);
}

#[kani::proof]
fn verify_event_ring_ccs_parity_and_no_stale_replay() {
    let mut er = EventRing::<3>::new(0x20_0000).unwrap();
    let mut i = 0;
    while i < 3 {
        let ev = Trb::EnableSlot { slot_type: i as u8 }.encode(true).unwrap();
        er.write_slot(i, ev).unwrap();
        i += 1;
    }
    let mut k = 0;
    while k < 3 {
        assert!(er.has_pending());
        let (_raw, erdp) = er.poll().unwrap();
        assert!((erdp & 0x0f) == 0);
        assert!(er.erdp_clear_ehb() == (erdp | ERDP_EHB_BIT));
        k += 1;
    }
    assert!(!er.ccs());
    assert!(er.wrap_count() == 1);
    assert!(er.dequeue_idx() == 0);
    // Stale gen-0 slot (cycle = true) MUST NOT replay!
    assert!(!er.has_pending());
    assert!(er.poll().is_none());

    let raw_sym = RawTrb {
        parameter: 0,
        status: 0,
        control: ((TrbType::CommandCompletionEvent.as_u8() as u32) << 10)
            | (kani::any::<bool>() as u32),
    };
    er.write_slot(0, raw_sym).unwrap();
    let expected = !raw_sym.cycle_bit();
    assert!(er.poll().is_some() == expected);
}

#[kani::proof]
fn verify_context_builders_bounded() {
    let ep_num = kani::any::<u8>();
    let dir_in: bool = kani::any();
    let id_res = endpoint_id(ep_num, dir_in);
    if ep_num <= 15 {
        let dci = id_res.unwrap();
        assert!((1..=31).contains(&dci));
    } else {
        assert!(id_res.is_err());
    }

    let speed = any_speed();
    let port = (kani::any::<u8>() & 0x7f).saturating_add(1);
    let entries = (kani::any::<u8>() & 0x1f).max(1);
    let slot = SlotContext::root_device(speed, port, entries).unwrap();
    assert!(slot.to_bytes32().is_ok());

    let ptr = kani::any::<u64>() & !0x0f;
    let ep0 = EndpointContext::control_ep0(speed, ptr, kani::any()).unwrap();
    assert!(ep0.to_bytes32().is_ok());
}

#[kani::proof]
fn verify_hid_keyboard_rollover_preserves_state() {
    let mut kb = KeyboardState::new();
    let report1 = KeyboardReport {
        modifiers: kani::any(),
        reserved: 0,
        keys: [kani::any(), kani::any(), 0, 0, 0, 0],
    };
    let (batch1, _ro1) = kb.apply_report(report1);
    assert!(batch1.len() <= MAX_KEY_EVENTS);

    let saved_mods = kb.modifiers();
    let saved_keys = *kb.held_keys();

    // ErrorRollOver (0x01) must leave state completely intact and emit 0 events.
    let err_report = KeyboardReport {
        modifiers: kani::any(),
        reserved: 0,
        keys: [KEY_ERR_ROLL_OVER; 6],
    };
    let (err_batch, ro_err) = kb.apply_report(err_report);
    assert!(ro_err);
    assert!(err_batch.is_empty());
    assert!(kb.modifiers() == saved_mods);
    assert!(*kb.held_keys() == saved_keys);
}

#[kani::proof]
fn verify_hid_keyboard_detach_safety() {
    let mut kb = KeyboardState::new();
    let report = KeyboardReport {
        modifiers: kani::any(),
        reserved: 0,
        keys: [kani::any(), kani::any(), 0, 0, 0, 0],
    };
    let (batch, _ro) = kb.apply_report(report);
    assert!(batch.len() <= MAX_KEY_EVENTS);

    let detached = kb.detach();
    assert!(detached.len() <= MAX_KEY_EVENTS);
    assert!(kb.modifiers() == 0);
    assert!(*kb.held_keys() == [0; 6]);
}

#[kani::proof]
fn verify_hid_mouse_parse_and_detach_safety() {
    let buf: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let len = (kani::any::<usize>() & 0x03) + 1;
    let slice = &buf[..len];
    let mut mouse = MouseState::new();
    match mouse.process_report(slice) {
        Ok(batch) => {
            assert!(len >= MouseReport::MIN_LEN);
            assert!(batch.len() <= MAX_MOUSE_EVENTS);
            let detached = mouse.detach();
            assert!(detached.len() <= 8);
            assert!(mouse.buttons() == 0);
        }
        Err(_) => {
            assert!(len < MouseReport::MIN_LEN);
        }
    }
}

#[kani::proof]
fn verify_cyrene_quirks_and_hid_lookup_total() {
    assert!(expected_total_xhci_instances() == CYRENE_XHCI_CONTROLLER_COUNT);
    assert!(is_usb4_host_router(
        CYRENE_USB4_HOST_ROUTER_ID.vendor,
        CYRENE_USB4_HOST_ROUTER_ID.device
    ));
    assert!(requires_iommu_dma_guard(
        CYRENE_USB4_HOST_ROUTER_ID.vendor,
        CYRENE_USB4_HOST_ROUTER_ID.device
    ));
    let v: u16 = kani::any();
    let d: u16 = kani::any();
    let _ = lookup_quirks(v, d);
    let _ = lookup_cyrene_hid(v, d);
}

#[kani::proof]
fn verify_hid_evdev_map_and_psc_roundtrip() {
    let usage: u8 = kani::any();
    let _ = hid_usage_to_linux_key(usage);
    let bit: u8 = kani::any();
    if let Some(code) = hid_modifier_to_linux_key(bit) {
        assert!(bit < 8);
        assert!(code > 0);
    } else {
        assert!(bit >= 8);
    }
    assert!(key_event_to_linux(KeyEvent::None).is_none());

    let port_id: u8 = kani::any();
    let cc = CompletionCode::from_u8(kani::any());
    let cycle: bool = kani::any();
    let psc = Trb::PortStatusChangeEvent {
        port_id,
        completion_code: cc,
    };
    let raw = psc.encode(cycle).unwrap();
    let (dec, dec_cycle) = Trb::decode(&raw).unwrap();
    assert!(dec_cycle == cycle);
    match dec {
        Trb::PortStatusChangeEvent {
            port_id: pid,
            completion_code: dcc,
        } => {
            assert!(pid == port_id);
            assert!(dcc.as_u8() == cc.as_u8());
        }
        _ => assert!(false),
    }
}

#[kani::proof]
fn verify_portsc_reset_never_sets_ped_or_w1c() {
    use crate::enum_sm::{portsc_begin_reset, portsc_clear_change_bits};
    use crate::xhci::{XHCI_PORTSC_PED, XHCI_PORTSC_PP, XHCI_PORTSC_PR, XHCI_PORTSC_W1C_MASK};

    let raw: u32 = kani::any();
    let begin = portsc_begin_reset(raw);
    assert!((begin & XHCI_PORTSC_PR) != 0);
    assert!((begin & XHCI_PORTSC_PED) == 0);
    assert!((begin & XHCI_PORTSC_W1C_MASK) == 0);
    assert!((begin & XHCI_PORTSC_PP) == (raw & XHCI_PORTSC_PP));

    let clear_req: u32 = kani::any();
    let cleared = portsc_clear_change_bits(raw, clear_req);
    assert!((cleared & XHCI_PORTSC_PED) == 0);
    assert!((cleared & XHCI_PORTSC_W1C_MASK) == (clear_req & XHCI_PORTSC_W1C_MASK));
    assert!((cleared & XHCI_PORTSC_PP) == (raw & XHCI_PORTSC_PP));
}

#[kani::proof]
fn verify_enum_state_fail_closed() {
    use crate::enum_sm::{EnumError, XhciEnumState};

    let mut s = XhciEnumState::EnablingSlot;
    let slot_id: u8 = kani::any();
    let cc = CompletionCode::from_u8(kani::any());
    let res = s.on_command_completion(slot_id, cc);
    if !cc.is_ok() {
        assert!(matches!(res, Err(EnumError::CommandFailed(_))));
        assert!(matches!(s, XhciEnumState::Fault(_)));
    } else if slot_id == 0 {
        assert!(matches!(res, Err(EnumError::InvalidSlotId)));
        assert!(matches!(s, XhciEnumState::Fault(EnumError::InvalidSlotId)));
    } else {
        assert!(res.is_ok());
        assert!(matches!(s, XhciEnumState::SlotEnabled { slot_id: id } if id == slot_id));
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn verify_desc_parser_bounded_and_disable_slot_roundtrip() {
    use crate::desc::{find_hid_boot_keyboard, parse_device_descriptor};

    let dev_buf: [u8; 18] = kani::any();
    let _ = parse_device_descriptor(&dev_buf);

    let cfg_buf: [u8; 25] = kani::any();
    if let Some(info) = find_hid_boot_keyboard(&cfg_buf) {
        assert!((1..=15).contains(&info.ep_num));
        assert!(info.max_packet_size > 0);
    }

    let slot_id: u8 = kani::any();
    let cycle: bool = kani::any();
    let ds = Trb::DisableSlot { slot_id };
    if slot_id == 0 {
        assert!(ds.encode(cycle).is_err());
    } else {
        let raw = ds.encode(cycle).unwrap();
        let (dec, dec_cycle) = Trb::decode(&raw).unwrap();
        assert!(dec_cycle == cycle);
        assert!(matches!(dec, Trb::DisableSlot { slot_id: s } if s == slot_id));
    }
}

#[kani::proof]
fn verify_hidraw_ring_bounded_and_devinfo_total() {
    use crate::hid::mouse_button_to_linux_btn;
    use crate::hidraw::{HIDRAW_BUS_USB, HidrawRing, encode_hidraw_devinfo};

    let mut ring = HidrawRing::<2, 4>::new();
    let r1: [u8; 4] = kani::any();
    let r2: [u8; 4] = kani::any();
    let r3: [u8; 4] = kani::any();
    assert!(!ring.push(&r1));
    assert!(!ring.push(&r2));
    assert!(ring.push(&r3));
    assert!(ring.len() == 2);
    assert!(ring.dropped_count() == 1);

    let mut out = [0u8; 4];
    assert!(ring.pop(&mut out) == Some(4));
    assert!(out == r2);
    assert!(ring.pop(&mut out) == Some(4));
    assert!(out == r3);
    assert!(ring.is_empty());

    let vendor: u16 = kani::any();
    let product: u16 = kani::any();
    let info = encode_hidraw_devinfo(HIDRAW_BUS_USB, vendor, product);
    assert!(u16::from_le_bytes([info[4], info[5]]) == vendor);
    assert!(u16::from_le_bytes([info[6], info[7]]) == product);

    let bit: u8 = kani::any();
    assert!(mouse_button_to_linux_btn(bit).is_some() == (bit < 8));
}

#[kani::proof]
fn verify_gamepad_parser_and_detach_reset() {
    use crate::gamepad::{
        GENERIC_GAMEPAD_MIN_REPORT_LEN, GamepadReport, GamepadState, MAX_GAMEPAD_EVENTS,
        XINPUT_INPUT_REPORT_LEN, xinput_button_to_linux_btn,
    };

    let mut st = GamepadState::new();
    let generic: [u8; GENERIC_GAMEPAD_MIN_REPORT_LEN] = kani::any();
    let rep = GamepadReport::parse_generic_hid(&generic).unwrap();
    let batch = st.apply_report(rep);
    assert!(batch.len() <= MAX_GAMEPAD_EVENTS);
    assert!(st.buttons() == rep.buttons);

    let reset = st.detach();
    assert!(reset.len() <= MAX_GAMEPAD_EVENTS);
    assert!(st.buttons() == 0);

    let mut xinput: [u8; XINPUT_INPUT_REPORT_LEN] = kani::any();
    xinput[0] = 0x00;
    xinput[1] = 0x14;
    let xrep = GamepadReport::parse_xinput(&xinput).unwrap();
    let xbatch = st.apply_report(xrep);
    assert!(xbatch.len() <= MAX_GAMEPAD_EVENTS);
    assert!(st.buttons() == xrep.buttons);

    let bit: u8 = kani::any();
    assert!(xinput_button_to_linux_btn(bit).is_some() == (bit < 16 && bit != 11));
}
