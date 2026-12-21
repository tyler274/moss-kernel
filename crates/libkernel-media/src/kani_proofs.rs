//! Bounded Kani CBMC verification harnesses for `libkernel-media`.
//!
//! Written with zero `kani::assume` / `kani::any_where` proof escapes so the
//! repository proof ratchet remains escape-free for this crate.

use crate::hda::{
    BdlEntry, CorbRing, RingSizeCode, RirbRing, StreamFormat, decode_verb, encode_verb_4,
    encode_verb_12, validate_bdl,
};
use crate::iso_ring::IsoRingIndex;
use crate::loopback::{OverflowPolicy, V4l2FormatConfig, V4l2LoopbackQueue, V4l2PixelFormat};
use crate::uac::{
    SampleRateRange, UAC_PROTOCOL_V2, USB_DESC_CS_INTERFACE, USB_SUBCLASS_AUDIOCONTROL,
    UacParseContext, VolumeRange, decode_uac1_cur_rate, encode_uac1_cur_rate,
    parse_next_descriptor, parse_uac2_sample_rate_ranges, step_feedback_frames,
};
use crate::uapi::{
    AlsaPcmCaps, AlsaPcmHwParams, AlsaPcmState, AlsaPcmStateMachine, AlsaPcmStatus,
    AlsaPcmSwParams, SND_PCM_HW_PARAMS_SIZE, SND_PCM_STATUS_SIZE, SND_PCM_SW_PARAMS_SIZE,
    SNDRV_PCM_FORMAT_S32_LE, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_BUFFER_SIZE, V4L2_CAPABILITY_SIZE,
    V4L2_FIELD_NONE, V4L2_FORMAT_SIZE, V4L2_MEMORY_MMAP, V4L2_REQUESTBUFFERS_SIZE, V4l2Buffer,
    V4l2BufferRing, V4l2Capability, V4l2Format, V4l2RequestBuffers, validate_v4l2_format_config,
};
use crate::uvc::{
    AssemblyEvent, UVC_STREAM_EOH, UvcFrameAssembler, UvcPayloadHeader, parse_payload_header,
};

#[kani::proof]
fn uac_descriptor_parser_never_panics_and_advances() {
    let mut bytes = [0u8; 12];
    bytes[0] = kani::any();
    bytes[1] = if kani::any::<bool>() {
        USB_DESC_CS_INTERFACE
    } else {
        kani::any()
    };
    bytes[2] = kani::any();
    bytes[4] = kani::any();
    bytes[7] = kani::any();
    let mut ctx = UacParseContext {
        interface_subclass: USB_SUBCLASS_AUDIOCONTROL,
        interface_protocol: UAC_PROTOCOL_V2,
    };
    if let Ok((_, consumed)) = parse_next_descriptor(&bytes, &mut ctx) {
        assert!(consumed >= 2);
        assert!(consumed <= bytes.len());
    }
}

#[kani::proof]
fn uac_rate_and_volume_clamp_sound() {
    let rate = kani::any::<u32>();
    if let Some(enc) = encode_uac1_cur_rate(rate) {
        assert!(decode_uac1_cur_rate(&enc) == Ok(rate));
    }
    let min_v = kani::any::<i16>();
    let max_v = kani::any::<i16>();
    let res = kani::any::<u16>();
    let req = kani::any::<i16>();
    if min_v <= max_v {
        let vr = VolumeRange {
            min_q8_8: min_v,
            max_q8_8: max_v,
            res_q8_8: res,
        };
        let snapped = vr.clamp_and_snap(req);
        assert!(snapped >= min_v && snapped <= max_v);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn uac_sample_rate_range_parser_no_panic() {
    let bytes: [u8; 26] = kani::any();
    let len = (kani::any::<u8>() as usize) % (bytes.len() + 1);
    let mut out = [SampleRateRange {
        min_hz: 0,
        max_hz: 0,
        res_hz: 0,
    }; 2];
    if let Ok(n) = parse_uac2_sample_rate_ranges(&bytes[..len], &mut out) {
        assert!(n <= 2);
        let mut i = 0;
        while i < n {
            assert!(out[i].min_hz > 0);
            assert!(out[i].min_hz <= out[i].max_hz);
            i += 1;
        }
    }
}

#[kani::proof]
fn uac_feedback_q16_16_step_bounded() {
    let fb: u32 = kani::any();
    let frac: u16 = kani::any();
    let (frames, _next_frac) = step_feedback_frames(fb, frac);
    let base = fb >> 16;
    assert!(frames == base || frames == base + 1);
}

#[kani::proof]
#[kani::unwind(5)]
fn iso_ring_index_bounds_and_conservation() {
    let cap = 2usize + ((kani::any::<u8>() as usize) % 7);
    let mut idx = IsoRingIndex::new(cap).unwrap();
    let steps = (kani::any::<u8>() as usize) % 4;
    let mut i = 0;
    while i < steps {
        let op = kani::any::<u8>() % 3;
        let count = (kani::any::<u8>() as usize) % (cap + 4);
        let sof = kani::any::<u16>();
        match op {
            0 => {
                let (acc, drop_cnt) = idx.write(count, sof);
                assert!(acc + drop_cnt == count);
            }
            1 => {
                let (taken, miss) = idx.read(count);
                assert!(taken + miss == count);
            }
            _ => {
                let _ = idx.reset();
            }
        }
        assert!(idx.producer() < cap);
        assert!(idx.consumer() < cap);
        assert!(idx.fill() <= cap);
        assert!(idx.producer() == (idx.consumer() + idx.fill()) % cap);
        let st = idx.stats();
        assert!(st.written_frames == st.read_frames + (idx.fill() as u64) + st.reclaimed_frames);
        i += 1;
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn hda_corb_rirb_and_verb_bounds() {
    let cad = kani::any::<u8>() & 0x0F;
    let nid = kani::any::<u8>();
    let verb12 = kani::any::<u16>() & 0x0FFF;
    let payload8 = kani::any::<u8>();
    let raw12 = encode_verb_12(cad, nid, verb12, payload8).unwrap();
    let dec12 = decode_verb(raw12);
    assert!(dec12.cad == cad);
    assert!(dec12.nid == nid);
    assert!(dec12.body == (((verb12 as u32) << 8) | (payload8 as u32)));

    let verb4 = kani::any::<u8>() & 0x0F;
    let payload16 = kani::any::<u16>();
    let raw4 = encode_verb_4(cad, nid, verb4, payload16).unwrap();
    let dec4 = decode_verb(raw4);
    assert!(dec4.cad == cad && dec4.nid == nid);

    let mut corb = CorbRing::new(RingSizeCode::Entries16);
    let mut rirb = RirbRing::new(RingSizeCode::Entries16);
    let mut i = 0;
    while i < 4 {
        if kani::any::<bool>() {
            let _ = corb.enqueue();
        } else {
            let rp = kani::any::<u16>() % corb.depth();
            let _ = corb.ack_rp(rp);
        }
        if kani::any::<bool>() {
            let wp = kani::any::<u16>() % rirb.depth();
            let _ = rirb.update_hw_wp(wp, kani::any::<bool>());
        } else {
            let _ = rirb.pop_slot();
        }
        assert!(corb.wp() < corb.depth());
        assert!(corb.rp() < corb.depth());
        assert!(corb.pending() < corb.depth());
        assert!(rirb.wp() < rirb.depth());
        assert!(rirb.rp() < rirb.depth());
        i += 1;
    }
}

#[kani::proof]
fn hda_bdl_and_stream_format_sound() {
    let base: u64 = kani::any();
    let e0 = BdlEntry {
        addr: kani::any(),
        len: kani::any(),
        ioc: kani::any(),
    };
    let e1 = BdlEntry {
        addr: kani::any(),
        len: kani::any(),
        ioc: kani::any(),
    };
    let cbl: u32 = kani::any();
    if let Ok((lvi, total)) = validate_bdl(base, &[e0, e1], cbl) {
        assert!((base & 0x7F) == 0);
        assert!(lvi == 1);
        assert!(total == cbl);
        assert!(e0.len > 0 && e1.len > 0);
        assert!(e0.addr.checked_add(e0.len as u64).is_some());
        assert!(e1.addr.checked_add(e1.len as u64).is_some());
    }

    let raw_fmt: u16 = kani::any();
    if let Ok(fmt) = StreamFormat::decode(raw_fmt) {
        assert!(fmt.channels >= 1 && fmt.channels <= 16);
        assert!(matches!(fmt.bits, 8 | 16 | 20 | 24 | 32));
        assert!(fmt.sample_rate_hz > 0);
    }
}

#[kani::proof]
fn uvc_payload_header_no_panic_and_bounds() {
    let pkt: [u8; 16] = kani::any();
    let len = (kani::any::<u8>() as usize) % (pkt.len() + 1);
    if let Ok((hdr, payload)) = parse_payload_header(&pkt[..len]) {
        assert!(hdr.header_len >= 2 && hdr.header_len <= 12);
        assert!(hdr.header_len <= len);
        assert!(payload.len() == len - hdr.header_len);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn loopback_slot_conservation() {
    let fmt = V4l2FormatConfig::new(V4l2PixelFormat::Yuyv, 640, 480).unwrap();
    let policy = if kani::any::<bool>() {
        OverflowPolicy::DropOldest
    } else {
        OverflowPolicy::RejectNew
    };
    let mut q: V4l2LoopbackQueue<3> = V4l2LoopbackQueue::new(fmt, policy);
    let mut last_prod: Option<usize> = None;
    let mut last_cons: Option<usize> = None;
    let steps = (kani::any::<u8>() as usize) % 4;
    let mut i = 0;
    while i < steps {
        match kani::any::<u8>() % 5 {
            0 => {
                if let Ok(s) = q.acquire_producer_slot() {
                    last_prod = Some(s);
                }
            }
            1 => {
                if let Some(s) = last_prod {
                    let bytes = kani::any::<u32>() % (fmt.size_image + 1);
                    if q.commit_producer_slot(s, bytes, i as u64, true).is_ok() {
                        last_prod = None;
                    }
                }
            }
            2 => {
                if let Ok((s, meta)) = q.dequeue_consumer_slot() {
                    assert!(meta.bytes_used <= fmt.size_image);
                    last_cons = Some(s);
                }
            }
            3 => {
                if let Some(s) = last_cons {
                    if q.release_consumer_slot(s).is_ok() {
                        last_cons = None;
                    }
                }
            }
            _ => {
                let _ = q.stream_off();
                last_prod = None;
                last_cons = None;
                assert!(q.stats().free_count == 3);
            }
        }
        let st = q.stats();
        assert!(st.free_count + st.producer_count + st.ready_count + st.consumer_count == 3);
        i += 1;
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn uvc_frame_assembler_never_panics_and_bounds() {
    let max_bytes = kani::any::<u16>() as usize;
    let mut asm = UvcFrameAssembler::new(max_bytes);
    let mut expected_done: u64 = 0;
    let mut expected_drop: u64 = 0;
    let steps = (kani::any::<u8>() as usize) % 3;
    let mut i = 0;
    while i < steps {
        let hdr = UvcPayloadHeader {
            header_len: 2,
            flags: UVC_STREAM_EOH,
            fid: kani::any::<bool>(),
            eof: kani::any::<bool>(),
            err: kani::any::<bool>(),
            sti: kani::any::<bool>(),
            pts: if kani::any::<bool>() {
                Some(kani::any::<u32>())
            } else {
                None
            },
            scr: None,
        };
        let payload_len = kani::any::<usize>();
        let ev = asm.ingest_header(&hdr, payload_len);
        match ev {
            AssemblyEvent::InProgress { bytes } => {
                assert!(bytes <= max_bytes);
            }
            AssemblyEvent::FrameComplete { bytes, .. } => {
                assert!(bytes > 0 && bytes <= max_bytes);
                expected_done += 1;
            }
            AssemblyEvent::FrameDropped { total_drops } => {
                expected_drop += 1;
                assert!(total_drops == asm.dropped_frames());
            }
        }
        assert!(asm.completed_frames() >= expected_done);
        assert!(asm.dropped_frames() >= expected_drop);
        i += 1;
    }
}

#[kani::proof]
fn uapi_alsa_hw_params_refine_bounded() {
    let mut raw = [0u8; SND_PCM_HW_PARAMS_SIZE];
    // Symbolically populate channels, rate, and period_size intervals.
    let ch_lo: u32 = kani::any();
    let ch_hi: u32 = kani::any();
    let rate_lo: u32 = kani::any();
    let rate_hi: u32 = kani::any();
    let per_lo: u32 = kani::any();
    let per_hi: u32 = kani::any();
    raw[284..288].copy_from_slice(&ch_lo.to_le_bytes());
    raw[288..292].copy_from_slice(&ch_hi.to_le_bytes());
    raw[296..300].copy_from_slice(&rate_lo.to_le_bytes());
    raw[300..304].copy_from_slice(&rate_hi.to_le_bytes());
    raw[320..324].copy_from_slice(&per_lo.to_le_bytes());
    raw[324..328].copy_from_slice(&per_hi.to_le_bytes());

    let caps = AlsaPcmCaps {
        sample_rate_hz: 48_000,
        max_channels: 8,
        pcm_format: SNDRV_PCM_FORMAT_S32_LE,
        sample_bits: 32,
        ring_capacity_frames: 4096,
    };

    if let Ok((params, wire)) = AlsaPcmHwParams::refine(&raw, caps) {
        assert!(params.channels >= 1 && params.channels <= caps.max_channels);
        assert!(params.rate_hz == caps.sample_rate_hz);
        assert!(params.period_size >= 1 && params.period_size <= caps.ring_capacity_frames / 2);
        assert!(params.buffer_size == caps.ring_capacity_frames);
        assert!(AlsaPcmHwParams::decode(&wire) == Ok(params));
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn uapi_alsa_state_machine_invariants() {
    let params = AlsaPcmHwParams {
        pcm_format: SNDRV_PCM_FORMAT_S32_LE,
        channels: 2,
        rate_hz: 48_000,
        period_size: 256,
        periods: 16,
        buffer_size: 4096,
        buffer_bytes: 32_768,
        msbits: 32,
    };
    let mut sm = AlsaPcmStateMachine::new();
    let mut i = 0;
    while i < 4 {
        match kani::any::<u8>() % 7 {
            0 => {
                let _ = sm.set_hw_params(params);
            }
            1 => {
                let _ = sm.prepare();
            }
            2 => {
                let _ = sm.start();
            }
            3 => {
                let _ = sm.pause(kani::any::<bool>());
            }
            4 => {
                let _ = sm.drop_stream();
            }
            5 => {
                let _ = sm.drain();
            }
            _ => {
                let _ = sm.hw_free();
            }
        }
        if sm.state() == AlsaPcmState::Running || sm.state() == AlsaPcmState::Paused {
            assert!(sm.hw_params().is_some());
        }
        i += 1;
    }
}

#[kani::proof]
fn uapi_v4l2_format_and_cap_codec_never_panics() {
    let mut fmt_buf = [0u8; V4L2_FORMAT_SIZE];
    let buf_type: u32 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let fourcc: u32 = match kani::any::<u8>() % 6 {
        0 => u32::from_le_bytes(*b"YUYV"),
        1 => u32::from_le_bytes(*b"NV12"),
        2 => u32::from_le_bytes(*b"MJPG"),
        3 => u32::from_le_bytes(*b"RGB3"),
        4 => u32::from_le_bytes(*b"AB24"),
        _ => kani::any(),
    };
    fmt_buf[0..4].copy_from_slice(&buf_type.to_le_bytes());
    fmt_buf[8..12].copy_from_slice(&width.to_le_bytes());
    fmt_buf[12..16].copy_from_slice(&height.to_le_bytes());
    fmt_buf[16..20].copy_from_slice(&fourcc.to_le_bytes());

    if let Ok(decoded) = V4l2Format::decode(&fmt_buf) {
        assert!(decoded.buf_type == 1 || decoded.buf_type == 2);
        assert!(validate_v4l2_format_config(decoded.config));
        let reencoded = decoded.encode();
        assert!(reencoded[0..4] == buf_type.to_le_bytes());
        assert!(reencoded[8..12] == width.to_le_bytes());
        assert!(reencoded[12..16] == height.to_le_bytes());
    }

    let mut cap_buf = [0u8; V4L2_CAPABILITY_SIZE];
    cap_buf[80..84].copy_from_slice(&kani::any::<u32>().to_le_bytes());
    cap_buf[84..88].copy_from_slice(&kani::any::<u32>().to_le_bytes());
    cap_buf[88..92].copy_from_slice(&kani::any::<u32>().to_le_bytes());
    assert!(V4l2Capability::decode(&cap_buf).is_ok());
}

#[kani::proof]
fn uapi_alsa_sw_params_and_status_roundtrip() {
    let sw = AlsaPcmSwParams {
        tstamp_mode: kani::any(),
        period_step: kani::any(),
        avail_min: kani::any(),
        start_threshold: kani::any(),
        stop_threshold: kani::any(),
        silence_threshold: kani::any(),
        silence_size: kani::any(),
        boundary: kani::any(),
    };
    let sw_wire = sw.encode();
    assert!(sw_wire.len() == SND_PCM_SW_PARAMS_SIZE);
    assert!(AlsaPcmSwParams::decode(&sw_wire) == Ok(sw));

    let state = match kani::any::<u8>() % 8 {
        0 => AlsaPcmState::Open,
        1 => AlsaPcmState::Setup,
        2 => AlsaPcmState::Prepared,
        3 => AlsaPcmState::Running,
        4 => AlsaPcmState::Xrun,
        5 => AlsaPcmState::Draining,
        6 => AlsaPcmState::Paused,
        _ => AlsaPcmState::Suspended,
    };
    let st = AlsaPcmStatus {
        state,
        appl_ptr: kani::any(),
        hw_ptr: kani::any(),
        avail: kani::any(),
        avail_max: kani::any(),
        overrange: kani::any(),
    };
    let st_wire = st.encode();
    assert!(st_wire.len() == SND_PCM_STATUS_SIZE);
    assert!(AlsaPcmStatus::decode(&st_wire) == Ok(st));
}

#[kani::proof]
fn uapi_v4l2_reqbufs_and_buffer_codec_roundtrip() {
    let rb = V4l2RequestBuffers {
        count: kani::any(),
        buf_type: kani::any(),
        memory: V4L2_MEMORY_MMAP,
        capabilities: kani::any(),
        flags: kani::any(),
    };
    let rb_wire = rb.encode();
    assert!(rb_wire.len() == V4L2_REQUESTBUFFERS_SIZE);
    assert!(V4l2RequestBuffers::decode(&rb_wire) == Ok(rb));

    let buf = V4l2Buffer {
        index: kani::any(),
        buf_type: kani::any(),
        bytes_used: kani::any(),
        flags: kani::any(),
        field: kani::any(),
        timestamp_sec: kani::any(),
        timestamp_usec: kani::any(),
        sequence: kani::any(),
        memory: V4L2_MEMORY_MMAP,
        offset_or_userptr: kani::any(),
        length: kani::any(),
    };
    let buf_wire = buf.encode();
    assert!(buf_wire.len() == V4L2_BUFFER_SIZE);
    assert!(V4l2Buffer::decode(&buf_wire) == Ok(buf));
}

#[kani::proof]
#[kani::unwind(5)]
fn uapi_v4l2_buffer_ring_conservation() {
    let max_bytes: u32 = 4096;
    let mut ring: V4l2BufferRing<4> = V4l2BufferRing::new(max_bytes);
    let req: u32 = kani::any();
    let granted = ring.reqbufs(req, V4L2_MEMORY_MMAP).unwrap();
    assert!(granted as usize == ring.requested_count());
    assert!(granted <= 4);

    let mut i = 0;
    while i < 4 {
        match kani::any::<u8>() % 3 {
            0 => {
                let b = V4l2Buffer {
                    index: kani::any::<u32>() % 6,
                    buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
                    bytes_used: kani::any(),
                    flags: kani::any(),
                    field: V4L2_FIELD_NONE,
                    timestamp_sec: kani::any(),
                    timestamp_usec: kani::any(),
                    sequence: 0,
                    memory: V4L2_MEMORY_MMAP,
                    offset_or_userptr: 0,
                    length: max_bytes,
                };
                if let Ok(q) = ring.qbuf(&b) {
                    assert!(q.bytes_used <= max_bytes);
                    assert!((q.index as usize) < ring.requested_count());
                }
            }
            1 => {
                if let Ok(dq) = ring.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE) {
                    assert!(dq.bytes_used <= max_bytes);
                    assert!((dq.index as usize) < ring.requested_count());
                }
            }
            _ => {
                let _ = ring.stream_off();
                assert!(ring.queued_count() == 0);
            }
        }
        assert!(ring.queued_count() <= ring.requested_count());
        i += 1;
    }
}

#[kani::proof]
fn uac2_iso_scheduler_bounded_and_clamped() {
    let nominal = u32::from(kani::any::<u16>()) + (4u32 << 16);
    let drift = u32::from(kani::any::<u16>() & 0x0fff);
    let mut sched = crate::uac::Uac2IsoScheduler::from_nominal(nominal, drift);
    let raw: u32 = kani::any();
    let in_bounds = sched.apply_feedback(raw);
    let cur = sched.current_q16_16();
    assert!(cur >= sched.min_q16_16());
    assert!(cur <= sched.max_q16_16());
    assert_eq!(
        in_bounds,
        raw >= sched.min_q16_16() && raw <= sched.max_q16_16()
    );
    let frames = sched.next_packet_frames();
    assert!(frames >= (cur >> 16));
    assert!(frames <= (cur >> 16) + 1);
}

#[kani::proof]
fn uapi_v4l2_fmtdesc_roundtrip() {
    let fmt = match kani::any::<u8>() % 5 {
        0 => V4l2PixelFormat::Mjpeg,
        1 => V4l2PixelFormat::Yuyv,
        2 => V4l2PixelFormat::Nv12,
        3 => V4l2PixelFormat::Rgb24,
        _ => V4l2PixelFormat::Rgba32,
    };
    let desc =
        crate::uapi::V4l2FmtDesc::for_pixel_format(kani::any(), V4L2_BUF_TYPE_VIDEO_CAPTURE, fmt);
    let wire = desc.encode();
    assert!(wire.len() == crate::uapi::V4L2_FMTDESC_SIZE);
    assert!(crate::uapi::V4l2FmtDesc::decode(&wire) == Ok(desc));
}
