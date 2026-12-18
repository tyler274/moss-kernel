//! Host fake GSP that answers the command queue with scripted replies,
//! statuses and interleaved events.

extern crate std;

use std::{collections::BTreeMap, vec, vec::Vec};

use super::*;
use crate::gsp_msgq::{
    GSP_MSG_ELEMENT_MAX, GSP_MSG_ENTRY_SIZE, NV_STATUS_OK, NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
    NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER, NV_VGPU_MSG_EVENT_OS_ERROR_LOG,
    NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT, recv_rpc, send_with_status,
};

const QSIZE: usize = 16 * GSP_MSG_ENTRY_SIZE;
const NV_ERR_GENERIC: u32 = 0xffff;
const NV_ERR_INSUFFICIENT_RESOURCES: u32 = 0x1a;

/// Element a fake GSP writes to the status queue.
#[derive(Clone, Debug)]
struct Msg {
    function: u32,
    status: u32,
    payload: Vec<u8>,
}

fn event(function: u32, status: u32) -> Msg {
    Msg {
        function,
        status,
        payload: b"evt".to_vec(),
    }
}

/// How the fake answers the `n`th command it reads.
#[derive(Clone, Debug, Default)]
struct Plan {
    /// Events written before the reply.
    events: Vec<Msg>,
    /// `rpc_result` of the reply.
    status: u32,
    /// RM `status` echoed inside a `GSP_RM_ALLOC` reply.
    alloc_status: u32,
    /// Never reply (the CPU then times out).
    silent: bool,
}

#[derive(Default)]
struct FakeGsp {
    booted: bool,
    rx: Option<MsgqCursor>,
    tx: Option<MsgqCursor>,
    /// Events written between booting and `GSP_INIT_DONE`.
    boot_events: Vec<Msg>,
    /// `rpc_result` on `GSP_INIT_DONE`.
    init_status: u32,
    plans: BTreeMap<usize, Plan>,
    /// Every command read, in order.
    seen: Vec<(u32, Vec<u8>)>,
}

fn static_info_blob() -> Vec<u8> {
    let mut b = vec![0u8; STATIC_INFO_SIZE];
    let w32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    w32(&mut b, 2152, 0xc1e0_0004);
    w32(&mut b, 2156, 0xde1e_0004);
    w32(&mut b, 2160, 0x5d1e_0004);
    w64(&mut b, 2088, 0x7_ffe0_0000);
    w64(&mut b, 2096, 0x7_fff0_0000);
    w64(&mut b, 1752, 24 << 30);
    w32(&mut b, 840, 2);
    // GPC 0 and 2 present with 3 and 2 TPCs; GPC 1's mask must be ignored.
    w32(&mut b, 292, 0b101);
    w32(&mut b, 296 + 4, 0b111);
    w32(&mut b, 296 + 8 + 4, 0xff);
    w32(&mut b, 296 + 16 + 4, 0b11);
    b
}

impl FakeGsp {
    fn post(&mut self, cmdq: &QueueView<'_>, statq: &mut QueueView<'_>, m: &Msg) {
        let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
        send_with_status(
            statq,
            self.tx.as_mut().unwrap(),
            Some(cmdq),
            &mut scratch,
            m.function,
            m.status,
            &m.payload,
        )
        .unwrap();
    }

    fn reply_for(&self, function: u32, cmd: &[u8], plan: &Plan) -> Vec<u8> {
        match function {
            NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO => static_info_blob(),
            NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC => {
                let mut echo = cmd.to_vec();
                echo[16..20].copy_from_slice(&plan.alloc_status.to_le_bytes());
                echo
            }
            _ => Vec::new(),
        }
    }

    /// One wait slot: boot on first use, then answer every queued command.
    /// Returns whether anything was written.
    fn step(&mut self, cmd: &mut [u8], stat: &mut [u8]) -> bool {
        let mut produced = false;
        if !self.booted {
            self.booted = true;
            let statq = QueueView::init_tx(stat).unwrap();
            self.tx = Some(statq.cursor().unwrap());
            self.rx = Some(QueueView::attach(cmd).unwrap().cursor().unwrap());
            produced = true;
        }
        let cmdq = QueueView::attach(cmd).unwrap();
        let mut statq = QueueView::attach(stat).unwrap();
        let mut out = vec![0; GSP_MSG_ELEMENT_MAX];
        loop {
            let mut rx = self.rx.unwrap();
            let wp = cmdq.write_ptr().unwrap();
            let Some(m) = recv_rpc(&cmdq, &mut rx, wp, &mut out).unwrap() else {
                break;
            };
            let (function, payload) = (m.function, m.payload.to_vec());
            self.rx = Some(rx);
            statq.set_rx_read_ptr(rx.read_ptr()).unwrap();
            let plan = self.plans.remove(&self.seen.len()).unwrap_or_default();
            self.seen.push((function, payload.clone()));
            for e in &plan.events {
                self.post(&cmdq, &mut statq, e);
            }
            if !plan.silent {
                let reply = Msg {
                    function,
                    status: plan.status,
                    payload: self.reply_for(function, &payload, &plan),
                };
                self.post(&cmdq, &mut statq, &reply);
            }
            produced = true;
        }
        if produced && self.seen.len() >= 2 && !self.boot_events.is_empty() {
            for e in core::mem::take(&mut self.boot_events) {
                self.post(&cmdq, &mut statq, &e);
            }
        }
        if produced && self.init_status != u32::MAX {
            let done = Msg {
                function: NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
                status: self.init_status,
                payload: Vec::new(),
            };
            self.post(&cmdq, &mut statq, &done);
            self.init_status = u32::MAX;
        }
        produced
    }
}

struct Run {
    pre_boot: Result<(), LifecycleError>,
    init: Result<(), HandshakeFailure>,
    post: Result<GspRmObjects, LifecycleError>,
    events: Vec<u32>,
    fake: FakeGsp,
}

fn sys() -> SystemInfo {
    SystemInfo {
        bar0_phys: 0xfb00_0000,
        fb_phys: 0x60_0000_0000,
        inst_phys: 0x70_0000_0000,
        pci_dev_id: 0x0100,
        max_user_va: 0x7fff_ffff_f000,
    }
}

/// Runs the whole lifecycle against `fake`, stopping at the first failure.
fn run(mut fake: FakeGsp) -> Run {
    let mut cmd = vec![0u8; QSIZE];
    let mut stat = vec![0u8; QSIZE];
    let tx = QueueView::init_tx(&mut cmd).unwrap().cursor().unwrap();
    let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
    let mut reply = vec![0; GSP_MSG_ELEMENT_MAX];
    let mut events = Vec::new();
    let mut hs = BootHandshake::new();
    let (pre_boot, init, post) = {
        let mut t = MsgqTransport {
            cmd: &mut cmd,
            stat: &mut stat,
            tx,
            rx: tx,
            scratch: &mut scratch,
            reply: &mut reply,
            max_messages: 16,
            wait: |c: &mut [u8], s: &mut [u8]| fake.step(c, s),
            on_event: |m: InboundRpc<'_>| {
                events.push(m.function);
                Ok(())
            },
        };
        let pre_boot = queue_pre_boot_rpcs(&mut t, &mut hs, &sys(), &R535_REGISTRY);
        let mut init = Err(HandshakeFailure::Timeout);
        let mut post = Err(LifecycleError::Phase(hs.phase()));
        if pre_boot.is_ok() {
            hs.booter_started().unwrap();
            init = t.wait_init_done(&mut hs);
            if init.is_ok() {
                post = post_init(&mut t, &hs);
            }
        }
        (pre_boot, init, post)
    };
    Run {
        pre_boot,
        init,
        post,
        events,
        fake,
    }
}

fn functions(fake: &FakeGsp) -> Vec<u32> {
    fake.seen.iter().map(|(f, _)| *f).collect()
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn rd64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[test]
fn happy_path_matches_nouveau_order_and_payloads() {
    let mut fake = FakeGsp {
        boot_events: vec![
            event(NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER, NV_STATUS_OK),
            event(NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT, NV_STATUS_OK),
        ],
        ..FakeGsp::default()
    };
    // A log record lands between GET_GSP_STATIC_INFO and its reply.
    fake.plans.insert(
        2,
        Plan {
            events: vec![event(NV_VGPU_MSG_EVENT_OS_ERROR_LOG, NV_STATUS_OK)],
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(r.pre_boot, Ok(()));
    assert_eq!(r.init, Ok(()));
    let objs = r.post.unwrap();
    assert_eq!(
        functions(&r.fake),
        [
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
            NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO,
            NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
        ]
    );
    assert_eq!(
        r.events,
        [
            NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER,
            NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT,
            NV_VGPU_MSG_EVENT_OS_ERROR_LOG,
        ]
    );
    assert_eq!(
        objs,
        GspRmObjects {
            static_info: GspStaticInfo {
                internal_client: 0xc1e0_0004,
                internal_device: 0xde1e_0004,
                internal_subdevice: 0x5d1e_0004,
                bar1_pde_base: 0x7_ffe0_0000,
                bar2_pde_base: 0x7_fff0_0000,
                fb_length: 24 << 30,
                fb_regions: 2,
                gpcs: 2,
                tpcs: 5,
            },
            client: ROOT_CLIENT_HANDLE,
            device: DEVICE_HANDLE,
            subdevice: SUBDEVICE_HANDLE,
        }
    );

    // GSP_SET_SYSTEM_INFO.
    let si = &r.fake.seen[0].1;
    assert_eq!(si.len(), 664);
    assert_eq!(rd64(si, 0), 0xfb00_0000);
    assert_eq!(rd64(si, 8), 0x60_0000_0000);
    assert_eq!(rd64(si, 16), 0x70_0000_0000);
    assert_eq!(rd64(si, 24), 0x0100);
    assert_eq!(rd64(si, 56), 0x7fff_ffff_f000);
    assert_eq!(rd32(si, 64), 0x08_8000);
    assert_eq!(rd32(si, 68), 0x1000);
    assert_eq!(si[120], 0, "acpiMethodData.bValid");

    // SET_REGISTRY: header, two 16-byte entries, then the names.
    let reg = &r.fake.seen[1].1;
    let names = b"RMSecBusResetEnable\0RMForcePcieConfigSave\0";
    assert_eq!(reg.len(), 8 + 32 + names.len());
    assert_eq!(rd32(reg, 0) as usize, reg.len());
    assert_eq!(rd32(reg, 4), 2);
    assert_eq!(&reg[40..], names);
    for (i, name_off) in [(0, 40), (1, 60)] {
        let e = 8 + i * 16;
        assert_eq!(rd32(reg, e), name_off);
        assert_eq!(reg[e + 4], REGISTRY_TYPE_DWORD);
        assert_eq!(rd32(reg, e + 8), 1);
        assert_eq!(rd32(reg, e + 12), 4);
    }

    // GSP_RM_ALLOC: client, then device under it, then subdevice.
    let root = &r.fake.seen[3].1;
    assert_eq!(root.len(), 32 + 108);
    assert_eq!(
        [rd32(root, 0), rd32(root, 4), rd32(root, 8), rd32(root, 12)],
        [ROOT_CLIENT_HANDLE, 0, ROOT_CLIENT_HANDLE, NV01_ROOT]
    );
    assert_eq!(rd32(root, 20), 108);
    assert_eq!(rd32(root, 32), ROOT_CLIENT_HANDLE);
    assert_eq!(rd32(root, 36), u32::MAX, "processID");
    let dev = &r.fake.seen[4].1;
    assert_eq!(dev.len(), 32 + 56);
    assert_eq!(
        [rd32(dev, 0), rd32(dev, 4), rd32(dev, 8), rd32(dev, 12)],
        [
            ROOT_CLIENT_HANDLE,
            ROOT_CLIENT_HANDLE,
            DEVICE_HANDLE,
            NV01_DEVICE_0
        ]
    );
    assert_eq!(rd32(dev, 32 + 4), ROOT_CLIENT_HANDLE, "hClientShare");
    let sub = &r.fake.seen[5].1;
    assert_eq!(sub.len(), 32 + 4);
    assert_eq!(
        [rd32(sub, 4), rd32(sub, 8), rd32(sub, 12), rd32(sub, 32)],
        [DEVICE_HANDLE, SUBDEVICE_HANDLE, NV20_SUBDEVICE_0, 0]
    );
}

#[test]
fn pre_boot_reply_status_fails_the_handshake() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        0,
        Plan {
            status: NV_ERR_GENERIC,
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(r.pre_boot, Ok(()));
    assert_eq!(
        r.init,
        Err(HandshakeFailure::RpcStatus {
            function: NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            status: NV_ERR_GENERIC,
        })
    );
    assert!(r.post.is_err());
}

#[test]
fn init_done_status_fails_the_handshake() {
    let r = run(FakeGsp {
        init_status: NV_ERR_GENERIC,
        ..FakeGsp::default()
    });
    assert_eq!(
        r.init,
        Err(HandshakeFailure::RpcStatus {
            function: NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
            status: NV_ERR_GENERIC,
        })
    );
    assert!(r.post.is_err());
    assert_eq!(
        functions(&r.fake).len(),
        2,
        "no command after a failed boot"
    );
}

#[test]
fn static_info_status_stops_before_any_alloc() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        2,
        Plan {
            status: NV_ERR_INSUFFICIENT_RESOURCES,
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(
        r.post,
        Err(LifecycleError::Rpc(RpcError::Status {
            function: NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO,
            status: NV_ERR_INSUFFICIENT_RESOURCES,
        }))
    );
    assert_eq!(functions(&r.fake).len(), 3);
}

#[test]
fn failing_event_between_command_and_reply_fails_the_call() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        3,
        Plan {
            events: vec![event(NV_VGPU_MSG_EVENT_OS_ERROR_LOG, NV_ERR_GENERIC)],
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(
        r.post,
        Err(LifecycleError::Rpc(RpcError::Status {
            function: NV_VGPU_MSG_EVENT_OS_ERROR_LOG,
            status: NV_ERR_GENERIC,
        }))
    );
}

#[test]
fn device_alloc_status_frees_the_client() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        4,
        Plan {
            alloc_status: NV_ERR_INSUFFICIENT_RESOURCES,
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(
        r.post,
        Err(LifecycleError::AllocStatus {
            class: NV01_DEVICE_0,
            status: NV_ERR_INSUFFICIENT_RESOURCES,
        })
    );
    let (f, free) = &r.fake.seen[5];
    assert_eq!(*f, NV_VGPU_MSG_FUNCTION_FREE);
    assert_eq!(
        [rd32(free, 0), rd32(free, 4), rd32(free, 8)],
        [ROOT_CLIENT_HANDLE, 0, ROOT_CLIENT_HANDLE]
    );
    assert_eq!(r.fake.seen.len(), 6);
}

#[test]
fn subdevice_rpc_status_frees_device_then_client() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        5,
        Plan {
            status: NV_ERR_GENERIC,
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert_eq!(
        r.post,
        Err(LifecycleError::Rpc(RpcError::Status {
            function: NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            status: NV_ERR_GENERIC,
        }))
    );
    let frees: Vec<u32> = r.fake.seen[6..]
        .iter()
        .map(|(f, p)| {
            assert_eq!(*f, NV_VGPU_MSG_FUNCTION_FREE);
            rd32(p, 8)
        })
        .collect();
    assert_eq!(frees, [DEVICE_HANDLE, ROOT_CLIENT_HANDLE]);
}

#[test]
fn silent_gsp_times_out() {
    let mut fake = FakeGsp::default();
    fake.plans.insert(
        2,
        Plan {
            silent: true,
            ..Plan::default()
        },
    );
    let r = run(fake);
    assert!(matches!(
        r.post,
        Err(LifecycleError::Rpc(RpcError::Timeout {
            function: NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO,
            ..
        }))
    ));
}

#[test]
fn mismatched_alloc_echo_is_rejected() {
    let cmd = RmAlloc {
        h_client: ROOT_CLIENT_HANDLE,
        h_parent: 0,
        h_object: ROOT_CLIENT_HANDLE,
        params: AllocParams::Root {
            h_client: ROOT_CLIENT_HANDLE,
        },
    };
    let mut buf = [0u8; RM_ALLOC_MAX];
    let len = cmd.encode(&mut buf);
    assert_eq!(cmd.check_reply(&buf[..len]), Ok(()));
    assert!(matches!(
        cmd.check_reply(&buf[..31]),
        Err(LifecycleError::ShortReply { len: 31, .. })
    ));
    let mut other = buf;
    other[8] ^= 1;
    assert!(matches!(
        cmd.check_reply(&other[..len]),
        Err(LifecycleError::ReplyMismatch { .. })
    ));
}

#[test]
fn static_info_parse_bounds() {
    assert!(matches!(
        GspStaticInfo::parse(&[0; STATIC_INFO_SIZE - 1]),
        Err(LifecycleError::ShortReply { .. })
    ));
    let mut blob = static_info_blob();
    blob[840..844].copy_from_slice(&17u32.to_le_bytes());
    assert!(matches!(
        GspStaticInfo::parse(&blob),
        Err(LifecycleError::ReplyMismatch { .. })
    ));
}

#[test]
fn registry_rejects_bad_names_and_overflow() {
    let mut out = [0u8; REGISTRY_MAX];
    for bad in ["", "a\0b"] {
        assert_eq!(
            encode_registry(
                &[RegistryDword {
                    name: bad,
                    value: 0
                }],
                &mut out
            ),
            Err(LifecycleError::Registry)
        );
    }
    assert_eq!(
        encode_registry(&R535_REGISTRY, &mut out[..40]),
        Err(LifecycleError::Registry)
    );
    assert_eq!(encode_registry(&[], &mut out), Ok(8));
}

#[test]
fn steps_refuse_the_wrong_phase() {
    let mut fake = FakeGsp::default();
    let mut cmd = vec![0u8; QSIZE];
    let mut stat = vec![0u8; QSIZE];
    let tx = QueueView::init_tx(&mut cmd).unwrap().cursor().unwrap();
    let mut scratch = vec![0; GSP_MSG_ELEMENT_MAX];
    let mut reply = vec![0; GSP_MSG_ELEMENT_MAX];
    let mut t = MsgqTransport {
        cmd: &mut cmd,
        stat: &mut stat,
        tx,
        rx: tx,
        scratch: &mut scratch,
        reply: &mut reply,
        max_messages: 4,
        wait: |c: &mut [u8], s: &mut [u8]| fake.step(c, s),
        on_event: |_: InboundRpc<'_>| Ok(()),
    };
    let mut hs = BootHandshake::new();
    assert_eq!(
        post_init(&mut t, &hs),
        Err(LifecycleError::Phase(BootPhase::QueuesReady))
    );
    queue_pre_boot_rpcs(&mut t, &mut hs, &sys(), &R535_REGISTRY).unwrap();
    assert_eq!(
        queue_pre_boot_rpcs(&mut t, &mut hs, &sys(), &R535_REGISTRY),
        Err(LifecycleError::Phase(BootPhase::PreBootRpcsQueued))
    );
}
