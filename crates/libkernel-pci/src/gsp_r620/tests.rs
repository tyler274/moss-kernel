//! A host-side fake GSP-RM replaying 620.85.02 exchanges.

use std::{collections::VecDeque, vec, vec::Vec};

use super::{
    lifecycle::{self, AllocParams, RmAlloc, StaticInfo, SystemInfo, sc, si},
    nvkv::{NvkvReader, NvkvValue, NvkvWriter},
    *,
};

/// Pointer registers shared by both sides.
#[derive(Default)]
struct Regs {
    cmd_head: u32,
    cmd_tail: u32,
    msg_head: u32,
    msg_tail: u32,
    /// Every `NV_PGSP_QUEUE_HEAD(0)` write, in order.
    head_writes: Vec<u32>,
}

impl QueueRegs for Regs {
    fn write_cmd_head(&mut self, ptr: u32) {
        self.cmd_head = ptr;
        self.head_writes.push(ptr);
    }
    fn read_cmd_tail(&mut self) -> u32 {
        self.cmd_tail
    }
    fn read_msg_head(&mut self) -> u32 {
        self.msg_head
    }
    fn write_msg_tail(&mut self, ptr: u32) {
        self.msg_tail = ptr;
    }
}

/// What the fake sends back for one command.
enum Reply {
    /// GMCAPI response: status and payload.
    Gmcapi(u32, Vec<u8>),
    /// RPC reply: `rpc_result`, and the `status` field written into an
    /// echoed `GSP_RM_ALLOC`.
    Rpc { result: u32, alloc_status: u32 },
    /// An RPC reply with a different sequence (stale), then the real one.
    WrongSeqThen(Box<Reply>),
}

/// A recorded command.
#[derive(Debug, Clone)]
enum Seen {
    Gmcapi {
        command: u32,
        sequence: u64,
        max: u32,
        payload: Vec<u8>,
    },
    Rpc {
        function: u32,
        sequence: u32,
        payload: Vec<u8>,
    },
}

struct FakeGsp {
    rx: Option<Ring>,
    tx: Option<Ring>,
    stat_size: usize,
    rx_read: u32,
    tx_write: u32,
    /// Events to queue before the reply to the n-th command.
    events_before: Vec<(usize, u32)>,
    replies: VecDeque<Reply>,
    seen: Vec<Seen>,
    events: Vec<u32>,
    /// Remaining `wait` calls before the host deadline passes.
    patience: u32,
}

const EVENT_FN: u32 = 0x1001; // NV_VGPU_MSG_EVENT_*: any non-command function.

impl FakeGsp {
    fn new(stat_size: usize, replies: Vec<Reply>) -> Self {
        Self {
            rx: None,
            tx: None,
            stat_size,
            rx_read: 0,
            tx_write: 0,
            events_before: Vec::new(),
            replies: replies.into(),
            seen: Vec::new(),
            events: Vec::new(),
            patience: 64,
        }
    }

    fn push(&mut self, stat: &mut [u8], regs: &mut Regs, kind: u8, parts: &[&[u8]]) {
        let tx = self.tx.expect("status queue laid out");
        let n = tx.write_element(stat, self.tx_write, kind, parts).unwrap();
        self.tx_write = self.tx_write.wrapping_add(n);
        regs.msg_head = self.tx_write;
    }

    fn rpc(
        &mut self,
        stat: &mut [u8],
        regs: &mut Regs,
        function: u32,
        seq: u32,
        result: u32,
        payload: &[u8],
    ) {
        let mut h = rpc_header(function, seq, payload.len());
        h[16..20].copy_from_slice(&result.to_le_bytes());
        self.push(stat, regs, NVDM_TYPE_RM_RPC, &[&h, payload]);
    }

    fn answer(&mut self, stat: &mut [u8], regs: &mut Regs, cmd: &Seen, reply: Reply) {
        match (cmd, reply) {
            (
                Seen::Gmcapi {
                    command, sequence, ..
                },
                Reply::Gmcapi(status, data),
            ) => {
                let h = gmcapi_header(
                    command | GMCAPI_FLAG_RESPONSE,
                    *sequence,
                    data.len(),
                    status,
                );
                self.push(stat, regs, NVDM_TYPE_GMCAPI, &[&h, &data]);
            }
            (
                Seen::Rpc {
                    function,
                    sequence,
                    payload,
                },
                Reply::Rpc {
                    result,
                    alloc_status,
                },
            ) => {
                let mut echo = payload.clone();
                if *function == lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC {
                    echo[16..20].copy_from_slice(&alloc_status.to_le_bytes());
                }
                self.rpc(stat, regs, *function, *sequence, result, &echo);
            }
            (
                Seen::Rpc {
                    function, sequence, ..
                },
                Reply::WrongSeqThen(next),
            ) => {
                self.rpc(stat, regs, *function, sequence.wrapping_sub(1), NV_OK, &[]);
                self.answer(stat, regs, cmd, *next);
            }
            _ => panic!("reply kind does not match command"),
        }
    }
}

impl Host<Regs> for FakeGsp {
    fn wait(&mut self, cmd: &mut [u8], stat: &mut [u8], regs: &mut Regs) -> bool {
        if self.patience == 0 {
            return false;
        }
        self.patience -= 1;
        // GSP lays out its queue (msgqTxCreate) and links ours.
        if self.tx.is_none() {
            stat.fill(0);
            assert_eq!(stat.len(), self.stat_size);
            self.tx = Some(Ring::init_tx(stat).unwrap());
            self.rx = Some(Ring::link_rx(cmd).unwrap());
        }
        let rx = self.rx.unwrap();
        while self.rx_read != regs.cmd_head {
            let mut hdr = [0u8; ELEMENT_HDR_SIZE];
            rx.read(cmd, self.rx_read, 0, &mut hdr);
            let len = get32(&hdr, 4) as usize;
            let mut elem = vec![0u8; len];
            rx.read(cmd, self.rx_read, 0, &mut elem);
            let msg = Inbound::parse(&elem).expect("well-formed command");
            let (kind, raw) = decode_element(&elem).unwrap();
            let seen = match msg {
                Inbound::Gmcapi(g) => {
                    assert_eq!(kind, NVDM_TYPE_GMCAPI);
                    Seen::Gmcapi {
                        command: g.command,
                        sequence: g.sequence,
                        max: g.status,
                        payload: g.payload.to_vec(),
                    }
                }
                Inbound::Rpc(r) => {
                    assert_eq!(get32(raw, 0), RPC_HEADER_VERSION);
                    assert_eq!(r.result, RPC_RESULT_PENDING);
                    Seen::Rpc {
                        function: r.function,
                        sequence: r.sequence,
                        payload: r.payload.to_vec(),
                    }
                }
            };
            self.rx_read = self.rx_read.wrapping_add(len.div_ceil(ENTRY_SIZE) as u32);
            regs.cmd_tail = self.rx_read;
            let n = self.seen.len();
            self.seen.push(seen.clone());
            for &(at, f) in &self.events_before.clone() {
                if at == n {
                    self.rpc(stat, regs, f, 0, NV_OK, &[0xab; 8]);
                }
            }
            if let Some(r) = self.replies.pop_front() {
                self.answer(stat, regs, &seen, r);
            }
        }
        true
    }

    fn event(&mut self, msg: &Inbound<'_>) -> Result<(), CallError> {
        match msg {
            Inbound::Rpc(r) => self.events.push(r.function),
            Inbound::Gmcapi(g) => self.events.push(g.command),
        }
        Ok(())
    }
}

const QUEUE: usize = ENTRY_OFF + 64 * ENTRY_SIZE;

struct Bufs {
    cmd: Vec<u8>,
    stat: Vec<u8>,
    rx: Vec<u8>,
}

fn bufs() -> Bufs {
    Bufs {
        cmd: vec![0; QUEUE],
        stat: vec![0; QUEUE],
        rx: vec![0; ELEMENT_MAX],
    }
}

fn sys() -> SystemInfo {
    SystemInfo {
        vendor_id: 0x10de,
        device_id: 0x2684,
        subsystem_vendor_id: 0x10de,
        subsystem_id: 0x165b,
        revision_id: 0xa1,
        domain: 0,
        bus: 0x01,
        device: 0x00,
        bar0_phys: 0xf000_0000,
        fb_phys: 0x60_0000_0000,
        inst_phys: 0x70_0000_0000,
        max_user_va: 0x7fff_ffff_f000,
        host_arch: si::HOST_ARCH_X86_64,
        pci_config_mirror_base: 0x88000,
        pci_config_mirror_size: 0x1000,
    }
}

fn static_config(name: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    let mut w = NvkvWriter::new(&mut buf);
    w.string8(0, sc::GPU_NAME_STRING, name).unwrap();
    w.seq32(
        0,
        sc::INTERNAL_CLIENT_HANDLE,
        &[0xc1e0_0001, 0xde1e_0002, 0x5d1e_0003],
    )
    .unwrap();
    w.imm32(0, sc::FB_REGION_COUNT, 2).unwrap();
    w.seq64(0, sc::FB_REGION_BASE, &[0, 0x5_ffff_ffff]).unwrap();
    w.seq64(1, sc::FB_REGION_BASE, &[0x6_0000_0000, 0x6_0fff_ffff])
        .unwrap();
    w.seq64(0, sc::FB_LENGTH, &[0x6_0000_0000]).unwrap();
    w.seq64(0, sc::BAR1_PDE_BASE, &[0x1000, 0x2000]).unwrap();
    // A key this driver does not keep: skipped, as upstream does.
    w.imm32(0, 0x0FFF, 7).unwrap();
    let n = w.len_bytes();
    buf.truncate(n);
    buf
}

fn ok_rpc() -> Reply {
    Reply::Rpc {
        result: NV_OK,
        alloc_status: NV_OK,
    }
}

#[test]
fn system_info_matches_upstream_encoding() {
    let mut out = [0u8; 2048];
    let len = sys().encode(&lifecycle::REGISTRY, &mut out).unwrap();
    let entries: Vec<_> = NvkvReader::new(&out[..len]).map(Result::unwrap).collect();
    let find = |key: u16| {
        entries
            .iter()
            .find(|e| e.key == u32::from(key))
            .unwrap()
            .value
    };
    assert_eq!(find(si::PCI_DEVICE_ID), NvkvValue::U32(0x2684_10de));
    assert_eq!(find(si::PCI_SUB_DEVICE_ID), NvkvValue::U32(0x165b_10de));
    assert_eq!(find(si::PCI_REVISION_ID), NvkvValue::U32(0xa1));
    assert_eq!(find(si::GPU_PHYS_ADDR), NvkvValue::U64(0xf000_0000));
    assert_eq!(find(si::GPU_PHYS_ADDR + 1), NvkvValue::U64(0x60_0000_0000));
    assert_eq!(find(si::NV_DOMAIN_BUS_DEVICE_FUNC), NvkvValue::U64(0x0100));
    assert_eq!(find(si::HOST_ARCH), NvkvValue::U32(si::HOST_ARCH_X86_64));
    assert_eq!(
        find(si::HOST_OS_TYPE),
        NvkvValue::U32(si::HOST_OS_TYPE_UNIX)
    );
    assert_eq!(find(si::HOST_PAGE_SIZE), NvkvValue::U32(4096));
    assert_eq!(find(si::MAX_USER_VA), NvkvValue::U64(0x7fff_ffff_f000));
    assert_eq!(find(si::KERNEL_DRIVER_NAME), NvkvValue::Bytes(b"NVRM\0"));
    assert_eq!(
        find(si::KERNEL_DRIVER_VERSION_STRING),
        NvkvValue::Bytes(b"620.85.02\0")
    );
    assert_eq!(
        find(si::KERNEL_DRIVER_CHANGELIST),
        NvkvValue::U32(39_540_525)
    );
    assert_eq!(find(si::UNSTABLE_INTERFACE_SUPPORT), NvkvValue::U32(3));
    // Registry keys come as name/value pairs, in table order.
    let reg: Vec<_> = entries
        .iter()
        .filter(|e| e.key == u32::from(si::REGKEY_NAME) || e.key == u32::from(si::REGKEY_VALUE_U32))
        .map(|e| e.value)
        .collect();
    assert_eq!(
        reg,
        [
            NvkvValue::Bytes(b"RMSecBusResetEnable\0"),
            NvkvValue::U32(1),
            NvkvValue::Bytes(b"RMForcePcieConfigSave\0"),
            NvkvValue::U32(1),
        ]
    );
    // The first word is SEQ32 of three values at PCI_DEVICE_ID.
    assert_eq!(
        u64::from_le_bytes(out[..8].try_into().unwrap()),
        nvkv::instruction(nvkv::OP_SEQ32, 0, si::PCI_DEVICE_ID, 3)
    );
}

#[test]
fn system_info_rejects_bad_registry_name() {
    let mut out = [0u8; 2048];
    let long: &'static str = Box::leak("k".repeat(256).into_boxed_str());
    let reg = [lifecycle::RegistryDword {
        name: long,
        value: 0,
    }];
    assert!(sys().encode(&reg, &mut out).is_err());
    let mut small = [0u8; 64];
    assert_eq!(
        sys().encode(&[], &mut small),
        Err(CallError::Nvkv(nvkv::NvkvError::NoSpace))
    );
}

#[test]
fn static_info_decodes_and_validates() {
    let s = StaticInfo::decode(&static_config("NVIDIA GeForce RTX 4090")).unwrap();
    assert_eq!(s.gpu_name(), Some("NVIDIA GeForce RTX 4090"));
    assert_eq!(
        (s.internal_client, s.internal_device, s.internal_subdevice),
        (0xc1e0_0001, 0xde1e_0002, 0x5d1e_0003)
    );
    assert_eq!(s.fb_regions, 2);
    assert_eq!(s.fb_region_base[..2], [0, 0x6_0000_0000]);
    assert_eq!(s.fb_region_limit[..2], [0x5_ffff_ffff, 0x6_0fff_ffff]);
    assert_eq!(s.fb_length, 0x6_0000_0000);
    assert_eq!((s.bar1_pde_base, s.bar2_pde_base), (0x1000, 0x2000));

    // A long name is truncated and terminated.
    let long = "x".repeat(100);
    let s = StaticInfo::decode(&static_config(&long)).unwrap();
    assert_eq!(s.gpu_name().unwrap().len(), 63);

    // Missing handle.
    let mut buf = [0u8; 64];
    let mut w = NvkvWriter::new(&mut buf);
    w.imm32(0, sc::INTERNAL_CLIENT_HANDLE, 1).unwrap();
    w.imm32(0, sc::INTERNAL_DEVICE_HANDLE, 2).unwrap();
    let n = w.len_bytes();
    assert_eq!(
        StaticInfo::decode(&buf[..n]),
        Err(CallError::MissingKey(sc::INTERNAL_SUBDEVICE_HANDLE))
    );

    // Wrong width, out-of-range index and over-large count are refused.
    let cases: [&dyn Fn(&mut NvkvWriter<'_>); 4] = [
        &|w| w.seq64(0, sc::INTERNAL_CLIENT_HANDLE, &[1]).unwrap(),
        &|w| w.seq64(0, sc::FB_REGION_BASE, &[1]).unwrap(),
        &|w| w.imm32(0, sc::FB_REGION_COUNT, 17).unwrap(),
        &|w| w.imm32(1, sc::FB_LENGTH, 1).unwrap(),
    ];
    for (i, case) in cases.iter().enumerate() {
        let mut buf = [0u8; 64];
        let mut w = NvkvWriter::new(&mut buf);
        case(&mut w);
        let n = w.len_bytes();
        assert!(
            matches!(StaticInfo::decode(&buf[..n]), Err(CallError::BadKey(_))),
            "case {i}"
        );
    }
}

#[test]
fn alloc_encodings_match_layouts() {
    let mut buf = [0u8; lifecycle::RM_ALLOC_MAX];
    let root = RmAlloc {
        h_client: 1,
        h_parent: 0,
        h_object: 1,
        params: AllocParams::Root { h_client: 1 },
    };
    let n = root.encode(&mut buf);
    assert_eq!(n, 32 + 120);
    assert_eq!(get32(&buf, 12), lifecycle::NV01_ROOT);
    assert_eq!(get32(&buf, 20), 120);
    assert_eq!(get32(&buf, 32), 1);
    assert_eq!(get32(&buf, 36), u32::MAX);
    assert!(buf[32 + 8..n].iter().all(|&b| b == 0));

    let dev = RmAlloc {
        h_client: 1,
        h_parent: 1,
        h_object: 2,
        params: AllocParams::Device { h_client_share: 1 },
    };
    assert_eq!(dev.encode(&mut buf), 32 + 56);
    assert_eq!(get32(&buf, 12), lifecycle::NV01_DEVICE_0);
    assert_eq!(get32(&buf, 32 + 4), 1);

    let sub = RmAlloc {
        h_client: 1,
        h_parent: 2,
        h_object: 3,
        params: AllocParams::Subdevice,
    };
    assert_eq!(sub.encode(&mut buf), 32 + 4);
    assert_eq!(get32(&buf, 12), lifecycle::NV20_SUBDEVICE_0);

    // Replies must echo the object and class.
    let mut reply = [0u8; 36];
    reply[8..12].copy_from_slice(&3u32.to_le_bytes());
    reply[12..16].copy_from_slice(&lifecycle::NV20_SUBDEVICE_0.to_le_bytes());
    assert_eq!(sub.check_reply(&reply), Ok(()));
    reply[16..20].copy_from_slice(&0x57u32.to_le_bytes());
    assert_eq!(
        sub.check_reply(&reply),
        Err(CallError::Status {
            function: lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            status: 0x57
        })
    );
    assert!(matches!(
        sub.check_reply(&reply[..20]),
        Err(CallError::BadReply { .. })
    ));
    assert!(matches!(
        dev.check_reply(&reply),
        Err(CallError::BadReply { .. })
    ));
}

fn run(fake: &mut FakeGsp, b: &mut Bufs) -> (Result<lifecycle::GspRmObjects, CallError>, Regs) {
    let mut scratch = vec![0u8; 4096];
    let mut regs = Regs::default();
    let res = {
        let mut ch = Channel::new(&mut b.cmd, &mut b.stat, &mut b.rx, Regs::default(), 16).unwrap();
        let r = lifecycle::post_init(&mut ch, fake, &sys(), &mut scratch);
        core::mem::swap(&mut regs, ch.regs());
        r
    };
    (res, regs)
}

#[test]
fn post_init_full_exchange() {
    let mut b = bufs();
    let mut fake = FakeGsp::new(
        QUEUE,
        vec![
            Reply::Gmcapi(NV_OK, static_config("AD102")),
            ok_rpc(),
            Reply::WrongSeqThen(Box::new(ok_rpc())),
            ok_rpc(),
        ],
    );
    // An event lands before the GSP_INIT response and another before the
    // device reply.
    fake.events_before = vec![(0, EVENT_FN), (2, EVENT_FN + 1)];
    let (res, regs) = run(&mut fake, &mut b);
    let objs = res.unwrap();
    assert_eq!(objs.static_info.gpu_name(), Some("AD102"));
    assert_eq!(objs.client, lifecycle::ROOT_CLIENT_HANDLE);
    assert_eq!(objs.device, lifecycle::DEVICE_HANDLE);
    assert_eq!(objs.subdevice, lifecycle::SUBDEVICE_HANDLE);
    // The stale reply (wrong sequence) is surfaced as an event, not taken.
    assert_eq!(
        fake.events,
        [
            EVENT_FN,
            EVENT_FN + 1,
            lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC
        ]
    );

    match &fake.seen[0] {
        Seen::Gmcapi {
            command,
            sequence,
            max,
            payload,
        } => {
            assert_eq!(*command, GMCAPI_CMD_GSP_INIT);
            assert_eq!(*sequence, 0);
            assert_eq!(*max, lifecycle::STATIC_INFO_MAX);
            let mut expect = [0u8; 2048];
            let n = sys().encode(&lifecycle::REGISTRY, &mut expect).unwrap();
            assert_eq!(payload.as_slice(), &expect[..n]);
        }
        s => panic!("first command was {s:?}"),
    }
    let allocs: Vec<_> = fake.seen[1..]
        .iter()
        .map(|s| match s {
            Seen::Rpc {
                function,
                sequence,
                payload,
            } => {
                assert_eq!(*function, lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC);
                (
                    *sequence,
                    get32(payload, 4),
                    get32(payload, 8),
                    get32(payload, 12),
                )
            }
            s => panic!("unexpected {s:?}"),
        })
        .collect();
    let (c, d) = (lifecycle::ROOT_CLIENT_HANDLE, lifecycle::DEVICE_HANDLE);
    assert_eq!(
        allocs,
        [
            (0, 0, c, lifecycle::NV01_ROOT),
            (1, c, d, lifecycle::NV01_DEVICE_0),
            (
                2,
                d,
                lifecycle::SUBDEVICE_HANDLE,
                lifecycle::NV20_SUBDEVICE_0
            ),
        ]
    );
    // Every element was released on both sides, and marked SEEN.
    assert_eq!(regs.msg_tail, regs.msg_head);
    assert_eq!(regs.cmd_tail, regs.cmd_head);
    assert_eq!(regs.head_writes.len(), 5);
    let rx = Ring::link_rx(&b.stat).unwrap();
    assert_eq!(get32(&b.stat, rx.slot_off(0)), MCTP_MAGIC_SEEN);
}

#[test]
fn gsp_init_error_status_is_reported() {
    let mut b = bufs();
    let mut fake = FakeGsp::new(QUEUE, vec![Reply::Gmcapi(0x1f, Vec::new())]);
    let (res, _) = run(&mut fake, &mut b);
    assert_eq!(
        res,
        Err(CallError::Status {
            function: GMCAPI_CMD_GSP_INIT,
            status: 0x1f
        })
    );
    assert_eq!(fake.seen.len(), 1);
}

#[test]
fn failed_subdevice_alloc_frees_device_then_client() {
    let mut b = bufs();
    let mut fake = FakeGsp::new(
        QUEUE,
        vec![
            Reply::Gmcapi(NV_OK, static_config("AD102")),
            ok_rpc(),
            ok_rpc(),
            Reply::Rpc {
                result: NV_OK,
                alloc_status: 0x22,
            },
            ok_rpc(),
            ok_rpc(),
        ],
    );
    let (res, _) = run(&mut fake, &mut b);
    assert_eq!(
        res,
        Err(CallError::Status {
            function: lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            status: 0x22
        })
    );
    let frees: Vec<_> = fake.seen[4..]
        .iter()
        .map(|s| match s {
            Seen::Rpc {
                function, payload, ..
            } => {
                assert_eq!(*function, lifecycle::NV_VGPU_MSG_FUNCTION_FREE);
                (get32(payload, 0), get32(payload, 8))
            }
            s => panic!("unexpected {s:?}"),
        })
        .collect();
    let c = lifecycle::ROOT_CLIENT_HANDLE;
    assert_eq!(frees, [(c, lifecycle::DEVICE_HANDLE), (c, c)]);
}

#[test]
fn rpc_result_failure_on_root_alloc() {
    let mut b = bufs();
    let mut fake = FakeGsp::new(
        QUEUE,
        vec![
            Reply::Gmcapi(NV_OK, static_config("AD102")),
            Reply::Rpc {
                result: 0x40,
                alloc_status: NV_OK,
            },
        ],
    );
    let (res, _) = run(&mut fake, &mut b);
    assert_eq!(
        res,
        Err(CallError::Status {
            function: lifecycle::NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            status: 0x40
        })
    );
    // Nothing was allocated, so nothing is freed.
    assert_eq!(fake.seen.len(), 2);
}

#[test]
fn silent_gsp_times_out() {
    let mut b = bufs();
    let mut fake = FakeGsp::new(QUEUE, vec![]);
    fake.patience = 3;
    let (res, _) = run(&mut fake, &mut b);
    assert_eq!(
        res,
        Err(CallError::Timeout {
            function: GMCAPI_CMD_GSP_INIT
        })
    );
}

#[test]
fn ring_wraps_large_elements() {
    // A small command ring forces elements across the wrap point.
    let mut cmd = vec![0u8; ENTRY_OFF + 4 * ENTRY_SIZE];
    let mut stat = vec![0u8; QUEUE];
    let mut rx = vec![0u8; ELEMENT_MAX];
    let mut fake = FakeGsp::new(QUEUE, vec![]);
    let mut ch = Channel::new(&mut cmd, &mut stat, &mut rx, Regs::default(), 16).unwrap();
    let big = vec![0x5a; ENTRY_SIZE + 100];
    for i in 0..6u32 {
        fake.replies.push_back(Reply::Rpc {
            result: NV_OK,
            alloc_status: NV_OK,
        });
        let mut p = big.clone();
        p[0] = i as u8;
        let reply = ch.rpc_call(&mut fake, 0x77, &p).unwrap().to_vec();
        assert_eq!(reply, p);
    }
    // Each element takes two entries, so the head has wrapped the ring.
    assert_eq!(ch.regs().cmd_head, 12);
    // Too large for one element.
    assert_eq!(
        ch.send(NVDM_TYPE_RM_RPC, &[&vec![0; PAYLOAD_MAX + 1]]),
        Err(MsgqError::TooLarge {
            len: PAYLOAD_MAX + 1
        })
    );
}

#[test]
fn full_command_queue_is_refused() {
    let mut cmd = vec![0u8; ENTRY_OFF + 2 * ENTRY_SIZE];
    let mut stat = vec![0u8; QUEUE];
    let mut rx = vec![0u8; ELEMENT_MAX];
    let mut ch = Channel::new(&mut cmd, &mut stat, &mut rx, Regs::default(), 16).unwrap();
    ch.send(NVDM_TYPE_RM_RPC, &[&[1; 8]]).unwrap();
    ch.send(NVDM_TYPE_RM_RPC, &[&[1; 8]]).unwrap();
    assert_eq!(
        ch.send(NVDM_TYPE_RM_RPC, &[&[1; 8]]),
        Err(MsgqError::Full { needed: 1, free: 0 })
    );
    // A tail register past our head is corrupt.
    ch.regs().cmd_tail = 9;
    assert!(matches!(
        ch.send(NVDM_TYPE_RM_RPC, &[&[1; 8]]),
        Err(MsgqError::BadPointer { ptr: 9 })
    ));
}

#[test]
fn bad_status_queue_header_is_not_linked() {
    let mut stat = vec![0u8; QUEUE];
    Ring::init_tx(&mut stat).unwrap();
    stat[0] = 1; // version 1.x
    assert_eq!(Ring::link_rx(&stat), Err(MsgqError::BadHeader));
    Ring::init_tx(&mut stat).unwrap();
    stat[12] = 0xff; // msgCount
    assert_eq!(Ring::link_rx(&stat), Err(MsgqError::BadHeader));
}

#[test]
fn element_framing_is_checked() {
    let ring = Ring {
        size: QUEUE as u32,
        entry_off: ENTRY_OFF as u32,
        msg_count: 64,
    };
    let mut buf = vec![0u8; QUEUE];
    ring.write_element(&mut buf, 0, NVDM_TYPE_GMCAPI, &[&[7; 40]])
        .unwrap();
    let elem = &buf[ENTRY_OFF..ENTRY_OFF + ELEMENT_HDR_SIZE + 40];
    assert_eq!(get32(elem, 8), MCTP_TRANSPORT_HEADER);
    assert_eq!(get32(elem, 12), 0x2610_DE7E);
    assert_eq!(
        decode_element(elem).unwrap(),
        (NVDM_TYPE_GMCAPI, &[7u8; 40][..])
    );
    let mut e = elem.to_vec();
    e[0..4].copy_from_slice(&MCTP_MAGIC_SEEN.to_le_bytes());
    assert_eq!(decode_element(&e), Err(MsgqError::Stale));
    let mut e = elem.to_vec();
    e[16..20].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(decode_element(&e), Err(MsgqError::BadElement));
    let mut e = elem.to_vec();
    e[13..15].copy_from_slice(&[0, 0]);
    assert_eq!(decode_element(&e), Err(MsgqError::BadElement));
}

fn ada_fw_fixture(with_bootloader: bool) -> Vec<u8> {
    let mut f = vec![0u8; if with_bootloader { 504 } else { 480 }];
    f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    f[20] = 1;
    f[40] = 64;
    f[52] = 64;
    f[58] = 64;
    f[60] = if with_bootloader { 5 } else { 4 };
    f[62] = 1;
    let names = b"\0.fwimage\0.fwsignature_ad10x\0.fwbootloader\0";
    f[384..384 + names.len()].copy_from_slice(names);
    let sections: &[(usize, u8, u8, u64, u8)] = if with_bootloader {
        &[
            (128, 0, 3, 384, names.len() as u8),
            (192, 1, 1, 432, 32),
            (256, 10, 1, 464, 16),
            (320, 29, 1, 480, 24),
        ]
    } else {
        &[
            (128, 0, 3, 384, names.len() as u8),
            (192, 1, 1, 432, 32),
            (256, 10, 1, 464, 16),
        ]
    };
    for &(base, name, kind, offset, len) in sections {
        f[base] = name;
        f[base + 4] = kind;
        f[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
        f[base + 32] = len;
    }
    f
}

#[test]
fn boot_seq_wpr2_layout_and_reg_roundtrip() {
    use crate::nvidia::Wpr2Bounds;
    use boot_seq::{
        WPR2_PA_LIMIT, Wpr2ConfigError, encode_wpr2_regs, plan_wpr2_layout, validate_wpr2_slot,
    };

    // Standard 24 GiB RTX 4090 VRAM layout.
    let vram = 24u64 << 30;
    let layout = plan_wpr2_layout(vram, 128 << 20, 64 << 20, 1 << 20).unwrap();
    assert_eq!(layout.bounds.end, vram - 1);
    assert_eq!(layout.bounds.start & 0x1_ffff, 0);
    assert_eq!(layout.image_addr & 0xffff, 0);
    assert!(layout.heap_addr + layout.heap_size <= layout.image_addr);
    assert!(layout.image_addr + layout.image_size <= layout.boot_addr);
    assert!(layout.boot_addr + layout.boot_size <= layout.bounds.end + 1);

    let (lo, hi) = encode_wpr2_regs(layout.bounds).unwrap();
    assert_eq!(Wpr2Bounds::from_regs(lo, hi), Some(layout.bounds));

    // Rejects invalid bounds and overflowing sizes.
    assert_eq!(
        validate_wpr2_slot(
            Wpr2Bounds {
                start: 0x1000,
                end: 0x3_ffff
            },
            0x3_0000,
            64
        ),
        Err(Wpr2ConfigError::InvalidStart)
    );
    assert_eq!(
        validate_wpr2_slot(
            Wpr2Bounds {
                start: 0x2_0000,
                end: WPR2_PA_LIMIT | 0xfff
            },
            0x3_0000,
            64
        ),
        Err(Wpr2ConfigError::InvalidEnd)
    );
    assert_eq!(
        plan_wpr2_layout(128 << 10, 64 << 10, 64 << 10, 64 << 10),
        Err(Wpr2ConfigError::InsufficientSpace)
    );
    assert_eq!(
        encode_wpr2_regs(Wpr2Bounds {
            start: 0,
            end: 0xffff
        }),
        None
    );
    // Clamps VRAM above 40-bit addressable limit.
    let clamped = plan_wpr2_layout(WPR2_PA_LIMIT + (1 << 30), 1 << 20, 1 << 20, 4096).unwrap();
    assert_eq!(clamped.bounds.end, WPR2_PA_LIMIT - 1);
}

#[test]
fn boot_seq_libos_args_validation_and_encoding() {
    use crate::nvidia::{LibosMemRegionKind, LibosMemRegionLoc, LibosMemoryRegion};
    use boot_seq::{
        LIBOS_ARGS_BYTES, LIBOS_ID_CMDQ, LIBOS_ID_LOG, LIBOS_ID_MSGQ, LIBOS_MAX_REGIONS,
        LibosArgsError, LibosBootArgs,
    };

    let mut args = LibosBootArgs::new();
    assert!(args.is_empty());
    assert_eq!(
        args.push_sysmem(0, 0x1000, 0x1000),
        Err(LibosArgsError::EmptyTag)
    );
    assert_eq!(
        args.push_sysmem(LIBOS_ID_CMDQ, 0x1001, 0x1000),
        Err(LibosArgsError::InvalidRegion)
    );
    assert_eq!(
        args.push_sysmem(LIBOS_ID_CMDQ, u64::MAX - 0xfff, 0x2000),
        Err(LibosArgsError::InvalidRegion)
    );

    args.push_sysmem(LIBOS_ID_CMDQ, 0x10_0000, 0x1_0000)
        .unwrap();
    // Overlapping SYSMEM range rejected.
    assert_eq!(
        args.push_sysmem(LIBOS_ID_MSGQ, 0x10_8000, 0x1_0000),
        Err(LibosArgsError::OverlapsExisting)
    );
    // Same numeric PA in FB aperture does not overlap SYSMEM.
    args.push_fb(LIBOS_ID_LOG, 0x10_0000, 0x4000).unwrap();
    args.push_sysmem(LIBOS_ID_MSGQ, 0x11_0000, 0x1_0000)
        .unwrap();
    assert_eq!(args.len(), 3);

    // Wire encoding preserves exact 32-byte layout.
    let mut wire = [0xAAu8; LIBOS_ARGS_BYTES];
    let n = args.encode_table(&mut wire).unwrap();
    assert_eq!(n, 3 * LibosMemoryRegion::ABI_SIZE);
    assert_eq!(get64(&wire, 0), LIBOS_ID_CMDQ);
    assert_eq!(get64(&wire, 8), 0x10_0000);
    assert_eq!(get64(&wire, 16), 0x1_0000);
    assert_eq!(wire[24], LibosMemRegionKind::Contiguous as u8);
    assert_eq!(wire[25], LibosMemRegionLoc::Sysmem as u8);
    assert!(wire[26..32].iter().all(|&b| b == 0));

    let mut tiny = [0u8; 32];
    assert_eq!(
        args.encode_table(&mut tiny),
        Err(LibosArgsError::BufferTooSmall)
    );

    // Capacity bound enforced.
    for i in 0..(LIBOS_MAX_REGIONS - 3) {
        args.push_sysmem(0x41 + i as u64, 0x20_0000 + (i as u64) * 0x1000, 0x1000)
            .unwrap();
    }
    assert_eq!(
        args.push_sysmem(0x99, 0x80_0000, 0x1000),
        Err(LibosArgsError::Full)
    );
}

#[test]
fn boot_seq_event_decoding_and_nocat_bounds() {
    use boot_seq::{
        EVENT_GSP_INIT_DONE, EVENT_GSP_LOCKDOWN_NOTICE_R535, EVENT_OS_ERROR_LOG,
        EVENT_POST_NOCAT_RECORD, EVENT_UCODE_LIBOS_PRINT_R535, GspBootEvent, GspEventError,
        NOCAT_HEADER_SIZE, decode_nocat_record, decode_rpc_event_raw,
    };

    assert!(matches!(
        decode_rpc_event_raw(EVENT_GSP_INIT_DONE, NV_OK, &[1, 2, 3]),
        Ok(GspBootEvent::InitDone {
            payload: &[1, 2, 3]
        })
    ));
    assert_eq!(
        decode_rpc_event_raw(EVENT_GSP_INIT_DONE, 0x56, &[]),
        Err(GspEventError::InitFailed { status: 0x56 })
    );

    let mut nocat = vec![0u8; NOCAT_HEADER_SIZE + 5];
    nocat[0..4].copy_from_slice(&2u32.to_le_bytes()); // version
    nocat[4..8].copy_from_slice(&0x42u32.to_le_bytes()); // record_type
    nocat[8..16].copy_from_slice(&123_456_789u64.to_le_bytes()); // timestamp_ns
    nocat[16..20].copy_from_slice(&5u32.to_le_bytes()); // detail_len
    nocat[20..24].copy_from_slice(&0x7u32.to_le_bytes()); // flags
    nocat[24..29].copy_from_slice(b"fault");

    let rec = match decode_rpc_event_raw(EVENT_POST_NOCAT_RECORD, NV_OK, &nocat).unwrap() {
        GspBootEvent::PostNocatRecord(r) => r,
        other => panic!("unexpected event {other:?}"),
    };
    assert_eq!(rec.version, 2);
    assert_eq!(rec.record_type, 0x42);
    assert_eq!(rec.timestamp_ns, 123_456_789);
    assert_eq!(rec.flags, 7);
    assert_eq!(rec.detail, b"fault");

    assert_eq!(
        decode_nocat_record(&nocat[..NOCAT_HEADER_SIZE - 1]),
        Err(GspEventError::MalformedNocat)
    );
    assert_eq!(
        decode_nocat_record(&nocat[..NOCAT_HEADER_SIZE + 4]),
        Err(GspEventError::MalformedNocat)
    );
    let mut bad_len = nocat.clone();
    bad_len[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_nocat_record(&bad_len),
        Err(GspEventError::MalformedNocat)
    );

    assert!(matches!(
        decode_rpc_event_raw(EVENT_UCODE_LIBOS_PRINT_R535, NV_OK, b"boot\n"),
        Ok(GspBootEvent::LibosPrint { payload: b"boot\n" })
    ));
    assert!(matches!(
        decode_rpc_event_raw(EVENT_GSP_LOCKDOWN_NOTICE_R535, NV_OK, &[1]),
        Ok(GspBootEvent::LockdownNotice { .. })
    ));
    assert!(matches!(
        decode_rpc_event_raw(EVENT_OS_ERROR_LOG, NV_OK, b"err"),
        Ok(GspBootEvent::OsErrorLog { payload: b"err" })
    ));

    // Also decode through full MCTP/NVDM status-queue element framing.
    let ring = Ring {
        size: QUEUE as u32,
        entry_off: ENTRY_OFF as u32,
        msg_count: 64,
    };
    let mut buf = vec![0u8; QUEUE];
    let hdr = rpc_header(EVENT_POST_NOCAT_RECORD, 9, nocat.len());
    let mut ok_hdr = hdr;
    ok_hdr[16..20].copy_from_slice(&NV_OK.to_le_bytes());
    ring.write_element(&mut buf, 0, NVDM_TYPE_RM_RPC, &[&ok_hdr, &nocat])
        .unwrap();
    let elem = &buf[ENTRY_OFF..ENTRY_OFF + ELEMENT_HDR_SIZE + RPC_HEADER_SIZE + nocat.len()];
    let Inbound::Rpc(msg) = Inbound::parse(elem).unwrap() else {
        panic!("expected RPC");
    };
    assert!(matches!(
        decode_rpc_event_raw(msg.function, msg.result, msg.payload),
        Ok(GspBootEvent::PostNocatRecord(r)) if r.detail == b"fault"
    ));
}

#[test]
fn boot_seq_elf_staging_and_state_machine() {
    use crate::nvidia::Wpr2Bounds;
    use boot_seq::{
        BootSeqError, EVENT_GSP_INIT_DONE, EVENT_POST_NOCAT_RECORD, GspBootPhase, GspBootSequencer,
        LIBOS_ID_CMDQ, LibosBootArgs, NOCAT_HEADER_SIZE, StageError, parse_ada_fw_elf,
    };

    let elf = ada_fw_fixture(true);
    let fw = parse_ada_fw_elf(&elf).unwrap();
    assert_eq!(fw.image.len(), 32);
    assert_eq!(fw.signature.len(), 16);
    assert_eq!(fw.bootloader.unwrap().len(), 24);
    assert!(core::ptr::eq(fw.image, &elf[432..464]));
    assert!(core::ptr::eq(fw.signature, &elf[464..480]));

    // Truncation at every byte prefix is rejected cleanly.
    for end in 0..elf.len() {
        assert!(parse_ada_fw_elf(&elf[..end]).is_err(), "len={end}");
    }
    // Overlapping .fwbootloader and .fwsignature_ad10x rejected.
    let mut overlap = elf.clone();
    overlap[320 + 24..320 + 32].copy_from_slice(&464u64.to_le_bytes());
    assert_eq!(parse_ada_fw_elf(&overlap), Err(StageError::Section));

    // Full monotonic sequencer lifecycle.
    let mut seq = GspBootSequencer::new();
    assert_eq!(seq.phase(), GspBootPhase::Dormant);
    assert_eq!(seq.phase().legacy_boot_token(), "not_started");
    assert!(matches!(
        seq.stage_firmware(&elf),
        Err(BootSeqError::InvalidPhase { .. })
    ));
    assert!(matches!(
        seq.observe_rpc_raw(EVENT_GSP_INIT_DONE, NV_OK, &[]),
        Err(BootSeqError::InvalidPhase { .. })
    ));

    seq.mark_bars_validated().unwrap();
    seq.mark_queues_allocated().unwrap();
    assert_eq!(seq.phase().legacy_boot_token(), "not_started");
    let staged = seq.stage_firmware(&elf).unwrap();
    assert_eq!(staged.image.len(), 32);
    assert_eq!(seq.phase().legacy_boot_token(), "staged");

    let wpr = Wpr2Bounds {
        start: 0x2_0000,
        end: 0x5_ffff,
    };
    assert_eq!(seq.validate_wpr2(wpr, 0x3_0000).unwrap(), 0x2_0000);
    let mut args = LibosBootArgs::new();
    args.push_sysmem(LIBOS_ID_CMDQ, 0x10_0000, 0x1_0000)
        .unwrap();
    seq.commit_libos_args(&args).unwrap();
    seq.mark_boot_launched().unwrap();
    assert_eq!(seq.phase().legacy_boot_token(), "launched");

    let mut nocat = [0u8; NOCAT_HEADER_SIZE];
    nocat[4..8].copy_from_slice(&9u32.to_le_bytes());
    seq.observe_rpc_raw(EVENT_POST_NOCAT_RECORD, NV_OK, &nocat)
        .unwrap();
    assert_eq!(seq.snapshot().nocat_count, 1);
    assert_eq!(seq.snapshot().last_nocat_type, 9);

    seq.observe_rpc_raw(EVENT_GSP_INIT_DONE, NV_OK, &[])
        .unwrap();
    assert_eq!(seq.phase(), GspBootPhase::InitDone);
    assert_eq!(seq.phase().legacy_boot_token(), "init_done");
    assert_eq!(seq.snapshot().init_status, Some(NV_OK));

    // Failed InitDone latches Failed state and records status.
    seq.reset();
    seq.mark_bars_validated().unwrap();
    seq.mark_queues_allocated().unwrap();
    seq.stage_firmware(&elf).unwrap();
    seq.validate_wpr2(wpr, 0x3_0000).unwrap();
    seq.commit_libos_args(&args).unwrap();
    seq.mark_boot_launched().unwrap();
    assert!(matches!(
        seq.observe_rpc_raw(EVENT_GSP_INIT_DONE, 0x33, &[]),
        Err(BootSeqError::Event(boot_seq::GspEventError::InitFailed {
            status: 0x33
        }))
    ));
    assert_eq!(seq.phase(), GspBootPhase::Failed);
    assert_eq!(seq.snapshot().init_status, Some(0x33));
    seq.reset();
    assert_eq!(seq.phase(), GspBootPhase::Dormant);
}

/// Mock `BAR0` MMIO register bank covering `NV_PGSP_{QUEUE,MSGQ}_{HEAD,TAIL}(0)`
/// and `NV_PFB_PRI_MMU_WPR2_ADDR_{LO,HI}`.
struct MockBar0Mmio {
    cmd_head: u32,
    cmd_tail: u32,
    msg_head: u32,
    msg_tail: u32,
    wpr2_lo: u32,
    wpr2_hi: u32,
}

impl MockBar0Mmio {
    fn new(wpr2_lo: u32, wpr2_hi: u32) -> Self {
        Self {
            cmd_head: 0,
            cmd_tail: 0,
            msg_head: 0,
            msg_tail: 0,
            wpr2_lo,
            wpr2_hi,
        }
    }

    fn read_wpr2(&self) -> Option<crate::nvidia::Wpr2Bounds> {
        crate::nvidia::Wpr2Bounds::from_regs(self.wpr2_lo, self.wpr2_hi)
    }
}

impl QueueRegs for MockBar0Mmio {
    fn write_cmd_head(&mut self, ptr: u32) {
        self.cmd_head = ptr;
    }
    fn read_cmd_tail(&mut self) -> u32 {
        self.cmd_tail
    }
    fn read_msg_head(&mut self) -> u32 {
        self.msg_head
    }
    fn write_msg_tail(&mut self, ptr: u32) {
        self.msg_tail = ptr;
    }
}

#[test]
fn mock_mmio_gsp_init_done_end_to_end() {
    use crate::nvidia::Wpr2Bounds;
    use boot_seq::{
        BootSeqError, EVENT_GSP_INIT_DONE, EVENT_POST_NOCAT_RECORD, EVENT_UCODE_LIBOS_PRINT_R535,
        GspBootPhase, GspBootSequencer, LIBOS_ARGS_BYTES, LIBOS_ID_CMDQ, LIBOS_ID_MSGQ,
        LibosBootArgs, NOCAT_HEADER_SIZE, encode_wpr2_regs, parse_ada_fw_elf,
    };

    // Flag-only WPR2_ADDR_LO is rejected by the fixed Wpr2Bounds::from_regs.
    assert!(
        MockBar0Mmio::new(0x0000_0003, 0x0000_05ff)
            .read_wpr2()
            .is_none()
    );

    let planned = Wpr2Bounds {
        start: 0x05e0_0000,
        end: 0x05ff_ffff,
    };
    let (lo, hi) = encode_wpr2_regs(planned).unwrap();
    // Set WPR2 low flag bits to confirm decoding preserves bounds cleanly.
    let mut mmio = MockBar0Mmio::new(lo | 0x3, hi | 0x5);
    let wpr = mmio.read_wpr2().expect("valid WPR2");
    assert_eq!(wpr, planned);

    let mut b = bufs();
    let elf = ada_fw_fixture(true);
    let mut seq = GspBootSequencer::new();
    seq.mark_bars_validated().unwrap();
    seq.mark_queues_allocated().unwrap();
    let fw = parse_ada_fw_elf(&elf).unwrap();
    assert!(!fw.image.is_empty());
    seq.stage_firmware(&elf).unwrap();
    let image_addr = seq.validate_wpr2(wpr, 0x05f0_0000).unwrap();
    assert_eq!(image_addr & 0xffff, 0);

    let mut args = LibosBootArgs::new();
    args.push_sysmem(LIBOS_ID_CMDQ, 0x0020_0000, QUEUE as u64)
        .unwrap();
    args.push_sysmem(LIBOS_ID_MSGQ, 0x0030_0000, QUEUE as u64)
        .unwrap();
    let mut args_wire = [0u8; LIBOS_ARGS_BYTES];
    assert_eq!(args.encode_table(&mut args_wire).unwrap(), 64);
    seq.commit_libos_args(&args).unwrap();
    seq.mark_boot_launched().unwrap();

    // Populate status queue as GSP-RM would: NOCAT record, LIBOS print, INIT_DONE.
    let stat_ring = Ring::init_tx(&mut b.stat).unwrap();
    let mut tx_ptr = 0u32;
    let mut push_rpc = |function: u32, rpc_result: u32, payload: &[u8]| {
        let mut h = rpc_header(function, 0, payload.len());
        h[16..20].copy_from_slice(&rpc_result.to_le_bytes());
        let n = stat_ring
            .write_element(&mut b.stat, tx_ptr, NVDM_TYPE_RM_RPC, &[&h, payload])
            .unwrap();
        tx_ptr = tx_ptr.wrapping_add(n);
    };
    let mut nocat = [0u8; NOCAT_HEADER_SIZE + 4];
    nocat[0..4].copy_from_slice(&1u32.to_le_bytes());
    nocat[4..8].copy_from_slice(&0x77u32.to_le_bytes());
    nocat[16..20].copy_from_slice(&4u32.to_le_bytes());
    nocat[24..28].copy_from_slice(b"diag");
    push_rpc(EVENT_POST_NOCAT_RECORD, NV_OK, &nocat);
    push_rpc(EVENT_UCODE_LIBOS_PRINT_R535, NV_OK, b"gsp ready\n");
    push_rpc(EVENT_GSP_INIT_DONE, NV_OK, &[]);
    mmio.msg_head = tx_ptr;

    struct DrainHost<'a> {
        seq: &'a mut GspBootSequencer,
        prints: usize,
    }
    impl Host<MockBar0Mmio> for DrainHost<'_> {
        fn wait(&mut self, _cmd: &mut [u8], _stat: &mut [u8], _regs: &mut MockBar0Mmio) -> bool {
            false
        }
        fn event(&mut self, msg: &Inbound<'_>) -> Result<(), CallError> {
            if let Inbound::Rpc(r) = msg {
                match boot_seq::decode_rpc_event_raw(r.function, r.result, r.payload) {
                    Ok(boot_seq::GspBootEvent::LibosPrint { .. }) => self.prints += 1,
                    Ok(ev) => {
                        let _ = self.seq.observe_event(&ev);
                    }
                    Err(_) => return Err(CallError::Event),
                }
            }
            Ok(())
        }
    }

    let mut ch = Channel::new(&mut b.cmd, &mut b.stat, &mut b.rx, mmio, 16).unwrap();
    let mut host = DrainHost {
        seq: &mut seq,
        prints: 0,
    };
    let len = ch
        .await_msg(
            &mut host,
            EVENT_GSP_INIT_DONE,
            |m| matches!(m, Inbound::Rpc(r) if r.function == EVENT_GSP_INIT_DONE),
        )
        .unwrap();
    let Inbound::Rpc(done) = Inbound::parse(&ch.rx_buf[..len]).unwrap() else {
        panic!("expected RPC GSP_INIT_DONE");
    };
    host.seq
        .observe_rpc_raw(done.function, done.result, done.payload)
        .unwrap();
    assert_eq!(host.prints, 1);
    assert_eq!(ch.regs().msg_tail, tx_ptr);
    assert_eq!(get32(&b.stat, stat_ring.slot_off(0)), MCTP_MAGIC_SEEN);
    assert_eq!(seq.phase(), GspBootPhase::InitDone);
    assert_eq!(seq.snapshot().nocat_count, 1);
    assert_eq!(seq.snapshot().last_nocat_type, 0x77);
    assert_eq!(seq.snapshot().init_status, Some(NV_OK));

    // Re-running with non-OK GSP_INIT_DONE latches Failed.
    seq.reset();
    seq.mark_bars_validated().unwrap();
    seq.mark_queues_allocated().unwrap();
    seq.stage_firmware(&elf).unwrap();
    seq.validate_wpr2(wpr, 0x05f0_0000).unwrap();
    seq.commit_libos_args(&args).unwrap();
    seq.mark_boot_launched().unwrap();
    assert!(matches!(
        seq.observe_rpc_raw(EVENT_GSP_INIT_DONE, 0x56, &[]),
        Err(BootSeqError::Event(boot_seq::GspEventError::InitFailed {
            status: 0x56
        }))
    ));
    assert_eq!(seq.phase(), GspBootPhase::Failed);
}

#[test]
fn rm_ctrl_encode_reply_and_object_table_lifetime() {
    use rm_ctrl::{
        NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL, RM_CONTROL_HDR_SIZE, RM_CONTROL_MAX_PARAMS, RmControl,
        RmControlHeader, RmObjectError, RmObjectTable, ctrl,
    };

    let params = [0x11u8, 0x22, 0x33, 0x44];
    let req = RmControl {
        h_client: 0xc1d0_0000,
        h_object: 0x5d1d_0000,
        cmd: ctrl::DISP_GET_CONNECT_STATE,
        flags: 0,
        params: &params,
    };
    let mut wire = [0u8; RM_CONTROL_HDR_SIZE + 4];
    assert_eq!(req.encode_into(&mut wire).unwrap(), RM_CONTROL_HDR_SIZE + 4);
    assert_eq!(req.check_reply(&wire), Ok(&params[..]));

    // Bad status, mismatched cmd, and truncated reply are rejected.
    let mut bad_status = wire;
    bad_status[12..16].copy_from_slice(&0x57u32.to_le_bytes());
    assert_eq!(
        req.check_reply(&bad_status),
        Err(CallError::Status {
            function: NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL,
            status: 0x57
        })
    );
    let mut bad_cmd = wire;
    bad_cmd[8..12].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    assert!(matches!(
        req.check_reply(&bad_cmd),
        Err(CallError::BadReply { .. })
    ));
    assert!(RmControlHeader::decode(&wire[..RM_CONTROL_HDR_SIZE - 1]).is_none());

    // Oversized parameter slice is rejected.
    let big = vec![0u8; RM_CONTROL_MAX_PARAMS + 1];
    let too_big = RmControl {
        h_client: 1,
        h_object: 1,
        cmd: ctrl::FB_GET_INFO,
        flags: 0,
        params: &big,
    };
    assert!(too_big.encode_into(&mut wire).is_err());

    // Full FakeGsp round-trip over msgq 2.0 Channel.
    let mut b = bufs();
    let mut fake = FakeGsp::new(
        QUEUE,
        vec![Reply::Rpc {
            result: NV_OK,
            alloc_status: NV_OK,
        }],
    );
    let mut ch = Channel::new(&mut b.cmd, &mut b.stat, &mut b.rx, Regs::default(), 16).unwrap();
    let reply = ch
        .rpc_call(&mut fake, NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL, &wire)
        .unwrap();
    assert_eq!(req.check_reply(reply), Ok(&params[..]));

    // Object table enforces hierarchy, uniqueness, capacity, and parent-free guard.
    let mut tbl = RmObjectTable::<3>::new();
    let c = lifecycle::ROOT_CLIENT_HANDLE;
    let d = lifecycle::DEVICE_HANDLE;
    let s = lifecycle::SUBDEVICE_HANDLE;
    assert_eq!(tbl.alloc(0, 0, 0, 0), Err(RmObjectError::ZeroHandle));
    assert_eq!(tbl.alloc(c, 0, d, 0), Err(RmObjectError::InvalidParent));
    assert_eq!(tbl.alloc(c, c, d, 0x80), Err(RmObjectError::InvalidParent));
    tbl.alloc(c, 0, c, lifecycle::NV01_ROOT).unwrap();
    assert_eq!(
        tbl.alloc(c, 0, c, lifecycle::NV01_ROOT),
        Err(RmObjectError::DuplicateHandle)
    );
    tbl.alloc(c, c, d, lifecycle::NV01_DEVICE_0).unwrap();
    tbl.alloc(c, d, s, lifecycle::NV20_SUBDEVICE_0).unwrap();
    assert_eq!(tbl.alloc(c, d, 0x77, 0x73), Err(RmObjectError::TableFull));
    assert_eq!(tbl.free(c, c), Err(RmObjectError::HasChildren));
    assert_eq!(tbl.free(c, d), Err(RmObjectError::HasChildren));
    tbl.free(c, s).unwrap();
    tbl.free(c, d).unwrap();
    tbl.free(c, c).unwrap();
    assert!(tbl.is_empty());
}

fn edid_1080p60_fixture() -> [u8; 128] {
    let mut e = [0u8; 128];
    e[..8].copy_from_slice(&kms::EDID_HEADER);
    // PNP ID "DEL": D=4, E=5, L=12 -> (4 << 10) | (5 << 5) | 12 = 0x10AC.
    e[8..10].copy_from_slice(&0x10ACu16.to_be_bytes());
    e[10..12].copy_from_slice(&0x40A1u16.to_le_bytes()); // product code
    e[17] = 35; // 1990 + 35 = 2025
    e[18] = 1; // version 1
    e[19] = 4; // revision 4
    // DTD 0: 1920x1080 @ 60Hz (pixel clock 148.50 MHz -> 14850 * 10 kHz).
    let dtd = &mut e[54..72];
    dtd[0..2].copy_from_slice(&14850u16.to_le_bytes());
    // h_active = 1920 (0x780), h_blank = 280 (0x118)
    dtd[2] = 0x80;
    dtd[3] = 0x18;
    dtd[4] = 0x71;
    // v_active = 1080 (0x438), v_blank = 45 (0x02D)
    dtd[5] = 0x38;
    dtd[6] = 0x2D;
    dtd[7] = 0x40;
    // h_sync_off = 88, h_sync_width = 44, v_sync_off = 4, v_sync_width = 5
    dtd[8] = 88;
    dtd[9] = 44;
    dtd[10] = (4 << 4) | 5;
    dtd[11] = 0;
    e[126] = 1; // 1 extension block
    let sum = e[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    e[127] = sum.wrapping_neg();
    e
}

#[test]
fn kms_edid_parsing_and_atomic_modeset() {
    use kms::{DisplayMode, EdidError, KmsError, ModesetState, ScanoutFb, parse_edid};

    let edid_bytes = edid_1080p60_fixture();
    let info = parse_edid(&edid_bytes).unwrap();
    assert_eq!(info.manufacturer, *b"DEL");
    assert_eq!(info.product_code, 0x40A1);
    assert_eq!((info.version, info.revision), (1, 4));
    assert_eq!(info.year, 2025);
    assert_eq!(info.extension_blocks, 1);
    assert_eq!(info.preferred_mode.h_active, 1920);
    assert_eq!(info.preferred_mode.v_active, 1080);
    assert_eq!(info.preferred_mode.h_total, 2200);
    assert_eq!(info.preferred_mode.v_total, 1125);
    assert_eq!(info.preferred_mode.refresh_hz(), Some(60));

    assert_eq!(parse_edid(&edid_bytes[..100]), Err(EdidError::Truncated));
    let mut bad_hdr = edid_bytes;
    bad_hdr[0] = 0x01;
    assert_eq!(parse_edid(&bad_hdr), Err(EdidError::BadHeader));
    let mut bad_sum = edid_bytes;
    bad_sum[127] ^= 0x01;
    assert_eq!(parse_edid(&bad_sum), Err(EdidError::BadChecksum));

    let mode = info.preferred_mode;
    let fb = ScanoutFb {
        width: 1920,
        height: 1080,
        pitch: 1920 * 4,         // 7680 (64-byte aligned)
        size_bytes: 0x0080_0000, // 8 MiB
        fourcc: u32::from_le_bytes(*b"XR24"),
    };
    let mut kms = ModesetState::new();
    // Disconnected connector fails atomically with no state change.
    assert_eq!(
        kms.commit_modeset(0, 0, mode, fb),
        Err(KmsError::Disconnected)
    );
    assert_eq!(kms.commits, 0);
    assert_eq!(kms.active_crtc_count(), 0);

    kms.set_connected(0, Some(info)).unwrap();
    assert_eq!(kms.connected_count(), 1);
    // Undersized FB rejected atomically.
    let small_fb = ScanoutFb {
        size_bytes: 4096,
        ..fb
    };
    assert_eq!(
        kms.commit_modeset(0, 0, mode, small_fb),
        Err(KmsError::InvalidFramebuffer)
    );
    assert_eq!(kms.commits, 0);
    // Invalid mode rejected atomically.
    let bad_mode = DisplayMode {
        h_total: 100,
        ..mode
    };
    assert_eq!(
        kms.commit_modeset(0, 0, bad_mode, fb),
        Err(KmsError::InvalidMode)
    );

    kms.commit_modeset(0, 0, mode, fb).unwrap();
    assert_eq!(kms.active_crtc_count(), 1);
    assert_eq!(kms.commits, 1);
    // Busy connector cannot be claimed by another CRTC.
    assert_eq!(
        kms.commit_modeset(1, 0, mode, fb),
        Err(KmsError::ConnectorBusy)
    );

    // Disable releases connector cleanly; disconnect disables active CRTC.
    kms.disable_crtc(0).unwrap();
    assert_eq!(kms.active_crtc_count(), 0);
    kms.commit_modeset(1, 0, mode, fb).unwrap();
    kms.disconnect(0).unwrap();
    assert_eq!(kms.active_crtc_count(), 0);
    assert_eq!(kms.connected_count(), 0);
}

#[test]
fn mock_mmio_init_done_rm_alloc_ctrl_prime_free_e2e() {
    use boot_seq::{
        EVENT_GSP_INIT_DONE, GspBootPhase, GspBootSequencer, LIBOS_ID_CMDQ, LIBOS_ID_MSGQ,
        LibosBootArgs, encode_wpr2_regs,
    };
    use kms::{
        DRM_CONNECTOR_ID_BASE, DRM_CRTC_ID_BASE, DRM_ENCODER_ID_BASE, DRM_MODE_CONNECTED,
        ModesetState, ScanoutFb, parse_edid,
    };
    use rm_ctrl::{RM_CONTROL_HDR_SIZE, RmControl, RmObjectError, RmObjectTable, ctrl};

    // 1. WPR2 + LIBOS + firmware stage -> GSP_INIT_DONE over mock BAR0 MMIO.
    let wpr = crate::nvidia::Wpr2Bounds {
        start: 0x05e0_0000,
        end: 0x05ff_ffff,
    };
    let (lo, hi) = encode_wpr2_regs(wpr).unwrap();
    let mut mmio = MockBar0Mmio::new(lo | 0x3, hi | 0x1);
    let decoded_wpr = mmio.read_wpr2().unwrap();
    let mut b = bufs();
    let elf = ada_fw_fixture(true);
    let mut seq = GspBootSequencer::new();
    seq.mark_bars_validated().unwrap();
    seq.mark_queues_allocated().unwrap();
    seq.stage_firmware(&elf).unwrap();
    seq.validate_wpr2(decoded_wpr, 0x05f0_0000).unwrap();
    let mut args = LibosBootArgs::new();
    args.push_sysmem(LIBOS_ID_CMDQ, 0x0020_0000, QUEUE as u64)
        .unwrap();
    args.push_sysmem(LIBOS_ID_MSGQ, 0x0030_0000, QUEUE as u64)
        .unwrap();
    seq.commit_libos_args(&args).unwrap();
    seq.mark_boot_launched().unwrap();

    // Seed GSP_INIT_DONE element on status queue and drain through mock MMIO.
    let stat_ring = Ring::init_tx(&mut b.stat).unwrap();
    let mut done_hdr = rpc_header(EVENT_GSP_INIT_DONE, 0, 0);
    done_hdr[16..20].copy_from_slice(&NV_OK.to_le_bytes());
    let n = stat_ring
        .write_element(&mut b.stat, 0, NVDM_TYPE_RM_RPC, &[&done_hdr])
        .unwrap();
    mmio.msg_head = n;

    struct NoopHost;
    impl Host<MockBar0Mmio> for NoopHost {
        fn wait(&mut self, _cmd: &mut [u8], _stat: &mut [u8], _regs: &mut MockBar0Mmio) -> bool {
            false
        }
        fn event(&mut self, _msg: &Inbound<'_>) -> Result<(), CallError> {
            Ok(())
        }
    }
    let mut ch = Channel::new(&mut b.cmd, &mut b.stat, &mut b.rx, mmio, 16).unwrap();
    let len = ch
        .await_msg(
            &mut NoopHost,
            EVENT_GSP_INIT_DONE,
            |m| matches!(m, Inbound::Rpc(r) if r.function == EVENT_GSP_INIT_DONE),
        )
        .unwrap();
    let Inbound::Rpc(done) = Inbound::parse(&ch.rx_buf[..len]).unwrap() else {
        panic!("expected GSP_INIT_DONE");
    };
    seq.observe_rpc_raw(done.function, done.result, done.payload)
        .unwrap();
    assert_eq!(seq.phase(), GspBootPhase::InitDone);

    // 2. RM_ALLOC hierarchy (root -> device -> subdevice -> display).
    let mut objs = RmObjectTable::<8>::new();
    let (c, d, s, disp) = (
        lifecycle::ROOT_CLIENT_HANDLE,
        lifecycle::DEVICE_HANDLE,
        lifecycle::SUBDEVICE_HANDLE,
        0x0073_0001u32,
    );
    objs.alloc(c, 0, c, lifecycle::NV01_ROOT).unwrap();
    objs.alloc(c, c, d, lifecycle::NV01_DEVICE_0).unwrap();
    objs.alloc(c, d, s, lifecycle::NV20_SUBDEVICE_0).unwrap();
    objs.alloc(c, d, disp, 0x0073).unwrap();
    assert_eq!(objs.len(), 4);

    // 3. RM_CONTROL DISP_GET_CONNECT_STATE validated against live object table.
    assert!(objs.has_object(c, disp));
    let req_params = [0x01u8, 0x00, 0x00, 0x00];
    let ctrl_req = RmControl {
        h_client: c,
        h_object: disp,
        cmd: ctrl::DISP_GET_CONNECT_STATE,
        flags: 0,
        params: &req_params,
    };
    let mut ctrl_wire = [0u8; RM_CONTROL_HDR_SIZE + 4];
    let wire_len = ctrl_req.encode_into(&mut ctrl_wire).unwrap();
    assert_eq!(
        ctrl_req.check_reply(&ctrl_wire[..wire_len]),
        Ok(&req_params[..])
    );

    // 4. PRIME_EXPORT scanout geometry -> KMS commit -> GET{CRTC,CONNECTOR,ENCODER}.
    let edid = parse_edid(&edid_1080p60_fixture()).unwrap();
    let fb = ScanoutFb {
        width: 1920,
        height: 1080,
        pitch: 1920 * 4,
        size_bytes: 0x0080_0000,
        fourcc: u32::from_le_bytes(*b"XR24"),
    };
    let mut kms = ModesetState::new();
    kms.set_connected(0, Some(edid)).unwrap();
    kms.commit_modeset(0, 0, edid.preferred_mode, fb).unwrap();
    let cq = kms.query_crtc(DRM_CRTC_ID_BASE).unwrap();
    assert!(cq.enabled);
    assert_eq!(cq.connector_id, Some(DRM_CONNECTOR_ID_BASE));
    assert_eq!(cq.fb_dims, Some((1920, 1080)));
    let connq = kms.query_connector(DRM_CONNECTOR_ID_BASE).unwrap();
    assert_eq!(connq.connection, DRM_MODE_CONNECTED);
    assert_eq!(connq.active_encoder_id, DRM_ENCODER_ID_BASE);
    let encq = kms.query_encoder(DRM_ENCODER_ID_BASE).unwrap();
    assert_eq!(encq.crtc_id, DRM_CRTC_ID_BASE);
    assert!(kms.query_crtc(999).is_none());

    // 5. Parent-free leak protection, then full subtree teardown leaving 0 leaked handles.
    assert_eq!(objs.free(c, c), Err(RmObjectError::HasChildren));
    assert_eq!(objs.free(c, d), Err(RmObjectError::HasChildren));
    let freed = objs.free_client_subtree(c);
    assert_eq!(freed, 4);
    assert!(objs.is_empty());
}

#[test]
fn kms_page_flip_validation_and_disable_flow() {
    use kms::{KmsError, ModesetState, ScanoutFb, parse_edid};

    let edid = parse_edid(&edid_1080p60_fixture()).unwrap();
    let mode = edid.preferred_mode;
    let fb_a = ScanoutFb {
        width: 1920,
        height: 1080,
        pitch: 1920 * 4,
        size_bytes: 0x0080_0000,
        fourcc: u32::from_le_bytes(*b"XR24"),
    };
    let fb_b = ScanoutFb {
        width: 1920,
        height: 1080,
        pitch: 1920 * 4,
        size_bytes: 0x0090_0000,
        fourcc: u32::from_le_bytes(*b"XR24"),
    };
    let bad_fb = ScanoutFb {
        width: 1280,
        height: 720,
        pitch: 1280 * 4,
        size_bytes: 0x0040_0000,
        fourcc: u32::from_le_bytes(*b"XR24"),
    };

    let mut kms = ModesetState::new();
    // Flip on disabled CRTC or out-of-range CRTC fails closed.
    assert_eq!(kms.page_flip(0, fb_a), Err(KmsError::CrtcDisabled));
    assert_eq!(kms.page_flip(99, fb_a), Err(KmsError::BadCrtc));

    kms.set_connected(0, Some(edid)).unwrap();
    kms.commit_modeset(0, 0, mode, fb_a).unwrap();
    assert_eq!(kms.commits, 1);

    // Undersized FB rejected without mutating active CRTC or commit counter.
    assert_eq!(kms.page_flip(0, bad_fb), Err(KmsError::InvalidFramebuffer));
    assert_eq!(kms.crtcs[0].fb, Some(fb_a));
    assert_eq!(kms.commits, 1);

    // Valid flip updates FB while keeping mode & connector binding intact.
    kms.page_flip(0, fb_b).unwrap();
    assert_eq!(kms.crtcs[0].fb, Some(fb_b));
    assert_eq!(kms.crtcs[0].mode, Some(mode));
    assert_eq!(kms.crtcs[0].connector_idx, Some(0));
    assert_eq!(kms.commits, 2);

    // Disabling CRTC blocks subsequent page flips.
    kms.disable_crtc(0).unwrap();
    assert_eq!(kms.page_flip(0, fb_a), Err(KmsError::CrtcDisabled));
}
