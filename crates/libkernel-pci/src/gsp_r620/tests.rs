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
