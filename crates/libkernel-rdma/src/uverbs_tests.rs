//! Unit tests for per-file uverbs execution.

extern crate alloc;

use crate::uapi::{
    CMD_ALLOC_PD, CMD_DEALLOC_PD, CMD_GET_CONTEXT, CMD_QUERY_DEVICE, CMD_QUERY_PORT, UverbsError,
    decode_write,
};
use crate::uverbs::{FILE_MAX_PD, Outcome, PdBudget, SoftDevice, UverbsFile};
use alloc::sync::Arc;
use alloc::vec::Vec;

const RESP: u64 = 0x7000_0000;
const DEVICE_MAX_PD: u32 = 48;

fn dev() -> SoftDevice {
    SoftDevice::moss(DEVICE_MAX_PD)
}

fn new_file() -> UverbsFile {
    UverbsFile::new(Arc::new(PdBudget::new(DEVICE_MAX_PD))).unwrap()
}

fn write(command: u32, out_words: u16, body: &[u8]) -> Vec<u8> {
    let in_words = u16::try_from((8 + body.len()) / 4).unwrap();
    let mut buf = Vec::new();
    buf.extend_from_slice(&command.to_le_bytes());
    buf.extend_from_slice(&in_words.to_le_bytes());
    buf.extend_from_slice(&out_words.to_le_bytes());
    buf.extend_from_slice(body);
    buf
}

fn run(file: &mut UverbsFile, buf: &[u8]) -> Result<Outcome, UverbsError> {
    file.execute(&dev(), decode_write(buf)?)
}

fn get_context(file: &mut UverbsFile) -> Result<Outcome, UverbsError> {
    run(file, &write(CMD_GET_CONTEXT, 2, &RESP.to_le_bytes()))
}

fn query_port(file: &mut UverbsFile, port: u8) -> Result<Outcome, UverbsError> {
    let mut body = RESP.to_le_bytes().to_vec();
    body.extend_from_slice(&[port, 0, 0, 0, 0, 0, 0, 0]);
    run(file, &write(CMD_QUERY_PORT, 10, &body))
}

fn alloc_pd(file: &mut UverbsFile) -> u32 {
    match run(file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())).unwrap() {
        Outcome::Reply {
            reply,
            undo_pd: Some(handle),
        } => {
            assert_eq!(reply.bytes, handle.to_le_bytes());
            handle
        }
        other => panic!("unexpected {other:?}"),
    }
}

fn dealloc_pd(file: &mut UverbsFile, handle: u32) -> Result<Outcome, UverbsError> {
    run(file, &write(CMD_DEALLOC_PD, 0, &handle.to_le_bytes()))
}

#[test]
fn commands_need_a_context_first() {
    let mut file = new_file();
    assert_eq!(
        run(&mut file, &write(CMD_QUERY_DEVICE, 44, &RESP.to_le_bytes())),
        Err(UverbsError::Inval)
    );
    assert_eq!(query_port(&mut file, 1), Err(UverbsError::Inval));
    assert_eq!(
        run(&mut file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())),
        Err(UverbsError::Inval)
    );
    assert_eq!(
        get_context(&mut file),
        Ok(Outcome::Context {
            response: RESP,
            core_out: 8,
        })
    );
    assert!(file.has_context());
    assert_eq!(get_context(&mut file), Err(UverbsError::Inval));
}

#[test]
fn query_device_and_port_report_the_soft_device() {
    let soft = dev();
    let mut file = new_file();
    get_context(&mut file).unwrap();
    let Outcome::Reply { reply, undo_pd } =
        run(&mut file, &write(CMD_QUERY_DEVICE, 46, &RESP.to_le_bytes())).unwrap()
    else {
        panic!("QUERY_DEVICE must reply");
    };
    assert_eq!(undo_pd, None);
    assert_eq!(reply.response, RESP);
    assert_eq!(reply.bytes, soft.device.encode());
    assert_eq!(reply.zero, 8);
    assert_eq!(reply.bytes[171], 1, "phys_port_cnt");

    let Outcome::Reply { reply, .. } = query_port(&mut file, 1).unwrap() else {
        panic!("QUERY_PORT must reply");
    };
    assert_eq!(reply.bytes, soft.port.encode());
    assert_eq!(query_port(&mut file, 0), Err(UverbsError::Inval));
    assert_eq!(query_port(&mut file, 2), Err(UverbsError::Inval));
}

#[test]
fn pd_handles_are_checked_and_freed() {
    let mut file = new_file();
    get_context(&mut file).unwrap();
    let a = alloc_pd(&mut file);
    let b = alloc_pd(&mut file);
    assert_ne!(a, b);
    assert_eq!(file.pd_count(), 2);
    assert_eq!(dealloc_pd(&mut file, a), Ok(Outcome::Done));
    // Stale, never issued, and wrong-kind handles.
    assert_eq!(dealloc_pd(&mut file, a), Err(UverbsError::NoEnt));
    assert_eq!(dealloc_pd(&mut file, 0xffff_0000), Err(UverbsError::NoEnt));
    assert_eq!(dealloc_pd(&mut file, 0), Err(UverbsError::Inval));
    // The slot of `a` is reused under a new generation; `a` still names nothing.
    let c = alloc_pd(&mut file);
    assert_ne!(c, a);
    assert_eq!(c >> 16, a >> 16);
    assert_eq!(dealloc_pd(&mut file, a), Err(UverbsError::NoEnt));
    assert!(file.check_invariants());
    assert_eq!(file.pd_count(), 2);
}

#[test]
fn handles_from_another_file_name_nothing() {
    let mut first = new_file();
    let mut second = new_file();
    get_context(&mut first).unwrap();
    get_context(&mut second).unwrap();
    let pd = alloc_pd(&mut first);
    assert_eq!(dealloc_pd(&mut second, pd), Err(UverbsError::NoEnt));
    assert_eq!(first.pd_count(), 1);
}

#[test]
fn pd_limit_is_enomem() {
    let mut file = new_file();
    get_context(&mut file).unwrap();
    for _ in 0..FILE_MAX_PD {
        alloc_pd(&mut file);
    }
    assert_eq!(
        run(&mut file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())),
        Err(UverbsError::NoMem)
    );
    assert_eq!(UverbsError::NoMem.errno(), 12);
}

#[test]
fn teardown_frees_every_pd_and_the_context() {
    let mut file = new_file();
    get_context(&mut file).unwrap();
    for _ in 0..5 {
        alloc_pd(&mut file);
    }
    assert_eq!(file.live_objects(), 7);
    assert_eq!(file.teardown(), 5);
    assert_eq!(file.live_objects(), 1);
    assert!(!file.has_context());
    assert!(file.check_invariants());
    // A torn-down file can open a fresh context.
    get_context(&mut file).unwrap();
}

#[test]
fn abort_context_undoes_get_context() {
    let mut file = new_file();
    get_context(&mut file).unwrap();
    file.abort_context();
    assert!(!file.has_context());
    assert_eq!(file.live_objects(), 1);
    get_context(&mut file).unwrap();
}

#[test]
fn short_response_buffer_is_truncated_not_overrun() {
    let mut file = new_file();
    // GET_CONTEXT with udata: out_words beyond the core response goes to the provider.
    let Outcome::Context { core_out, .. } =
        run(&mut file, &write(CMD_GET_CONTEXT, 6, &RESP.to_le_bytes())).unwrap()
    else {
        panic!("GET_CONTEXT must open a context");
    };
    assert_eq!(core_out, 8);
    let reply = UverbsFile::context_reply(&dev(), 5, RESP, core_out);
    assert_eq!(reply.bytes, [5, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(reply.zero, 0);
}

#[test]
fn device_pd_budget_is_shared_and_refunded_on_teardown() {
    let budget = Arc::new(PdBudget::new(3));
    let mut first = UverbsFile::new(Arc::clone(&budget)).unwrap();
    let mut second = UverbsFile::new(Arc::clone(&budget)).unwrap();
    get_context(&mut first).unwrap();
    get_context(&mut second).unwrap();
    alloc_pd(&mut first);
    alloc_pd(&mut first);
    let pd = alloc_pd(&mut second);
    assert_eq!(budget.live(), 3);
    assert_eq!(
        run(&mut second, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())),
        Err(UverbsError::NoMem)
    );
    dealloc_pd(&mut second, pd).unwrap();
    assert_eq!(budget.live(), 2);
    // Closing the first file returns its PDs to the device.
    drop(first);
    assert_eq!(budget.live(), 0);
    for _ in 0..3 {
        alloc_pd(&mut second);
    }
    assert_eq!(budget.live(), 3);
}
