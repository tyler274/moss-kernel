//! Unit tests for per-file uverbs execution.

extern crate alloc;

use crate::uapi::{
    CMD_ALLOC_PD, CMD_CREATE_CQ, CMD_CREATE_QP, CMD_CREATE_SRQ, CMD_DEALLOC_PD, CMD_DEREG_MR,
    CMD_DESTROY_CQ, CMD_DESTROY_QP, CMD_DESTROY_SRQ, CMD_GET_CONTEXT, CMD_MODIFY_QP, CMD_POLL_CQ,
    CMD_POST_RECV, CMD_POST_SEND, CMD_POST_SRQ_RECV, CMD_QUERY_DEVICE, CMD_QUERY_PORT, CMD_REG_MR,
    UverbsError, decode_write,
};
use crate::uverbs::{
    AsyncFdSlot, FILE_MAX_PD, Outcome, PdBudget, Reply, SoftDevice, USER_MAX_PD, UndoObject,
    UserPdQuotas, UserPinQuotas, UverbsFile,
};
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use elymalloc_core::ArenaQuota;

const RESP: u64 = 0x7000_0000;
const DEVICE_MAX_PD: u32 = 48;

fn dev() -> SoftDevice {
    SoftDevice::moss(DEVICE_MAX_PD)
}

fn user(max: u32) -> Arc<ArenaQuota> {
    UserPdQuotas::new(max).quota_for(1000)
}

fn new_file() -> UverbsFile {
    UverbsFile::new(Arc::new(PdBudget::new(DEVICE_MAX_PD)), user(USER_MAX_PD)).unwrap()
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
            undo: Some(UndoObject::Pd(handle)),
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
        run(&mut file, &write(CMD_QUERY_DEVICE, 44, &RESP.to_le_bytes())).unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(query_port(&mut file, 1).unwrap_err(), UverbsError::Inval);
    assert_eq!(
        run(&mut file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())).unwrap_err(),
        UverbsError::Inval
    );
    assert!(matches!(
        get_context(&mut file),
        Ok(Outcome::Context {
            response: RESP,
            core_out: 8,
        })
    ));
    assert!(file.has_context());
    assert_eq!(get_context(&mut file).unwrap_err(), UverbsError::Inval);
}

#[test]
fn query_device_and_port_report_the_soft_device() {
    let soft = dev();
    let mut file = new_file();
    get_context(&mut file).unwrap();
    let Outcome::Reply { reply, undo } =
        run(&mut file, &write(CMD_QUERY_DEVICE, 46, &RESP.to_le_bytes())).unwrap()
    else {
        panic!("QUERY_DEVICE must reply");
    };
    assert_eq!(undo, None);
    assert_eq!(reply.response, RESP);
    assert_eq!(reply.bytes, soft.device.encode());
    assert_eq!(reply.zero, 8);
    assert_eq!(reply.bytes[171], 1, "phys_port_cnt");

    let Outcome::Reply { reply, .. } = query_port(&mut file, 1).unwrap() else {
        panic!("QUERY_PORT must reply");
    };
    assert_eq!(reply.bytes, soft.port.encode());
    assert_eq!(reply.bytes[26], 1, "state IB_PORT_DOWN");
    assert_eq!(reply.bytes[37], 2, "link_layer Ethernet");
    assert_eq!(query_port(&mut file, 0).unwrap_err(), UverbsError::Inval);
    assert_eq!(query_port(&mut file, 2).unwrap_err(), UverbsError::Inval);
}

#[test]
fn pd_handles_are_checked_and_freed() {
    let mut file = new_file();
    get_context(&mut file).unwrap();
    let a = alloc_pd(&mut file);
    let b = alloc_pd(&mut file);
    assert_ne!(a, b);
    assert_eq!(file.pd_count(), 2);
    assert!(matches!(dealloc_pd(&mut file, a), Ok(Outcome::Done)));
    // Stale, never issued, and wrong-kind handles.
    assert_eq!(dealloc_pd(&mut file, a).unwrap_err(), UverbsError::NoEnt);
    assert_eq!(
        dealloc_pd(&mut file, 0xffff_0000).unwrap_err(),
        UverbsError::NoEnt
    );
    assert_eq!(dealloc_pd(&mut file, 0).unwrap_err(), UverbsError::Inval);
    // The slot of `a` is reused under a new generation; `a` still names nothing.
    let c = alloc_pd(&mut file);
    assert_ne!(c, a);
    assert_eq!(c >> 16, a >> 16);
    assert_eq!(dealloc_pd(&mut file, a).unwrap_err(), UverbsError::NoEnt);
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
    assert_eq!(dealloc_pd(&mut second, pd).unwrap_err(), UverbsError::NoEnt);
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
        run(&mut file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())).unwrap_err(),
        UverbsError::NoMem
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
    let mut first = UverbsFile::new(Arc::clone(&budget), user(USER_MAX_PD)).unwrap();
    let mut second = UverbsFile::new(Arc::clone(&budget), user(USER_MAX_PD)).unwrap();
    get_context(&mut first).unwrap();
    get_context(&mut second).unwrap();
    alloc_pd(&mut first);
    alloc_pd(&mut first);
    let pd = alloc_pd(&mut second);
    assert_eq!(budget.live(), 3);
    assert_eq!(
        run(&mut second, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes())).unwrap_err(),
        UverbsError::NoMem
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

/// A process fd table with Linux reservation semantics: a reserved number is neither
/// visible to lookups and `close` nor handed out again until installed or released.
#[derive(Default)]
struct FakeFdTable {
    entries: Vec<Option<&'static str>>,
    reserved: Vec<usize>,
}

impl FakeFdTable {
    fn lowest_free(&self) -> usize {
        (0..)
            .find(|&i| {
                !self.reserved.contains(&i) && self.entries.get(i).is_none_or(Option::is_none)
            })
            .unwrap()
    }

    fn open(&mut self, name: &'static str) -> usize {
        let fd = self.lowest_free();
        if fd >= self.entries.len() {
            self.entries.resize(fd + 1, None);
        }
        self.entries[fd] = Some(name);
        fd
    }

    fn close(&mut self, fd: usize) -> bool {
        self.entries.get_mut(fd).and_then(Option::take).is_some()
    }

    fn get(&self, fd: usize) -> Option<&'static str> {
        self.entries.get(fd).copied().flatten()
    }
}

struct FakeSlot {
    table: Rc<RefCell<FakeFdTable>>,
    fd: Option<usize>,
}

impl AsyncFdSlot for FakeSlot {
    type Error = UverbsError;

    fn reserve(&mut self) -> Result<u32, UverbsError> {
        let mut table = self.table.borrow_mut();
        let fd = table.lowest_free();
        if fd >= 8 {
            return Err(UverbsError::NoMem);
        }
        table.reserved.push(fd);
        self.fd = Some(fd);
        Ok(fd as u32)
    }

    fn publish(mut self) {
        let fd = self.fd.take().unwrap();
        let mut table = self.table.borrow_mut();
        table.reserved.retain(|&r| r != fd);
        if fd >= table.entries.len() {
            table.entries.resize(fd + 1, None);
        }
        table.entries[fd] = Some("async");
    }
}

impl Drop for FakeSlot {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            self.table.borrow_mut().reserved.retain(|&r| r != fd);
        }
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("test future must not block"),
    }
}

fn finish(
    file: &mut UverbsFile,
    table: &Rc<RefCell<FakeFdTable>>,
    copy: impl FnOnce(Reply) -> Result<(), UverbsError>,
) -> Result<(), UverbsError> {
    let Outcome::Context { response, core_out } = get_context(file).unwrap() else {
        panic!("GET_CONTEXT must open a context");
    };
    let slot = FakeSlot {
        table: Rc::clone(table),
        fd: None,
    };
    block_on(
        file.finish_context(&dev(), response, core_out, slot, |reply| {
            core::future::ready(copy(reply))
        }),
    )
}

#[test]
fn get_context_publishes_the_fd_only_after_the_copy() {
    let table = Rc::new(RefCell::new(FakeFdTable::default()));
    for name in ["stdin", "stdout", "stderr"] {
        table.borrow_mut().open(name);
    }
    let mut file = new_file();
    let seen = finish(&mut file, &table, |reply| {
        // While the response is in flight the number names nothing.
        assert_eq!(reply.bytes[..4], 3u32.to_le_bytes());
        assert_eq!(table.borrow().get(3), None);
        Ok(())
    });
    assert_eq!(seen, Ok(()));
    assert_eq!(table.borrow().get(3), Some("async"));
    assert!(table.borrow().reserved.is_empty());
    assert!(file.has_context());
}

#[test]
fn faulting_get_context_copy_leaves_other_fds_untouched() {
    let table = Rc::new(RefCell::new(FakeFdTable::default()));
    for name in ["stdin", "stdout", "stderr"] {
        table.borrow_mut().open(name);
    }
    let mut file = new_file();
    let result = finish(&mut file, &table, |reply| {
        let fd = u32::from_le_bytes(reply.bytes[..4].try_into().unwrap()) as usize;
        assert_eq!(fd, 3);
        // Another thread races the copy: it cannot close the reserved number, and a file
        // it opens gets a different one.
        let mut other = table.borrow_mut();
        assert!(!other.close(fd));
        assert_eq!(other.open("other"), 4);
        drop(other);
        // The response copy faults.
        Err(UverbsError::Fault)
    });
    assert_eq!(result, Err(UverbsError::Fault));
    let table = table.borrow();
    assert_eq!(table.get(0), Some("stdin"));
    assert_eq!(table.get(1), Some("stdout"));
    assert_eq!(table.get(2), Some("stderr"));
    assert_eq!(table.get(3), None, "no async fd was ever visible");
    assert_eq!(table.get(4), Some("other"));
    assert!(table.reserved.is_empty(), "the reservation is released");
    drop(table);
    assert!(!file.has_context());
    assert_eq!(file.live_objects(), 1);
    // The file can retry GET_CONTEXT, and the freed number is reused.
    let retry = Rc::new(RefCell::new(FakeFdTable::default()));
    assert_eq!(finish(&mut file, &retry, |_| Ok(())), Ok(()));
    assert_eq!(retry.borrow().get(0), Some("async"));
}

#[test]
fn get_context_with_no_free_fd_undoes_the_context() {
    let table = Rc::new(RefCell::new(FakeFdTable::default()));
    for _ in 0..8 {
        table.borrow_mut().open("busy");
    }
    let mut file = new_file();
    let result = finish(&mut file, &table, |_| panic!("nothing to copy"));
    assert_eq!(result, Err(UverbsError::NoMem));
    assert!(!file.has_context());
    assert!(table.borrow().reserved.is_empty());
}

#[test]
fn cancelled_get_context_copy_releases_fd_and_tears_down_context() {
    let table = Rc::new(RefCell::new(FakeFdTable::default()));
    for name in ["stdin", "stdout", "stderr"] {
        table.borrow_mut().open(name);
    }
    let mut file = new_file();
    let Outcome::Context { response, core_out } = get_context(&mut file).unwrap() else {
        panic!("GET_CONTEXT must open a context");
    };
    let slot = FakeSlot {
        table: Rc::clone(&table),
        fd: None,
    };
    let soft = dev();
    {
        let fut = file.finish_context(&soft, response, core_out, slot, |_reply| {
            core::future::pending::<Result<(), UverbsError>>()
        });
        let mut fut = pin!(fut);
        let poll = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(poll, Poll::Pending);
        assert_eq!(table.borrow().reserved, vec![3]);
        assert_eq!(table.borrow().get(3), None);
        // Dropping `fut` cancels GET_CONTEXT mid-copy.
    }
    assert!(table.borrow().reserved.is_empty(), "reservation released");
    assert_eq!(table.borrow().get(3), None, "no async fd was installed");
    assert!(!file.has_context(), "context torn down on cancellation");
    assert_eq!(file.live_objects(), 1);
    assert_eq!(finish(&mut file, &table, |_| Ok(())), Ok(()));
    assert_eq!(table.borrow().get(3), Some("async"));
}

fn try_alloc(file: &mut UverbsFile) -> Result<Outcome, UverbsError> {
    run(file, &write(CMD_ALLOC_PD, 1, &RESP.to_le_bytes()))
}

#[test]
fn user_pd_quota_is_shared_by_a_users_files_and_is_eagain() {
    let budget = Arc::new(PdBudget::new(64));
    let mut users = UserPdQuotas::new(4);
    let mut a = UverbsFile::new(Arc::clone(&budget), users.quota_for(1000)).unwrap();
    let mut b = UverbsFile::new(Arc::clone(&budget), users.quota_for(1000)).unwrap();
    get_context(&mut a).unwrap();
    get_context(&mut b).unwrap();
    for _ in 0..2 {
        alloc_pd(&mut a);
        alloc_pd(&mut b);
    }
    assert_eq!(try_alloc(&mut a).unwrap_err(), UverbsError::Again);
    assert_eq!(try_alloc(&mut b).unwrap_err(), UverbsError::Again);
    assert_eq!(UverbsError::Again.errno(), 11);
    // A refused charge takes nothing from the device budget.
    assert_eq!(budget.live(), 4);
    assert_eq!(users.users(), 1);
}

#[test]
fn one_users_pd_flood_does_not_block_another_user() {
    let budget = Arc::new(PdBudget::new(16));
    let mut users = UserPdQuotas::new(8);
    let mut flooder = Vec::new();
    loop {
        let mut file = UverbsFile::new(Arc::clone(&budget), users.quota_for(1000)).unwrap();
        get_context(&mut file).unwrap();
        let mut n = 0;
        while try_alloc(&mut file).is_ok() {
            n += 1;
        }
        flooder.push(file);
        if n == 0 {
            break;
        }
    }
    assert_eq!(budget.live(), 8, "the flooder is held to its quota");
    let mut other = UverbsFile::new(Arc::clone(&budget), users.quota_for(1001)).unwrap();
    get_context(&mut other).unwrap();
    for _ in 0..8 {
        alloc_pd(&mut other);
    }
    assert_eq!(try_alloc(&mut other).unwrap_err(), UverbsError::Again);
    assert_eq!(budget.live(), 16);
    assert_eq!(users.users(), 2);
}

#[test]
fn device_budget_still_caps_every_user_with_enomem() {
    let budget = Arc::new(PdBudget::new(6));
    let mut users = UserPdQuotas::new(4);
    let mut a = UverbsFile::new(Arc::clone(&budget), users.quota_for(1)).unwrap();
    let mut b = UverbsFile::new(Arc::clone(&budget), users.quota_for(2)).unwrap();
    get_context(&mut a).unwrap();
    get_context(&mut b).unwrap();
    let first = alloc_pd(&mut a);
    for _ in 0..3 {
        alloc_pd(&mut a);
    }
    alloc_pd(&mut b);
    alloc_pd(&mut b);
    assert_eq!(try_alloc(&mut b).unwrap_err(), UverbsError::NoMem);
    // The refused device charge refunded b's user charge, so b can use a freed device slot.
    dealloc_pd(&mut a, first).unwrap();
    alloc_pd(&mut b);
    assert_eq!(try_alloc(&mut b).unwrap_err(), UverbsError::NoMem);
    assert_eq!(budget.live(), 6);
}

#[test]
fn dealloc_pd_releases_the_user_quota() {
    let budget = Arc::new(PdBudget::new(64));
    let mut users = UserPdQuotas::new(2);
    let quota = users.quota_for(1000);
    let mut file = UverbsFile::new(Arc::clone(&budget), Arc::clone(&quota)).unwrap();
    get_context(&mut file).unwrap();
    let a = alloc_pd(&mut file);
    alloc_pd(&mut file);
    assert_eq!(try_alloc(&mut file).unwrap_err(), UverbsError::Again);
    dealloc_pd(&mut file, a).unwrap();
    assert_eq!(quota.stats().live_bytes, 1);
    alloc_pd(&mut file);
    assert_eq!(quota.stats().live_bytes, 2);
    // A failed DEALLOC_PD refunds nothing.
    assert_eq!(dealloc_pd(&mut file, a).unwrap_err(), UverbsError::NoEnt);
    assert_eq!(quota.stats().live_bytes, 2);
}

#[test]
fn teardown_and_close_release_the_user_quota() {
    let budget = Arc::new(PdBudget::new(64));
    let mut users = UserPdQuotas::new(3);
    let quota = users.quota_for(1000);
    let mut file = UverbsFile::new(Arc::clone(&budget), users.quota_for(1000)).unwrap();
    get_context(&mut file).unwrap();
    for _ in 0..3 {
        alloc_pd(&mut file);
    }
    assert_eq!(file.teardown(), 3);
    assert_eq!(quota.stats().live_bytes, 0);
    assert_eq!(budget.live(), 0);

    get_context(&mut file).unwrap();
    for _ in 0..3 {
        alloc_pd(&mut file);
    }
    // Dropping the file is close(2) without DEALLOC_PD.
    drop(file);
    assert_eq!(quota.stats().live_bytes, 0);
    let mut next = UverbsFile::new(Arc::clone(&budget), users.quota_for(1000)).unwrap();
    get_context(&mut next).unwrap();
    for _ in 0..3 {
        alloc_pd(&mut next);
    }
    assert_eq!(try_alloc(&mut next).unwrap_err(), UverbsError::Again);
}

#[test]
fn quotas_of_closed_users_are_dropped() {
    let budget = Arc::new(PdBudget::new(64));
    let mut users = UserPdQuotas::new(2);
    let file = UverbsFile::new(Arc::clone(&budget), users.quota_for(7)).unwrap();
    assert_eq!(users.users(), 1);
    drop(file);
    assert_eq!(users.users(), 0);
    let held = users.quota_for(8);
    assert_eq!(users.users(), 1);
    drop(held);
}

fn reg_mr_cmd(pd: u32, start: u64, length: u64, hca_va: u64, access: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&start.to_le_bytes());
    body.extend_from_slice(&length.to_le_bytes());
    body.extend_from_slice(&hca_va.to_le_bytes());
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&access.to_le_bytes());
    write(CMD_REG_MR, 3, &body)
}

fn create_cq_cmd(cqe: u32, comp_channel: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&0x55aa_u64.to_le_bytes());
    body.extend_from_slice(&cqe.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&comp_channel.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write(CMD_CREATE_CQ, 2, &body)
}

fn create_qp_cmd(pd: u32, send_cq: u32, recv_cq: u32, qp_type: u8, sq_sig_all: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&0x1234_u64.to_le_bytes());
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&send_cq.to_le_bytes());
    body.extend_from_slice(&recv_cq.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // srq_handle
    body.extend_from_slice(&16u32.to_le_bytes()); // max_send_wr
    body.extend_from_slice(&16u32.to_le_bytes()); // max_recv_wr
    body.extend_from_slice(&4u32.to_le_bytes()); // max_send_sge
    body.extend_from_slice(&4u32.to_le_bytes()); // max_recv_sge
    body.extend_from_slice(&0u32.to_le_bytes()); // max_inline_data
    body.push(sq_sig_all);
    body.push(qp_type);
    body.push(0); // is_srq
    body.push(0); // reserved
    write(CMD_CREATE_QP, 8, &body)
}

fn post_send_cmd(
    qp: u32,
    wr_id: u64,
    opcode: u32,
    send_flags: u32,
    imm: u32,
    remote: (u64, u32),
    sges: &[(u64, u32, u32)],
) -> Vec<u8> {
    let (remote_addr, remote_rkey) = remote;
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&qp.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // wr_count
    body.extend_from_slice(&(sges.len() as u32).to_le_bytes());
    body.extend_from_slice(&(crate::loopback::SEND_WR_SIZE as u32).to_le_bytes());
    // ib_uverbs_send_wr (56 bytes)
    body.extend_from_slice(&wr_id.to_le_bytes());
    body.extend_from_slice(&(sges.len() as u32).to_le_bytes());
    body.extend_from_slice(&opcode.to_le_bytes());
    body.extend_from_slice(&send_flags.to_le_bytes());
    body.extend_from_slice(&imm.to_le_bytes());
    body.extend_from_slice(&remote_addr.to_le_bytes());
    body.extend_from_slice(&remote_rkey.to_le_bytes());
    body.extend_from_slice(&[0u8; 20]);
    for &(addr, len, lkey) in sges {
        body.extend_from_slice(&addr.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&lkey.to_le_bytes());
    }
    write(CMD_POST_SEND, 1, &body)
}

fn poll_cq_cmd(cq: u32, ne: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&cq.to_le_bytes());
    body.extend_from_slice(&ne.to_le_bytes());
    let out_words = ((8 + ne as usize * crate::loopback::WC_SIZE) / 4) as u16;
    write(CMD_POLL_CQ, out_words, &body)
}

fn destroy_cq_cmd(cq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&cq.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write(CMD_DESTROY_CQ, 2, &body)
}

fn destroy_qp_cmd(qp: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&qp.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write(CMD_DESTROY_QP, 1, &body)
}

fn create_srq_cmd(pd: u32, max_wr: u32, max_sge: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&0x7777_u64.to_le_bytes());
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&max_wr.to_le_bytes());
    body.extend_from_slice(&max_sge.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write(CMD_CREATE_SRQ, 4, &body)
}

fn destroy_srq_cmd(srq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&srq.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    write(CMD_DESTROY_SRQ, 1, &body)
}

fn create_qp_with_srq_cmd(pd: u32, send_cq: u32, recv_cq: u32, srq: u32, qp_type: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&0x1234_u64.to_le_bytes());
    body.extend_from_slice(&pd.to_le_bytes());
    body.extend_from_slice(&send_cq.to_le_bytes());
    body.extend_from_slice(&recv_cq.to_le_bytes());
    body.extend_from_slice(&srq.to_le_bytes());
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&16u32.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&4u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(0); // sq_sig_all
    body.push(qp_type);
    body.push(1); // is_srq
    body.push(0); // reserved
    write(CMD_CREATE_QP, 8, &body)
}

fn modify_qp_cmd(
    qp: u32,
    attr_mask: u32,
    qp_state: u8,
    cur_qp_state: u8,
    dest_qpn: u32,
) -> Vec<u8> {
    let mut body = alloc::vec![0u8; 112];
    body[64..68].copy_from_slice(&qp.to_le_bytes());
    body[68..72].copy_from_slice(&attr_mask.to_le_bytes());
    body[84..88].copy_from_slice(&dest_qpn.to_le_bytes());
    body[96] = qp_state;
    body[97] = cur_qp_state;
    body[104] = 1; // port_num
    write(CMD_MODIFY_QP, 0, &body)
}

fn transition_to_rts(file: &mut UverbsFile, qp: u32, dest_qpn: u32) {
    use crate::loopback::{
        IB_QP_DEST_QPN, IB_QP_PORT, IB_QP_STATE, IB_QPS_INIT, IB_QPS_RTR, IB_QPS_RTS,
    };
    run(
        file,
        &modify_qp_cmd(qp, IB_QP_STATE | IB_QP_PORT, IB_QPS_INIT, 0, 0),
    )
    .unwrap();
    let rtr_mask = IB_QP_STATE | if dest_qpn != 0 { IB_QP_DEST_QPN } else { 0 };
    run(file, &modify_qp_cmd(qp, rtr_mask, IB_QPS_RTR, 0, dest_qpn)).unwrap();
    run(file, &modify_qp_cmd(qp, IB_QP_STATE, IB_QPS_RTS, 0, 0)).unwrap();
}

fn post_recv_cmd(cmd_id: u32, handle: u32, wr_id: u64, sges: &[(u64, u32, u32)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&RESP.to_le_bytes());
    body.extend_from_slice(&handle.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&(sges.len() as u32).to_le_bytes());
    body.extend_from_slice(&(crate::loopback::RECV_WR_SIZE as u32).to_le_bytes());
    // ib_uverbs_recv_wr (16 bytes)
    body.extend_from_slice(&wr_id.to_le_bytes());
    body.extend_from_slice(&(sges.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    for &(addr, len, lkey) in sges {
        body.extend_from_slice(&addr.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&lkey.to_le_bytes());
    }
    write(cmd_id, 1, &body)
}

fn u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn u64_le(bytes: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[off..off + 8]);
    u64::from_le_bytes(b)
}

#[test]
fn mr_cq_qp_loopback_lifecycle_and_dag_order() {
    use crate::access::Access;
    use crate::loopback::{
        IB_QPT_RC, IB_SEND_SIGNALED, IB_WC_RDMA_READ, IB_WC_RDMA_WRITE, IB_WC_RECV_RDMA_WITH_IMM,
        IB_WC_SEND, IB_WC_SUCCESS, IB_WC_WITH_IMM, IB_WR_RDMA_READ, IB_WR_RDMA_WRITE,
        IB_WR_RDMA_WRITE_WITH_IMM, IB_WR_SEND,
    };

    let mut file = new_file();
    get_context(&mut file).unwrap();

    // Context-scoped CQ can be created before ALLOC_PD, matching Linux ib_uverbs_create_cq.
    let Outcome::Reply { reply, undo } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!("CREATE_CQ must reply");
    };
    let send_cq = u32_le(&reply.bytes, 0);
    assert_eq!(u32_le(&reply.bytes, 4), 8);
    assert_eq!(undo, Some(UndoObject::Cq(send_cq)));

    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!("CREATE_CQ must reply");
    };
    let recv_cq = u32_le(&reply.bytes, 0);

    let pd = alloc_pd(&mut file);
    let access = (Access::LOCAL_WRITE | Access::REMOTE_READ | Access::REMOTE_WRITE).bits();
    let Outcome::Reply { reply, undo } =
        run(&mut file, &reg_mr_cmd(pd, 0x10_0000, 4096, 0, access)).unwrap()
    else {
        panic!("REG_MR must reply");
    };
    let mr = u32_le(&reply.bytes, 0);
    let lkey = u32_le(&reply.bytes, 4);
    let rkey = u32_le(&reply.bytes, 8);
    assert_eq!(lkey, mr);
    assert_eq!(rkey, mr);
    assert_eq!(undo, Some(UndoObject::Mr(mr)));
    assert_eq!(file.memlock_pinned_pages(), 1);
    assert_eq!(file.pin_quota_used_bytes(), 4096);

    // PD cannot be destroyed while MR exists.
    assert_eq!(dealloc_pd(&mut file, pd).unwrap_err(), UverbsError::Busy);

    let Outcome::Reply { reply, undo } = run(
        &mut file,
        &create_qp_cmd(pd, send_cq, recv_cq, IB_QPT_RC, 0),
    )
    .unwrap() else {
        panic!("CREATE_QP must reply");
    };
    let qp = u32_le(&reply.bytes, 0);
    let qpn = u32_le(&reply.bytes, 4);
    assert_eq!(qpn, 1);
    assert_eq!(undo, Some(UndoObject::Qp(qp)));

    // CQs cannot be destroyed while QP references them.
    assert_eq!(
        run(&mut file, &destroy_cq_cmd(send_cq)).unwrap_err(),
        UverbsError::Busy
    );
    assert_eq!(
        run(&mut file, &destroy_cq_cmd(recv_cq)).unwrap_err(),
        UverbsError::Busy
    );

    // POST_SEND is rejected before RTS, then allowed after RESET -> INIT -> RTR -> RTS.
    let sge = &[(0x10_0000u64, 64u32, lkey)];
    assert_eq!(
        run(
            &mut file,
            &post_send_cmd(qp, 0x101, IB_WR_SEND, IB_SEND_SIGNALED, 0, (0, 0), sge),
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    transition_to_rts(&mut file, qp, 0);

    // POST_SEND: signaled SEND, unsignaled RDMA_WRITE, signaled RDMA_WRITE_WITH_IMM, RDMA_READ.
    let Outcome::PostSend(prep_send) = run(
        &mut file,
        &post_send_cmd(qp, 0x101, IB_WR_SEND, IB_SEND_SIGNALED, 0, (0, 0), sge),
    )
    .unwrap() else {
        panic!("POST_SEND must return PreparedSend");
    };
    assert_eq!(prep_send.wrs[0].frame.bth.psn, 0);
    file.complete_post_send(prep_send).unwrap();

    // Unsignaled write should produce no send CQE.
    let Outcome::PostSend(prep_wr) = run(
        &mut file,
        &post_send_cmd(qp, 0x102, IB_WR_RDMA_WRITE, 0, 0, (0x10_0100, rkey), sge),
    )
    .unwrap() else {
        panic!("POST_SEND must return PreparedSend");
    };
    assert_eq!(prep_wr.wrs[0].frame.bth.psn, 1);
    assert!(prep_wr.wrs[0].frame.reth.is_some());
    file.complete_post_send(prep_wr).unwrap();

    // RDMA_WRITE_WITH_IMM emits both send CQE (when signaled) and recv CQE with imm.
    let Outcome::PostSend(prep_imm) = run(
        &mut file,
        &post_send_cmd(
            qp,
            0x103,
            IB_WR_RDMA_WRITE_WITH_IMM,
            IB_SEND_SIGNALED,
            0xdead_beefu32,
            (0x10_0200, rkey),
            sge,
        ),
    )
    .unwrap() else {
        panic!("POST_SEND must return PreparedSend");
    };
    file.complete_post_send(prep_imm).unwrap();

    let Outcome::PostSend(prep_rd) = run(
        &mut file,
        &post_send_cmd(
            qp,
            0x104,
            IB_WR_RDMA_READ,
            IB_SEND_SIGNALED,
            0,
            (0x10_0300, rkey),
            sge,
        ),
    )
    .unwrap() else {
        panic!("POST_SEND must return PreparedSend");
    };
    file.complete_post_send(prep_rd).unwrap();

    // Poll send CQ: expects 3 completions (SEND, RDMA_WRITE, RDMA_READ).
    let Outcome::Reply { reply, .. } = run(&mut file, &poll_cq_cmd(send_cq, 4)).unwrap() else {
        panic!("POLL_CQ must reply");
    };
    assert_eq!(u32_le(&reply.bytes, 0), 3);
    assert_eq!(u64_le(&reply.bytes, 8), 0x101);
    assert_eq!(u32_le(&reply.bytes, 16), IB_WC_SUCCESS);
    assert_eq!(u32_le(&reply.bytes, 20), IB_WC_SEND);
    assert_eq!(u64_le(&reply.bytes, 8 + 48), 0x103);
    assert_eq!(u32_le(&reply.bytes, 20 + 48), IB_WC_RDMA_WRITE);
    assert_eq!(u64_le(&reply.bytes, 8 + 96), 0x104);
    assert_eq!(u32_le(&reply.bytes, 20 + 96), IB_WC_RDMA_READ);

    // Poll recv CQ: expects 1 RECV_RDMA_WITH_IMM completion carrying immediate data.
    let Outcome::Reply { reply, .. } = run(&mut file, &poll_cq_cmd(recv_cq, 4)).unwrap() else {
        panic!("POLL_CQ must reply");
    };
    assert_eq!(u32_le(&reply.bytes, 0), 1);
    assert_eq!(u32_le(&reply.bytes, 20), IB_WC_RECV_RDMA_WITH_IMM);
    assert_eq!(u32_le(&reply.bytes, 32), 0xdead_beef);
    assert_eq!(u32_le(&reply.bytes, 44), IB_WC_WITH_IMM);

    // Tear down in DAG order.
    assert!(run(&mut file, &destroy_qp_cmd(qp)).is_ok());
    assert!(run(&mut file, &destroy_cq_cmd(send_cq)).is_ok());
    assert!(run(&mut file, &destroy_cq_cmd(recv_cq)).is_ok());
    assert!(matches!(
        run(&mut file, &write(CMD_DEREG_MR, 0, &mr.to_le_bytes())),
        Ok(Outcome::Done)
    ));
    assert_eq!(file.memlock_pinned_pages(), 0);
    assert_eq!(file.pin_quota_used_bytes(), 0);
    assert!(matches!(dealloc_pd(&mut file, pd), Ok(Outcome::Done)));
    assert!(file.check_invariants());
}

#[test]
fn rt_m3_pin_quota_enforces_memlock_cap_ipc_lock_and_partition_cap() {
    use crate::access::Access;
    use crate::quota::{PAGE_SIZE, PinLimits};

    let budget = Arc::new(PdBudget::new(16));
    let mut pd_quotas = UserPdQuotas::new(16);
    let mut pin_quotas = UserPinQuotas::new(3 * PAGE_SIZE as usize);
    let (memlock, partition) = pin_quotas.quota_for(7, 1000);
    let mut file = UverbsFile::with_pin_quota(
        Arc::clone(&budget),
        pd_quotas.quota_for(1000),
        Arc::clone(&memlock),
        Arc::clone(&partition),
        PinLimits {
            memlock_bytes: Some(2 * PAGE_SIZE),
            cap_ipc_lock: false,
        },
    )
    .unwrap();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let access = Access::LOCAL_WRITE.bits();

    // 3 pages fails RLIMIT_MEMLOCK (2 pages) with ENOMEM and leaves counters zero.
    assert_eq!(
        run(
            &mut file,
            &reg_mr_cmd(pd, 0x10_0000, 3 * PAGE_SIZE, 0, access)
        )
        .unwrap_err(),
        UverbsError::NoMem
    );
    assert_eq!(memlock.pinned_pages(), 0);
    assert_eq!(partition.stats().live_bytes, 0);

    // CAP_IPC_LOCK bypasses RLIMIT_MEMLOCK (2 pages) but still respects partition ArenaQuota (3 pages).
    file.set_pin_limits(PinLimits {
        memlock_bytes: Some(2 * PAGE_SIZE),
        cap_ipc_lock: true,
    });
    assert!(
        run(
            &mut file,
            &reg_mr_cmd(pd, 0x10_0000, 3 * PAGE_SIZE, 0, access)
        )
        .is_ok()
    );
    assert_eq!(memlock.pinned_pages(), 3);
    assert_eq!(partition.stats().live_bytes, 3 * PAGE_SIZE as usize);

    // A 4th page hits the partition ArenaQuota cap even with CAP_IPC_LOCK.
    assert_eq!(
        run(&mut file, &reg_mr_cmd(pd, 0x20_0000, PAGE_SIZE, 0, access)).unwrap_err(),
        UverbsError::NoMem
    );

    // Teardown destroys MR first, refunding both memlock and partition ArenaQuota.
    assert_eq!(file.teardown(), 1);
    assert_eq!(memlock.pinned_pages(), 0);
    assert_eq!(partition.stats().live_bytes, 0);
}

#[test]
fn post_send_holds_dma_ticket_and_rejects_cross_pd_and_missing_access() {
    use crate::access::Access;
    use crate::loopback::{IB_QPT_RC, IB_SEND_SIGNALED, IB_WR_RDMA_READ, IB_WR_RDMA_WRITE};

    let mut file = new_file();
    get_context(&mut file).unwrap();
    let pd1 = alloc_pd(&mut file);
    let pd2 = alloc_pd(&mut file);
    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(4, -1)).unwrap() else {
        panic!();
    };
    let cq = u32_le(&reply.bytes, 0);

    let rw = (Access::LOCAL_WRITE | Access::REMOTE_READ | Access::REMOTE_WRITE).bits();
    let ro = 0u32;
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd1, 0x10_0000, 4096, 0, rw)).unwrap()
    else {
        panic!();
    };
    let mr1 = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd1, 0x20_0000, 4096, 0, ro)).unwrap()
    else {
        panic!();
    };
    let mr_ro = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd2, 0x30_0000, 4096, 0, rw)).unwrap()
    else {
        panic!();
    };
    let mr_pd2 = u32_le(&reply.bytes, 0);

    let Outcome::Reply { reply, .. } =
        run(&mut file, &create_qp_cmd(pd1, cq, cq, IB_QPT_RC, 1)).unwrap()
    else {
        panic!();
    };
    let qp = u32_le(&reply.bytes, 0);
    transition_to_rts(&mut file, qp, 0);

    // Cross-PD remote key rejected.
    assert_eq!(
        run(
            &mut file,
            &post_send_cmd(
                qp,
                1,
                IB_WR_RDMA_WRITE,
                0,
                0,
                (0x30_0000, mr_pd2),
                &[(0x10_0000, 16, mr1)],
            )
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    // RDMA_READ into read-only local MR rejected with EACCES.
    assert_eq!(
        run(
            &mut file,
            &post_send_cmd(
                qp,
                2,
                IB_WR_RDMA_READ,
                0,
                0,
                (0x10_0000, mr1),
                &[(0x20_0000, 16, mr_ro)],
            )
        )
        .unwrap_err(),
        UverbsError::Access
    );
    // While PreparedSend holds its DmaTicket, DEREG_MR fails with EBUSY and keeps MR alive.
    let Outcome::PostSend(prep) = run(
        &mut file,
        &post_send_cmd(
            qp,
            3,
            IB_WR_RDMA_WRITE,
            IB_SEND_SIGNALED,
            0,
            (0x10_0000, mr1),
            &[(0x10_0000, 16, mr1)],
        ),
    )
    .unwrap() else {
        panic!();
    };
    assert_eq!(
        run(&mut file, &write(CMD_DEREG_MR, 0, &mr1.to_le_bytes())).unwrap_err(),
        UverbsError::Busy
    );
    file.complete_post_send(prep).unwrap();
    // After completion releases the ticket, MR is already revoked and deregisters cleanly.
    assert!(matches!(
        run(&mut file, &write(CMD_DEREG_MR, 0, &mr1.to_le_bytes())),
        Ok(Outcome::Done)
    ));
    assert!(file.check_invariants());
}

#[test]
fn undo_and_requeue_leave_no_leaked_resources_or_lost_completions() {
    use crate::access::Access;
    use crate::loopback::{IB_QPT_RC, IB_WR_SEND};

    let mut file = new_file();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let Outcome::Reply { reply, undo } = run(
        &mut file,
        &reg_mr_cmd(pd, 0x10_0000, 4096, 0, Access::LOCAL_WRITE.bits()),
    )
    .unwrap() else {
        panic!();
    };
    let mr = u32_le(&reply.bytes, 0);
    file.undo(undo.unwrap());
    assert_eq!(file.mr_count(), 0);
    assert_eq!(file.memlock_pinned_pages(), 0);
    assert_eq!(file.pin_quota_used_bytes(), 0);

    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(4, -1)).unwrap() else {
        panic!();
    };
    let cq = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } = run(
        &mut file,
        &reg_mr_cmd(pd, 0x10_0000, 4096, 0, Access::LOCAL_WRITE.bits()),
    )
    .unwrap() else {
        panic!();
    };
    let mr2 = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } =
        run(&mut file, &create_qp_cmd(pd, cq, cq, IB_QPT_RC, 1)).unwrap()
    else {
        panic!();
    };
    let qp = u32_le(&reply.bytes, 0);
    transition_to_rts(&mut file, qp, 0);

    let Outcome::PostSend(prep) = run(
        &mut file,
        &post_send_cmd(qp, 0xabc, IB_WR_SEND, 0, 0, (0, 0), &[(0x10_0000, 8, mr2)]),
    )
    .unwrap() else {
        panic!();
    };
    file.complete_post_send(prep).unwrap();

    // Poll then requeue simulates a mid-copy page fault in uverbs.rs.
    let (_, wcs) = file
        .poll_cq(cq, 1, RESP, 8 + crate::loopback::WC_SIZE)
        .unwrap();
    assert_eq!(wcs.len(), 1);
    assert_eq!(wcs[0].wr_id, 0xabc);
    file.requeue_cq(cq, &wcs);
    let (_, wcs2) = file
        .poll_cq(cq, 1, RESP, 8 + crate::loopback::WC_SIZE)
        .unwrap();
    assert_eq!(wcs2, wcs);
    assert_eq!(mr, mr); // silence unused warning if any
}

#[test]
fn modify_qp_state_machine_and_two_qp_post_recv_loopback_e2e() {
    use crate::access::Access;
    use crate::loopback::{
        IB_QP_CUR_STATE, IB_QP_PORT, IB_QP_STATE, IB_QPS_INIT, IB_QPS_RESET, IB_QPS_RTR,
        IB_QPS_RTS, IB_QPT_RC, IB_SEND_SIGNALED, IB_WC_RECV, IB_WC_SEND, IB_WC_WITH_IMM,
        IB_WR_SEND_WITH_IMM, LoopbackCopyOp,
    };

    let mut file = new_file();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!();
    };
    let send_cq = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!();
    };
    let recv_cq = u32_le(&reply.bytes, 0);
    let rw = (Access::LOCAL_WRITE | Access::REMOTE_READ | Access::REMOTE_WRITE).bits();
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd, 0x10_0000, 4096, 0, rw)).unwrap()
    else {
        panic!();
    };
    let mr_tx = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd, 0x20_0000, 4096, 0, rw)).unwrap()
    else {
        panic!();
    };
    let mr_rx = u32_le(&reply.bytes, 0);

    let Outcome::Reply { reply, .. } = run(
        &mut file,
        &create_qp_cmd(pd, send_cq, send_cq, IB_QPT_RC, 0),
    )
    .unwrap() else {
        panic!();
    };
    let qp1 = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } = run(
        &mut file,
        &create_qp_cmd(pd, recv_cq, recv_cq, IB_QPT_RC, 0),
    )
    .unwrap() else {
        panic!();
    };
    let qp2 = u32_le(&reply.bytes, 0);
    let qpn2 = u32_le(&reply.bytes, 4);

    // Illegal jump RESET -> RTS rejected; POST_RECV in RESET rejected; cur_qp_state mismatch rejected.
    assert_eq!(
        run(
            &mut file,
            &modify_qp_cmd(qp1, IB_QP_STATE, IB_QPS_RTS, 0, 0)
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        run(
            &mut file,
            &modify_qp_cmd(
                qp1,
                IB_QP_STATE | IB_QP_CUR_STATE,
                IB_QPS_INIT,
                IB_QPS_INIT,
                0
            )
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp2, 0x901, &[(0x20_0000, 128, mr_rx)])
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    // Invalid port rejected.
    let mut bad_port = modify_qp_cmd(qp1, IB_QP_STATE | IB_QP_PORT, IB_QPS_INIT, 0, 0);
    bad_port[8 + 104] = 2;
    assert_eq!(run(&mut file, &bad_port).unwrap_err(), UverbsError::Inval);

    transition_to_rts(&mut file, qp1, qpn2);
    transition_to_rts(&mut file, qp2, 0);

    // Post receive on qp2, send with imm from qp1 -> qp2.
    assert!(matches!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp2, 0x901, &[(0x20_0000, 128, mr_rx)])
        ),
        Ok(Outcome::Reply { .. })
    ));
    let Outcome::PostSend(prep) = run(
        &mut file,
        &post_send_cmd(
            qp1,
            0x501,
            IB_WR_SEND_WITH_IMM,
            IB_SEND_SIGNALED,
            0xcafe_babe,
            (0, 0),
            &[(0x10_0000, 64, mr_tx)],
        ),
    )
    .unwrap() else {
        panic!("expected PreparedSend");
    };
    assert!(matches!(
        prep.wrs[0].copy_op,
        LoopbackCopyOp::SendRecv { .. }
    ));
    assert_eq!(prep.wrs[0].frame.bth.dest_qp, qpn2);
    // Receiver MR is pinned by PreparedSend's DmaTicket until completion.
    assert_eq!(
        run(&mut file, &write(CMD_DEREG_MR, 0, &mr_rx.to_le_bytes())).unwrap_err(),
        UverbsError::Busy
    );
    file.complete_post_send(prep).unwrap();

    // Verify send CQE on qp1's send_cq and recv CQE with recv_wr.wr_id + imm on qp2's recv_cq.
    let Outcome::Reply { reply, .. } = run(&mut file, &poll_cq_cmd(send_cq, 2)).unwrap() else {
        panic!()
    };
    assert_eq!(u32_le(&reply.bytes, 0), 1);
    assert_eq!(u64_le(&reply.bytes, 8), 0x501);
    assert_eq!(u32_le(&reply.bytes, 20), IB_WC_SEND);

    let Outcome::Reply { reply, .. } = run(&mut file, &poll_cq_cmd(recv_cq, 2)).unwrap() else {
        panic!()
    };
    assert_eq!(u32_le(&reply.bytes, 0), 1);
    assert_eq!(u64_le(&reply.bytes, 8), 0x901);
    assert_eq!(u32_le(&reply.bytes, 20), IB_WC_RECV);
    assert_eq!(u32_le(&reply.bytes, 28), 64);
    assert_eq!(u32_le(&reply.bytes, 32), 0xcafe_babe);
    assert_eq!(u32_le(&reply.bytes, 44), IB_WC_WITH_IMM);

    // RESET flushes any queued receive WRs.
    assert!(matches!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp2, 0x902, &[(0x20_0000, 128, mr_rx)])
        ),
        Ok(Outcome::Reply { .. })
    ));
    assert!(matches!(
        run(
            &mut file,
            &modify_qp_cmd(qp2, IB_QP_STATE, IB_QPS_RESET, 0, 0)
        ),
        Ok(Outcome::Done)
    ));
    assert_eq!(
        run(
            &mut file,
            &modify_qp_cmd(qp2, IB_QP_STATE, IB_QPS_RTR, 0, 0)
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    assert!(file.check_invariants());
}

#[test]
fn srq_create_post_shared_loopback_and_teardown() {
    use crate::access::Access;
    use crate::loopback::{IB_QPT_RC, IB_SEND_SIGNALED, IB_WC_RECV, IB_WR_SEND};

    let mut file = new_file();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!()
    };
    let cq = u32_le(&reply.bytes, 0);
    let rw = Access::LOCAL_WRITE.bits();
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd, 0x10_0000, 4096, 0, rw)).unwrap()
    else {
        panic!()
    };
    let mr = u32_le(&reply.bytes, 0);

    let Outcome::Reply { reply, undo } = run(&mut file, &create_srq_cmd(pd, 8, 2)).unwrap() else {
        panic!()
    };
    let srq = u32_le(&reply.bytes, 0);
    assert_eq!(u32_le(&reply.bytes, 12), 1); // srqn
    assert_eq!(undo, Some(UndoObject::Srq(srq)));
    assert_eq!(file.srq_count(), 1);

    let Outcome::Reply { reply, .. } = run(
        &mut file,
        &create_qp_with_srq_cmd(pd, cq, cq, srq, IB_QPT_RC),
    )
    .unwrap() else {
        panic!()
    };
    let qp = u32_le(&reply.bytes, 0);
    transition_to_rts(&mut file, qp, 0);

    // SRQ cannot be destroyed while QP is attached; direct POST_RECV on SRQ-QP is rejected.
    assert_eq!(
        run(&mut file, &destroy_srq_cmd(srq)).unwrap_err(),
        UverbsError::Busy
    );
    assert_eq!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp, 0x1, &[(0x10_0000, 64, mr)])
        )
        .unwrap_err(),
        UverbsError::Inval
    );

    // Post on SRQ and verify SEND consumes the SRQ WR and completes with its wr_id.
    assert!(matches!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_SRQ_RECV, srq, 0xabc_123, &[(0x10_0000, 64, mr)])
        ),
        Ok(Outcome::Reply { .. })
    ));
    let Outcome::PostSend(prep) = run(
        &mut file,
        &post_send_cmd(
            qp,
            0xdef,
            IB_WR_SEND,
            IB_SEND_SIGNALED,
            0,
            (0, 0),
            &[(0x10_0000, 32, mr)],
        ),
    )
    .unwrap() else {
        panic!();
    };
    file.complete_post_send(prep).unwrap();

    let Outcome::Reply { reply, .. } = run(&mut file, &poll_cq_cmd(cq, 4)).unwrap() else {
        panic!()
    };
    assert_eq!(u32_le(&reply.bytes, 0), 2);
    assert_eq!(u32_le(&reply.bytes, 20 + 48), IB_WC_RECV);
    assert_eq!(u64_le(&reply.bytes, 8 + 48), 0xabc_123);

    // Teardown destroys QP -> SRQ -> CQ -> MR -> PD -> context cleanly.
    assert_eq!(file.teardown(), 1);
    assert_eq!(file.srq_count(), 0);
    assert_eq!(file.qp_count(), 0);
    assert_eq!(file.memlock_pinned_pages(), 0);
    assert_eq!(file.live_objects(), 1);
    assert!(file.check_invariants());
}

#[test]
fn reg_dmabuf_mr_enforces_range_quotas_undo_dereg_and_teardown() {
    use crate::access::Access;
    use crate::quota::{PAGE_SIZE, PinLimits};
    use crate::uapi::{CMD_EX_REG_DMABUF_MR, RegDmabufMrReq};

    let budget = Arc::new(PdBudget::new(16));
    let mut pd_quotas = UserPdQuotas::new(16);
    let mut pin_quotas = UserPinQuotas::new(3 * PAGE_SIZE as usize);
    let (memlock, partition) = pin_quotas.quota_for(9, 1001);
    let mut file = UverbsFile::with_pin_quota(
        Arc::clone(&budget),
        pd_quotas.quota_for(1001),
        Arc::clone(&memlock),
        Arc::clone(&partition),
        PinLimits {
            memlock_bytes: Some(2 * PAGE_SIZE),
            cap_ipc_lock: false,
        },
    )
    .unwrap();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let access = (Access::LOCAL_WRITE | Access::REMOTE_READ).bits();

    let mk = |offset, length, iova, fd, reserved| RegDmabufMrReq {
        offset,
        length,
        iova,
        pd_handle: pd,
        fd,
        access_flags: access,
        reserved,
    };

    // Out-of-bounds, zero length, overflow, negative fd, and reserved != 0 rejected.
    assert_eq!(
        file.reg_dmabuf_mr(&mk(0, 0, 0x10_0000, 4, 0), 99, 2 * PAGE_SIZE)
            .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        file.reg_dmabuf_mr(
            &mk(PAGE_SIZE, 2 * PAGE_SIZE, 0x10_0000, 4, 0),
            99,
            2 * PAGE_SIZE
        )
        .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        file.reg_dmabuf_mr(&mk(u64::MAX - 8, 16, 0x10_0000, 4, 0), 99, u64::MAX)
            .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        file.reg_dmabuf_mr(&mk(0, PAGE_SIZE, 0x10_0000, -1, 0), 99, 2 * PAGE_SIZE)
            .unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        file.reg_dmabuf_mr(&mk(0, PAGE_SIZE, 0x10_0000, 4, 1), 99, 2 * PAGE_SIZE)
            .unwrap_err(),
        UverbsError::Inval
    );

    // Unaligned slice straddling 2 backing pages fits 2-page RLIMIT_MEMLOCK.
    let resp = file
        .reg_dmabuf_mr(&mk(PAGE_SIZE - 16, 32, 0x10_0000, 4, 0), 42, 2 * PAGE_SIZE)
        .unwrap();
    assert!(file.is_dmabuf_mr(resp.mr_handle));
    assert_eq!(memlock.pinned_pages(), 2);
    assert_eq!(partition.stats().live_bytes, 2 * PAGE_SIZE as usize);
    // dma-buf MRs have no registered user VA base for loopback user copies.
    assert_eq!(
        file.translate_mr_va(crate::handle::Key(resp.lkey), 0x10_0000)
            .unwrap_err(),
        UverbsError::NoEnt
    );
    // A 3rd page hits RLIMIT_MEMLOCK.
    assert_eq!(
        file.reg_dmabuf_mr(&mk(0, PAGE_SIZE, 0x20_0000, 4, 0), 43, PAGE_SIZE)
            .unwrap_err(),
        UverbsError::NoMem
    );
    // Undo refunds quota and clears dmabuf tracking.
    file.undo(UndoObject::Mr(resp.mr_handle));
    assert!(!file.is_dmabuf_mr(resp.mr_handle));
    assert_eq!(memlock.pinned_pages(), 0);
    assert_eq!(partition.stats().live_bytes, 0);

    // UverbsFile::execute refuses RegDmabufMr directly because kernel fd lookup owns it.
    let mut ex_buf = Vec::new();
    ex_buf.extend_from_slice(&CMD_EX_REG_DMABUF_MR.to_le_bytes());
    ex_buf.extend_from_slice(&5u16.to_le_bytes());
    ex_buf.extend_from_slice(&2u16.to_le_bytes());
    ex_buf.extend_from_slice(&RESP.to_le_bytes());
    ex_buf.extend_from_slice(&0u16.to_le_bytes());
    ex_buf.extend_from_slice(&0u16.to_le_bytes());
    ex_buf.extend_from_slice(&0u32.to_le_bytes());
    ex_buf.extend_from_slice(&0u64.to_le_bytes());
    ex_buf.extend_from_slice(&PAGE_SIZE.to_le_bytes());
    ex_buf.extend_from_slice(&0x10_0000u64.to_le_bytes());
    ex_buf.extend_from_slice(&pd.to_le_bytes());
    ex_buf.extend_from_slice(&4i32.to_le_bytes());
    ex_buf.extend_from_slice(&access.to_le_bytes());
    ex_buf.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(run(&mut file, &ex_buf).unwrap_err(), UverbsError::OpNotSupp);

    // Teardown deregisters dma-buf MR and refunds all quotas.
    file.set_pin_limits(PinLimits {
        memlock_bytes: Some(2 * PAGE_SIZE),
        cap_ipc_lock: true,
    });
    let resp2 = file
        .reg_dmabuf_mr(&mk(0, 3 * PAGE_SIZE, 0x30_0000, 5, 0), 44, 3 * PAGE_SIZE)
        .unwrap();
    assert!(file.is_dmabuf_mr(resp2.mr_handle));
    assert_eq!(file.teardown(), 1);
    assert!(!file.is_dmabuf_mr(resp2.mr_handle));
    assert_eq!(memlock.pinned_pages(), 0);
    assert_eq!(partition.stats().live_bytes, 0);
}

#[test]
fn query_qp_modify_srq_query_srq_and_abort_post_send_requeue() {
    use crate::access::Access;
    use crate::loopback::{
        IB_QP_DEST_QPN, IB_QP_STATE, IB_QPS_INIT, IB_QPS_RESET, IB_QPS_RTS, IB_QPT_RC,
        IB_SEND_SIGNALED, IB_SRQ_LIMIT, IB_SRQ_MAX_WR, IB_WC_RECV, IB_WR_SEND,
    };
    use crate::pin::PinPhase;
    use crate::uapi::{CMD_MODIFY_SRQ, CMD_QUERY_QP, CMD_QUERY_SRQ, RegDmabufMrReq};

    let mut file = new_file();
    get_context(&mut file).unwrap();
    let pd = alloc_pd(&mut file);
    let Outcome::Reply { reply, .. } = run(&mut file, &create_cq_cmd(8, -1)).unwrap() else {
        panic!();
    };
    let cq = u32_le(&reply.bytes, 0);
    let rw = (Access::LOCAL_WRITE | Access::REMOTE_READ | Access::REMOTE_WRITE).bits();
    let Outcome::Reply { reply, .. } =
        run(&mut file, &reg_mr_cmd(pd, 0x10_0000, 4096, 0, rw)).unwrap()
    else {
        panic!();
    };
    let mr = u32_le(&reply.bytes, 0);

    // QUERY_QP reflects initial RESET state, then RTS + dest_qpn after transition.
    let Outcome::Reply { reply, .. } =
        run(&mut file, &create_qp_cmd(pd, cq, cq, IB_QPT_RC, 0)).unwrap()
    else {
        panic!();
    };
    let qp1 = u32_le(&reply.bytes, 0);
    let Outcome::Reply { reply, .. } =
        run(&mut file, &create_qp_cmd(pd, cq, cq, IB_QPT_RC, 0)).unwrap()
    else {
        panic!();
    };
    let qp2 = u32_le(&reply.bytes, 0);
    let qpn2 = u32_le(&reply.bytes, 4);

    let query_qp = |f: &mut UverbsFile, qp: u32| {
        let mut b = Vec::new();
        b.extend_from_slice(&RESP.to_le_bytes());
        b.extend_from_slice(&qp.to_le_bytes());
        b.extend_from_slice(&(IB_QP_STATE | IB_QP_DEST_QPN).to_le_bytes());
        let Outcome::Reply { reply, .. } = run(f, &write(CMD_QUERY_QP, 32, &b)).unwrap() else {
            panic!();
        };
        reply.bytes
    };
    assert_eq!(query_qp(&mut file, qp1)[108], IB_QPS_RESET);
    transition_to_rts(&mut file, qp1, qpn2);
    transition_to_rts(&mut file, qp2, 0);
    let q_bytes = query_qp(&mut file, qp1);
    assert_eq!(q_bytes[108], IB_QPS_RTS);
    assert_eq!(u32_le(&q_bytes, 96), qpn2);
    assert_eq!(q_bytes[116], 1);

    // SRQ MODIFY_SRQ / QUERY_SRQ lifecycle + negative bounds checks.
    let Outcome::Reply { reply, .. } = run(&mut file, &create_srq_cmd(pd, 8, 4)).unwrap() else {
        panic!();
    };
    let srq = u32_le(&reply.bytes, 0);
    let modify_srq = |f: &mut UverbsFile, mask: u32, max_wr: u32, limit: u32| {
        let mut b = Vec::new();
        b.extend_from_slice(&srq.to_le_bytes());
        b.extend_from_slice(&mask.to_le_bytes());
        b.extend_from_slice(&max_wr.to_le_bytes());
        b.extend_from_slice(&limit.to_le_bytes());
        run(f, &write(CMD_MODIFY_SRQ, 0, &b))
    };
    let query_srq = |f: &mut UverbsFile| {
        let mut b = Vec::new();
        b.extend_from_slice(&RESP.to_le_bytes());
        b.extend_from_slice(&srq.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        let Outcome::Reply { reply, .. } = run(f, &write(CMD_QUERY_SRQ, 4, &b)).unwrap() else {
            panic!();
        };
        (
            u32_le(&reply.bytes, 0),
            u32_le(&reply.bytes, 4),
            u32_le(&reply.bytes, 8),
        )
    };
    assert_eq!(query_srq(&mut file), (8, 4, 0));
    modify_srq(&mut file, IB_SRQ_MAX_WR | IB_SRQ_LIMIT, 16, 4).unwrap();
    assert_eq!(query_srq(&mut file), (16, 4, 4));
    assert_eq!(
        modify_srq(&mut file, 1 << 7, 16, 4).unwrap_err(),
        UverbsError::Inval
    );
    assert_eq!(
        modify_srq(&mut file, IB_SRQ_LIMIT, 0, 17).unwrap_err(),
        UverbsError::Inval
    );

    // Post 2 recv WRs on qp2, prepare POST_SEND, abort it, and confirm FIFO restoration.
    assert!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp2, 0x111, &[(0x10_0000, 64, mr)])
        )
        .is_ok()
    );
    assert!(
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_RECV, qp2, 0x222, &[(0x10_0000, 64, mr)])
        )
        .is_ok()
    );
    let Outcome::PostSend(prep) = run(
        &mut file,
        &post_send_cmd(
            qp1,
            0xaa,
            IB_WR_SEND,
            IB_SEND_SIGNALED,
            0,
            (0, 0),
            &[(0x10_0000, 16, mr)],
        ),
    )
    .unwrap() else {
        panic!();
    };
    assert_eq!(prep.popped_recvs.len(), 1);
    assert_eq!(prep.popped_recvs[0].2.wr_id, 0x111);
    file.abort_post_send(prep);

    // Next POST_SEND must match 0x111 (not 0x222), proving FIFO re-queue.
    let Outcome::PostSend(prep2) = run(
        &mut file,
        &post_send_cmd(
            qp1,
            0xbb,
            IB_WR_SEND,
            IB_SEND_SIGNALED,
            0,
            (0, 0),
            &[(0x10_0000, 16, mr)],
        ),
    )
    .unwrap() else {
        panic!();
    };
    file.complete_post_send(prep2).unwrap();
    let (_, wcs) = file.poll_cq(cq, 4, RESP, 8 + 4 * 48).unwrap();
    let recv_wc = wcs.iter().find(|w| w.opcode == IB_WC_RECV).unwrap();
    assert_eq!(recv_wc.wr_id, 0x111);

    // Shrinking SRQ below queued count is rejected.
    let Outcome::Reply { reply, .. } = run(
        &mut file,
        &create_qp_with_srq_cmd(pd, cq, cq, srq, IB_QPT_RC),
    )
    .unwrap() else {
        panic!();
    };
    let qp_srq = u32_le(&reply.bytes, 0);
    run(
        &mut file,
        &modify_qp_cmd(qp_srq, IB_QP_STATE, IB_QPS_INIT, 0, 0),
    )
    .unwrap();
    for i in 0..2u64 {
        run(
            &mut file,
            &post_recv_cmd(CMD_POST_SRQ_RECV, srq, i + 1, &[(0x10_0000, 32, mr)]),
        )
        .unwrap();
    }
    assert_eq!(
        modify_srq(&mut file, IB_SRQ_MAX_WR, 1, 0).unwrap_err(),
        UverbsError::Inval
    );

    // dma-buf MR gate handle revokes monotonically (simulating DmaBuf::move_notify).
    let dmr = file
        .reg_dmabuf_mr(
            &RegDmabufMrReq {
                offset: 0,
                length: 4096,
                iova: 0x40_0000,
                pd_handle: pd,
                fd: 3,
                access_flags: rw,
                reserved: 0,
            },
            77,
            4096,
        )
        .unwrap();
    assert!(file.dmabuf_mr_gate(mr).is_err());
    let gate = file.dmabuf_mr_gate(dmr.mr_handle).unwrap();
    assert_eq!(gate.phase(), PinPhase::Mapped);
    assert!(gate.revoke());
    assert_eq!(gate.phase(), PinPhase::Revoking);
    assert!(gate.try_begin_dma().is_err());
    assert!(file.check_invariants());
}
