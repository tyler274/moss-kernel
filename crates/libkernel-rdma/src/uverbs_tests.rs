//! Unit tests for per-file uverbs execution.

extern crate alloc;

use crate::uapi::{
    CMD_ALLOC_PD, CMD_DEALLOC_PD, CMD_GET_CONTEXT, CMD_QUERY_DEVICE, CMD_QUERY_PORT, UverbsError,
    decode_write,
};
use crate::uverbs::{
    AsyncFdSlot, FILE_MAX_PD, Outcome, PdBudget, Reply, SoftDevice, USER_MAX_PD, UserPdQuotas,
    UverbsFile,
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
    let mut first = UverbsFile::new(Arc::clone(&budget), user(USER_MAX_PD)).unwrap();
    let mut second = UverbsFile::new(Arc::clone(&budget), user(USER_MAX_PD)).unwrap();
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
    assert_eq!(try_alloc(&mut a), Err(UverbsError::Again));
    assert_eq!(try_alloc(&mut b), Err(UverbsError::Again));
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
    assert_eq!(try_alloc(&mut other), Err(UverbsError::Again));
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
    assert_eq!(try_alloc(&mut b), Err(UverbsError::NoMem));
    // The refused device charge refunded b's user charge, so b can use a freed device slot.
    dealloc_pd(&mut a, first).unwrap();
    alloc_pd(&mut b);
    assert_eq!(try_alloc(&mut b), Err(UverbsError::NoMem));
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
    assert_eq!(try_alloc(&mut file), Err(UverbsError::Again));
    dealloc_pd(&mut file, a).unwrap();
    assert_eq!(quota.stats().live_bytes, 1);
    alloc_pd(&mut file);
    assert_eq!(quota.stats().live_bytes, 2);
    // A failed DEALLOC_PD refunds nothing.
    assert_eq!(dealloc_pd(&mut file, a), Err(UverbsError::NoEnt));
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
    assert_eq!(try_alloc(&mut next), Err(UverbsError::Again));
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
