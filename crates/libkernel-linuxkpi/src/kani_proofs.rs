//! Zero-`kani::assume` Kani verification harnesses for `libkernel-linuxkpi`.

use crate::chrdev::{DevT, IOC_SIZE_MASK, IocCmd, IocDir, MAX_MAJOR, MINOR_MASK};
use crate::dma::{DmaDirection, SgEntry, SgTable};
use crate::errno::{LinuxErrno, MAX_ERRNO, is_err_value, ptr_err};
use crate::mmio::{BarCacheMode, MmioWindow};
use crate::sync::{COMPLETION_ALL_DONE, Completion, MutexState};
use crate::workqueue::{WorkQueue, WorkState};

#[kani::proof]
fn linuxkpi_err_ptr_round_trip() {
    let mag: u16 = kani::any();
    if mag >= 1 && (mag as usize) <= MAX_ERRNO {
        let err = LinuxErrno::from_positive(mag).unwrap();
        let val = err.to_err_ptr_val();
        assert!(is_err_value(val));
        assert_eq!(ptr_err(val), Some(err));
        assert_eq!(err.magnitude(), mag);
    } else {
        assert!(LinuxErrno::from_positive(mag).is_none());
    }
}

#[kani::proof]
fn linuxkpi_devt_mkdev_round_trip() {
    let major: u32 = kani::any();
    let minor: u32 = kani::any();
    if major <= MAX_MAJOR && minor <= MINOR_MASK {
        let dev = DevT::mkdev(major, minor).unwrap();
        assert_eq!(dev.major(), major);
        assert_eq!(dev.minor(), minor);
    } else {
        assert!(DevT::mkdev(major, minor).is_none());
    }
}

#[kani::proof]
fn linuxkpi_ioc_encode_decode_round_trip() {
    let dir_bits: u8 = kani::any();
    let magic: u8 = kani::any();
    let nr: u8 = kani::any();
    let size: u16 = kani::any();
    let dir = match dir_bits & 0x3 {
        1 => IocDir::Write,
        2 => IocDir::Read,
        3 => IocDir::ReadWrite,
        _ => IocDir::None,
    };
    let cmd = IocCmd {
        dir,
        magic,
        nr,
        size,
    };
    if size <= IOC_SIZE_MASK {
        let raw = cmd.encode().unwrap();
        assert_eq!(IocCmd::decode(raw), cmd);
    } else {
        assert!(cmd.encode().is_none());
    }
}

#[kani::proof]
fn linuxkpi_completion_complete_all_and_reinit() {
    let mut c = Completion::new();
    let n: u8 = kani::any();
    if n <= 4 {
        let mut i = 0;
        while i < n {
            c.complete();
            i += 1;
        }
        assert!(c.done_count() <= COMPLETION_ALL_DONE);
        c.complete_all();
        assert_eq!(c.done_count(), COMPLETION_ALL_DONE);
        assert!(c.try_wait());
        assert_eq!(c.done_count(), COMPLETION_ALL_DONE);
        c.reinit();
        assert!(!c.is_done());
        assert!(!c.try_wait());
    }
}

#[kani::proof]
fn linuxkpi_mutex_excludes_double_lock_and_foreign_unlock() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let mut m = MutexState::new();
    if a != 0 && b != 0 && a != b {
        assert!(m.try_lock(a).is_ok());
        assert!(m.try_lock(a).is_err());
        assert!(m.try_lock(b).is_err());
        assert!(m.unlock(b).is_err());
        assert_eq!(m.owner(), Some(a));
        assert!(m.unlock(a).is_ok());
        assert_eq!(m.owner(), None);
        assert!(m.try_lock(b).is_ok());
    }
}

#[kani::proof]
fn linuxkpi_sg_table_no_overflow_and_bounded_len() {
    let a0: u64 = kani::any();
    let l0: u64 = kani::any();
    let a1: u64 = kani::any();
    let l1: u64 = kani::any();
    let mut sg: SgTable<2> = SgTable::new();
    let ok0 = sg
        .push(
            SgEntry {
                dma_addr: a0,
                length: l0,
            },
            false,
        )
        .is_ok();
    if ok0 {
        assert!(a0.checked_add(l0).is_some());
        assert!(l0 > 0);
    }
    let ok1 = sg
        .push(
            SgEntry {
                dma_addr: a1,
                length: l1,
            },
            false,
        )
        .is_ok();
    assert!(sg.len() <= 2);
    if ok0 && ok1 {
        assert_eq!(sg.total_bytes(), l0 + l1);
        assert!(sg.map(DmaDirection::ToDevice).is_ok());
        assert!(sg.unmap(DmaDirection::ToDevice).is_ok());
    }
}

#[kani::proof]
fn linuxkpi_mmio_window_range_within_bounds() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let off: u64 = kani::any();
    let len: u64 = kani::any();
    if let Ok(win) = MmioWindow::new(base, size, BarCacheMode::Uncached) {
        if let Ok(pfn) = win.remap_pfn(off, len) {
            assert!(len > 0);
            assert!(off + len <= size);
            assert_eq!(pfn, (base + off) >> 12);
        }
    }
}

#[kani::proof]
fn linuxkpi_workqueue_no_duplicate_and_cancel() {
    let id: u32 = kani::any();
    let mut wq: WorkQueue<2> = WorkQueue::new();
    if id != 0 {
        assert_eq!(wq.schedule(id), Ok(true));
        assert_eq!(wq.schedule(id), Ok(false));
        assert_eq!(wq.pending_len(), 1);
        assert_eq!(wq.state_of(id), WorkState::Pending);
        assert_eq!(wq.cancel(id), Ok(true));
        assert_eq!(wq.state_of(id), WorkState::Idle);
        assert_eq!(wq.pending_len(), 0);
    } else {
        assert!(wq.schedule(id).is_err());
    }
}
