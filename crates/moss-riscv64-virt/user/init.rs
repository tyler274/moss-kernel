//! PID 1 for `moss-riscv64-virt`: a static riscv64 U-mode executable that
//! talks to the kernel only through Linux-numbered `ecall`s.
//!
//! It checks that it is PID 1, that its `.data` and `.bss` segments were
//! loaded and zeroed, and that the kernel refuses a `write` whose buffer is a
//! kernel address, then exits with status 0 only if every check held.

#![no_std]
#![no_main]

use core::arch::asm;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_WRITE: u64 = 64;
const SYS_EXIT: u64 = 93;
const SYS_GETPID: u64 = 172;
const EFAULT: i64 = 14;
/// Start of the kernel image; never mapped for U-mode.
const KERNEL_ADDR: u64 = 0x8020_0000;

fn syscall(nr: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    // SAFETY: `ecall` from U-mode traps to the kernel, which follows the Linux
    // riscv64 syscall ABI: it reads a0-a2 and a7 and writes only a0.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 as i64 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a7") nr,
            options(nostack),
        );
    }
    ret
}

fn exit(status: u64) -> ! {
    syscall(SYS_EXIT, status, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

struct Stdout;

impl Write for Stdout {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = syscall(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64);
        if n == s.len() as i64 {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

/// Lands in `.data`, so it reads 41 only if the file bytes were copied.
static DATA: AtomicU64 = AtomicU64::new(41);
/// Lands in `.bss`, which the loader must zero.
static BSS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let pid = syscall(SYS_GETPID, 0, 0, 0);
    let data = DATA.fetch_add(1, Ordering::Relaxed) + 1;
    let bss_zero = BSS.iter().all(|w| w.load(Ordering::Relaxed) == 0);
    BSS[63].store(data, Ordering::Relaxed);
    let kernel_ptr = syscall(SYS_WRITE, 1, KERNEL_ADDR, 8);

    let ok = pid == 1 && data == 42 && bss_zero && kernel_ptr == -EFAULT;
    let _ = writeln!(
        Stdout,
        "init: U-mode pid={pid} data={data} bss_zero={bss_zero} kernel_ptr_write={kernel_ptr} ok={ok}"
    );
    exit(if ok { 0 } else { 1 })
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(101)
}
