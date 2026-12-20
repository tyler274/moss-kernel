//! `moss-bhyve [--probe]`: boots the built-in guest in a Capsicum sandbox.
//!
//! The process creates a VM on `/dev/kvm`, maps guest memory, narrows the
//! descriptors it keeps, enters capability mode, then runs the guest and
//! copies its COM1 output to standard output. With `--probe` it then acts
//! as a compromised VMM and checks that every escape in
//! [`moss_bhyve::probe::Probe::ALL`] fails.
//!
//! Exit status: 0 on success, 77 if `/dev/kvm` is unavailable, 1 otherwise.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

use libkernel_security::capsicum::Rights;
use libkernel_vmm::kvm_abi::{
    KVM_API_VERSION, KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_EXIT_IO_IN, KVM_EXIT_IO_OUT,
    KVM_GET_API_VERSION, KVM_GET_SREGS, KVM_RUN, KVM_SET_REGS, KVM_SET_SREGS,
    KVM_SET_USER_MEMORY_REGION, KvmRegs, KvmRun, KvmUserspaceMemoryRegion, exit_reason,
};
use moss_bhyve::{
    guest,
    policy::{OUTPUT_RIGHTS, STDIN_RIGHTS, VCPU_IOCTLS, VCPU_RIGHTS},
    probe::{self, Probe},
    serial::Serial,
};
use std::{ffi::CStr, io::Write, process::ExitCode};

const PR_MOSS_CAP_ENTER: i32 = 0x4d4f_5360;
const PR_MOSS_CAP_RIGHTS_LIMIT: i32 = 0x4d4f_5362;
const PR_MOSS_CAP_IOCTLS_LIMIT: i32 = 0x4d4f_5363;
const KVM_GET_VCPU_MMAP_SIZE: u32 = 0xAE04;
/// Exit status for "skipped": no usable `/dev/kvm`.
const SKIP_EXIT: u8 = 77;
/// Bound on guest exits, so a broken guest cannot spin forever.
const MAX_EXITS: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

/// `struct kvm_sregs`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

const _: () = assert!(size_of::<KvmSregs>() == 312);

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn check(what: &str, ret: i64) -> Result<i64, String> {
    if ret < 0 {
        Err(format!("{what}: errno {}", errno()))
    } else {
        Ok(ret)
    }
}

fn prctl(op: i32, a: u64, b: u64, c: u64) -> i64 {
    // SAFETY: the Moss capability `prctl`s read at most `c` `u32`s from `b`,
    // and callers pass a live slice for that case.
    unsafe { libc::syscall(libc::SYS_prctl, op, a, b, c, 0u64) }
}

fn ioctl(fd: i32, req: u32, arg: usize) -> i64 {
    // SAFETY: every `arg` here is a value or points to a live, correctly
    // sized `repr(C)` structure for `req`.
    i64::from(unsafe { libc::ioctl(fd, req as libc::Ioctl, arg) })
}

/// Validates that the kernel-reported `kvm_run` mmap size covers `KvmRun`.
fn validate_run_size(run_size: usize) -> Result<usize, String> {
    if run_size < size_of::<KvmRun>() {
        return Err(format!(
            "kvm_run mmap size {run_size} smaller than KvmRun ({})",
            size_of::<KvmRun>()
        ));
    }
    Ok(run_size)
}

/// Validates that a 1-byte `KVM_EXIT_IO` data offset lies inside `run_size`.
fn validate_io_data_offset(data_offset: u64, run_size: usize) -> Result<usize, String> {
    let offset = usize::try_from(data_offset)
        .map_err(|_| format!("KVM_EXIT_IO data_offset {data_offset:#x} overflows usize"))?;
    if offset >= run_size {
        return Err(format!(
            "KVM_EXIT_IO data_offset {offset:#x} out of bounds for kvm_run size {run_size}"
        ));
    }
    Ok(offset)
}

/// A VM ready to run, before the sandbox is entered.
struct Vm {
    vcpu: i32,
    run: *mut u8,
    run_size: usize,
}

/// Creates the VM and vCPU and loads the guest. Closes `/dev/kvm` and the
/// VM descriptor before returning: the sandboxed VMM needs neither.
fn setup() -> Result<Option<Vm>, String> {
    // SAFETY: the path is a NUL-terminated literal.
    let kvm = unsafe { libc::open(c"/dev/kvm".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if kvm < 0 {
        return match errno() {
            libc::ENODEV | libc::ENOENT => Ok(None),
            e => Err(format!("open /dev/kvm: errno {e}")),
        };
    }
    let api = check("KVM_GET_API_VERSION", ioctl(kvm, KVM_GET_API_VERSION, 0))?;
    if api != i64::from(KVM_API_VERSION) {
        return Err(format!("KVM API version {api}"));
    }
    let vm = check("KVM_CREATE_VM", ioctl(kvm, KVM_CREATE_VM, 0))? as i32;
    let run_size = validate_run_size(check(
        "KVM_GET_VCPU_MMAP_SIZE",
        ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0),
    )? as usize)?;

    // SAFETY: Anonymous private RW mapping of `guest::RAM_SIZE` bytes; owned
    // for the lifetime of the process.
    let ram = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            guest::RAM_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ram == libc::MAP_FAILED {
        return Err(format!("mmap guest RAM: errno {}", errno()));
    }
    let image = guest::image();
    if image.len() > guest::RAM_SIZE {
        return Err(format!(
            "guest image size {} exceeds RAM_SIZE {}",
            image.len(),
            guest::RAM_SIZE
        ));
    }
    // SAFETY: `ram` is a valid non-overlapping mapping of `guest::RAM_SIZE`
    // writable bytes and `image.len() <= guest::RAM_SIZE` was checked above.
    unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), ram.cast::<u8>(), image.len()) };
    let region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: guest::RAM_BASE,
        memory_size: guest::RAM_SIZE as u64,
        userspace_addr: ram as u64,
    };
    check(
        "KVM_SET_USER_MEMORY_REGION",
        ioctl(vm, KVM_SET_USER_MEMORY_REGION, (&raw const region) as usize),
    )?;

    let vcpu = check("KVM_CREATE_VCPU", ioctl(vm, KVM_CREATE_VCPU, 0))? as i32;
    // SAFETY: maps the vCPU's `kvm_run` page; it stays mapped for the life
    // of the process.
    let run = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            run_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            vcpu,
            0,
        )
    };
    if run == libc::MAP_FAILED {
        return Err(format!("mmap kvm_run: errno {}", errno()));
    }

    // Real mode with flat segments at 0, entered at the guest image.
    let mut sregs = KvmSregs::default();
    check(
        "KVM_GET_SREGS",
        ioctl(vcpu, KVM_GET_SREGS, (&raw mut sregs) as usize),
    )?;
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    check(
        "KVM_SET_SREGS",
        ioctl(vcpu, KVM_SET_SREGS, (&raw const sregs) as usize),
    )?;
    let regs = KvmRegs {
        rip: guest::RAM_BASE,
        rflags: 0x2,
        ..KvmRegs::default()
    };
    check(
        "KVM_SET_REGS",
        ioctl(vcpu, KVM_SET_REGS, (&raw const regs) as usize),
    )?;

    // SAFETY: both descriptors are ours and are not used again.
    unsafe {
        libc::close(vm);
        libc::close(kvm);
    }
    Ok(Some(Vm {
        vcpu,
        run: run.cast(),
        run_size,
    }))
}

/// Narrows every descriptor the VMM keeps, then enters capability mode.
fn sandbox(vm: &Vm) -> Result<(), String> {
    let limit = |fd: i32, rights: Rights| {
        check(
            "PR_MOSS_CAP_RIGHTS_LIMIT",
            prctl(PR_MOSS_CAP_RIGHTS_LIMIT, fd as u64, rights.bits(), 0),
        )
    };
    limit(vm.vcpu, VCPU_RIGHTS)?;
    check(
        "PR_MOSS_CAP_IOCTLS_LIMIT",
        prctl(
            PR_MOSS_CAP_IOCTLS_LIMIT,
            vm.vcpu as u64,
            VCPU_IOCTLS.as_ptr() as u64,
            VCPU_IOCTLS.len() as u64,
        ),
    )?;
    limit(libc::STDIN_FILENO, STDIN_RIGHTS)?;
    limit(libc::STDOUT_FILENO, OUTPUT_RIGHTS)?;
    limit(libc::STDERR_FILENO, OUTPUT_RIGHTS)?;
    check("PR_MOSS_CAP_ENTER", prctl(PR_MOSS_CAP_ENTER, 0, 0, 0))?;
    Ok(())
}

/// Runs the guest until it halts, emulating COM1.
fn run(vm: &Vm) -> Result<Vec<u8>, String> {
    let mut serial = Serial::default();
    for _ in 0..MAX_EXITS {
        check("KVM_RUN", ioctl(vm.vcpu, KVM_RUN, 0))?;
        // SAFETY: `run` is a page-aligned `MAP_SHARED` `kvm_run` mapping of
        // `vm.run_size >= size_of::<KvmRun>()` bytes (validated in `setup`),
        // and the vCPU is stopped after `KVM_RUN` returns.
        let state = unsafe { vm.run.cast::<KvmRun>().read_volatile() };
        match state.exit_reason {
            exit_reason::HLT => return Ok(serial.out),
            exit_reason::IO => {
                // SAFETY: `exit_reason == KVM_EXIT_IO` initializes the `io`
                // union variant.
                let io = unsafe { state.exit_data.io };
                if !Serial::claims(io.port) || io.size != 1 || io.count != 1 {
                    return Err(format!(
                        "unhandled port I/O {:#x} size {}",
                        io.port, io.size
                    ));
                }
                let offset = validate_io_data_offset(io.data_offset, vm.run_size)?;
                // SAFETY: `offset < vm.run_size` was validated above and
                // `io.size == 1 && io.count == 1`, so `data` points to 1 valid
                // byte inside the mapped `kvm_run` page.
                let data = unsafe { vm.run.add(offset) };
                match io.direction {
                    // SAFETY: `data` points to 1 valid byte within `vm.run`.
                    KVM_EXIT_IO_OUT => serial.write(io.port, unsafe { data.read_volatile() }),
                    // SAFETY: `data` points to 1 valid writable byte within `vm.run`.
                    KVM_EXIT_IO_IN => unsafe { data.write_volatile(serial.read(io.port)) },
                    d => return Err(format!("bad I/O direction {d}")),
                }
            }
            r => return Err(format!("unexpected exit reason {r}")),
        }
    }
    Err(format!("guest did not halt within {MAX_EXITS} exits"))
}

/// Attempts one escape and returns `(ret, errno)`.
fn attempt(probe: Probe, vcpu: i32) -> (i64, i32) {
    let path = |p: &CStr| p.as_ptr();
    // SAFETY: every pointer passed is a NUL-terminated literal or a live,
    // correctly sized buffer.
    let ret = unsafe {
        match probe {
            Probe::OpenHostFile => i64::from(libc::open(path(c"/etc/passwd"), libc::O_RDONLY)),
            Probe::OpenCwdRelative => i64::from(libc::openat(
                libc::AT_FDCWD,
                path(c"etc/passwd"),
                libc::O_RDONLY,
            )),
            Probe::OpenKvm => i64::from(libc::open(path(c"/dev/kvm"), libc::O_RDWR)),
            Probe::InetSocket => i64::from(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0)),
            Probe::UnixSocket => i64::from(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)),
            Probe::LookupBeneathVcpu => {
                i64::from(libc::openat(vcpu, path(c"passwd"), libc::O_RDONLY))
            }
            Probe::SetVcpuRegs => {
                let regs = KvmRegs::default();
                ioctl(vcpu, KVM_SET_REGS, (&raw const regs) as usize)
            }
            Probe::ReadStdout => {
                let mut b = 0u8;
                libc::read(libc::STDOUT_FILENO, (&raw mut b).cast(), 1) as i64
            }
            Probe::KillInit => i64::from(libc::kill(1, 0)),
            Probe::Exec => return exec_in_child(),
        }
    };
    (ret, errno())
}

/// Tries `execve` in a child, so a successful exec cannot replace this
/// process and pass for a blocked one. The child exits with the `execve`
/// errno; any other outcome counts as success.
fn exec_in_child() -> (i64, i32) {
    // SAFETY: the child only calls `execve` and `_exit`.
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return (-1, errno());
        }
        if pid == 0 {
            let argv = [c"/bin/true".as_ptr(), core::ptr::null()];
            let envp = [core::ptr::null()];
            libc::execve(argv[0], argv.as_ptr(), envp.as_ptr());
            libc::_exit(errno());
        }
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) != pid {
            return (-1, errno());
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == probe::ECAPMODE {
            (-1, probe::ECAPMODE)
        } else {
            (0, 0)
        }
    }
}

fn main() -> ExitCode {
    let probe = std::env::args().nth(1).as_deref() == Some("--probe");
    let result = (|| -> Result<bool, String> {
        let Some(vm) = setup()? else {
            return Ok(false);
        };
        sandbox(&vm)?;
        let out = run(&vm)?;
        std::io::stdout()
            .write_all(&out)
            .map_err(|e| format!("write console: {e}"))?;
        if out != guest::BANNER {
            return Err("guest console output does not match the banner".into());
        }
        if probe {
            let mut failures = Vec::new();
            for p in Probe::ALL {
                let (ret, err) = attempt(p, vm.vcpu);
                match probe::check(p, ret, err) {
                    Ok(()) => eprintln!("moss-bhyve: escape {} blocked", p.name()),
                    Err(e) => failures.push(e),
                }
            }
            if !failures.is_empty() {
                return Err(failures.join("; "));
            }
            eprintln!("moss-bhyve: all {} escapes blocked", Probe::ALL.len());
        }
        Ok(true)
    })();
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("moss-bhyve: /dev/kvm unavailable");
            ExitCode::from(SKIP_EXIT)
        }
        Err(e) => {
            eprintln!("moss-bhyve: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_kvm_run_size_and_io_offset() {
        let min = size_of::<KvmRun>();
        assert!(validate_run_size(0).is_err());
        assert!(validate_run_size(min - 1).is_err());
        assert_eq!(validate_run_size(min).unwrap(), min);

        assert_eq!(validate_io_data_offset(0, min).unwrap(), 0);
        assert_eq!(
            validate_io_data_offset((min - 1) as u64, min).unwrap(),
            min - 1
        );
        assert!(validate_io_data_offset(min as u64, min).is_err());
        assert!(validate_io_data_offset(u64::MAX, min).is_err());
    }
}
