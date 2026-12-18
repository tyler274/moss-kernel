#!/usr/bin/env python3
"""Run after cargo build --release (requires aarch64-unknown-linux-musl std)."""

from pathlib import Path
import re
import subprocess
import tempfile


KERNEL = Path("target/aarch64-unknown-none-softfloat/release/moss")
CLEAN = "Init process (PID 1) exited cleanly with status 0"


def boot(tmp, virtualization, cpus, init):
    trace = tmp / "exceptions"
    cmd = [
        "qemu-system-aarch64", "-M", f"virt,gic-version=3,virtualization={virtualization}",
        "-cpu", "cortex-a72", "-smp", str(cpus), "-m", "2G", "-nographic",
        "-monitor", "none", "-nic", "none", "-device", "virtio-rng-device",
        "-kernel", tmp / "moss.bin", "-initrd", tmp / "root.img",
        "-append", f"--init=/{init} --rootfs=ext4fs --automount=/dev,devfs "
        "--automount=/tmp,tmpfs --automount=/proc,procfs --automount=/sys,sysfs",
    ]
    if init == "success" and virtualization == "on":
        cmd += ["-d", "int", "-D", trace, "-trace", "pl031_read"]
    # PSCI shuts QEMU down on panic too, so require serial evidence in both cases.
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=10, check=True)
    output = result.stdout.decode()
    print(output, flush=True)
    required = ["ARM_USERSPACE_OK pid=1", *(f"CPU {i} online." for i in range(1, cpus))]
    if any(marker not in output for marker in required) or "Failed to boot secondary" in output:
        raise RuntimeError("missing PID 1 or SMP evidence")
    if init == "failure":
        if CLEAN in output or "Attempted to kill init: NormalExit { code: 17 }" not in output:
            raise RuntimeError("unsuccessful init did not trigger the expected panic")
    elif CLEAN not in output or "panic" in output.lower():
        raise RuntimeError("expected clean init shutdown")
    elif virtualization == "on":
        log = trace.read_text()
        if "EL2 to AArch64 EL1" not in log:
            raise RuntimeError("no EL2 to EL1 exception return")
        # The PL031 driver reads its data register through `MmioRegion`.
        rtc = re.search(r"pl031_read addr 0x0+ value 0x([0-9a-f]+)", log)
        if not rtc or int(rtc.group(1), 16) == 0:
            raise RuntimeError("no PL031 RTC data register read")
        print(f"PL031 DR read: {int(rtc.group(1), 16)}", flush=True)


with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    root = tmp / "root"
    for name in ("dev", "tmp", "sys", "proc"):
        (root / name).mkdir(parents=True)
    for init, status in (("success", 0), ("failure", 17)):
        source = ("fn main() { println!(\"ARM_USERSPACE_OK pid={}\", std::process::id());"
                  f" std::process::exit({status}); }}")
        subprocess.run(["rustc", "--target", "aarch64-unknown-linux-musl", "-O",
                        "-C", "linker=rust-lld", "-o", root / init, "-"],
                       input=source, text=True, check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", root, "-b", "4096",
                    tmp / "root.img", "32M"], check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", KERNEL, tmp / "moss.bin"], check=True)
    boot(tmp, "on", 4, "success")
    boot(tmp, "off", 1, "success")
    boot(tmp, "on", 4, "failure")
