"""Kill each disposable VM at its serial marker, before shutdown can sync ZFS."""

import json
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
KERNEL = HERE.parents[3] / "target/x86_64-unknown-none/release/moss"


def boot(tmp, phase):
    print(f"Booting {phase}", flush=True)
    config = {
        "boot-source": {
            "kernel_image_path": str(KERNEL),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off --rootfs=ext4fs "
                         f"--automount=/dev,devfs --init=/init --init-arg={phase}",
        },
        "drives": [
            {"drive_id": name, "path_on_host": str(tmp / name),
             "is_root_device": False, "is_read_only": name == "leaf" and phase == "error",
             "cache_type": "Writeback"}
            for name in ("rootfs", "leaf")
        ],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 512},
    }
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps(config))
    with subprocess.Popen(["firecracker", "--no-api", "--config-file", cfg],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as vm, selectors.DefaultSelector() as sel:
        sel.register(vm.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 20
        serial = bytearray()
        try:
            while sel.select(max(0, deadline - time.monotonic())):
                chunk = vm.stdout.read(4096)
                if not chunk:
                    break
                serial.extend(chunk)
                if b"ZFS_SYNC_OK" in serial:
                    print(f"{phase}: ZFS_SYNC_OK", flush=True)
                    return
                if b"ZFS_SYNC_NO" in serial or time.monotonic() >= deadline:
                    break
            raise RuntimeError(serial.decode(errors="replace"))
        finally:
            vm.kill()
            vm.wait()


def run(tmp):
    image = sys.stdin.buffer.read()
    root = tmp / "root"
    root.mkdir()
    for name in ("dev", "pool"):
        (root / name).mkdir()
    subprocess.run(["as", "--64", HERE / "init.S", "-o", tmp / "init.o"], check=True)
    subprocess.run(["ld", "-static", "-o", root / "init", tmp / "init.o"], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-d", root, tmp / "rootfs", "64M"], check=True)
    leaf = tmp / "leaf"
    for phase in ("none", "fsync", "datasync", "error"):
        leaf.write_bytes(image)
        boot(tmp, phase)
        if phase in ("none", "error"):
            if leaf.read_bytes() != image:
                raise RuntimeError(f"{phase} control modified the disk")
        else:
            boot(tmp, "verify")


with tempfile.TemporaryDirectory(prefix="moss-zfs-sync-") as directory:
    run(Path(directory))
