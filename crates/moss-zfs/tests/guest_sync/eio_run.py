"""Live Firecracker check for /dev/zfs EIO (corrupted pool) and EINVAL (load-key).

Uses the committed OpenZFS 2.4.5 RAIDZ1 fixture in `usertest/fixtures/m5b-raidz1/`
(decompressed into a temp directory; repo fixture files are never modified).

Usage: eio_run.py [kernel_elf]
"""

import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
FIXTURE_DIR = REPO / "usertest/fixtures/m5b-raidz1"
DEFAULT_KERNEL = REPO / "target/x86_64-unknown-none/release/moss"

VDEV_LABEL_START_SIZE = 4 * 1024 * 1024
VDEV_LABEL_END_SIZE = 512 * 1024


def firecracker_cmd():
    fc = shutil.which("firecracker")
    if fc:
        return [fc]
    return ["nix", "shell", "nixpkgs#firecracker", "-c", "firecracker"]


def boot(tmp, phase, rootfs, disks, expect):
    kernel = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_KERNEL
    print(f"Booting {phase}", flush=True)
    drives = [
        {
            "drive_id": "rootfs",
            "path_on_host": str(rootfs),
            "is_root_device": False,
            "is_read_only": False,
            "cache_type": "Writeback",
        }
    ]
    for name, path in zip(("vdb", "vdc", "vdd"), disks):
        drives.append(
            {
                "drive_id": name,
                "path_on_host": str(path),
                "is_root_device": False,
                "is_read_only": True,
                "cache_type": "Writeback",
            }
        )
    config = {
        "boot-source": {
            "kernel_image_path": str(kernel),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off --rootfs=ext4fs "
            f"--automount=/dev,devfs --init=/init --init-arg={phase}",
        },
        "drives": drives,
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 512},
    }
    cfg = tmp / f"config-{phase}.json"
    cfg.write_text(json.dumps(config))
    cmd = firecracker_cmd() + ["--no-api", "--config-file", str(cfg)]
    with (
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        ) as vm,
        selectors.DefaultSelector() as sel,
    ):
        sel.register(vm.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 30
        serial = bytearray()
        try:
            while sel.select(max(0, deadline - time.monotonic())):
                chunk = vm.stdout.read(4096)
                if not chunk:
                    break
                serial.extend(chunk)
                if b"ZFS_EIO_OK" in serial:
                    missing = [m for m in expect if m.encode() not in serial]
                    if missing:
                        raise RuntimeError(
                            f"Missing markers {missing} in:\n{serial.decode(errors='replace')}"
                        )
                    for m in expect:
                        print(f"  {phase}: {m}", flush=True)
                    print(f"  {phase}: ZFS_EIO_OK", flush=True)
                    return
                if b"ZFS_EIO_FAIL" in serial or time.monotonic() >= deadline:
                    break
            raise RuntimeError(serial.decode(errors="replace"))
        finally:
            vm.kill()
            vm.wait()


def corrupt_data_region(path):
    data = bytearray(path.read_bytes())
    start = VDEV_LABEL_START_SIZE
    end = len(data) - VDEV_LABEL_END_SIZE
    data[start:end] = b"\x55" * (end - start)
    path.write_bytes(data)


def corrupt_labels(path):
    data = bytearray(path.read_bytes())
    data[: 2 * 256 * 1024] = b"\x00" * (2 * 256 * 1024)
    data[-2 * 256 * 1024 :] = b"\x00" * (2 * 256 * 1024)
    path.write_bytes(data)


def run(tmp):
    root = tmp / "root"
    for sub in ("dev", "pool"):
        (root / sub).mkdir(parents=True)
    subprocess.run(
        [
            "gcc",
            "-static",
            "-nostdlib",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-pie",
            "-no-pie",
            "-O2",
            "-o",
            root / "init",
            HERE / "eio_init.c",
        ],
        check=True,
    )
    rootfs = tmp / "rootfs"
    subprocess.run(["mkfs.ext4", "-q", "-d", root, rootfs, "64M"], check=True)

    healthy_dir = tmp / "healthy"
    healthy_dir.mkdir()
    for i in range(3):
        out = healthy_dir / f"raidz1-d{i}.img"
        subprocess.run(
            ["zstd", "-q", "-d", "-f", FIXTURE_DIR / f"raidz1-d{i}.img.zst", "-o", out],
            check=True,
        )
    subprocess.run(
        ["sha256sum", "-c", "--quiet", str(FIXTURE_DIR / "SHA256SUMS")],
        cwd=healthy_dir,
        check=True,
    )
    healthy = [healthy_dir / f"raidz1-d{i}.img" for i in range(3)]

    boot(
        tmp,
        "healthy",
        rootfs,
        healthy,
        ("ZFS_EIO_POOL_STATS=0", "ZFS_EIO_HEALTHY_SCAN=0", "ZFS_EIO_LOAD_KEY=-22"),
    )

    corrupt_dir = tmp / "corrupt"
    shutil.copytree(healthy_dir, corrupt_dir)
    corrupt_data_region(corrupt_dir / "raidz1-d1.img")
    corrupt = [corrupt_dir / f"raidz1-d{i}.img" for i in range(3)]
    boot(
        tmp,
        "corrupt",
        rootfs,
        corrupt,
        ("ZFS_EIO_POOL_STATS=0", "ZFS_EIO_CORRUPT_SCAN=-5", "ZFS_EIO_TRANSPORT_STATUS=5"),
    )

    bad_mount_dir = tmp / "bad-mount"
    shutil.copytree(healthy_dir, bad_mount_dir)
    corrupt_labels(bad_mount_dir / "raidz1-d0.img")
    corrupt_labels(bad_mount_dir / "raidz1-d1.img")
    corrupt_labels(bad_mount_dir / "raidz1-d2.img")
    bad_mount = [bad_mount_dir / f"raidz1-d{i}.img" for i in range(3)]
    boot(
        tmp,
        "corrupt-mount",
        rootfs,
        bad_mount,
        ("ZFS_EIO_MOUNT=-5",),
    )


if __name__ == "__main__":
    if not os.path.exists("/dev/kvm"):
        sys.exit("error: /dev/kvm not available")
    with tempfile.TemporaryDirectory(prefix="moss-zfs-eio-") as d:
        run(Path(d))
