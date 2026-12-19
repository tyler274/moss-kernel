"""Encrypted ZFS restart test: load a key over /dev/zfs, write an encrypted child, kill the VM.

Usage: enc_run.py <fixture_dir> <pool> <dataset> <raw|pass> <key_file> <out_dir> [wrong_key_file]
Each phase boots a disposable Firecracker VM and is killed at its serial
marker, before shutdown can sync ZFS. The key file is copied only into the
temporary rootfs, which is deleted afterwards.
"""

import json
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
KERNEL = HERE.parents[3] / "target/x86_64-unknown-none/release/moss"


def boot(tmp, arg, rootfs, expect=()):
    """Boots until ZFS_SYNC_OK and checks each `expect` marker is on the serial console."""
    print(f"Booting {arg}", flush=True)
    config = {
        "boot-source": {
            "kernel_image_path": str(KERNEL),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off --rootfs=ext4fs "
                         f"--automount=/dev,devfs --init=/init --init-arg={arg}",
        },
        "drives": [
            {"drive_id": name, "path_on_host": str(path), "is_root_device": False,
             "is_read_only": False, "cache_type": "Writeback"}
            for name, path in (("rootfs", rootfs), ("leaf", tmp / "leaf"))
        ],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 512},
    }
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps(config))
    with subprocess.Popen(["firecracker", "--no-api", "--config-file", cfg],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as vm, selectors.DefaultSelector() as sel:
        sel.register(vm.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 30
        serial = bytearray()
        try:
            while sel.select(max(0, deadline - time.monotonic())):
                chunk = vm.stdout.read(4096)
                if not chunk:
                    break
                serial.extend(chunk)
                if b"ZFS_SYNC_OK" in serial:
                    missing = [m for m in expect if m.encode() not in serial]
                    if missing:
                        break
                    for marker in expect:
                        print(f"{arg}: {marker}", flush=True)
                    print(f"{arg}: ZFS_SYNC_OK", flush=True)
                    return
                if b"ZFS_SYNC_NO" in serial or time.monotonic() >= deadline:
                    break
            raise RuntimeError(serial.decode(errors="replace"))
        finally:
            vm.kill()
            vm.wait()


def child_digest(fixture_dir, pool):
    """SHA-256 the fixture manifest records for the OpenZFS-written child file."""
    manifest = json.loads((Path(fixture_dir) / "manifest.json").read_text())
    entry = next(p for p in manifest["pools"] if p["name"] == pool)
    return next(f["sha256"] for f in entry["files"] if f["path"] == "child/child_secret.bin")


def make_rootfs(tmp, name, key_bytes):
    root = tmp / f"root-{name}"
    for sub in ("dev", "pool"):
        (root / sub).mkdir(parents=True)
    shutil.copy(tmp / "init", root / "init")
    (root / "key").write_bytes(key_bytes)
    image = tmp / f"rootfs-{name}"
    subprocess.run(["mkfs.ext4", "-q", "-d", root, image, "64M"], check=True)
    (root / "key").write_bytes(b"\0" * len(key_bytes))
    return image


def run(tmp, fixture_dir, pool, dataset, fmt, key_file, wrong_key_file=None):
    subprocess.run(["gcc", "-static", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
                    "-fno-pie", "-no-pie", "-O2", "-o", tmp / "init", HERE / "enc_init.c"],
                   check=True)
    key = Path(key_file).read_bytes()
    if wrong_key_file is not None:
        wrong = Path(wrong_key_file).read_bytes()
        if wrong == key:
            raise ValueError("wrong key file must differ from active key")
    else:
        wrong = bytes(b ^ 0x5A for b in key[:32]) if fmt == "raw" else b"not-the-passphrase\n"
    good_root = make_rootfs(tmp, "good", key)
    wrong_root = make_rootfs(tmp, "wrong", wrong)
    key = b""
    wrong = b""
    leaf = tmp / "leaf"
    image = (Path(fixture_dir) / f"{pool}.img").read_bytes()
    leaf.write_bytes(image)

    for phase, rootfs in (("nokey", good_root), ("wrongkey", wrong_root)):
        boot(tmp, f"{phase}:{dataset}:{fmt}", rootfs)
        if leaf.read_bytes() != image:
            raise RuntimeError(f"{phase} control modified the disk")
    # Read-only (MS_RDONLY) phases: failed mounts publish nothing, and the
    # keyed mount reads the OpenZFS-written child file without the pool-root
    # decoy and rejects writes.
    child_sha = child_digest(fixture_dir, pool)
    for phase, rootfs, expect in (
        ("ro-nokey", good_root, ()),
        ("ro-wrongkey", wrong_root, ()),
        ("ro-read", good_root, (f"ZFS_RO_SHA256={child_sha}", "ZFS_RO_DIRENT=child_secret.bin",
                                "ZFS_RO_WRITES_REJECTED")),
    ):
        boot(tmp, f"{phase}:{dataset}:{fmt}", rootfs, expect)
        if leaf.read_bytes() != image:
            raise RuntimeError(f"{phase} modified the disk")
    boot(tmp, f"write:{dataset}:{fmt}", good_root)
    if leaf.read_bytes() == image:
        raise RuntimeError("fsync did not reach the disk")
    boot(tmp, f"verify:{dataset}:{fmt}", good_root)
    return leaf


if __name__ == "__main__":
    fixture_dir, pool, dataset, fmt, key_file, out_dir = sys.argv[1:7]
    wrong_key_file = sys.argv[7] if len(sys.argv) > 7 else None
    with tempfile.TemporaryDirectory(prefix="moss-zfs-enc-") as directory:
        leaf = run(Path(directory), fixture_dir, pool, dataset, fmt, key_file, wrong_key_file)
        shutil.copy(leaf, Path(out_dir) / f"{pool}.img")
