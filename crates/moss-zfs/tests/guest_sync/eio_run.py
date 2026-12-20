"""Live Firecracker check for /dev/zfs EIO (corrupted pool) and EINVAL (wrong/unencrypted load-key).

Uses the committed OpenZFS 2.4.5 RAIDZ1 fixture in `usertest/fixtures/m5b-raidz1/`
(decompressed into a temp directory; repo fixture files are never modified).
When OpenZFS encrypted fixtures (`encraw`/`encpass`) are present via
`--enc-fixtures` or `MOSS_ZFS_ORACLE_DIR` (default `/tmp/curie-zfs-oracle-fixtures-v2`),
also boots live wrong-key `ZFS_IOC_LOAD_KEY` tests verifying AES-256-GCM
`MacVerificationFailed` returns exact `-EINVAL` (`-22`) / `ReplyStatus::InvalidArg` (`22`).

Usage: eio_run.py [kernel_elf] [--enc-fixtures DIR]
"""

import argparse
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


def boot(tmp, phase, rootfs, disks, expect, kernel=DEFAULT_KERNEL, read_only=True):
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
    drive_names = ("vdb", "vdc", "vdd")
    for name, path in zip(drive_names, disks):
        drives.append(
            {
                "drive_id": name,
                "path_on_host": str(path),
                "is_root_device": False,
                "is_read_only": read_only,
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
    safe_name = phase.replace(":", "_").replace("/", "_")
    cfg = tmp / f"config-{safe_name}.json"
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


def make_enc_rootfs(tmp, name, init_bin, key_file):
    root = tmp / f"root-{name}"
    for sub in ("dev", "pool"):
        (root / sub).mkdir(parents=True)
    shutil.copy(init_bin, root / "init")
    key_bytes = Path(key_file).read_bytes()
    (root / "key").write_bytes(key_bytes)
    image = tmp / f"rootfs-{name}"
    try:
        subprocess.run(["mkfs.ext4", "-q", "-d", root, image, "64M"], check=True)
    finally:
        (root / "key").write_bytes(b"\0" * len(key_bytes))
    return image


def run(tmp, kernel, enc_fixtures=None, require_enc=False):
    root = tmp / "root"
    for sub in ("dev", "pool"):
        (root / sub).mkdir(parents=True)
    init_bin = root / "init"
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
            init_bin,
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
        kernel=kernel,
    )

    boot(
        tmp,
        "p0-ro",
        rootfs,
        healthy,
        (
            "ZFS_P0_CONFIGS=1",
            "ZFS_P0_EXACT_POOL_MATCH=OK",
            "ZFS_P0_RO_EROFS=-30",
            "ZFS_P0_RO_OK",
        ),
        kernel=kernel,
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
        kernel=kernel,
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
        kernel=kernel,
    )

    if enc_fixtures is not None:
        enc_dir = Path(enc_fixtures)
        if not enc_dir.is_dir():
            if require_enc:
                raise FileNotFoundError(f"encrypted fixture directory not found: {enc_dir}")
            print(f"Skipping encrypted wrong-key checks ({enc_dir} not present)", flush=True)
            return
        plain_src = enc_dir / "plain.img"
        if plain_src.is_file():
            plain_copy = tmp / "plain-p0-rw.img"
            shutil.copyfile(plain_src, plain_copy)
            boot(
                tmp,
                "p0-rw:plain",
                rootfs,
                [plain_copy],
                (
                    "ZFS_P0_CONFIGS=1",
                    "ZFS_P0_EXACT_POOL_MATCH=OK",
                    "ZFS_P0_RW_EINVAL=-22",
                    "ZFS_P0_RW_EBUSY=-16",
                    "ZFS_P0_RW_PROP_PERSIST=OK",
                    "ZFS_P0_RW_POOL_PROP_PERSIST=OK",
                    "ZFS_P0_RW_EOPNOTSUPP=-95",
                    "ZFS_P0_RW_OK",
                ),
                kernel=kernel,
                read_only=False,
            )
        elif require_enc:
            raise FileNotFoundError(f"missing {plain_src}")
        else:
            print(f"Skipping p0-rw:plain check ({plain_src} missing)", flush=True)

        for pool, mode, key_name in (
            ("encraw", "raw", "encrypted-raw.key"),
            ("encpass", "pass", "encrypted-passphrase.txt"),
        ):
            img_src = enc_dir / f"{pool}.img"
            key_src = enc_dir / key_name
            if not img_src.is_file() or not key_src.is_file():
                if require_enc:
                    raise FileNotFoundError(f"missing {img_src} or {key_src}")
                print(f"Skipping {pool} wrong-key check (fixture files missing)", flush=True)
                continue
            img_copy = tmp / f"{pool}.img"
            shutil.copyfile(img_src, img_copy)
            enc_rootfs = make_enc_rootfs(tmp, f"enc-{pool}", init_bin, key_src)
            boot(
                tmp,
                f"enc-wrongkey-{mode}:{pool}:{pool}/child",
                enc_rootfs,
                [img_copy],
                (
                    "ZFS_EIO_ENC_MOUNT=0",
                    "ZFS_EIO_WRONGKEY_TRANSPORT_STATUS=22",
                    "ZFS_EIO_WRONGKEY=-22",
                ),
                kernel=kernel,
            )


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("kernel", nargs="?", type=Path, default=DEFAULT_KERNEL)
    ap.add_argument(
        "--enc-fixtures",
        type=Path,
        default=None,
        help="Directory with OpenZFS encraw/encpass fixtures (defaults to MOSS_ZFS_ORACLE_DIR or /tmp/curie-zfs-oracle-fixtures-v2 when present)",
    )
    return ap.parse_args(argv)


if __name__ == "__main__":
    if not os.path.exists("/dev/kvm"):
        sys.exit("error: /dev/kvm not available")
    args = parse_args(sys.argv[1:])
    require_enc = args.enc_fixtures is not None
    enc_dir = args.enc_fixtures or Path(
        os.environ.get("MOSS_ZFS_ORACLE_DIR", "/tmp/curie-zfs-oracle-fixtures-v2")
    )
    with tempfile.TemporaryDirectory(prefix="moss-zfs-eio-") as d:
        run(Path(d), args.kernel, enc_fixtures=enc_dir, require_enc=require_enc)
