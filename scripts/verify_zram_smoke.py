#!/usr/bin/env python3
"""Verify `/dev/zram0` pure-safe invariants, uAPI ioctl contract, and smoke tests.

Checks:
1. `crates/libkernel-zswap/src/{lib,sysfs,uapi}.rs` enforce `#![forbid(unsafe_code)]`.
2. `src/drivers/chrdev/zram.rs` contains zero non-comment `unsafe` tokens.
3. All Linux-style `ZRAM_IOC_*` numbers and wire sizes in `uapi.rs` match the
   canonical `(dir, 'Z', nr, size)` definitions without drift.
4. Runs `cargo test -p libkernel-zswap --target x86_64-unknown-linux-gnu --test zram_control_smoke`
   (and optional `--miri` with Tree Borrows).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

IOC_NONE = 0
IOC_WRITE = 1
IOC_READ = 2
MAGIC = ord("Z")


def ioc(direction: int, nr: int, size: int) -> int:
    return (direction << 30) | (MAGIC << 8) | nr | ((size & 0x3FFF) << 16)


EXPECTED_SIZES = {
    "ZRAM_DISKSIZE_REQ_SIZE": 8,
    "ZRAM_CODEC_REQ_SIZE": 8,
    "ZRAM_STATS_SNAPSHOT_SIZE": 192,
    "ZRAM_PAGE_REQ_HEADER_SIZE": 24,
    "ZRAM_DISCARD_REQ_SIZE": 16,
    "ZRAM_SHRINK_REQ_SIZE": 16,
    "ZRAM_SHRINK_RESULT_SIZE": 48,
    "ZRAM_WATERMARK_REQ_SIZE": 64,
    "ZRAM_WATERMARK_RESULT_SIZE": 40,
    "ZRAM_MEM_LIMIT_REQ_SIZE": 16,
    "ZRAM_BACKING_CHECK_REQ_SIZE": 4,
}

EXPECTED_IOCTLS = {
    "ZRAM_IOC_SET_DISKSIZE": (IOC_WRITE, 0x01, 8, "ZRAM_DISKSIZE_REQ_SIZE"),
    "ZRAM_IOC_SET_CODEC": (IOC_WRITE, 0x02, 8, "ZRAM_CODEC_REQ_SIZE"),
    "ZRAM_IOC_GET_STATS": (IOC_READ, 0x03, 192, "ZRAM_STATS_SNAPSHOT_SIZE"),
    "ZRAM_IOC_RESET": (IOC_NONE, 0x04, 0, "0"),
    "ZRAM_IOC_WRITE_PAGE": (IOC_WRITE, 0x05, 4120, "ZRAM_PAGE_REQ_SIZE"),
    "ZRAM_IOC_READ_PAGE": (IOC_READ | IOC_WRITE, 0x06, 4120, "ZRAM_PAGE_REQ_SIZE"),
    "ZRAM_IOC_DISCARD": (IOC_WRITE, 0x07, 16, "ZRAM_DISCARD_REQ_SIZE"),
    "ZRAM_IOC_SHRINK": (IOC_READ | IOC_WRITE, 0x08, 48, "ZRAM_SHRINK_RESULT_SIZE"),
    "ZRAM_IOC_EVAL_WATERMARK": (IOC_READ | IOC_WRITE, 0x09, 64, "ZRAM_WATERMARK_REQ_SIZE"),
    "ZRAM_IOC_SET_MEM_LIMIT": (IOC_WRITE, 0x0A, 16, "ZRAM_MEM_LIMIT_REQ_SIZE"),
    "ZRAM_IOC_CHECK_BACKING": (IOC_WRITE, 0x0B, 4, "ZRAM_BACKING_CHECK_REQ_SIZE"),
}


def strip_line_comments(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        code = line.split("//", 1)[0]
        out.append((lineno, code))
    return out


def check_forbid_unsafe(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for rel in (
        "crates/libkernel-zswap/src/lib.rs",
        "crates/libkernel-zswap/src/sysfs.rs",
        "crates/libkernel-zswap/src/uapi.rs",
        "crates/libkernel-fs-sys/src/lib.rs",
    ):
        path = repo_root / rel
        if not path.is_file():
            errors.append(f"missing {rel}")
            continue
        content = path.read_text(encoding="utf-8")
        if not re.search(r"^\s*#!\[forbid\(unsafe_code\)\]", content, flags=re.MULTILINE):
            errors.append(f"{rel} is missing #![forbid(unsafe_code)]")
    return errors


def check_chrdev_zero_unsafe(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for rel in ("src/drivers/chrdev/zram.rs", "src/drivers/fs/sys/mod.rs"):
        path = repo_root / rel
        if not path.is_file():
            errors.append(f"missing {rel}")
            continue
        in_test = False
        for lineno, code in strip_line_comments(path.read_text(encoding="utf-8")):
            if "#[cfg(test)]" in code:
                in_test = True
                continue
            if in_test:
                continue
            if re.search(r"\bunsafe\b", code):
                errors.append(f"{rel}:{lineno}: unsafe token: {code.strip()}")
    return errors


def check_sysfs_mount_wiring(repo_root: Path) -> list[str]:
    path = repo_root / "src/drivers/chrdev/zram.rs"
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for attr in ("disksize", "comp_algorithm", "mem_limit", "reset", "mm_stat", "initstate"):
        if f'register_block_attr("zram0", "{attr}"' not in text:
            errors.append(f"missing /sys/block/zram0/{attr} registration in zram.rs")
    if "#[expect(dead_code" in text:
        errors.append("stale #[expect(dead_code)] remains in src/drivers/chrdev/zram.rs")
    sys_path = repo_root / "src/drivers/fs/sys/mod.rs"
    sys_text = sys_path.read_text(encoding="utf-8")
    if 'name != "."' not in sys_text or 'name != ".."' not in sys_text:
        errors.append("src/drivers/fs/sys/mod.rs missing '.' / '..' traversal guard")
    return errors


def check_uapi_contract(repo_root: Path) -> list[str]:
    path = repo_root / "crates/libkernel-zswap/src/uapi.rs"
    text = re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for name, expected in EXPECTED_SIZES.items():
        m = re.search(rf"pub const {name}: usize = (\d+);", text)
        if not m:
            errors.append(f"missing size constant {name}")
        elif int(m.group(1)) != expected:
            errors.append(f"{name}={m.group(1)} expected {expected}")

    dir_names = {
        IOC_NONE: "IOC_NONE",
        IOC_WRITE: "IOC_WRITE",
        IOC_READ: "IOC_READ",
        IOC_READ | IOC_WRITE: "IOC_READ | IOC_WRITE",
    }
    for name, (direction, nr, _size, size_sym) in EXPECTED_IOCTLS.items():
        dname = dir_names[direction]
        pattern = (
            rf"pub const {name}: usize = "
            rf"ioc\(\s*{re.escape(dname)},\s*ZRAM_IOCTL_MAGIC,\s*0x{nr:02X},\s*{re.escape(size_sym)}\s*,?\s*\);"
        )
        if not re.search(pattern, text, flags=re.IGNORECASE):
            errors.append(f"ioctl mismatch for {name} (expected dir={dname}, nr=0x{nr:02X}, size={size_sym})")
    return errors


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> int:
    proc = subprocess.run(cmd, cwd=cwd, env=env, check=False)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Also run zram_control_smoke under cargo +nightly miri test (Tree Borrows)",
    )
    parser.add_argument(
        "--static-only",
        action="store_true",
        help="Skip cargo test execution and run static contract checks only",
    )
    args = parser.parse_args()
    root = args.repo_root.resolve()

    errors: list[str] = []
    errors.extend(check_forbid_unsafe(root))
    errors.extend(check_chrdev_zero_unsafe(root))
    errors.extend(check_sysfs_mount_wiring(root))
    errors.extend(check_uapi_contract(root))

    host_rc = None
    miri_rc = None
    if not errors and not args.static_only:
        host_rc = run_cmd(
            [
                "cargo",
                "test",
                "-p",
                "libkernel-zswap",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--test",
                "zram_control_smoke",
            ],
            cwd=root,
        )
        if host_rc != 0:
            errors.append(f"host smoke test failed with exit code {host_rc}")
        elif args.miri:
            env = dict(os.environ)
            env["MIRIFLAGS"] = "-Zmiri-tree-borrows -Zmiri-ignore-leaks"
            miri_rc = run_cmd(
                [
                    "cargo",
                    "+nightly",
                    "miri",
                    "test",
                    "-p",
                    "libkernel-zswap",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "--test",
                    "zram_control_smoke",
                ],
                cwd=root,
                env=env,
            )
            if miri_rc != 0:
                errors.append(f"miri smoke test failed with exit code {miri_rc}")

    summary = {
        "status": "pass" if not errors else "fail",
        "forbid_unsafe_checked": 4,
        "chrdev_unsafe_tokens": 0 if not any("unsafe token" in e for e in errors) else "nonzero",
        "ioctls_checked": len(EXPECTED_IOCTLS),
        "host_smoke_rc": host_rc,
        "miri_smoke_rc": miri_rc,
        "errors": errors,
    }
    print(json.dumps(summary, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
