#!/usr/bin/env bash
# Runs usertest/raidz_host.rs, the host test of the kernel's shared RAIDZ VFS
# device, against the OpenZFS 2.4.5 RAIDZ1 fixture in usertest/fixtures.
#
# zdb must be on PATH; the test fails rather than skipping the OpenZFS check.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${TMPDIR:-/tmp}/moss-raidz-host
target_dir=${CARGO_TARGET_DIR:-$work/target}
fixtures=$work/fixtures
mkdir -p "$fixtures"

for zst in "$root"/usertest/fixtures/m5b-raidz1/*.img.zst; do
    zstd -q -d -f "$zst" -o "$fixtures/$(basename "$zst" .zst)"
done
(cd "$fixtures" && sha256sum -c --quiet "$root/usertest/fixtures/m5b-raidz1/SHA256SUMS")

# Prints the rlib and rmeta of the last artifact cargo built for this crate.
artifacts() {
    (cd "$root/crates/$1" &&
        CARGO_TARGET_DIR=$target_dir cargo build --release \
            --target x86_64-unknown-linux-gnu --message-format=json "${@:2}") |
        grep "\"name\":\"${1//-/_}\"" | grep -o '"filenames":\[[^]]*\]' | tail -n 1 |
        grep -o '/[^"]*\.r\(lib\|meta\)'
}

externs=()
for crate in moss-zfs moss-zfs-ioctl; do
    files=$(artifacts "$crate")
    [ -n "$files" ] || { echo "no artifacts for $crate" >&2; exit 1; }
    for f in $files; do
        externs+=(--extern "${crate//-/_}=$f")
    done
done

rustc --edition=2024 --test --cfg moss_zfs_host -O "${externs[@]}" \
    "$root/usertest/raidz_host.rs" -o "$work/raidz_host"

zdb -V 2>/dev/null | grep -m1 '^zfs-' || true
MOSS_ZFS_M5B_ORACLE_DIR=$fixtures MOSS_ZFS_REQUIRE_ZDB=1 "$work/raidz_host" "$@"
