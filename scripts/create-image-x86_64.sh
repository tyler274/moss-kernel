#!/usr/bin/env bash
set -euo pipefail

if ! command -v mkfs.ext4 &> /dev/null; then
    echo "mkfs.ext4 could not be found. Please install e2fsprogs." >&2
    exit 1
fi

base="$( cd "$( dirname "${BASH_SOURCE[0]}" )"/.. && pwd )"
img="${1:-$base/moss-x86_64.img}"
alpine_url="https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/alpine-minirootfs-3.23.3-x86_64.tar.gz"
alpine_tar="$base/build/alpine-minirootfs-x86_64.tar.gz"
rootfs_dir="$base/build/rootfs-x86_64"

mkdir -p "$base/build"

if [ ! -f "$alpine_tar" ]; then
    echo "Downloading Alpine x86_64 minirootfs..."
    if command -v curl &> /dev/null; then
        curl -fLsS -o "$alpine_tar" "$alpine_url"
    elif command -v wget &> /dev/null; then
        wget -q -O "$alpine_tar" "$alpine_url"
    else
        echo "Neither curl nor wget found to download Alpine minirootfs." >&2
        exit 1
    fi
fi

rm -rf "$rootfs_dir"
mkdir -p "$rootfs_dir"
tar -xzf "$alpine_tar" -C "$rootfs_dir"
mkdir -p "$rootfs_dir/bin" "$rootfs_dir/dev" "$rootfs_dir/tmp" "$rootfs_dir/proc" "$rootfs_dir/sys"

if [ -d "$base/build/extra_bins_x86_64" ]; then
    cp "$base/build/extra_bins_x86_64/"* "$rootfs_dir/bin/"
fi

# Build static x86_64-unknown-linux-musl usertest binary.
pushd "$base/usertest" &>/dev/null
cargo build --release --target x86_64-unknown-linux-musl
popd &>/dev/null

usertest_binary="$base/target/x86_64-unknown-linux-musl/release/usertest"
if [ ! -f "$usertest_binary" ]; then
    usertest_binary="$base/usertest/target/x86_64-unknown-linux-musl/release/usertest"
fi

if [ ! -f "$usertest_binary" ]; then
    echo "Failed to locate compiled x86_64 usertest binary." >&2
    exit 1
fi

cp "$usertest_binary" "$rootfs_dir/bin/usertest"
chmod 0755 "$rootfs_dir/bin/usertest"

# Build the static moss-bhyve VMM, run by the bhyve usertests.
cargo build --release --manifest-path "$base/crates/moss-bhyve/Cargo.toml" --target x86_64-unknown-linux-musl
install -m 0755 "$base/target/x86_64-unknown-linux-musl/release/moss-bhyve" "$rootfs_dir/bin/moss-bhyve"

rm -f "$img"
mkfs.ext4 -F -q -d "$rootfs_dir" "$img" 64M
echo "Created x86_64 ext4 rootfs image: $img"
