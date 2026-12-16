#!/usr/bin/env just --justfile

create-image:
    ./scripts/create-image.sh

create-image-x86_64:
    ./scripts/create-image-x86_64.sh

run:
    #!/usr/bin/env sh
    # Create moss.img if it doesn't exist
    if [ ! -f moss.img ]; then
    just create-image
    fi
    cargo run --release -- --init /bin/ash

# Build bare-metal kernels
build-arm64:
    cargo build --target aarch64-unknown-none-softfloat

build-x86_64:
    cargo build --target x86_64-unknown-none

build-x86_64-release:
    cargo build --release --target x86_64-unknown-none

# Link the x86_64 bare-metal kernel with ElyLD (override binary via ELYLD=/path/to/elyld)
build-x86_64-elyld elyld="${ELYLD:-elyld}":
    RUSTFLAGS='-Zunstable-options --jobs-frontend=8 -C relocation-model=static -C code-model=kernel -C force-frame-pointers=yes -C linker-flavor=ld -C linker={{elyld}} -C link-arg=-z -C link-arg=max-page-size=0x1000 --cfg chacha20_backend="soft"' cargo build --target x86_64-unknown-none

build-x86_64-release-elyld elyld="${ELYLD:-elyld}":
    RUSTFLAGS='-Zunstable-options --jobs-frontend=8 -C relocation-model=static -C code-model=kernel -C force-frame-pointers=yes -C linker-flavor=ld -C linker={{elyld}} -C link-arg=-z -C link-arg=max-page-size=0x1000 --cfg chacha20_backend="soft"' cargo build --release --target x86_64-unknown-none

# Build the self-contained Moss x86_64 UEFI PE32+ UKI (`build/moss-x86_64.efi`)
build-uefi-x86_64:
    ./scripts/build-uefi-x86_64.sh --release

build-uefi-x86_64-elyld elyld="${ELYLD:-elyld}":
    ./scripts/build-uefi-x86_64.sh --release --uefi-linker {{elyld}} --out build/moss-x86_64-elyld.efi

# Fast edit-check loop using nightly parallel frontend (`--jobs-frontend=8`)
check-fast:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    RUSTFLAGS='-Zunstable-options --jobs-frontend=8' cargo check \
        -p libkernel-core -p libkernel-cpu -p libkernel-pci -p libkernel-proc \
        -p libkernel-sync -p libkernel-memory -p libkernel-arch \
        -p libkernel-vfs -p libkernel-fs-ext4 -p libkernel-fs-fat32 \
        -p libkernel-fs-squashfs -p libkernel-fs-tmpfs -p libkernel-proc-vm \
        -p libkernel --all-features --target "$host_target"
    cargo check --target x86_64-unknown-none

# Run Tier 2 Kani formal verification proofs across all verified subcrates
verify-kani:
    cargo kani --package libkernel-cpu
    cargo kani --package libkernel-pci
    cargo kani --package libkernel-memory --all-features
    cargo kani --package libkernel-arch
    cargo kani --package libkernel-fs-squashfs

# Run host unit tests for libkernel workspace crates (includes both arm64 and x86_64 paging suites)
test-unit:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test \
        -p libkernel-core -p libkernel-cpu -p libkernel-pci -p libkernel-proc \
        -p libkernel-sync -p libkernel-memory -p libkernel-arch \
        -p libkernel-vfs -p libkernel-fs-ext4 -p libkernel-fs-fat32 \
        -p libkernel-fs-squashfs -p libkernel-fs-tmpfs -p libkernel-proc-vm \
        -p libkernel --all-features --target "$host_target"

test-unit-arm64:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test --package libkernel-arch --target "$host_target" arm64

test-unit-x86_64:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test --package libkernel-arch --target "$host_target" x86_64

# Fast Tier 0 checks: formatting, clippy (arm64 + x86_64 + uefi + libkernel workspace), unit tests, and x86_64/UEFI link
ci-tier0:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo fmt --all -- --check
    cargo clippy --target aarch64-unknown-none-softfloat -- -D warnings
    cargo clippy --target x86_64-unknown-none -- -D warnings
    cargo clippy -p moss-uefi --target x86_64-unknown-uefi -- -D warnings
    cargo clippy -p moss-uefi --target "$host_target" --all-targets -- -D warnings
    cargo clippy \
        -p libkernel-core -p libkernel-cpu -p libkernel-pci -p libkernel-proc \
        -p libkernel-sync -p libkernel-memory -p libkernel-arch \
        -p libkernel-vfs -p libkernel-fs-ext4 -p libkernel-fs-fat32 \
        -p libkernel-fs-squashfs -p libkernel-fs-tmpfs -p libkernel-proc-vm \
        -p libkernel --target "$host_target" --all-features --all-targets -- -D warnings
    cargo test \
        -p libkernel-core -p libkernel-cpu -p libkernel-pci -p libkernel-proc \
        -p libkernel-sync -p libkernel-memory -p libkernel-arch \
        -p libkernel-vfs -p libkernel-fs-ext4 -p libkernel-fs-fat32 \
        -p libkernel-fs-squashfs -p libkernel-fs-tmpfs -p libkernel-proc-vm \
        -p libkernel --all-features --target "$host_target"
    cargo test --package moss-uefi --target "$host_target"
    cargo build --target x86_64-unknown-none
    ./scripts/build-uefi-x86_64.sh --debug --kernel-elf target/x86_64-unknown-none/debug/moss --out build/moss-x86_64-debug.efi

test-kunit:
    cargo test --release

test-userspace:
    cargo run -r -- --init /bin/usertest

# Run x86_64 Ring-3 embedded /bin/init_smoke fallback in 4-vCPU Firecracker (--no-rootfs)
test-smoke-x86_64:
    cargo build --release --target x86_64-unknown-none
    ./scripts/run_firecracker_x86_64.sh --no-rootfs --timeout 10

# Run x86_64 usertest suite on ext4 rootfs over virtio-blk in 4-vCPU Firecracker
# Pass an optional substring filter (e.g. `just test-userspace-x86_64 socket` for a sub-second run)
test-userspace-x86_64 filter="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ ! -f moss-x86_64.img ]; then
        ./scripts/create-image-x86_64.sh
    fi
    cargo build --release --target x86_64-unknown-none
    if [ -n "{{filter}}" ]; then
        ./scripts/run_firecracker_x86_64.sh --filter "{{filter}}" --timeout 15
    else
        ./scripts/run_firecracker_x86_64.sh --timeout 30
    fi
