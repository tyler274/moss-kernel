#!/usr/bin/env just --justfile

create-image:
    ./scripts/create-image.sh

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

# Link the x86_64 bare-metal kernel with ElyLD (override binary via ELYLD=/path/to/elyld)
build-x86_64-elyld elyld="${ELYLD:-elyld}":
    RUSTFLAGS='-C relocation-model=static -C code-model=kernel -C linker-flavor=ld -C linker={{elyld}} -C link-arg=-z -C link-arg=max-page-size=0x1000 --cfg chacha20_backend="soft"' cargo build --target x86_64-unknown-none

# Run host unit tests for libkernel (includes both arm64 and x86_64 paging suites)
test-unit:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test --package libkernel --all-features --target "$host_target"

test-unit-arm64:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test --package libkernel --all-features --target "$host_target" arch::arm64

test-unit-x86_64:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo test --package libkernel --all-features --target "$host_target" arch::x86_64

# Fast Tier 0 checks: formatting, clippy (arm64 + x86_64 + libkernel), unit tests, and x86_64 link
ci-tier0:
    #!/usr/bin/env sh
    set -eu
    host_target="$(rustc --version --verbose | awk -F': ' '/^host:/ {print $2; exit}')"
    cargo fmt --all -- --check
    cargo clippy --target aarch64-unknown-none-softfloat -- -D warnings
    cargo clippy --target x86_64-unknown-none -- -D warnings
    cargo clippy -p libkernel --target "$host_target" --all-features --all-targets -- -D warnings
    cargo test --package libkernel --all-features --target "$host_target"
    cargo build --target x86_64-unknown-none

test-kunit:
    cargo test --release

test-userspace:
    cargo run -r -- --init /bin/usertest
