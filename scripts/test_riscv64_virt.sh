#!/usr/bin/env bash
# Boots crates/moss-riscv64-virt on QEMU virt (riscv64gc, OpenSBI fw_dynamic)
# with 1 and 4 harts and asserts S-mode entry, Sv39 with a faulting W^X probe,
# every hart online via SBI HSM, then PID 1 (user/init.rs) running in U-mode:
# getpid() == 1, .data loaded, .bss zeroed, write() of a kernel pointer
# refused with -EFAULT, and exit(0) powering off through SBI SRST.
set -euo pipefail

cd "$(dirname "$0")/../crates/moss-riscv64-virt"
cargo build --release
kernel=target/riscv64gc-unknown-none-elf/release/moss-riscv64-virt
qemu=${QEMU:-qemu-system-riscv64}
"$qemu" --version | head -1

fail=0
for harts in 1 4; do
    log=$(mktemp)
    status=0
    timeout 30 "$qemu" -M virt -cpu rv64 -smp "$harts" -m 256M -nographic \
        -monitor none -bios default -kernel "$kernel" >"$log" 2>&1 || status=$?
    tr -d '\r' <"$log" | grep -E '^(moss-riscv64|RISCV64_|init:)' || true
    missing=
    for want in \
        "RISCV64_VIRT_OK harts_online=${harts}/${harts} sv39=on wx_probe=faulted" \
        "init: U-mode pid=1 data=42 bss_zero=true kernel_ptr_write=-14 ok=true" \
        "RISCV64_PID1_EXIT status=0 "; do
        grep -qF "$want" "$log" || missing="$want"
    done
    if [[ "$status" -ne 0 ]]; then
        echo "FAIL (-smp $harts): QEMU exited with $status (124 = no SRST power-off before timeout)" >&2
        fail=1
    elif [[ -n "$missing" ]]; then
        echo "FAIL (-smp $harts): missing '$missing'" >&2
        fail=1
    elif grep -q "PANIC" "$log"; then
        echo "FAIL (-smp $harts): kernel panicked" >&2
        fail=1
    else
        echo "PASS (-smp $harts)"
    fi
    rm -f "$log"
done
exit "$fail"
