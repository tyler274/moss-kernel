#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PURE_SAFE_CRATES=(
    "crates/atg-sched"
    "crates/elysia"
    "crates/libkernel-asym-sched"
    "crates/libkernel-atg"
    "crates/libkernel-bpf"
    "crates/libkernel-bpf-jit"
    "crates/libkernel-caps"
    "crates/libkernel-clone"
    "crates/libkernel-copy-range"
    "crates/libkernel-cpu"
    "crates/libkernel-cpufreq-arm"
    "crates/libkernel-cpufreq"
    "crates/libkernel-cpufreq-intel"
    "crates/libkernel-cpufreq-rv"
    "crates/libkernel-dm-crypt"
    "crates/libkernel-epoll"
    "crates/libkernel-exit-state"
    "crates/libkernel-fd-table"
    "crates/libkernel-flock"
    "crates/libkernel-fs-ext4"
    "crates/libkernel-fs-anon"
    "crates/libkernel-fs-cgroup"
    "crates/libkernel-fs-dev"
    "crates/libkernel-fs-fat32"
    "crates/libkernel-fs-overlay"
    "crates/libkernel-fs-squashfs"
    "crates/libkernel-fs-sys"
    "crates/libkernel-fs-tmpfs"
    "crates/libkernel-futex"
    "crates/libkernel-inotify"
    "crates/libkernel-input"
    "crates/libkernel-iommu"
    "crates/libkernel-iov"
    "crates/libkernel-irq-core"
    "crates/libkernel-itimer"
    "crates/libkernel-linuxkpi"
    "crates/libkernel-macho"
    "crates/libkernel-media"
    "crates/libkernel-mount"
    "crates/libkernel-net-fw"
    "crates/libkernel-net-msg"
    "crates/libkernel-net-sockopt"
    "crates/libkernel-net-unix"
    "crates/libkernel-net-wg"
    "crates/libkernel-nested-svm"
    "crates/libkernel-ntsync"
    "crates/libkernel-nvme"
    "crates/libkernel-nvme-core"
    "crates/libkernel-open-flags"
    "crates/libkernel-partition"
    "crates/libkernel-pci"
    "crates/libkernel-pipe"
    "crates/libkernel-prctl"
    "crates/libkernel-proc"
    "crates/libkernel-proc-dir"
    "crates/libkernel-proc-vm"
    "crates/libkernel-proc-fmt"
    "crates/libkernel-ptrace"
    "crates/libkernel-pvclock"
    "crates/libkernel-riscv64"
    "crates/libkernel-rtl8126"
    "crates/libkernel-rt"
    "crates/libkernel-ftmr"
    "crates/libkernel-sched-policy"
    "crates/libkernel-sched-state"
    "crates/libkernel-security"
    "crates/libkernel-seek"
    "crates/libkernel-socket-desc"
    "crates/libkernel-stat"
    "crates/libkernel-stat-abi"
    "crates/libkernel-statfs-abi"
    "crates/libkernel-ttd"
    "crates/libkernel-timerfd"
    "crates/libkernel-tty"
    "crates/libkernel-usb"
    "crates/libkernel-uts"
    "crates/libkernel-userfaultfd"
    "crates/libkernel-vbs"
    "crates/libkernel-vfs"
    "crates/libkernel-vmm"
    "crates/libkernel-wait"
    "crates/libkernel-wireless"
    "crates/libkernel-xattr"
    "crates/libkernel-cpufreq-amd"
    "crates/libkernel-perf"
    "crates/libkernel-platform"
    "crates/libkernel-rdma"
    "crates/libkernel-zcp"
    "crates/libkernel-zswap"
    "crates/moss-atg-cyrene-sim"
    "crates/moss-fw-tables"
    "crates/moss-nv-shim"
    "crates/moss-recover"
    "crates/moss-ttd"
    "crates/moss-zfs"
    "crates/moss-zfs-cli"
    "crates/moss-zfs-ioctl"
)

AUDITED_CRATES=(
    "crates/libkernel-core"
    "crates/libkernel-arch"
    "crates/libkernel-sync"
    "crates/libkernel-memory"
    "crates/moss-zfs-simd"
    "crates/moss-ostd"
    "crates/moss-bhyve"
    "crates/moss-riscv64-virt"
)

STRICT_SAFETY_CRATES=(
    "crates/libkernel-core"
    "crates/libkernel-arch"
    "crates/libkernel-sync"
    "crates/libkernel-memory"
    "crates/moss-zfs-simd"
    "crates/moss-ostd"
    "crates/moss-bhyve"
    "crates/moss-riscv64-virt"
)

# Ensure every crate under crates/ is explicitly classified.
for dir in crates/*; do
    [[ -d "${dir}" ]] || continue
    found=0
    for c in "${PURE_SAFE_CRATES[@]}" "${AUDITED_CRATES[@]}"; do
        if [[ "${dir}" == "${c}" ]]; then
            found=1
            break
        fi
    done
    if [[ "${found}" -eq 0 ]]; then
        echo "ERROR: unclassified crate directory ${dir}; add it to PURE_SAFE_CRATES or AUDITED_CRATES" >&2
        exit 1
    fi
done

count_loc() {
    local dir="$1"
    if [[ ! -d "${dir}" ]]; then
        echo 0
        return
    fi
    find "${dir}" -name '*.rs' -print0 | xargs -0 cat 2>/dev/null | wc -l
}

echo "=== Pure-Safe Crate Audit (#![forbid(unsafe_code)]) ==="
pure_safe_loc=0
for crate in "${PURE_SAFE_CRATES[@]}"; do
    lib_rs="${crate}/src/lib.rs"
    if ! grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "${lib_rs}"; then
        echo "ERROR: ${lib_rs} is missing #![forbid(unsafe_code)]" >&2
        exit 1
    fi
    # Check for any non-comment `unsafe` token in production sources (brace-aware #[cfg(test)] skip).
    violations="$(awk '
        function count_braces(s,    n, i, ch) {
            n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (ch == "{") { depth++; saw_open = 1 }
                else if (ch == "}") { depth-- }
                else if (ch == ";" && !saw_open) { pending_test = 0 }
            }
            if (saw_open && depth <= 0) { in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        }
        FNR == 1 { in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        /^[[:space:]]*\/\// { next }
        /^[[:space:]]*#\[cfg\(test\)\]/ { pending_test = 1; depth = 0; saw_open = 0; next }
        pending_test {
            in_test = 1
            count_braces($0)
            next
        }
        in_test {
            count_braces($0)
            next
        }
        /^[[:space:]]*#!\[forbid\(unsafe_code\)\]/ { next }
        /(^|[^a-zA-Z0-9_])unsafe([^a-zA-Z0-9_]|$)/ {
            printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ' $(find "${crate}/src" -name '*.rs' | sort))"
    if [[ -n "${violations}" ]]; then
        echo "ERROR: unsafe token found in pure-safe crate ${crate}:" >&2
        echo "${violations}" >&2
        exit 1
    fi
    loc="$(count_loc "${crate}/src")"
    pure_safe_loc=$((pure_safe_loc + loc))
    printf "  %-32s %6d LOC (forbid(unsafe_code), 0 violations)\n" "${crate}" "${loc}"
done

echo ""
echo "=== Audited TCB Crate Breakdown ==="
tcb_loc=0
for crate in "${AUDITED_CRATES[@]}"; do
    loc="$(count_loc "${crate}/src")"
    tcb_loc=$((tcb_loc + loc))
    undoc="$(awk '
        function count_braces(s,    n, i, ch) {
            n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (ch == "{") { depth++; saw_open = 1 }
                else if (ch == "}") { depth-- }
                else if (ch == ";" && !saw_open) { pending_test = 0 }
            }
            if (saw_open && depth <= 0) { in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        }
        FNR == 1 { delete line; in_test = 0; pending_test = 0; saw_open = 0; depth = 0 }
        { line[FNR] = $0 }
        /^[[:space:]]*\/\// { next }
        /^[[:space:]]*#\[cfg\(test\)\]/ { pending_test = 1; depth = 0; saw_open = 0; next }
        pending_test {
            in_test = 1
            count_braces($0)
            next
        }
        in_test {
            count_braces($0)
            next
        }
        /(^|[^a-zA-Z0-9_])unsafe[[:space:]]*\{/ {
            ok = 0
            for (k = FNR - 8; k <= FNR; k++) {
                if (k >= 1 && (line[k] ~ /SAFETY:/ || line[k] ~ /# Safety/)) ok = 1
            }
            if (!ok) printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
    ' $(find "${crate}/src" -name '*.rs' | sort))"
    undoc_count=0
    if [[ -n "${undoc}" ]]; then
        undoc_count="$(printf "%s\n" "${undoc}" | wc -l)"
    fi
    printf "  %-32s %6d LOC (%d undocumented unsafe blocks)\n" "${crate}" "${loc}" "${undoc_count}"
    for strict in "${STRICT_SAFETY_CRATES[@]}"; do
        if [[ "${crate}" == "${strict}" ]] && [[ "${undoc_count}" -gt 0 ]]; then
            echo "ERROR: ${crate} has undocumented unsafe blocks:" >&2
            echo "${undoc}" >&2
            exit 1
        fi
    done
done

kernel_src_loc="$(count_loc "src")"
tcb_loc=$((tcb_loc + kernel_src_loc))
printf "  %-32s %6d LOC\n" "src/" "${kernel_src_loc}"

total_loc=$((pure_safe_loc + tcb_loc))
pct_tenths=$((pure_safe_loc * 1000 / total_loc))
echo ""
echo "=== Summary ==="
printf "  Pure-safe LOC: %d / %d (%d.%d%%)\n" "${pure_safe_loc}" "${total_loc}" "$((pct_tenths / 10))" "$((pct_tenths % 10))"
printf "  Audited TCB LOC: %d / %d\n" "${tcb_loc}" "${total_loc}"
echo "TCB unsafe audit PASSED."
