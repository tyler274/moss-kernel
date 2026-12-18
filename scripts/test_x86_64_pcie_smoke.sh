#!/usr/bin/env bash
# Boots the x86_64 kernel under QEMU q35 with an AMD IOMMU, an NVMe disk,
# virtio-gpu-pci and qemu-xhci, and runs the in-kernel `--nvme-gpu-smoke`
# test: ACPI MCFG ECAM config space, MSI-X programming, AMD-Vi enable and
# command completion, IOAPIC routing, and NVMe 4 KiB and PRP-list
# write/read-back, plus the boot-time `.__moss_ex_table` #GP/#PF fixup
# self-test. Uses KVM when available and TCG otherwise.
#
# Usage: scripts/test_x86_64_pcie_smoke.sh [KERNEL]
set -euo pipefail

kernel="${1:-target/x86_64-unknown-none/release/moss}"
[[ -f "${kernel}" ]] || { echo "ERROR: kernel not found: ${kernel}" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
truncate -s 64M "${work}/nvme.img"

if [[ -z "${FORCE_TCG:-}" && -w /dev/kvm ]]; then
    accel=(-accel kvm -cpu host)
else
    accel=(-accel tcg -cpu max)
fi

set +e
timeout 300 qemu-system-x86_64 -M q35,kernel-irqchip=split "${accel[@]}" \
    -smp 2 -m 2G -nographic -no-reboot -monitor none \
    -device amd-iommu \
    -drive "if=none,id=nv0,file=${work}/nvme.img,format=raw" \
    -device nvme,serial=moss0,drive=nv0 \
    -device virtio-gpu-pci -device qemu-xhci \
    -kernel "${kernel}" -append "--nvme-gpu-smoke" >"${work}/serial.log" 2>&1
status=$?
set -e
cat "${work}/serial.log"

if [[ ${status} -ne 0 ]]; then
    echo "ERROR: QEMU exited with status ${status}" >&2
    exit 1
fi
for marker in "MOSS_NVME_GPU_SMOKE_PASS" "amd-vi: enabled IOMMU" "pcie: mapped MCFG ECAM" \
    "irq_mode=MsiX" "CURIE_FC_EXIT=0" "__moss_ex_table self-test PASSED" \
    "domain bind self-test passed"; do
    grep -aqF "${marker}" "${work}/serial.log" || {
        echo "ERROR: missing serial marker: ${marker}" >&2
        exit 1
    }
done
if grep -aqi "panicked" "${work}/serial.log"; then
    echo "ERROR: kernel panicked" >&2
    exit 1
fi
echo "x86_64 PCIe/NVMe/AMD-Vi smoke passed (${accel[1]})"
