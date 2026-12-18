#!/usr/bin/env bash
# Headless QEMU q35 + OVMF Enforcing Secure Boot + swtpm TPM 2.0 + Sprout
# verification harness for Moss x86_64 UEFI UKI (`moss.efi`).
#
# Strictly ephemeral PK/KEK/db keys are generated inside a temporary directory
# (never touching any host keystore). Runs:
#   1. Negative tamper-rejection: signed Sprout -> unsigned moss.efi refused by OVMF
#   2. Positive signed boot: signed Sprout (enforcing Secure Boot + TPM2) -> signed moss.efi
#      with Sprout LoadOptions handoff -> 2/2 SMP ACPI MADT -> Ring-3 smoke -> CURIE_FC_EXIT=0
#   3. Optional NixOS userspace test (when --nixos-rootfs and --nixos-squashfs are provided):
#      signed Sprout -> signed moss.efi -> NixOS ext4 + SquashFS /nix/store -> MOSS_NIXOS_SMOKE_PASS
#
# Usage:
#   ./scripts/verify_uefi_secureboot.sh --moss-efi <moss.efi> --sprout-efi <sprout.efi> \
#       [--nixos-rootfs <ext4>] [--nixos-squashfs <squashfs>] [--timeout <sec>]
set -euo pipefail

MOSS_EFI=""
SPROUT_EFI=""
NIXOS_ROOTFS=""
NIXOS_SQUASHFS=""
QEMU_TIMEOUT="${QEMU_TIMEOUT:-45}"
QEMU_ACCEL="${QEMU_ACCEL:-auto}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --moss-efi) MOSS_EFI="$2"; shift 2 ;;
        --sprout-efi) SPROUT_EFI="$2"; shift 2 ;;
        --nixos-rootfs) NIXOS_ROOTFS="$2"; shift 2 ;;
        --nixos-squashfs) NIXOS_SQUASHFS="$2"; shift 2 ;;
        --timeout) QEMU_TIMEOUT="$2"; shift 2 ;;
        --accel) QEMU_ACCEL="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "${MOSS_EFI}" ] && [ -f "${MOSS_EFI}" ] || { echo "ERROR: --moss-efi not found: ${MOSS_EFI}" >&2; exit 2; }
[ -n "${SPROUT_EFI}" ] && [ -f "${SPROUT_EFI}" ] || { echo "ERROR: --sprout-efi not found: ${SPROUT_EFI}" >&2; exit 2; }

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
SWTPM_BIN="${SWTPM_BIN:-swtpm}"
SBSIGN_BIN="${SBSIGN_BIN:-sbsign}"
VIRT_FW_VARS_BIN="${VIRT_FW_VARS_BIN:-virt-fw-vars}"
SBCTL_BIN="${SBCTL_BIN:-sbctl}"
PARTED_BIN="${PARTED_BIN:-parted}"
MKFS_VFAT_BIN="${MKFS_VFAT_BIN:-mkfs.vfat}"
MMD_BIN="${MMD_BIN:-mmd}"
MCOPY_BIN="${MCOPY_BIN:-mcopy}"

for cmd in "${QEMU_BIN}" "${SWTPM_BIN}" "${SBSIGN_BIN}" "${VIRT_FW_VARS_BIN}" "${PARTED_BIN}" "${MKFS_VFAT_BIN}" "${MMD_BIN}" "${MCOPY_BIN}"; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "ERROR: required command not found: ${cmd}" >&2; exit 1; }
done

detect_ovmf() {
    if [ -n "${OVMF_CODE_PATH:-}" ] && [ -n "${OVMF_VARS_PATH:-}" ]; then
        return 0
    fi
    local pairs=(
        "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
        "/usr/share/OVMF/OVMF_CODE.secboot.fd:/usr/share/OVMF/OVMF_VARS.fd"
        "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"
    )
    local pair code vars
    for pair in "${pairs[@]}"; do
        code="${pair%%:*}"
        vars="${pair#*:}"
        if [ -f "${code}" ] && [ -f "${vars}" ]; then
            OVMF_CODE_PATH="${code}"
            OVMF_VARS_PATH="${vars}"
            return 0
        fi
    done
    echo "ERROR: run inside 'nix develop' or set OVMF_CODE_PATH and OVMF_VARS_PATH to Secure Boot OVMF firmware" >&2
    exit 1
}

detect_ovmf

if [ "${QEMU_ACCEL}" = "auto" ]; then
    if [ -w /dev/kvm ]; then
        QEMU_ACCEL="kvm"
    else
        QEMU_ACCEL="tcg"
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/moss-uefi-sb.XXXXXX")"
SWTPM_PID=""
QEMU_PID=""
cleanup() {
    [ -n "${QEMU_PID}" ] && kill "${QEMU_PID}" 2>/dev/null || true
    [ -n "${SWTPM_PID}" ] && kill "${SWTPM_PID}" 2>/dev/null || true
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# 1. Generate strictly ephemeral PK/KEK/db keys inside WORK_DIR.
mkdir -p "${WORK_DIR}/keys"
if command -v "${SBCTL_BIN}" >/dev/null 2>&1; then
    echo "[keys] generating ephemeral PK/KEK/db keys via sbctl in ${WORK_DIR}"
    cat >"${WORK_DIR}/sbctl.conf" <<EOF
keydir: ${WORK_DIR}/keys
guid: ${WORK_DIR}/GUID
files_db: ${WORK_DIR}/files.db
bundles_db: ${WORK_DIR}/bundles.db
EOF
    "${SBCTL_BIN}" --disable-landlock --config "${WORK_DIR}/sbctl.conf" create-keys >/dev/null
else
    echo "[keys] generating ephemeral PK/KEK/db keys via openssl in ${WORK_DIR}"
    python3 -c 'import uuid; print(uuid.uuid4())' >"${WORK_DIR}/GUID"
    for role in PK KEK db; do
        mkdir -p "${WORK_DIR}/keys/${role}"
        openssl req -newkey rsa:2048 -nodes \
            -keyout "${WORK_DIR}/keys/${role}/${role}.key" \
            -new -x509 -sha256 -days 1 \
            -subj "/CN=Moss Ephemeral Test ${role}/" \
            -out "${WORK_DIR}/keys/${role}/${role}.pem" >/dev/null 2>&1
    done
fi

OWNER_GUID="$(tr -d '[:space:]' <"${WORK_DIR}/GUID")"
PK_PEM="${WORK_DIR}/keys/PK/PK.pem"
KEK_PEM="${WORK_DIR}/keys/KEK/KEK.pem"
DB_PEM="${WORK_DIR}/keys/db/db.pem"
DB_KEY="${WORK_DIR}/keys/db/db.key"

# 2. Enroll ephemeral keys into an ephemeral OVMF_VARS copy with Secure Boot enforcing.
ENROLLED_VARS="${WORK_DIR}/OVMF_VARS.enrolled.fd"
echo "[ovmf] enrolling ephemeral PK/KEK/db (owner=${OWNER_GUID}) into ${ENROLLED_VARS}"
"${VIRT_FW_VARS_BIN}" \
    -i "${OVMF_VARS_PATH}" \
    -o "${ENROLLED_VARS}" \
    --set-pk "${OWNER_GUID}" "${PK_PEM}" \
    --add-kek "${OWNER_GUID}" "${KEK_PEM}" \
    --add-db "${OWNER_GUID}" "${DB_PEM}" \
    --sb >/dev/null

# 3. Sign Sprout and Moss UKI with the ephemeral db key.
SPROUT_SIGNED="${WORK_DIR}/sprout.signed.efi"
MOSS_SIGNED="${WORK_DIR}/moss.signed.efi"
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_PEM}" --output "${SPROUT_SIGNED}" "${SPROUT_EFI}" >/dev/null 2>&1
"${SBSIGN_BIN}" --key "${DB_KEY}" --cert "${DB_PEM}" --output "${MOSS_SIGNED}" "${MOSS_EFI}" >/dev/null 2>&1

build_esp_image() {
    local img="$1"
    local boot_efi="$2"
    local moss_efi="$3"
    local sprout_toml="$4"
    local part="${img}.part"

    rm -f "${img}" "${part}"
    truncate -s 40M "${img}"
    "${PARTED_BIN}" --script "${img}" mklabel gpt >/dev/null 2>&1
    "${PARTED_BIN}" --script "${img}" mkpart primary fat32 1MiB 39MiB >/dev/null 2>&1
    "${PARTED_BIN}" --script "${img}" set 1 esp on >/dev/null 2>&1

    truncate -s 38M "${part}"
    "${MKFS_VFAT_BIN}" -F 32 -n EFI "${part}" >/dev/null
    "${MMD_BIN}" -i "${part}" ::/EFI ::/EFI/BOOT ::/EFI/moss ::/loader
    "${MCOPY_BIN}" -i "${part}" "${boot_efi}" ::/EFI/BOOT/BOOTX64.EFI
    "${MCOPY_BIN}" -i "${part}" "${moss_efi}" ::/EFI/moss/moss.efi
    "${MCOPY_BIN}" -i "${part}" "${sprout_toml}" ::/sprout.toml

    dd if="${part}" of="${img}" bs=1M seek=1 conv=notrunc status=none
    rm -f "${part}"
}

run_vm_case() {
    local case_name="$1"
    local esp_img="$2"
    local stop_regex="$3"
    local extra_disk1="${4:-}"
    local extra_disk2="${5:-}"

    local case_dir="${WORK_DIR}/case-${case_name}"
    rm -rf "${case_dir}"
    mkdir -p "${case_dir}/tpm"

    local vars_copy="${case_dir}/OVMF_VARS.fd"
    cp "${ENROLLED_VARS}" "${vars_copy}"

    local tpm_sock="${case_dir}/swtpm.sock"
    SERIAL_LOG="${case_dir}/serial.log"
    QEMU_STDERR="${case_dir}/qemu.stderr.log"
    : >"${SERIAL_LOG}"

    "${SWTPM_BIN}" socket \
        --tpm2 \
        --tpmstate "dir=${case_dir}/tpm" \
        --ctrl "type=unixio,path=${tpm_sock}" \
        --log "file=${case_dir}/swtpm.log,level=1" &
    SWTPM_PID=$!

    local tries=0
    while [ ! -S "${tpm_sock}" ]; do
        kill -0 "${SWTPM_PID}" 2>/dev/null || { echo "ERROR: swtpm exited early" >&2; exit 1; }
        tries=$((tries + 1))
        [ "${tries}" -lt 50 ] || { echo "ERROR: swtpm socket timeout" >&2; exit 1; }
        sleep 0.1
    done

    local qemu_args=(
        -machine "q35,smm=on,accel=${QEMU_ACCEL}"
        -global "driver=cfi.pflash01,property=secure,value=on"
        -smp 2
        -m 1024
        -nodefaults
        -no-reboot
        -display none
        -serial stdio
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}"
        -drive "if=pflash,format=raw,file=${vars_copy}"
        -chardev "socket,id=chrtpm,path=${tpm_sock}"
        -tpmdev "emulator,id=tpm0,chardev=chrtpm"
        -device "tpm-crb,tpmdev=tpm0"
        -drive "if=none,id=esp,format=raw,readonly=on,file=${esp_img}"
        -device "virtio-blk-pci,drive=esp,bootindex=1"
    )
    if [ "${QEMU_ACCEL}" = "kvm" ]; then
        qemu_args+=(-cpu host)
    else
        qemu_args+=(-cpu qemu64,+x2apic)
    fi
    if [ -n "${extra_disk1}" ]; then
        cp "${extra_disk1}" "${case_dir}/disk1.img"
        chmod u+w "${case_dir}/disk1.img"
        qemu_args+=(
            -drive "if=none,id=rootfs,format=raw,file=${case_dir}/disk1.img"
            -device "virtio-blk-pci,drive=rootfs"
        )
    fi
    if [ -n "${extra_disk2}" ]; then
        qemu_args+=(
            -drive "if=none,id=nixstore,format=raw,readonly=on,file=${extra_disk2}"
            -device "virtio-blk-pci,drive=nixstore"
        )
    fi

    "${QEMU_BIN}" "${qemu_args[@]}" </dev/null >"${SERIAL_LOG}" 2>"${QEMU_STDERR}" &
    QEMU_PID=$!

    local deadline=$(($(date +%s) + QEMU_TIMEOUT))
    while kill -0 "${QEMU_PID}" 2>/dev/null; do
        if [ -n "${stop_regex}" ] && grep -aEq -- "${stop_regex}" "${SERIAL_LOG}" 2>/dev/null; then
            sleep 1
            break
        fi
        [ "$(date +%s)" -lt "${deadline}" ] || break
        sleep 0.2
    done

    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
    fi
    wait "${QEMU_PID}" 2>/dev/null || true
    QEMU_PID=""

    if kill -0 "${SWTPM_PID}" 2>/dev/null; then
        kill "${SWTPM_PID}" 2>/dev/null || true
    fi
    wait "${SWTPM_PID}" 2>/dev/null || true
    SWTPM_PID=""
}

assert_grep() {
    local pat="$1" file="$2" desc="$3"
    if ! grep -aEq -- "${pat}" "${file}"; then
        echo "FAIL: ${desc} (missing pattern: ${pat})" >&2
        cat "${file}" >&2
        exit 1
    fi
}

assert_not_grep() {
    local pat="$1" file="$2" desc="$3"
    if grep -aEq -- "${pat}" "${file}"; then
        echo "FAIL: ${desc} (unexpected pattern: ${pat})" >&2
        cat "${file}" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Case 1: Negative tamper-rejection — signed Sprout -> UNSIGNED moss.efi
# ---------------------------------------------------------------------------
echo "[case 1] negative tamper-rejection: signed Sprout -> unsigned moss.efi"
cat >"${WORK_DIR}/case1.sprout.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "moss"

[actions.boot-moss.chainload]
path = "\\EFI\\moss\\moss.efi"
options = ["moss.uefi=unsigned-should-fail"]

[entries.moss]
title = "Moss Unsigned (Negative Test)"
actions = ["boot-moss"]
EOF

build_esp_image "${WORK_DIR}/case1.img" "${SPROUT_SIGNED}" "${MOSS_EFI}" "${WORK_DIR}/case1.sprout.toml"
run_vm_case "negative-unsigned" "${WORK_DIR}/case1.img" "SECURITY_VIOLATION|ACCESS_DENIED|unable to load image"
assert_grep "security posture: secure_boot=user \(enforcing\), shim=absent, tpm2_pcr_banks=0x0000000[1-9a-f]" "${SERIAL_LOG}" "Sprout enforcing Secure Boot + TPM2 posture"
assert_not_grep "\[moss-uefi\]" "${SERIAL_LOG}" "unsigned moss.efi must never execute under enforcing Secure Boot"
echo "  PASS: unsigned moss.efi rejected by OVMF enforcing Secure Boot"

# ---------------------------------------------------------------------------
# Case 2: Positive signed Sprout -> SIGNED moss.efi (SMP + Ring-3 smoke)
# ---------------------------------------------------------------------------
echo "[case 2] positive signed boot: Sprout (enforcing Secure Boot + swtpm) -> signed moss.efi"
cat >"${WORK_DIR}/case2.sprout.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "moss"

[actions.boot-moss.chainload]
path = "\\EFI\\moss\\moss.efi"
options = ["moss.uefi=sprout-sb"]

[entries.moss]
title = "Moss x86_64 Signed UKI"
actions = ["boot-moss"]
EOF

build_esp_image "${WORK_DIR}/case2.img" "${SPROUT_SIGNED}" "${MOSS_SIGNED}" "${WORK_DIR}/case2.sprout.toml"
run_vm_case "positive-signed" "${WORK_DIR}/case2.img" "CURIE_FC_EXIT="
assert_grep "security posture: secure_boot=user \(enforcing\), shim=absent, tpm2_pcr_banks=0x0000000[1-9a-f]" "${SERIAL_LOG}" "Sprout enforcing Secure Boot + TPM2 posture"
assert_grep '\[moss-uefi\] cmdline="moss\.uefi=sprout-sb"' "${SERIAL_LOG}" "Sprout LoadOptions UTF-16LE handoff"
assert_grep '\[moss-x86_64\] UEFI->PVH v1:.*cmdline="moss\.uefi=sprout-sb"' "${SERIAL_LOG}" "Moss UEFI->PVH handoff"
assert_grep "SMP topology \(AcpiMadt\): 2 CPU\(s\)" "${SERIAL_LOG}" "UEFI ACPI 2.0 MADT 2-CPU discovery"
assert_grep "x86_64 SMP \+ APIC verification PASSED: 2/2 CPUs online" "${SERIAL_LOG}" "2/2 SMP bring-up under OVMF"
assert_grep "CURIE_FC_EXIT=0" "${SERIAL_LOG}" "Moss Ring-3 smoke clean exit"
echo "  PASS: signed moss.efi booted under Sprout enforcing Secure Boot + TPM2 -> CURIE_FC_EXIT=0"

# ---------------------------------------------------------------------------
# Case 3 (optional): Signed Sprout -> SIGNED moss.efi -> NixOS glibc SquashFS
# ---------------------------------------------------------------------------
if [ -n "${NIXOS_ROOTFS}" ] && [ -n "${NIXOS_SQUASHFS}" ]; then
    echo "[case 3] full-stack Secure Boot: Sprout -> signed moss.efi -> NixOS glibc SquashFS userspace"
    cat >"${WORK_DIR}/case3.sprout.toml" <<'EOF'
version = 1

[options]
menu-timeout = 0
default-entry = "moss-nixos"

[actions.boot-moss-nixos.chainload]
path = "\\EFI\\moss\\moss.efi"
options = ["--init", "/sbin/init"]

[entries.moss-nixos]
title = "Moss x86_64 NixOS Signed UKI"
actions = ["boot-moss-nixos"]
EOF
    build_esp_image "${WORK_DIR}/case3.img" "${SPROUT_SIGNED}" "${MOSS_SIGNED}" "${WORK_DIR}/case3.sprout.toml"
    run_vm_case "positive-nixos" "${WORK_DIR}/case3.img" "CURIE_FC_EXIT=" "${NIXOS_ROOTFS}" "${NIXOS_SQUASHFS}"
    assert_grep "security posture: secure_boot=user \(enforcing\), shim=absent, tpm2_pcr_banks=0x0000000[1-9a-f]" "${SERIAL_LOG}" "Sprout enforcing Secure Boot + TPM2 posture"
    assert_grep "Auto-mounted SquashFS /nix/store" "${SERIAL_LOG}" "SquashFS /nix/store auto-mount"
    assert_grep "MOSS_NIXOS_SMOKE_PASS" "${SERIAL_LOG}" "NixOS glibc + ElyLD + ElyMalloc userspace smoke"
    assert_grep "CURIE_FC_EXIT=0" "${SERIAL_LOG}" "NixOS clean exit"
    echo "  PASS: full Sprout Secure Boot -> signed moss.efi -> NixOS glibc SquashFS -> MOSS_NIXOS_SMOKE_PASS + CURIE_FC_EXIT=0"
fi

echo "ALL MOSS UEFI SECURE BOOT CHECKS PASSED"
