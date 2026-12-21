#!/usr/bin/env bash
# Headless QEMU q35 + OVMF Enforcing Secure Boot + swtpm TPM 2.0 + Sprout
# verification harness for booting Moss from an encrypted read-write ZFS root
# (`rpool/root`) with a TPM2-sealed key (DAB-169 / ZFS-M5).
#
# All PK/KEK/db Secure Boot keys, swtpm state, and synthetic 32-byte raw ZFS
# keys are generated ephemerally inside a temporary directory and zeroized on
# exit. Key bytes are NEVER placed in the kernel command line, sprout.toml, or
# logs.
#
# Cases executed:
#   1. Positive RW boot: sealed key at TPM2 persistent handle -> moss-uefi
#      unseals via EFI_TCG2_PROTOCOL -> Moss mounts encrypted root RW as / ->
#      /init writes + fsyncs /boot_rw_test.txt -> CURIE_FC_EXIT=0.
#   2. Positive reboot readback: fresh QEMU/OVMF/swtpm boot against mutated
#      image -> /init reads back exact file contents -> CURIE_FC_EXIT=0.
#   3. Negative missing TPM key: empty swtpm (handle absent) -> fails closed
#      without falling back to unencrypted root (image unchanged).
#   4. Negative wrong TPM key: swtpm sealing a different 32-byte key -> fails
#      closed without falling back to unencrypted root (image unchanged).
#   5. Negative unencrypted root fallback (when --unenc-img is provided):
#      valid TPM key + unencrypted root dataset -> fails closed.
#   6. Host OpenZFS verification (when zdb is installed):
#      zdb -e -bbcc and zdb -e -d on the mutated image.
#      (When running as root with zpool/zfs, also imports + zfs load-key reads
#      back /boot_rw_test.txt.)
#
# Usage:
#   ./scripts/verify_ovmf_swtpm_encrypted_rpool.sh \
#       --moss-efi <moss.efi> \
#       --sprout-efi <sprout.efi> \
#       [--pool-img <path> [--pool-img-2 <path>] --key-file <path> --dataset <rpool/root>] \
#       [--unenc-img <path> --unenc-dataset <pool/ds>] \
#       [--tpm-handle <0x81000001>] \
#       [--bus <virtio|nvme>] [--gpt] [--mirror] [--switch-topology] \
#       [--timeout <sec>] [--accel <auto|kvm|tcg>]
set -euo pipefail

MOSS_EFI=""
SPROUT_EFI=""
POOL_IMG=""
POOL_IMG_2=""
KEY_FILE=""
DATASET="rpool/root"
UNENC_IMG=""
UNENC_DATASET=""
TPM_HANDLE="0x81000001"
POOL_BUS="virtio"
GPT_MODE=0
MIRROR_MODE=0
SWITCH_TOPOLOGY=0
QEMU_TIMEOUT="${QEMU_TIMEOUT:-60}"
QEMU_ACCEL="${QEMU_ACCEL:-auto}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --moss-efi) MOSS_EFI="$2"; shift 2 ;;
        --sprout-efi) SPROUT_EFI="$2"; shift 2 ;;
        --pool-img) POOL_IMG="$2"; shift 2 ;;
        --pool-img-2) POOL_IMG_2="$2"; shift 2 ;;
        --key-file) KEY_FILE="$2"; shift 2 ;;
        --dataset) DATASET="$2"; shift 2 ;;
        --unenc-img) UNENC_IMG="$2"; shift 2 ;;
        --unenc-dataset) UNENC_DATASET="$2"; shift 2 ;;
        --tpm-handle) TPM_HANDLE="$2"; shift 2 ;;
        --bus) POOL_BUS="$2"; shift 2 ;;
        --gpt) GPT_MODE=1; shift ;;
        --mirror) MIRROR_MODE=1; shift ;;
        --switch-topology) SWITCH_TOPOLOGY=1; shift ;;
        --timeout) QEMU_TIMEOUT="$2"; shift 2 ;;
        --accel) QEMU_ACCEL="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

case "${POOL_BUS}" in
    virtio|nvme) ;;
    *) echo "ERROR: --bus must be 'virtio' or 'nvme' (got: ${POOL_BUS})" >&2; exit 2 ;;
esac
if [ -n "${POOL_IMG_2}" ]; then
    MIRROR_MODE=1
fi

[ -n "${MOSS_EFI}" ] && [ -f "${MOSS_EFI}" ] || { echo "ERROR: --moss-efi not found: ${MOSS_EFI}" >&2; exit 2; }
[ -n "${SPROUT_EFI}" ] && [ -f "${SPROUT_EFI}" ] || { echo "ERROR: --sprout-efi not found: ${SPROUT_EFI}" >&2; exit 2; }

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
SWTPM_BIN="${SWTPM_BIN:-swtpm}"
SBSIGN_BIN="${SBSIGN_BIN:-sbsign}"
VIRT_FW_VARS_BIN="${VIRT_FW_VARS_BIN:-virt-fw-vars}"
PARTED_BIN="${PARTED_BIN:-parted}"
MKFS_VFAT_BIN="${MKFS_VFAT_BIN:-mkfs.vfat}"
MMD_BIN="${MMD_BIN:-mmd}"
MCOPY_BIN="${MCOPY_BIN:-mcopy}"
TPM2_CREATEPRIMARY="${TPM2_CREATEPRIMARY:-tpm2_createprimary}"
TPM2_CREATE="${TPM2_CREATE:-tpm2_create}"
TPM2_LOAD="${TPM2_LOAD:-tpm2_load}"
TPM2_EVICTCONTROL="${TPM2_EVICTCONTROL:-tpm2_evictcontrol}"

for cmd in \
    "${QEMU_BIN}" "${SWTPM_BIN}" "${SBSIGN_BIN}" "${VIRT_FW_VARS_BIN}" \
    "${PARTED_BIN}" "${MKFS_VFAT_BIN}" "${MMD_BIN}" "${MCOPY_BIN}" \
    "${TPM2_CREATEPRIMARY}" "${TPM2_CREATE}" "${TPM2_LOAD}" "${TPM2_EVICTCONTROL}"; do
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
    echo "ERROR: run inside 'nix develop' or set OVMF_CODE_PATH and OVMF_VARS_PATH" >&2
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/moss-enc-rpool.XXXXXX")"
chmod 700 "${WORK_DIR}"
SWTPM_PID=""
QEMU_PID=""
HOST_IMPORTED_POOL=""

wipe_file() {
    local f="$1"
    if [ -f "${f}" ]; then
        local sz
        sz="$(wc -c <"${f}" | tr -d '[:space:]')"
        if [ "${sz}" -gt 0 ]; then
            dd if=/dev/zero of="${f}" bs="${sz}" count=1 conv=notrunc status=none 2>/dev/null || true
        fi
        rm -f "${f}"
    fi
}

cleanup() {
    if [ -n "${HOST_IMPORTED_POOL}" ] && command -v zpool >/dev/null 2>&1; then
        zpool export "${HOST_IMPORTED_POOL}" >/dev/null 2>&1 || true
        HOST_IMPORTED_POOL=""
    fi
    [ -n "${QEMU_PID}" ] && kill "${QEMU_PID}" 2>/dev/null || true
    [ -n "${SWTPM_PID}" ] && kill "${SWTPM_PID}" 2>/dev/null || true
    wipe_file "${WORK_DIR}/good.key"
    wipe_file "${WORK_DIR}/wrong.key"
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Must supply pre-built encrypted pool + key, OR run as root with zpool/zfs.
if [ -n "${POOL_IMG}" ] || [ -n "${POOL_IMG_2}" ] || [ -n "${KEY_FILE}" ]; then
    [ -f "${POOL_IMG}" ] && [ -f "${KEY_FILE}" ] || {
        echo "ERROR: both --pool-img and --key-file must exist" >&2
        exit 2
    }
    cp "${POOL_IMG}" "${WORK_DIR}/rpool.img"
    if [ "${MIRROR_MODE}" -eq 1 ]; then
        [ -f "${POOL_IMG_2}" ] || {
            echo "ERROR: --mirror with --pool-img also requires an existing --pool-img-2" >&2
            exit 2
        }
        cp "${POOL_IMG_2}" "${WORK_DIR}/rpool2.img"
    fi
    install -m 600 "${KEY_FILE}" "${WORK_DIR}/good.key"
else
    command -v zpool >/dev/null 2>&1 && command -v zfs >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1 || {
        echo "ERROR: provide --pool-img/--key-file or run as root with zpool, zfs, and gcc" >&2
        exit 2
    }
    [ "$(id -u)" -eq 0 ] || {
        echo "ERROR: creating an OpenZFS pool requires root; run with sudo or pass --pool-img/--key-file" >&2
        exit 2
    }
    POOL_NAME="${DATASET%%/*}"
    DS_TAIL="${DATASET#*/}"
    dd if=/dev/urandom of="${WORK_DIR}/good.key" bs=32 count=1 status=none
    chmod 600 "${WORK_DIR}/good.key"

    truncate -s 128M "${WORK_DIR}/rpool.img"
    mkdir -p "${WORK_DIR}/mnt"
    if [ "${MIRROR_MODE}" -eq 1 ]; then
        truncate -s 128M "${WORK_DIR}/rpool2.img"
        zpool create -f -o ashift=12 -O mountpoint=none -R "${WORK_DIR}/mnt" "${POOL_NAME}" \
            mirror "${WORK_DIR}/rpool.img" "${WORK_DIR}/rpool2.img"
    else
        zpool create -f -o ashift=12 -O mountpoint=none -R "${WORK_DIR}/mnt" "${POOL_NAME}" "${WORK_DIR}/rpool.img"
    fi
    # `-p` ensures nested datasets such as `rpool/nixos/root` create parent datasets cleanly.
    zfs create -p -o encryption=aes-256-gcm -o keyformat=raw -o "keylocation=file://${WORK_DIR}/good.key" \
        -o mountpoint=/ "${DATASET}"
    cat >"${WORK_DIR}/init.c" <<'EOF'
typedef unsigned long usize;
typedef long isize;
static inline isize sc3(long n, long a, long b, long c) {
    isize r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
static inline isize sc1(long n, long a) { return sc3(n, a, 0, 0); }
static void puts_fd(int fd, const char *s) {
    usize n = 0; while (s[n]) n++; sc3(1, fd, (long)s, (long)n);
}
static int streq(const char *a, const char *b) {
    while (*a && *b) { if (*a++ != *b++) return 0; } return *a == *b;
}
__attribute__((used)) void init_main(long *sp) {
    long argc = *sp;
    const char *arg = (argc > 1) ? (const char *)sp[2] : "write";
    const char *msg = "encrypted-rpool-rw-ok\n";
    if (streq(arg, "write")) {
        int fd = (int)sc3(2, (long)"/boot_rw_test.txt", 0x241, 0644); /* O_WRONLY|O_CREAT|O_TRUNC */
        if (fd < 0) { puts_fd(1, "RPOOL_WRITE_FAIL\n"); sc1(231, 1); }
        sc3(1, fd, (long)msg, 22);
        sc1(74, fd); /* fsync */
        sc1(3, fd);  /* close */
        puts_fd(1, "RPOOL_WRITE_OK\n");
        sc1(231, 0);
    } else {
        int fd = (int)sc3(2, (long)"/boot_rw_test.txt", 0, 0); /* O_RDONLY */
        if (fd < 0) { puts_fd(1, "RPOOL_READBACK_FAIL_OPEN\n"); sc1(231, 1); }
        char buf[64]; for (int i = 0; i < 64; i++) buf[i] = 0;
        isize n = sc3(0, fd, (long)buf, 63);
        sc1(3, fd);
        if (n == 22 && streq(buf, msg)) {
            puts_fd(1, "RPOOL_READBACK_OK\n");
            sc1(231, 0);
        }
        puts_fd(1, "RPOOL_READBACK_MISMATCH\n");
        sc1(231, 1);
    }
    for (;;) {}
}
__asm__(".global _start\n_start:\n mov %rsp, %rdi\n and $-16, %rsp\n call init_main\n");
EOF
    gcc -static -nostdlib -ffreestanding -fno-stack-protector -fno-pie -no-pie -O2 \
        -o "${WORK_DIR}/mnt/init" "${WORK_DIR}/init.c"
    mkdir -p "${WORK_DIR}/mnt/dev" "${WORK_DIR}/mnt/tmp" "${WORK_DIR}/mnt/proc" "${WORK_DIR}/mnt/sys"
    sync
    zpool export "${POOL_NAME}"
fi

KEY_HEX="$(od -An -tx1 -v "${WORK_DIR}/good.key" | tr -d ' \n')"
dd if=/dev/urandom of="${WORK_DIR}/wrong.key" bs=32 count=1 status=none
chmod 600 "${WORK_DIR}/wrong.key"
if cmp -s "${WORK_DIR}/good.key" "${WORK_DIR}/wrong.key"; then
    dd if=/dev/urandom of="${WORK_DIR}/wrong.key" bs=32 count=1 status=none
fi

# Generate strictly ephemeral PK/KEK/db Secure Boot keys.
mkdir -p "${WORK_DIR}/keys"
python3 -c 'import uuid; print(uuid.uuid4())' >"${WORK_DIR}/GUID"
for role in PK KEK db; do
    mkdir -p "${WORK_DIR}/keys/${role}"
    openssl req -newkey rsa:2048 -nodes \
        -keyout "${WORK_DIR}/keys/${role}/${role}.key" \
        -new -x509 -sha256 -days 1 \
        -subj "/CN=Moss Ephemeral Test ${role}/" \
        -out "${WORK_DIR}/keys/${role}/${role}.pem" >/dev/null 2>&1
done
OWNER_GUID="$(tr -d '[:space:]' <"${WORK_DIR}/GUID")"
ENROLLED_VARS="${WORK_DIR}/OVMF_VARS.enrolled.fd"
"${VIRT_FW_VARS_BIN}" \
    -i "${OVMF_VARS_PATH}" \
    -o "${ENROLLED_VARS}" \
    --set-pk "${OWNER_GUID}" "${WORK_DIR}/keys/PK/PK.pem" \
    --add-kek "${OWNER_GUID}" "${WORK_DIR}/keys/KEK/KEK.pem" \
    --add-db "${OWNER_GUID}" "${WORK_DIR}/keys/db/db.pem" \
    --sb >/dev/null

SPROUT_SIGNED="${WORK_DIR}/sprout.signed.efi"
MOSS_SIGNED="${WORK_DIR}/moss.signed.efi"
"${SBSIGN_BIN}" --key "${WORK_DIR}/keys/db/db.key" --cert "${WORK_DIR}/keys/db/db.pem" \
    --output "${SPROUT_SIGNED}" "${SPROUT_EFI}" >/dev/null 2>&1
"${SBSIGN_BIN}" --key "${WORK_DIR}/keys/db/db.key" --cert "${WORK_DIR}/keys/db/db.pem" \
    --output "${MOSS_SIGNED}" "${MOSS_EFI}" >/dev/null 2>&1

# Provision an ephemeral swtpm state directory optionally sealing a 32-byte key at TPM_HANDLE.
provision_swtpm_state() {
    local tpm_dir="$1"
    local seal_key_file="${2:-}"
    mkdir -p "${tpm_dir}"
    local tcti_sock="${tpm_dir}/prov.sock"
    local ctrl_sock="${tcti_sock}.ctrl"
    "${SWTPM_BIN}" socket \
        --tpm2 \
        --tpmstate "dir=${tpm_dir}" \
        --server "type=unixio,path=${tcti_sock}" \
        --ctrl "type=unixio,path=${ctrl_sock}" \
        --flags startup-clear \
        --log "file=${tpm_dir}/prov.log,level=1" &
    local pid=$!
    local tries=0
    while [ ! -S "${tcti_sock}" ] || [ ! -S "${ctrl_sock}" ]; do
        kill -0 "${pid}" 2>/dev/null || { echo "ERROR: swtpm provisioning failed" >&2; exit 1; }
        tries=$((tries + 1))
        [ "${tries}" -lt 50 ] || { echo "ERROR: swtpm provisioning socket timeout" >&2; exit 1; }
        sleep 0.1
    done
    if [ -n "${seal_key_file}" ]; then
        local tcti="swtpm:path=${tcti_sock}"
        local pdir="${tpm_dir}/ctx"
        mkdir -p "${pdir}"
        local tpm2_flush="${TPM2_FLUSHCONTEXT:-tpm2_flushcontext}"
        TPM2TOOLS_TCTI="${tcti}" "${TPM2_CREATEPRIMARY}" -C o -g sha256 -G ecc -c "${pdir}/primary.ctx" >/dev/null
        TPM2TOOLS_TCTI="${tcti}" "${TPM2_CREATE}" -C "${pdir}/primary.ctx" -g sha256 \
            -i "${seal_key_file}" -u "${pdir}/seal.pub" -r "${pdir}/seal.priv" >/dev/null
        TPM2TOOLS_TCTI="${tcti}" "${tpm2_flush}" -t >/dev/null 2>&1 || true
        TPM2TOOLS_TCTI="${tcti}" "${TPM2_LOAD}" -C "${pdir}/primary.ctx" \
            -u "${pdir}/seal.pub" -r "${pdir}/seal.priv" -c "${pdir}/seal.ctx" >/dev/null
        TPM2TOOLS_TCTI="${tcti}" "${TPM2_EVICTCONTROL}" -C o -c "${pdir}/seal.ctx" "${TPM_HANDLE}" >/dev/null
        TPM2TOOLS_TCTI="${tcti}" "${tpm2_flush}" -t >/dev/null 2>&1 || true
        rm -rf "${pdir}"
    fi
    kill "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    rm -f "${tcti_sock}" "${ctrl_sock}"
}

build_esp_image() {
    local img="$1"
    local sprout_toml="$2"
    local part="${img}.part"
    rm -f "${img}" "${part}"
    truncate -s 40M "${img}"
    "${PARTED_BIN}" --script "${img}" mklabel gpt >/dev/null 2>&1
    "${PARTED_BIN}" --script "${img}" mkpart primary fat32 1MiB 39MiB >/dev/null 2>&1
    "${PARTED_BIN}" --script "${img}" set 1 esp on >/dev/null 2>&1
    truncate -s 38M "${part}"
    "${MKFS_VFAT_BIN}" -F 32 -n EFI "${part}" >/dev/null
    "${MMD_BIN}" -i "${part}" ::/EFI ::/EFI/BOOT ::/EFI/moss ::/loader
    "${MCOPY_BIN}" -i "${part}" "${SPROUT_SIGNED}" ::/EFI/BOOT/BOOTX64.EFI
    "${MCOPY_BIN}" -i "${part}" "${MOSS_SIGNED}" ::/EFI/moss/moss.efi
    "${MCOPY_BIN}" -i "${part}" "${sprout_toml}" ::/sprout.toml
    dd if="${part}" of="${img}" bs=1M seek=1 conv=notrunc status=none
    rm -f "${part}"
}

write_sprout_toml() {
    local out="$1"
    local ds="$2"
    local init_arg="$3"
    cat >"${out}" <<EOF
version = 1

[options]
menu-timeout = 0
default-entry = "moss"

[actions.boot-moss.chainload]
path = "\\\\EFI\\\\moss\\\\moss.efi"
options = ["--rootfs=zfs", "--zfs-root-dataset=${ds}", "--zfs-tpm-handle=${TPM_HANDLE}", "--zfs-tpm-require", "--automount=/dev,devfs", "--init=/init", "--init-arg=${init_arg}"]

[entries.moss]
title = "Moss Encrypted ZFS Root"
actions = ["boot-moss"]
EOF
    if grep -iq -- "${KEY_HEX}" "${out}"; then
        echo "FAIL: ephemeral key leaked into sprout.toml" >&2
        exit 1
    fi
}

run_vm_case() {
    local case_name="$1"
    local esp_img="$2"
    local tpm_src_dir="$3"
    local disk_img="$4"
    local stop_regex="$5"
    local disk_img_2="${6:-}"

    local case_dir="${WORK_DIR}/case-${case_name}"
    rm -rf "${case_dir}"
    mkdir -p "${case_dir}/tpm"
    cp -a "${tpm_src_dir}/." "${case_dir}/tpm/"
    cp "${ENROLLED_VARS}" "${case_dir}/OVMF_VARS.fd"

    local tpm_sock="${case_dir}/swtpm.sock"
    SERIAL_LOG="${case_dir}/serial.log"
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
        -drive "if=pflash,format=raw,file=${case_dir}/OVMF_VARS.fd"
        -chardev "socket,id=chrtpm,path=${tpm_sock}"
        -tpmdev "emulator,id=tpm0,chardev=chrtpm"
        -device "tpm-crb,tpmdev=tpm0"
        -drive "if=none,id=esp,format=raw,readonly=on,file=${esp_img}"
        -device "virtio-blk-pci,drive=esp,bootindex=1"
        -drive "if=none,id=rpool,format=raw,file=${disk_img}"
    )
    if [ "${POOL_BUS}" = "nvme" ] && [ "${SWITCH_TOPOLOGY}" -eq 1 ]; then
        qemu_args+=(
            -device "pcie-root-port,id=rp0,slot=1,bus=pcie.0"
            -device "x3130-upstream,id=sw_up,bus=rp0"
            -device "xio3130-downstream,id=sw_dn0,bus=sw_up,chassis=1,slot=0"
            -device "nvme,bus=sw_dn0,drive=rpool,serial=MOSSENC0"
        )
    elif [ "${POOL_BUS}" = "nvme" ]; then
        qemu_args+=(-device "nvme,drive=rpool,serial=MOSSENC0")
    else
        qemu_args+=(-device "virtio-blk-pci,drive=rpool")
    fi
    if [ -n "${disk_img_2}" ]; then
        qemu_args+=(-drive "if=none,id=rpool2,format=raw,file=${disk_img_2}")
        if [ "${POOL_BUS}" = "nvme" ] && [ "${SWITCH_TOPOLOGY}" -eq 1 ]; then
            qemu_args+=(
                -device "xio3130-downstream,id=sw_dn1,bus=sw_up,chassis=2,slot=1"
                -device "nvme,bus=sw_dn1,drive=rpool2,serial=MOSSENC1"
            )
        elif [ "${POOL_BUS}" = "nvme" ]; then
            qemu_args+=(-device "nvme,drive=rpool2,serial=MOSSENC1")
        else
            qemu_args+=(-device "virtio-blk-pci,drive=rpool2")
        fi
    fi
    if [ "${QEMU_ACCEL}" = "kvm" ]; then
        qemu_args+=(-cpu host)
    else
        qemu_args+=(-cpu qemu64,+x2apic)
    fi

    "${QEMU_BIN}" "${qemu_args[@]}" </dev/null >"${SERIAL_LOG}" 2>"${case_dir}/qemu.stderr.log" &
    QEMU_PID=$!

    local deadline=$(($(date +%s) + QEMU_TIMEOUT))
    while kill -0 "${QEMU_PID}" 2>/dev/null; do
        if grep -aEq -- "${stop_regex}" "${SERIAL_LOG}" 2>/dev/null; then
            sleep 1
            break
        fi
        [ "$(date +%s)" -lt "${deadline}" ] || break
        sleep 0.2
    done

    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
    QEMU_PID=""
    kill "${SWTPM_PID}" 2>/dev/null || true
    wait "${SWTPM_PID}" 2>/dev/null || true
    SWTPM_PID=""

    if grep -aiq -- "${KEY_HEX}" "${SERIAL_LOG}"; then
        echo "FAIL: ephemeral key leaked into serial log (${case_name})" >&2
        exit 1
    fi
}

assert_grep() {
    local pat="$1" file="$2" desc="$3"
    if ! grep -aEq -- "${pat}" "${file}"; then
        echo "FAIL: ${desc} (missing: ${pat})" >&2
        cat "${file}" >&2
        exit 1
    fi
}

echo "[swtpm] provisioning good, wrong, and missing TPM2 state dirs (handle=${TPM_HANDLE})"
provision_swtpm_state "${WORK_DIR}/tpm-good" "${WORK_DIR}/good.key"
provision_swtpm_state "${WORK_DIR}/tpm-wrong" "${WORK_DIR}/wrong.key"
provision_swtpm_state "${WORK_DIR}/tpm-missing"

write_sprout_toml "${WORK_DIR}/write.toml" "${DATASET}" "write"
write_sprout_toml "${WORK_DIR}/verify.toml" "${DATASET}" "verify"
build_esp_image "${WORK_DIR}/esp-write.img" "${WORK_DIR}/write.toml"
build_esp_image "${WORK_DIR}/esp-verify.img" "${WORK_DIR}/verify.toml"

# Optionally wrap the raw pool image inside a GPT disk (`p1`: dummy 8 MiB ESP,
# `p2`: encrypted ZFS pool) matching Cyrene's partitioned NVMe layout.
GPT_P2_START_MIB=9
GPT_POOL_MIB=0
wrap_pool_in_gpt() {
    local raw_pool="$1"
    local out_gpt="$2"
    local pool_bytes pool_mib total_mib end_mib esp_part
    pool_bytes="$(wc -c <"${raw_pool}" | tr -d '[:space:]')"
    pool_mib="$(( (pool_bytes + 1048575) / 1048576 ))"
    GPT_POOL_MIB="${pool_mib}"
    end_mib="$(( GPT_P2_START_MIB + pool_mib ))"
    total_mib="$(( end_mib + 4 ))"
    esp_part="${out_gpt}.esp"
    rm -f "${out_gpt}" "${esp_part}"
    truncate -s "${total_mib}M" "${out_gpt}"
    "${PARTED_BIN}" --script "${out_gpt}" mklabel gpt >/dev/null 2>&1
    "${PARTED_BIN}" --script "${out_gpt}" mkpart ESP fat32 1MiB "${GPT_P2_START_MIB}MiB" >/dev/null 2>&1
    "${PARTED_BIN}" --script "${out_gpt}" set 1 esp on >/dev/null 2>&1
    "${PARTED_BIN}" --script "${out_gpt}" mkpart zfs "${GPT_P2_START_MIB}MiB" "${end_mib}MiB" >/dev/null 2>&1
    truncate -s 8M "${esp_part}"
    "${MKFS_VFAT_BIN}" -F 32 -n DUMMY "${esp_part}" >/dev/null
    dd if="${esp_part}" of="${out_gpt}" bs=1M seek=1 conv=notrunc status=none
    dd if="${raw_pool}" of="${out_gpt}" bs=1M seek="${GPT_P2_START_MIB}" conv=notrunc status=none
    rm -f "${esp_part}"
}

if [ "${GPT_MODE}" -eq 1 ]; then
    mv "${WORK_DIR}/rpool.img" "${WORK_DIR}/rpool.raw.img"
    wrap_pool_in_gpt "${WORK_DIR}/rpool.raw.img" "${WORK_DIR}/rpool.img"
    rm -f "${WORK_DIR}/rpool.raw.img"
    if [ "${MIRROR_MODE}" -eq 1 ]; then
        mv "${WORK_DIR}/rpool2.img" "${WORK_DIR}/rpool2.raw.img"
        wrap_pool_in_gpt "${WORK_DIR}/rpool2.raw.img" "${WORK_DIR}/rpool2.img"
        rm -f "${WORK_DIR}/rpool2.raw.img"
    fi
fi

sha_before="$(sha256sum "${WORK_DIR}/rpool.img" | awk '{print $1}')"
sha2_before=""
DISK2_ARG=""
if [ "${MIRROR_MODE}" -eq 1 ]; then
    sha2_before="$(sha256sum "${WORK_DIR}/rpool2.img" | awk '{print $1}')"
    DISK2_ARG="${WORK_DIR}/rpool2.img"
fi

echo "[case 1] positive encrypted rpool/root RW boot + write + fsync (mirror=${MIRROR_MODE})"
run_vm_case "pos-write" "${WORK_DIR}/esp-write.img" "${WORK_DIR}/tpm-good" "${WORK_DIR}/rpool.img" "CURIE_FC_EXIT=" "${DISK2_ARG}"
assert_grep '\[moss-uefi\] TPM2 unseal OK' "${SERIAL_LOG}" "moss-uefi TPM2 unseal"
assert_grep "zfs: mounted encrypted root dataset \"${DATASET}\".*mode=rw, encryption=aes-gcm" "${SERIAL_LOG}" "encrypted RW root mount"
if [ "${MIRROR_MODE}" -eq 1 ]; then
    assert_grep "zfs: mirror children=2 healthy=2 degraded_mask=0x0" "${SERIAL_LOG}" "healthy 2-disk mirror mount"
    if [ "${GPT_MODE}" -eq 1 ] && [ "${POOL_BUS}" = "nvme" ]; then
        assert_grep "from NVMe device nvme0n1p2,nvme1n1p2" "${SERIAL_LOG}" "mounted from GPT mirror nvme0n1p2,nvme1n1p2"
    fi
elif [ "${GPT_MODE}" -eq 1 ] && [ "${POOL_BUS}" = "nvme" ]; then
    assert_grep "from NVMe device nvme0n1p2" "${SERIAL_LOG}" "mounted from GPT partition nvme0n1p2"
fi
assert_grep "RPOOL_WRITE_OK" "${SERIAL_LOG}" "write+fsync to encrypted root"
assert_grep "CURIE_FC_EXIT=0" "${SERIAL_LOG}" "clean exit after write"
sha_after="$(sha256sum "${WORK_DIR}/rpool.img" | awk '{print $1}')"
[ "${sha_before}" != "${sha_after}" ] || { echo "FAIL: encrypted rpool image 1 did not change after write+fsync" >&2; exit 1; }
sha2_after=""
if [ "${MIRROR_MODE}" -eq 1 ]; then
    sha2_after="$(sha256sum "${WORK_DIR}/rpool2.img" | awk '{print $1}')"
    [ "${sha2_before}" != "${sha2_after}" ] || { echo "FAIL: encrypted rpool mirror image 2 did not change after write+fsync" >&2; exit 1; }
fi
echo "  PASS"

echo "[case 2] positive reboot readback from encrypted rpool/root"
run_vm_case "pos-verify" "${WORK_DIR}/esp-verify.img" "${WORK_DIR}/tpm-good" "${WORK_DIR}/rpool.img" "CURIE_FC_EXIT=" "${DISK2_ARG}"
assert_grep '\[moss-uefi\] TPM2 unseal OK' "${SERIAL_LOG}" "moss-uefi TPM2 unseal on reboot"
assert_grep "RPOOL_READBACK_OK" "${SERIAL_LOG}" "reboot readback matches written file"
assert_grep "CURIE_FC_EXIT=0" "${SERIAL_LOG}" "clean exit after readback"
echo "  PASS"

if [ "${MIRROR_MODE}" -eq 1 ]; then
    echo "[case 2b] positive degraded single-disk mirror readback (disk 1 only)"
    cp "${WORK_DIR}/rpool2.img" "${WORK_DIR}/degraded-d1.img"
    run_vm_case "pos-degraded" "${WORK_DIR}/esp-verify.img" "${WORK_DIR}/tpm-good" "${WORK_DIR}/degraded-d1.img" "CURIE_FC_EXIT="
    assert_grep '\[moss-uefi\] TPM2 unseal OK' "${SERIAL_LOG}" "moss-uefi TPM2 unseal degraded"
    assert_grep "zfs: mirror children=2 healthy=1 degraded_mask=0x[12]" "${SERIAL_LOG}" "degraded single-disk mirror mount"
    assert_grep "RPOOL_READBACK_OK" "${SERIAL_LOG}" "degraded mirror readback matches written file"
    assert_grep "CURIE_FC_EXIT=0" "${SERIAL_LOG}" "clean exit after degraded readback"
    echo "  PASS"
fi

cp "${WORK_DIR}/rpool.img" "${WORK_DIR}/neg-missing.img"
NEG2_MISSING=""
if [ "${MIRROR_MODE}" -eq 1 ]; then
    cp "${WORK_DIR}/rpool2.img" "${WORK_DIR}/neg-missing2.img"
    NEG2_MISSING="${WORK_DIR}/neg-missing2.img"
fi
echo "[case 3] negative missing TPM key fails boot closed"
run_vm_case "neg-missing" "${WORK_DIR}/esp-verify.img" "${WORK_DIR}/tpm-missing" "${WORK_DIR}/neg-missing.img" "CURIE_FC_EXIT=" "${NEG2_MISSING}"
assert_grep '\[moss-uefi\] TPM2 unseal FAILED' "${SERIAL_LOG}" "moss-uefi reports missing TPM key"
assert_grep "Refusing boot:" "${SERIAL_LOG}" "kernel fails closed on missing TPM key"
assert_grep "CURIE_FC_EXIT=1" "${SERIAL_LOG}" "non-zero fail-closed exit"
[ "$(sha256sum "${WORK_DIR}/neg-missing.img" | awk '{print $1}')" = "${sha_after}" ] || {
    echo "FAIL: missing-key boot modified rpool image 1" >&2
    exit 1
}
if [ "${MIRROR_MODE}" -eq 1 ]; then
    [ "$(sha256sum "${WORK_DIR}/neg-missing2.img" | awk '{print $1}')" = "${sha2_after}" ] || {
        echo "FAIL: missing-key boot modified rpool image 2" >&2
        exit 1
    }
fi
echo "  PASS"

cp "${WORK_DIR}/rpool.img" "${WORK_DIR}/neg-wrong.img"
NEG2_WRONG=""
if [ "${MIRROR_MODE}" -eq 1 ]; then
    cp "${WORK_DIR}/rpool2.img" "${WORK_DIR}/neg-wrong2.img"
    NEG2_WRONG="${WORK_DIR}/neg-wrong2.img"
fi
echo "[case 4] negative wrong TPM key fails boot closed"
run_vm_case "neg-wrong" "${WORK_DIR}/esp-verify.img" "${WORK_DIR}/tpm-wrong" "${WORK_DIR}/neg-wrong.img" "CURIE_FC_EXIT=" "${NEG2_WRONG}"
assert_grep '\[moss-uefi\] TPM2 unseal OK' "${SERIAL_LOG}" "moss-uefi unseals wrong handle value"
assert_grep "Refusing boot:" "${SERIAL_LOG}" "kernel fails closed on wrong TPM key"
assert_grep "CURIE_FC_EXIT=1" "${SERIAL_LOG}" "non-zero fail-closed exit"
[ "$(sha256sum "${WORK_DIR}/neg-wrong.img" | awk '{print $1}')" = "${sha_after}" ] || {
    echo "FAIL: wrong-key boot modified rpool image 1" >&2
    exit 1
}
if [ "${MIRROR_MODE}" -eq 1 ]; then
    [ "$(sha256sum "${WORK_DIR}/neg-wrong2.img" | awk '{print $1}')" = "${sha2_after}" ] || {
        echo "FAIL: wrong-key boot modified rpool image 2" >&2
        exit 1
    }
fi
echo "  PASS"

if [ -n "${UNENC_IMG}" ] && [ -n "${UNENC_DATASET}" ]; then
    cp "${UNENC_IMG}" "${WORK_DIR}/neg-unenc.img"
    write_sprout_toml "${WORK_DIR}/unenc.toml" "${UNENC_DATASET}" "verify"
    build_esp_image "${WORK_DIR}/esp-unenc.img" "${WORK_DIR}/unenc.toml"
    echo "[case 5] negative unencrypted dataset fails boot closed"
    run_vm_case "neg-unenc" "${WORK_DIR}/esp-unenc.img" "${WORK_DIR}/tpm-good" "${WORK_DIR}/neg-unenc.img" "CURIE_FC_EXIT="
    assert_grep "Refusing boot:" "${SERIAL_LOG}" "kernel refuses unencrypted dataset fallback"
    assert_grep "CURIE_FC_EXIT=1" "${SERIAL_LOG}" "non-zero fail-closed exit"
    echo "  PASS"
fi

if command -v zdb >/dev/null 2>&1; then
    POOL_NAME="${DATASET%%/*}"
    echo "[case 6] OpenZFS zdb -e -bbcc and zdb -e -d on mutated image(s)"
    mkdir -p "${WORK_DIR}/zdb-dir"
    if [ "${GPT_MODE}" -eq 1 ]; then
        dd if="${WORK_DIR}/rpool.img" of="${WORK_DIR}/zdb-dir/${POOL_NAME}-d0.img" \
            bs=1M skip="${GPT_P2_START_MIB}" count="${GPT_POOL_MIB}" status=none
        if [ "${MIRROR_MODE}" -eq 1 ]; then
            dd if="${WORK_DIR}/rpool2.img" of="${WORK_DIR}/zdb-dir/${POOL_NAME}-d1.img" \
                bs=1M skip="${GPT_P2_START_MIB}" count="${GPT_POOL_MIB}" status=none
        fi
    else
        cp "${WORK_DIR}/rpool.img" "${WORK_DIR}/zdb-dir/${POOL_NAME}-d0.img"
        if [ "${MIRROR_MODE}" -eq 1 ]; then
            cp "${WORK_DIR}/rpool2.img" "${WORK_DIR}/zdb-dir/${POOL_NAME}-d1.img"
        fi
    fi
    if [ "${MIRROR_MODE}" -eq 1 ]; then
        zdb -l "${WORK_DIR}/zdb-dir/${POOL_NAME}-d0.img" | grep -q "type: 'mirror'"
        zdb -l "${WORK_DIR}/zdb-dir/${POOL_NAME}-d1.img" | grep -q "type: 'mirror'"
    fi
    zdb -e -bbcc -U /dev/null -p "${WORK_DIR}/zdb-dir" "${POOL_NAME}" >/dev/null
    zdb -e -d -U /dev/null -p "${WORK_DIR}/zdb-dir" "${POOL_NAME}" >/dev/null
    echo "  PASS: zdb -e -bbcc and zdb -e -d exited 0"
else
    echo "[case 6] SKIP: zdb not installed on host"
fi

if [ "$(id -u)" -eq 0 ] && command -v zpool >/dev/null 2>&1 && command -v zfs >/dev/null 2>&1; then
    POOL_NAME="${DATASET%%/*}"
    echo "[case 7] OpenZFS host import + zfs load-key readback (${DATASET})"
    mkdir -p "${WORK_DIR}/verify-mnt"
    zpool import -f -N -d "${WORK_DIR}/zdb-dir" -R "${WORK_DIR}/verify-mnt" "${POOL_NAME}"
    HOST_IMPORTED_POOL="${POOL_NAME}"
    zfs load-key -L "file://${WORK_DIR}/good.key" "${DATASET}"
    zfs mount "${DATASET}"
    got="$(cat "${WORK_DIR}/verify-mnt/boot_rw_test.txt")"
    [ "${got}" = "encrypted-rpool-rw-ok" ] || { echo "FAIL: unexpected readback: ${got}" >&2; exit 1; }
    zpool export "${POOL_NAME}"
    HOST_IMPORTED_POOL=""
    echo "  PASS: host zfs load-key readback verified"
else
    echo "[case 7] SKIP: host zpool import + zfs load-key readback requires root and zpool/zfs (uid=$(id -u))"
fi

echo "ALL OVMF + SWTPM ENCRYPTED RPOOL CHECKS PASSED (bus=${POOL_BUS}, gpt=${GPT_MODE}, mirror=${MIRROR_MODE}, switch=${SWITCH_TOPOLOGY}, dataset=${DATASET})"
