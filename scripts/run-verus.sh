#!/usr/bin/env bash
set -euo pipefail

VERUS_TAG="release/0.2026.12.13.c2ee748"
VERUS_ARCHIVE="verus-0.2026.12.13.c2ee748-x86-linux.zip"
VERUS_SHA256="89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865"
VERUS_URL="https://github.com/verus-lang/verus/releases/download/${VERUS_TAG}/${VERUS_ARCHIVE}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${VERUS_CACHE_DIR:-${HOME}/.cache/moss-verus}"
INSTALL_DIR="${CACHE_DIR}/0.2026.12.13.c2ee748"
VERUS_BIN="${VERUS_BIN:-${INSTALL_DIR}/verus-x86-linux/verus}"

if [[ ! -x "${VERUS_BIN}" ]]; then
    mkdir -p "${CACHE_DIR}"
    ARCHIVE_PATH="${CACHE_DIR}/${VERUS_ARCHIVE}"
    if [[ ! -f "${ARCHIVE_PATH}" ]]; then
        echo "Downloading ${VERUS_ARCHIVE}..."
        curl -fL --retry 3 -o "${ARCHIVE_PATH}.tmp" "${VERUS_URL}"
        mv "${ARCHIVE_PATH}.tmp" "${ARCHIVE_PATH}"
    fi

    echo "Verifying SHA-256 of ${VERUS_ARCHIVE}..."
    echo "${VERUS_SHA256}  ${ARCHIVE_PATH}" | sha256sum -c -

    rm -rf "${INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}"
    if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "${ARCHIVE_PATH}" -d "${INSTALL_DIR}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -m zipfile -e "${ARCHIVE_PATH}" "${INSTALL_DIR}"
    else
        nix-shell -p unzip --run "unzip -q -o '${ARCHIVE_PATH}' -d '${INSTALL_DIR}'"
    fi
    chmod +x "${VERUS_BIN}" "${INSTALL_DIR}/verus-x86-linux/z3" "${INSTALL_DIR}/verus-x86-linux/rust_verify" || true
fi

# Ensure the toolchain expected by this Verus release is installed.
REQUIRED_TC="1.100.1-x86_64-unknown-linux-gnu"
VERUS_DIR="$(dirname "${VERUS_BIN}")"
if [[ -f "${VERUS_DIR}/rust-toolchain.toml" ]]; then
    PARSED_TC="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "${VERUS_DIR}/rust-toolchain.toml" | head -n1)"
    if [[ -n "${PARSED_TC}" ]]; then
        REQUIRED_TC="${PARSED_TC}"
    fi
fi
if command -v rustup >/dev/null 2>&1; then
    if ! rustup toolchain list | grep -q "^${REQUIRED_TC}"; then
        echo "Installing Verus rustup toolchain ${REQUIRED_TC}..."
        rustup toolchain install "${REQUIRED_TC}"
    fi
    export RUSTUP_TOOLCHAIN="${REQUIRED_TC}"
fi

# On NixOS or systems where libstdc++/zlib live in non-standard paths, preserve LD_LIBRARY_PATH.
if [[ -n "${NIX_CC:-}" ]] && [[ -z "${LD_LIBRARY_PATH:-}" ]]; then
    LIBSTDCXX_DIR="$(dirname "$(gcc -print-file-name=libstdc++.so.6 2>/dev/null || true)")"
    if [[ -d "${LIBSTDCXX_DIR}" ]]; then
        export LD_LIBRARY_PATH="${LIBSTDCXX_DIR}"
    fi
fi

FORMAL_DIR="${REPO_ROOT}/formal/verus"
if [[ ! -d "${FORMAL_DIR}" ]]; then
    echo "error: missing ${FORMAL_DIR}" >&2
    exit 1
fi

shopt -s nullglob
PROOFS=("${FORMAL_DIR}"/*.rs)
if [[ ${#PROOFS[@]} -eq 0 ]]; then
    echo "error: no .rs proof files found in ${FORMAL_DIR}" >&2
    exit 1
fi

VERUS_JOBS="${VERUS_JOBS:-$(nproc 2>/dev/null || echo 2)}"
if ! [[ "${VERUS_JOBS}" =~ ^[1-9][0-9]*$ ]]; then
    VERUS_JOBS=2
fi

LOG_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "${LOG_DIR}"
}
trap cleanup EXIT

declare -a PIDS=()
declare -a NAMES=()

run_one() {
    local proof="$1"
    local name="$2"
    local log="${LOG_DIR}/${name}.log"
    local rc=0
    "${VERUS_BIN}" --crate-type=lib "${proof}" >"${log}" 2>&1 || rc=$?
    printf '%s\n' "${rc}" >"${LOG_DIR}/${name}.rc"
}

active=0
for proof in "${PROOFS[@]}"; do
    name="$(basename "${proof}")"
    NAMES+=("${name}")
    run_one "${proof}" "${name}" &
    PIDS+=("$!")
    active=$((active + 1))
    if [[ "${active}" -ge "${VERUS_JOBS}" ]]; then
        wait "${PIDS[0]}" || true
        PIDS=("${PIDS[@]:1}")
        active=$((active - 1))
    fi
done

for pid in "${PIDS[@]}"; do
    wait "${pid}" || true
done

failed=0
while IFS= read -r name; do
    echo "=== Verus verifying ${name} ==="
    if [[ -f "${LOG_DIR}/${name}.log" ]]; then
        cat "${LOG_DIR}/${name}.log"
    fi
    rc=1
    if [[ -f "${LOG_DIR}/${name}.rc" ]]; then
        rc="$(cat "${LOG_DIR}/${name}.rc")"
    fi
    if [[ "${rc}" -ne 0 ]]; then
        echo "ERROR: Verus proof ${name} failed with exit code ${rc}" >&2
        failed=1
    fi
done < <(printf '%s\n' "${NAMES[@]}" | LC_ALL=C sort)

if [[ "${failed}" -ne 0 ]]; then
    exit 1
fi

echo "All ${#PROOFS[@]} Verus proof modules verified with 0 errors (VERUS_JOBS=${VERUS_JOBS})."
