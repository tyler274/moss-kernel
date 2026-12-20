#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

git config core.hooksPath .githooks

for hook in .githooks/pre-commit .githooks/pre-push; do
    if [[ ! -f "${hook}" ]]; then
        echo "ERROR: missing ${hook}" >&2
        exit 1
    fi
    if [[ ! -x "${hook}" ]]; then
        chmod 0755 "${hook}"
    fi
done

echo "Installed git hooks: core.hooksPath=$(git config core.hooksPath)"
ls -l .githooks/pre-commit .githooks/pre-push
