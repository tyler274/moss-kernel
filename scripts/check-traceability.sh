#!/usr/bin/env bash
# Checks a pull request for Linear traceability, canonical 6-section PR format,
# unfilled placeholder rejection, and AI attribution hygiene.
#
# Usage:
#   check-traceability.sh check <pr-body-file> <commit-messages-file>
#   check-traceability.sh self-test
#
# The PR body must contain:
#   - all 6 canonical `##` sections (case-insensitive prefix match):
#       Traceability, Summary, Verification, Unverified, Impact, Safety
#   - at least one `Refs DAB-<n>` / `Closes DAB-<n>` (or legacy `TYL-<n>`) reference
#   - no unfilled `DAB-NNN` or `TYL-NNN` placeholder outside HTML comments (<!-- ... -->)
# Neither the PR body nor any commit message may carry AI attribution:
#   - a `Co-Authored-By:` trailer whose name or email names an AI tool,
#     assistant, agent or bot (human co-authors pass), or
#   - a line starting with `Generated with` (after any emoji or markdown).
# Missing or unreadable inputs fail the check.
set -euo pipefail

TICKET_RE='(^|[^[:alnum:]])(refs|closes)[[:space:]]+(DAB|TYL)-[0-9]+([^[:alnum:]]|$)'
PLACEHOLDER_RE='(^|[^[:alnum:]])(DAB|TYL)-NNN([^[:alnum:]]|$)'
COAUTHOR_RE='^[[:space:]]*co-authored-by[[:space:]]*:'
# Matched case-insensitively against the trailer value (name and email).
# Distinctive tool and vendor names match anywhere; words that also occur in
# human names (bot as in Abbot, aider as in Haider) match only as whole words.
# A bare `AI` is not matched, so a human named Ai still passes.
AI_NAME_RE='claude|anthropic|cursor|copilot|chatgpt|openai|gpt|codex|grok|x\.ai|gemini|codeium|windsurf|tabnine|codewhisperer|devin-ai|devin\.ai|\[bot\]|(^|[^[:alnum:]])(bot|agent|assistant|llm|aider)([^[:alnum:]]|$)'
GENERATED_RE='^[^[:alnum:]]*generated[[:space:]]+with([^[:alnum:]]|$)'

REQUIRED_HEADINGS=(
    'Traceability|^##[[:space:]]+traceability([^[:alnum:]]|$)'
    'Summary|^##[[:space:]]+summary([^[:alnum:]]|$)'
    'Verification|^##[[:space:]]+verification([^[:alnum:]]|$)'
    'Unverified|^##[[:space:]]+unverified([^[:alnum:]]|$)'
    'Impact|^##[[:space:]]+impact([^[:alnum:]]|$)'
    'Safety|^##[[:space:]]+safety([^[:alnum:]]|$)'
)

# Strips HTML comments (including multi-line <!-- ... -->) so template helper
# notes do not trigger placeholder or ticket checks.
strip_html_comments() {
    awk '
        {
            line = $0
            while (length(line) > 0) {
                if (in_comment) {
                    end_idx = index(line, "-->")
                    if (end_idx == 0) {
                        line = ""
                    } else {
                        line = substr(line, end_idx + 3)
                        in_comment = 0
                    }
                } else {
                    start_idx = index(line, "<!--")
                    if (start_idx == 0) {
                        printf "%s", line
                        line = ""
                    } else {
                        printf "%s", substr(line, 1, start_idx - 1)
                        line = substr(line, start_idx + 4)
                        in_comment = 1
                    }
                }
            }
            printf "\n"
        }
    ' "$1"
}

# Prints every AI attribution line in a file, prefixed with its label.
find_ai_attribution() {
    local label="$1" file="$2" line value
    while IFS= read -r line || [ -n "${line}" ]; do
        if printf '%s\n' "${line}" | grep -Eiq "${COAUTHOR_RE}"; then
            value="${line#*:}"
            if printf '%s\n' "${value}" | grep -Eiq "${AI_NAME_RE}"; then
                printf '%s: AI co-author trailer: %s\n' "${label}" "${line}"
            fi
        elif printf '%s\n' "${line}" | grep -Eiq "${GENERATED_RE}"; then
            printf '%s: generated-by line: %s\n' "${label}" "${line}"
        fi
    done <"${file}"
}

check() {
    local body="$1" commits="$2" errors=0 hits stripped entry label re
    for input in "${body}" "${commits}"; do
        if [ ! -r "${input}" ]; then
            echo "error: cannot read ${input}" >&2
            return 1
        fi
    done

    stripped="$(mktemp)"
    strip_html_comments "${body}" >"${stripped}"

    if ! grep -Eiq "${TICKET_RE}" "${stripped}"; then
        echo "error: PR body has no 'Refs DAB-<n>' / 'Closes DAB-<n>' (or legacy 'TYL-<n>') reference" >&2
        errors=1
    fi
    if grep -Eiq "${PLACEHOLDER_RE}" "${stripped}"; then
        echo "error: PR body contains unfilled 'DAB-NNN' or 'TYL-NNN' placeholder outside HTML comments" >&2
        errors=1
    fi
    for entry in "${REQUIRED_HEADINGS[@]}"; do
        label="${entry%%|*}"
        re="${entry#*|}"
        if ! grep -Eiq "${re}" "${stripped}"; then
            echo "error: PR body is missing required '## ${label}...' section heading" >&2
            errors=1
        fi
    done

    rm -f "${stripped}"

    hits="$(find_ai_attribution "PR body" "${body}")$(find_ai_attribution "commits" "${commits}")"
    if [ -n "${hits}" ]; then
        printf 'error: %s\n' "${hits}" >&2
        errors=1
    fi
    if [ "${errors}" -ne 0 ]; then
        return 1
    fi
    echo "traceability: ok"
}

self_test() {
    local dir failures=0
    dir="$(mktemp -d)"
    trap 'rm -rf "${dir}"' RETURN

    cat >"${dir}/body-ok" <<'EOF'
## Traceability
- **Linear**: Closes TYL-411 (Refs TYL-359) <!-- Use Closes TYL-NNN only when done -->
- **Project / Milestone**: P-TYL-15 — M9.5

## Summary & Design Rationale
The table below is generated with awk, which is fine.

## Verification & Evidence (Executed on PR HEAD)
- [x] Tier 0: self-test passed

## Unverified Scope & Known Gaps
- None.

## Impact Matrix (Security, Performance, TCB & Formal Proofs)
- **TCB**: N/A — docs/CI only.

## Safety & Hygiene Checklist
- [x] Zero AI attribution.
EOF

    cat >"${dir}/body-refs" <<'EOF'
## Traceability
Refs TYL-7

## Summary
Incremental slice.

## Verification
Host unit tests.

## Unverified
Live VM pending.

## Impact
No TCB delta.

## Safety
Clean.
EOF

    cat >"${dir}/body-no-ticket" <<'EOF'
## Traceability
- **Linear**: none yet, see TYL-359

## Summary
Missing keyword.

## Verification
Checked.

## Unverified
None.

## Impact
N/A

## Safety
Clean.
EOF

    cat >"${dir}/body-placeholder" <<'EOF'
## Traceability
- **Linear**: Refs TYL-NNN

## Summary
Left template placeholder unfilled.

## Verification
Checked.

## Unverified
None.

## Impact
N/A

## Safety
Clean.
EOF

    cat >"${dir}/body-ai" <<'EOF'
## Traceability
Refs TYL-1

## Summary
Test.

## Verification
Test.

## Unverified
None.

## Impact
N/A

## Safety
Generated with Claude Code
EOF

    cat >"${dir}/commits-ok" <<'EOF'
commit 1111111
chore: update check script

Co-Authored-By: Jane Abbot <jane@example.com>
Co-Authored-By: Ai Haider <ai@example.com>
EOF
    cat >"${dir}/commits-ai" <<'EOF'
commit 2222222
feat: add thing

Co-Authored-By: Claude <noreply@anthropic.com>
EOF

    expect_pass() {
        local name="$1" body="$2" commits="$3"
        if ! check "${body}" "${commits}" >/dev/null 2>&1; then
            echo "FAIL (expected pass): ${name}" >&2
            failures=1
        fi
    }
    expect_fail() {
        local name="$1" body="$2" commits="$3"
        if check "${body}" "${commits}" >/dev/null 2>&1; then
            echo "FAIL (expected fail): ${name}" >&2
            failures=1
        fi
    }

    expect_pass "valid full 6-section body + human co-authors + comment placeholder" "${dir}/body-ok" "${dir}/commits-ok"
    expect_pass "valid minimal 6-section Refs body" "${dir}/body-refs" "${dir}/commits-ok"

    cat >"${dir}/body-dab-closes" <<'EOF'
## Traceability
- **Linear**: Closes DAB-206 <!-- Use Closes DAB-NNN only when done -->
- **Project / Milestone**: P-DAB-15 — M7.10

## Summary
Add ptrace SUD config.

## Verification
Host tests.

## Unverified
None.

## Impact
No TCB delta.

## Safety
Clean.
EOF
    cat >"${dir}/body-dab-refs" <<'EOF'
## Traceability
Refs DAB-139

## Summary
Random key per run.

## Verification
Host tests.

## Unverified
Live VM pending.

## Impact
No TCB delta.

## Safety
Clean.
EOF
    cat >"${dir}/body-dab-placeholder" <<'EOF'
## Traceability
- **Linear**: Refs DAB-NNN

## Summary
Left template placeholder unfilled.

## Verification
Checked.

## Unverified
None.

## Impact
N/A

## Safety
Clean.
EOF
    expect_pass "valid DAB Closes body + comment placeholder" "${dir}/body-dab-closes" "${dir}/commits-ok"
    expect_pass "valid DAB Refs body" "${dir}/body-dab-refs" "${dir}/commits-ok"
    expect_fail "unfilled DAB-NNN placeholder" "${dir}/body-dab-placeholder" "${dir}/commits-ok"
    expect_fail "missing Refs/Closes keyword" "${dir}/body-no-ticket" "${dir}/commits-ok"
    expect_fail "unfilled TYL-NNN placeholder" "${dir}/body-placeholder" "${dir}/commits-ok"
    expect_fail "AI generated-with line in body" "${dir}/body-ai" "${dir}/commits-ok"
    expect_fail "AI co-author trailer in commits" "${dir}/body-ok" "${dir}/commits-ai"

    for h in Traceability Summary Verification Unverified Impact Safety; do
        grep -Ev "^##[[:space:]]+${h}" "${dir}/body-refs" >"${dir}/body-missing-${h}"
        expect_fail "missing ## ${h} heading" "${dir}/body-missing-${h}" "${dir}/commits-ok"
    done

    if [ "${failures}" -ne 0 ]; then
        return 1
    fi
    echo "self-test: ok"
}

case "${1:-}" in
    check)
        if [ "$#" -ne 3 ]; then
            echo "usage: $0 check <pr-body-file> <commit-messages-file>" >&2
            exit 2
        fi
        check "$2" "$3"
        ;;
    self-test)
        self_test
        ;;
    *)
        echo "usage: $0 {check <pr-body-file> <commit-messages-file>|self-test}" >&2
        exit 2
        ;;
esac
