#!/usr/bin/env bash
# Checks a pull request for Linear traceability and AI attribution.
#
# Usage:
#   check-traceability.sh check <pr-body-file> <commit-messages-file>
#   check-traceability.sh self-test
#
# The PR body must have a `## Traceability` heading and a `Refs TYL-<n>` or
# `Closes TYL-<n>` reference. Neither the PR body nor any commit message may
# carry AI attribution:
#   - a `Co-Authored-By:` trailer whose name or email names an AI tool,
#     assistant, agent or bot (human co-authors pass), or
#   - a line starting with `Generated with` (after any emoji or markdown).
# Missing or unreadable inputs fail the check.
set -euo pipefail

TICKET_RE='(^|[^[:alnum:]])(refs|closes)[[:space:]]+TYL-[0-9]+([^[:alnum:]]|$)'
HEADING_RE='^##[[:space:]]+traceability[[:space:]]*$'
COAUTHOR_RE='^[[:space:]]*co-authored-by[[:space:]]*:'
# Matched case-insensitively against the trailer value (name and email).
# Distinctive tool and vendor names match anywhere; words that also occur in
# human names (bot as in Abbot, aider as in Haider) match only as whole words.
# A bare `AI` is not matched, so a human named Ai still passes.
AI_NAME_RE='claude|anthropic|cursor|copilot|chatgpt|openai|gpt|codex|grok|x\.ai|gemini|codeium|windsurf|tabnine|codewhisperer|devin-ai|devin\.ai|\[bot\]|(^|[^[:alnum:]])(bot|agent|assistant|llm|aider)([^[:alnum:]]|$)'
GENERATED_RE='^[^[:alnum:]]*generated[[:space:]]+with([^[:alnum:]]|$)'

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
    local body="$1" commits="$2" errors=0 hits
    for input in "${body}" "${commits}"; do
        if [ ! -r "${input}" ]; then
            echo "error: cannot read ${input}" >&2
            return 1
        fi
    done
    if ! grep -Eiq "${TICKET_RE}" "${body}"; then
        echo "error: PR body has no 'Refs TYL-<n>' or 'Closes TYL-<n>' reference" >&2
        errors=1
    fi
    if ! grep -Eiq "${HEADING_RE}" "${body}"; then
        echo "error: PR body has no '## Traceability' heading" >&2
        errors=1
    fi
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
- **Linear**: Closes TYL-411 (Refs TYL-359)
- **Verified**: ran the self-test

## Why
The table below is generated with awk, which is fine.
EOF
    cat >"${dir}/body-refs" <<'EOF'
## Traceability
Refs TYL-7
EOF
    cat >"${dir}/body-no-ticket" <<'EOF'
## Traceability
- **Linear**: none yet, see TYL-359
EOF
    cat >"${dir}/body-no-heading" <<'EOF'
Traceability: Closes TYL-411
EOF
    cat >"${dir}/body-generated" <<'EOF'
## Traceability
Closes TYL-411

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
    cat >"${dir}/body-ai-trailer" <<'EOF'
## Traceability
Closes TYL-411

Co-Authored-By: Claude <noreply@anthropic.com>
EOF
    : >"${dir}/body-empty"
    cat >"${dir}/commits-ok" <<'EOF'
commit 1111111
feat(ci): add traceability check

Refs TYL-411
EOF
    cat >"${dir}/commits-human" <<'EOF'
commit 2222222
fix(boot): count tries without using them

Co-authored-by: Jane Abbot <jane.abbot@example.com>
Co-Authored-By: Ai Haider <ai.haider@example.org>
Co-Authored-By: Devin Grant <devin.grant@example.net>
EOF
    local ai_trailers=(
        'Co-Authored-By: Claude <noreply@anthropic.com>'
        'Co-authored-by: Cursor Agent <cursoragent@cursor.com>'
        'co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>'
        'Co-Authored-By: GPT-5 <noreply@openai.com>'
        'Co-Authored-By: Grok <grok@x.ai>'
        'Co-Authored-By: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>'
        'Co-Authored-By: Coding Assistant <dev@example.com>'
        '  Co-Authored-By:Gemini <gemini@google.com>'
    )
    local i=0 trailer
    for trailer in "${ai_trailers[@]}"; do
        printf 'commit 333333%d\nfeat(x): y\n\n%s\n' "${i}" "${trailer}" >"${dir}/commits-ai-${i}"
        i=$((i + 1))
    done
    printf 'commit 4444444\nfeat(x): y\n\nGenerated with Cursor\n' >"${dir}/commits-generated"

    expect() {
        local want="$1" name="$2" body="$3" commits="$4" got=pass
        check "${dir}/${body}" "${dir}/${commits}" >/dev/null 2>&1 || got=fail
        if [ "${got}" = "${want}" ]; then
            echo "ok   ${name} (${want})"
        else
            echo "FAIL ${name}: want ${want}, got ${got}"
            failures=$((failures + 1))
        fi
    }

    expect pass "closes and refs reference" body-ok commits-ok
    expect pass "refs only reference" body-refs commits-ok
    expect pass "human co-authors" body-ok commits-human
    expect fail "missing ticket" body-no-ticket commits-ok
    expect fail "missing heading" body-no-heading commits-ok
    expect fail "empty body" body-empty commits-ok
    expect fail "generated line in body" body-generated commits-ok
    expect fail "AI trailer in body" body-ai-trailer commits-ok
    expect fail "generated line in commit" body-ok commits-generated
    expect fail "missing commits file" body-ok commits-missing
    for ((i = 0; i < ${#ai_trailers[@]}; i++)); do
        expect fail "AI trailer in commit: ${ai_trailers[i]}" body-ok "commits-ai-${i}"
    done

    if [ "${failures}" -ne 0 ]; then
        echo "self-test: ${failures} case(s) failed"
        return 1
    fi
    echo "self-test: all cases passed"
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
    echo "usage: $0 check <pr-body-file> <commit-messages-file> | self-test" >&2
    exit 2
    ;;
esac
