#!/usr/bin/env bash
# Monotonic proof-hygiene ratchet for formal/proof-ratchet.json.
#
# Usage: scripts/proof-ratchet.sh [--update] [--json] [ROOT]
#
# Recomputes from the tree:
#   escapes           Verus `assume(`/`admit(` (also path-qualified),
#                     `#[verifier::external_body]`, `#[verifier::external]`
#                     and `assume_specification`; Kani `kani::assume(`,
#                     `kani::stub_verified`, `kani::stub(` and
#                     `kani::any_where`. Matching is per line. Each one must
#                     match an `approved_escapes` entry (file, kind, exact code,
#                     count) with a real justification.
#   verus_proof_fns   `proof fn` items in formal/verus.
#   kani_harnesses    `#[kani::proof]` and `#[kani::proof_for_contract]` items.
#   loom_tests        `loom::model(...)` and `loom::model::Builder` runs.
#   miri_tests        `#[test]` fns reached by a `cargo miri test` command in
#                     .github/workflows, after `cfg(not(miri))`, `cfg(loom)`,
#                     `cfg(kani)`, `#[ignore]` and `--skip` filters. Tests that
#                     a macro stamps out in another crate are not seen, so the
#                     count is a floor rather than the `--list` total.
#   forbid_unsafe     crates under crates/ and libkernel/ whose lib.rs carries
#                     `#![forbid(unsafe_code)]`, using the same rule as
#                     scripts/tcb-coverage-report.sh. That script's LOC share
#                     is printed when PROOF_RATCHET_LOC_REPORT=1.
#
# The check fails when a count drops, a crate loses `forbid(unsafe_code)`,
# the forbid share falls, or an unapproved escape appears. Gains pass with a
# note; `--update` records them. `--update` never lowers a count: lowering
# the bar is a hand edit of formal/proof-ratchet.json that review can see.
# New escapes get a "TODO" justification that the check rejects until a
# person writes one.
set -euo pipefail

mode=check
format=text
root=""
for arg in "$@"; do
    case "${arg}" in
        --update) mode=update ;;
        --json) format=json ;;
        -h | --help)
            sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) root="${arg}" ;;
    esac
done

if [[ -z "${root}" ]]; then
    root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fi
cd "${root}"

manifest="formal/proof-ratchet.json"
raise_cmd="scripts/proof-ratchet.sh --update"

command -v jq >/dev/null 2>&1 || {
    echo "error: jq is required (it is in the nix dev shell)" >&2
    exit 2
}

# The scan is regex-heavy: mawk takes about a second, gawk about twenty.
AWK="${AWK:-$(command -v mawk || command -v awk)}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

list_sources() {
    find "$@" -name '*.rs' -not -path '*/target/*' 2>/dev/null | LC_ALL=C sort
}

# Verus sources: formal/ plus any crate source that opens a `verus!` block.
{
    list_sources formal
    list_sources crates libkernel src | xargs -r grep -l 'verus!' || true
} | LC_ALL=C sort -u >"${work}/verus-files"

# One JSON object per finding. Comments are stripped before matching and
# brace depth is tracked to know which items a cfg attribute removes from a
# Miri build and which inline module a test lives in.
scan() {
    # shellcheck disable=SC2016 # the single-quoted text is an AWK program
    "${AWK}" -v verus_list="${work}/verus-files" '
        function jstr(s) {
            gsub(/\\/, "\\\\", s)
            gsub(/"/, "\\\"", s)
            gsub(/\t/, " ", s)
            return "\"" s "\""
        }
        function trim(s) {
            sub(/^[[:space:]]+/, "", s)
            sub(/[[:space:]]+$/, "", s)
            return s
        }
        function emit(kind, extra) {
            printf "{\"t\":%s,\"file\":%s,\"line\":%d%s}\n", jstr(kind), jstr(FILENAME), FNR, extra
        }
        # A cfg attribute that keeps the next item out of a Miri test build.
        function miri_excluding(a,    s) {
            if (a ~ /^#\[cfg_attr\(miri,[[:space:]]*ignore/) return 1
            if (a !~ /^#\[cfg\(/) return 0
            if (a ~ /^#\[cfg\(miri\)\]/) return 0
            if (a ~ /miri/) return 1
            if (a ~ /^#\[cfg\(any\(/ && a ~ /[(, ]test[,)]/) return 0
            s = a
            gsub(/not\((loom|kani)\)/, "", s)
            return s ~ /(^|[^a-zA-Z0-9_])(loom|kani)([^a-zA-Z0-9_]|$)/
        }
        function modpath(f,    rel, parts, n, i, p) {
            rel = f
            if (rel ~ /\/tests\//) { integration = 1; return "" }
            integration = 0
            if (!sub(/^.*\/src\//, "", rel)) return ""
            sub(/\.rs$/, "", rel)
            sub(/(^|\/)(mod|lib|main)$/, "", rel)
            gsub(/\//, "::", rel)
            return rel
        }
        function join_mod(base, name) { return base == "" ? name : base "::" name }
        # The identifier after the first `kw` keyword in s.
        function ident_after(s, kw) {
            if (!match(s, "(^|[^A-Za-z0-9_])" kw "[ \t]+[A-Za-z0-9_]+")) return ""
            s = substr(s, RSTART, RLENGTH)
            match(s, /[A-Za-z0-9_]+$/)
            return substr(s, RSTART, RLENGTH)
        }
        function cur_mod(    i, p) {
            p = file_mod
            for (i = 1; i <= nstack; i++) p = join_mod(p, stack_name[i])
            return p
        }
        BEGIN {
            while ((getline v < verus_list) > 0) is_verus[v] = 1
        }
        FNR == 1 {
            depth = 0; nstack = 0; off = 0; off_level = 0
            pend_excl = 0; pend_test = 0; pend_ignore = 0; item_open = 0
            file_mod = modpath(FILENAME); in_formal = (FILENAME ~ /^formal\//)
        }
        {
            line = $0
            # Drop string contents and line comments before matching.
            gsub(/"([^"\\]|\\.)*"/, "\"\"", line)
            gsub(/\x27[{}]\x27/, "\x27\x27", line)
            sub(/\/\/.*$/, "", line)
            t = trim(line)
            if (t == "") next

            # Proof escapes, matched with spacing around :: removed. A bare
            # assume( counts only in Verus sources; a path-qualified Verus
            # one (builtin::, vstd::prelude::) counts everywhere.
            if (index(t, "assume") || index(t, "admit") || index(t, "extern") || index(t, "kani")) {
                u = t " "
                gsub(/[ \t]*::[ \t]*/, "::", u)
                v = u
                gsub(/kani::assume/, "", v)
                if (v ~ /(^|[^A-Za-z0-9_.:])(assume|admit)[ \t]*\(/ && is_verus[FILENAME] || v ~ /(builtin|vstd|prelude)::(assume|admit)[ \t]*\(/)
                    emit("escape", ",\"kind\":" jstr(v ~ /(^|[^A-Za-z0-9_])admit[ \t]*\(/ ? "verus::admit" : "verus::assume") ",\"code\":" jstr(t))
                if (u ~ /verifier(::|[ \t]*\([ \t]*)external_body[^A-Za-z0-9_]/)
                    emit("escape", ",\"kind\":\"verus::external_body\",\"code\":" jstr(t))
                else if (u ~ /verifier(::|[ \t]*\([ \t]*)external[^A-Za-z0-9_]/)
                    emit("escape", ",\"kind\":\"verus::external\",\"code\":" jstr(t))
                if (u ~ /(^|[^A-Za-z0-9_])assume_specification[^A-Za-z0-9_]/)
                    emit("escape", ",\"kind\":\"verus::assume_specification\",\"code\":" jstr(t))
                if (u ~ /kani::assume[ \t]*\(/)
                    emit("escape", ",\"kind\":\"kani::assume\",\"code\":" jstr(t))
                if (u ~ /kani::stub_verified/)
                    emit("escape", ",\"kind\":\"kani::stub_verified\",\"code\":" jstr(t))
                else if (u ~ /kani::stub[ \t]*\(/)
                    emit("escape", ",\"kind\":\"kani::stub\",\"code\":" jstr(t))
                if (u ~ /kani::any_where/)
                    emit("escape", ",\"kind\":\"kani::any_where\",\"code\":" jstr(t))
            }

            # Proof and test counts.
            if (in_formal && t ~ /(^|[^a-zA-Z0-9_])proof[[:space:]]+fn[[:space:]]/) emit("verus_proof_fn", "")
            if (t ~ /^#\[kani::proof(_for_contract)?([\](])/) emit("kani_harness", "")
            n = gsub(/loom::model\(|loom::model::Builder::new\(/, "&", t)
            for (i = 0; i < n; i++) emit("loom_test", "")

            # Attributes accumulate until the item they decorate.
            if (t ~ /^#\[/) {
                if (miri_excluding(t)) pend_excl = 1
                if (t ~ /^#\[(tokio::)?test([\](])/) pend_test = 1
                if (t ~ /^#\[ignore([\](=]|$)/ || t ~ /^#\[cfg_attr\(miri,[[:space:]]*ignore/) pend_ignore = 1
                next
            }
            if (t ~ /^#!\[/) next

            depth_before = depth
            if (!item_open) {
                if (pend_excl) {
                    if (t ~ /^(pub(\([a-z]+\))?[ \t]+)?mod[ \t]+[A-Za-z0-9_]+[ \t]*;/) {
                        emit("nomiri_mod", ",\"mod\":" jstr(join_mod(cur_mod(), ident_after(t, "mod"))))
                    } else if (!off) {
                        off = 1; off_level = depth_before; item_open = 1
                    }
                }
                if (t ~ /^(pub(\([a-z]+\))?[ \t]+)?mod[ \t]+[A-Za-z0-9_]+[ \t]*[{]/) {
                    nstack++; stack_name[nstack] = ident_after(t, "mod"); stack_level[nstack] = depth_before
                }
                if (pend_test && (name = ident_after(t, "fn")) != "") {
                    emit("test", ",\"path\":" jstr(join_mod(cur_mod(), name)) ",\"integration\":" (integration ? "true" : "false") ",\"miri\":" ((off || pend_ignore) ? "false" : "true"))
                }
                pend_excl = 0; pend_test = 0; pend_ignore = 0
            }

            # Brace depth, then close any regions that ended on this line.
            opened = gsub(/\{/, "{", line)
            depth += opened - gsub(/\}/, "}", line)
            if (item_open && (opened || t ~ /;[[:space:]]*$/)) item_open = 0
            if (off && depth <= off_level && (opened || t ~ /[;}][[:space:]]*$/)) off = 0
            while (nstack > 0 && depth <= stack_level[nstack]) nstack--
        }
    ' "$@"
}

list_sources crates libkernel src formal | LC_ALL=C sort -u >"${work}/files"
mapfile -t files <"${work}/files"
scan "${files[@]}" >"${work}/scan.jsonl"

# Every `cargo miri test` invocation in the workflows, with its packages,
# `--lib` flag and `--skip` filters. Packages come from `-p` or from the
# step's working-directory.
awk '
    function jstr(s) { gsub(/"/, "\\\"", s); return "\"" s "\"" }
    /^[[:space:]]*-[[:space:]]+(name|uses):/ { wd = "" }
    /^[[:space:]]*working-directory:/ { wd = $2 }
    /cargo[[:space:]].*miri[[:space:]]+test/ {
        sub(/^.*miri[[:space:]]+test/, "")
        np = 0; ns = 0; lib = "false"; after = 0
        for (i = 1; i <= NF; i++) {
            if ($i == "--") { after = 1; continue }
            if (!after && $i == "-p") { pk[++np] = $(i + 1); i++; continue }
            if (!after && $i == "--lib") { lib = "true"; continue }
            if (after && $i == "--skip") { sk[++ns] = $(i + 1); i++; continue }
        }
        if (np == 0 && wd != "") { n = split(wd, w, "/"); pk[++np] = w[n] }
        printf "{\"lib\":%s,\"pkgs\":[", lib
        for (i = 1; i <= np; i++) printf "%s%s", (i > 1 ? "," : ""), jstr(pk[i])
        printf "],\"skip\":["
        for (i = 1; i <= ns; i++) printf "%s%s", (i > 1 ? "," : ""), jstr(sk[i])
        printf "]}\n"
    }
' .github/workflows/*.yml >"${work}/miri-plan.jsonl"

# Crates under the forbid rule of scripts/tcb-coverage-report.sh.
for dir in crates/* libkernel; do
    [[ -d "${dir}/src" ]] || continue
    if [[ -f "${dir}/src/lib.rs" ]] && grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "${dir}/src/lib.rs"; then
        printf '{"crate":"%s","forbid":true}\n' "${dir}"
    else
        printf '{"crate":"%s","forbid":false}\n' "${dir}"
    fi
done >"${work}/crates.jsonl"

jq -n \
    --slurpfile scan "${work}/scan.jsonl" \
    --slurpfile plan "${work}/miri-plan.jsonl" \
    --slurpfile crates "${work}/crates.jsonl" '
    def dir_of($pkg): if $pkg == "libkernel" then "libkernel" else "crates/" + $pkg end;
    ($scan | map(select(.t == "nomiri_mod"))) as $nomiri
    | ($scan | map(select(.t == "test" and .miri))) as $tests
    | [ $plan[] as $inv | $inv.pkgs[] as $pkg | dir_of($pkg) as $dir
        | ($nomiri | map(select(.file | startswith($dir + "/"))) | map(.mod)) as $off
        | $tests[]
        | select((.file | startswith($dir + "/src/")) or ((.file | startswith($dir + "/tests/")) and ($inv.lib | not)))
        | . as $t
        | select(.integration or ([$off[] | . as $m | select($t.path == $m or ($t.path | startswith($m + "::")))] | length == 0))
        | select([$inv.skip[] | select(. as $s | $t.path | contains($s))] | length == 0)
        | "\(.file):\(.line)" ] | unique | length
    | . as $miri
    | ($crates | map(select(.forbid)) | map(.crate)) as $forbid
    | {
        counts: {
          verus_proof_fns: ($scan | map(select(.t == "verus_proof_fn")) | length),
          kani_harnesses: ($scan | map(select(.t == "kani_harness")) | length),
          loom_tests: ($scan | map(select(.t == "loom_test")) | length),
          miri_tests: $miri
        },
        forbid_unsafe: {
          crates: ($forbid | length),
          total_crates: ($crates | length),
          crate_pct: ((($forbid | length) * 1000 / ($crates | length) | floor) / 10),
          forbid_crates: $forbid
        },
        escapes: ($scan | map(select(.t == "escape"))
          | group_by([.kind, .file, .code])
          | map({kind: .[0].kind, file: .[0].file, code: .[0].code, count: length, lines: map(.line)}))
      }
' >"${work}/current.json"

if [[ ! -f "${manifest}" ]]; then
    echo '{"counts":{},"forbid_unsafe":{"crates":0,"crate_pct":0,"forbid_crates":[]},"approved_escapes":[]}' >"${work}/old.json"
else
    cp "${manifest}" "${work}/old.json"
fi

# The manifest this tree would produce: current counts, justifications kept
# from the checked-in manifest, new escapes marked TODO.
jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old.json" --arg mode "${mode}" '
    $cur[0] as $c | $old[0] as $o
    | def key: [.kind, .file, .code];
    def raise($a; $b): if $mode == "update" and ($b // 0) > $a then $b else $a end;
    {
      "$comment": "Proof-hygiene ratchet. Checked by scripts/proof-ratchet.sh; raise with scripts/proof-ratchet.sh --update. Counts only go up; every approved escape needs a justification.",
      counts: ($c.counts | with_entries(.value = raise(.value; $o.counts[.key]))),
      forbid_unsafe: ($c.forbid_unsafe | .crate_pct = raise(.crate_pct; $o.forbid_unsafe.crate_pct)),
      approved_escapes: [ $c.escapes[] | . as $e
        | ([$o.approved_escapes[]? | select(key == ($e | key))] | first) as $prev
        | {kind, file, code, count, justification: ($prev.justification // "TODO: justify this escape or remove it")} ]
    }
' >"${work}/new.json"

if [[ "${mode}" == "update" ]]; then
    cp "${work}/new.json" "${manifest}"
    echo "Updated ${manifest}; review the diff and write a justification for any TODO entry."
    exit 0
fi

# Compare the tree against the checked-in manifest.
jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old.json" '
    $cur[0] as $c | $old[0] as $o
    | def key: [.kind, .file, .code];
    [ ($o.counts | to_entries[] | .key as $k | ($c.counts[$k] // 0) as $now
        | if $now < .value then {level: "fail", msg: "\($k) dropped: \(.value) -> \($now)"}
          elif $now > .value then {level: "raise", msg: "\($k) rose: \(.value) -> \($now)"}
          else empty end),
      ($c.counts | to_entries[] | select($o.counts[.key] == null)
        | {level: "raise", msg: "\(.key) is not recorded yet (\(.value))"}),
      ($o.forbid_unsafe.forbid_crates[] | select(. as $k | $c.forbid_unsafe.forbid_crates | index($k) | not)
        | {level: "fail", msg: "\(.) lost #![forbid(unsafe_code)]"}),
      (if $c.forbid_unsafe.crate_pct < $o.forbid_unsafe.crate_pct then
         {level: "fail", msg: "forbid(unsafe_code) crate share fell: \($o.forbid_unsafe.crate_pct)% -> \($c.forbid_unsafe.crate_pct)%"}
       elif $c.forbid_unsafe.crate_pct > $o.forbid_unsafe.crate_pct then
         {level: "raise", msg: "forbid(unsafe_code) crate share rose: \($o.forbid_unsafe.crate_pct)% -> \($c.forbid_unsafe.crate_pct)%"}
       else empty end),
      ($c.forbid_unsafe.forbid_crates[] | select(. as $k | $o.forbid_unsafe.forbid_crates | index($k) | not)
        | {level: "raise", msg: "\(.) gained #![forbid(unsafe_code)]"}),
      ($c.escapes[] | . as $e
        | ([$o.approved_escapes[]? | select(key == ($e | key))] | first) as $a
        | if $a == null then
            {level: "fail", msg: "unapproved \(.kind) in \(.file):\(.lines | map(tostring) | join(",")): \(.code)"}
          elif $a.count < .count then
            {level: "fail", msg: "\(.kind) in \(.file) appears \(.count)x, approved \($a.count)x (lines \(.lines | map(tostring) | join(","))): \(.code)"}
          elif (($a.justification // "") | test("^\\s*(TODO.*)?$")) then
            {level: "fail", msg: "approved \(.kind) in \(.file) has no justification: \(.code)"}
          else empty end),
      ($o.approved_escapes[]? | . as $a
        | select(([$c.escapes[] | select(key == ($a | key) and .count >= $a.count)] | length) == 0)
        | {level: "raise", msg: "approved \(.kind) in \(.file) is gone or rarer; drop it from the allow-list: \(.code)"})
    ]
' >"${work}/findings.json"

fails="$(jq '[.[] | select(.level == "fail")] | length' "${work}/findings.json")"

if [[ "${format}" == "json" ]]; then
    jq -n --slurpfile cur "${work}/current.json" --slurpfile f "${work}/findings.json" \
        '{current: ($cur[0] | del(.escapes[].lines)), findings: $f[0]}'
else
    echo "=== Proof-hygiene ratchet (${manifest}) ==="
    jq -r --slurpfile old "${work}/old.json" '
        $old[0] as $o
        | (.counts | to_entries[] | "  \(.key | . + ":" | .[0:20]) \(.value)  (recorded \($o.counts[.key] // "-"))"),
          "  forbid(unsafe_code):  \(.forbid_unsafe.crates)/\(.forbid_unsafe.total_crates) crates, \(.forbid_unsafe.crate_pct)%  (recorded \($o.forbid_unsafe.crate_pct)%)",
          "  proof escapes:        \([.escapes[].count] | add // 0) sites in \(.escapes | length) distinct entries"
    ' "${work}/current.json"
    if [[ -x scripts/tcb-coverage-report.sh && "${PROOF_RATCHET_LOC_REPORT:-0}" == "1" ]]; then
        loc_pct="$(scripts/tcb-coverage-report.sh --json | jq -r .crate_forbid_pct)"
        echo "  LOC under forbid:     ${loc_pct}% (scripts/tcb-coverage-report.sh, informational)"
    fi
    echo ""
    jq -r '.[] | select(.level == "fail") | "FAIL  \(.msg)"' "${work}/findings.json"
    jq -r '.[] | select(.level == "raise") | "NOTE  \(.msg)"' "${work}/findings.json"
fi

if [[ "${fails}" -gt 0 ]]; then
    {
        echo ""
        echo "Proof ratchet FAILED with ${fails} regression(s). Diff from ${manifest} to this tree:"
        jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old.json" '
            $cur[0] as $c | $old[0] as $o
            | {"$comment": $o["$comment"], counts: $c.counts, forbid_unsafe: $c.forbid_unsafe,
               approved_escapes: [$c.escapes[] | . as $e
                 | ([$o.approved_escapes[]? | select([.kind, .file, .code] == [$e.kind, $e.file, $e.code])] | first) as $p
                 | {kind, file, code, count, justification: ($p.justification // "TODO: justify this escape or remove it")}]}
        ' >"${work}/tree.json"
        diff -u --label "${manifest}" --label "tree" "${manifest}" "${work}/tree.json" || true
        echo ""
        echo "Restore what was lost, or justify each new escape in ${manifest}."
        echo "Recorded counts only go up: ${raise_cmd} raises them but never lowers"
        echo "them, so an intended drop is a hand edit of ${manifest} that review can see."
    } >&2
    exit 1
fi

if jq -e 'any(.[]; .level == "raise")' "${work}/findings.json" >/dev/null; then
    echo ""
    echo "Proof ratchet passed. Lock in the gains with: ${raise_cmd}"
else
    echo ""
    echo "Proof ratchet passed."
fi
