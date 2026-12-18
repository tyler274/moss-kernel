#!/usr/bin/env bash
# Monotonic proof-hygiene and TCB ratchet for formal/proof-ratchet.json and
# formal/tcb-ratchet.json.
#
# Usage: scripts/proof-ratchet.sh [--update] [--json] [ROOT]
#
# Every tracked-style `*.rs` file in the tree (crates/, libkernel/, src/,
# formal/, fuzz/, usertest/ and the rest, but not target/) goes through
# scripts/proof-ratchet-scan.awk, which reads whole statements and
# attributes with comments and literals removed, and evaluates `cfg`
# predicates for a Miri test build and a Kani build. It recomputes:
#
#   escapes           Verus `assume(`/`admit(` (bare or path-qualified, in any
#                     file, inside `verus!` or not), `#[verifier::external_body]`,
#                     `#[verifier::external]` and `assume_specification`; Kani
#                     `kani::assume`, `kani::stub_verified`, `kani::stub` and
#                     `kani::any_where`. `use` and `extern crate` aliases of
#                     these are resolved. Each one must match an
#                     `approved_escapes` entry (file, kind, normalized
#                     statement, count) with a real justification.
#   verus_proof_fns   `proof fn` items.
#   kani_harnesses    `#[kani::proof]` and `#[kani::proof_for_contract]` items,
#                     also through `cfg_attr`, that a Kani build compiles.
#   loom_tests        `loom::model(...)` and `loom::model::Builder` runs.
#   miri_tests        `#[test]` fns that a `cargo miri test` command in
#                     .github/workflows runs, after cfg, `#[ignore]` and
#                     `--skip` filters. Tests a `macro_rules!` macro stamps
#                     out are counted at each invocation. This is the
#                     `cargo miri test -- --list` total minus ignored tests.
#   miri_doctests     Runnable doc-test fences in the library crates of
#                     those commands that are not limited to `--lib`.
#
# formal/tcb-ratchet.json records the `#![forbid(unsafe_code)]` share of the
# trusted computing base two ways, with the rule of
# scripts/tcb-coverage-report.sh: crates under crates/ and libkernel/ whose
# lib.rs forbids unsafe code, and the lines of those crates over all lines in
# crates/*/src, libkernel/src and src (skipping fuzz/, tests/ and benches/).
# Both are reported against the 88% target.
#
# The check fails when a count drops, a crate loses `forbid(unsafe_code)`,
# either forbid share falls, or an unapproved escape appears. Gains pass
# with a note; `--update` records them. `--update` never lowers a count, a
# share or the forbid crate list: lowering the bar is a hand edit of the
# manifest that review can see. New escapes get a "TODO" justification that
# the check rejects until a person writes one.
set -euo pipefail

mode=check
format=text
root=""
for arg in "$@"; do
    case "${arg}" in
        --update) mode=update ;;
        --json) format=json ;;
        -h | --help)
            sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) root="${arg}" ;;
    esac
done

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${root}" ]]; then
    root="$(cd -- "${script_dir}/.." && pwd)"
fi
cd "${root}"

manifest="formal/proof-ratchet.json"
tcb_manifest="formal/tcb-ratchet.json"
raise_cmd="scripts/proof-ratchet.sh --update"

command -v jq >/dev/null 2>&1 || {
    echo "error: jq is required (it is in the nix dev shell)" >&2
    exit 2
}

# The scan is regex-heavy: mawk takes about a second, gawk far longer.
AWK="${AWK:-$(command -v mawk || command -v awk)}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

find . \( -name target -o -name '.?*' \) -prune -o -name '*.rs' -type f -print |
    sed 's|^\./||' | LC_ALL=C sort >"${work}/files"
mapfile -t files <"${work}/files"

# Names of every macro_rules! macro, so the scan can record where they are
# invoked and count the tests they generate there.
grep -ohE 'macro_rules![[:space:]]*[A-Za-z0-9_]+' "${files[@]}" |
    sed 's/^macro_rules![[:space:]]*//' | LC_ALL=C sort -u >"${work}/macros"

"${AWK}" -v macros="${work}/macros" -f "${script_dir}/proof-ratchet-scan.awk" \
    "${files[@]}" >"${work}/scan.jsonl"

# Every `cargo miri test` invocation in the workflows, with its packages,
# `--lib` flag and `--skip` filters. Packages come from `-p` or from the
# step's working-directory.
# shellcheck disable=SC2016 # awk program; $i is an awk field
"${AWK}" '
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
    printf '{"crate":"%s","lib":%s}\n' "${dir}" "$([[ -f "${dir}/src/lib.rs" ]] && echo true || echo false)"
done >"${work}/crates.jsonl"

jq -n \
    --slurpfile scan "${work}/scan.jsonl" \
    --slurpfile plan "${work}/miri-plan.jsonl" \
    --slurpfile crates "${work}/crates.jsonl" '
    def dir_of($pkg): if $pkg == "libkernel" then "libkernel" else "crates/" + $pkg end;
    def crate_of($f): if ($f | startswith("libkernel/")) then "libkernel"
        elif ($f | startswith("crates/")) then ($f | split("/") | .[0:2] | join("/"))
        else null end;
    def under($mods): . as $p | any($mods[]; . as $m | $p == $m or ($p | startswith($m + "::")));
    def pct($n; $d): if $d == 0 then 0 else (($n * 1000 / $d | floor) / 10) end;
    ($scan | map(select(.t == "nomiri_mod"))) as $nomiri
    | ($scan | map(select(.t == "nokani_mod"))) as $nokani
    | ($scan | map(select(.t == "macro_test"))) as $mtests
    # Tests written out, plus one per test in each invoked test macro.
    | (($scan | map(select(.t == "test")))
       + [ $scan[] | select(.t == "macro_call") | . as $c
           | $mtests[] | select(.macro == $c.macro)
           | {file: $c.file, line: $c.line, fn: .fn, integration: $c.integration, miri: ($c.miri and .miri),
              path: (if $c.path == "" then .fn else $c.path + "::" + .fn end)} ]) as $tests
    | [ $plan[] as $inv | $inv.pkgs[] as $pkg | dir_of($pkg) as $dir
        | ($nomiri | map(select(.file | startswith($dir + "/"))) | map(.mod)) as $off
        | $tests[] | select(.miri)
        | select((.file | startswith($dir + "/src/")) or ((.file | startswith($dir + "/tests/")) and ($inv.lib | not)))
        | select(.integration or (.path | under($off) | not))
        | . as $t
        | select([$inv.skip[] | select(. as $s | $t.path | contains($s))] | length == 0)
        | "\(.file):\(.line):\(.path)" ] | unique | length
    | . as $miri
    | [ $plan[] | select(.lib | not) | .pkgs[] | dir_of(.) as $dir
        | select(any($crates[]; .crate == $dir and .lib))
        | ($nomiri | map(select(.file | startswith($dir + "/"))) | map(.mod)) as $off
        | $scan[] | select(.t == "doctest" and .miri and (.file | startswith($dir + "/src/")))
        | select(.path | under($off) | not)
        | "\(.file):\(.line)" ] | unique | length
    | . as $doctests
    | ($scan | map(select(.t == "forbid") | .file | sub("/src/lib\\.rs$"; ""))) as $forbid_set
    | ($crates | map(.crate) | map(select(. as $c | $forbid_set | index($c)))) as $forbid
    | ($scan | map(select(.t == "loc")
        | select(.file | test("^(crates/[^/]+/src|libkernel/src|src)/"))
        | select(.file | test("/(fuzz|tests|benches|target)/") | not))) as $loc
    | ($loc | map(.lines) | add // 0) as $total_loc
    | ($loc | map(select(crate_of(.file) as $c | $c != null and ($forbid | index($c)))) | map(.lines) | add // 0) as $forbid_loc
    | {
        counts: {
          verus_proof_fns: ($scan | map(select(.t == "verus_proof_fn")) | length),
          kani_harnesses: ($scan | map(select(.t == "kani_harness"))
            | map(select(. as $h | crate_of($h.file) as $c
                | ($nokani | map(select(crate_of(.file) == $c)) | map(.mod)) as $off
                | $h.path | under($off) | not)) | length),
          loom_tests: ($scan | map(select(.t == "loom_test")) | length),
          miri_tests: $miri,
          miri_doctests: $doctests
        },
        tcb: {
          crates: ($forbid | length),
          total_crates: ($crates | length),
          crate_pct: pct($forbid | length; $crates | length),
          forbid_loc: $forbid_loc,
          total_loc: $total_loc,
          loc_pct: pct($forbid_loc; $total_loc),
          forbid_crates: $forbid
        },
        escapes: ($scan | map(select(.t == "escape"))
          | group_by([.kind, .file, .code])
          | map({kind: .[0].kind, file: .[0].file, code: .[0].code, count: length, lines: map(.line)}))
      }
' >"${work}/current.json"

if [[ -f "${manifest}" ]]; then
    cp "${manifest}" "${work}/old.json"
else
    echo '{"counts":{},"approved_escapes":[]}' >"${work}/old.json"
fi
if [[ -f "${tcb_manifest}" ]]; then
    cp "${tcb_manifest}" "${work}/old-tcb.json"
else
    echo '{"target_pct":88,"crate_share":{"pct":0,"forbid_crates":[]},"loc_share":{"pct":0}}' >"${work}/old-tcb.json"
fi

# The manifests this tree would produce: current counts, justifications kept
# from the checked-in manifest, new escapes marked TODO. In update mode no
# recorded number falls and no forbid crate leaves the list.
jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old.json" --arg mode "${mode}" '
    $cur[0] as $c | $old[0] as $o
    | def key: [.kind, .file, .code];
    def raise($a; $b): if $mode == "update" and ($b // 0) > $a then $b else $a end;
    {
      "$comment": "Proof-hygiene ratchet. Checked by scripts/proof-ratchet.sh; raise with scripts/proof-ratchet.sh --update. Counts only go up; every approved escape needs a justification.",
      counts: ($c.counts | with_entries(.value = raise(.value; $o.counts[.key]))),
      approved_escapes: [ $c.escapes[] | . as $e
        | ([$o.approved_escapes[]? | select(key == ($e | key))] | first) as $prev
        | {kind, file, code, count, justification: ($prev.justification // "TODO: justify this escape or remove it")} ]
    }
' >"${work}/new.json"
jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old-tcb.json" --arg mode "${mode}" '
    $cur[0].tcb as $c | $old[0] as $o
    | def raise($a; $b): if $mode == "update" and ($b // 0) > $a then $b else $a end;
    {
      "$comment": "TCB ratchet: the #![forbid(unsafe_code)] share by crate and by lines, as scripts/tcb-coverage-report.sh counts them. Checked by scripts/proof-ratchet.sh; raise with scripts/proof-ratchet.sh --update. Shares only go up and no crate leaves forbid_crates.",
      target_pct: ($o.target_pct // 88),
      crate_share: {
        pct: raise($c.crate_pct; $o.crate_share.pct),
        forbid_crates: (if $mode == "update" then ($c.forbid_crates + ($o.crate_share.forbid_crates // []) | unique) else $c.forbid_crates end)
      },
      loc_share: {pct: raise($c.loc_pct; $o.loc_share.pct)}
    }
' >"${work}/new-tcb.json"

if [[ "${mode}" == "update" ]]; then
    cp "${work}/new.json" "${manifest}"
    cp "${work}/new-tcb.json" "${tcb_manifest}"
    echo "Updated ${manifest} and ${tcb_manifest}; review the diff and write a justification for any TODO entry."
    exit 0
fi

# Compare the tree against the checked-in manifests.
jq -n --slurpfile cur "${work}/current.json" --slurpfile old "${work}/old.json" --slurpfile otcb "${work}/old-tcb.json" '
    $cur[0] as $c | $old[0] as $o | $otcb[0] as $t
    | def key: [.kind, .file, .code];
    [ ($o.counts | to_entries[] | .key as $k | ($c.counts[$k] // 0) as $now
        | if $now < .value then {level: "fail", msg: "\($k) dropped: \(.value) -> \($now)"}
          elif $now > .value then {level: "raise", msg: "\($k) rose: \(.value) -> \($now)"}
          else empty end),
      ($c.counts | to_entries[] | select($o.counts[.key] == null)
        | {level: "raise", msg: "\(.key) is not recorded yet (\(.value))"}),
      ($t.crate_share.forbid_crates[] | select(. as $k | $c.tcb.forbid_crates | index($k) | not)
        | {level: "fail", msg: "\(.) lost #![forbid(unsafe_code)]"}),
      ($c.tcb.forbid_crates[] | select(. as $k | $t.crate_share.forbid_crates | index($k) | not)
        | {level: "raise", msg: "\(.) gained #![forbid(unsafe_code)]"}),
      ({name: "crate", now: $c.tcb.crate_pct, was: $t.crate_share.pct},
       {name: "LOC", now: $c.tcb.loc_pct, was: $t.loc_share.pct}
        | if .now < .was then {level: "fail", msg: "forbid(unsafe_code) \(.name) share fell: \(.was)% -> \(.now)%"}
          elif .now > .was then {level: "raise", msg: "forbid(unsafe_code) \(.name) share rose: \(.was)% -> \(.now)%"}
          else empty end),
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
    echo "=== Proof-hygiene ratchet (${manifest}, ${tcb_manifest}) ==="
    jq -r --slurpfile old "${work}/old.json" --slurpfile otcb "${work}/old-tcb.json" '
        $old[0] as $o | $otcb[0] as $t | ($t.target_pct // 88) as $goal
        | def need($n; $d): (($goal * $d + 99) / 100 | floor) - $n | if . < 0 then 0 else . end;
        (.counts | to_entries[] | "  \(.key | . + ":" | .[0:22]) \(.value)  (recorded \($o.counts[.key] // "-"))"),
          "  forbid crate share:    \(.tcb.crates)/\(.tcb.total_crates) crates, \(.tcb.crate_pct)%  (recorded \($t.crate_share.pct)%, target \($goal)%: \(need(.tcb.crates; .tcb.total_crates)) more crates)",
          "  forbid LOC share:      \(.tcb.forbid_loc)/\(.tcb.total_loc) lines, \(.tcb.loc_pct)%  (recorded \($t.loc_share.pct)%, target \($goal)%: \(need(.tcb.forbid_loc; .tcb.total_loc)) more lines)",
          "  proof escapes:         \([.escapes[].count] | add // 0) sites in \(.escapes | length) distinct entries"
    ' "${work}/current.json"
    echo ""
    jq -r '.[] | select(.level == "fail") | "FAIL  \(.msg)"' "${work}/findings.json"
    jq -r '.[] | select(.level == "raise") | "NOTE  \(.msg)"' "${work}/findings.json"
fi

# --json keeps stdout a single JSON document; the verdict goes to stderr.
status_fd=1
[[ "${format}" == "json" ]] && status_fd=2

if [[ "${fails}" -gt 0 ]]; then
    {
        echo ""
        echo "Proof ratchet FAILED with ${fails} regression(s). Diff from the manifests to this tree:"
        diff -u --label "${manifest}" --label "tree" "${manifest}" "${work}/new.json" || true
        diff -u --label "${tcb_manifest}" --label "tree" "${tcb_manifest}" "${work}/new-tcb.json" || true
        echo ""
        echo "Restore what was lost, or justify each new escape in ${manifest}."
        echo "Recorded numbers only go up: ${raise_cmd} raises them but never lowers"
        echo "them, so an intended drop is a hand edit of the manifest that review can see."
    } >&2
    exit 1
fi

if jq -e 'any(.[]; .level == "raise")' "${work}/findings.json" >/dev/null; then
    echo ""
    echo "Proof ratchet passed. Lock in the gains with: ${raise_cmd}"
else
    echo ""
    echo "Proof ratchet passed."
fi >&"${status_fd}"
