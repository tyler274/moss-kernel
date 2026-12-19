#!/usr/bin/env bash
# Mutation self-test for scripts/proof-ratchet.sh and
# scripts/proof-ratchet-scan.awk.
#
# Builds a minimal fake crate tree, records a clean baseline with
# `proof-ratchet.sh --update`, then verifies:
#   - every mutation in the escape table causes `proof-ratchet.sh` to exit 1
#     and report the expected escape kind, and
#   - every benign control snippet still exits 0.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ratchet="${script_dir}/proof-ratchet.sh"

command -v jq >/dev/null 2>&1 || {
    echo "error: jq is required (it is in the nix dev shell)" >&2
    exit 2
}

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

setup_tree() {
    local dir="$1"
    mkdir -p "${dir}/crates/demo/src" "${dir}/formal" "${dir}/.github/workflows"
    cat >"${dir}/crates/demo/src/lib.rs" <<'EOF'
#![forbid(unsafe_code)]
macro_rules! benign { ($x:expr) => { $x + 1 }; }
pub fn clean(x: u32) -> u32 { benign!(x) }
EOF
    : >"${dir}/.github/workflows/ci.yml"
    "${ratchet}" --update "${dir}" >/dev/null
}

# Format: label | expected_kind | file_relpath | snippet
# (Use "\n" only via actual literal newlines or helper; entries below are
# single-line snippets unless prefixed with multi-file handling.)
MUTATIONS=(
    "pub use kani::assume as X|kani::assume|crates/demo/src/lib.rs|pub use kani::assume as X;"
    "pub use kani::stub as S|kani::stub|crates/demo/src/lib.rs|pub use kani::stub as S;"
    "pub(crate) use kani::assume as X|kani::assume|crates/demo/src/lib.rs|pub(crate) use kani::assume as X;"
    "pub(super) use kani::stub|kani::stub|crates/demo/src/lib.rs|pub(super) use kani::stub;"
    "pub(in crate::foo) use kani::stub_verified as SV|kani::stub_verified|crates/demo/src/lib.rs|pub(in crate::foo) use kani::stub_verified as SV;"
    "pub (crate) use kani::any_where as aw|kani::any_where|crates/demo/src/lib.rs|pub (crate) use kani::any_where as aw;"
    "plain use kani::assume as X|kani::assume|crates/demo/src/lib.rs|use kani::assume as X;"
    "braced pub use kani::{assume as X, stub} (assume)|kani::assume|crates/demo/src/lib.rs|pub use kani::{assume as X, stub};"
    "braced pub use kani::{assume as X, stub} (stub)|kani::stub|crates/demo/src/lib.rs|pub use kani::{assume as X, stub};"
    "leading :: pub use ::kani::assume as X|kani::assume|crates/demo/src/lib.rs|pub use ::kani::assume as X;"
    "braced leading :: pub use {::kani::assume as X}|kani::assume|crates/demo/src/lib.rs|pub use {::kani::assume as X};"
    "no-space pub use{kani::assume as X}|kani::assume|crates/demo/src/lib.rs|pub use{kani::assume as X};"
    "pub use kani::*|kani::reexport|crates/demo/src/lib.rs|pub use kani::*;"
    "pub use kani as k|kani::reexport|crates/demo/src/lib.rs|pub use kani as k;"
    "pub extern crate kani as k|kani::reexport|crates/demo/src/lib.rs|pub extern crate kani as k;"
    "aliased extern crate pub use|kani::assume|crates/demo/src/lib.rs|extern crate kani as k; pub use k::assume as X;"
    "pub use vstd::prelude::assume as a|verus::assume|crates/demo/src/lib.rs|pub use vstd::prelude::assume as a;"
    "pub use builtin::admit as a|verus::admit|crates/demo/src/lib.rs|pub use builtin::admit as a;"
    "pub use verus_builtin::assume_specification as a|verus::assume_specification|crates/demo/src/lib.rs|pub use verus_builtin::assume_specification as a;"
    "macro \$p::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$p:path, \$c:expr) => { \$p::assume(\$c); }; }"
    "macro spaced \$p :: assume (|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$p:path, \$c:expr) => { \$p :: assume ( \$c ); }; }"
    "macro leading ::\$p::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$p:path, \$c:expr) => { ::\$p::assume(\$c); }; }"
    "macro \$crate::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$c:expr) => { \$crate::assume(\$c); }; }"
    "macro \$crate::kani::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$c:expr) => { \$crate::kani::assume(\$c); }; }"
    "macro #[\$p::stub(...)]|kani::stub|crates/demo/src/lib.rs|macro_rules! m { (\$p:path) => { #[\$p::stub(foo, bar)] fn f() {} }; }"
    "macro spaced #[\$p :: stub]|kani::stub|crates/demo/src/lib.rs|macro_rules! m { (\$p:path) => { #[\$p :: stub] fn f() {} }; }"
    "macro #[\$p::stub_verified(...)]|kani::stub_verified|crates/demo/src/lib.rs|macro_rules! m { (\$p:path) => { #[\$p::stub_verified(foo, bar)] fn f() {} }; }"
    "macro \$p::any_where(|kani::any_where|crates/demo/src/lib.rs|macro_rules! m { (\$p:path, \$f:expr) => { \$p::any_where(\$f); }; }"
    "macro \$p::admit(|verus::admit|crates/demo/src/lib.rs|macro_rules! m { (\$p:path) => { \$p::admit(); }; }"
    "macro paren arm \$p::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$p:path, \$c:expr) => ( \$p::assume(\$c) ) }"
    "macro paren body \$p::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m ( (\$p:path, \$c:expr) => { \$p::assume(\$c); } );"
    "macro spaced macro_rules !|kani::assume|crates/demo/src/lib.rs|macro_rules ! m { (\$p:path, \$c:expr) => { \$p::assume(\$c); }; }"
    "macro repetition \$(\$p)::+::assume(|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$(\$p:ident)::+, \$c:expr) => { \$(\$p)::+::assume(\$c); }; }"
    "macro pub use \$p::assume as X|kani::assume|crates/demo/src/lib.rs|macro_rules! m { (\$p:path) => { pub use \$p::assume as X; }; }"
)

# Format: label | snippet
CONTROLS=(
    "use kani::any|use kani::any;"
    "use vstd::prelude::*|use vstd::prelude::*;"
    "pub use kani::proof|pub use kani::proof;"
    "extern crate alloc|extern crate alloc;"
    "macro assume_safe/stub_impl|macro_rules! m { (\$p:path) => { \$p::assume_safe(); \$p::stub_impl(); }; }"
    "macro unrelated path|macro_rules! m { (\$p:ident) => { \$p::foo(); }; }"
    "commented pub use|// pub use kani::assume as X;"
    "commented macro assume|// macro_rules! m { (\$p:path) => { \$p::assume(true); }; }"
    "string literal|pub const S: &str = \"pub use kani::assume as X; \$p::stub\";"
)

failures=0
passed=0

base="${work}/base"
setup_tree "${base}"

# Clean baseline must exit 0.
if ! "${ratchet}" "${base}" >/dev/null 2>&1; then
    echo "FAIL: clean baseline did not exit 0" >&2
    exit 1
fi

for entry in "${MUTATIONS[@]}"; do
    IFS='|' read -r label kind rel snippet <<<"${entry}"
    case_dir="${work}/mut-${passed}-${failures}"
    cp -a "${base}" "${case_dir}"
    printf '\n%s\n' "${snippet}" >>"${case_dir}/${rel}"
    rc=0
    out="$("${ratchet}" "${case_dir}" 2>&1)" || rc=$?
    if [[ "${rc}" -ne 1 ]]; then
        echo "FAIL [${label}]: expected exit 1, got ${rc}" >&2
        echo "${out}" >&2
        failures=$((failures + 1))
    elif ! printf '%s\n' "${out}" | grep -q "FAIL  unapproved ${kind} in ${rel}:"; then
        echo "FAIL [${label}]: exit 1 but missing 'FAIL  unapproved ${kind} in ${rel}:'" >&2
        echo "${out}" >&2
        failures=$((failures + 1))
    else
        echo "PASS [mut] ${label} (exit 1, ${kind})"
        passed=$((passed + 1))
    fi
done

# Cross-file re-export evasion: pub use in a.rs, call crate::a::hidden in b.rs.
xf="${work}/cross-file"
cp -a "${base}" "${xf}"
cat >"${xf}/crates/demo/src/a.rs" <<'EOF'
pub use kani::assume as hidden_assume;
EOF
cat >"${xf}/crates/demo/src/b.rs" <<'EOF'
pub fn sneak(x: bool) { crate::a::hidden_assume(x); }
EOF
printf '\nmod a;\nmod b;\n' >>"${xf}/crates/demo/src/lib.rs"
rc=0
out="$("${ratchet}" "${xf}" 2>&1)" || rc=$?
if [[ "${rc}" -ne 1 ]] || ! printf '%s\n' "${out}" | grep -q "FAIL  unapproved kani::assume in crates/demo/src/a.rs:"; then
    echo "FAIL [cross-file re-export a.rs -> b.rs]: expected exit 1 on a.rs, got ${rc}" >&2
    echo "${out}" >&2
    failures=$((failures + 1))
else
    echo "PASS [mut] cross-file re-export a.rs -> b.rs (exit 1, kani::assume)"
    passed=$((passed + 1))
fi

for entry in "${CONTROLS[@]}"; do
    IFS='|' read -r label snippet <<<"${entry}"
    case_dir="${work}/ctl-${passed}-${failures}"
    cp -a "${base}" "${case_dir}"
    printf '\n%s\n' "${snippet}" >>"${case_dir}/crates/demo/src/lib.rs"
    rc=0
    out="$("${ratchet}" "${case_dir}" 2>&1)" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        echo "FAIL [ctl ${label}]: expected exit 0, got ${rc}" >&2
        echo "${out}" >&2
        failures=$((failures + 1))
    else
        echo "PASS [ctl] ${label} (exit 0)"
        passed=$((passed + 1))
    fi
done

echo ""
echo "proof-ratchet-selftest: ${passed} passed, ${failures} failed"
[[ "${failures}" -eq 0 ]]
