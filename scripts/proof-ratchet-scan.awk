# Source scanner for scripts/proof-ratchet.sh; prints one JSON object per
# finding.
#
# Each file is lexed so that comments (nested block comments included),
# string literals, raw strings and char literals never match. The cleaned
# text is then cut into statements at `;`, `{` and `}`, with attributes and
# `use` items kept whole, so a call, path or attribute split across lines is
# matched as one. Whitespace runs collapse to one space and spaces around
# `::` are dropped. `use` and `extern crate` aliases of kani, vstd and
# builtin items are expanded before matching.
#
# `#[cfg]`, `#[cfg_attr]` and `#![cfg]` predicates are evaluated for two
# builds: a Miri test build (miri, test, x86_64 Linux) and a Kani build
# (kani, x86_64 Linux, no test). A predicate that is false for a build
# removes the item, or the brace region it opens, from that build. Unknown
# predicates such as features count as true.
#
# Variables: macros, a file listing macro_rules! names whose invocations are
# recorded so that tests a macro stamps out can be counted where it is used.

function jstr(s) {
    gsub(/\\/, "\\\\", s)
    gsub(/"/, "\\\"", s)
    gsub(/\t/, " ", s)
    return "\"" s "\""
}
function trim(s) {
    sub(/^[ \t\r]+/, "", s)
    sub(/[ \t\r]+$/, "", s)
    return s
}
function emit(kind, extra) {
    printf "{\"t\":%s,\"file\":%s,\"line\":%d%s}\n", jstr(kind), jstr(FILENAME), stmt_line, extra
}
function escape(kind, code) {
    emit("escape", ",\"kind\":" jstr(kind) ",\"code\":" jstr(code))
}

# Strips comments and literals from one line. Block comments, strings and raw
# strings may span lines; their state is in_block (nesting depth), in_str and
# raw (the raw string's hash count, -1 outside one). String contents are
# blanked unless they look like a cfg value (letters, digits, `_.-`), which
# cannot form a match on their own.
function clean(line,    out, i, n, c, c2, rest, m, t, s0) {
    if (!in_block && !in_str && raw < 0 && !index(line, "/*") && line !~ /(^|[^A-Za-z0-9_])b?r#*"/) {
        if (index(line, "'")) gsub(/'([^'\\]|\\[^']+)'/, "''", line)
        if (index(line, "\"")) {
            out = ""
            rest = line
            while (match(rest, /"([^"\\]|\\.)*"/)) {
                t = substr(rest, RSTART + 1, RLENGTH - 2)
                out = out substr(rest, 1, RSTART - 1) "\"" (t ~ /^[A-Za-z0-9_.-]+$/ ? t : "") "\""
                rest = substr(rest, RSTART + RLENGTH)
            }
            line = out rest
        }
        if (!index(line, "\"") || line ~ /^[^"]*("[^"]*")*[^"]*$/) {
            sub(/\/\/.*$/, "", line)
            return line
        }
        line = $0
    }
    out = ""
    n = length(line)
    i = 1
    s0 = 0
    while (i <= n) {
        c = substr(line, i, 1)
        c2 = substr(line, i, 2)
        if (in_block) {
            if (c2 == "*/") {
                in_block--
                i += 2
                if (!in_block) out = out " "
            } else if (c2 == "/*") {
                in_block++
                i += 2
            } else {
                i++
            }
            continue
        }
        if (in_str) {
            if (c == "\\") { i += 2; continue }
            if (c == "\"") {
                in_str = 0
                t = s0 ? substr(line, s0, i - s0) : ""
                out = out (t ~ /^[A-Za-z0-9_.-]+$/ ? t : "") "\""
                s0 = 0
            }
            i++
            continue
        }
        if (raw >= 0) {
            if (c == "\"" && substr(line, i + 1, raw) == raw_close) {
                i += 1 + raw
                raw = -1
                out = out "\""
            } else {
                i++
            }
            continue
        }
        if (c2 == "//") break
        if (c2 == "/*") { in_block = 1; i += 2; continue }
        if (c == "\"") { in_str = 1; out = out "\""; i++; s0 = i; continue }
        if ((c == "r" || c == "b") && (i == 1 || substr(line, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
            rest = substr(line, i)
            if (match(rest, /^b?r#*"/)) {
                m = substr(rest, 1, RLENGTH)
                i += RLENGTH
                raw = gsub(/#/, "#", m)
                raw_close = substr("################", 1, raw)
                out = out "\""
                continue
            }
        }
        if (c == "'") {
            rest = substr(line, i)
            if (match(rest, /^'([^'\\]|\\[^']+)'/)) {
                out = out "''"
                i += RLENGTH
                continue
            }
        }
        out = out c
        i++
    }
    if (in_str) out = out "\""
    return out
}

# Three-valued cfg evaluation: 1 true, 0 false, 2 unknown. The predicate is
# in cfg_src with spaces removed; cfg_pos walks it.
function cfg_eval(pred, build) {
    cfg_src = pred
    gsub(/ /, "", cfg_src)
    cfg_pos = 1
    return cfg_expr(build)
}
function cfg_expr(build,    id, v, r, x, nargs) {
    if (!match(substr(cfg_src, cfg_pos), /^[A-Za-z_][A-Za-z0-9_]*/)) return 2
    id = substr(cfg_src, cfg_pos, RLENGTH)
    cfg_pos += RLENGTH
    if (substr(cfg_src, cfg_pos, 1) == "=") {
        cfg_pos++
        if (!match(substr(cfg_src, cfg_pos), /^"[^"]*"/)) return 2
        v = substr(cfg_src, cfg_pos + 1, RLENGTH - 2)
        cfg_pos += RLENGTH
        return cfg_value(id, v, build)
    }
    if (substr(cfg_src, cfg_pos, 1) != "(") return cfg_flag(id, build)
    if (id != "all" && id != "any" && id != "not") return 2
    cfg_pos++
    r = (id == "any") ? 0 : 1
    nargs = 0
    while (cfg_pos <= length(cfg_src) && substr(cfg_src, cfg_pos, 1) != ")") {
        x = cfg_expr(build)
        nargs++
        if (id == "not") r = (x == 2) ? 2 : 1 - x
        else if (id == "all") r = (r == 0 || x == 0) ? 0 : (r == 2 || x == 2) ? 2 : 1
        else r = (r == 1 || x == 1) ? 1 : (r == 2 || x == 2) ? 2 : 0
        if (substr(cfg_src, cfg_pos, 1) == ",") cfg_pos++
        else if (substr(cfg_src, cfg_pos, 1) != ")") return 2
    }
    cfg_pos++
    return r
}
function cfg_flag(id, build) {
    if (id == "true") return 1
    if (id == "false") return 0
    if (id == "miri" || id == "test") return build == "miri"
    if (id == "kani") return build == "kani"
    if (id == "loom" || id == "doc" || id == "doctest" || id == "windows") return 0
    if (id == "unix" || id == "debug_assertions") return 1
    return 2
}
function cfg_value(id, v, build) {
    if (v == "") return 2
    if (id == "target_os") return v == "linux"
    if (id == "target_arch") return v == "x86_64"
    if (id == "target_pointer_width") return v == "64"
    if (id == "target_endian") return v == "little"
    return 2
}

# The predicate and the attribute list of `#[cfg_attr(pred, attrs)]` in a,
# split at the first top-level comma into ca_pred and ca_rest.
function split_cfg_attr(a,    s, i, n, c, d) {
    s = a
    sub(/^#!?\[cfg_attr\(/, "", s)
    sub(/\)\]$/, "", s)
    n = length(s)
    d = 0
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "(") d++
        else if (c == ")") d--
        else if (c == "," && d == 0) break
    }
    ca_pred = substr(s, 1, i - 1)
    ca_rest = "," substr(s, i + 1) ","
}

# Proof escapes in one normalized statement or attribute.
function check_escapes(s,    v) {
    if (!index(s, "assume") && !index(s, "admit") && !index(s, "extern") && !index(s, "kani") && !index(s, "stub") && !index(s, "any_where")) return
    v = s
    gsub(/kani::assume/, "", v)
    gsub(/fn (assume|admit)/, "", v)
    if (v ~ /(^|[^A-Za-z0-9_.:])(assume|admit) ?\(/ || v ~ /(builtin|vstd|prelude)::(assume|admit) ?\(/)
        escape(v ~ /(^|[^A-Za-z0-9_.])admit ?\(/ ? "verus::admit" : "verus::assume", s)
    if (s ~ /verifier(::|\()external_body[^A-Za-z0-9_]/)
        escape("verus::external_body", s)
    else if (s ~ /verifier(::|\()external[^A-Za-z0-9_]/)
        escape("verus::external", s)
    if (s ~ /(^|[^A-Za-z0-9_])assume_specification[^A-Za-z0-9_]/)
        escape("verus::assume_specification", s)
    if (s ~ /kani::assume([^A-Za-z0-9_]|$)/)
        escape("kani::assume", s)
    if (s ~ /kani::stub_verified/)
        escape("kani::stub_verified", s)
    else if (s ~ /kani::stub([^A-Za-z0-9_]|$)/)
        escape("kani::stub", s)
    if (s ~ /kani::any_where/)
        escape("kani::any_where", s)
    check_macro_escapes(s)
}

# Escapes built from a macro metavariable path (such as `$p::assume(`,
# `::$p::assume(`, `$crate::assume(`, `#[$p::stub]`, or `$($p)::+::stub`)
# inside a `macro_rules!` definition.
function check_macro_escapes(s,    m) {
    if (!index(s, "$") || (!in_macro && s !~ /(^|[^A-Za-z0-9_])macro_rules ?!/)) return
    if (!index(s, "assume") && !index(s, "admit") && !index(s, "stub") && !index(s, "any_where")) return
    m = "(\\$[A-Za-z_][A-Za-z0-9_]*|\\$\\([^)]*\\)(::)?[+*?]?)::([A-Za-z0-9_]+::)*"
    if (s ~ m "admit([^A-Za-z0-9_]|$)" && s !~ /(builtin|vstd|prelude)::admit ?\(/)
        escape("verus::admit", s)
    if (s ~ m "assume([^A-Za-z0-9_]|$)" && s !~ /kani::assume([^A-Za-z0-9_]|$)/)
        escape("kani::assume", s)
    if (s ~ m "stub_verified([^A-Za-z0-9_]|$)" && s !~ /kani::stub_verified/)
        escape("kani::stub_verified", s)
    else if (s ~ m "stub([^A-Za-z0-9_]|$)" && s !~ /kani::stub([^A-Za-z0-9_]|$)/)
        escape("kani::stub", s)
    if (s ~ m "any_where([^A-Za-z0-9_]|$)" && s !~ /kani::any_where/)
        escape("kani::any_where", s)
}

# Records the aliases a `use` or `extern crate` statement introduces for the
# proof crates and for the kani and Verus items the scan looks for. Any `use`
# of an escape item (and any `pub use` of the kani crate or `kani::*`) is also
# reported as an escape site at the `use` itself, so cross-file re-exports and
# non-call uses cannot slip through.
function record_use(s,    body, is_pub) {
    use_stmt = s
    body = s
    is_pub = sub(/^pub( ?\([^)]*\))? /, "", body)
    if (body ~ /^extern crate /) {
        sub(/^extern crate /, "", body)
        sub(/ ?;$/, "", body)
        add_use(body, is_pub)
        return
    }
    sub(/^use ?/, "", body)
    sub(/ ?;$/, "", body)
    sub(/^::/, "", body)
    expand_use("", body, is_pub)
}
# Expands one level of `prefix::{a, b as c, d::{e}}` into single paths.
function expand_use(prefix, body, is_pub,    i, n, c, d, start, open, head, inner) {
    open = index(body, "{")
    if (!open) {
        add_use(prefix body, is_pub)
        return
    }
    head = substr(body, 1, open - 1)
    inner = substr(body, open + 1)
    sub(/ ?\} ?$/, "", inner)
    n = length(inner)
    d = 0
    start = 1
    for (i = 1; i <= n + 1; i++) {
        c = (i <= n) ? substr(inner, i, 1) : ","
        if (c == "{") d++
        else if (c == "}") d--
        else if (c == "," && d == 0) {
            if (trim(substr(inner, start, i - start)) != "")
                expand_use(prefix head, trim(substr(inner, start, i - start)), is_pub)
            start = i + 1
        }
    }
}
function add_use(path, is_pub,    name, target, first, leaf, k) {
    path = trim(path)
    if (match(path, / as [A-Za-z0-9_]+$/)) {
        name = substr(path, RSTART + 4)
        target = trim(substr(path, 1, RSTART - 1))
    } else {
        target = path
        name = path
        sub(/^.*::/, "", name)
    }
    sub(/^::/, "", target)
    sub(/::self$/, "", target)
    first = target
    sub(/::.*$/, "", first)
    if (first in crate_alias) target = crate_alias[first] substr(target, length(first) + 1)
    first = target
    sub(/::.*$/, "", first)
    if (first != "kani" && first != "vstd" && first != "builtin" && first != "verus_builtin") return
    if (target == first) {
        if (is_pub && first == "kani") escape("kani::reexport", use_stmt)
        if (name != first) { crate_alias[name] = first; n_alias++ }
        return
    }
    leaf = target
    sub(/^.*::/, "", leaf)
    if (leaf == "*") {
        if (first == "kani") {
            if (is_pub) escape("kani::reexport", use_stmt)
            for (k in kani_leaf) { item_alias[k] = "kani::" k; n_alias++ }
        }
        return
    }
    if (first == "kani" && (leaf in kani_escape)) escape("kani::" leaf, use_stmt)
    else if (first != "kani" && (leaf in verus_escape)) escape("verus::" leaf, use_stmt)
    if (leaf in kani_leaf || leaf in verus_leaf) {
        item_alias[name] = target
        n_alias++
    }
}
# Rewrites aliased names in s to their full paths.
function unalias(s,    k, out, rest, pre) {
    for (k in crate_alias) s = repath(s, k, crate_alias[k])
    for (k in item_alias) {
        out = ""
        rest = s
        # Only calls and attributes: `a(` or `#[a]`, not every use of `a`.
        while (match(rest, "(^|[^A-Za-z0-9_.:])" k " ?[(\\]]")) {
            pre = (RSTART == 1 && substr(rest, 1, length(k)) == k) ? "" : substr(rest, RSTART, 1)
            out = out substr(rest, 1, RSTART - 1) pre item_alias[k]
            rest = substr(rest, RSTART + length(pre) + length(k))
        }
        s = out rest
    }
    return s
}
# Replaces `from::` with `to::` wherever `from` is a whole path segment.
function repath(s, from, to,    out, pre) {
    out = ""
    while (match(s, "(^|[^A-Za-z0-9_:])" from "::")) {
        pre = (RLENGTH > length(from) + 2) ? substr(s, RSTART, 1) : ""
        out = out substr(s, 1, RSTART - 1) pre to "::"
        s = substr(s, RSTART + RLENGTH)
    }
    return out s
}

function modpath(f,    rel) {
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
    if (!match(s, "(^|[^A-Za-z0-9_])" kw " [A-Za-z0-9_]+")) return ""
    s = substr(s, RSTART, RLENGTH)
    match(s, /[A-Za-z0-9_]+$/)
    return substr(s, RSTART, RLENGTH)
}
function cur_mod(    i, p) {
    p = file_mod
    for (i = 1; i <= nstack; i++) p = join_mod(p, stack_name[i])
    return p
}

function normalize(s) {
    gsub(/[ \t\r]+/, " ", s)
    gsub(/ ?:: ?/, "::", s)
    s = trim(s)
    if (n_alias) s = unalias(s)
    return s
}

function handle_attr(a,    inner) {
    a = normalize(a)
    gsub(/ ?\( ?/, "(", a)
    gsub(/ ?\) ?/, ")", a)
    gsub(/ ?\[ ?/, "[", a)
    gsub(/ ?\] ?/, "]", a)
    gsub(/ ?, ?/, ", ", a)
    gsub(/ ?= ?/, "=", a)
    sub(/^# ?! ?/, "#!", a)
    check_escapes(a)
    if (substr(a, 1, 3) == "#![") {
        if (depth == 0 && a ~ /^#!\[cfg\(/) {
            inner = a
            sub(/^#!\[cfg\(/, "", inner)
            sub(/\)\]$/, "", inner)
            if (cfg_eval(inner, "miri") == 0) { off_m = 1; off_m_level = -1 }
            if (cfg_eval(inner, "kani") == 0) { off_k = 1; off_k_level = -1 }
        }
        if (depth == 0 && is_lib && a ~ /^#!\[forbid\(/ && a ~ /[(, ]unsafe_code[,) ]/) emit("forbid", "")
        return
    }
    if (a ~ /^#\[kani::proof(_for_contract)?[\](]/) pend_harness = 1
    if (a ~ /^#\[(tokio::)?test[\](]/) pend_test = 1
    if (a ~ /^#\[ignore([\](=]|$)/) pend_ignore = 1
    if (a ~ /^#\[cfg\(/) {
        inner = a
        sub(/^#\[cfg\(/, "", inner)
        sub(/\)\]$/, "", inner)
        if (cfg_eval(inner, "miri") == 0) pend_nomiri = 1
        if (cfg_eval(inner, "kani") == 0) pend_nokani = 1
    } else if (a ~ /^#\[cfg_attr\(/) {
        split_cfg_attr(a)
        if (ca_rest ~ /[, ]kani::proof(_for_contract)?[,(]/ && cfg_eval(ca_pred, "kani") != 0) pend_harness = 1
        if (ca_rest ~ /[, ]ignore[,=(]/ && cfg_eval(ca_pred, "miri") != 0) pend_ignore = 1
        if (ca_rest ~ /[, ](tokio::)?test[,(]/ && cfg_eval(ca_pred, "miri") != 0) pend_test = 1
    }
}

function handle_stmt(s, term,    depth_before, name, n, i, m, rest) {
    s = normalize(s)
    if (s ~ /^(pub( ?\([^)]*\))? )?(use( |\{)|extern crate )/) {
        record_use(s)
        check_macro_escapes(s)
        reset_pending()
        return
    }
    check_escapes(s)
    if (index(s, "proof") && s ~ /(^|[^A-Za-z0-9_])proof fn /) emit("verus_proof_fn", "")
    if (index(s, "loom::model")) {
        n = gsub(/loom::model\(|loom::model::Builder::new\(/, "&", s)
        for (i = 0; i < n; i++) emit("loom_test", "")
    }

    depth_before = depth
    if (term != "}") {
        if (in_macro == 0 && s ~ /^(#\[macro_export\] )?macro_rules ?! ?[A-Za-z0-9_]+ ?\{$/ && term == "{") {
            macro_name = s
            sub(/^.*macro_rules ?! ?/, "", macro_name)
            sub(/ ?\{$/, "", macro_name)
            in_macro = 1
            macro_level = depth_before
        } else if (in_macro == 0 && n_macros && index(s, "!")) {
            rest = s
            while (match(rest, /[A-Za-z0-9_]+! ?[({[]/)) {
                m = substr(rest, RSTART, RLENGTH)
                rest = substr(rest, RSTART + RLENGTH)
                sub(/! ?.$/, "", m)
                if (m in macro_names)
                    emit("macro_call", ",\"macro\":" jstr(m) ",\"path\":" jstr(cur_mod()) ",\"integration\":" (integration ? "true" : "false") ",\"miri\":" ((off_m || pend_nomiri) ? "false" : "true"))
            }
        }
        if (pend_nomiri) {
            if (s ~ /^(pub(\([^)]*\))? )?mod [A-Za-z0-9_]+ ?;$/)
                emit("nomiri_mod", ",\"mod\":" jstr(join_mod(cur_mod(), ident_after(s, "mod"))))
            else if (!off_m && term == "{") { off_m = 1; off_m_level = depth_before }
        }
        if (pend_nokani) {
            if (s ~ /^(pub(\([^)]*\))? )?mod [A-Za-z0-9_]+ ?;$/)
                emit("nokani_mod", ",\"mod\":" jstr(join_mod(cur_mod(), ident_after(s, "mod"))))
            else if (!off_k && term == "{") { off_k = 1; off_k_level = depth_before }
        }
        if (term == "{" && s ~ /^(pub(\([^)]*\))? )?mod [A-Za-z0-9_]+ ?\{$/) {
            nstack++
            stack_name[nstack] = ident_after(s, "mod")
            stack_level[nstack] = depth_before
        }
        if (pend_test && (name = ident_after(s, "fn")) != "") {
            if (in_macro)
                emit("macro_test", ",\"macro\":" jstr(macro_name) ",\"fn\":" jstr(name) ",\"miri\":" (pend_ignore ? "false" : "true"))
            else
                emit("test", ",\"path\":" jstr(join_mod(cur_mod(), name)) ",\"integration\":" (integration ? "true" : "false") ",\"miri\":" ((off_m || pend_ignore) ? "false" : "true"))
        }
        if (pend_harness && !off_k && !pend_nokani)
            emit("kani_harness", ",\"path\":" jstr(cur_mod()))
    }
    reset_pending()

    if (term == "{") depth++
    else if (term == "}") {
        depth--
        if (off_m && depth <= off_m_level) off_m = 0
        if (off_k && depth <= off_k_level) off_k = 0
        if (in_macro && depth <= macro_level) in_macro = 0
        while (nstack > 0 && depth <= stack_level[nstack]) nstack--
    }
}
function reset_pending() {
    pend_nomiri = 0; pend_nokani = 0; pend_test = 0; pend_ignore = 0; pend_harness = 0
}

# Cuts complete statements and attributes off the front of buf.
function drain(    t, i, n, c, d, cut, term) {
    while (1) {
        sub(/^[ \t\r]+/, "", buf)
        if (buf == "") return
        if (buf ~ /^# ?(! ?)?\[/) {
            n = length(buf)
            d = 0
            cut = 0
            for (i = 1; i <= n; i++) {
                c = substr(buf, i, 1)
                if (c == "[") d++
                else if (c == "]" && --d == 0) { cut = i; break }
            }
            if (!cut) return
            handle_attr(substr(buf, 1, cut))
        } else if (buf ~ /^(pub([ \t]*\([^)]*\))?[ \t]+)?(use([ \t]+|\{)|extern[ \t]+crate[ \t])/) {
            cut = index(buf, ";")
            if (!cut) return
            handle_stmt(substr(buf, 1, cut), ";")
        } else {
            # A terminator inside an open ( or [ belongs to an argument,
            # as in `assume(matches!(s, Sem { .. }))`, so look past it.
            cut = 0
            t = buf
            while (1) {
                if (!match(t, /[;{}]/)) return
                cut += RSTART
                t = substr(t, RSTART + 1)
                d = substr(buf, 1, cut)
                if (gsub(/[([]/, "", d) <= gsub(/[)\]]/, "", d)) break
            }
            term = substr(buf, cut, 1)
            handle_stmt(substr(buf, 1, cut), term)
        }
        buf = substr(buf, cut + 1)
        stmt_line = FNR
    }
}

function end_file() {
    if (prev_file != "") printf "{\"t\":\"loc\",\"file\":%s,\"line\":0,\"lines\":%d}\n", jstr(prev_file), prev_fnr
}

BEGIN {
    while ((getline m < macros) > 0) if (m != "") { macro_names[m] = 1; n_macros++ }
    split("assume stub stub_verified any_where", tmp, " ")
    for (i in tmp) kani_escape[tmp[i]] = 1
    split("assume admit assume_specification", tmp, " ")
    for (i in tmp) verus_escape[tmp[i]] = 1
    split("assume stub stub_verified any_where proof proof_for_contract", tmp, " ")
    for (i in tmp) kani_leaf[tmp[i]] = 1
    split("assume admit assume_specification", tmp, " ")
    for (i in tmp) verus_leaf[tmp[i]] = 1
    raw = -1
}
FNR == 1 {
    end_file()
    depth = 0; nstack = 0; off_m = 0; off_k = 0; in_macro = 0
    in_block = 0; in_str = 0; raw = -1; in_fence = 0
    buf = ""; stmt_line = 1
    reset_pending()
    split("", crate_alias); split("", item_alias); n_alias = 0
    file_mod = modpath(FILENAME)
    is_lib = (FILENAME ~ /(^|\/)src\/lib\.rs$/)
}
{
    prev_file = FILENAME
    prev_fnr = FNR

    # Doc-test fences in `///` and `//!` comments.
    if (!in_block && !in_str && raw < 0 && $0 ~ /^[ \t]*\/\/[\/!] ?```/) {
        if (in_fence) {
            in_fence = 0
        } else {
            in_fence = 1
            info = $0
            sub(/^[ \t]*\/\/[\/!] ?```+/, "", info)
            info = trim(info)
            gsub(/[ \t]/, "", info)
            runs = 1
            n = split(info, tags, ",")
            for (i = 1; i <= n; i++)
                if (tags[i] != "" && tags[i] != "rust" && tags[i] != "should_panic" && tags[i] !~ /^edition[0-9]+$/) runs = 0
            if (runs) {
                saved = stmt_line
                stmt_line = FNR
                emit("doctest", ",\"path\":" jstr(cur_mod()) ",\"miri\":" (off_m ? "false" : "true"))
                stmt_line = saved
            }
        }
    }

    line = clean($0)
    if (buf ~ /^[ \t\r]*$/) stmt_line = FNR
    buf = buf " " line
    if (line ~ /[;{}\]]/) drain()
}
END { end_file() }
