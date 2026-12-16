//! Models the VFS decisions, not the async kernel call graph. The noexec rule is
//! a contract for file-backed mmap/mprotect, not a proof of mount flag plumbing.
use vstd::prelude::*;

verus! {

// Each step represents a symlink actually followed by resolve_path_internal.
// A final nofollow component isn't a step. Redirects never reset the budget.
pub open spec fn walk(used: nat, links: nat) -> Option<nat>
    decreases links,
{
    if links == 0 { Some(used) }
    else if used + 1 > 40 { None }
    else { walk(used + 1, (links - 1) as nat) }
}

pub proof fn eloop_exactly_after_budget(used: nat, links: nat)
    requires used <= 40,
    ensures
        walk(used, links) == if used + links <= 40 { Some(used + links) } else { None },
        walk(used, links) matches Some(n) ==> n <= 40,
    decreases links,
{
    if links > 0 && used < 40 {
        eloop_exactly_after_budget(used + 1, (links - 1) as nat);
    }
}

// Mirrors clear_suid_sgid_if_needed and strip_suid_sgid_bits on successful
// attribute I/O. A non-group-executable SGID bit is not stripped.
pub open spec fn should_remove_suid(mode: u16, regular: bool, cap_fsetid: bool) -> u16 {
    if !regular || cap_fsetid { mode }
    else if mode & 0x0008u16 != 0 { mode & !0x0c00u16 }
    else { mode & !0x0800u16 }
}

pub proof fn strip_only_privilege_bits(mode: u16, regular: bool, cap_fsetid: bool)
    ensures ({
        let out = should_remove_suid(mode, regular, cap_fsetid);
        &&& (!regular || cap_fsetid) ==> out == mode
        &&& (regular && !cap_fsetid) ==> out & 0x0800u16 == 0
        &&& (out & 0x0400u16 != 0) <==> (mode & 0x0400u16 != 0
            && (!regular || cap_fsetid || mode & 0x0008u16 == 0))
        &&& out & 0xf3ffu16 == mode & 0xf3ffu16
        &&& out & !mode == 0
        &&& should_remove_suid(out, regular, cap_fsetid) == out
    }),
{
    let out = should_remove_suid(mode, regular, cap_fsetid);
    assert(out & 0x0008u16 == mode & 0x0008u16
        && out & 0xf3ffu16 == mode & 0xf3ffu16 && out & !mode == 0
        && ((out & 0x0400u16 != 0) == (mode & 0x0400u16 != 0
            && (!regular || cap_fsetid || mode & 8u16 == 0)))
        && ((regular && !cap_fsetid) ==> out & 0x0800u16 == 0)
        && ((regular && !cap_fsetid && mode & 8u16 != 0) ==> out & !0x0c00u16 == out)
        && ((regular && !cap_fsetid && mode & 8u16 == 0) ==> out & !0x0800u16 == out))
        by(bit_vector)
        requires out == if !regular || cap_fsetid { mode }
            else if mode & 8u16 != 0 { mode & !0x0c00u16 } else { mode & !0x0800u16 };
}

// MS_NOEXEC is independent of the inode's DAC checks. Denial must leave
// an existing non-executable mapping unchanged on a protection upgrade.
pub open spec fn protect(mount: u64, old: u64, requested: u64) -> u64 {
    if mount & 8u64 != 0 && requested & 4u64 != 0 { old } else { requested }
}

pub proof fn noexec_survives_upgrade(mount: u64, old: u64, requested: u64)
    requires old & 4u64 == 0,
    ensures
        mount & 8u64 != 0 ==> protect(mount, old, requested) & 4u64 == 0,
        mount & 8u64 == 0 || requested & 4u64 == 0 ==> protect(mount, old, requested) == requested,
        protect(8, 0, 5) == 0,
        protect(0, 0, 5) == 5,
{
    assert(8u64 & 8u64 != 0 && 5u64 & 4u64 != 0 && 0u64 & 8u64 == 0) by(bit_vector);
}

// The device guard is expressed without computing the potentially wrapping
// end. Prove equivalence to a mathematical half-open extent and containment
// of each translated offset, including the final byte of the filesystem.
pub open spec fn fits(start: u64, len: u64, limit: u64) -> bool {
    start <= limit && len <= limit - start
}

pub proof fn extent_bounds(start: u64, len: u64, limit: u64, delta: u64)
    ensures
        fits(start, len, limit) <==> start as int + len as int <= limit as int,
        fits(start, len, limit) ==> start as int + len as int <= u64::MAX as int,
        fits(start, len, limit) && delta < len ==>
            start as int <= start as int + (delta as int) < limit as int,
        fits(start, len, limit) && delta <= len ==>
            fits((start + delta) as u64, (len - delta) as u64, limit),
{
}

// ext4 ee_len == 0x8000 is a full initialized extent, not a zero-length
// unwritten one. The two address spaces have different upper bounds.
pub open spec fn decoded_len(raw: u16) -> int {
    if raw > 32768 { raw as int - 32768 } else { raw as int }
}

pub proof fn extent_translation(logical: u32, physical: u64, raw: u16, blocks: u64, query: u32)
    requires
        raw != 0,
        logical as int + decoded_len(raw) <= 0x1_0000_0000,
        fits(physical, decoded_len(raw) as u64, blocks),
        logical <= query < logical as int + decoded_len(raw),
    ensures
        1 <= decoded_len(raw) <= 32768,
        physical as int <= physical as int + (query - logical) < blocks as int,
        physical as int + (query - logical) <= u64::MAX as int,
        logical as int + decoded_len(raw) - 1 <= u32::MAX as int,
{
    extent_bounds(physical, decoded_len(raw) as u64, blocks, (query - logical) as u64);
}

}
