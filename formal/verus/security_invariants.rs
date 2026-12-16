use vstd::prelude::*;

verus! {

pub spec const CANONICAL_USER_END: nat = 0x8000_0000_0000;
pub spec const USER_VA_MAX: nat = 0x7FFF_FFFF_F000;

pub open spec fn spec_validate_user_slice(addr: nat, len: nat) -> bool {
    addr > 0 && addr < USER_VA_MAX && addr + len <= USER_VA_MAX
}

pub proof fn lemma_validate_user_slice_rejects_kernel_and_overflow(addr: nat, len: nat)
    requires
        spec_validate_user_slice(addr, len),
    ensures
        addr > 0,
        addr + len <= USER_VA_MAX,
        addr + len < CANONICAL_USER_END,
{
    assert(USER_VA_MAX < CANONICAL_USER_END);
}

pub struct SpecCred {
    pub uid: nat,
    pub euid: nat,
    pub suid: nat,
    pub gid: nat,
    pub egid: nat,
    pub sgid: nat,
    pub cap_sys_ptrace: bool,
    pub partition_id: nat,
}

pub open spec fn spec_can_ptrace(
    caller: SpecCred,
    target: SpecCred,
    target_dumpable: nat,
) -> bool {
    caller.cap_sys_ptrace
        || (caller.partition_id == target.partition_id
            && target_dumpable == 1
            && caller.uid == target.uid
            && caller.uid == target.euid
            && caller.uid == target.suid
            && caller.gid == target.gid
            && caller.gid == target.egid
            && caller.gid == target.sgid)
}

pub proof fn lemma_ptrace_denies_non_dumpable_without_cap(
    caller: SpecCred,
    target: SpecCred,
    target_dumpable: nat,
)
    requires
        !caller.cap_sys_ptrace,
        target_dumpable != 1,
    ensures
        !spec_can_ptrace(caller, target, target_dumpable),
{
}

pub proof fn lemma_ptrace_denies_cross_partition_without_cap(
    caller: SpecCred,
    target: SpecCred,
    target_dumpable: nat,
)
    requires
        !caller.cap_sys_ptrace,
        caller.partition_id != target.partition_id,
    ensures
        !spec_can_ptrace(caller, target, target_dumpable),
{
}

pub open spec fn spec_scrub_kptr(addr: nat, level: nat, has_cap_syslog: bool) -> nat {
    if level == 0 {
        addr
    } else if level == 1 {
        if has_cap_syslog { addr } else { 0 }
    } else {
        0
    }
}

pub proof fn lemma_scrub_kptr_never_leaks_to_unprivileged(
    addr: nat,
    level: nat,
    has_cap_syslog: bool,
)
    requires
        level >= 1,
        !has_cap_syslog || level >= 2,
    ensures
        spec_scrub_kptr(addr, level, has_cap_syslog) == 0,
{
}

} // verus!
