use vstd::prelude::*;

verus! {

/// Maximum xattr name length matching `MAX_XATTR_NAME_LEN`.
pub spec const SPEC_MAX_XATTR_NAME_LEN: nat = 255;
/// Maximum xattr value length matching `MAX_XATTR_VALUE_LEN`.
pub spec const SPEC_MAX_XATTR_VALUE_LEN: nat = 1024;
/// Maximum HID report descriptor / input report length matching `MAX_HID_REPORT_LEN`.
pub spec const SPEC_MAX_HID_REPORT_LEN: nat = 4096;

/// Boot-time BPF hook profile mirroring `BpfHookProfile`.
pub enum SpecHookProfile {
    Full,
    MinimalTrace,
    Off,
}

/// Tracing hook kind mirroring `TraceHookKind`.
pub enum SpecTraceHookKind {
    Kprobe,
    Uprobe,
    FmodRet,
    Fentry,
    Fexit,
    Sdt,
    Usdt,
    Syscall,
    Tracepoint,
    Pmu,
}

pub open spec fn spec_is_bounded_typed_trace(kind: SpecTraceHookKind) -> bool {
    match kind {
        SpecTraceHookKind::Sdt
        | SpecTraceHookKind::Usdt
        | SpecTraceHookKind::Syscall
        | SpecTraceHookKind::Tracepoint
        | SpecTraceHookKind::Pmu => true,
        _ => false,
    }
}

pub open spec fn spec_is_dynamic_or_mutating(kind: SpecTraceHookKind) -> bool {
    match kind {
        SpecTraceHookKind::Kprobe
        | SpecTraceHookKind::Uprobe
        | SpecTraceHookKind::FmodRet
        | SpecTraceHookKind::Fentry
        | SpecTraceHookKind::Fexit => true,
        _ => false,
    }
}

pub open spec fn spec_hook_allowed(profile: SpecHookProfile, kind: SpecTraceHookKind) -> bool {
    match profile {
        SpecHookProfile::Full => true,
        SpecHookProfile::MinimalTrace => spec_is_bounded_typed_trace(kind),
        SpecHookProfile::Off => false,
    }
}

/// Prove `MinimalTrace` strictly partitions bounded typed hooks from dynamic/mutating hooks
/// and `Off` unconditionally blocks every hook kind.
pub proof fn lemma_minimal_trace_isolation(kind: SpecTraceHookKind)
    ensures
        spec_is_bounded_typed_trace(kind) != spec_is_dynamic_or_mutating(kind),
        !spec_hook_allowed(SpecHookProfile::Off, kind),
        spec_is_dynamic_or_mutating(kind) ==> !spec_hook_allowed(SpecHookProfile::MinimalTrace, kind),
        spec_is_bounded_typed_trace(kind) ==> spec_hook_allowed(SpecHookProfile::MinimalTrace, kind),
        spec_hook_allowed(SpecHookProfile::Full, kind),
{
}

/// Execution context for `bpf_sock_read_xattr()`.
pub struct SpecSockXattrCtx {
    pub in_rcu_read_lock: bool,
    pub in_sleepable_ctx: bool,
    pub require_spinlock_safe: bool,
}

pub open spec fn spec_sock_xattr_ctx_ok(ctx: SpecSockXattrCtx) -> bool {
    ctx.in_rcu_read_lock && !(ctx.require_spinlock_safe && ctx.in_sleepable_ctx)
}

pub open spec fn spec_has_user_prefix(key: Seq<u8>) -> bool {
    &&& key.len() > 5
    &&& key[0] == 117u8 // 'u'
    &&& key[1] == 115u8 // 's'
    &&& key[2] == 101u8 // 'e'
    &&& key[3] == 114u8 // 'r'
    &&& key[4] == 46u8  // '.'
}

pub open spec fn spec_valid_user_xattr_key(key: Seq<u8>) -> bool {
    &&& key.len() <= SPEC_MAX_XATTR_NAME_LEN
    &&& spec_has_user_prefix(key)
    &&& forall|i: int| 5 <= i && i < key.len() ==> key[i] != 0u8
}

pub open spec fn spec_sock_read_xattr_ok(
    ctx: SpecSockXattrCtx,
    key: Seq<u8>,
    val_len: nat,
    out_len: nat,
) -> bool {
    &&& spec_sock_xattr_ctx_ok(ctx)
    &&& spec_valid_user_xattr_key(key)
    &&& val_len <= SPEC_MAX_XATTR_VALUE_LEN
    &&& val_len <= out_len
}

/// Prove `bpf_sock_read_xattr()` fails closed if RCU lock is absent, sleeping is forbidden,
/// the key leaves `user.*`, or the output buffer is too small.
pub proof fn lemma_sock_read_xattr_gating(
    ctx: SpecSockXattrCtx,
    key: Seq<u8>,
    val_len: nat,
    out_len: nat,
)
    ensures
        !ctx.in_rcu_read_lock ==> !spec_sock_read_xattr_ok(ctx, key, val_len, out_len),
        (ctx.require_spinlock_safe && ctx.in_sleepable_ctx)
            ==> !spec_sock_read_xattr_ok(ctx, key, val_len, out_len),
        !spec_has_user_prefix(key) ==> !spec_sock_read_xattr_ok(ctx, key, val_len, out_len),
        val_len > out_len ==> !spec_sock_read_xattr_ok(ctx, key, val_len, out_len),
        spec_sock_read_xattr_ok(ctx, key, val_len, out_len)
            ==> (key.len() > 5 && key[0] == 117u8 && key[4] == 46u8 && val_len <= out_len),
{
}

/// Prove non-`user.*` prefixes (e.g. `security.*`, `trusted.*`, `system.*`) are rejected.
pub proof fn lemma_non_user_namespace_rejected(key: Seq<u8>)
    requires
        key.len() > 0 ==> key[0] != 117u8,
    ensures
        !spec_valid_user_xattr_key(key),
{
}

/// `AF_XDP` UMEM region and descriptor bounds specification.
pub struct SpecUmemRegion {
    pub base: nat,
    pub size: nat,
    pub frame_size: nat,
    pub min_headroom: nat,
}

pub struct SpecXdpDesc {
    pub addr: nat,
    pub len: nat,
    pub headroom: nat,
}

pub open spec fn spec_xdp_desc_valid(r: SpecUmemRegion, d: SpecXdpDesc) -> bool {
    &&& r.size > 0
    &&& r.frame_size > 0
    &&& d.headroom >= r.min_headroom
    &&& d.headroom + d.len <= r.frame_size
    &&& d.addr >= r.base
    &&& d.addr + d.headroom + d.len <= r.base + r.size
}

/// Prove every accepted `AF_XDP` descriptor yields an in-bounds packet span inside both
/// its frame and the UMEM region.
pub proof fn lemma_xdp_desc_in_bounds(r: SpecUmemRegion, d: SpecXdpDesc)
    requires
        spec_xdp_desc_valid(r, d),
    ensures
        ({
            let start = d.addr + d.headroom;
            let end = start + d.len;
            &&& r.base <= start
            &&& start <= end
            &&& end <= r.base + r.size
            &&& d.headroom + d.len <= r.frame_size
            &&& d.headroom >= r.min_headroom
        }),
{
}

/// Bounded `sch_bpf` EDT queue model.
pub struct SpecSchQueue {
    pub capacity: nat,
    pub len: nat,
    pub epoch: nat,
}

pub open spec fn spec_sch_wf(q: SpecSchQueue) -> bool {
    q.capacity > 0 && q.len <= q.capacity
}

pub open spec fn spec_sch_enqueue(
    q: SpecSchQueue,
    token_id: nat,
    token_len: nat,
    token_epoch: nat,
) -> (SpecSchQueue, bool) {
    if token_id != 0 && token_len != 0 && token_epoch == q.epoch && q.len < q.capacity {
        (SpecSchQueue { len: q.len + 1, ..q }, true)
    } else {
        (q, false)
    }
}

/// Prove `sch_bpf` enqueue preserves capacity bounds and rejects untrusted/stale tokens.
pub proof fn lemma_sch_bpf_bounded_and_token_gated(
    q: SpecSchQueue,
    token_id: nat,
    token_len: nat,
    token_epoch: nat,
)
    requires
        spec_sch_wf(q),
    ensures
        ({
            let (next, ok) = spec_sch_enqueue(q, token_id, token_len, token_epoch);
            &&& spec_sch_wf(next)
            &&& (token_id == 0 || token_len == 0 || token_epoch != q.epoch ==> !ok && next == q)
            &&& (q.len == q.capacity ==> !ok && next == q)
            &&& (ok ==> next.len == q.len + 1)
        }),
{
}

/// `hid-bpf` patch bounds specification.
pub open spec fn spec_hid_fixup_valid(buf_len: nat, offset: nat, patch_len: nat) -> bool {
    &&& buf_len <= SPEC_MAX_HID_REPORT_LEN
    &&& patch_len <= SPEC_MAX_HID_REPORT_LEN
    &&& offset + patch_len <= buf_len
}

/// Prove every validated `hid-bpf` patch lies strictly within `[0, buf_len)` and
/// `buf_len <= SPEC_MAX_HID_REPORT_LEN`.
pub proof fn lemma_hid_bpf_fixup_in_bounds(buf_len: nat, offset: nat, patch_len: nat)
    requires
        spec_hid_fixup_valid(buf_len, offset, patch_len),
    ensures
        buf_len <= SPEC_MAX_HID_REPORT_LEN,
        offset <= offset + patch_len,
        offset + patch_len <= buf_len,
{
}

/// Prove an atomic `hid-bpf` batch leaves the buffer untouched whenever any rule is invalid.
pub open spec fn spec_hid_batch_valid(
    buf_len: nat,
    offsets: Seq<nat>,
    patch_lens: Seq<nat>,
) -> bool {
    &&& buf_len <= SPEC_MAX_HID_REPORT_LEN
    &&& offsets.len() == patch_lens.len()
    &&& forall|i: int|
        0 <= i && i < offsets.len() ==> spec_hid_fixup_valid(buf_len, offsets[i], patch_lens[i])
}

pub proof fn lemma_hid_batch_rejects_any_oob_rule(
    buf_len: nat,
    offsets: Seq<nat>,
    patch_lens: Seq<nat>,
    bad_idx: int,
)
    requires
        offsets.len() == patch_lens.len(),
        0 <= bad_idx,
        bad_idx < offsets.len(),
        offsets[bad_idx] + patch_lens[bad_idx] > buf_len,
    ensures
        !spec_hid_batch_valid(buf_len, offsets, patch_lens),
{
}

} // verus!
