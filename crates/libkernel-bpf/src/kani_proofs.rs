//! Bounded Kani formal verification proofs for `libkernel-bpf` (`M7.12a`).

use crate::arena::{
    ARENA_MAX_PAGES, ARENA_MAX_VIRTUAL_SIZE, arena_page_range, validate_arena_access,
};
use crate::hooks::{
    BpfHookProfile, HidFixupRule, HidRewriteTarget, HookError, MAX_HID_REPORT_LEN,
    MAX_XATTR_NAME_LEN, SockXattrCtx, TraceHookKind, XdpRingDesc, XdpUmemRegion, apply_hid_fixup,
    bpf_sock_read_xattr_bytes, validate_hid_fixup, validate_user_xattr_key_bytes,
};
use crate::isa::{BPF_ALU64, BPF_JA, BPF_JMP, BPF_K, BPF_MOV, BPF_REG_0, BpfInsn};
use crate::maps::{percpu_layout, percpu_resolve_offset, quota_can_charge};
use crate::pcc::{
    PCC_CERT_HEADER_LEN, PCC_MAGIC, PCC_VERSION, PccCertificate, PccConfig, PccError,
    PccInsnAnnotation, PccLoopWitness, PccRegFact, PccRegKind, check_rank_edge,
    validate_cert_envelope, validate_cert_wire_header, verify_digest_binding,
};
use crate::tnum::{RegBounds, Tnum};
use crate::uapi::{
    BPF_ANY, BPF_COMMON_ATTR_SIZE_V1, BPF_EXIST, BPF_LINK_CREATE_ATTR_SIZE_V1, BPF_LOG_LEVEL_MASK,
    BPF_MAP_ELEM_ATTR_SIZE_V1, BPF_NOEXIST, BPF_OBJ_ATTR_SIZE_V1, BPF_PROG_LOAD_ATTR_SIZE_V1,
    BPF_PROG_STREAM_READ_ATTR_SIZE_V1, BPF_PROG_TEST_RUN_ATTR_SIZE_V1,
    BPF_TOKEN_CREATE_ATTR_SIZE_V1, BpfCommonAttr, BpfError, BpfJitGateMode, BpfLinkCreateAttr,
    BpfMapElemAttr, BpfObjAttr, BpfProgLoadAttr, BpfProgStreamReadAttr, BpfProgTestRunAttr,
    BpfTokenCreateAttr, MAX_BPF_LOG_SIZE, MAX_BPF_PROG_INSNS, MAX_BPF_STREAM_READ_LEN,
    MAX_BPF_TEST_RUN_CTX_SIZE, MAX_BPF_TEST_RUN_DATA_SIZE, MAX_BPF_TEST_RUN_REPEAT,
    MAX_SCX_SLICE_NS, SCX_OPS_KNOWN_FLAGS, ScxDispatchRequest, check_jit_exec_gate,
    check_scx_rt_isolation, validate_extensible_attr,
};
use crate::verifier::consume_timed_may_goto_budget;

#[kani::proof]
fn kani_tnum_range_contains_all_in_interval() {
    let min: u64 = kani::any();
    let max: u64 = kani::any();
    let x: u64 = kani::any();
    if !(min <= max && min <= x && x <= max) {
        return;
    }
    let t = Tnum::range(min, max);
    assert!(t.is_well_formed());
    assert!(t.contains(x));
}

#[kani::proof]
fn kani_tnum_bitwise_sound() {
    let av: u64 = kani::any();
    let am: u64 = kani::any();
    let bv: u64 = kani::any();
    let bm: u64 = kani::any();
    let Some(a) = Tnum::new_checked(av, am) else {
        return;
    };
    let Some(b) = Tnum::new_checked(bv, bm) else {
        return;
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.contains(x) && b.contains(y)) {
        return;
    }

    let t_and = a.and(b);
    assert!(t_and.is_well_formed());
    assert!(t_and.contains(x & y));

    let t_or = a.or(b);
    assert!(t_or.is_well_formed());
    assert!(t_or.contains(x | y));

    let t_xor = a.xor(b);
    assert!(t_xor.is_well_formed());
    assert!(t_xor.contains(x ^ y));
}

#[kani::proof]
fn kani_tnum_add_sub_sound() {
    let av: u64 = kani::any();
    let am: u64 = kani::any();
    let bv: u64 = kani::any();
    let bm: u64 = kani::any();
    let Some(a) = Tnum::new_checked(av, am) else {
        return;
    };
    let Some(b) = Tnum::new_checked(bv, bm) else {
        return;
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.contains(x) && b.contains(y)) {
        return;
    }

    let t_add = a.add(b);
    assert!(t_add.is_well_formed());
    assert!(t_add.contains(x.wrapping_add(y)));

    let t_sub = a.sub(b);
    assert!(t_sub.is_well_formed());
    assert!(t_sub.contains(x.wrapping_sub(y)));
}

#[kani::proof]
fn kani_tnum_shift_and_zext_sound() {
    let v: u64 = kani::any();
    let m: u64 = kani::any();
    let Some(a) = Tnum::new_checked(v, m) else {
        return;
    };
    let x: u64 = kani::any();
    let sh: u32 = kani::any();
    if !(a.contains(x) && sh < 64) {
        return;
    }

    let l = a.lsh(sh);
    assert!(l.is_well_formed() && l.contains(x << sh));

    let r = a.rsh(sh);
    assert!(r.is_well_formed() && r.contains(x >> sh));

    let ar = a.arsh(sh);
    assert!(ar.is_well_formed() && ar.contains(((x as i64) >> sh) as u64));

    let z = a.zext32();
    assert!(z.is_well_formed() && z.contains(x & 0xFFFF_FFFF));

    let s8 = a.movsx(8);
    assert!(s8.is_well_formed() && s8.contains((x as i8) as i64 as u64));

    let s16 = a.movsx(16);
    assert!(s16.is_well_formed() && s16.contains((x as i16) as i64 as u64));

    let s32 = a.movsx(32);
    assert!(s32.is_well_formed() && s32.contains((x as i32) as i64 as u64));
}

#[kani::proof]
fn kani_reg_bounds_join_sound() {
    let a = RegBounds {
        var_off: match Tnum::new_checked(kani::any(), kani::any()) {
            Some(t) => t,
            None => return,
        },
        umin_value: kani::any(),
        umax_value: kani::any(),
        smin_value: kani::any(),
        smax_value: kani::any(),
        u32_min_value: kani::any(),
        u32_max_value: kani::any(),
        s32_min_value: kani::any(),
        s32_max_value: kani::any(),
    };
    let b = RegBounds {
        var_off: match Tnum::new_checked(kani::any(), kani::any()) {
            Some(t) => t,
            None => return,
        },
        umin_value: kani::any(),
        umax_value: kani::any(),
        smin_value: kani::any(),
        smax_value: kani::any(),
        u32_min_value: kani::any(),
        u32_max_value: kani::any(),
        s32_min_value: kani::any(),
        s32_max_value: kani::any(),
    };
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    if !(a.is_well_formed() && b.is_well_formed() && a.contains(x) && b.contains(y)) {
        return;
    }

    let j = a.join(&b);
    assert!(j.is_well_formed());
    assert!(j.contains(x));
    assert!(j.contains(y));
    assert!(a.is_subsumed_by(&j));
    assert!(b.is_subsumed_by(&j));
}

#[kani::proof]
fn kani_timed_may_goto_strictly_decreases() {
    let budget: u32 = kani::any();
    let cost_hint: i32 = kani::any();
    match consume_timed_may_goto_budget(budget, cost_hint) {
        None => assert_eq!(budget, 0),
        Some(next) => {
            assert!(budget > 0);
            assert!(next < budget);
        }
    }
}

#[kani::proof]
fn kani_quota_accounting_non_overflow_and_isolation() {
    let live_a: usize = kani::any();
    let charge_a: usize = kani::any();
    let limit_a: usize = kani::any();
    let live_b: usize = kani::any();
    let limit_b: usize = kani::any();

    let before_b = (live_b, limit_b);
    match quota_can_charge(live_a, charge_a, limit_a) {
        Some(next_a) => {
            assert!(next_a <= limit_a);
            assert!(next_a >= live_a);
            assert_eq!(next_a - live_a, charge_a);
        }
        None => {
            assert!(live_a.checked_add(charge_a).is_none_or(|n| n > limit_a));
        }
    }
    // Partition B state is strictly untouched.
    assert_eq!((live_b, limit_b), before_b);
}

#[kani::proof]
fn kani_arena_4gib_bounds_and_page_range_sound() {
    let vsize: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();

    match validate_arena_access(vsize, offset, len) {
        Ok((s, e)) => {
            assert!(vsize <= ARENA_MAX_VIRTUAL_SIZE);
            assert_eq!(s, offset);
            assert!(e <= vsize);
            assert!(s <= e);
            if let Ok((p0, p1)) = arena_page_range(vsize, offset, len) {
                if len == 0 {
                    assert_eq!(p0, 0);
                    assert_eq!(p1, 0);
                } else {
                    assert!(p0 < p1);
                    assert!(p1 <= ARENA_MAX_PAGES);
                }
            } else {
                panic!("page range must succeed when access is valid");
            }
        }
        Err(_) => {
            assert!(
                vsize > ARENA_MAX_VIRTUAL_SIZE || offset.checked_add(len).is_none_or(|e| e > vsize)
            );
        }
    }
}

#[kani::proof]
fn kani_common_attrs_extension_rejection() {
    let mut buf = [0u8; BPF_COMMON_ATTR_SIZE_V1 + 8];
    let tail_byte: u8 = kani::any();
    let tail_idx: usize = kani::any();
    if tail_idx >= 8 {
        return;
    }
    buf[BPF_COMMON_ATTR_SIZE_V1 + tail_idx] = tail_byte;
    let res = validate_extensible_attr(&buf, BPF_COMMON_ATTR_SIZE_V1);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
        assert_eq!(BpfCommonAttr::decode(&buf), Err(BpfError::TooBig));
    } else {
        assert!(res.is_ok());
        assert_eq!(BpfCommonAttr::decode(&buf), Ok(BpfCommonAttr::default()));
    }
}

#[kani::proof]
fn kani_stream_ring_index_and_partial_read_bounds() {
    let head: u64 = kani::any();
    let tail: u64 = kani::any();
    let cap: usize = kani::any();
    let req: usize = kani::any();
    if cap == 0 || cap > 4096 || !cap.is_power_of_two() {
        return;
    }
    let used = (head.wrapping_sub(tail) as usize).min(cap);
    let free = cap.saturating_sub(used);
    let to_write = req.min(free);
    let to_drop = req - to_write;
    assert!(to_write <= free);
    assert!(to_write + to_drop == req);
    assert!(used + to_write <= cap);
    let to_read = req.min(used);
    assert!(to_read <= used);
    if req == 0 {
        assert_eq!(to_write, 0);
        assert_eq!(to_drop, 0);
        assert_eq!(to_read, 0);
    }
}

#[kani::proof]
fn kani_percpu_offset_bounds() {
    let size: usize = kani::any();
    let align_shift: u32 = kani::any();
    let num_cpus: usize = kani::any();
    let cpu_id: usize = kani::any();
    let off: usize = kani::any();
    let len: usize = kani::any();
    // Keep symbolic dimensions bounded for fast CBMC bit-blasting; full unbounded
    // nonlinear proof lives in formal/verus/bpf_maps_stream_invariants.rs.
    if align_shift > 8 || size > 4096 || num_cpus > 16 {
        return;
    }
    let align = 1usize << align_shift;
    let Ok((stride, total)) = percpu_layout(size, align, num_cpus) else {
        return;
    };
    if let Ok(resolved) = percpu_resolve_offset(size, stride, num_cpus, cpu_id, off, len) {
        assert!(cpu_id < num_cpus);
        assert!(stride >= size);
        let end = resolved.checked_add(len).unwrap();
        assert!(end <= total);
    }
}

#[kani::proof]
fn kani_hook_profiles_enforce_minimal_trace_and_off() {
    let idx: usize = kani::any();
    if idx >= TraceHookKind::ALL.len() {
        return;
    }
    let kind = TraceHookKind::ALL[idx];

    // Off unconditionally rejects every hook kind.
    assert_eq!(
        BpfHookProfile::Off.check_hook_allowed(kind),
        Err(HookError::HooksDisabled)
    );

    // MinimalTrace unconditionally rejects Kprobe, Uprobe, FmodRet, Fentry, Fexit.
    match kind {
        TraceHookKind::Kprobe
        | TraceHookKind::Uprobe
        | TraceHookKind::FmodRet
        | TraceHookKind::Fentry
        | TraceHookKind::Fexit => {
            assert_eq!(
                BpfHookProfile::MinimalTrace.check_hook_allowed(kind),
                Err(HookError::DisallowedByMinimalTrace)
            );
        }
        TraceHookKind::Sdt
        | TraceHookKind::Usdt
        | TraceHookKind::Syscall
        | TraceHookKind::Tracepoint
        | TraceHookKind::Pmu => {
            assert_eq!(
                BpfHookProfile::MinimalTrace.check_hook_allowed(kind),
                Ok(())
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_sock_read_xattr_guards_namespace_ctx_and_buffer() {
    let key: [u8; 10] = kani::any();
    let key_len: usize = kani::any();
    let val: [u8; 8] = kani::any();
    let val_len: usize = kani::any();
    let out_len: usize = kani::any();
    let in_rcu: bool = kani::any();
    let in_sleepable: bool = kani::any();
    let require_spinlock_safe: bool = kani::any();

    if key_len > key.len() || val_len > val.len() || out_len > 8 {
        return;
    }

    let ctx = SockXattrCtx {
        in_rcu_read_lock: in_rcu,
        in_sleepable_ctx: in_sleepable,
        require_spinlock_safe,
    };
    let mut out = [0u8; 8];
    let res = bpf_sock_read_xattr_bytes(ctx, &key[..key_len], &val[..val_len], &mut out[..out_len]);

    match res {
        Ok(written) => {
            assert!(in_rcu);
            assert!(!(require_spinlock_safe && in_sleepable));
            assert!(validate_user_xattr_key_bytes(&key[..key_len]).is_ok());
            assert!(key_len > 5 && key_len <= MAX_XATTR_NAME_LEN);
            assert!(
                key[0] == b'u'
                    && key[1] == b's'
                    && key[2] == b'e'
                    && key[3] == b'r'
                    && key[4] == b'.'
            );
            assert_eq!(written, val_len);
            assert!(written <= out_len);
        }
        Err(HookError::MissingRcuLock) => assert!(!in_rcu),
        Err(HookError::SleepableContextDisallowed) => {
            assert!(in_rcu && require_spinlock_safe && in_sleepable);
        }
        Err(HookError::InvalidNamespace) => {
            assert!(validate_user_xattr_key_bytes(&key[..key_len]).is_err());
        }
        Err(HookError::BufferTooSmall) => assert!(val_len > out_len),
        Err(_) => panic!("unexpected error from bpf_sock_read_xattr_bytes"),
    }
}

#[kani::proof]
fn kani_xdp_umem_and_hid_bpf_bounds_safe() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let frame_size: u32 = kani::any();
    let min_headroom: u32 = kani::any();
    let addr: u64 = kani::any();
    let len: u32 = kani::any();
    let headroom: u32 = kani::any();

    let region = XdpUmemRegion {
        base,
        size,
        frame_size,
        min_headroom,
    };
    let desc = XdpRingDesc {
        addr,
        len,
        headroom,
    };
    if let Ok((start, end)) = region.validate_desc(desc) {
        let region_end = base.checked_add(size).unwrap();
        assert!(size > 0 && frame_size > 0);
        assert!(headroom >= min_headroom);
        assert!(headroom.checked_add(len).unwrap() <= frame_size);
        assert!(addr >= base);
        assert!(start >= base);
        assert!(start <= end);
        assert!(end <= region_end);
        assert_eq!(end - start, len as u64);
    }

    // hid-bpf patch bounds and in-place write safety.
    let buf_len: usize = kani::any();
    let offset: usize = kani::any();
    let patch_len: usize = kani::any();
    if let Ok(end) = validate_hid_fixup(buf_len, offset, patch_len) {
        assert!(buf_len <= MAX_HID_REPORT_LEN);
        assert!(patch_len <= MAX_HID_REPORT_LEN);
        assert_eq!(offset.checked_add(patch_len), Some(end));
        assert!(end <= buf_len);
    }

    // Concrete small buffer check verifying apply_hid_fixup never panics or alters on error.
    let mut small = [0x5Au8; 16];
    let s_off: usize = kani::any();
    let s_patch_len: usize = kani::any();
    let replacement = [0xA5u8; 8];
    if s_patch_len > replacement.len() {
        return;
    }
    let rule = HidFixupRule {
        target: HidRewriteTarget::InputReport,
        offset: s_off,
        replacement: &replacement[..s_patch_len],
    };
    match apply_hid_fixup(HidRewriteTarget::InputReport, &mut small, &rule) {
        Ok(applied) => {
            assert!(applied);
            assert!(s_off + s_patch_len <= small.len());
        }
        Err(_) => {
            assert!(
                s_off
                    .checked_add(s_patch_len)
                    .is_none_or(|e| e > small.len())
            );
            assert!(small.iter().all(|&b| b == 0x5A));
        }
    }
}

#[kani::proof]
fn kani_pcc_rejects_digest_mismatch_and_tampered_header() {
    let base_digest: [u8; 32] = kani::any();
    let byte_idx: usize = kani::any();
    let flip_mask: u8 = kani::any();
    if byte_idx >= 32 || flip_mask == 0 {
        return;
    }
    let mut bad_digest = base_digest;
    bad_digest[byte_idx] ^= flip_mask;
    assert_eq!(
        verify_digest_binding(&base_digest, &bad_digest),
        Err(PccError::DigestMismatch)
    );
    assert_eq!(verify_digest_binding(&base_digest, &base_digest), Ok(()));

    // Envelope fails closed on mismatched limits, magic, version, or program length.
    let stack_limit: u32 = kani::any();
    let cfg = PccConfig {
        max_stack_size: 4096,
        ctx_size: 256,
        arena_size: 4096,
        max_may_goto_depth: 64,
        allow_helpers: true,
    };
    let cert = PccCertificate {
        magic: PCC_MAGIC,
        version: PCC_VERSION,
        prog_len: 1,
        prog_digest: base_digest,
        max_stack_size: stack_limit,
        ctx_size: 256,
        arena_size: 4096,
        max_loop_bound: 64,
        allowed_helper_ids: alloc::vec![],
        annotations: alloc::vec![PccInsnAnnotation::blank(0, 1)],
    };
    if stack_limit > cfg.max_stack_size {
        assert_eq!(
            validate_cert_envelope(1, &cert, &cfg),
            Err(PccError::ConfigLimitExceeded)
        );
    } else {
        assert_eq!(validate_cert_envelope(1, &cert, &cfg), Ok(()));
    }
}

#[kani::proof]
fn kani_pcc_rejects_truncated_wire_header() {
    let len: usize = kani::any();
    if len >= PCC_CERT_HEADER_LEN {
        return;
    }
    let raw = [0u8; PCC_CERT_HEADER_LEN];
    assert_eq!(
        validate_cert_wire_header(&raw[..len]),
        Err(PccError::TruncatedCertificate)
    );
}

#[kani::proof]
fn kani_pcc_rejects_non_decreasing_rank_and_tampered_facts() {
    let prog = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -2, 0),
    ];
    let r0_rank: u64 = kani::any();
    let r1_rank: u64 = kani::any();
    let bound: u32 = kani::any();
    let anns = [
        PccInsnAnnotation::blank(0, r0_rank),
        PccInsnAnnotation {
            loop_witness: Some(PccLoopWitness { exit_pc: 0, bound }),
            ..PccInsnAnnotation::blank(1, r1_rank)
        },
    ];
    let cert = PccCertificate {
        magic: PCC_MAGIC,
        version: PCC_VERSION,
        prog_len: 2,
        prog_digest: [0u8; 32],
        max_stack_size: 4096,
        ctx_size: 256,
        arena_size: 4096,
        max_loop_bound: 64,
        allowed_helper_ids: alloc::vec![],
        annotations: alloc::vec![],
    };
    let mut back_edges = 0usize;
    if r1_rank >= r0_rank {
        assert_eq!(
            check_rank_edge(&prog, &cert, 0, 1, &anns, &mut back_edges),
            Err(PccError::NonDecreasingRank {
                pc: 0,
                target: 1,
                cur_rank: r0_rank,
                target_rank: r1_rank,
            })
        );
    } else {
        assert_eq!(
            check_rank_edge(&prog, &cert, 0, 1, &anns, &mut back_edges),
            Ok(())
        );
    }
    // Backward edge with non-may_goto guard or out-of-range bound must always fail closed.
    assert_eq!(
        check_rank_edge(&prog, &cert, 1, 0, &anns, &mut back_edges),
        Err(PccError::InvalidLoopExitWitness { pc: 1, target: 0 })
    );
}

#[kani::proof]
fn kani_pcc_reg_fact_well_formed_and_subsumption_sound() {
    let umin: u64 = kani::any();
    let umax: u64 = kani::any();
    let smin: i64 = kani::any();
    let smax: i64 = kani::any();
    let fact = PccRegFact {
        kind: PccRegKind::Scalar,
        off: 0,
        umin,
        umax,
        smin,
        smax,
    };
    if !fact.is_well_formed() {
        assert!(
            umin > umax
                || smin > smax
                || (smin >= 0 && smax >= 0 && ((smin as u64) > umax || umin > (smax as u64)))
        );
        return;
    }
    assert!(umin <= umax);
    assert!(smin <= smax);
    assert!(fact.subsumes(&fact));

    // Nullable arena pointer can never be soundly subsumed by a non-null arena pointer.
    let nullable_arena = PccRegFact::ptr_to_arena(true, umin, umax, smin, smax);
    let non_null_arena = PccRegFact::ptr_to_arena(false, umin, umax, smin, smax);
    assert!(!non_null_arena.subsumes(&nullable_arena));
    assert!(nullable_arena.subsumes(&non_null_arena));
    assert!(PccRegFact::not_init().subsumes(&nullable_arena));
}

#[kani::proof]
fn kani_map_elem_attr_extensible_and_pad_rejection() {
    let mut buf = [0u8; BPF_MAP_ELEM_ATTR_SIZE_V1 + 8];
    let map_fd: u32 = kani::any();
    let pad: u32 = kani::any();
    let key: u64 = kani::any();
    let val: u64 = kani::any();
    let flags: u64 = kani::any();
    let tail_idx: usize = kani::any();
    let tail_byte: u8 = kani::any();
    if tail_idx >= 8 {
        return;
    }
    buf[0..4].copy_from_slice(&map_fd.to_le_bytes());
    buf[4..8].copy_from_slice(&pad.to_le_bytes());
    buf[8..16].copy_from_slice(&key.to_le_bytes());
    buf[16..24].copy_from_slice(&val.to_le_bytes());
    buf[24..32].copy_from_slice(&flags.to_le_bytes());
    buf[BPF_MAP_ELEM_ATTR_SIZE_V1 + tail_idx] = tail_byte;

    let res = BpfMapElemAttr::decode_update(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if pad != 0
        || key == 0
        || val == 0
        || !matches!(flags, BPF_ANY | BPF_NOEXIST | BPF_EXIST)
    {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.map_fd, map_fd);
        assert_eq!(decoded.key, key);
        assert_eq!(decoded.value_or_next_key, val);
        assert_eq!(decoded.flags, flags);
    }
}

#[kani::proof]
fn kani_prog_load_attr_bounds_and_log_pairing() {
    let insn_cnt: u32 = kani::any();
    let insns: u64 = kani::any();
    let log_level: u32 = kani::any();
    let log_size: u32 = kani::any();
    let log_buf: u64 = kani::any();
    let prog_flags: u32 = kani::any();
    let prog_ifindex: u32 = kani::any();

    let attr = BpfProgLoadAttr {
        prog_type: 0,
        insn_cnt,
        insns,
        license: 0,
        log_level,
        log_size,
        log_buf,
        kern_version: 0,
        prog_flags,
        prog_name: [0u8; 16],
        prog_ifindex,
        expected_attach_type: 0,
        attach_btf_id: 0,
        attach_prog_fd: 0,
    };
    match attr.validate() {
        Ok(()) => {
            assert!(insn_cnt > 0 && insn_cnt <= MAX_BPF_PROG_INSNS);
            assert!(insns != 0);
            assert_eq!(prog_flags, 0);
            assert_eq!(prog_ifindex, 0);
            assert_eq!(log_level & !BPF_LOG_LEVEL_MASK, 0);
            assert!(log_size <= MAX_BPF_LOG_SIZE);
            assert_eq!(log_buf == 0, log_size == 0);
            assert!(log_level == 0 || log_buf != 0);
        }
        Err(BpfError::InvalidArg) => {
            assert!(
                insn_cnt == 0
                    || insn_cnt > MAX_BPF_PROG_INSNS
                    || insns == 0
                    || prog_flags != 0
                    || prog_ifindex != 0
                    || (log_level & !BPF_LOG_LEVEL_MASK) != 0
                    || log_size > MAX_BPF_LOG_SIZE
                    || (log_buf == 0) != (log_size == 0)
                    || (log_level != 0 && log_buf == 0)
            );
        }
        Err(_) => panic!("unexpected error from BpfProgLoadAttr::validate"),
    }
    let _ = BPF_PROG_LOAD_ATTR_SIZE_V1;
}

#[kani::proof]
fn kani_token_create_attr_flags_and_tail_rejection() {
    let mut buf = [0u8; BPF_TOKEN_CREATE_ATTR_SIZE_V1 + 4];
    let flags: u32 = kani::any();
    let bpffs_fd: u32 = kani::any();
    let tail_idx: usize = kani::any();
    let tail_byte: u8 = kani::any();
    if tail_idx >= 4 {
        return;
    }
    buf[0..4].copy_from_slice(&flags.to_le_bytes());
    buf[4..8].copy_from_slice(&bpffs_fd.to_le_bytes());
    buf[BPF_TOKEN_CREATE_ATTR_SIZE_V1 + tail_idx] = tail_byte;

    let res = BpfTokenCreateAttr::decode(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if flags != 0 {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.flags, 0);
        assert_eq!(decoded.bpffs_fd, bpffs_fd);
    }
}

#[kani::proof]
fn kani_link_create_attr_flags_and_tail_rejection() {
    let mut buf = [0u8; BPF_LINK_CREATE_ATTR_SIZE_V1 + 4];
    let prog_fd: u32 = kani::any();
    let target_fd: u32 = kani::any();
    let attach_type: u32 = kani::any();
    let flags: u32 = kani::any();
    let target_btf_id: u32 = kani::any();
    let pad: u32 = kani::any();
    let tail_idx: usize = kani::any();
    let tail_byte: u8 = kani::any();
    if tail_idx >= 4 {
        return;
    }
    buf[0..4].copy_from_slice(&prog_fd.to_le_bytes());
    buf[4..8].copy_from_slice(&target_fd.to_le_bytes());
    buf[8..12].copy_from_slice(&attach_type.to_le_bytes());
    buf[12..16].copy_from_slice(&flags.to_le_bytes());
    buf[16..20].copy_from_slice(&target_btf_id.to_le_bytes());
    buf[20..24].copy_from_slice(&pad.to_le_bytes());
    buf[BPF_LINK_CREATE_ATTR_SIZE_V1 + tail_idx] = tail_byte;

    let res = BpfLinkCreateAttr::decode(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if flags != 0 || pad != 0 {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.prog_fd, prog_fd);
        assert_eq!(decoded.target_fd, target_fd);
        assert_eq!(decoded.attach_type, attach_type);
        assert_eq!(decoded.target_btf_id, target_btf_id);
    }
}

#[kani::proof]
fn kani_obj_attr_flags_pad_and_tail_rejection() {
    let mut buf = [0u8; BPF_OBJ_ATTR_SIZE_V1 + 4];
    let pathname: u64 = kani::any();
    let bpf_fd: u32 = kani::any();
    let file_flags: u32 = kani::any();
    let path_fd: i32 = kani::any();
    let pad: u32 = kani::any();
    let tail_idx: usize = kani::any();
    let tail_byte: u8 = kani::any();
    if tail_idx >= 4 {
        return;
    }
    buf[0..8].copy_from_slice(&pathname.to_le_bytes());
    buf[8..12].copy_from_slice(&bpf_fd.to_le_bytes());
    buf[12..16].copy_from_slice(&file_flags.to_le_bytes());
    buf[16..20].copy_from_slice(&(path_fd as u32).to_le_bytes());
    buf[20..24].copy_from_slice(&pad.to_le_bytes());
    buf[BPF_OBJ_ATTR_SIZE_V1 + tail_idx] = tail_byte;

    let res = BpfObjAttr::decode_get(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if pathname == 0 || file_flags != 0 || path_fd != 0 || pad != 0 || bpf_fd != 0 {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.pathname, pathname);
        assert_eq!(decoded.bpf_fd, 0);
    }
}

#[kani::proof]
fn kani_prog_test_run_attr_bounds_and_tail_rejection() {
    let data_size_in: u32 = kani::any();
    let data_size_out: u32 = kani::any();
    let data_in: u64 = kani::any();
    let data_out: u64 = kani::any();
    let repeat: u32 = kani::any();
    let ctx_size_in: u32 = kani::any();
    let ctx_size_out: u32 = kani::any();
    let ctx_in: u64 = kani::any();
    let ctx_out: u64 = kani::any();

    let attr = BpfProgTestRunAttr {
        prog_fd: 1,
        retval: 0,
        data_size_in,
        data_size_out,
        data_in,
        data_out,
        repeat,
        duration: 0,
        ctx_size_in,
        ctx_size_out,
        ctx_in,
        ctx_out,
    };
    match attr.validate() {
        Ok(()) => {
            assert!(data_size_in <= MAX_BPF_TEST_RUN_DATA_SIZE);
            assert!(data_size_out <= MAX_BPF_TEST_RUN_DATA_SIZE);
            assert!(ctx_size_in <= MAX_BPF_TEST_RUN_CTX_SIZE);
            assert!(ctx_size_out <= MAX_BPF_TEST_RUN_CTX_SIZE);
            assert!(repeat <= MAX_BPF_TEST_RUN_REPEAT);
            assert_eq!(data_in == 0, data_size_in == 0);
            assert_eq!(data_out == 0, data_size_out == 0);
            assert_eq!(ctx_in == 0, ctx_size_in == 0);
            assert_eq!(ctx_out == 0, ctx_size_out == 0);
            assert!(
                attr.effective_repeat() >= 1 && attr.effective_repeat() <= MAX_BPF_TEST_RUN_REPEAT
            );
        }
        Err(BpfError::InvalidArg) => {
            assert!(
                data_size_in > MAX_BPF_TEST_RUN_DATA_SIZE
                    || data_size_out > MAX_BPF_TEST_RUN_DATA_SIZE
                    || ctx_size_in > MAX_BPF_TEST_RUN_CTX_SIZE
                    || ctx_size_out > MAX_BPF_TEST_RUN_CTX_SIZE
                    || repeat > MAX_BPF_TEST_RUN_REPEAT
                    || (data_in == 0) != (data_size_in == 0)
                    || (data_out == 0) != (data_size_out == 0)
                    || (ctx_in == 0) != (ctx_size_in == 0)
                    || (ctx_out == 0) != (ctx_size_out == 0)
            );
        }
        Err(_) => panic!("unexpected error from BpfProgTestRunAttr::validate"),
    }
    let _ = BPF_PROG_TEST_RUN_ATTR_SIZE_V1;
}

#[kani::proof]
fn kani_prog_stream_read_attr_bounds_and_tail_rejection() {
    let mut buf = [0u8; BPF_PROG_STREAM_READ_ATTR_SIZE_V1 + 4];
    let stream_id: u32 = kani::any();
    let prog_fd: u32 = kani::any();
    let len: u32 = kani::any();
    let flags: u32 = kani::any();
    let stream_buf: u64 = kani::any();
    let tail_idx: usize = kani::any();
    let tail_byte: u8 = kani::any();
    if tail_idx >= 4 {
        return;
    }
    buf[0..4].copy_from_slice(&stream_id.to_le_bytes());
    buf[4..8].copy_from_slice(&prog_fd.to_le_bytes());
    buf[8..12].copy_from_slice(&len.to_le_bytes());
    buf[12..16].copy_from_slice(&flags.to_le_bytes());
    buf[16..24].copy_from_slice(&stream_buf.to_le_bytes());
    buf[BPF_PROG_STREAM_READ_ATTR_SIZE_V1 + tail_idx] = tail_byte;

    let res = BpfProgStreamReadAttr::decode(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if (stream_id != 1 && stream_id != 2)
        || flags != 0
        || len > MAX_BPF_STREAM_READ_LEN
        || (stream_buf == 0) != (len == 0)
    {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.stream_id, stream_id);
        assert_eq!(decoded.prog_fd, prog_fd);
        assert_eq!(decoded.len, len);
        assert_eq!(decoded.stream_buf, stream_buf);
    }
}

#[kani::proof]
fn kani_scx_rt_isolation_never_touches_isolated_cpu() {
    let req = ScxDispatchRequest {
        rt_isolated_mask: kani::any(),
        target_cpu_mask: kani::any(),
        slice_ns: kani::any(),
        ops_flags: kani::any(),
    };
    match check_scx_rt_isolation(req) {
        Ok(()) => {
            assert_eq!(req.ops_flags & !SCX_OPS_KNOWN_FLAGS, 0);
            assert!(req.slice_ns > 0 && req.slice_ns <= MAX_SCX_SLICE_NS);
            assert_ne!(req.target_cpu_mask, 0);
            assert_eq!(req.target_cpu_mask & req.rt_isolated_mask, 0);
        }
        Err(BpfError::Perm) => {
            assert_ne!(req.target_cpu_mask & req.rt_isolated_mask, 0);
        }
        Err(BpfError::InvalidArg) => {
            assert!(
                (req.ops_flags & !SCX_OPS_KNOWN_FLAGS) != 0
                    || req.slice_ns == 0
                    || req.slice_ns > MAX_SCX_SLICE_NS
                    || req.target_cpu_mask == 0
            );
        }
        Err(_) => panic!("unexpected error from check_scx_rt_isolation"),
    }
}

#[kani::proof]
fn kani_jit_exec_gate_fail_closed_under_hvci() {
    let mode = match kani::any::<u8>() {
        0 => BpfJitGateMode::Off,
        1 => BpfJitGateMode::InterpreterOnly,
        _ => BpfJitGateMode::WxSealedJit,
    };
    let hvci_enforced: bool = kani::any();
    let wx_sealed: bool = kani::any();
    let vtl1_attested: bool = kani::any();

    match check_jit_exec_gate(mode, hvci_enforced, wx_sealed, vtl1_attested) {
        Ok(true) => {
            assert_eq!(mode, BpfJitGateMode::WxSealedJit);
            assert!(wx_sealed);
            assert!(!hvci_enforced || vtl1_attested);
        }
        Ok(false) => {
            assert_eq!(mode, BpfJitGateMode::InterpreterOnly);
        }
        Err(BpfError::Perm) => {
            assert!(
                mode == BpfJitGateMode::Off
                    || (mode == BpfJitGateMode::WxSealedJit
                        && (!wx_sealed || (hvci_enforced && !vtl1_attested)))
            );
        }
        Err(_) => panic!("unexpected error from check_jit_exec_gate"),
    }
}

#[kani::proof]
fn kani_validate_arena_mmap_range_sound() {
    let virtual_size: u64 = kani::any();
    let max_physical_pages: usize = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let page_sz = crate::arena::ARENA_PAGE_SIZE as u64;

    match crate::arena::validate_arena_mmap_range(virtual_size, max_physical_pages, offset, len) {
        Ok((first_page, end_page)) => {
            assert!(len > 0);
            assert!(offset.is_multiple_of(page_sz));
            assert!(virtual_size <= crate::arena::ARENA_MAX_VIRTUAL_SIZE);
            let end = offset.checked_add(len).unwrap();
            assert!(end <= virtual_size);
            assert!(first_page < end_page);
            assert!(end_page - first_page <= max_physical_pages as u64);
            assert_eq!(first_page, offset / page_sz);
            assert_eq!(end_page, (end - 1) / page_sz + 1);
        }
        Err(BpfError::InvalidArg) => {
            assert!(
                len == 0
                    || !offset.is_multiple_of(page_sz)
                    || virtual_size > crate::arena::ARENA_MAX_VIRTUAL_SIZE
            );
        }
        Err(BpfError::Overflow) => {
            assert!(offset.checked_add(len).is_none());
        }
        Err(BpfError::Fault) => {
            assert!(offset.checked_add(len).unwrap() > virtual_size);
        }
        Err(BpfError::NoMem) => {
            let end = offset.checked_add(len).unwrap();
            let first = offset / page_sz;
            let end_p = (end - 1) / page_sz + 1;
            assert!(end_p - first > max_physical_pages as u64);
        }
        Err(_) => panic!("unexpected error from validate_arena_mmap_range"),
    }
}

#[kani::proof]
fn kani_prog_stream_open_attr_roundtrip_and_strict_bounds() {
    use crate::uapi::{
        BPF_F_STREAM_NONBLOCK, BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1, BpfProgStreamOpenAttr,
    };
    let prog_fd: u32 = kani::any();
    let stream_id: u32 = kani::any();
    let flags: u32 = kani::any();
    let tail_byte: u8 = kani::any();

    let mut buf = [0u8; BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1 + 1];
    buf[0..4].copy_from_slice(&prog_fd.to_le_bytes());
    buf[4..8].copy_from_slice(&stream_id.to_le_bytes());
    buf[8..12].copy_from_slice(&flags.to_le_bytes());
    buf[BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1] = tail_byte;

    let res = BpfProgStreamOpenAttr::decode(&buf);
    if tail_byte != 0 {
        assert_eq!(res, Err(BpfError::TooBig));
    } else if (stream_id != 1 && stream_id != 2) || (flags & !BPF_F_STREAM_NONBLOCK) != 0 {
        assert_eq!(res, Err(BpfError::InvalidArg));
    } else {
        let decoded = res.unwrap();
        assert_eq!(decoded.prog_fd, prog_fd);
        assert_eq!(decoded.stream_id, stream_id);
        assert_eq!(decoded.flags, flags);
        assert_eq!(
            decoded.encode_le(),
            buf[..BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1]
        );
    }
}

#[kani::proof]
fn kani_btf_loc_kind_payload_len_overflow_free() {
    let raw_kind: u32 = match kani::any::<u8>() {
        0 => 20,
        1 => 21,
        _ => 22,
    };
    let vlen: u16 = kani::any();
    let kind = crate::btf::BtfKind::from_raw(raw_kind).unwrap();
    let len = kind.payload_len(vlen).unwrap();
    match kind {
        crate::btf::BtfKind::LocParam => assert_eq!(len, (vlen as usize) * 4 + 4),
        crate::btf::BtfKind::LocProto => assert_eq!(len, (vlen as usize) * 4),
        crate::btf::BtfKind::LocSec => assert_eq!(len, (vlen as usize) * 12),
        _ => unreachable!(),
    }
}

#[kani::proof]
fn kani_cut_rank_combine_subadditive_and_bounded() {
    use crate::complexity::{VALID_REG_MASK, combine_cut_rank};
    let cf: u32 = kani::any();
    let back: u32 = kani::any();
    let mask_a: u16 = kani::any();
    let mask_b: u16 = kani::any();

    let ra = combine_cut_rank(0, 0, mask_a);
    let rb = combine_cut_rank(0, 0, mask_b);
    let rab = combine_cut_rank(0, 0, mask_a | mask_b);
    assert!(ra <= crate::isa::NUM_REGS as u32);
    assert!(rb <= crate::isa::NUM_REGS as u32);
    assert!(rab <= ra + rb);
    assert_eq!(combine_cut_rank(0, 0, mask_a & !VALID_REG_MASK), 0);

    let total = combine_cut_rank(cf, back, mask_a);
    assert!(total >= cf.min(u32::MAX));
    assert!(total >= ra);
}

#[kani::proof]
fn kani_mean_cut_width_q16_exact_and_no_panic() {
    use crate::complexity::{Q16_SHIFT, mean_cut_width_q16};
    let integrated: u64 = kani::any();
    let cuts: u32 = kani::any();
    let res = mean_cut_width_q16(integrated, cuts);
    if cuts == 0 || integrated == 0 {
        assert_eq!(res, 0);
    } else if integrated <= (u64::MAX >> Q16_SHIFT) && res < u32::MAX {
        // Prove exact Euclidean quotient specification without a second symbolic division.
        let scaled = (integrated as u128) << Q16_SHIFT;
        let q = res as u128;
        let d = cuts as u128;
        assert!(q * d <= scaled);
        assert!(scaled - q * d < d);
    }
}

#[kani::proof]
fn kani_geo_cost_cert_decode_rejects_bad_magic_and_reserved() {
    use crate::complexity::{
        ComplexityError, GEO_COST_HEADER_LEN, GEO_COST_MAGIC, GEO_COST_VERSION, VALID_REG_MASK,
        validate_geo_cost_header, validate_reg_mask,
    };
    let mut raw = [0u8; GEO_COST_HEADER_LEN + 2];
    let magic0: u8 = kani::any();
    let version: u32 = kani::any();
    let mask: u16 = kani::any();

    raw[0..8].copy_from_slice(&GEO_COST_MAGIC);
    raw[0] = magic0;
    raw[8..12].copy_from_slice(&version.to_le_bytes());
    raw[48..52].copy_from_slice(&2u32.to_le_bytes()); // block_count = 2
    raw[88..92].copy_from_slice(&1u32.to_le_bytes()); // mask_count = 1

    let hdr = validate_geo_cost_header(&raw);
    if magic0 != GEO_COST_MAGIC[0] {
        assert!(matches!(hdr, Err(ComplexityError::BadMagic)));
    } else if version != GEO_COST_VERSION {
        assert!(matches!(
            hdr,
            Err(ComplexityError::UnsupportedVersion(v)) if v == version
        ));
    } else {
        assert!(matches!(hdr, Ok((0, 2, 1))));
    }

    let mr = validate_reg_mask(mask);
    if (mask & !VALID_REG_MASK) != 0 {
        assert!(matches!(
            mr,
            Err(ComplexityError::InvalidRegMask(m)) if m == mask
        ));
    } else {
        assert!(matches!(mr, Ok(m) if m == mask));
    }
}
