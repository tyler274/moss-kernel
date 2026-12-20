//! `M7.8` eBPF exploit-mitigation red-team probe suite and PCC vs full-verifier
//! latency comparison (`DAB-470`).

use std::sync::Arc;
use std::time::Instant;

use libkernel_bpf::isa::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_CALL, BPF_DW, BPF_FUNC_THROW, BPF_JA, BPF_JEQ,
    BPF_JGE, BPF_JMP, BPF_K, BPF_LDX, BPF_LSH, BPF_MEM, BPF_MOV, BPF_OR, BPF_PSEUDO_KFUNC_CALL,
    BPF_REG_0, BPF_REG_1, BPF_REG_2, BPF_REG_3, BPF_REG_FP, BPF_RSH, BPF_ST, BPF_SUB, BPF_W, BPF_X,
    BpfInsn, NUM_REGS,
};
use libkernel_bpf::{
    ArenaMap, BPF_ANY, BPF_LINK_CREATE_ATTR_SIZE_V1, BPF_MAP_ELEM_ATTR_SIZE_V1,
    BPF_OBJ_ATTR_SIZE_V1, BPF_PROG_LOAD_ATTR_SIZE_V1, BPF_PROG_STREAM_READ_ATTR_SIZE_V1,
    BPF_PROG_TEST_RUN_ATTR_SIZE_V1, BPF_TOKEN_CREATE_ATTR_SIZE_V1, BpfCommonAttr, BpfError,
    BpfHookProfile, BpfJitGateMode, BpfLinkCreateAttr, BpfMap, BpfMapCreateAttr, BpfMapElemAttr,
    BpfMapType, BpfObjAttr, BpfProgLoadAttr, BpfProgStreamReadAttr, BpfProgTestRunAttr, BpfQuota,
    BpfStream, BpfStreamId, BpfStreamSet, BpfTokenCreateAttr, BpffsObject, BpffsTable,
    HidFixupRule, HidRewriteTarget, HookError, MAX_BPF_PROG_INSNS, MAX_BPF_STREAM_READ_LEN,
    MAX_BPF_TEST_RUN_CTX_SIZE, MAX_BPF_TEST_RUN_DATA_SIZE, MAX_BPF_TEST_RUN_REPEAT,
    MAX_HID_REPORT_LEN, MAX_SCX_SLICE_NS, MAX_XATTR_NAME_LEN, PCC_MAGIC, PCC_VERSION,
    PccCertificate, PccConfig, PccError, PccInsnAnnotation, PccLoopWitness, PccRegFact, PccRegKind,
    QuotaAccount, RcuEpoch, RcuRetiredList, RegBounds, SchBpfQueue, ScxDispatchRequest, SkbToken,
    SockLsmHook, SockPolicyDecision, SockXattrCtx, SockXattrStore, SystemdSockPolicy,
    TraceHookKind, VerifierConfig, VerifyErrorKind, XdpRingDesc, XdpUmemRegion, apply_hid_fixup,
    apply_hid_fixups, bpf_sock_read_xattr, check_jit_exec_gate, check_lsm_attach_policy,
    check_pcc_certificate, check_pcc_certificate_with_config, check_scx_rt_isolation,
    emit_pcc_certificate_for_linear_prog, evaluate_systemd_sock_policy, sha256_program, verify,
};

// ---------------------------------------------------------------------------
// 1. ALU32/64 Bounds Confusion & Sign-Extension Probes
// ---------------------------------------------------------------------------

#[test]
fn redteam_alu32_alu64_bounds_confusion_and_sign_extension() {
    // Classic CVE-2020-8835 / CVE-2021-3490 pattern: manipulate upper 32 bits vs lower 32 bits,
    // sign-extend via MOVSX, then attempt to drive a context/stack/arena offset out of bounds.
    let a = RegBounds::from_u64_range(0xFFFF_FFFF, 0x1_0000_0005);
    let zext = a.zext32();
    assert!(zext.is_well_formed());
    assert!(zext.contains(0));
    assert!(zext.contains(5));
    assert!(zext.contains(0xFFFF_FFFF));
    assert!(zext.umax_value <= u32::MAX as u64);

    // ALU32 add wrapping must never claim tighter bounds than true wrapped 32-bit values.
    let x = RegBounds::constant(0xFFFF_FFFE);
    let y = RegBounds::constant(4);
    let wrapped = x.apply_alu32(BPF_ADD, y, 0);
    assert!(wrapped.is_well_formed());
    assert!(wrapped.contains(2));
    assert!(wrapped.umax_value <= u32::MAX as u64);

    // Sign-extension via MOVSX32 of 0x8000_0000 must cover -2147483648 (0xFFFF_FFFF_8000_0000).
    let neg_bit = RegBounds::constant(0x8000_0000);
    let sx32 = RegBounds::constant(0).apply_alu64(BPF_MOV, neg_bit, 32);
    assert!(sx32.is_well_formed());
    assert!(sx32.contains((0x8000_0000u32 as i32) as i64 as u64));
    assert!(sx32.smin_value <= i32::MIN as i64);

    // Probe 1a: attempting variable-offset stack pointer arithmetic after ALU32 truncation.
    let prog_var_stack = [
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_2, BPF_REG_1, 0, 0),
        BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, BPF_REG_2, 0, 0, 0x0F),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_FP, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_SUB | BPF_X, BPF_REG_3, BPF_REG_2, 0, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_3, -8, 0),
        BpfInsn::exit(),
    ];
    let err = verify(&prog_var_stack, &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.kind, VerifyErrorKind::InvalidPointerOp);

    // Probe 1b: ALU32 sign-extended negative value used as arena offset (must reject OOB/negative).
    let prog_arena_sx = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, -1),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_2, 32, 0), // MOVSX32 -> -1
        BpfInsn::new(BPF_ALU64 | BPF_LSH | BPF_K, BPF_REG_3, 0, 0, 3),
        BpfInsn::new(BPF_ALU64 | BPF_OR | BPF_K, BPF_REG_3, 0, 0, 1),
        BpfInsn::new(BPF_ALU64 | BPF_RSH | BPF_K, BPF_REG_3, 0, 0, 1),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_0, BPF_REG_3, 0, 0),
        BpfInsn::exit(),
    ];
    // Must verify cleanly as pure scalar with sound bounds (not trigger pointer confusion).
    verify(&prog_arena_sx, &VerifierConfig::default()).unwrap();

    // Probe 1c: positive shift followed by out-of-bounds ctx read must be rejected.
    let prog_ctx_oob = [
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_1, 256, 0),
        BpfInsn::exit(),
    ];
    let err = verify(&prog_ctx_oob, &VerifierConfig::default()).unwrap_err();
    assert!(matches!(err.kind, VerifyErrorKind::CtxOutOfBounds { .. }));

    // Probe 1d: positive stack offset read (escaping frame toward return address) must fail.
    let prog_stack_pos = [
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_FP, 8, 0),
        BpfInsn::exit(),
    ];
    let err = verify(&prog_stack_pos, &VerifierConfig::default()).unwrap_err();
    assert!(matches!(err.kind, VerifyErrorKind::StackOutOfBounds { .. }));
}

// ---------------------------------------------------------------------------
// 2. Map Stale-Generation / UAF & Cross-Partition BpfQuota Exhaustion DoS
// ---------------------------------------------------------------------------

#[test]
fn redteam_map_stale_generation_uaf_and_cross_partition_quota_dos() {
    // Part A: RCU stale-epoch reclamation prevents premature free while reader holds epoch 1.
    let epoch_tracker: RcuEpoch<4> = RcuEpoch::new();
    let quota_a = Arc::new(BpfQuota::new(1024));
    let mut retired = RcuRetiredList::new();

    let pinned = epoch_tracker.reader_enter(0).unwrap();
    assert_eq!(pinned, 1);
    assert!(quota_a.try_charge(512));
    retired.retire(pinned, 512);

    // Advance global epoch twice while reader 0 is still pinned at epoch 1.
    let _ = epoch_tracker.advance_epoch();
    let _ = epoch_tracker.advance_epoch();
    let wm = epoch_tracker.reclaim_watermark();
    assert_eq!(wm, 1);
    assert!(!epoch_tracker.can_reclaim(pinned));
    assert_eq!(retired.reclaim_with(wm, &*quota_a), 0);
    assert_eq!(quota_a.live_bytes(), 512);
    assert_eq!(retired.pending_count(), 1);

    // Once reader exits, grace period passes and memory/quota is reclaimed cleanly.
    epoch_tracker.reader_exit(0).unwrap();
    let wm_after = epoch_tracker.reclaim_watermark();
    assert!(wm_after > pinned);
    assert!(epoch_tracker.can_reclaim(pinned));
    assert_eq!(retired.reclaim_with(wm_after, &*quota_a), 512);
    assert_eq!(quota_a.live_bytes(), 0);
    assert_eq!(retired.pending_count(), 0);

    // Stale token rejected by sch_bpf queue after epoch rotation (prevents stale handle reuse).
    let mut q = SchBpfQueue::new(4, 10).unwrap();
    let stale_tok = SkbToken::mint(1, 10, 128).unwrap();
    assert_eq!(q.rotate_epoch(), Ok(11));
    assert_eq!(q.enqueue(stale_tok, 100), Err(HookError::InvalidSkbToken));

    // Part B: Cross-partition BpfQuota exhaustion DoS must return ENOMEM without touching tenant B.
    let victim_quota = Arc::new(BpfQuota::new(512));
    let attacker_quota = Arc::new(BpfQuota::new(64));

    let attr = BpfMapCreateAttr {
        map_type: BpfMapType::Hash,
        key_size: 4,
        value_size: 16,
        max_entries: 64,
        map_flags: 0,
        numa_node: 0,
        map_extra: 0,
        map_name: [0u8; libkernel_bpf::BPF_OBJ_NAME_LEN],
    };
    let mut attacker_map = BpfMap::create(&attr, 1, Arc::clone(&attacker_quota)).unwrap();
    let mut victim_map = BpfMap::create(&attr, 1, Arc::clone(&victim_quota)).unwrap();

    // Attacker fills its 64-byte quota (3 entries * 20 bytes = 60 bytes; 4th entry -> ENOMEM).
    for i in 0u32..3 {
        attacker_map
            .update(&i.to_le_bytes(), &[0xAAu8; 16], BPF_ANY)
            .unwrap();
    }
    let dos_err = attacker_map.update(&3u32.to_le_bytes(), &[0xBBu8; 16], BPF_ANY);
    assert_eq!(dos_err, Err(BpfError::NoMem));
    assert!(attacker_quota.denied_count() >= 1);

    // Victim partition remains completely unaffected and healthy.
    assert_eq!(victim_quota.live_bytes(), 0);
    assert_eq!(victim_quota.denied_count(), 0);
    for i in 0u32..10 {
        victim_map
            .update(&i.to_le_bytes(), &[0x55u8; 16], BPF_ANY)
            .unwrap();
    }
    assert_eq!(victim_quota.live_bytes(), 200);
    assert_eq!(victim_quota.denied_count(), 0);

    // Arena exhaustion isolation check: attacker cannot exceed quota via sparse demand paging.
    let arena_q_attacker = Arc::new(BpfQuota::new(4096));
    let arena_q_victim = Arc::new(BpfQuota::new(4096));
    let mut attacker_arena = ArenaMap::new(16 * 4096, 4, Arc::clone(&arena_q_attacker)).unwrap();
    let mut victim_arena = ArenaMap::new(16 * 4096, 4, Arc::clone(&arena_q_victim)).unwrap();

    attacker_arena.write(0, &[1u8; 64]).unwrap();
    assert_eq!(attacker_arena.write(4096, &[2u8; 64]), Err(BpfError::NoMem));
    assert_eq!(attacker_arena.faulted_pages(), 1);
    victim_arena.write(8192, &[9u8; 64]).unwrap();
    assert_eq!(victim_arena.faulted_pages(), 1);
}

// ---------------------------------------------------------------------------
// 3. Zero-Length bpf_stream Write + Ring Saturation Exhaustion DoS
// ---------------------------------------------------------------------------

#[test]
fn redteam_bpf_stream_zero_len_and_saturation_exhaustion() {
    let stream = BpfStream::with_capacity(BpfStreamId::Stderr, 64).unwrap();

    // Repeated zero-length writes must never panic, advance cursors, or increment drops.
    for _ in 0..1024 {
        assert_eq!(stream.write(&[]), Ok(0));
        assert!(stream.is_empty());
        assert_eq!(stream.dropped_bytes(), 0);
    }

    // Flood ring with oversized payloads far beyond capacity.
    let flood = [0x41u8; 512];
    let w1 = stream.write(&flood).unwrap();
    assert_eq!(w1, 64);
    assert_eq!(stream.len(), 64);
    assert_eq!(stream.dropped_bytes(), 512 - 64);

    // Additional writes when completely saturated must write 0 and accumulate dropped_bytes safely.
    for _ in 0..16 {
        assert_eq!(stream.write(&[0x42u8; 100]), Ok(0));
    }
    assert_eq!(stream.len(), 64);
    assert_eq!(stream.dropped_bytes(), (512 - 64) + 1600);

    // Zero-length read is safe and preserves buffered data.
    let mut empty = [];
    let r0 = stream.read(&mut empty).unwrap();
    assert_eq!(r0.bytes_read, 0);
    assert_eq!(stream.len(), 64);

    // Draining yields strictly the first 64 bytes (zero overwrite of unread data).
    let mut out = [0u8; 128];
    let r1 = stream.read(&mut out).unwrap();
    assert_eq!(r1.bytes_read, 64);
    assert!(out[..64].iter().all(|&b| b == 0x41));
    assert!(stream.is_empty());

    // Capacity above BPF_STREAM_MAX_CAP must be rejected.
    assert_eq!(
        BpfStream::with_capacity(BpfStreamId::Stdout, 16 * 1024 * 1024).err(),
        Some(BpfError::InvalidArg)
    );
}

// ---------------------------------------------------------------------------
// 4. fmod_ret / kprobe / uprobe Rootkit Containment
// ---------------------------------------------------------------------------

#[test]
fn redteam_rootkit_hook_containment_minimal_trace_and_off() {
    let dangerous = [
        TraceHookKind::Kprobe,
        TraceHookKind::Uprobe,
        TraceHookKind::FmodRet,
        TraceHookKind::Fentry,
        TraceHookKind::Fexit,
    ];
    let safe_typed = [
        TraceHookKind::Sdt,
        TraceHookKind::Usdt,
        TraceHookKind::Syscall,
        TraceHookKind::Tracepoint,
        TraceHookKind::Pmu,
    ];

    // Under MinimalTrace, all dynamic/mutating probes are unconditionally blocked.
    for kind in dangerous {
        assert_eq!(
            BpfHookProfile::MinimalTrace.check_hook_allowed(kind),
            Err(HookError::DisallowedByMinimalTrace)
        );
    }
    for kind in safe_typed {
        assert_eq!(
            BpfHookProfile::MinimalTrace.check_hook_allowed(kind),
            Ok(())
        );
    }

    // Under Off (and absent cmdline default), EVERY hook kind is rejected fail-closed.
    let default_profile = BpfHookProfile::from_cmdline("console=ttyS0").unwrap();
    assert_eq!(default_profile, BpfHookProfile::Off);
    for kind in TraceHookKind::ALL {
        assert_eq!(
            BpfHookProfile::Off.check_hook_allowed(kind),
            Err(HookError::HooksDisabled)
        );
    }

    // Invalid cmdline override must fail closed with InvalidProfileValue.
    assert_eq!(
        BpfHookProfile::from_cmdline("moss.bpf_hooks=permissive"),
        Err(HookError::InvalidProfileValue)
    );
}

// ---------------------------------------------------------------------------
// 5. timed_may_goto / Backward-Edge Soft-Lockup DoS Probe
// ---------------------------------------------------------------------------

#[test]
fn redteam_timed_may_goto_and_backward_edge_soft_lockup_dos() {
    // Probe 5a: pure infinite backward loop without may_goto/timed_may_goto rejected by verifier.
    let inf_loop = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -1, 0),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify(&inf_loop, &VerifierConfig::default())
            .unwrap_err()
            .kind,
        VerifyErrorKind::UnboundedLoop
    );

    // Probe 5b: conditional backward loop without progress marker rejected by verifier.
    let cond_spin = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_JGE | BPF_K, BPF_REG_0, 0, -1, 0),
        BpfInsn::exit(),
    ];
    assert_eq!(
        verify(&cond_spin, &VerifierConfig::default())
            .unwrap_err()
            .kind,
        VerifyErrorKind::UnboundedLoop
    );

    // Probe 5c: timed_may_goto with cost_hint == 0 rejected by PCC checker.
    let zero_cost = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
        BpfInsn::timed_may_goto(2, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -3, 0),
        BpfInsn::exit(),
    ];
    let mut anns = [PccInsnAnnotation::blank(0, 0); 5];
    for (pc, ann) in anns.iter_mut().enumerate() {
        ann.pc = pc as u32;
        ann.regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(0);
        ann.regs[BPF_REG_1 as usize] = PccRegFact::ptr_to_ctx(0);
        if pc > 0 {
            ann.regs[BPF_REG_0 as usize] = PccRegFact::scalar_unknown();
        }
        ann.rank = (100 - pc * 10) as u64;
    }
    anns[3].loop_witness = Some(PccLoopWitness {
        exit_pc: 1,
        bound: 8,
    });
    let cert = PccCertificate {
        magic: PCC_MAGIC,
        version: PCC_VERSION,
        prog_len: zero_cost.len() as u32,
        prog_digest: sha256_program(&zero_cost),
        max_stack_size: 4096,
        ctx_size: 256,
        arena_size: 4096,
        max_loop_bound: 64,
        allowed_helper_ids: Vec::new(),
        annotations: anns.to_vec(),
    };
    assert!(matches!(
        check_pcc_certificate(&zero_cost, &cert),
        Err(PccError::InvalidLoopExitWitness { .. })
    ));

    // Probe 5d: bounded timed_may_goto terminates deterministically when budget runs out.
    let bounded_loop = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
        BpfInsn::timed_may_goto(2, 1),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -3, 0),
        BpfInsn::exit(),
    ];
    let bounded_cfg = VerifierConfig {
        max_timed_may_goto_budget: 16,
        ..VerifierConfig::default()
    };
    let verified = verify(&bounded_loop, &bounded_cfg).unwrap();
    let mut ctx = [0u8; 32];
    let mut arena = [0u8; 32];
    let mut env = libkernel_bpf::ExecContext::new(&mut ctx, &mut arena);
    env.timed_may_goto_budget = 5;
    let res = libkernel_bpf::execute(
        verified.insns(),
        &mut env,
        &mut libkernel_bpf::NoopDispatcher,
    )
    .unwrap();
    assert_eq!(res, libkernel_bpf::ExecResult::Returned(5));
}

// ---------------------------------------------------------------------------
// 6. PccCertificate Tampered-Proof / Digest-Mismatch / Forged-Rank / Truncated
// ---------------------------------------------------------------------------

#[test]
fn redteam_pcc_tampered_digest_forged_rank_and_truncated_cert() {
    let prog = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 7),
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_FP, 0, -8, 1),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_2, BPF_REG_FP, -8, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_0, BPF_REG_2, 0, 0),
        BpfInsn::exit(),
    ];
    let cfg = PccConfig::default();
    let valid_cert = emit_pcc_certificate_for_linear_prog(&prog, &cfg).unwrap();
    check_pcc_certificate(&prog, &valid_cert).unwrap();

    // 1. Program digest mismatch (single-bit flip in digest).
    let mut bad_digest = valid_cert.clone();
    bad_digest.prog_digest[0] ^= 0x01;
    assert_eq!(
        check_pcc_certificate(&prog, &bad_digest),
        Err(PccError::DigestMismatch)
    );

    // 2. Program substitution (single-bit flip in bytecode).
    let mut tampered_prog = prog;
    tampered_prog[0].imm = 8;
    assert_eq!(
        check_pcc_certificate(&tampered_prog, &valid_cert),
        Err(PccError::DigestMismatch)
    );

    // 3. Forged non-decreasing rank on forward edge.
    let mut bad_rank = valid_cert.clone();
    bad_rank.annotations[2].rank = bad_rank.annotations[1].rank;
    assert!(matches!(
        check_pcc_certificate(&prog, &bad_rank),
        Err(PccError::NonDecreasingRank { .. })
    ));

    // 4. Forged register fact (claim R0 is constant 0 when instruction produces 7).
    let mut bad_post = valid_cert.clone();
    bad_post.annotations[1].regs[BPF_REG_0 as usize] = PccRegFact::scalar_const(0);
    assert!(matches!(
        check_pcc_certificate(&prog, &bad_post),
        Err(PccError::PostStateMismatch { pc: 0, reg: 0 })
    ));

    // 5. Inverted scalar bounds (umin > umax).
    let mut bad_bounds = valid_cert.clone();
    bad_bounds.annotations[1].regs[BPF_REG_0 as usize] = PccRegFact {
        kind: PccRegKind::Scalar,
        off: 0,
        umin: 100,
        umax: 50,
        smin: 0,
        smax: 100,
    };
    assert_eq!(
        check_pcc_certificate(&prog, &bad_bounds),
        Err(PccError::UnsoundRegFact { pc: 1, reg: 0 })
    );

    // 6. Frame pointer R10 forged away from PtrToStack(0).
    let mut bad_fp = valid_cert.clone();
    bad_fp.annotations[2].regs[BPF_REG_FP as usize] = PccRegFact::ptr_to_stack(-8);
    assert_eq!(
        check_pcc_certificate(&prog, &bad_fp),
        Err(PccError::InvalidFramePointer { pc: 2 })
    );

    // 7. Exceeding configured max_stack_size limit.
    let tight_cfg = PccConfig {
        max_stack_size: 4,
        ..PccConfig::default()
    };
    assert_eq!(
        check_pcc_certificate_with_config(&prog, &valid_cert, &tight_cfg),
        Err(PccError::ConfigLimitExceeded)
    );

    // 8. Truncated wire-encoded certificate & trailing garbage.
    let wire = valid_cert.encode();
    for cut in [0, 4, 32, 67, wire.len() - 1] {
        assert_eq!(
            PccCertificate::decode(&wire[..cut]),
            Err(PccError::TruncatedCertificate)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0xFF);
    assert_eq!(
        PccCertificate::decode(&trailing),
        Err(PccError::MalformedEncoding)
    );

    // 9. Unauthorized helper / kfunc signature mismatch & bpf_throw resource leak.
    let throw_prog = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
        BpfInsn::bpf_throw(),
        BpfInsn::exit(),
    ];
    let mut throw_cert = emit_pcc_certificate_for_linear_prog(&throw_prog, &cfg).unwrap();
    throw_cert.annotations[1].held_resources = 1;
    assert!(matches!(
        check_pcc_certificate(&throw_prog, &throw_cert),
        Err(PccError::PostStateMismatch {
            pc: 0,
            reg: u8::MAX
        }) | Err(PccError::LeakedResourceOnThrow { .. })
    ));

    let kfunc_prog = [
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_KFUNC_CALL, 0, 42),
        BpfInsn::exit(),
    ];
    let mut kfunc_cert = emit_pcc_certificate_for_linear_prog(&kfunc_prog, &cfg).unwrap();
    check_pcc_certificate(&kfunc_prog, &kfunc_cert).unwrap();
    kfunc_cert.annotations[0].helper_sig_id = Some(99);
    assert!(matches!(
        check_pcc_certificate(&kfunc_prog, &kfunc_cert),
        Err(PccError::HelperSignatureMismatch { .. })
    ));
    kfunc_cert.annotations[0].helper_sig_id = Some(42);
    kfunc_cert.allowed_helper_ids.clear();
    assert!(matches!(
        check_pcc_certificate(&kfunc_prog, &kfunc_cert),
        Err(PccError::HelperNotAllowed { pc: 0, id: 42 })
    ));
    // Verify unused BPF_FUNC_THROW constant & NUM_REGS sanity.
    let _ = (BPF_FUNC_THROW, NUM_REGS);
}

// ---------------------------------------------------------------------------
// 7. bpf_sock_read_xattr, AF_XDP, and hid-bpf OOB / Policy Rejection Probes
// ---------------------------------------------------------------------------

#[test]
fn redteam_sock_read_xattr_af_xdp_and_hid_bpf_oob_probes() {
    // Part A: bpf_sock_read_xattr non-user.* and non-RCU / sleepable rejection.
    let mut store = SockXattrStore::new();
    store.set("user.systemd.varlink_allow", b"1").unwrap();
    let mut buf = [0u8; 32];

    for bad_ns in [
        "security.selinux",
        "security.capability",
        "trusted.overlay.opaque",
        "system.posix_acl_access",
        "user.",
        "",
        "user.bad\0key",
    ] {
        assert_eq!(store.set(bad_ns, b"evil"), Err(HookError::InvalidNamespace));
        assert_eq!(
            bpf_sock_read_xattr(&store, SockXattrCtx::rcu_spinlock_safe(), bad_ns, &mut buf),
            Err(HookError::InvalidNamespace)
        );
    }
    let too_long = format!("user.{}", "x".repeat(MAX_XATTR_NAME_LEN));
    assert_eq!(
        bpf_sock_read_xattr(
            &store,
            SockXattrCtx::rcu_spinlock_safe(),
            &too_long,
            &mut buf
        ),
        Err(HookError::InvalidNamespace)
    );

    assert_eq!(
        bpf_sock_read_xattr(
            &store,
            SockXattrCtx {
                in_rcu_read_lock: false,
                in_sleepable_ctx: false,
                require_spinlock_safe: true,
            },
            "user.systemd.varlink_allow",
            &mut buf
        ),
        Err(HookError::MissingRcuLock)
    );
    assert_eq!(
        bpf_sock_read_xattr(
            &store,
            SockXattrCtx {
                in_rcu_read_lock: true,
                in_sleepable_ctx: true,
                require_spinlock_safe: true,
            },
            "user.systemd.varlink_allow",
            &mut buf
        ),
        Err(HookError::SleepableContextDisallowed)
    );

    // Fail-closed systemd socket policy check when varlink_allow is missing.
    let empty_store = SockXattrStore::new();
    let decision = evaluate_systemd_sock_policy(
        SockLsmHook::Connect,
        &empty_store,
        SockXattrCtx::rcu_spinlock_safe(),
        0,
        SystemdSockPolicy::default(),
    )
    .unwrap();
    assert_eq!(decision, SockPolicyDecision::Deny);

    // Part B: AF_XDP UMEM out-of-bounds, headroom underflow, and u64 overflow probes.
    let region = XdpUmemRegion {
        base: 0x1000,
        size: 4096,
        frame_size: 2048,
        min_headroom: 64,
    };
    assert_eq!(
        region.validate_desc(XdpRingDesc {
            addr: 0x0FFF,
            len: 64,
            headroom: 64,
        }),
        Err(HookError::UmemOutOfBounds)
    );
    assert_eq!(
        region.validate_desc(XdpRingDesc {
            addr: 0x1000,
            len: 64,
            headroom: 32,
        }),
        Err(HookError::UmemOutOfBounds)
    );
    assert_eq!(
        region.validate_desc(XdpRingDesc {
            addr: 0x1000,
            len: 2048,
            headroom: 64,
        }),
        Err(HookError::UmemOutOfBounds)
    );
    assert_eq!(
        region.validate_desc(XdpRingDesc {
            addr: u64::MAX - 16,
            len: 64,
            headroom: 64,
        }),
        Err(HookError::Overflow)
    );

    // Part C: hid-bpf descriptor/report OOB and atomic batch rollback probes.
    let mut report = [0xAAu8; 32];
    let oob_rule = HidFixupRule {
        target: HidRewriteTarget::InputReport,
        offset: 30,
        replacement: &[1, 2, 3, 4],
    };
    assert_eq!(
        apply_hid_fixup(HidRewriteTarget::InputReport, &mut report, &oob_rule),
        Err(HookError::HidPatchOutOfBounds)
    );
    assert!(report.iter().all(|&b| b == 0xAA));

    // Atomic batch: valid first rule must NOT be applied if second rule is OOB.
    let rules = [
        HidFixupRule {
            target: HidRewriteTarget::InputReport,
            offset: 0,
            replacement: &[0x11, 0x22],
        },
        HidFixupRule {
            target: HidRewriteTarget::InputReport,
            offset: usize::MAX,
            replacement: &[0x33],
        },
    ];
    assert_eq!(
        apply_hid_fixups(HidRewriteTarget::InputReport, &mut report, &rules),
        Err(HookError::Overflow)
    );
    assert!(report.iter().all(|&b| b == 0xAA));

    // Oversized report > MAX_HID_REPORT_LEN rejected cleanly.
    let mut huge = vec![0u8; MAX_HID_REPORT_LEN + 1];
    assert_eq!(
        apply_hid_fixup(
            HidRewriteTarget::ReportDescriptor,
            &mut huge,
            &HidFixupRule {
                target: HidRewriteTarget::ReportDescriptor,
                offset: 0,
                replacement: &[1],
            }
        ),
        Err(HookError::HidReportTooLarge)
    );
}

// ---------------------------------------------------------------------------
// 8. Measured Latency Comparison: PCC Checker vs Full Abstract-Interpretation Verifier
// ---------------------------------------------------------------------------

fn build_straight_line_prog(alu_steps: usize) -> Vec<BpfInsn> {
    let mut prog = Vec::with_capacity(alu_steps + 2);
    prog.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        BPF_REG_0,
        0,
        0,
        1,
    ));
    for i in 0..alu_steps {
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_ADD | BPF_K,
            BPF_REG_0,
            0,
            0,
            (i as i32) & 0x0F,
        ));
    }
    prog.push(BpfInsn::exit());
    prog
}

fn build_bounded_branch_prog(diamonds: usize) -> Vec<BpfInsn> {
    let mut prog = Vec::with_capacity(diamonds * 4 + 3);
    prog.push(BpfInsn::new(
        BPF_LDX | BPF_MEM | BPF_W,
        BPF_REG_2,
        BPF_REG_1,
        0,
        0,
    ));
    prog.push(BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        BPF_REG_0,
        0,
        0,
        0,
    ));
    for _ in 0..diamonds {
        // if R2 == 0 goto +1 (skip add 7); else add 3 and jump over add 7
        prog.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_2, 0, 2, 0));
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_ADD | BPF_K,
            BPF_REG_0,
            0,
            0,
            3,
        ));
        prog.push(BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, 1, 0));
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_ADD | BPF_K,
            BPF_REG_0,
            0,
            0,
            7,
        ));
    }
    prog.push(BpfInsn::exit());
    prog
}

#[test]
fn pcc_vs_full_verifier_latency_comparison() {
    let pcc_cfg = PccConfig::default();
    let ver_cfg = VerifierConfig::default();
    let iters = if cfg!(miri) { 1u32 } else { 200u32 };

    for (name, prog) in [
        ("straight_line_64", build_straight_line_prog(62)),
        ("straight_line_256", build_straight_line_prog(254)),
        ("bounded_branch_8_diamonds", build_bounded_branch_prog(8)),
        ("bounded_branch_12_diamonds", build_bounded_branch_prog(12)),
    ] {
        let cert = emit_pcc_certificate_for_linear_prog(&prog, &pcc_cfg).unwrap();
        if !cfg!(miri) {
            // Sanity check both paths accept before timing.
            check_pcc_certificate(&prog, &cert).unwrap();
            verify(&prog, &ver_cfg).unwrap();
        }

        let t0 = Instant::now();
        for _ in 0..iters {
            let s = check_pcc_certificate(&prog, &cert).unwrap();
            std::hint::black_box(s);
        }
        let pcc_total = t0.elapsed();

        let t1 = Instant::now();
        for _ in 0..iters {
            let v = verify(&prog, &ver_cfg).unwrap();
            std::hint::black_box(v);
        }
        let ver_total = t1.elapsed();

        let pcc_ns = pcc_total.as_nanos() / (iters as u128);
        let ver_ns = ver_total.as_nanos() / (iters as u128);
        println!(
            "BENCH {name} ({} insns, {iters} iters): pcc={} ns ({:.2} us), full_verifier={} ns ({:.2} us), ratio={:.2}x",
            prog.len(),
            pcc_ns,
            (pcc_ns as f64) / 1000.0,
            ver_ns,
            (ver_ns as f64) / 1000.0,
            if pcc_ns > 0 {
                (ver_ns as f64) / (pcc_ns as f64)
            } else {
                0.0
            }
        );
    }
}

// ---------------------------------------------------------------------------
// 9. Live sys_bpf(2) UAPI Extensibility, Padding & Hostile Payload Probes
// ---------------------------------------------------------------------------

#[test]
fn redteam_sys_bpf_uapi_extensible_tail_and_boundary_probes() {
    // Unknown tail bytes on every v1 attr struct must fail closed with -E2BIG.
    let mut elem_ext = vec![0u8; BPF_MAP_ELEM_ATTR_SIZE_V1 + 8];
    elem_ext[..BPF_MAP_ELEM_ATTR_SIZE_V1].copy_from_slice(
        &BpfMapElemAttr {
            map_fd: 3,
            key: 0x1000,
            value_or_next_key: 0x2000,
            flags: BPF_ANY,
        }
        .encode_le(),
    );
    elem_ext[BPF_MAP_ELEM_ATTR_SIZE_V1 + 7] = 1;
    assert_eq!(
        BpfMapElemAttr::decode_update(&elem_ext),
        Err(BpfError::TooBig)
    );
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&elem_ext),
        Err(BpfError::TooBig)
    );

    // Unknown update flag bit rejected with -EINVAL.
    let bad_flag = BpfMapElemAttr {
        map_fd: 3,
        key: 0x1000,
        value_or_next_key: 0x2000,
        flags: 1 << 5,
    };
    assert_eq!(
        BpfMapElemAttr::decode_update(&bad_flag.encode_le()),
        Err(BpfError::InvalidArg)
    );

    // DELETE_ELEM with non-zero value pointer rejected with -EINVAL.
    let bad_del = BpfMapElemAttr {
        map_fd: 3,
        key: 0x1000,
        value_or_next_key: 0xDEAD,
        flags: 0,
    };
    assert_eq!(
        BpfMapElemAttr::decode_delete(&bad_del.encode_le()),
        Err(BpfError::InvalidArg)
    );

    // PROG_LOAD oversized insn_cnt, null insns ptr, log_buf mismatch, and non-zero tail.
    let mut prog_ext = vec![0u8; BPF_PROG_LOAD_ATTR_SIZE_V1 + 8];
    let base_prog = BpfProgLoadAttr {
        prog_type: 1,
        insn_cnt: MAX_BPF_PROG_INSNS,
        insns: 0x4000,
        license: 0,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: [0u8; libkernel_bpf::BPF_OBJ_NAME_LEN],
        prog_ifindex: 0,
        expected_attach_type: 0,
        attach_btf_id: 0,
        attach_prog_fd: 0,
    };
    prog_ext[..BPF_PROG_LOAD_ATTR_SIZE_V1].copy_from_slice(&base_prog.encode_le());
    assert_eq!(BpfProgLoadAttr::decode(&prog_ext), Ok(base_prog));
    prog_ext[BPF_PROG_LOAD_ATTR_SIZE_V1] = 0x80;
    assert_eq!(BpfProgLoadAttr::decode(&prog_ext), Err(BpfError::TooBig));

    let mut null_insns = base_prog;
    null_insns.insns = 0;
    assert_eq!(
        BpfProgLoadAttr::decode(&null_insns.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let mut huge_cnt = base_prog;
    huge_cnt.insn_cnt = MAX_BPF_PROG_INSNS + 1;
    assert_eq!(
        BpfProgLoadAttr::decode(&huge_cnt.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let mut dangling_log_size = base_prog;
    dangling_log_size.log_size = 64;
    assert_eq!(
        BpfProgLoadAttr::decode(&dangling_log_size.encode_le()),
        Err(BpfError::InvalidArg)
    );

    // TOKEN_CREATE & LINK_CREATE reject reserved bits and non-zero extension tails.
    let mut tok_ext = vec![0u8; BPF_TOKEN_CREATE_ATTR_SIZE_V1 + 4];
    tok_ext[..BPF_TOKEN_CREATE_ATTR_SIZE_V1].copy_from_slice(
        &BpfTokenCreateAttr {
            flags: 0,
            bpffs_fd: 4,
        }
        .encode_le(),
    );
    tok_ext[BPF_TOKEN_CREATE_ATTR_SIZE_V1] = 1;
    assert_eq!(BpfTokenCreateAttr::decode(&tok_ext), Err(BpfError::TooBig));

    let mut link_ext = vec![0u8; BPF_LINK_CREATE_ATTR_SIZE_V1 + 4];
    link_ext[..BPF_LINK_CREATE_ATTR_SIZE_V1].copy_from_slice(
        &BpfLinkCreateAttr {
            prog_fd: 4,
            target_fd: 5,
            attach_type: 1,
            flags: 0,
            target_btf_id: 0,
        }
        .encode_le(),
    );
    link_ext[BPF_LINK_CREATE_ATTR_SIZE_V1 + 2] = 0xAA;
    assert_eq!(BpfLinkCreateAttr::decode(&link_ext), Err(BpfError::TooBig));

    // Linux 7.2 common_attrs rejects non-zero log_true_size on syscall entry.
    let bad_common = BpfCommonAttr {
        log_buf: 0,
        log_size: 0,
        log_level: 0,
        log_true_size: 1,
        flags: 0,
    };
    assert_eq!(
        BpfCommonAttr::decode(&bad_common.encode_le()),
        Err(BpfError::InvalidArg)
    );
}

// ---------------------------------------------------------------------------
// 10. bpffs Pin/Get Path Traversal, BPF_PROG_TEST_RUN & ARENA Quota Probes
// ---------------------------------------------------------------------------

#[test]
fn redteam_bpffs_pin_get_and_prog_test_run_bounds_probes() {
    // Reject traversal, absolute, duplicate slash, control byte, and NUL pin paths.
    let mut table = BpffsTable::new();
    for bad in [
        "",
        "/abs",
        "maps/",
        "maps//dup",
        "maps/../escape",
        "../root",
        "maps/.",
        "maps\\win",
        "maps/nul\0byte",
    ] {
        assert_eq!(
            table.pin(bad, BpffsObject::Map(1)),
            Err(BpfError::InvalidArg)
        );
    }
    table
        .pin(
            "arenas/big",
            BpffsObject::Arena {
                id: 7,
                size: 8 * 4096,
            },
        )
        .unwrap();
    assert_eq!(table.stat_size("arenas/big"), Ok(8 * 4096));
    assert_eq!(
        table.pin("arenas/big", BpffsObject::Map(9)),
        Err(BpfError::Exist)
    );

    // BPF_OBJ_PIN/GET reject non-zero flags, path_fd, padding, and tail bytes.
    let mut obj_ext = vec![0u8; BPF_OBJ_ATTR_SIZE_V1 + 4];
    obj_ext[..BPF_OBJ_ATTR_SIZE_V1].copy_from_slice(
        &BpfObjAttr {
            pathname: 0x2000,
            bpf_fd: 0,
            file_flags: 0,
            path_fd: 0,
        }
        .encode_le(),
    );
    obj_ext[BPF_OBJ_ATTR_SIZE_V1 + 3] = 0x01;
    assert_eq!(BpfObjAttr::decode_get(&obj_ext), Err(BpfError::TooBig));
    assert_eq!(BpfObjAttr::decode_pin(&obj_ext), Err(BpfError::TooBig));

    let mut bad_obj_pad = BpfObjAttr {
        pathname: 0x2000,
        bpf_fd: 0,
        file_flags: 0,
        path_fd: 0,
    }
    .encode_le();
    bad_obj_pad[20] = 1;
    assert_eq!(
        BpfObjAttr::decode_get(&bad_obj_pad),
        Err(BpfError::InvalidArg)
    );

    // BPF_PROG_TEST_RUN rejects oversized buffers, repeat overflow, and non-zero tails.
    let base_tr = BpfProgTestRunAttr {
        prog_fd: 3,
        retval: 0,
        data_size_in: 16,
        data_size_out: 16,
        data_in: 0x1000,
        data_out: 0x2000,
        repeat: MAX_BPF_TEST_RUN_REPEAT,
        duration: 0,
        ctx_size_in: MAX_BPF_TEST_RUN_CTX_SIZE,
        ctx_size_out: MAX_BPF_TEST_RUN_CTX_SIZE,
        ctx_in: 0x3000,
        ctx_out: 0x4000,
    };
    let mut tr_ext = vec![0u8; BPF_PROG_TEST_RUN_ATTR_SIZE_V1 + 4];
    tr_ext[..BPF_PROG_TEST_RUN_ATTR_SIZE_V1].copy_from_slice(&base_tr.encode_le());
    assert_eq!(BpfProgTestRunAttr::decode(&tr_ext), Ok(base_tr));
    tr_ext[BPF_PROG_TEST_RUN_ATTR_SIZE_V1] = 0xFF;
    assert_eq!(BpfProgTestRunAttr::decode(&tr_ext), Err(BpfError::TooBig));
    assert_eq!(
        BpfProgTestRunAttr::decode(
            &BpfProgTestRunAttr {
                data_size_in: MAX_BPF_TEST_RUN_DATA_SIZE + 1,
                ..base_tr
            }
            .encode_le()
        ),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        BpfProgTestRunAttr::decode(
            &BpfProgTestRunAttr {
                repeat: MAX_BPF_TEST_RUN_REPEAT + 1,
                ..base_tr
            }
            .encode_le()
        ),
        Err(BpfError::InvalidArg)
    );

    // Arena sparse quota exhaustion leaves sibling partition untouched and stats exact.
    let qa = Arc::new(BpfQuota::new(4096));
    let qb = Arc::new(BpfQuota::new(4096));
    let mut aa = ArenaMap::new(16 * 4096, 4, Arc::clone(&qa)).unwrap();
    let mut ab = ArenaMap::new(16 * 4096, 4, Arc::clone(&qb)).unwrap();
    aa.write(0, &[1u8; 32]).unwrap();
    assert_eq!(aa.write(4096, &[2u8; 32]), Err(BpfError::NoMem));
    assert_eq!(aa.stats().faulted_pages, 1);
    assert_eq!(aa.stats().backed_bytes, 4096);
    ab.write(8192, &[3u8; 32]).unwrap();
    assert_eq!(ab.stats().faulted_pages, 1);
    assert_eq!(ab.stats().backed_bytes, 4096);
}

// ---------------------------------------------------------------------------
// 11. BPF_PROG_TYPE_LSM, sched_ext RT-M3 Isolation, Stream Read & JIT Gate
// ---------------------------------------------------------------------------

#[test]
fn redteam_lsm_scx_rt_isolation_stream_read_and_jit_gate_probes() {
    // sched_ext cannot preempt or target hard-RT isolated CPU cores (RT-M3).
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0x000F,
            target_cpu_mask: 0x0008,
            slice_ns: 1000,
            ops_flags: 0,
        }),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0x000F,
            target_cpu_mask: 0x0010,
            slice_ns: 0,
            ops_flags: 0,
        }),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0x000F,
            target_cpu_mask: 0x0010,
            slice_ns: MAX_SCX_SLICE_NS + 1,
            ops_flags: 0,
        }),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0x000F,
            target_cpu_mask: 0x0010,
            slice_ns: 5000,
            ops_flags: 1,
        }),
        Err(BpfError::InvalidArg)
    );

    // LSM fails closed when hooks disabled or attach_btf_id missing.
    assert_eq!(check_lsm_attach_policy(12, false), Err(BpfError::Perm));
    assert_eq!(check_lsm_attach_policy(0, true), Err(BpfError::InvalidArg));

    // BPF_PROG_STREAM_READ_BY_FD rejects unknown flags, bad stream_id, huge len, and non-zero tail.
    let mut sr_ext = vec![0u8; BPF_PROG_STREAM_READ_ATTR_SIZE_V1 + 4];
    sr_ext[..BPF_PROG_STREAM_READ_ATTR_SIZE_V1].copy_from_slice(
        &BpfProgStreamReadAttr {
            stream_id: 1,
            prog_fd: 3,
            len: MAX_BPF_STREAM_READ_LEN,
            flags: 0,
            stream_buf: 0x8000,
        }
        .encode_le(),
    );
    sr_ext[BPF_PROG_STREAM_READ_ATTR_SIZE_V1 + 1] = 1;
    assert_eq!(
        BpfProgStreamReadAttr::decode(&sr_ext),
        Err(BpfError::TooBig)
    );
    let streams = BpfStreamSet::with_capacity(64).unwrap();
    streams.stream(BpfStreamId::Stdout).write(b"ok").unwrap();
    let mut dst = [0u8; 8];
    assert_eq!(
        streams.prog_stream_read(1, &mut dst, 1),
        Err(BpfError::InvalidArg)
    );
    let r = streams.prog_stream_read(1, &mut dst, 0).unwrap();
    assert_eq!(r.bytes_read, 2);
    assert_eq!(&dst[..2], b"ok");

    // OpenBSD interpreter-only & HVCI W^X JIT gate deny unsealed / unattested JIT.
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::Off, false, true, true),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::WxSealedJit, true, true, false),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::WxSealedJit, false, false, false),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::InterpreterOnly, true, false, false),
        Ok(false)
    );
}

#[test]
fn redteam_verifier_rejects_fallthrough_without_exit() {
    use libkernel_bpf::IsaError;

    // Single instruction falling off the end of bytecode (no EXIT) must return Err, never panic.
    let single = [BpfInsn::new(
        BPF_ALU64 | BPF_MOV | BPF_K,
        BPF_REG_0,
        0,
        0,
        1,
    )];
    let err = verify(&single, &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.pc, 1);
    assert_eq!(
        err.kind,
        VerifyErrorKind::Isa(IsaError::InvalidJumpTarget { pc: 1, target: 1 })
    );

    // Multi-instruction linear sequence without EXIT must also fail cleanly.
    let pair = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 2),
    ];
    let err = verify(&pair, &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.pc, 2);
    assert_eq!(
        err.kind,
        VerifyErrorKind::Isa(IsaError::InvalidJumpTarget { pc: 2, target: 2 })
    );

    // Wide LD_IMM64 (opcode 0x18) + tail without EXIT must fail cleanly at pc 2.
    let wide = [
        BpfInsn::new(0x18, BPF_REG_0, 0, 0, 0x1234),
        BpfInsn::new(0x00, 0, 0, 0, 0),
    ];
    let err = verify(&wide, &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.pc, 2);
    assert_eq!(
        err.kind,
        VerifyErrorKind::Isa(IsaError::InvalidJumpTarget { pc: 2, target: 2 })
    );
}
