use vstd::prelude::*;

verus! {

/// Model of [`ZfsArcCache`] / [`ZfsArc`] adaptive replacement state with pinned dirty TXG blocks.
pub ghost struct ZfsArcState {
    pub cap: nat,
    pub p: nat,
    pub t1: Set<nat>,
    pub b1: Set<nat>,
    pub t2: Set<nat>,
    pub b2: Set<nat>,
    pub pinned: Set<nat>,
}

pub open spec fn arc_invariant(s: ZfsArcState) -> bool {
    s.cap > 0
        && 0 <= s.p <= s.cap
        && s.t1.disjoint(s.t2)
        && s.t1.disjoint(s.b1)
        && s.t1.disjoint(s.b2)
        && s.t2.disjoint(s.b1)
        && s.t2.disjoint(s.b2)
        && s.b1.disjoint(s.b2)
        && s.t1.len() + s.t2.len() <= s.cap
        && s.t1.len() + s.b1.len() + s.t2.len() + s.b2.len() <= 2 * s.cap
        && s.pinned.subset_of(s.t1.union(s.t2))
}

pub open spec fn arc_init(cap: nat) -> ZfsArcState {
    ZfsArcState {
        cap,
        p: cap / 2,
        t1: Set::empty(),
        b1: Set::empty(),
        t2: Set::empty(),
        b2: Set::empty(),
        pinned: Set::empty(),
    }
}

pub open spec fn arc_pin_dirty_txg_block(s: ZfsArcState, key: nat) -> ZfsArcState {
    ZfsArcState {
        pinned: s.pinned.insert(key),
        ..s
    }
}

pub open spec fn arc_unpin_txg_block(s: ZfsArcState, key: nat) -> ZfsArcState {
    ZfsArcState {
        pinned: s.pinned.remove(key),
        ..s
    }
}

pub open spec fn arc_promote_mru_to_mfu(s: ZfsArcState, key: nat) -> ZfsArcState {
    ZfsArcState {
        t1: s.t1.remove(key),
        t2: s.t2.insert(key),
        ..s
    }
}

pub open spec fn arc_adapt_p_ghost_hit(s: ZfsArcState, key: nat) -> ZfsArcState {
    let next_p: nat = if s.b1.contains(key) {
        if s.p + 1 <= s.cap { s.p + 1 } else { s.cap }
    } else if s.b2.contains(key) {
        if s.p > 0 { (s.p - 1) as nat } else { 0 }
    } else {
        s.p
    };
    ZfsArcState {
        p: next_p,
        b1: s.b1.remove(key),
        b2: s.b2.remove(key),
        ..s
    }
}

/// Evict a single unpinned resident block `victim` from `t1 -> b1` or `t2 -> b2`
/// (optionally trimming one ghost entry from `ghost_trim` if the combined ARC
/// directory is at `2 * cap`), preserving every pinned dirty TXG block.
pub open spec fn arc_evict_unpinned_for_miss(
    s: ZfsArcState,
    victim: nat,
    evict_from_t1: bool,
    trim_b1_victim: Option<nat>,
    trim_b2_victim: Option<nat>,
) -> ZfsArcState {
    let trimmed_b1 = match trim_b1_victim {
        Some(g) => s.b1.remove(g),
        None => s.b1,
    };
    let trimmed_b2 = match trim_b2_victim {
        Some(g) => s.b2.remove(g),
        None => s.b2,
    };
    if evict_from_t1 {
        ZfsArcState {
            t1: s.t1.remove(victim),
            b1: trimmed_b1.insert(victim),
            b2: trimmed_b2,
            ..s
        }
    } else {
        ZfsArcState {
            t2: s.t2.remove(victim),
            b1: trimmed_b1,
            b2: trimmed_b2.insert(victim),
            ..s
        }
    }
}

pub open spec fn arc_insert_mru(s: ZfsArcState, key: nat) -> ZfsArcState {
    ZfsArcState {
        t1: s.t1.insert(key),
        ..s
    }
}

pub proof fn lemma_arc_init_invariant(cap: nat)
    requires
        cap > 0,
    ensures
        arc_invariant(arc_init(cap)),
{
    let s = arc_init(cap);
    assert(s.t1.len() == 0);
    assert(s.b1.len() == 0);
    assert(s.t2.len() == 0);
    assert(s.b2.len() == 0);
    assert(s.pinned.len() == 0);
}

pub proof fn lemma_arc_pin_unpin_preserves_invariant(s: ZfsArcState, key: nat)
    requires
        arc_invariant(s),
        s.t1.contains(key) || s.t2.contains(key),
    ensures
        arc_invariant(arc_pin_dirty_txg_block(s, key)),
        arc_invariant(arc_unpin_txg_block(arc_pin_dirty_txg_block(s, key), key)),
{
    let sp = arc_pin_dirty_txg_block(s, key);
    assert(sp.pinned.subset_of(sp.t1.union(sp.t2)));
    let su = arc_unpin_txg_block(sp, key);
    assert(su.pinned.subset_of(su.t1.union(su.t2)));
}

pub proof fn lemma_arc_promote_mru_preserves_invariant_and_pins(s: ZfsArcState, key: nat)
    requires
        arc_invariant(s),
        s.t1.contains(key),
    ensures
        arc_invariant(arc_promote_mru_to_mfu(s, key)),
        s.pinned.subset_of(arc_promote_mru_to_mfu(s, key).t1.union(arc_promote_mru_to_mfu(s, key).t2)),
{
    let post = arc_promote_mru_to_mfu(s, key);
    assert(!s.t2.contains(key));
    assert(post.t1.len() == s.t1.len() - 1);
    assert(post.t2.len() == s.t2.len() + 1);
    assert(post.t1.union(post.t2) =~= s.t1.union(s.t2));
}

pub proof fn lemma_arc_pinned_blocks_cannot_be_evicted(
    s: ZfsArcState,
    victim: nat,
    evict_from_t1: bool,
    trim_b1_victim: Option<nat>,
    trim_b2_victim: Option<nat>,
)
    requires
        arc_invariant(s),
        s.t1.len() + s.t2.len() == s.cap,
        if evict_from_t1 { s.t1.contains(victim) } else { s.t2.contains(victim) },
        !s.pinned.contains(victim),
        match trim_b1_victim {
            Some(g) => s.b1.contains(g) && g != victim,
            None => true,
        },
        match trim_b2_victim {
            Some(g) => s.b2.contains(g) && g != victim,
            None => true,
        },
        // Ghost list budget: if directory already holds 2 * cap entries, at least one ghost
        // entry is trimmed to maintain |T1| + |B1| + |T2| + |B2| <= 2 * cap.
        s.t1.len() + s.b1.len() + s.t2.len() + s.b2.len() < 2 * s.cap
            || trim_b1_victim.is_some()
            || trim_b2_victim.is_some(),
    ensures
        ({
            let post = arc_evict_unpinned_for_miss(
                s,
                victim,
                evict_from_t1,
                trim_b1_victim,
                trim_b2_victim,
            );
            arc_invariant(post)
                && post.t1.len() + post.t2.len() == s.cap - 1
                && s.pinned.subset_of(post.t1.union(post.t2))
        }),
{
    let post = arc_evict_unpinned_for_miss(
        s,
        victim,
        evict_from_t1,
        trim_b1_victim,
        trim_b2_victim,
    );
    assert(post.t1.disjoint(post.t2));
    assert(post.t1.disjoint(post.b1));
    assert(post.t1.disjoint(post.b2));
    assert(post.t2.disjoint(post.b1));
    assert(post.t2.disjoint(post.b2));
    assert(post.b1.disjoint(post.b2));
    assert(post.pinned.subset_of(post.t1.union(post.t2)));
}

pub proof fn lemma_arc_all_pinned_fail_closed_no_eviction(s: ZfsArcState)
    requires
        arc_invariant(s),
        s.t1.len() + s.t2.len() == s.cap,
        s.t1.union(s.t2).subset_of(s.pinned),
    ensures
        !(exists|v: nat| (s.t1.contains(v) || s.t2.contains(v)) && !s.pinned.contains(v)),
{
}

pub proof fn lemma_arc_miss_insert_preserves_bounds_and_pinned(
    s: ZfsArcState,
    key: nat,
)
    requires
        arc_invariant(s),
        !s.t1.contains(key),
        !s.t2.contains(key),
        s.t1.len() + s.t2.len() < s.cap,
        s.t1.len() + s.b1.len() + s.t2.len() + s.b2.len() < 2 * s.cap || s.b1.contains(key) || s.b2.contains(key),
    ensures
        ({
            let adapted = arc_adapt_p_ghost_hit(s, key);
            let post = arc_insert_mru(adapted, key);
            arc_invariant(post)
                && post.t1.len() + post.b1.len() + post.t2.len() + post.b2.len() <= 2 * post.cap
                && post.t1.len() + post.t2.len() <= post.cap
                && 0 <= post.p <= post.cap
                && s.pinned.subset_of(post.t1.union(post.t2))
        }),
{
    let adapted = arc_adapt_p_ghost_hit(s, key);
    let post = arc_insert_mru(adapted, key);
    assert(0 <= adapted.p <= s.cap);
    assert(post.t1.len() == s.t1.len() + 1);
    assert(post.pinned.subset_of(post.t1.union(post.t2)));
}

/// Lifecycle phase of a TXG slot inside [`TxgCoordinator`].
pub ghost enum TxgCoordPhase {
    Idle,
    Open,
    Quiescing,
    Syncing,
    Committed,
}

pub open spec fn phase_rank(p: TxgCoordPhase) -> nat {
    match p {
        TxgCoordPhase::Idle => 0,
        TxgCoordPhase::Open => 1,
        TxgCoordPhase::Quiescing => 2,
        TxgCoordPhase::Syncing => 3,
        TxgCoordPhase::Committed => 4,
    }
}

/// Abstract state of [`TxgCoordinator`] modeling 3-phase rollover and `abort_sync` rollback.
pub ghost struct TxgCoordModel {
    pub open_txg: nat,
    pub quiescing_txg: Option<nat>,
    pub syncing_txg: Option<nat>,
    pub committed_txg: nat,
    pub q_phase: TxgCoordPhase,
    pub open_writers: nat,
    pub open_dirty: nat,
    pub syncing_writers: nat,
    pub syncing_dirty: nat,
}

pub open spec fn txg_coord_invariant(m: TxgCoordModel) -> bool {
    m.committed_txg < m.open_txg
        && match m.quiescing_txg {
            Some(q) => m.committed_txg < q && q < m.open_txg && match m.syncing_txg {
                Some(s) => m.committed_txg < s && s < q && m.q_phase == TxgCoordPhase::Syncing,
                None => m.q_phase == TxgCoordPhase::Quiescing,
            },
            None => match m.syncing_txg {
                Some(s) => m.committed_txg < s && s < m.open_txg && m.q_phase == TxgCoordPhase::Syncing,
                None => m.q_phase == TxgCoordPhase::Open || m.q_phase == TxgCoordPhase::Committed || m.q_phase == TxgCoordPhase::Idle,
            },
        }
        && (m.syncing_txg.is_some() ==> m.syncing_writers == 0)
}

pub open spec fn coord_begin_quiesce(m: TxgCoordModel) -> TxgCoordModel {
    TxgCoordModel {
        open_txg: m.open_txg + 1,
        quiescing_txg: Some(m.open_txg),
        q_phase: TxgCoordPhase::Quiescing,
        open_writers: 0,
        open_dirty: 0,
        ..m
    }
}

pub open spec fn coord_start_sync(m: TxgCoordModel, dirty_count: nat) -> TxgCoordModel {
    TxgCoordModel {
        quiescing_txg: None,
        syncing_txg: m.quiescing_txg,
        q_phase: TxgCoordPhase::Syncing,
        syncing_writers: 0,
        syncing_dirty: dirty_count,
        ..m
    }
}

pub open spec fn coord_complete_sync(m: TxgCoordModel) -> TxgCoordModel {
    TxgCoordModel {
        syncing_txg: None,
        committed_txg: m.syncing_txg.unwrap(),
        q_phase: TxgCoordPhase::Committed,
        syncing_dirty: 0,
        ..m
    }
}

/// Clean rollback on [`TxgCoordinator::abort_sync`]: restores `open_txg = q_txg` when the
/// speculative `q_txg + 1` slot has no writers/dirty ops, otherwise releases `q_txg` to `Idle`,
/// leaving `committed_txg` strictly untouched.
pub open spec fn coord_abort_sync(m: TxgCoordModel) -> TxgCoordModel {
    let q = m.syncing_txg.unwrap();
    if m.open_txg == q + 1 && m.open_writers == 0 && m.open_dirty == 0 {
        TxgCoordModel {
            open_txg: q,
            syncing_txg: None,
            q_phase: TxgCoordPhase::Open,
            syncing_writers: 0,
            syncing_dirty: 0,
            ..m
        }
    } else {
        TxgCoordModel {
            syncing_txg: None,
            q_phase: TxgCoordPhase::Idle,
            syncing_writers: 0,
            syncing_dirty: 0,
            ..m
        }
    }
}

pub proof fn lemma_txg_phase_monotone_commit_cycle(m0: TxgCoordModel, dirty_count: nat)
    requires
        txg_coord_invariant(m0),
        m0.quiescing_txg.is_none(),
        m0.syncing_txg.is_none(),
        m0.q_phase == TxgCoordPhase::Open,
    ensures
        ({
            let m1 = coord_begin_quiesce(m0);
            let m2 = coord_start_sync(m1, dirty_count);
            let m3 = coord_complete_sync(m2);
            phase_rank(m0.q_phase) < phase_rank(m1.q_phase)
                && phase_rank(m1.q_phase) < phase_rank(m2.q_phase)
                && phase_rank(m2.q_phase) < phase_rank(m3.q_phase)
                && txg_coord_invariant(m1)
                && txg_coord_invariant(m2)
                && txg_coord_invariant(m3)
                && m3.committed_txg == m0.open_txg
        }),
{
}

pub proof fn lemma_txg_abort_sync_clean_rollback_and_recovery(m_sync: TxgCoordModel, dirty_count: nat)
    requires
        txg_coord_invariant(m_sync),
        m_sync.syncing_txg.is_some(),
        m_sync.quiescing_txg.is_none(),
    ensures
        ({
            let m_aborted = coord_abort_sync(m_sync);
            txg_coord_invariant(m_aborted)
                && m_aborted.committed_txg == m_sync.committed_txg
                && m_aborted.syncing_txg.is_none()
                && m_aborted.syncing_dirty == 0
                && m_aborted.syncing_writers == 0
                && m_aborted.committed_txg < m_aborted.open_txg
                && (m_aborted.q_phase == TxgCoordPhase::Open ==> ({
                    let m1 = coord_begin_quiesce(m_aborted);
                    let m2 = coord_start_sync(m1, dirty_count);
                    let m3 = coord_complete_sync(m2);
                    txg_coord_invariant(m3) && m3.committed_txg == m_aborted.open_txg
                }))
        }),
{
}

} // verus!
