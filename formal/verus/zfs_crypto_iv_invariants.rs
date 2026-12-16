use vstd::prelude::*;

verus! {

pub struct CryptoCoord {
    pub salt: nat,
    pub txg: nat,
    pub obj_id: nat,
    pub blkid: nat,
    pub gen: nat,
}

pub open spec fn derive_iv(c: CryptoCoord) -> (nat, nat, nat, nat) {
    (c.txg, c.obj_id, c.blkid, c.gen)
}

pub open spec fn key_pair(c: CryptoCoord) -> (nat, (nat, nat, nat, nat)) {
    (c.salt, derive_iv(c))
}

pub proof fn lemma_distinct_txg_implies_distinct_salt_iv(a: CryptoCoord, b: CryptoCoord)
    requires
        a.txg != b.txg,
    ensures
        key_pair(a) != key_pair(b),
{
}

pub proof fn lemma_distinct_object_or_block_implies_distinct_salt_iv(a: CryptoCoord, b: CryptoCoord)
    requires
        a.obj_id != b.obj_id || a.blkid != b.blkid || a.gen != b.gen,
    ensures
        key_pair(a) != key_pair(b),
{
}

pub proof fn lemma_clone_write_never_reuses_snapshot_iv(
    snap_txg: nat,
    clone_txg: nat,
    snap_write: CryptoCoord,
    clone_write: CryptoCoord,
    used: Set<(nat, (nat, nat, nat, nat))>,
)
    requires
        snap_write.txg <= snap_txg,
        clone_txg > snap_txg,
        clone_write.txg == clone_txg,
        used.contains(key_pair(snap_write)),
        forall|k: (nat, (nat, nat, nat, nat))| used.contains(k) ==> k.1.0 <= snap_txg,
    ensures
        !used.contains(key_pair(clone_write)),
        key_pair(clone_write) != key_pair(snap_write),
{
}

// Model one IvNonceGenerator::next_salt_and_iv stream, including its
// one-past-the-end sentinel. This is independent of the abstract coordinates
// above: no assumption that arbitrary object coordinates fit in 96 bits.
pub open spec fn iv_limit() -> nat { 0x1_00000000_00000000_00000000 }
pub open spec fn salt_limit() -> nat { 0x1_00000000_00000000 }

pub open spec fn next_nonce(salt: nat, next: nat) -> Option<(nat, nat)> {
    if next < iv_limit() {
        Some((salt, next))
    } else if salt + 1 < salt_limit() {
        Some((salt + 1, 0nat))
    } else {
        None
    }
}

pub open spec fn precedes_cursor(used: Set<(nat, nat)>, salt: nat, next: nat) -> bool {
    forall|p: (nat, nat)| #[trigger] used.contains(p) ==>
        p.0 < salt || (p.0 == salt && p.1 < next)
}

pub proof fn lemma_nonce_stream_step(used: Set<(nat, nat)>, salt: nat, next: nat)
    requires
        salt < salt_limit(), next <= iv_limit(),
        precedes_cursor(used, salt, next),
    ensures
        next_nonce(salt, next).is_none() <==> salt + 1 == salt_limit() && next == iv_limit(),
        match next_nonce(salt, next) {
            None => true,
            Some(p) => !used.contains(p) && p.0 < salt_limit() && p.1 < iv_limit()
                && precedes_cursor(used.insert(p), p.0, p.1 + 1),
        },
{
    if let Some(p) = next_nonce(salt, next) {
        assert forall|q: (nat, nat)| #[trigger] used.insert(p).contains(q) implies
            q.0 < p.0 || (q.0 == p.0 && q.1 < p.1 + 1) by {
            if q != p { assert(used.contains(q)); }
        }
    }
}

} // verus!
