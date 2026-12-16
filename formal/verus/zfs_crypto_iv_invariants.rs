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

} // verus!
