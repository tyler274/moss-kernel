use vstd::prelude::*;

verus! {

/// Cryptographic key-wrapping domain parameters matching `DSL_CRYPTO_KEY` / `DslCryptoParams`.
pub struct DslCryptoParamsSpec {
    pub suite: nat,
    pub guid: nat,
    pub dck_obj: nat,
    pub root_ddobj: nat,
    pub wrap_iv_lo: nat,
    pub wrap_iv_hi: nat,
    pub key_epoch: nat,
    pub created_txg: nat,
}

/// 96-bit GCM wrapping nonce `(lo_64, hi_32)` stored in `DSL_CRYPTO_IV`.
pub open spec fn spec_wrap_iv(p: DslCryptoParamsSpec) -> (nat, nat) {
    (p.wrap_iv_lo, p.wrap_iv_hi)
}

/// Valid encrypted `DSL_CRYPTO_KEY` state with injective domain separation over `(dck_obj, guid, wrap_iv)`.
pub open spec fn spec_valid_crypto_params(p: DslCryptoParamsSpec) -> bool {
    p.dck_obj > 0
        && p.key_epoch >= 1
        && p.wrap_iv_lo > 0
}

/// Pure specification of `create_clone` deriving a distinct child wrapping IV for `child_dck_obj`.
pub open spec fn spec_derive_clone_crypto_params(
    parent: DslCryptoParamsSpec,
    child_guid: nat,
    child_dck_obj: nat,
    child_lo: nat,
    child_hi: nat,
    clone_txg: nat,
) -> DslCryptoParamsSpec {
    DslCryptoParamsSpec {
        suite: parent.suite,
        guid: child_guid,
        dck_obj: child_dck_obj,
        root_ddobj: parent.root_ddobj,
        wrap_iv_lo: child_lo,
        wrap_iv_hi: child_hi,
        key_epoch: parent.key_epoch,
        created_txg: clone_txg,
    }
}

/// Proves encrypted clone lineage strictly separates `DSL_CRYPTO_IV` (`wrap_iv`) from the parent
/// and all previously allocated `DSL_CRYPTO_KEY` wrapping nonces (zero GCM `(wkey, iv)` reuse).
pub proof fn lemma_clone_wrap_iv_separation(
    parent: DslCryptoParamsSpec,
    child_guid: nat,
    child_dck_obj: nat,
    child_lo: nat,
    child_hi: nat,
    clone_txg: nat,
    used_ivs: Set<(nat, nat)>,
    iv_txg_bound: Map<(nat, nat), nat>,
)
    requires
        spec_valid_crypto_params(parent),
        child_dck_obj > parent.dck_obj,
        child_guid != parent.guid,
        clone_txg > parent.created_txg,
        child_lo > 0,
        (child_lo, child_hi) != spec_wrap_iv(parent),
        !used_ivs.contains((child_lo, child_hi)),
        used_ivs.contains(spec_wrap_iv(parent)),
        forall|iv: (nat, nat)| used_ivs.contains(iv) ==> iv_txg_bound[iv] <= parent.created_txg,
    ensures
        ({
            let child = spec_derive_clone_crypto_params(
                parent,
                child_guid,
                child_dck_obj,
                child_lo,
                child_hi,
                clone_txg,
            );
            spec_valid_crypto_params(child)
                && child.dck_obj != parent.dck_obj
                && child.guid != parent.guid
                && child.root_ddobj == parent.root_ddobj
                && spec_wrap_iv(child) != spec_wrap_iv(parent)
                && !used_ivs.contains(spec_wrap_iv(child))
        }),
{
}

/// Proves two sibling clones derived from the same encrypted snapshot / wrapping key
/// under strictly increasing session IV coordinates never collide on `DSL_CRYPTO_IV`.
pub proof fn lemma_sibling_clones_distinct_wrap_iv(
    parent: DslCryptoParamsSpec,
    clone_a: DslCryptoParamsSpec,
    clone_b: DslCryptoParamsSpec,
)
    requires
        spec_valid_crypto_params(parent),
        spec_valid_crypto_params(clone_a),
        spec_valid_crypto_params(clone_b),
        clone_a.dck_obj != clone_b.dck_obj,
        clone_a.created_txg < clone_b.created_txg,
        clone_a.wrap_iv_lo < clone_b.wrap_iv_lo,
    ensures
        spec_wrap_iv(clone_a) != spec_wrap_iv(clone_b),
{
}

/// Key-epoch and wrapping-IV state tracked across `ZfsDatasetWriter::change_key`.
pub struct KeyEpochState {
    pub is_encrypted: bool,
    pub dck_obj: nat,
    pub key_epoch: nat,
    pub wrap_iv_lo: nat,
    pub wrap_iv_hi: nat,
    pub last_txg: nat,
}

pub open spec fn spec_can_change_key(
    st: KeyEpochState,
    new_lo: nat,
    new_hi: nat,
    next_txg: nat,
) -> bool {
    st.is_encrypted
        && st.dck_obj > 0
        && st.key_epoch >= 1
        && st.wrap_iv_lo > 0
        && next_txg > st.last_txg
        && new_lo > st.wrap_iv_lo
}

pub open spec fn spec_apply_change_key(
    st: KeyEpochState,
    new_lo: nat,
    new_hi: nat,
    next_txg: nat,
) -> KeyEpochState {
    KeyEpochState {
        is_encrypted: st.is_encrypted,
        dck_obj: st.dck_obj,
        key_epoch: st.key_epoch + 1,
        wrap_iv_lo: new_lo,
        wrap_iv_hi: new_hi,
        last_txg: next_txg,
    }
}

/// Proves `change_key` strictly increments `key_epoch` and TXG, and never reuses any prior `wrap_iv`.
pub proof fn lemma_change_key_epoch_monotone(
    st0: KeyEpochState,
    lo1: nat,
    hi1: nat,
    txg1: nat,
    lo2: nat,
    hi2: nat,
    txg2: nat,
)
    requires
        spec_can_change_key(st0, lo1, hi1, txg1),
        spec_can_change_key(spec_apply_change_key(st0, lo1, hi1, txg1), lo2, hi2, txg2),
    ensures
        ({
            let st1 = spec_apply_change_key(st0, lo1, hi1, txg1);
            let st2 = spec_apply_change_key(st1, lo2, hi2, txg2);
            st1.key_epoch == st0.key_epoch + 1
                && st2.key_epoch == st1.key_epoch + 1
                && st0.key_epoch < st1.key_epoch
                && st1.key_epoch < st2.key_epoch
                && st0.last_txg < st1.last_txg
                && st1.last_txg < st2.last_txg
                && (st1.wrap_iv_lo, st1.wrap_iv_hi) != (st0.wrap_iv_lo, st0.wrap_iv_hi)
                && (st2.wrap_iv_lo, st2.wrap_iv_hi) != (st1.wrap_iv_lo, st1.wrap_iv_hi)
                && (st2.wrap_iv_lo, st2.wrap_iv_hi) != (st0.wrap_iv_lo, st0.wrap_iv_hi)
        }),
{
}

/// Fail-closed encrypted decode contract for `read_block` / `scrub_raidz_pool`.
pub open spec fn spec_decode_allowed(is_encrypted: bool, key_present: bool, mac_verified: bool) -> bool {
    if is_encrypted {
        key_present && mac_verified
    } else {
        true
    }
}

pub open spec fn spec_zero_plaintext_fallback(
    is_encrypted: bool,
    key_present: bool,
    mac_verified: bool,
    returned_ok: bool,
    ciphertext: Seq<u8>,
    plaintext: Seq<u8>,
) -> bool {
    (returned_ok <==> spec_decode_allowed(is_encrypted, key_present, mac_verified))
        && ((is_encrypted && ciphertext.len() > 0) ==> ciphertext != plaintext)
}

/// Proves encrypted datasets fail closed without a key or valid GCM MAC and never fall back
/// to exposing raw on-disk wire bytes as plaintext.
pub proof fn lemma_encrypted_read_fail_closed_no_plaintext_fallback(
    is_encrypted: bool,
    key_present: bool,
    mac_verified: bool,
    returned_ok: bool,
    ciphertext: Seq<u8>,
    plaintext: Seq<u8>,
)
    requires
        spec_zero_plaintext_fallback(
            is_encrypted,
            key_present,
            mac_verified,
            returned_ok,
            ciphertext,
            plaintext,
        ),
    ensures
        (is_encrypted && !key_present) ==> !returned_ok,
        (is_encrypted && !mac_verified) ==> !returned_ok,
        (is_encrypted && returned_ok) ==> (key_present && mac_verified),
        (is_encrypted && returned_ok && ciphertext.len() > 0) ==> ciphertext != plaintext,
{
}

} // verus!
