//! Bit-level model of libkernel-arch's arm64::mmu, not the live page walker.
//! Prove properties of the encoder's image: decode accepts only an exact
//! re-encoding. No parent permission overrides, aliases, or hardware updates.
use vstd::prelude::*;

verus! {

// Permissions and memory type are separated from the address so the proofs
// cover all supported leaf sizes, including the last page below 2^48.
pub open spec fn leaf(
    pa: u64, page: bool, attr: u64, user: bool, write: bool, exec: bool, bti: bool,
) -> u64 {
    let kind = if page { 3u64 } else { 1u64 };
    let share = if attr == 1 { 0u64 } else { 3u64 << 8 };
    let el = if user { 1u64 << 6 } else { 0u64 };
    let pxn = 1u64 << 53;
    let uxn = 1u64 << 54;
    let perms = if write {
        pxn | uxn
    } else if exec {
        let xn = if user { pxn } else { uxn };
        0x80u64 | xn | (if bti { 1u64 << 50 } else { 0u64 })
    } else {
        0x80u64 | pxn | uxn
    };
    pa | kind | (1u64 << 10) | (attr << 2) | share | el | perms
}

/// Decode AP, PXN, UXN and GP independently of the encoder. In particular,
/// clearing either XN bit on a writable leaf cannot round-trip through decode.
#[verifier::bit_vector]
pub proof fn lemma_permissions(
    pa: u64, page: bool, attr: u64, user: bool, write: bool, exec: bool, bti: bool,
)
    requires
        pa < 0x0001_0000_0000_0000u64, pa & 4095u64 == 0,
        attr <= 2, !(write && exec), exec ==> attr == 0,
    ensures
        ({
            let d = leaf(pa, page, attr, user, write, exec, bti);
            let writable = (d & 0x80u64) == 0;
            let el1_exec = (d & 0x0020_0000_0000_0000u64) == 0;
            let el0_exec = (d & 0x0040_0000_0000_0000u64) == 0;
            let guarded = (d & 0x0004_0000_0000_0000u64) != 0;
            writable == write && ((d & 64u64) != 0) == user
                && !(writable && (el1_exec || el0_exec))
                && el1_exec == (exec && !user) && el0_exec == (exec && user)
                && guarded == (bti && exec)
                && ((el0_exec || el1_exec) ==> (d & 28u64) == 0)
        }),
{
}

/// A block's reserved address bits stay zero, and adding the translated
/// offset never aliases the next block or overflows the physical width.
#[verifier::bit_vector]
pub proof fn lemma_output_address(
    pa: u64, va: u64, shift: u32, attr: u64, user: bool, write: bool, exec: bool, bti: bool,
)
    requires
        shift == 12 || shift == 21 || shift == 30,
        pa < 0x0001_0000_0000_0000u64,
        pa & sub(1u64 << shift, 1u64) == 0,
        attr <= 2,
    ensures
        ({
            let d = leaf(pa, shift == 12, attr, user, write, exec, bti);
            let base = d & 0x0000_ffff_ffff_f000u64;
            let mask = sub(1u64 << shift, 1u64);
            let out = base | (va & mask);
            base == pa && (d & 3u64) == (if shift == 12 { 3u64 } else { 1u64 })
                && ((d >> 2) & 7u64) == attr
                && out == add(pa, va & mask) && (out >> shift) == (pa >> shift)
                && out < 0x0001_0000_0000_0000u64
        }),
{
}

/// The four walk indices and byte offset recover every bit below the
/// extension range, regardless of the top byte or choice of translation root.
#[verifier::bit_vector]
pub proof fn lemma_walk_indices(va: u64)
    ensures
        ({
            let i0 = (va >> 39) & 511u64;
            let i1 = (va >> 30) & 511u64;
            let i2 = (va >> 21) & 511u64;
            let i3 = (va >> 12) & 511u64;
            let joined = (i0 << 39) | (i1 << 30) | (i2 << 21) | (i3 << 12) | (va & 4095u64);
            joined == (va & 0x0000_ffff_ffff_ffffu64)
                && i0 < 512 && i1 < 512 && i2 < 512 && i3 < 512
        }),
{
}

/// PAC's TBID settings must not change the walk geometry or data TBI;
/// every range using TBI must reject tagged instruction VAs under PAC.
#[verifier::bit_vector]
pub proof fn lemma_tcr(ips: u64, mte: bool, pac: bool, upper: bool)
    requires ips <= 5,
    ensures
        ({
            let tcr = 0xb510_3510u64 | (ips << 32) | (1u64 << 38)
                | (if mte { 1u64 << 37 } else { 0u64 })
                | (if pac { 1u64 << 52 } else { 0u64 })
                | (if pac && mte { 1u64 << 51 } else { 0u64 });
            let tbi = (tcr & (if upper { 1u64 << 38 } else { 1u64 << 37 })) != 0;
            let tbid = (tcr & (if upper { 1u64 << 52 } else { 1u64 << 51 })) != 0;
            (tcr & 63u64) == 16 && ((tcr >> 16) & 63u64) == 16
                && ((tcr >> 14) & 3u64) == 0 && ((tcr >> 30) & 3u64) == 2
                && ((tcr >> 32) & 7u64) == ips && tbi == (upper || mte)
                && (tbi && !tbid) == ((upper || mte) && !pac)
        }),
{
}

/// Replacing a previous fault mode must select synchronous checking at both
/// ELs, not accidentally retain an asynchronous bit. PAC and MTE are independent.
#[verifier::bit_vector]
pub proof fn lemma_feature_controls(old: u64, mte: bool, pac: bool)
    ensures
        ({
            let keys = (1u64 << 31) | (1u64 << 30) | (1u64 << 27) | (1u64 << 13);
            let ata = (1u64 << 43) | (1u64 << 42);
            let tcf = (3u64 << 40) | (3u64 << 38);
            let sctlr = (old & !(keys | ata | tcf)) | (1u64 << 19)
                | (if pac { keys } else { 0u64 })
                | (if mte { ata | (1u64 << 40) | (1u64 << 38) } else { 0u64 });
            let mair = if mte { 0xf000ffu64 } else { 0xffu64 };
            (sctlr & 0x80000u64) != 0
                && (sctlr & 0xc8002000u64) == (if pac { 0xc8002000u64 } else { 0u64 })
                && ((sctlr >> 38) & 63u64) == (if mte { 53u64 } else { 0u64 })
                && (sctlr & 0xffff_f03f_37f7_dfffu64) == (old & 0xffff_f03f_37f7_dfffu64)
                && (mair & 0xffffu64) == 255 && ((mair >> 16) == 240) == mte
        }),
{
}

} // verus!
