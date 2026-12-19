# Moss-ZFS (`ZFS-FV`) Formal Verification Strategy & Upstream OpenZFS Findings

`crates/moss-zfs` is a pure-Rust (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external dependencies) OpenZFS on-disk implementation validated against real OpenZFS 2.4.5 kernel pools (`zfs.ko` / `zdb -bbcc` / `zpool scrub`).

This document records:
1. The **3-Tier `ZFS-FV` Specification-First Verification Architecture**.
2. Concrete **OpenZFS 2.4.5 C divergences, undocumented on-disk layouts, and parser/writer subtleties** uncovered via differential oracle testing (`curie-zfs-oracle` + `zdb`).

---

## 1. `ZFS-FV` Specification-First Verification Strategy

Because `crates/moss-zfs` operates directly on untrusted storage blocks and persistent Copy-on-Write transaction groups inside an OS kernel, memory safety alone (`#![forbid(unsafe_code)]`) is insufficient. `ZFS-FV` layers three complementary verification tiers over single-source-of-truth production helpers (never test-only reimplementations):

| Tier | Engine | Scope & Cadence | Source Location |
| --- | --- | --- | --- |
| **Tier 1** | **Kani (CBMC)** | 22 bounded `#[kani::proof]` harnesses verifying all paths, bitfields, bounds, cryptographic fail-closed checks, CoW invariants, and scrub monotonicity on every PR (`Moss-ZFS Kani` CI job). | [verify.rs](src/verify.rs) |
| **Tier 2** | **Host Twins & Verus Roadmap** | Deterministic `#[cfg(test)]` twins mirroring every Kani harness on host CI, plus isolating loop-free `const` predicates (`should_free_replaced_bp`, `AtomicTxgCrashModel`, `IvNonceGenerator`, `evaluate_bp_scrub_outcome`, `ScrubReport::apply_bp_outcome`) ready for future SMT/Verus inductive invariant discharge across multi-TXG histories. | [txg.rs](src/txg.rs), [spacemap.rs](src/spacemap.rs), [crypto/mod.rs](src/crypto/mod.rs), [scrub.rs](src/scrub.rs) |
| **Tier 3** | **Differential OpenZFS 2.4.5 Oracle** | Live loopback & Firecracker `zfs.ko` 2.4.5 oracle (`zpool import -f`, `zpool scrub -w`, `zdb -bbcc`, mounted SHA-256 verification) validating both read parity and bidirectional CoW mutations. | [tests/oracle_integration.rs](tests/oracle_integration.rs) |

### 1.1 Complete `ZFS-FV` Proof Inventory (22 Harnesses)

| Category | Proof Name | Property Discharged |
| --- | --- | --- |
| **On-Disk Parsing (M1)** | `kani_blkptr_bitfields_roundtrip` | Exhaustive `Dva`, `Blkptr`, and `BP_IS_EMBEDDED` encode/decode roundtrip across `LE`/`BE`. |
| **On-Disk Parsing (M1)** | `kani_xdr_nvlist_header_panic_free` | Loop-free XDR nvlist stream header framing without panics or OOB reads. |
| **On-Disk Parsing (M1)** | `kani_xdr_nvlist_pair_framing_panic_free` | XDR `nvpair` bounds & 4-byte padding alignment invariance. |
| **Checksums & Election (M1)** | `kani_fletcher4_determinism_and_flip` | Determinism, native/byteswap equivalence, and 100% single-bit flip sensitivity. |
| **Checksums & Election (M1)** | `kani_embedded_tail_fletcher4_roundtrip` | `zio_eck_t` self-checksumming encode/verify roundtrip & 1-bit tamper rejection. |
| **Checksums & Election (M1)** | `kani_uberblock_election_selects_highest_txg` | Strict total order (`compare_uberblocks`) and optimal valid TXG election with `max_txg` cap. |
| **ZIO & Decompression (M2)** | `kani_lz4_bounds_panic_free` | Bounded OpenZFS LZ4 decoder panic/OOB freedom over arbitrary symbolic inputs. |
| **ZIO & Decompression (M2)** | `kani_zle_bounds_panic_free` | Bounded ZLE decoder panic/OOB freedom over arbitrary symbolic inputs. |
| **ZIO & Decompression (M2)** | `kani_embedded_bp_decode_bounds` | Loop-free embedded `Blkptr` payload bounds & `Off`/`Zle` decoding safety. |
| **Encryption & MACs (M2)** | `kani_ct_eq_16_exact_equivalence` | Constant-time 16-byte MAC comparison exact equivalence to logical equality. |
| **Encryption & MACs (M2)** | `kani_aes_gcm_mac_flip_fails_closed` | Exhaustive ($2^{128}$ tags $\times$ 128 bit-flips) fail-closed rejection and output zeroization (`verify_tag_or_zero`). |
| **ZPL & SA (M3a)** | `kani_zpl_dirent_and_mode_roundtrip` | ZPL 60-bit inode + 4-bit `d_type` packing & POSIX `S_IF*` roundtrip. |
| **ZPL & SA (M3a)** | `kani_sa_header_bounds_panic_free` | Loop-free `sa_hdr_phys_t` layout decode & variable-attribute stepping bounds. |
| **Space Maps & ZIL (M4a)** | `kani_spacemap_sm1_and_sm2_roundtrip` | `SM1`, `SM2` (`spacemap_v2`), and `SM_DEBUG` encode/decode exact bijection. |
| **Space Maps & ZIL (M4a)** | `kani_bounded_extent_set_alloc_free_coalesce` | Disjoint aligned CoW allocation, free coalescing, and double-free rejection. |
| **Space Maps & ZIL (M4a)** | `kani_zil_record_header_parse_bounded` | Bounded `lr_t` ZIL record header parsing (`lrc_reclen >= 32`, 8B aligned). |
| **Space Maps & ZIL (M4a)** | `kani_zil_header_roundtrip` | Cross-endian `zil_header_t` serialization & field-by-field fidelity. |
| **Snapshot Immutability (FV)** | `kani_fv_snapshot_immutability_never_frees_pinned_blocks` | No block with `logical_birth <= prev_snap_txg` (or hole/embedded BP) is ever freed (`should_free_replaced_bp`). |
| **CoW Non-Reuse (FV)** | `kani_fv_deferred_free_cow_non_reuse_in_txg` | Quarantined `defer_free_in_txg` extents (`BoundedCowAllocator`) cannot be re-allocated within the open TXG until `finalize_txg()`. |
| **Atomic TXG Crash Safety (FV)** | `kani_fv_atomic_txg_crash_prefix_safety` | `AtomicTxgCrashModel` barrier invariant: crashes at any pre-uberblock or partial-label stage recover to a 100% intact, un-overwritten root tree. |
| **Crypto IV Non-Reuse (FV)** | `kani_fv_encrypted_iv_non_reuse_strictly_monotonic` | `IvNonceGenerator` emits strictly distinct 96-bit `(salt, iv)` nonces and fails closed on 96-bit wrap or `(u64::MAX, 2^96-1)` saturation. |
| **Scrub Monotonicity (FV)** | `kani_fv_scrub_progress_monotonic_and_sound` | `ScrubReport::apply_bp_outcome` guarantees monotonic progress, `repaired_dvas <= checksum_errors <= dvas_checked`, and clean self-healing when $\ge 1$ DVA passes. |

---

## 2. Upstream OpenZFS 2.4.5 Implementation Quirks & Differential Findings

Differential testing against OpenZFS 2.4.5 (`zdb -bbcc`, `zdb -dddd`, `zpool scrub`, and live `zfs.ko`) revealed several wire-format behaviors where reading header comments alone is misleading:

### 2.1 `dsl_dir_phys_t::dd_used_breakdown` and `dd_clones` Exact Byte Offsets
- **Observation**: In OpenZFS `include/sys/dsl_dir.h`, `dsl_dir_phys_t` lays out 12 `u64` fields (`0..96`) followed by `dd_flags` at byte **`96`**, the 5-element `dd_used_breakdown[DD_USED_NUM]` array at bytes **`104..144`** (`DD_USED_HEAD = 104`, `DD_USED_SNAP = 112`, `DD_USED_CHILD = 120`, `DD_USED_CHILD_RSRV = 128`, `DD_USED_REFRSRV = 136`), and `dd_clones` (object ID of `DMU_OT_DSL_CLONES`) at byte **`144`**.
- **Divergence Caught**: `ZFS-M4a` originally patched offsets `128` / `144` for `HEAD` / `CHILD`, which silently incremented `DD_USED_CHILD_RSRV` and `dd_clones` instead of `DD_USED_HEAD` (`104`) and `DD_USED_CHILD` (`120`). Fixed in `ZFS-M5`.

### 2.2 Lowercase Hex Keys in `dd_clones` and `ds_next_clones_obj` (`zap_add_int`)
- **Observation**: Unlike named ZAP directories (`snapnames_zapobj`, `child_dir_zapobj`), OpenZFS `dsl_dataset` clone maps (`DMU_OT_NEXT_CLONES = 37`, `DMU_OT_DSL_CLONES = 52`) use kernel `zap_add_int(mos, obj, clone_head_obj)`, which formats the `u64` key as **unprefixed lowercase hexadecimal ASCII** (`format!("{val:x}")`) mapping to the `u64` object ID (for example, key `"92"` with integer value `146`, matching `0x92 == 146`), rather than decimal ASCII.
- **Snapshot `$ORIGIN` Relinking**: When creating the *first* snapshot of a dataset whose `prev_snap_obj` is the pool's `$ORIGIN` snapshot (`prev_snap.dir_obj != head.dir_obj`), OpenZFS updates `$ORIGIN`'s `ds_next_clones_obj` in-place (replacing `hex(head_obj) -> head_obj` with `hex(snap_obj) -> snap_obj`) while leaving `$ORIGIN.ds_next_snap_obj` pointing to `$ORIGIN`'s own head! Mutating `$ORIGIN.ds_next_snap_obj` corrupts dataset lineage checks.

### 2.3 Pool-Wide `com.delphix:log_spacemap_zap` Replay & Single-Pass Parity
- **Observation**: Modern OpenZFS 2.4.x pools record per-TXG allocations and frees inside a shared MOS `com.delphix:log_spacemap_zap` object (using 2-word `SM2` records with absolute 512-byte sector offsets and `vdev_id`, ignoring per-metaslab `sm_shift`) rather than rewriting every touched metaslab's `ms_sm` object each TXG.
- **Divergence Caught**: Older log-spacemap entries can span multiple flushed TXGs, so flushing `sm_plans` must occur chronologically *after* all per-metaslab `ms_sm` trees load, and *all* CoW allocations/frees (including MOS ZAPs, deadlists, MOS dnode blocks, MOS L1 indirects, and the new `rootbp` itself) must be pre-allocated and queued before encoding the TXG's `SM2` stream to achieve `0` leaked bytes under `zdb -bbcc`.

### 2.4 `BP_IS_EMBEDDED` on Empty MOS ZAPs During Copy-on-Write Replacement
- **Observation**: Newly initialized empty microZAPs (`snapnames_zapobj`, `child_dir_zapobj`) compress under OpenZFS ZLE/LZ4 into **`BP_IS_EMBEDDED`** (`0` dsize) block pointers where `bp.dva[0..3]` carries inline compressed payload bytes instead of physical DVAs.
- **Divergence Caught**: Replacing an empty embedded ZAP with a non-embedded CoW block MUST check `!old_bp.is_hole() && !old_bp.is_embedded()` before calling `defer_free_dva`; otherwise inline ZAP payload bytes are misinterpreted as physical `Dva` words and fail metaslab bounds checks.

### 2.5 `uberblock_t` `zio_eck_t` Verifier Uses Physical Slot Offset
- **Observation**: OpenZFS writes the `uberblock_t` trailer `zio_eck_t` verifier as `offset = label_base + VDEV_UBERBLOCK_RING_OFFSET + slot_index * ub_size` (the exact **physical byte offset** from byte 0 of the vdev, NOT relative to the label or ring start), and zeroes pad `ub_software_version` + MMP fields to `1 << max(ashift, 10)` bytes.

### 2.6 Encrypted Pool Quirks (`aes-256-gcm` & `objset_phys_t`)
- **`os_type` Endianness Bug Compatibility**: In OpenZFS `module/os/linux/zfs/zio_crypt.c` (`zio_crypt_do_objset_hmacs`), the expression `(le_bswap) ? os_type : BSWAP_64(os_type)` hashes `os_type` in **big-endian** byte order even on little-endian pools while hashing `os_flags` and dnode cores in little-endian.
- **Encrypted `DMU_OT_DNODE` Plaintext Core AAD**: Encrypted `DMU_OT_DNODE` blocks keep core 64-byte headers (`dn_used` zeroed, flags masked by `DNODE_CRYPT_PORTABLE_FLAGS_MASK`) and `blkptr_auth_buf_t` descriptors unencrypted inside the GCM AAD, encrypting only bonus buffers where `dmu_ot_is_encrypted(dn_bonustype) && dn_bonuslen != 0`.
- **Folded 128-bit Checksums**: Blocks with `BP_USES_CRYPT` (`level == 0`, `DMU_OT_DNODE`, or `objset_phys_t`) store only the low 128 bits (`words[0..2]`) of the underlying checksum (`fletcher4` / `sha256` / `blake3`), reserving `words[2..4]` for the 16-byte GCM authentication tag / HMAC.

### 2.7 `ZIO_CHECKSUM_ZILOG2` ZIL Trailer Semantics
- **Observation**: Active `zh_log` blocks (`DMU_OT_INTENT_LOG`) embed a SHA-256 checksum inside `zil_chain_t::zc_eck` at bytes `144..184`, hashed over `&blk[0..zc_nused]` *while `zc_eck.zec_cksum` temporarily holds the verifier copied from `bp.cksum`*. Standard `verify_bp_checksum` against full `psize` cannot validate ZIL blocks directly; `parse_and_verify_zil_block` and `scrub_zil_chain` mirror the exact `ZIO_CHECKSUM_ZILOG2` verification order.

### 2.8 XDR `nvlist` `decoded_size` 8-Byte Alignment (`NVP_SIZE_CALC`) in OpenZFS `libnvpair`
- **Observation**: In OpenZFS `module/nvpair/nvpair.c` (`nvs_xdr_nvpair`), every XDR-encoded `nvpair` header carries both `encoded_size` (4-byte XDR aligned) and `decoded_size` (the in-memory `nvpair_t` allocation hint computed via `NVP_SIZE_CALC`: `16 + NV_ALIGN(name_len + 1) + NV_ALIGN(value_size)`). OpenZFS `nvlist_unpack()` rejects any label whose `decoded_size` is not 8-byte aligned (`(decoded_size & 7) != 0`), even when `encoded_size`, `zio_eck_t`, and all XDR payloads are valid.
- **Divergence Caught**: Self-healing a corrupted `L0` vdev label via `format_vdev_phys()` initially failed `zdb -l` (`failed to unpack label 0`) because `encode_nvlist_body` copied 4-byte-aligned `encoded_size` into `decoded_size`. Fixed both by implementing exact `NVP_SIZE_CALC` in `nvlist.rs` and by copying verified raw `vl_vdev_phys` bytes losslessly with re-stamped `zio_eck_t` in `scrub.rs`.

### 2.9 OpenZFS `zfs_keyformat_t` & `zdb -e -K <wrong>` Error-Path Bugs (OpenZFS 2.4.5)
- **`zfs_keyformat_t` Value**: OpenZFS encodes `keyformat` on disk as `1` = `ZFS_KEYFORMAT_RAW`, `2` = `ZFS_KEYFORMAT_HEX`, and `3` = `ZFS_KEYFORMAT_PASSPHRASE` (note: internal `moss-zfs-ioctl::KeyFormat` uses `2` for passphrase on the ioctl wire and maps via enum to `DatasetKey::Passphrase`, separate from the on-disk ZAP property). `ZfsDatasetWriter::change_key` previously wrote `2` for `DatasetKey::Passphrase`, causing OpenZFS `zdb -K <pass> -r` to reject re-keyed passphrase datasets; fixed to `3`.
- **OpenZFS 2.4.5 `zdb -e -K <wrong>` Deadlock / Assert**: When given an incorrect key on an exported pool, OpenZFS 2.4.5 `zdb -e -U /dev/null -K <wrong> -r <ds> <path> <out>` (and `-O`) prints `zdb: couldn't load encryption key for <ds>: Permission denied` and then deadlocks indefinitely in `futex_do_wait` (reproduced identically on untouched `encraw` and `encpass` oracle fixtures). With `-d <ds>`, it instead aborts at `ASSERT at cmd/zdb/zdb.c:3547:close_objset(): VERIFY3P(os, ==, sa_os) failed` (exit 134). Callers asserting wrong-key rejection with `zdb` must use a bounded wait and verify stderr plus absence of the extracted output file.
