# Lean 4 Certificate Template (`DAB-585`)

`AtgCyreneCertificate.lean` is a starter **core Lean 4** (zero Mathlib, zero
`sorry`, zero `axiom`) certificate schema mirroring:

- `crates/moss-atg-cyrene-sim/src/cert.rs` (`PlacementCert`, `check_vram_budget`)
- `crates/moss-atg-cyrene-sim/src/raidz_cut_rank.rs` (`mds_cut_rank_formula`)

## Checking locally (when Lean 4 is installed)

```sh
lean formal/lean/AtgCyreneCertificate.lean
```

Note: Lean 4 (`lean`/`lake`) is optional tooling and is **not** part of the
kernel TCB or default CI gate. When absent on a host, finite-dimensional
properties remain checked in Rust by the `#![forbid(unsafe_code)]` verifier in
`crates/moss-atg-cyrene-sim/` (host unit tests, Miri strict provenance, and
zero-`kani::assume` Kani proofs).
