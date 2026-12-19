## Traceability
- **Linear**: Refs DAB-NNN <!-- Use `Closes DAB-NNN` ONLY when 100% of acceptance criteria are verified on PR HEAD; legacy `TYL-<n>` keys remain accepted -->
- **Project / Milestone**: P-DAB-15 | P-DAB-16 | P-DAB-17 — <Milestone, e.g. M6.8 / M7.9 / ZFS-M5 / RT-M6>
- **Spec / Doc**: <Linear architecture doc URL or N/A>
- **Follow-up Tickets**: <DAB-MMM for deferred/unverified scope, or None>

## Summary & Design Rationale
- **What changed**: <concise bullets of behavioral/structural changes>
- **Why / Invariants preserved**: <design rationale, ownership boundaries, fail-closed invariants, ABI/userspace compatibility guarantees>

## Verification & Evidence (Executed on PR HEAD)
State **only** commands actually executed on the exact PR `HEAD` and observed outputs. Never claim live VM/hardware proof from host-only tests.

- [ ] **Tier 0 — Static / Lint / Unit**: `fmt`, `clippy -D warnings` (all targets), `nix-instantiate`, host unit tests, `traceability`
- [ ] **Tier 1 — Fast VM / Boot Smoke**: Firecracker `x86_64` / QEMU (`arm64`, `riscv64`, `q35`) / OVMF + `swtpm`
- [ ] **Tier 2 — Oracles & Formal Verification**: Verus SMT (zero `assume`/`admit`), Kani CBMC, Loom DPOR, Miri Tree Borrows, `proptest`, domain oracles (`.#curie-abi-oracle`, `.#curie-zfs-oracle`, `.#curie-browser-oracle`, `.#curie-cyrene-hw-oracle`, `.#curie-assurance-gate`)
- [ ] **Tier 3 — Bare Metal / Soak / Chaos**: Cyrene hardware / fuzz / red-team / ON-vs-OFF mitigation matrix

```text
# Exact commands executed and observed pass counts / exit codes / timings
```

## Unverified Scope & Known Gaps
- <Explicitly list anything NOT executed (e.g. host-only vs live VM, bare-metal hardware not tested, read-only vs RW), and link follow-up DAB-MMM or state None>

## Impact Matrix (Security, Performance, TCB & Formal Proofs)
- **TCB / `unsafe` & Isolation**: <`#![forbid(unsafe_code)]` preserved / TCB delta / IOMMU / `VTL1` / partition impact, or `N/A — <reason>`>
- **Security & Mitigations (`M7.9` / `M8.6`)**: <fail-closed behavior, opt-in policy, secret hygiene, or `N/A — <reason>`>
- **Performance & RT WCET (`M6.5` / `M6.7` / `M7.6` / `P-DAB-17`)**: <ON-vs-OFF delta, allocation/lock impact, hard-RT WCET impact, or `N/A — <reason>`>
- **Formal & Proof Ratchet (`M9.5`)**: <Verus/Kani/Loom/Miri delta in `proof-ratchet.json`, or `N/A — <reason>`>
- **Userspace / Cross-OS / Hardware Compatibility (`M6.8` / `M7` / `M7.10`)**: <Linux/Windows/macOS/browser/Cyrene driver impact, or `N/A — <reason>`>

## Safety & Hygiene Checklist
- [ ] Every commit uses Conventional Commits with **zero AI attribution** (no `Co-Authored-By:` AI trailers, no "Generated with" lines).
- [ ] No secrets, private keys, certificates, tokens, or `/var/lib/sbctl` material committed; protected paths untouched.
- [ ] `Closes DAB-NNN` is used **only** if 100% of acceptance criteria are verified on PR `HEAD` (otherwise `Refs DAB-NNN`).
- [ ] Docs, specs, and Linear ticket status/links updated alongside code changes.
