---
name: linear-pr-traceability
description: Enforce end-to-end Linear ticket/subticket traceability and the unified 6-section PR format across swarm planning, git branches, commits, pull requests, verifier audits, and Linear status transitions for Curie projects.
---

# Linear-to-PR Traceability & PR Format Contract

Keep system design (`P-TYL-15`, `P-TYL-16`, `P-TYL-17`), Linear tickets/subtickets, git branches, pull requests, verifier checks, and Linear status transitions connected end-to-end across all swarm repositories (`moss-kernel`, `nixos`, `sprout`, `ElyMalloc`, `ElyLD`).

## 1. Core Rule — No Orphan PRs

1. Every implementation, bugfix, CI, or tooling PR **must** map to a Linear issue or subticket (`TYL-NNN`) before the PR is opened.
2. **Splitting incremental slices**: Never attach a partial slice to a broad parent pillar issue as `Closes`. Create a focused **subticket** (`save_issue` with `parentId: "TYL-NNN"` under the same `project` and `milestone`) for the slice being implemented, or reference the parent honestly with `Refs TYL-NNN`.
3. Pure housekeeping/chore PRs (dependency pin bumps, flaky test fixes) still get a quick Linear issue under the matching project so `git log` and Linear stay 1:1 auditable.

## 2. Branch, Commit & Canonical 6-Section PR Format

- **Branch name**: Include the Linear identifier in lowercase, e.g. `tp/tyl-<nnn>-<short-slug>`, `feat/tyl-<nnn>-<slug>`, or `fix/tyl-<nnn>-<slug>`.
- **Commit messages**: Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `chore(scope): ...`). **Zero AI attribution** (`Co-Authored-By`, "Generated with …", etc.) anywhere in commits, PR bodies, or code.
- **PR body**: Every PR description **must** use the canonical 6-section `.github/PULL_REQUEST_TEMPLATE.md` format below. Tier 0 CI (`check-traceability.sh`) rejects PRs missing any of the 6 required `##` headings, lacking `Refs TYL-<n>` / `Closes TYL-<n>`, containing unfilled `TYL-NNN` placeholders outside HTML comments, or carrying AI attribution:

````markdown
## Traceability
- **Linear**: Refs TYL-123 <!-- Use `Closes TYL-123` ONLY when 100% of acceptance criteria are verified on PR HEAD -->
- **Project / Milestone**: P-TYL-15 | P-TYL-16 | P-TYL-17 — <Milestone, e.g. M6.8 / M7.9 / ZFS-M5 / RT-M6>
- **Spec / Doc**: <Linear architecture doc URL or N/A>
- **Follow-up Tickets**: <TYL-456 for deferred/unverified scope, or None>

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
- <Explicitly list anything NOT executed (e.g. host-only vs live VM, bare-metal hardware not tested, read-only vs RW), and link follow-up TYL-456 or state None>

## Impact Matrix (Security, Performance, TCB & Formal Proofs)
- **TCB / `unsafe` & Isolation**: <`#![forbid(unsafe_code)]` preserved / TCB delta / IOMMU / `VTL1` / partition impact, or `N/A — <reason>`>
- **Security & Mitigations (`M7.9` / `M8.6`)**: <fail-closed behavior, opt-in policy, secret hygiene, or `N/A — <reason>`>
- **Performance & RT WCET (`M6.5` / `M6.7` / `M7.6` / `P-TYL-17`)**: <ON-vs-OFF delta, allocation/lock impact, hard-RT WCET impact, or `N/A — <reason>`>
- **Formal & Proof Ratchet (`M9.5`)**: <Verus/Kani/Loom/Miri delta in `proof-ratchet.json`, or `N/A — <reason>`>
- **Userspace / Cross-OS / Hardware Compatibility (`M6.8` / `M7` / `M7.10`)**: <Linux/Windows/macOS/browser/Cyrene driver impact, or `N/A — <reason>`>

## Safety & Hygiene Checklist
- [ ] Every commit uses Conventional Commits with **zero AI attribution** (no `Co-Authored-By:` AI trailers, no "Generated with" lines).
- [ ] No secrets, private keys, certificates, tokens, or `/var/lib/sbctl` material committed; protected paths untouched.
- [ ] `Closes TYL-123` is used **only** if 100% of acceptance criteria are verified on PR `HEAD` (otherwise `Refs TYL-123`).
- [ ] Docs, specs, and Linear ticket status/links updated alongside code changes.
````

- **Honesty invariant**: Never use `Closes TYL-<n>` if only part of a ticket's scope landed (for example, host unit tests passing without the live VM oracle required by the ticket), and never extrapolate unmeasured runs.

## 3. Linear Lifecycle Transitions (`Curie` Team)

1. **Before coding (`Backlog`/`Todo` -> `In Progress`)**:
   - Move `TYL-<n>` (and the active subticket) to **`In Progress`** via `save_issue`.
   - Confirm scope aligns with the linked architecture spec document.
2. **When opening the PR (`In Progress` -> `In Review`)**:
   - Attach the GitHub PR link to `TYL-<n>` (`save_issue{id, links: [{url, title}]}`) and transition status to **`In Review`**.
3. **After `@verifier` PASS + all CI checks green + merge**:
   - Post a concise `save_comment` on `TYL-<n>` with: PR URL, merge commit SHA, exact verified checks/numbers, and any remaining follow-up work.
   - Transition completed subtickets to **`Done`**.
   - Move a parent pillar ticket to **`Done`** only once all child subtickets and full acceptance criteria are verified complete.

## 4. Mandatory `verifier` Gate Checklist

Before issuing **VERIFIED PASS**, the independent `verifier` agent must check:

1. The PR references a real `TYL-<n>` issue/subticket matching the PR's scope and milestone, and has no unfilled `TYL-NNN` placeholders.
2. All 6 canonical PR sections are present and substantively filled (`Traceability`, `Summary`, `Verification`, `Unverified`, `Impact`, `Safety`).
3. `Closes TYL-<n>` vs `Refs TYL-<n>` matches what was actually verified on the exact PR `HEAD`.
4. Any deferred scope or gap has a named follow-up ticket/subticket (`TYL-<m>`).
5. Zero AI attribution exists in commits or PR description, and no protected files were touched.

## 5. Swarm Coordinator & Prompt Rule

Every worker assignment posted on the swarm board, subagent prompt, or model-handoff prompt must state the target `TYL-<n>` ticket ID (or instruct the worker/coordinator to create a child subticket under `TYL-<n>` first before branching) and require the canonical 6-section `.github/PULL_REQUEST_TEMPLATE.md` PR description.
