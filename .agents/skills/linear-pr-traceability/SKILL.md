---
name: linear-pr-traceability
description: Enforce end-to-end Linear ticket/subticket traceability across swarm planning, git branches, commits, pull requests, verifier audits, and Linear status transitions for Curie projects.
---

# Linear-to-PR Traceability Contract

Keep system design (`P-TYL-15`, `P-TYL-16`, `P-TYL-17`), Linear tickets/subtickets, git branches, pull requests, verifier checks, and Linear status transitions connected end-to-end across all swarm repositories (`moss-kernel`, `nixos`, `sprout`, `ElyMalloc`, `ElyLD`).

## 1. Core Rule — No Orphan PRs

1. Every implementation, bugfix, CI, or tooling PR **must** map to a Linear issue or subticket (`TYL-NNN`) before the PR is opened.
2. **Splitting incremental slices**: Never attach a partial slice to a broad parent pillar issue as `Closes`. Create a focused **subticket** (`save_issue` with `parentId: "TYL-NNN"` under the same `project` and `milestone`) for the slice being implemented, or reference the parent honestly with `Refs TYL-NNN`.
3. Pure housekeeping/chore PRs (dependency pin bumps, flaky test fixes) still get a quick Linear issue under the matching project so `git log` and Linear stay 1:1 auditable.

## 2. Branch, Commit & PR Formatting

- **Branch name**: Include the Linear identifier in lowercase, e.g. `tp/tyl-<nnn>-<short-slug>`, `feat/tyl-<nnn>-<slug>`, or `fix/tyl-<nnn>-<slug>`.
- **Commit messages**: Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`). **Zero AI attribution** (`Co-Authored-By`, "Generated with …", etc.) anywhere in commits, PR bodies, or code.
- **PR body**: Start every PR description with a `Traceability` block:

  ```markdown
  ## Traceability
  - **Linear**: Refs TYL-NNN  <!-- or: Closes TYL-NNN ONLY if 100% of acceptance criteria are verified -->
  - **Milestone / Spec**: <Milestone Name> — <Architecture Doc URL if applicable>
  - **Verified**: <exact commands, harnesses, counts, and pass/fail observed on PR HEAD>
  - **Unverified / Remaining Gaps**: <explicitly note host-only vs live VM, read-only vs RW, or follow-up TYL-MMM>
  ```

- **Honesty invariant**: Never use `Closes TYL-NNN` if only part of a ticket's scope landed (for example, host unit tests passing without the live VM oracle required by the ticket), and never extrapolate unmeasured runs.

## 3. Linear Lifecycle Transitions (`Curie` Team)

1. **Before coding (`Backlog`/`Todo` -> `In Progress`)**:
   - Move `TYL-NNN` (and the active subticket) to **`In Progress`** via `save_issue`.
   - Confirm scope aligns with the linked architecture spec document.
2. **When opening the PR (`In Progress` -> `In Review`)**:
   - Attach the GitHub PR link to `TYL-NNN` (`save_issue{id, links: [{url, title}]}`) and transition status to **`In Review`**.
3. **After `@verifier` PASS + all CI checks green + merge**:
   - Post a concise `save_comment` on `TYL-NNN` with: PR URL, merge commit SHA, exact verified checks/numbers, and any remaining follow-up work.
   - Transition completed subtickets to **`Done`**.
   - Move a parent pillar ticket to **`Done`** only once all child subtickets and full acceptance criteria are verified complete.

## 4. Mandatory `verifier` Gate Checklist

Before issuing **VERIFIED PASS**, the independent `verifier` agent must check:

1. The PR references a real `TYL-NNN` issue/subticket matching the PR's scope and milestone.
2. `Closes TYL-NNN` vs `Refs TYL-NNN` matches what was actually verified on the exact PR `HEAD`.
3. Any deferred scope or gap has a named follow-up ticket/subticket (`TYL-MMM`).
4. Zero AI attribution exists in commits or PR description, and no protected files were touched.

## 5. Swarm Coordinator & Prompt Rule

Every worker assignment posted on the swarm board, subagent prompt, or model-handoff prompt must state the target `TYL-NNN` ticket ID (or instruct the worker/coordinator to create a child subticket under `TYL-NNN` first before branching).
