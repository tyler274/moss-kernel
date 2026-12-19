---
name: curie-swarm-driver
description: Generalized multi-repo swarm orchestration playbook for Curie projects (moss-kernel, nixos, sprout, ElyMalloc, ElyLD) — dynamically discovers live GitHub PRs, worktrees, and Linear milestones, enforces linear-pr-traceability and verifier/CI merge gates, and keeps parallel workers advancing the roadmap.
---

# Curie Multi-Repo Swarm Driver

Generalized playbook for coordinating parallel engineering agents across the sovereign **Cyrene NixOS** boot-to-kernel stack (`tyler274/moss-kernel`, `tyler274/nixos`, `tyler274/sprout`, plus `ElyMalloc` and `ElyLD`), tracked in Linear team **Curie** across projects **`P-TYL-15`** (Kernel/Sandbox/Sprout), **`P-TYL-16`** (Moss-ZFS), and **`P-TYL-17`** (Moss-RT & Safety).

Because this skill discovers live state dynamically on Turn 0, it never goes stale across commits, PR numbers, or agent handoffs. Always pair it with the `linear-pr-traceability` skill.

---

## 1. Hard Guardrails (Never Violate)

1. **Mandatory `linear-pr-traceability`**:
   - Zero orphan PRs: every PR must map to a Linear issue or child subticket (`TYL-NNN`) under `P-TYL-15`, `P-TYL-16`, or `P-TYL-17`.
   - For an incremental slice of a larger pillar ticket, create a focused child subticket (`save_issue` with `parentId: "TYL-NNN"`) first.
   - Include `tyl-<nnn>` in branch names (e.g. `tp/tyl-<nnn>-<slug>`) and write every PR body using the canonical 6-section `.github/PULL_REQUEST_TEMPLATE.md` format (`Traceability`, `Summary & Design Rationale`, `Verification & Evidence`, `Unverified Scope & Known Gaps`, `Impact Matrix`, `Safety & Hygiene Checklist`) with zero unfilled `TYL-NNN` placeholders (`Refs TYL-<n>` for partial work; `Closes TYL-<n>` **only** when 100% of acceptance criteria are verified). Tier 0 `check-traceability.sh` rejects PRs missing any required heading.
   - Transition states faithfully: claim -> `In Progress`; PR opened (attach URL link) -> `In Review`; merged + CI green -> evidence `save_comment` + `Done`.
2. **Zero AI attribution anywhere**: Never add `Co-Authored-By:` trailers, "Generated with …" lines, or agent attribution in commits, PR titles/bodies, docs, or code across any repository. Use Conventional Commits.
3. **Strict merge & evidence gate**:
   - Every PR requires independent **`verifier` PASS** **and** **all GitHub Actions CI checks green** before squash-merge.
   - State only what was actually executed and measured on the exact PR `HEAD`. Never claim live Firecracker/QEMU/hardware proof from host-only unit tests, or writable recovery from read-only mounts.
4. **Protected paths — never edit directly**:
   - `/home/luluco/code/nixos` main checkout — always create fresh worktrees under `/home/luluco/code/nixos-worktrees/` off `origin/main` (fetched over HTTPS).
   - `/home/luluco/code/mimalloc`, `/home/luluco/code/wild`, `/var/lib/sbctl`, and `cyrene.boot.useSprout = false`.
   - Unrelated user NixOS worktrees (never remove or modify dirty or non-Curie worktrees).
5. **Git transport**: If SSH `git@github.com` fails, fetch and push over HTTPS (`https://github.com/tyler274/<repo>.git`) using the `gh` credential helper.
6. **Secrets & Capstone**: Never commit keys, certs, tokens, or dirty logs. Hold **`M10` Capstone** (`moss-kernel` -> `elysia-kernel` rename + branding) until `M6`–`M9`, `Moss-ZFS`, and `Moss-RT` are complete.

---

## 2. Turn-0 Live Self-Bootstrap Discovery

Run this read-only snapshot first instead of assuming prior state:

```sh
for r in tyler274/moss-kernel tyler274/nixos tyler274/sprout; do
  base=main; [ "$r" = "tyler274/moss-kernel" ] && base=master
  echo "=== $r ==="
  gh api "repos/$r/commits/$base" -q '"HEAD: " + .sha[0:7] + " " + (.commit.message | split("\n")[0])'
  gh pr list -R "$r" --state open --limit 20 \
    --json number,title,headRefName,isDraft,mergeStateStatus,statusCheckRollup \
    -q '.[] | "#\(.number)\(if .isDraft then " [DRAFT]" else "" end) [\(.headRefName)] (\(.mergeStateStatus)) \(.title) :: \((.statusCheckRollup // []) | group_by(.conclusion // .status) | map("\(.[0].conclusion // .[0].status):\(length)") | join(","))"'
  gh pr list -R "$r" --state merged --limit 10 \
    --json number,title,mergeCommit \
    -q '.[] | "MERGED #\(.number) (\(.mergeCommit.oid[0:7])) \(.title)"'
done

for base in /home/luluco/code/moss-kernel-worktrees /home/luluco/code/nixos-worktrees /home/luluco/code/sprout-worktrees; do
  [ -d "$base" ] || continue
  echo "=== $base ==="
  for wt in "$base"/*; do
    [ -d "$wt" ] || continue
    if git -C "$wt" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      echo "$(basename "$wt") [$(git -C "$wt" rev-parse --abbrev-ref HEAD)] dirty=$(git -C "$wt" status --porcelain | wc -l) $(git -C "$wt" log -n 1 --oneline)"
    else
      echo "NON-GIT: $(basename "$wt")"
    fi
  done
done
```

In parallel, query Linear MCP for **Curie**:
- `get_status_updates` (`type: "project"`, `limit: 2`) on `P-TYL-15`, `P-TYL-16`, and `P-TYL-17`.
- `list_issues` (`team: "Curie"`, `state: "started"`) and `list_issues` (`project: "P-TYL-15" | "P-TYL-16" | "P-TYL-17"`, `state: "backlog"` / `"unstarted"`).
- `list_milestones` for each project to confirm active priorities and architecture docs (`list_documents`).

---

## 3. Turn-1 Triage, Merge & Sync

1. **Drain ready open PRs first**: For any open PR with green CI and `CLEAN` merge state, confirm `verifier` audit + `TYL-NNN` traceability, rebase if behind, squash-merge, and delete its temporary branch/worktree.
2. **Rescue live dirty worktrees**: Inspect any worktree with `dirty > 0` before touching it — either continue it as a tracked `TYL-NNN` PR or preserve it untouched.
3. **Prune only confirmed-merged clean Curie worktrees**: Verify commit ancestry on GitHub `master`/`main` and `dirty=0` before `git worktree remove` (never `--force` over edits, never touch non-Curie user worktrees).
4. **Reconcile Linear**: Move landed tickets to `Done` with concise evidence comments (closing parents only when all subtickets/acceptance criteria pass), and post batched `save_status_update` summaries per project after major waves merge.

---

## 4. Disjoint Parallel Worker Lanes

Keep parallel workers strictly non-overlapping on file ownership:

| Lane / Role | Primary Ownership | Active Linear Focus |
| --- | --- | --- |
| **`moss-core`** | `src/` (core, VFS, syscalls, GPU, PCIe, IOMMU, `moss-bhyve`), `usertest/` | Zen 5 `M6.5b/d`, NVIDIA GSP-RM (`M6.4b`), `M7.10b` Wine/Proton/DXVK (`ntsync`, `SUD`, `futex_waitv`, `DRM syncobj`), `M7.11` closed-source NVIDIA / `moss-nv-shim` / `moss-linuxkpi`, `M8`/`M8.5` VMM & Nested SVM |
| **`moss-rdma`** | `crates/libkernel-rdma`, `src/drivers/rdma/` | `M6.6a`–`M6.6e` (`uverbs`/`rdma_cm`, SoftRoCE `rxe`, **UEC `UET`**, `MOVDIR64B`, GPUDirect `dma-buf` + AMD-Vi, safe `io_uring` rings) |
| **`moss-zfs`** | `crates/moss-zfs/`, `crates/moss-zfs-cli/`, `crates/moss-zfs-ioctl/`, `src/drivers/fs/zfs*` | `P-TYL-16` (`ZFS-M4`–`M6`, `ZFS-FV`): writable encrypted `RAIDZ1`/`RAIDZ2` kernel VFS mounts, guest key delivery, live Cyrene `rpool` boot, OpenZFS `2.4.5` `zdb` exit-`0` oracle |
| **`moss-rt-verus`** | `crates/libkernel-rt`, `crates/libkernel-ftmr`, `crates/libkernel-security`, `formal/verus/` | `P-TYL-17` (`RT-M3`–`RT-M8`: `ArenaQuota`, `Connection` IPC, `userfaultfd`/`MPK`/`RestartPartition`, **`AMC 20-193`** MemGuard/CAT, **`2oo3`/TMR/`COM-MON`/`BFT OM(1)`** voting, TSN/Bus Guardian), `M7.9` exploit mitigations (`mseal`, `pinsyscalls`, `XOM`, `KCFI`, `CET SHSTK`, `Rand-KVA`, `ASI`, ON/OFF profiles) |
| **`moss-arch-ostd`** | `crates/moss-ostd`, `crates/libkernel-arch`, `crates/libkernel-riscv64`, `tyler274/sprout` | `M9.2`–`M9.4` Framekernel TCB push (`>=88%` `#![forbid(unsafe_code)]`), `M11` `AArch64` & `RISC-V64` boot/MMU/SMP, `M7.9b` `ElyLD` KARL/`Sprout` FG-KASLR, `M7.10c`/`d` Mach-O & bidirectional `x86_64 <-> ARM64` translation |
| **`nixos-ci-oracles`** | Fresh worktrees under `/home/luluco/code/nixos-worktrees/` + `.github/workflows/` | `M9.5` 4-tier CI, automated `TYL-NNN` & proof-hygiene ratchets, `.#curie-assurance-gate`, `.#curie-rdma-oracle` (`M6.6f`), `.#curie-tmr-chaos` (`RT-M8.6`), `.#curie-compat-matrix` (`M7.10e`), `.#curie-perf-bench --mitigation-matrix` (`M7.9f.1`), `.#curie-nvidia-compat` (`M7.11e`), `.#curie-redteam` (`M7.8`) |
| **`verifier`** | Read-only audit across all repos & PRs | Mandatory independent gate: check diff scope, all 6 canonical PR sections, `TYL-<n>` traceability & honest `Refs`/`Closes` (no unfilled `TYL-NNN` placeholders), zero AI attribution, zero secrets, `tcb-unsafe-audit`, `fmt`, multi-target `clippy -D warnings`, Verus/Kani/Loom/Miri/proptest, and live VM oracle results on exact PR `HEAD` |

---

## 5. Continuous Dispatch Loop

1. **Brief each worker with**:
   - Exact target **`TYL-NNN`** ticket (or instruction to open a child subticket under `TYL-NNN` first) and architecture doc URL.
   - Disjoint worktree path, base branch (`origin/master` or `origin/main` fetched over HTTPS), owned paths, and exact verification commands required.
   - Reminder: Conventional Commits, **zero AI attribution**, and full 6-section `.github/PULL_REQUEST_TEMPLATE.md` PR body (enforced by Tier 0 `check-traceability.sh`).
2. **Gate & merge**: Wait reactively for worker submissions (avoid busy polling). Route each ready branch to `verifier`. Fix blocking findings before opening/updating PRs. Merge only after **both** `verifier` PASS and **all** GitHub Actions CI checks pass.
3. **Close & refill immediately**:
   - Delete merged temporary worktree + local branch.
   - Post evidence `save_comment` on `TYL-NNN`, mark completed subticket `Done`.
   - Immediately dispatch the next highest-priority ready ticket in that lane so every track stays saturated.
4. **Periodic Linear & user checkpoint**:
   - Batch `save_status_update` calls across `P-TYL-15`, `P-TYL-16`, and `P-TYL-17` after meaningful waves merge.
   - When pausing or handing off, note the exact live state of open PRs, dirty worktrees, and active `TYL-NNN` tickets (never stale guesses).

### Quick Escalation Triggers
- Stop and report cleanly rather than bypassing gates if: credentials/quotas are exhausted (`429`), a real hardware device/key is required (`sbctl` or bare-metal Cyrene boot), or a security/integrity ratchet regresses.
