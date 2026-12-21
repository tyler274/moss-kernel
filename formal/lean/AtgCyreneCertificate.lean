/-
  Starter finite-dimensional Lean 4 certificate template for the offline Cyrene
  9950X3D + 4xNVMe + RTX 4090 ATG placement simulator (`DAB-585`).

  Non-TCB guardrail:
  - Zero external dependencies (core Lean 4 only; no Mathlib required).
  - Zero `sorry` and zero `axiom` declarations.
  - Mirrors the Rust certificate schema in
    `crates/moss-atg-cyrene-sim/src/cert.rs` and cut-rank algebra in
    `crates/moss-atg-cyrene-sim/src/raidz_cut_rank.rs`.
-/

namespace Moss.AtgCyrene

/-- Closed-form MDS cut-rank `rho(A) = min(|A|, k) + min(n - |A|, k) - k`
    (equivalently `min(|A|, n - |A|, k, n - k)` for `a ≤ n` and `k ≤ n`). -/
def cutRankFormula (n k a : Nat) : Nat :=
  min a k + min (n - a) k - k

/-- Empty subset has cut-rank 0. -/
theorem cutRank_empty (n k : Nat) : cutRankFormula n k 0 = 0 := by
  simp [cutRankFormula]

/-- Full subset has cut-rank 0. -/
theorem cutRank_full (n k : Nat) : cutRankFormula n k n = 0 := by
  simp [cutRankFormula]

/-- Cut-rank is bounded by the data dimension `k`. -/
theorem cutRank_le_k (n k a : Nat) : cutRankFormula n k a ≤ k := by
  unfold cutRankFormula
  have h1 : min a k ≤ k := Nat.min_le_right a k
  have h2 : min (n - a) k ≤ k := Nat.min_le_right (n - a) k
  omega

/-- Cut-rank is bounded by the subset cardinality `a`. -/
theorem cutRank_le_card (n k a : Nat) : cutRankFormula n k a ≤ a := by
  unfold cutRankFormula
  have h1 : min a k ≤ a := Nat.min_le_left a k
  have h2 : min (n - a) k ≤ k := Nat.min_le_right (n - a) k
  omega

/-- Cut-rank is bounded by the complement cardinality `n - a`. -/
theorem cutRank_le_compl (n k a : Nat) : cutRankFormula n k a ≤ n - a := by
  unfold cutRankFormula
  have h1 : min a k ≤ k := Nat.min_le_right a k
  have h2 : min (n - a) k ≤ n - a := Nat.min_le_left (n - a) k
  omega

/-- Symmetry: `rho(a) = rho(n - a)` for `a ≤ n`. -/
theorem cutRank_symm (n k a : Nat) (ha : a ≤ n) :
    cutRankFormula n k a = cutRankFormula n k (n - a) := by
  unfold cutRankFormula
  rw [Nat.sub_sub_self ha, Nat.add_comm]

/-- Cyrene 4xNVMe RAIDZ2 (`n = 4, k = 2`) cut-rank table verified by kernel reduction. -/
theorem cyrene_raidz2_cut_rank_table :
    cutRankFormula 4 2 0 = 0 ∧
    cutRankFormula 4 2 1 = 1 ∧
    cutRankFormula 4 2 2 = 2 ∧
    cutRankFormula 4 2 3 = 1 ∧
    cutRankFormula 4 2 4 = 0 := by
  decide

/-- Cyrene 4xNVMe RAIDZ1 (`n = 4, k = 3`) cut-rank table verified by kernel reduction. -/
theorem cyrene_raidz1_cut_rank_table :
    cutRankFormula 4 3 0 = 0 ∧
    cutRankFormula 4 3 1 = 1 ∧
    cutRankFormula 4 3 2 = 1 ∧
    cutRankFormula 4 3 3 = 1 ∧
    cutRankFormula 4 3 4 = 0 := by
  decide

/-- Submodularity of the cardinality-only MDS cut-rank on `[4, 2]`:
    for all `a, b ≤ 4` and `i ≤ min a b`, with union size `u = a + b - i ≤ 4`,
    `rho(u) + rho(i) ≤ rho(a) + rho(b)`. -/
theorem cyrene_raidz2_mds_submodular :
    ∀ a : Fin 5, ∀ b : Fin 5, ∀ i : Fin 5,
      i.val ≤ min a.val b.val →
      a.val + b.val - i.val ≤ 4 →
      cutRankFormula 4 2 (a.val + b.val - i.val) + cutRankFormula 4 2 i.val ≤
        cutRankFormula 4 2 a.val + cutRankFormula 4 2 b.val := by
  decide

/-- Positive-weight edge in the Cyrene `CAT(0)` metric tree (mirrors `TreeEdge`). -/
structure Cat0TreeEdge where
  u : Nat
  v : Nat
  weightNs : Nat
  positive : 0 < weightNs

/-- Finite-dimensional placement certificate mirroring `AtgCyreneCertificate`. -/
structure PlacementCert where
  vramUsedMib : Nat
  vramCapMib : Nat
  meanWidthQ10 : Nat
  frechetVariance : Nat
  parityBaysDistinct : Bool
  raidzMdsHolds : Bool
  raidzSubmodularHolds : Bool

/-- VRAM budget predicate (mirrors `cert::check_vram_budget`). -/
def checkVramBudget (usedMib capMib : Nat) : Bool :=
  decide (usedMib ≤ capMib)

/-- Soundness of `checkVramBudget`. -/
theorem checkVramBudget_iff (usedMib capMib : Nat) :
    checkVramBudget usedMib capMib = true ↔ usedMib ≤ capMib := by
  simp [checkVramBudget]

/-- Acceptance predicate for a finite-dimensional Cyrene placement certificate. -/
def isValidCert (c : PlacementCert) : Bool :=
  checkVramBudget c.vramUsedMib c.vramCapMib &&
  c.parityBaysDistinct &&
  c.raidzMdsHolds &&
  c.raidzSubmodularHolds

/-- Any accepted certificate obeys the physical RTX 4090 VRAM budget. -/
theorem valid_cert_vram_bounded (c : PlacementCert) (h : isValidCert c = true) :
    c.vramUsedMib ≤ c.vramCapMib := by
  simp [isValidCert, checkVramBudget] at h
  exact h.1.1.1

end Moss.AtgCyrene
