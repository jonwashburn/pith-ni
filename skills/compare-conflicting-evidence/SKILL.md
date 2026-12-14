---
name: compare-conflicting-evidence
description: Query competing reader-relative trust worlds over the live public ni v4 ledger to see which scientific claims stay IN versus flip to OUT when counterexamples, conflicts, or reversals are included.
---

# Compare Conflicting Evidence in Competing ni Worlds

Use this skill when two papers, a formal proof and a review, or an earlier discovery and a later reversal disagree, and you want a deterministic, cryptographically replayable comparison of what holds under each trust policy.

## Live public Pith roots on `https://distinction.one`
- **Root 1 (Pith claims and Lean 4 formalizations):** `51298c0523542c2fd8b07643419edbf775edb1086316b65e5bc8eba9554ad893`
- **Root 2 (Pith counterexamples, conflicts, and reversals):** `676a534d59a495b0488f3f91e059bfd3b9fad67b38b90c0f931eb2a968a0403a`

## Example: Low & Chuang (1610.06546) and BICEP2 vs Planck (1403.3985 / 1502.00612)
Run via the `pith-ni` MCP tool `compare_worlds` or CLI `pith-ni demo-worlds`:
- Under **World 1 (Root 1 only)**: `qubitization_2016_literal_ax_eq_1(arxiv_1610_06546)` and `bicep2_primordial_gw_claim(arxiv_1403_3985)` evaluate `IN`.
- Under **World 2 (Root 1 + Root 2)**: grounded attacks flip both refuted claims to `OUT` with exact cryptographic blocker IDs, while `qubitization_2019_a1_eq_1(arxiv_1610_06546)` and `excess_b_mode_power(arxiv_1403_3985)` remain `IN` and `foreground_dust_explains_signal(arxiv_1502_00612)` becomes `IN`.
