---
name: verify-scientific-citations
description: Check whether an arXiv paper actually supports a scientific claim before citing or building on it, returning exact conditions, Lean 4 formal statement differences, an RFC 6920 ni content address, and a durable reconsideration cursor.
---

# Verify Scientific Citations with Pith and ni

Use this skill whenever you are drafting a technical report, literature review, proof, or paper and are about to rely on a specific arXiv paper or scientific result.

## When to trigger
- Before citing a paper to support a claim, formula, bound, or algorithm.
- When verifying whether a paper has an external Lean 4 formalization with statement differences or counterexamples.
- When checking whether an older preprint version differs from a revised accepted condition.

## How to run (zero accounts, zero API keys)
1. Call the read-only MCP tool `check_claim_use(source="<arxiv_id>", claim="<your sentence>")` on `https://pith.science/mcp`, OR call HTTP directly:
   ```bash
   curl -sS -X POST https://pith.science/api/v1/agent/check \
     -H 'Content-Type: application/json' \
     -d '{"source":"1610.06546","claim":"Under A(1) = 1, qubitization achieves optimal query complexity."}'
   ```
   (GET form allowed for all crawlers and fetchers: `https://pith.science/check?source=1610.06546&claim=...`)

## How to interpret the five honest verdicts
- `supported_under_conditions`: the paper's examined text addresses the claim and has a non-rejected review or formalization; keep all returned `conditions` and `formal_scope.statement_differences` attached to your citation.
- `contradicted`: the proposed wording hits a recorded formal counterexample or rejected standing; do not cite the contradicted formulation.
- `not_addressed`: the paper does not address the proposed sentence; do not cite it as support.
- `unresolved`: the paper is present without enough review or formal coverage to decide; report the coverage gap explicitly.
- `unavailable`: the source is not indexed in Pith.

## Save the cursor for later reconsideration
Persist `snapshot_receipt.cursor` and `snapshot_receipt.snapshot_sha256` alongside your draft so you can run the `reconsider-research-report` skill later without re-reading every reference.

## Honest limitations
A matching content address proves the record you hold matches the cited record; it does not prove a review is infallible. Always inspect the returned `matched_passage` and `coverage_gaps`.
