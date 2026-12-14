---
name: reconsider-research-report
description: Re-check a research report's previously pinned Pith + ni citation cursors to discover which downstream conclusions must be reopened after corrections, formal disproofs, or retractions while preserving independently supported conclusions.
---

# Reconsider a Research Report After Evidence Changes

Use this skill when revisiting a research report, technical memo, or repository whose citations were previously checked with Pith and pinned via `snapshot_receipt.cursor`.

## How to run
Call the read-only MCP tool `reconsider_uses(cursor="<pinned_cursor>", uses=[...])` on `https://pith.science/mcp`, or POST directly:
```bash
curl -sS -X POST https://pith.science/api/v1/agent/reconsider \
  -H 'Content-Type: application/json' \
  -d '{"cursor":"<pinned_cursor>","uses":[{"use_id":"sec-3-bound","source":"1610.06546","prior_snapshot_sha256":"<sha>","independent_supports":[]}]}'
```

## How to act on each returned directive
- `reconsider_required`: upstream evidence changed and no valid independent support survives; reopen only this conclusion and inspect `strongest_objection` and `formal_differences`.
- `retain_via_independent_support`: upstream evidence changed, but at least one independent supporting source remains valid; note the change without discarding the conclusion.
- `unchanged`: the pinned snapshot matches current public evidence; no rework needed.

## Automating weekly checks
Add the `jonwashburn/pith-ni` GitHub Action to any repository containing `.md`, `.tex`, or `.bib` references to store cursors in `.pith-ni-cursors.json` and run reconsideration automatically on a weekly schedule.
