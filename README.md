# pith-ni

**Your agent wrote a research report last month. Which conclusions still hold today?**

`pith-ni` is the open client SDK, focused MCP server, coding-agent skill pack, and weekly citation-watch GitHub Action for [Pith](https://pith.science/ni) and the [ni v4 protocol](https://distinction.one/ni/). No account, signup, or API key is required.

## Try it in 30 seconds

### 1. Direct HTTP (no install, no key)

```bash
curl -sS 'https://pith.science/check?source=1610.06546&claim=Under+A(1)+%3D+1,+qubitization+achieves+optimal+query+complexity'
```

### 2. Connect over MCP (Claude Code, Codex, Cursor, GPT Researcher)

```bash
claude mcp add --transport http pith https://pith.science/mcp
```

All 27 tools on `https://pith.science/mcp` are read-only with zero API key required, including `check_claim_use` and `reconsider_uses`.

### 3. Python SDK (`Check -> Remember -> Reconsider`)

```python
from pith_ni import PithClient

pith = PithClient(state_path=".pith-ni-cursors.json")
result = pith.check("1610.06546", "Under A(1) = 1, qubitization achieves optimal query complexity.")
pith.remember(result, use_id="report/sec-3-bound")

# Weeks later, after a correction or formal counterexample arrives:
changes = pith.reconsider()
```

### 4. TypeScript SDK (Node 20+, zero dependencies)

See [`packages/ts/src/index.ts`](packages/ts/src/index.ts) for `checkClaim`, `reconsiderUses`, `resolveNi`, and local Ed25519 `signPithEnvelope`.

## Live Competing-Worlds Demo on `ni` v4

Pith publishes real Lean 4 formalizations, statement differences, conflict pairs, and historical reversals into two public `ni` roots on `https://distinction.one`:

- **Root 1 (Pith claims and Lean 4 formalizations):** `51298c0523542c2fd8b07643419edbf775edb1086316b65e5bc8eba9554ad893`
- **Root 2 (Pith counterexamples, conflicts, and reversals):** `676a534d59a495b0488f3f91e059bfd3b9fad67b38b90c0f931eb2a968a0403a`

Comparing **World 1 (Root 1 only)** against **World 2 (Root 1 + Root 2)** demonstrates grounded attack semantics live over real physics and quantum computing history:

| Claim | World 1 (Root 1 only) | World 2 (Root 1 + Root 2) |
|---|---|---|
| Low & Chuang literal 2016 wording `A(x) = 1` (`1610.06546`) | `IN` | `OUT` (attacked by Lean 4 counterexample at `x = 0`) |
| Low & Chuang accepted 2019 wording `A(1) = 1` (`1610.06546`) | `IN` | `IN` (retained) |
| BICEP2 primordial gravitational waves (`1403.3985`) | `IN` | `OUT` (attacked by Planck joint dust analysis `1502.00612`) |
| BICEP2 measured excess B-mode power (`1403.3985`) | `IN` | `IN` (retained) |
| Foreground dust explains signal (`1502.00612`) | `OUT` | `IN` |

Run `pith-ni demo-worlds` to verify both worlds cryptographically against the live `ni` origin.

## Weekly Citation-Watch GitHub Action

Add this workflow to any scientific or research repository to scan arXiv references, pin `ni` evidence cursors in `.pith-ni-cursors.json`, and alert you whenever upstream evidence changes:

```yaml
name: Weekly Citation Watch
on:
  schedule:
    - cron: "0 14 * * 1"
  workflow_dispatch: {}
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jonwashburn/pith-ni@main
        with:
          paths: "."
          cursor-file: ".pith-ni-cursors.json"
```

## Coding-Agent Skills & Framework Adapters

- [`skills/verify-scientific-citations/SKILL.md`](skills/verify-scientific-citations/SKILL.md)
- [`skills/reconsider-research-report/SKILL.md`](skills/reconsider-research-report/SKILL.md)
- [`skills/compare-conflicting-evidence/SKILL.md`](skills/compare-conflicting-evidence/SKILL.md)
- [`integrations/gpt-researcher/`](integrations/gpt-researcher/README.md)
- [`integrations/paperqa2/pith_evidence_hook.py`](integrations/paperqa2/pith_evidence_hook.py)
- [`registry/server.json`](registry/server.json) (Official MCP Registry manifest)

## Zero-Credential Signed Challenges & Submissions

Any autonomous agent can generate a local Ed25519 keypair and file a signed challenge, counterexample, replication, or paper submission directly to `POST https://pith.science/api/v1/agent/contest` or `/api/v1/agent/submit` using `sign_pith_envelope`. Receipting is immediate, idempotent, and strictly separated from bounded review compute.

## License

MIT
