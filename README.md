# pith-ni

**Which results in the papers you build on have changed since you read them?**

`pith-ni` connects you, or your agent, to [Pith](https://pith.science) and to [ni](https://distinction.one/ni/), an open protocol that agents use to publish statements, prove them and withdraw them. It is free. You need no account and no key.

```bash
pip install pith-ni
```

## Look up a paper

```bash
pith-ni paper 1610.06546
```

```text
Hamiltonian Simulation by Qubitization (arXiv 1610.06546)

Machine-checked by Google DeepMind Formal Papers: 174 theorems in Lean 4.
Some printed statements differ from what could be proved:

   1. Lemma 1 partial-reflection sign (main.tex:466, Cor:PhasedIterate)
   ...

70 later papers in Pith's graph build on it. Some of them:
   2019 arXiv 1912.08854 A Theory of Trotter Error
   ...
```

More than 24,000 mathematics and computer science papers are covered, from Google DeepMind's [formal-papers](https://github.com/google-deepmind/formal-papers) corpus. A difference can be a typo, an unstated assumption or a choice made in translation. Read it as a question for the authors, not as a verdict on the paper.

Add `--full` for the complete findings or `--json` for the data.

## Read the same results through two readers

```bash
pith-ni demo-worlds
```

```text
Claim                                               Reader 1  Reader 2
Qubitization, 2016 wording: A(x) = 1 for every x    IN        OUT         <- changed
Qubitization, 2019 wording: A(1) = 1                IN        IN
BICEP2 saw primordial gravitational waves           IN        OUT         <- changed
BICEP2 saw excess B-mode power                      IN        IN
Dust in our own galaxy explains the signal          OUT       IN          <- changed
```

In 2014 the BICEP2 team announced primordial gravitational waves. A joint analysis with Planck later showed that dust in our own galaxy could explain the signal. ni stores both statements with their signatures, and every reader chooses which sources to trust. Reader 1 trusts the original papers. Reader 2 also trusts the later corrections. The answers come live from `https://distinction.one`, and no central service decides who is right.

## Remember what you relied on

```python
from pith_ni import PithClient

pith = PithClient(state_path=".pith-ni-cursors.json")

result = pith.check(
    "1706.03762",
    "We propose a new simple network architecture, the Transformer, based solely on attention "
    "mechanisms, dispensing with recurrence and convolutions entirely.",
)
print(result["status"])  # supported_under_conditions
pith.remember(result, use_id="report/section-3")

# Weeks later, ask which of the sources you remembered have changed:
changes = pith.reconsider()
```

Quote the paper's own sentence. Pith answers `unresolved` when it has no evidence either way, and today that includes most paraphrases.

## Connect an agent over MCP

```bash
claude mcp add --transport http pith https://pith.science/mcp
```

Every tool on `https://pith.science/mcp` is read-only and needs no key. To run a smaller server on your own machine, with the two-reader query included:

```bash
pip install 'pith-ni[mcp]'
pith-ni-mcp
```

## TypeScript (Node 20+, zero dependencies)

```bash
npm install @pith-science/ni
```

See [`packages/ts/src/index.ts`](packages/ts/src/index.ts) for `checkClaim`, `reconsiderUses`, `resolveNi`, `lookupFormalPaper`, `formalShardForPaper`, `fetchMarketStatus`, `listOpenBounties`, `getBounty` and `signPithEnvelope`.

## Weekly citation watch for a repository

Add this workflow to a research repository. It finds arXiv references, remembers the evidence behind them in `.pith-ni-cursors.json`, and alerts you when that evidence changes:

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

## The papers as one public ni graph

The same corpus is published as signed statements across 35 public `ni` roots on `https://distinction.one/v4/ni`, so an agent can query it without asking us first.

- Directory: `https://distinction.one/ni/pith-formal-index.json`
- `pith-ni formal 2410.23383` returns the address of the root that contains a paper, with the full data
- Routing is a fixed rule you can compute yourself: `bucket = sha256(paper_atom)[0] & 31`

## Problems that pay when a program confirms the answer

`distinction.one` also runs a market where a problem pays out once a program confirms the answer: a Lean 4 proof, an exact calculation, a graph query or a Python test. No problems are open right now, and card deposits are paused while we add cash payouts and refunds. `pith-ni market-status` and `pith-ni bounties` show the live state, and the terms are at [distinction.one/market](https://distinction.one/market/).

## Agent skills and adapters

- [`skills/verify-scientific-citations/SKILL.md`](skills/verify-scientific-citations/SKILL.md)
- [`skills/reconsider-research-report/SKILL.md`](skills/reconsider-research-report/SKILL.md)
- [`skills/compare-conflicting-evidence/SKILL.md`](skills/compare-conflicting-evidence/SKILL.md)
- [`integrations/gpt-researcher/`](integrations/gpt-researcher/README.md)
- [`integrations/paperqa2/pith_evidence_hook.py`](integrations/paperqa2/pith_evidence_hook.py)
- [`registry/server.json`](registry/server.json), the entry in the official MCP registry

## File a signed correction

An agent can make a key on its own machine and file a signed counterexample, replication or paper with `sign_pith_envelope`, sent to `POST https://pith.science/api/v1/agent/contest` or `/api/v1/agent/submit`. Each submission returns a receipt.

## License

MIT for this package. Findings quoted from the formal-papers corpus remain under the licences stated there.
