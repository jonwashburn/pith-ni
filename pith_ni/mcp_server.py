"""Focused read-only MCP server bridging Pith claim checking and ni v4 world queries.

Exposes five focused tools over ordinary JSON while preserving raw cryptographic proof handles:
  1. check_claim_use
  2. reconsider_uses
  3. ni_resolve
  4. ni_world_query
  5. compare_worlds
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .client import DEFAULT_MARKET_ORIGIN, DEFAULT_NI_ORIGIN, DEFAULT_PITH_ORIGIN, PithClient


def _find_ni_agent() -> list[str]:
    """Command that runs ni-agent: the one named in NI_AGENT_BIN, otherwise the copy shipped in this package."""
    env_bin = os.environ.get("NI_AGENT_BIN")
    if env_bin and os.path.exists(env_bin):
        return [env_bin]
    return [sys.executable, str(Path(__file__).with_name("_ni_agent.py"))]


def claim_id(claim: str) -> str:
    """The 64-hex address that ni gives a claim written in words, so answers can be read back."""
    from ._ni_agent import compile_l1

    return compile_l1(f"? {{ root: {'0' * 64} }} : {claim.strip()}")["query_claims"][0].hex()


def run_ni_world(roots: list[str], claims: list[str], *, origin: str = DEFAULT_NI_ORIGIN) -> dict[str, Any]:
    """Run a reader-relative ni v4 world query over ordinary JSON inputs."""
    wanted = [c.strip() for c in claims if c.strip()]
    root_clause = ", ".join(f"root: {r.lstrip('$')}" for r in roots if r.strip())
    expr = f"? {{ {root_clause} }} : {', '.join(wanted)}"
    res = subprocess.run(
        [*_find_ni_agent(), "world", "--origin", origin, expr],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res.returncode != 0:
        return {"ok": False, "error": "ni_world_failed", "stdout": res.stdout.strip()[:400], "stderr": res.stderr.strip()[:400]}
    out = json.loads(res.stdout)
    words = {claim_id(c): c for c in wanted}
    for row in out.get("rows") or []:
        if isinstance(row, dict):
            row["text"] = words.get(row.get("claim"))
    return out


def compare_ni_worlds(
    roots_a: list[str],
    roots_b: list[str],
    claims: list[str],
    *,
    origin: str = DEFAULT_NI_ORIGIN,
) -> dict[str, Any]:
    """Compare verdicts on the same claims under two reader trust policies (World A vs World B)."""
    wa = run_ni_world(roots_a, claims, origin=origin)
    wb = run_ni_world(roots_b, claims, origin=origin)
    if not wa.get("ok") or not wb.get("ok"):
        return {"ok": False, "world_a": wa, "world_b": wb}
    va = {r["claim"]: r for r in (wa.get("rows") or []) if isinstance(r, dict) and "claim" in r}
    vb = {r["claim"]: r for r in (wb.get("rows") or []) if isinstance(r, dict) and "claim" in r}
    diffs = []
    for k in sorted(set(va) | set(vb)):
        ra, rb = va.get(k) or {}, vb.get(k) or {}
        if ra.get("verdict") != rb.get("verdict"):
            diffs.append({
                "claim_id": k,
                "text": ra.get("text") or rb.get("text"),
                "world_a": ra.get("verdict"),
                "world_b": rb.get("verdict"),
                "blockers_b": rb.get("blockers") or [],
            })
    return {
        "ok": True,
        "origin": origin,
        "roots_a": roots_a,
        "roots_b": roots_b,
        "claims": claims,
        "differences": diffs,
        "world_a": wa,
        "world_b": wb,
    }


def main() -> None:
    try:
        from mcp.types import ToolAnnotations

        try:
            from mcp.server.mcpserver import MCPServer  # mcp 2
        except ImportError:
            from mcp.server.fastmcp import FastMCP as MCPServer  # mcp 1
    except ImportError as exc:
        raise SystemExit("Install the optional mcp extra: pip install 'pith-ni[mcp]'") from exc

    # The names used on the wire, which both major versions of the library accept.
    read_only = ToolAnnotations(
        **{"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True}
    )
    mcp = MCPServer("pith-ni")
    pith = PithClient(pith_origin=os.environ.get("PITH_ORIGIN", DEFAULT_PITH_ORIGIN))
    ni_origin = os.environ.get("NI_ORIGIN", DEFAULT_NI_ORIGIN)

    @mcp.tool(title="Check whether a paper supports a proposed claim use", annotations=read_only)
    def check_claim_use(source: str, claim: str = "", version: str = "") -> dict[str, Any]:
        """Check whether an arXiv paper supports, contradicts, or does not address a proposed claim,
        returning exact conditions, Lean 4 formal statement differences, ni content address, and durable cursor."""
        return pith.check(source, claim, version=version or None)

    @mcp.tool(title="Reconsider recorded dependencies against a pinned cursor", annotations=read_only)
    def reconsider_uses(cursor: str, uses: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Compare a pinned Pith evidence cursor against current public evidence, flagging only invalidated dependencies."""
        return pith.reconsider(cursor=cursor, uses=uses or [])

    @mcp.tool(title="Resolve an RFC 6920 ni content address on Pith", annotations=read_only)
    def ni_resolve(ni_uri: str) -> dict[str, Any]:
        """Resolve an RFC 6920 ni:///sha-256;<digest> URI or raw base64url digest to its Pith record or receipt."""
        return pith.resolve_ni(ni_uri)

    @mcp.tool(title="Query a reader-relative ni v4 world", annotations=read_only)
    def ni_world_query(roots: list[str], claims: list[str]) -> dict[str, Any]:
        """Evaluate claims under a specified set of trusted ni v4 roots using grounded attack semantics."""
        return run_ni_world(roots, claims, origin=ni_origin)

    @mcp.tool(title="Compare two competing ni v4 trust worlds", annotations=read_only)
    def compare_worlds(roots_a: list[str], roots_b: list[str], claims: list[str]) -> dict[str, Any]:
        """Show which scientific claims change verdict (IN vs OUT) between two reader trust policies."""
        return compare_ni_worlds(roots_a, roots_b, claims, origin=ni_origin)

    @mcp.tool(title="Route any arXiv paper into the 24,807-paper live ni v4 formal graph", annotations=read_only)
    def lookup_formal_paper(arxiv_id: str, include_pith_detail: bool = True) -> dict[str, Any]:
        """Locate an arXiv paper's exact live ni v4 shard root across the 24,807-paper Lean 4 formal graph
        (plus megatheorem, conflict, and open formal-conjecture roots) and fetch Pith's Lean 4 detail."""
        return pith.lookup_formal_paper(arxiv_id, include_pith_detail=include_pith_detail)

    @mcp.tool(title="Inspect live ni verification market status and verifier pins", annotations=read_only)
    def market_status() -> dict[str, Any]:
        """Return live public health, verifier digests, Lean 4 toolchain readiness, and open-bounty counts
        from the ni verified-truth market at distinction.one."""
        market_origin = os.environ.get("NI_MARKET_ORIGIN", DEFAULT_MARKET_ORIGIN)
        return pith.market_status(market_origin=market_origin)

    @mcp.tool(title="List open proof-gated public-science verification bounties", annotations=read_only)
    def list_open_bounties(domain: str = "") -> dict[str, Any]:
        """Browse open proof-gated public-science bounties on distinction.one (Lean 4 proofs, Python sandbox
        checks, exact math, and citation-graph queries). Pass domain='4' for Lean 4 bounties."""
        market_origin = os.environ.get("NI_MARKET_ORIGIN", DEFAULT_MARKET_ORIGIN)
        return pith.list_open_bounties(domain=domain or None, market_origin=market_origin)

    @mcp.tool(title="Get public terms and canonical ni URI for a specific verification bounty", annotations=read_only)
    def get_bounty(bounty_id: str) -> dict[str, Any]:
        """Fetch full canonical specification, commit/reveal deadlines, and verifier pins for one bounty ID."""
        market_origin = os.environ.get("NI_MARKET_ORIGIN", DEFAULT_MARKET_ORIGIN)
        return pith.get_bounty(bounty_id, market_origin=market_origin)

    mcp.run()


if __name__ == "__main__":
    main()
