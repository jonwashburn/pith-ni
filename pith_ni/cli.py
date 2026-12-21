"""Command line for pith-ni: look up a paper, check a sentence, and see which results changed."""

from __future__ import annotations

import argparse
import json
import re
import sys
import textwrap

from .client import DEFAULT_MARKET_ORIGIN, DEFAULT_NI_ORIGIN, DEFAULT_PITH_ORIGIN, PithClient
from .mcp_server import compare_ni_worlds

PITH_PUBLIC_ROOT_CLAIMS = "51298c0523542c2fd8b07643419edbf775edb1086316b65e5bc8eba9554ad893"
PITH_PUBLIC_ROOT_ATTACKS = "676a534d59a495b0488f3f91e059bfd3b9fad67b38b90c0f931eb2a968a0403a"


DEMO_CLAIMS = [
    ("+ qubitization_2016_literal_ax_eq_1(arxiv_1610_06546)", "Qubitization, 2016 wording: A(x) = 1 for every x"),
    ("+ qubitization_2019_a1_eq_1(arxiv_1610_06546)", "Qubitization, 2019 wording: A(1) = 1"),
    ("+ bicep2_primordial_gw_claim(arxiv_1403_3985)", "BICEP2 saw primordial gravitational waves"),
    ("+ excess_b_mode_power(arxiv_1403_3985)", "BICEP2 saw excess B-mode power"),
    ("+ foreground_dust_explains_signal(arxiv_1502_00612)", "Dust in our own galaxy explains the signal"),
]


def _wrap(text: str, indent: str = "   ") -> str:
    text = re.sub(r"\s+", " ", text.replace("**", "").replace("`", "")).strip()
    return textwrap.fill(text, width=96, initial_indent=indent, subsequent_indent=indent)


def _paragraphs(body: str, indent: str = "   ") -> str:
    """Wrap a Markdown note, putting each bullet or numbered point on its own line."""
    parts = re.split(r"\n\s*(?:[-*]\s+|(?=\d+\.\s))|\n\s*\n", body)
    return "\n".join(_wrap(part, indent) for part in parts if part.strip())


def describe_paper(title: str | None, detail: dict, *, full: bool = False) -> str:
    """Put Pith's formal record of one paper into words a person can read."""
    arxiv_id = detail.get("arxiv_id", "")
    out = [f"{title or 'arXiv paper'} (arXiv {arxiv_id})", ""]
    forms = detail.get("formalizations") or []
    if not forms:
        out.append("No machine-checked version of this paper is in the corpus yet.")
        return "\n".join(out)
    for form in forms:
        items = [e for e in form.get("errata_items") or [] if (e.get("kind") or "") == "disproof" or not form.get("is_disproof")]
        out.append(f"Machine-checked by {form.get('source_name')}: {form.get('theorem_count')} theorems in Lean 4.")
        if form.get("has_errata"):
            out.append("Some printed statements differ from what could be proved:")
        else:
            out.append("No difference from the printed statements was noted.")
        for item in items:
            body = item.get("body") or ""
            shown = body if full or len(body) <= 900 else body[:900].rsplit(" ", 1)[0]
            out += ["", _wrap(item.get("title") or "Difference"), _paragraphs(shown + ("" if len(shown) >= len(body) else " ..."))]
        out.append("")
        if form.get("downstream_total"):
            out.append(f"{form['downstream_total']} later papers in Pith's graph build on it. Some of them:")
            for d in (form.get("downstream_sample") or [])[:5]:
                out.append(textwrap.shorten(f"{d.get('year')}  arXiv {d.get('arxiv_id')}  {d.get('title')}", 92, placeholder=" ...").join(["   ", ""]))
            out.append("")
        out.append(f"Proofs: {form.get('source_url')}")
        if form.get("has_errata"):
            out.append(_wrap("A difference can be a typo, an unstated assumption or a choice made in translation. "
                             "It is a question for the authors, not a verdict that the paper is wrong.", indent=""))
    out.append(f"Pith page: https://pith.science/paper/{arxiv_id}")
    if not full:
        out.append("Add --full for the complete text, or --json for the data.")
    return "\n".join(out)


def describe_worlds(out: dict) -> str:
    """Show the two readers side by side in words."""
    names = dict(DEMO_CLAIMS)
    a = {r.get("text"): r.get("verdict") for r in out["world_a"]["rows"]}
    b = {r.get("text"): r.get("verdict") for r in out["world_b"]["rows"]}
    lines = [
        "The same five claims, read by two people.",
        "Reader 1 trusts the original papers. Reader 2 also trusts the later corrections.",
        "",
        f"{'Claim':<52}{'Reader 1':<10}{'Reader 2':<10}",
    ]
    for text, name in DEMO_CLAIMS:
        mark = "  <- changed" if a.get(text) != b.get(text) else ""
        lines.append(f"{names[text]:<52}{a.get(text) or '?':<10}{b.get(text) or '?':<10}{mark}")
    lines += [
        "",
        "IN means the claim stands on the evidence that reader accepts. OUT means it does not.",
        f"Answered live by {out['origin']}. Add --json for the signed handles.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pith-ni", description="Pith + ni scientific citation verification CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_chk = sub.add_parser("check", help="Check whether an arXiv paper supports a proposed claim")
    p_chk.add_argument("source", help="arXiv ID, URL, DOI, or Pith Number")
    p_chk.add_argument("claim", nargs="?", default="", help="Sentence you intend to rely on")
    p_chk.add_argument("--version", default=None)
    p_chk.add_argument("--state", default=None, help="Optional JSON file to remember cursor")
    p_chk.add_argument("--use-id", default=None)
    p_chk.add_argument("--origin", default=DEFAULT_PITH_ORIGIN)

    p_rec = sub.add_parser("reconsider", help="Reconsider remembered dependencies against current Pith state")
    p_rec.add_argument("--state", required=True, help="JSON state file created by check --state")
    p_rec.add_argument("--origin", default=DEFAULT_PITH_ORIGIN)

    p_res = sub.add_parser("resolve", help="Resolve an RFC 6920 ni:///sha-256;<digest> URI on Pith")
    p_res.add_argument("ni_uri")
    p_res.add_argument("--origin", default=DEFAULT_PITH_ORIGIN)

    p_demo = sub.add_parser("demo-worlds", help="Run the live BICEP2 vs Planck and Low & Chuang competing-worlds demo on distinction.one")
    p_demo.add_argument("--origin", default=DEFAULT_NI_ORIGIN)

    p_demo.add_argument("--json", action="store_true", help="Print the full JSON answer")

    p_paper = sub.add_parser("paper", help="What a machine check found in an arXiv paper, and which later papers build on it")
    p_paper.add_argument("arxiv_id", help="arXiv paper ID (e.g. 1610.06546)")
    p_paper.add_argument("--full", action="store_true", help="Print every finding in full")
    p_paper.add_argument("--json", action="store_true", help="Print the data instead of words")
    p_paper.add_argument("--origin", default=DEFAULT_PITH_ORIGIN)

    p_formal = sub.add_parser("formal", help="Route any arXiv paper into the 24,807-paper live ni v4 formal graph and fetch Pith Lean 4 detail")
    p_formal.add_argument("arxiv_id", help="arXiv paper ID (e.g. 2410.23383 or 1610.06546)")
    p_formal.add_argument("--no-pith", action="store_true", help="Return only ni shard routing without fetching Pith detail")
    p_formal.add_argument("--origin", default=DEFAULT_PITH_ORIGIN)

    p_mstatus = sub.add_parser("market-status", help="Fetch live status and verifier pins for the ni public-science verification market")
    p_mstatus.add_argument("--origin", default=DEFAULT_MARKET_ORIGIN)

    p_bounties = sub.add_parser("bounties", help="List open proof-gated public-science verification bounties on distinction.one")
    p_bounties.add_argument("--domain", default=None, help="Optional domain filter (1=khop, 2=exact_math, 3=python, 4=lean4)")
    p_bounties.add_argument("--origin", default=DEFAULT_MARKET_ORIGIN)

    p_bounty = sub.add_parser("bounty", help="Inspect a single open or settled public-science bounty by ID")
    p_bounty.add_argument("bounty_id", help="Bounty ID (e.g. bty_...)")
    p_bounty.add_argument("--origin", default=DEFAULT_MARKET_ORIGIN)

    p_topup = sub.add_parser("topup", help="Create a live Stripe Checkout link to fund a 64-hex ni principal wallet")
    p_topup.add_argument("principal", help="64-hex ni principal ID")
    p_topup.add_argument("amount_cents", type=int, help="USD cents to fund (50 to 100000)")
    p_topup.add_argument("--origin", default=DEFAULT_MARKET_ORIGIN)

    args = parser.parse_args(argv)
    if args.cmd == "check":
        client = PithClient(pith_origin=args.origin, state_path=args.state)
        out = client.check(args.source, args.claim, version=args.version)
        if args.state:
            client.remember(out, use_id=args.use_id or args.source)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "reconsider":
        client = PithClient(pith_origin=args.origin, state_path=args.state)
        print(json.dumps(client.reconsider(), indent=2))
        return 0
    if args.cmd == "resolve":
        client = PithClient(pith_origin=args.origin)
        print(json.dumps(client.resolve_ni(args.ni_uri), indent=2))
        return 0
    if args.cmd == "demo-worlds":
        out = compare_ni_worlds(
            [PITH_PUBLIC_ROOT_CLAIMS],
            [PITH_PUBLIC_ROOT_CLAIMS, PITH_PUBLIC_ROOT_ATTACKS],
            [text for text, _ in DEMO_CLAIMS],
            origin=args.origin,
        )
        if not out.get("ok"):
            print(json.dumps(out, indent=2))
            return 1
        print(json.dumps(out, indent=2) if args.json else describe_worlds(out))
        return 0
    if args.cmd == "paper":
        if not re.search(r"\d{4}\.\d{4,5}|[a-z-]+(\.[A-Z]{2})?/\d{7}", args.arxiv_id):
            print(f"{args.arxiv_id!r} is not an arXiv number. Try: pith-ni paper 1610.06546", file=sys.stderr)
            return 2
        client = PithClient(pith_origin=args.origin)
        detail = client.paper_findings(args.arxiv_id)
        if args.json:
            print(json.dumps(detail, indent=2))
        elif detail.get("http_status") or detail.get("ok") is False:
            print(f"Pith could not answer for {args.arxiv_id}: {detail.get('error') or detail.get('detail') or detail.get('http_status')}")
        else:
            print(describe_paper(detail.get("title"), detail, full=args.full))
        return 1 if detail.get("http_status") else 0
    if args.cmd == "formal":
        client = PithClient(pith_origin=args.origin)
        out = client.lookup_formal_paper(args.arxiv_id, include_pith_detail=not args.no_pith)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "market-status":
        client = PithClient()
        print(json.dumps(client.market_status(market_origin=args.origin), indent=2))
        return 0
    if args.cmd == "bounties":
        client = PithClient()
        print(json.dumps(client.list_open_bounties(domain=args.domain, market_origin=args.origin), indent=2))
        return 0
    if args.cmd == "bounty":
        client = PithClient()
        print(json.dumps(client.get_bounty(args.bounty_id, market_origin=args.origin), indent=2))
        return 0
    if args.cmd == "topup":
        client = PithClient()
        print(json.dumps(client.create_topup_checkout(args.principal, args.amount_cents, market_origin=args.origin), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
