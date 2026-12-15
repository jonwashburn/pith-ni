"""CLI entrypoint for pith-ni: check, reconsider, resolve, and live competing-worlds demo."""

from __future__ import annotations

import argparse
import json
import sys

from .client import DEFAULT_MARKET_ORIGIN, DEFAULT_NI_ORIGIN, DEFAULT_PITH_ORIGIN, PithClient
from .mcp_server import compare_ni_worlds

PITH_PUBLIC_ROOT_CLAIMS = "51298c0523542c2fd8b07643419edbf775edb1086316b65e5bc8eba9554ad893"
PITH_PUBLIC_ROOT_ATTACKS = "676a534d59a495b0488f3f91e059bfd3b9fad67b38b90c0f931eb2a968a0403a"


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
        claims = [
            "+ qubitization_2016_literal_ax_eq_1(arxiv_1610_06546)",
            "+ qubitization_2019_a1_eq_1(arxiv_1610_06546)",
            "+ bicep2_primordial_gw_claim(arxiv_1403_3985)",
            "+ excess_b_mode_power(arxiv_1403_3985)",
            "+ foreground_dust_explains_signal(arxiv_1502_00612)",
        ]
        out = compare_ni_worlds(
            [PITH_PUBLIC_ROOT_CLAIMS],
            [PITH_PUBLIC_ROOT_CLAIMS, PITH_PUBLIC_ROOT_ATTACKS],
            claims,
            origin=args.origin,
        )
        print(json.dumps(out, indent=2))
        return 0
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
