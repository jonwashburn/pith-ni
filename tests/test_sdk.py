"""Unit tests for pith-ni Python SDK, Ed25519 envelope signing, and citation_watch."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from pith_ni import (
    NI_G_SEM_HEX,
    PithClient,
    canonical_json_bytes,
    formal_shard_for_paper,
    generate_ed25519_keypair,
    normalize_paper_atom,
    sign_pith_envelope,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import citation_watch  # noqa: E402


def test_ed25519_envelope_roundtrip():
    priv_hex, pub_hex = generate_ed25519_keypair()
    env = sign_pith_envelope(
        priv_hex,
        kind="counterexample",
        target_id="1610.06546",
        target_version="v1",
        payload={"counterexample": "x = 0 violates A(x) = 1"},
    )
    assert env["public_key_hex"] == pub_hex
    canonical = {
        "protocol": "pith-nhitl-v1",
        "g_sem": NI_G_SEM_HEX,
        "kind": env["kind"],
        "target_source_kind": env["target_source_kind"],
        "target_id": env["target_id"],
        "target_version": env["target_version"],
        "idempotency_key": env["idempotency_key"],
        "public_key_hex": env["public_key_hex"],
        "payload": env["payload"],
    }
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    pub.verify(bytes.fromhex(env["signature_hex"]), canonical_json_bytes(canonical))


def test_client_remember_persists_state(tmp_path: Path):
    state = tmp_path / "cursors.json"
    c = PithClient(state_path=state)
    c.remember(
        {
            "source": {"id": "1610.06546"},
            "proposed_use": {"claim": "A(1) = 1 holds"},
            "snapshot_receipt": {"snapshot_sha256": "a" * 64, "cursor": "eyJ2IjoxfQ"},
        },
        use_id="sec-2",
    )
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["cursor"] == "eyJ2IjoxfQ"
    assert saved["uses"][0]["use_id"] == "sec-2"


def test_citation_watch_discovers_arxiv_ids(tmp_path: Path):
    doc = tmp_path / "report.md"
    doc.write_text("We build on arXiv:1610.06546v3 and 1403.3985v1 and 1502.00612.\n", encoding="utf-8")
    ids = citation_watch.discover_arxiv_ids([str(tmp_path)])
    assert ids == ["1403.3985", "1502.00612", "1610.06546"]


def test_formal_shard_routing_is_deterministic_and_version_invariant():
    assert normalize_paper_atom("arXiv:2410.23383v2") == "arxiv_2410_23383"
    a1, b1, k1 = formal_shard_for_paper("2410.23383")
    a2, b2, k2 = formal_shard_for_paper("arXiv:2410.23383v1")
    assert (a1, b1, k1) == (a2, b2, k2)
    assert 0 <= b1 < 32
    assert k1 == f"shard_{b1:02d}"


def test_market_client_builds_expected_routes(monkeypatch):
    seen: list[tuple[str, str]] = []

    def fake_market_get(self, path: str, *, market_origin: str = "https://distinction.one"):
        seen.append((market_origin, path))
        return {"ok": True, "path": path}

    monkeypatch.setattr(PithClient, "_market_get", fake_market_get)
    c = PithClient()
    assert c.market_status()["path"] == "/.well-known/nhitl-market"
    assert c.list_open_bounties()["path"] == "/v1/bounties/open"
    assert c.list_open_bounties(domain=4)["path"] == "/v1/bounties/open?domain=4"
    assert c.get_bounty("bty_demo_123")["path"] == "/v1/bounties/bty_demo_123"
    assert len(seen) == 4


def test_bundled_ni_agent_is_the_published_file():
    """The helper shipped here is byte for byte the one at https://distinction.one/downloads/ni-agent.py."""
    import hashlib

    helper = Path(__file__).resolve().parents[1] / "pith_ni" / "_ni_agent.py"
    assert hashlib.sha256(helper.read_bytes()).hexdigest() == "eb5cec9a737a5aecf97609cf01ffb4d9ceefffbfd972a257038f626da8d7dd06"


def test_worlds_need_no_extra_install(monkeypatch):
    from pith_ni import mcp_server

    monkeypatch.delenv("NI_AGENT_BIN", raising=False)
    cmd = mcp_server._find_ni_agent()
    assert cmd[0] == sys.executable and Path(cmd[1]).name == "_ni_agent.py" and Path(cmd[1]).exists()
    assert mcp_server.claim_id("+ bicep2_primordial_gw_claim(arxiv_1403_3985)") == (
        "adfe35b0d384eb183ca3bb80cb7bb485aace94df4a7efb70363bc42696e8b508"
    )


def test_paper_is_described_in_words():
    from pith_ni.cli import describe_paper

    form = {
        "source_name": "Example Corpus",
        "theorem_count": 12,
        "has_errata": True,
        "is_disproof": True,
        "errata_items": [
            {"kind": "discrepancy", "title": "Remark", "body": "One difference was noted:"},
            {"kind": "disproof", "title": "Lemma 6", "body": "Fails as printed.\n   - **Witness**: `w`\n   - **Repair**: `r`"},
        ],
        "downstream_total": 2,
        "downstream_sample": [{"year": 2019, "arxiv_id": "1912.08854", "title": "A later paper"}],
        "source_url": "https://example.org",
    }
    text = describe_paper("A paper", {"arxiv_id": "1610.06546", "formalizations": [form]})
    assert "Lemma 6" in text and "\n   Repair: r" in text and "2 later papers" in text
    assert "Remark" not in text
    assert "not a verdict that the paper is wrong" in text
    assert "No machine-checked version" in describe_paper("B", {"arxiv_id": "1706.03762", "formalizations": []})


def test_paper_rejects_what_is_not_an_arxiv_number(capsys):
    from pith_ni.cli import main

    assert main(["paper", "hello"]) == 2
    assert "is not an arXiv number" in capsys.readouterr().err
