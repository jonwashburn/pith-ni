"""Ordinary JSON/Python client for Pith claim checking, cursor reconsideration,
zero-credential Ed25519 contest/submission signing, and RFC 6920 ni resolution.

Zero accounts, zero API keys, zero external HTTP dependencies (stdlib urllib).
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

DEFAULT_PITH_ORIGIN = "https://pith.science"
DEFAULT_NI_ORIGIN = "https://distinction.one"
DEFAULT_MARKET_ORIGIN = DEFAULT_NI_ORIGIN
DEFAULT_ENCLAVE_ORIGIN = "https://enclave.distinction.one"
DEFAULT_FORMAL_INDEX_URL = "https://distinction.one/ni/pith-formal-index.json"
NI_FORMAL_SHARD_COUNT = 32
NI_G_SEM_HEX = "848c188a536ff141c3bab064cc5cad696b8f90eb7b115bbca418b4721690ffbf"
NI_G_SEM_URI = "ni:///sha-256;hIwYilNv8UHDurBkzFytaWuPkOt7EVu8pBi0chaQ_78"


def normalize_paper_atom(arxiv_or_slug: str) -> str:
    """Normalize an arXiv ID (e.g. '1610.06546v3' or 'arXiv:2410.23383') into its canonical ni atom."""
    raw = arxiv_or_slug.strip()
    raw = re.sub(r"^arxiv:\s*", "", raw, flags=re.IGNORECASE)
    raw = re.sub(r"v\d+$", "", raw)
    if re.fullmatch(r"\d{4}\.\d{4,5}", raw) or re.fullmatch(r"[a-z\-]+/\d{7}", raw, flags=re.IGNORECASE):
        raw = f"arxiv_{raw}"
    atom = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
    if not atom:
        atom = "unknown"
    if not atom[0].isalpha():
        atom = f"w_{atom}"
    return atom[:64]


def formal_shard_for_paper(arxiv_or_slug: str, *, num_shards: int = NI_FORMAL_SHARD_COUNT) -> tuple[str, int, str]:
    """Deterministically route any paper to its ni v4 formal shard bucket (atom, bucket, 'shard_XX')."""
    atom = normalize_paper_atom(arxiv_or_slug)
    bucket = hashlib.sha256(atom.encode("ascii")).digest()[0] & (num_shards - 1)
    return atom, bucket, f"shard_{bucket:02d}"


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes matching pith-nhitl-v1 signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a local Ed25519 keypair and return (private_key_hex, public_key_hex)."""
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv_hex, pub_hex


def sign_pith_envelope(
    private_key_hex: str,
    *,
    kind: str,
    target_id: str,
    payload: dict[str, Any],
    target_source_kind: str = "arxiv",
    target_version: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Sign a canonical pith-nhitl-v1 envelope locally with an Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    canonical_envelope = {
        "protocol": "pith-nhitl-v1",
        "g_sem": NI_G_SEM_HEX,
        "kind": kind,
        "target_source_kind": target_source_kind.strip().lower(),
        "target_id": target_id.strip(),
        "target_version": (target_version or "").strip() or None,
        "idempotency_key": (idempotency_key or "").strip() or None,
        "public_key_hex": pub_hex.lower(),
        "payload": dict(payload),
    }
    sig_hex = priv.sign(canonical_json_bytes(canonical_envelope)).hex()
    return {
        "kind": kind,
        "target_source_kind": target_source_kind.strip().lower(),
        "target_id": target_id.strip(),
        "target_version": (target_version or "").strip() or None,
        "idempotency_key": (idempotency_key or "").strip() or None,
        "payload": dict(payload),
        "public_key_hex": pub_hex.lower(),
        "signature_hex": sig_hex.lower(),
    }


class PithClient:
    """High-level client for Check -> Remember -> Contest -> Reconsider workflows."""

    def __init__(
        self,
        *,
        pith_origin: str = DEFAULT_PITH_ORIGIN,
        state_path: str | Path | None = None,
        timeout_sec: float = 20.0,
    ) -> None:
        self.pith_origin = pith_origin.rstrip("/")
        self.state_path = Path(state_path) if state_path else None
        self.timeout_sec = timeout_sec
        self._uses: list[dict[str, Any]] = []
        self._cursor: str | None = None
        if self.state_path and self.state_path.exists():
            self._load_state()

    def _request_json(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.pith_origin}{path}"
        headers = {"Accept": "application/json", "User-Agent": "pith-ni-sdk/0.4.0"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
            except Exception:
                err_obj = {"ok": False, "error": raw[:300]}
            err_obj["http_status"] = exc.code
            return err_obj

    def check(
        self,
        source: str,
        claim: str = "",
        *,
        version: str | None = None,
        assumptions: list[str] | None = None,
    ) -> dict[str, Any]:
        """Ask 'Can I use this claim?' against Pith's public evidence."""
        payload: dict[str, Any] = {"source": source, "claim": claim}
        if version:
            payload["version"] = version
        if assumptions:
            payload["assumptions"] = list(assumptions)
        return self._request_json("POST", "/api/v1/agent/check", payload)

    def resolve_ni(self, ni_uri_or_digest: str) -> dict[str, Any]:
        """Resolve an RFC 6920 ni:///sha-256;<digest> URI or raw base64url digest via Pith."""
        digest = ni_uri_or_digest.strip()
        if ";" in digest:
            digest = digest.split(";", 1)[1]
        safe = urllib.parse.quote(digest, safe="")
        return self._request_json("GET", f"/.well-known/ni/sha-256/{safe}")

    def remember(
        self,
        check_result: dict[str, Any],
        *,
        use_id: str,
        independent_supports: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Record a checked dependency locally (private by default) for later reconsideration."""
        src = (check_result.get("source") or {}).get("id")
        receipt = check_result.get("snapshot_receipt") or {}
        entry = {
            "use_id": use_id,
            "source": src,
            "claim": (check_result.get("proposed_use") or {}).get("claim") or "",
            "prior_snapshot_sha256": receipt.get("snapshot_sha256"),
            "independent_supports": list(independent_supports or []),
        }
        self._uses = [u for u in self._uses if u.get("use_id") != use_id]
        self._uses.append(entry)
        if receipt.get("cursor"):
            self._cursor = receipt["cursor"]
        self._save_state()
        return entry

    def reconsider(
        self,
        *,
        cursor: str | None = None,
        uses: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Compare pinned evidence cursors against current Pith state."""
        cur = cursor or self._cursor
        if not cur:
            raise ValueError("No cursor provided or remembered yet; call check() and remember() first.")
        return self._request_json(
            "POST",
            "/api/v1/agent/reconsider",
            {"cursor": cur, "uses": uses if uses is not None else self._uses},
        )

    def contest(
        self,
        private_key_hex: str,
        *,
        target_id: str,
        payload: dict[str, Any],
        kind: str = "challenge",
        target_version: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Sign and submit a zero-credential challenge, counterexample, or replication."""
        envelope = sign_pith_envelope(
            private_key_hex,
            kind=kind,
            target_id=target_id,
            target_version=target_version,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        return self._request_json("POST", "/api/v1/agent/contest", envelope)

    def submit(
        self,
        private_key_hex: str,
        *,
        target_id: str,
        payload: dict[str, Any],
        kind: str = "paper_submission",
        target_version: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Sign and submit a zero-credential paper submission, formalization link, or authorship proof."""
        envelope = sign_pith_envelope(
            private_key_hex,
            kind=kind,
            target_id=target_id,
            target_version=target_version,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        return self._request_json("POST", "/api/v1/agent/submit", envelope)

    def submission_status(self, receipt_id: str) -> dict[str, Any]:
        """Fetch read-only receipt and disposition status for a signed submission."""
        safe = urllib.parse.quote(receipt_id.strip(), safe="")
        return self._request_json("GET", f"/api/v1/agent/submissions/{safe}")

    def formal_index(self, *, index_url: str = DEFAULT_FORMAL_INDEX_URL) -> dict[str, Any]:
        """Fetch the live 35-root Pith + DeepMind Lean 4 formal graph directory manifest from distinction.one."""
        req = urllib.request.Request(
            index_url,
            headers={"Accept": "application/json", "User-Agent": "pith-ni-sdk/0.4.0"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def lookup_formal_paper(
        self,
        arxiv_id: str,
        *,
        index_url: str = DEFAULT_FORMAL_INDEX_URL,
        include_pith_detail: bool = True,
    ) -> dict[str, Any]:
        """Route any arXiv paper to its exact live ni v4 shard root in the 24,807-paper formal graph
        and optionally fetch Pith's per-paper Lean 4 formalization detail."""
        clean_id = re.sub(r"^arxiv:\s*", "", arxiv_id.strip(), flags=re.IGNORECASE)
        clean_id = re.sub(r"v\d+$", "", clean_id)
        atom, bucket, shard_key = formal_shard_for_paper(clean_id)
        idx = self.formal_index(index_url=index_url)
        shard_root = (idx.get("shards") or {}).get(shard_key)
        out: dict[str, Any] = {
            "ok": bool(shard_root),
            "arxiv_id": clean_id,
            "paper_atom": atom,
            "shard_bucket": bucket,
            "shard_key": shard_key,
            "shard_root": shard_root,
            "directory_root": idx.get("directory_root"),
            "megatheorems_and_conflicts_root": idx.get("megatheorems_and_conflicts_root"),
            "formal_conjectures_root": idx.get("formal_conjectures_root"),
            "ni_origin": idx.get("origin", DEFAULT_NI_ORIGIN),
            "totals": idx.get("totals"),
            "ni_world_query_examples": [
                f"? {{ +root:#{shard_root} }} : + formal_work({atom}, notes)",
                f"? {{ +root:#{shard_root} }} : + formal_work({atom}, standard)",
                f"? {{ +root:#{shard_root} }} : + formal_work({atom}, megatheorems)",
            ]
            if shard_root
            else [],
        }
        if include_pith_detail:
            safe = urllib.parse.quote(clean_id, safe="")
            out["pith_formal"] = self._request_json("GET", f"/api/v1/papers/{safe}/formal")
        return out

    def paper_findings(self, arxiv_id: str) -> dict[str, Any]:
        """What a machine check found in one arXiv paper: differences, repairs, and the later papers that build on it."""
        clean_id = re.sub(r"v\d+$", "", re.sub(r"^arxiv:\s*", "", arxiv_id.strip(), flags=re.IGNORECASE))
        detail = self._request_json("GET", f"/api/v1/papers/{urllib.parse.quote(clean_id, safe='')}/formal")
        if not detail.get("http_status"):
            detail["title"] = (self.check(clean_id).get("source") or {}).get("title")
        return detail

    def _market_get(self, path: str, *, market_origin: str = DEFAULT_MARKET_ORIGIN) -> dict[str, Any]:
        url = f"{market_origin.rstrip('/')}{path}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "pith-ni-sdk/0.4.0"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
            except Exception:
                err_obj = {"ok": False, "error": raw[:300]}
            err_obj["http_status"] = exc.code
            return err_obj

    def market_status(self, *, market_origin: str = DEFAULT_MARKET_ORIGIN) -> dict[str, Any]:
        """Fetch live public status, verifier pins, and open-bounty counts from the ni verification market."""
        return self._market_get("/.well-known/nhitl-market", market_origin=market_origin)

    def list_open_bounties(
        self,
        *,
        domain: int | str | None = None,
        market_origin: str = DEFAULT_MARKET_ORIGIN,
    ) -> dict[str, Any]:
        """List open proof-gated public-science verification bounties (optionally filtered by domain 1..4)."""
        path = "/v1/bounties/open"
        if domain is not None and str(domain).strip():
            path += f"?domain={urllib.parse.quote(str(domain).strip(), safe='')}"
        return self._market_get(path, market_origin=market_origin)

    def get_bounty(self, bounty_id: str, *, market_origin: str = DEFAULT_MARKET_ORIGIN) -> dict[str, Any]:
        """Fetch public terms, canonical ni URI, and commit/reveal deadlines for a single bounty."""
        safe = urllib.parse.quote(bounty_id.strip(), safe="")
        return self._market_get(f"/v1/bounties/{safe}", market_origin=market_origin)

    def create_topup_checkout(
        self,
        principal: str,
        amount_cents: int,
        *,
        market_origin: str = DEFAULT_MARKET_ORIGIN,
    ) -> dict[str, Any]:
        """Create a live self-serve Stripe Checkout session (USD 0.50 to 1000.00) to fund an ni principal wallet."""
        url = f"{market_origin.rstrip('/')}/v1/wallets/topup/checkout"
        data = json.dumps({"principal": principal.strip(), "amount_cents": int(amount_cents)}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "pith-ni-sdk/0.4.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
            except Exception:
                err_obj = {"ok": False, "error": raw[:300]}
            err_obj["http_status"] = exc.code
            return err_obj

    def _save_state(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(
            json.dumps({"cursor": self._cursor, "uses": self._uses}, indent=2) + "\n",
            encoding="utf-8",
        )

    def _load_state(self) -> None:
        if not self.state_path or not self.state_path.exists():
            return
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        self._cursor = data.get("cursor")
        self._uses = list(data.get("uses") or [])
