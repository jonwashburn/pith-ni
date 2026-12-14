#!/usr/bin/env python3
"""Scan a repository for arXiv citations, check them against Pith, pin ni cursors,
and flag any citation whose upstream evidence changed since the last run.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

ARXIV_RE = re.compile(r"\b(?:arXiv:)?(\d{4}\.\d{4,5}(?:v\d+)?)\b")
SCAN_EXTS = {".md", ".tex", ".txt", ".rst", ".bib", ".py", ".ts", ".js", ".json", ".yml", ".yaml"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}


def discover_arxiv_ids(roots: list[str]) -> list[str]:
    found: set[str] = set()
    for root in roots:
        p = Path(root)
        files = [p] if p.is_file() else list(p.rglob("*"))
        for f in files:
            if not f.is_file() or f.suffix.lower() not in SCAN_EXTS:
                continue
            if any(part in SKIP_DIRS for part in f.parts):
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for m in ARXIV_RE.finditer(text):
                base = re.sub(r"v\d+$", "", m.group(1), flags=re.I)
                found.add(base)
    return sorted(found)


def post_json(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "pith-ni-citation-watch/0.1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--paths", default=".")
    ap.add_argument("--cursor-file", default=".pith-ni-cursors.json")
    ap.add_argument("--origin", default="https://pith.science")
    ap.add_argument("--fail-on-change", action="store_true")
    args = ap.parse_args()

    origin = args.origin.rstrip("/")
    cursor_path = Path(args.cursor_file)
    prior = json.loads(cursor_path.read_text(encoding="utf-8")) if cursor_path.exists() else {"sources": {}}
    prior_sources: dict = prior.get("sources") or {}

    arxiv_ids = discover_arxiv_ids(args.paths.split())
    if not arxiv_ids:
        print("No arXiv citations found in scanned paths.")
        return 0

    changed: list[dict] = []
    updated: dict[str, dict] = {}
    for aid in arxiv_ids:
        res = post_json(f"{origin}/api/v1/agent/check", {"source": aid, "claim": ""})
        receipt = res.get("snapshot_receipt") or {}
        fresh_sha = receipt.get("snapshot_sha256")
        prev = prior_sources.get(aid) or {}
        prev_sha = prev.get("snapshot_sha256")
        formal_diffs = (res.get("formal_scope") or {}).get("statement_differences") or []
        entry = {
            "source": aid,
            "title": (res.get("source") or {}).get("title"),
            "record_ni_uri": (res.get("ni") or {}).get("record_ni_uri"),
            "snapshot_sha256": fresh_sha,
            "cursor": receipt.get("cursor"),
            "formal_diff_count": len(formal_diffs),
            "strongest_objection": res.get("strongest_objection"),
        }
        updated[aid] = entry
        if prev_sha and fresh_sha and prev_sha != fresh_sha:
            changed.append(entry)
            print(f"[CHANGED] arXiv:{aid} ({entry['title']}) | diffs={len(formal_diffs)} | objection={entry['strongest_objection']}")
        else:
            tag = "FORMAL_DIFF" if formal_diffs else "OK"
            print(f"[{tag}] arXiv:{aid} ({entry['title']}) | ni={entry['record_ni_uri']}")

    cursor_path.write_text(json.dumps({"origin": origin, "sources": updated}, indent=2) + "\n", encoding="utf-8")
    print(f"Checked {len(arxiv_ids)} citations; {len(changed)} changed since previous cursor. Saved {cursor_path}.")
    if changed and args.fail_on_change:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
