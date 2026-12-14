"""Lightweight PaperQA2 post-answer hook that checks cited arXiv papers via Pith + ni
and saves a local reconsideration cursor file alongside the generated answer.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pith_ni import PithClient

_ARXIV_RE = re.compile(r"\b(\d{4}\.\d{4,5}(?:v\d+)?)\b")


def verify_paperqa_answer(
    answer_text: str,
    *,
    state_file: str | Path = ".paperqa_pith_cursors.json",
    pith_origin: str = "https://pith.science",
) -> list[dict[str, Any]]:
    """Extract cited arXiv IDs from a PaperQA2 answer, check them against Pith, and persist cursors."""
    client = PithClient(pith_origin=pith_origin, state_path=state_file)
    arxiv_ids = sorted({re.sub(r"v\d+$", "", m.group(1), flags=re.I) for m in _ARXIV_RE.finditer(answer_text)})
    reports: list[dict[str, Any]] = []
    for aid in arxiv_ids:
        res = client.check(aid, answer_text[:500])
        client.remember(res, use_id=f"paperqa:{aid}")
        reports.append({
            "arxiv_id": aid,
            "status": res.get("status"),
            "record_ni_uri": (res.get("ni") or {}).get("record_ni_uri"),
            "conditions": res.get("conditions") or [],
            "formal_differences": (res.get("formal_scope") or {}).get("statement_differences") or [],
            "coverage_gaps": res.get("coverage_gaps") or [],
        })
    return reports
