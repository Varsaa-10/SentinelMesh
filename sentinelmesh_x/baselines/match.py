"""Technique matching and coverage helpers for external comparison baselines."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

_REPO_ROOT = Path(__file__).resolve().parents[2]
MATCH_LEVELS = ("exact", "parent")


def parent_technique(tech_id: str) -> str:
    """Return the parent MITRE ATT&CK ID (portion before any dot)."""
    return str(tech_id).strip().split(".", 1)[0]


def matches_technique(pred: str, truth: str, level: str = "exact") -> bool:
    """Return True if `pred` matches `truth` at `level` ('exact' or 'parent')."""
    if level not in MATCH_LEVELS:
        raise ValueError(f"Unsupported match level {level!r}; expected one of {MATCH_LEVELS}")
    pred_clean = str(pred).strip()
    truth_clean = str(truth).strip()
    if not pred_clean or not truth_clean:
        return False
    if level == "exact":
        return pred_clean == truth_clean
    return parent_technique(pred_clean) == parent_technique(truth_clean)


def match_rank(ranked_ids: Sequence[str], truth: str, level: str = "exact") -> int:
    """Return 1-based rank of the first prediction matching `truth`, or len+1 if absent."""
    if level not in MATCH_LEVELS:
        raise ValueError(f"Unsupported match level {level!r}; expected one of {MATCH_LEVELS}")
    for idx, pred in enumerate(ranked_ids, 1):
        if matches_technique(pred, truth, level=level):
            return idx
    return len(ranked_ids) + 1


def technique_coverage(
    targets: Iterable[str],
    candidates: Iterable[str],
) -> Dict[str, Any]:
    """Compute exact and parent-level coverage of `targets` by `candidates`."""
    target_list = sorted({str(t).strip() for t in targets if str(t).strip()})
    cand_list = sorted({str(c).strip() for c in candidates if str(c).strip()})
    cand_set = set(cand_list)
    by_parent: Dict[str, List[str]] = {}
    for cand in cand_list:
        by_parent.setdefault(parent_technique(cand), []).append(cand)

    exact_covered: List[str] = []
    parent_covered: List[str] = []
    parent_only: List[str] = []
    not_covered: List[str] = []
    matched_candidates: Dict[str, List[str]] = {}

    for target in target_list:
        p = parent_technique(target)
        parent_matches = by_parent.get(p, [])
        if target in cand_set:
            exact_covered.append(target)
        if parent_matches:
            parent_covered.append(target)
            matched_candidates[target] = list(parent_matches)
            if target not in cand_set:
                parent_only.append(target)
        else:
            not_covered.append(target)

    return {
        "target_count": len(target_list),
        "candidate_count": len(cand_list),
        "exact_count": len(exact_covered),
        "exact_covered": exact_covered,
        "parent_count": len(parent_covered),
        "parent_covered": parent_covered,
        "parent_only_count": len(parent_only),
        "parent_only_covered": parent_only,
        "not_covered_count": len(not_covered),
        "not_covered": not_covered,
        "matched_candidates": matched_candidates,
    }


def study_techniques(gt_path: Optional[Union[str, Path]] = None) -> List[str]:
    """Load sorted unique single-scenario technique IDs from eval/ground_truth.json."""
    path = Path(gt_path) if gt_path is not None else (_REPO_ROOT / "eval" / "ground_truth.json")
    scenarios = json.loads(path.read_text(encoding="utf-8")).get("scenarios", {})
    return sorted(
        {
            str(spec["technique_id"]).strip()
            for sid, spec in scenarios.items()
            if sid != "S10" and isinstance(spec, dict) and spec.get("technique_id")
        }
    )
