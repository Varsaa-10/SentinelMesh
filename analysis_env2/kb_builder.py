"""Frozen-generator knowledge sets (K_ALL, K_DESIGNATED) and ENV2 KB builder."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.data import clean_record, ground_truth, load_corpus  # noqa: E402
from sentinelmesh_x.knowledge_gen import (  # noqa: E402
    DetectorKnowledge,
    generate_all,
    load_stock_falco_rules,
    to_kb_signature,
)
from sentinelmesh_x.retrieval import KBIndex, make_records  # noqa: E402
from sentinelmesh_x.test_sentinelmesh_x import EXPECTED_STOCK_19  # noqa: E402


def _clean_serializable(obj: Any) -> Any:
    """Exact cleaning function matching tools/knowledge_hash.py."""
    if dataclasses.is_dataclass(obj):
        return {k: _clean_serializable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): _clean_serializable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_clean_serializable(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return repr(obj)


def serialize_knowledge_hash(
    dks: Sequence[DetectorKnowledge],
    *,
    include_empty_technique: bool = True,
) -> str:
    """Compute SHA-256 over a knowledge set using the exact serialisation of tools/knowledge_hash.py."""
    if include_empty_technique:
        techs = sorted({d.technique for d in dks})
    else:
        techs = sorted({d.technique for d in dks if d.technique})
    out = {
        "detectors": [_clean_serializable(d) for d in dks],
        "kb_signatures": {t: _clean_serializable(to_kb_signature(list(dks), t)) for t in techs},
        "kb_signatures_lex": {
            t: _clean_serializable(to_kb_signature(list(dks), t, lexicon=True)) for t in techs
        },
    }
    encoded = json.dumps(out, sort_keys=True, default=repr).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def study_25_techniques(repo_root: Path = REPO_ROOT) -> List[str]:
    """Return the sorted 25 study techniques defined in eval/ground_truth.json (excluding S10)."""
    gt_path = repo_root / "eval" / "ground_truth.json"
    scenarios = json.loads(gt_path.read_text(encoding="utf-8"))["scenarios"]
    return sorted({v["technique_id"] for k, v in scenarios.items() if k != "S10"})


def build_knowledge_sets(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Build K_ALL and K_DESIGNATED strictly from the frozen knowledge generator."""
    root = Path(repo_root)
    dks_lab = generate_all(root)

    unk_all: List[Tuple[str, str]] = []
    dks_stock_all = load_stock_falco_rules(root / "detection" / "falco-stock", unknown_leaves=unk_all)

    k_all = list(dks_lab) + list(dks_stock_all)
    k_designated = list(dks_lab) + [d for d in dks_stock_all if d.rule_name in EXPECTED_STOCK_19]

    study25 = set(study_25_techniques(root))

    def _summarize(name: str, dks: List[DetectorKnowledge], unk: List[Tuple[str, str]]) -> Dict[str, Any]:
        techs = sorted({d.technique for d in dks if d.technique})
        covered25 = sorted(study25 & set(techs))
        missing25 = sorted(study25 - set(techs))
        empty_rules = [d.rule_name for d in dks if not d.technique]
        return {
            "name": name,
            "num_rules": len(dks),
            "num_rules_with_technique": sum(1 for d in dks if d.technique),
            "num_rules_without_technique": len(empty_rules),
            "rules_without_technique": empty_rules,
            "techniques_covered_count": len(techs),
            "techniques_covered": techs,
            "unknown_leaves_count": len(unk),
            "unknown_leaves": unk,
            "study25_covered_count": len(covered25),
            "study25_covered": covered25,
            "study25_missing": missing25,
            # Exact tools/knowledge_hash.py serialisation (techs = sorted({d.technique for d in dks}))
            "sha256_tools_knowledge_hash": serialize_knowledge_hash(
                dks, include_empty_technique=True
            ),
            # Same serialisation restricted to non-empty ATT&CK techniques
            "sha256_non_empty_techniques": serialize_knowledge_hash(
                dks, include_empty_technique=False
            ),
        }

    return {
        "dks_lab": dks_lab,
        "dks_k_all": k_all,
        "dks_k_designated": k_designated,
        "summary_lab": _summarize("LAB_9", dks_lab, []),
        "summary_k_all": _summarize("K_ALL", k_all, unk_all),
        "summary_k_designated": _summarize("K_DESIGNATED", k_designated, unk_all),
    }


def build_raw_from_knowledge(
    dks: Sequence[DetectorKnowledge],
    corpus: str = "corpus_full",
    *,
    attach_to_techniques: Optional[Iterable[str]] = None,
    lexicon: bool = False,
) -> List[Dict[str, Any]]:
    """Build KB records like `common.build_raw_condition(corpus, 'auto')` for any knowledge set.

    When `attach_to_techniques` is None (default), attaches `to_kb_signature(dks, r['id'], lexicon=lexicon)`
    to every record `r` that has at least one rule in `dks` (`r['id'] in {d.technique for d in dks if d.technique}`).
    Pass `attach_to_techniques` explicitly only for regression comparisons against fixed target sets.
    """
    base = [clean_record(r) for r in load_corpus(corpus)]
    dks_list = list(dks)
    if attach_to_techniques is None:
        target_set = {d.technique for d in dks_list if d.technique}
    else:
        target_set = set(attach_to_techniques)

    out: List[Dict[str, Any]] = []
    for rec in base:
        rec = copy.deepcopy(rec)
        if rec["id"] in target_set:
            rec["detection_signatures"] = to_kb_signature(dks_list, rec["id"], lexicon=lexicon)
        out.append(rec)
    return out


def make_index_from_knowledge(
    dks: Sequence[DetectorKnowledge],
    corpus: str = "corpus_full",
    *,
    with_field: bool = True,
    attach_to_techniques: Optional[Iterable[str]] = None,
    lexicon: bool = False,
    **kw: Any,
) -> KBIndex:
    """Build a `KBIndex` identical to `common.make_index(corpus, 'auto', ...)` from `dks`."""
    raw = build_raw_from_knowledge(
        dks,
        corpus=corpus,
        attach_to_techniques=attach_to_techniques,
        lexicon=lexicon,
    )
    recs = make_records(raw, use_mitre_sigs=True)
    # Only rules mapped to a valid ATT&CK technique participate in per-technique FieldChannel scoring.
    field_dks = [d for d in dks if d.technique] if with_field else None
    return KBIndex(recs, field_dks, **kw)
