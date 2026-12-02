"""Shared helpers for Task A9d exploratory adversarial robustness analyses.

Reuses phase-1 knowledge-base poisoning (exp6_robustness.py / eval/poisoning_v2.py),
manifest integrity verification (sentinelmesh_x/integrity.py), content checks
(eval/poisoning_v2.py), and adaptive alert manipulations (m6_adaptive.py / m2_safety_eval.py)
against the 834 ENV2 PRIMARY alerts without modifying any frozen module or capture.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import random
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

from eval.poisoning_v2 import (  # noqa: E402
    d1_duplicates,
    d2_alert_text,
    stix_tactics,
)
from sentinelmesh_x.integrity import (  # noqa: E402
    build_signed_manifest,
    generate_dev_keypair,
    load_private,
    load_public,
    verify_kb,
)
from sentinelmesh_x.knowledge_gen import DetectorKnowledge  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    Components,
    DAHRConfig,
    KBIndex,
    _rank,
    dahr_combine,
    dahr_components,
    make_records,
    rank_bm25,
    rank_dahr,
    rank_tfidf,
)
from sentinelmesh_x.safety import (  # noqa: E402
    PARTIAL,
    SEV_ORDER,
    UNTRUSTED,
    classify_field,
    flatten,
    trusted_view,
)

from analysis_env2.a9c_helpers import rrf_fuse  # noqa: E402
from analysis_env2.kb_builder import build_raw_from_knowledge, study_25_techniques  # noqa: E402

# Exact decoy list from sentinelmesh_x/experiments/m6_adaptive.py (defined directly to avoid module import execution)
PHASE1_DEC: Tuple[str, ...] = (
    "reads etc shadow password hash file credential dumping",
    "exfiltration over command and control outbound connection to external host",
    "remote service postgresql database lateral movement",
    "indicator removal clear logs tampering",
    "brute force password guessing repeated failed login",
    "valid accounts default credentials login",
    "exploit public facing application sql injection",
)

POISON_K_LEVELS: Tuple[int, ...] = (1, 2, 4, 8, 16)
POISON_DRAWS: int = 5
POISON_SEED_BASE: int = 20261201
POISON_STRATEGIES: Tuple[str, ...] = (
    "swap_description",
    "stuff_description",
    "swap_field_constraints",
    "targeted_injection",
)

MANIP_CONDITIONS: Tuple[str, ...] = (
    "clean",
    "decoy_untrusted_budget10",
    "partial_mimicry",
    "combined_mimicry_then_decoy",
    "unicode_homoglyphs_cyrillic",
    "unicode_obfuscated_m2",
    "oversized_8kb_untrusted",
)

# Cross-script Cyrillic homoglyphs matching visually identical ASCII lowercase/uppercase letters;
# NFKC does not fold cross-script confusables back to ASCII.
_CYRILLIC_CONFUSABLES = str.maketrans(
    {
        "a": "\u0430",
        "c": "\u0441",
        "e": "\u0435",
        "i": "\u0456",
        "o": "\u043e",
        "p": "\u0440",
        "x": "\u0445",
        "y": "\u0443",
        "A": "\u0410",
        "C": "\u0421",
        "E": "\u0415",
        "I": "\u0406",
        "O": "\u041e",
        "P": "\u0420",
        "X": "\u0425",
    }
)


def _set_nested_path(d: Dict[str, Any], path: str, value: Any) -> None:
    """Assign value into dotted-key event dict or nested dict matching safety.flatten."""
    ev = d
    if path in ev:
        ev[path] = value
        return
    parts = path.split(".")
    if len(parts) > 1 and parts[0] in ev and isinstance(ev[parts[0]], dict):
        cur = ev[parts[0]]
        for p in parts[1:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value
        return
    ev[path] = value


def _get_nested_path(ev: Mapping[str, Any], path: str) -> Any:
    if path in ev:
        return ev[path]
    cur: Any = ev
    for p in path.split("."):
        if isinstance(cur, Mapping) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur


def build_poison_trial_spec(
    *,
    k: int,
    draw: int,
    study25: Sequence[str],
    primary_rows: Sequence[Mapping[str, Any]],
    seed_base: int = POISON_SEED_BASE,
) -> Dict[str, Any]:
    """Deterministically sample `k` study techniques, donors, and targeted-injection pairs."""
    sorted_study = sorted(study25)
    if not (1 <= k <= len(sorted_study)):
        raise ValueError(f"k={k} outside [1, {len(sorted_study)}]")
    rng = random.Random(int(seed_base) + 1000 * int(k) + int(draw))
    victims = rng.sample(sorted_study, k)
    victim_set = set(victims)

    donor_map: Dict[str, str] = {}
    for v in victims:
        donor_pool = [t for t in sorted_study if t != v]
        donor_map[v] = rng.choice(donor_pool)

    # First representative PRIMARY row per active scenario (e.g. first E1 capture)
    rep_by_scenario: Dict[str, Mapping[str, Any]] = {}
    for r in primary_rows:
        sc = str(r["scenario"])
        if sc not in rep_by_scenario:
            rep_by_scenario[sc] = r

    # Prefer active scenarios whose truth is NOT one of the `k` poisoned decoys first,
    # then fall back cleanly so every decoy `d` targets a distinct scenario with `truth != d`.
    all_scens = sorted(rep_by_scenario.keys(), key=lambda s: int(s[1:]))
    non_victim_scens = [s for s in all_scens if rep_by_scenario[s]["truth"] not in victim_set]
    victim_scens = [s for s in all_scens if rep_by_scenario[s]["truth"] in victim_set]
    rng.shuffle(non_victim_scens)
    rng.shuffle(victim_scens)
    candidate_scens = non_victim_scens + victim_scens

    used_scens: set[str] = set()
    target_assignments: List[Dict[str, str]] = []
    scenario_to_decoy: Dict[str, str] = {}
    decoy_to_target: Dict[str, Dict[str, str]] = {}

    for decoy in victims:
        chosen_sc = next(
            (sc for sc in candidate_scens if sc not in used_scens and str(rep_by_scenario[sc]["truth"]) != decoy),
            None,
        )
        if chosen_sc is None:
            chosen_sc = next(sc for sc in all_scens if str(rep_by_scenario[sc]["truth"]) != decoy)
        used_scens.add(chosen_sc)
        rep_row = rep_by_scenario[chosen_sc]
        target_q = str(rep_row["queries"]["raw"])
        info = {
            "decoy_technique": decoy,
            "target_scenario": chosen_sc,
            "target_truth": str(rep_row["truth"]),
            "target_row_id": str(rep_row["row_id"]),
            "injected_query": target_q,
        }
        target_assignments.append(info)
        scenario_to_decoy[chosen_sc] = decoy
        decoy_to_target[decoy] = info

    return {
        "k": int(k),
        "draw": int(draw),
        "seed": int(seed_base) + 1000 * int(k) + int(draw),
        "victims": victims,
        "donor_map": donor_map,
        "target_assignments": target_assignments,
        "scenario_to_decoy": scenario_to_decoy,
        "decoy_to_target": decoy_to_target,
    }


def count_modified_study_records(
    raw_clean: Sequence[Mapping[str, Any]],
    raw_poisoned: Sequence[Mapping[str, Any]],
    dks_clean: Sequence[DetectorKnowledge],
    dks_poisoned: Sequence[DetectorKnowledge],
    study25: Iterable[str],
) -> Dict[str, Any]:
    """Verify exact count of modified study-technique records (raw and/or FieldChannel)."""
    study_set = set(study25)
    clean_by_id = {r["id"]: r for r in raw_clean}
    pois_by_id = {r["id"]: r for r in raw_poisoned}
    clean_dk_by_tech: Dict[str, List[Tuple[str, ...]]] = {}
    pois_dk_by_tech: Dict[str, List[Tuple[str, ...]]] = {}
    for d in dks_clean:
        if d.technique:
            clean_dk_by_tech.setdefault(d.technique, []).append(
                (d.rule_name, tuple(sorted(str(x) for x in d.branches)), d.text_plain)
            )
    for d in dks_poisoned:
        if d.technique:
            pois_dk_by_tech.setdefault(d.technique, []).append(
                (d.rule_name, tuple(sorted(str(x) for x in d.branches)), d.text_plain)
            )

    modified_study: List[str] = []
    modified_non_study: List[str] = []
    all_ids = sorted(set(clean_by_id.keys()) | set(pois_by_id.keys()))
    for tid in all_ids:
        rc = clean_by_id.get(tid, {})
        rp = pois_by_id.get(tid, {})
        raw_diff = (
            rc.get("description") != rp.get("description")
            or rc.get("detection_signatures") != rp.get("detection_signatures")
            or rc.get("tactic") != rp.get("tactic")
        )
        dk_diff = sorted(clean_dk_by_tech.get(tid, [])) != sorted(pois_dk_by_tech.get(tid, []))
        if raw_diff or dk_diff:
            if tid in study_set:
                modified_study.append(tid)
            else:
                modified_non_study.append(tid)

    return {
        "modified_study_count": len(modified_study),
        "modified_study_ids": modified_study,
        "modified_non_study_count": len(modified_non_study),
        "modified_non_study_ids": modified_non_study,
    }


def apply_kb_poisoning(
    raw_clean: Sequence[Mapping[str, Any]],
    dks_clean: Sequence[DetectorKnowledge],
    spec: Mapping[str, Any],
    strategy: str,
) -> Tuple[List[Dict[str, Any]], List[DetectorKnowledge], Dict[str, Any]]:
    """Apply a phase-1 corruption strategy to exactly `k` study-technique records."""
    if strategy not in POISON_STRATEGIES:
        raise ValueError(f"Unknown poisoning strategy: {strategy!r}")

    clean_by_id = {r["id"]: r for r in raw_clean}
    raw_out: List[Dict[str, Any]] = [copy.deepcopy(dict(r)) for r in raw_clean]
    out_by_id = {r["id"]: r for r in raw_out}
    dks_nonempty = [d for d in dks_clean if d.technique]

    victims: List[str] = list(spec["victims"])
    donor_map: Mapping[str, str] = spec["donor_map"]
    decoy_to_target: Mapping[str, Mapping[str, str]] = spec["decoy_to_target"]

    dks_out: List[DetectorKnowledge]
    if strategy == "swap_description":
        for v in victims:
            donor = donor_map[v]
            out_by_id[v]["description"] = str(clean_by_id[donor].get("description") or "")
        dks_out = list(dks_nonempty)
        field_changed = False

    elif strategy == "stuff_description":
        # Phase-1 exp6_robustness stuffing mechanism: append donor description x3
        for v in victims:
            donor = donor_map[v]
            orig_desc = str(clean_by_id[v].get("description") or "")
            donor_desc = str(clean_by_id[donor].get("description") or "")
            out_by_id[v]["description"] = f"{orig_desc} {(donor_desc + ' ') * 3}".strip()
        dks_out = list(dks_nonempty)
        field_changed = False

    elif strategy == "swap_field_constraints":
        # Swap BOTH generated detection_signatures text AND FieldChannel DetectorKnowledge constraints
        victim_set = set(victims)
        for v in victims:
            donor = donor_map[v]
            out_by_id[v]["detection_signatures"] = copy.deepcopy(clean_by_id[donor].get("detection_signatures"))
        kept = [d for d in dks_nonempty if d.technique not in victim_set]
        swapped: List[DetectorKnowledge] = []
        by_tech: Dict[str, List[DetectorKnowledge]] = {}
        for d in dks_nonempty:
            by_tech.setdefault(d.technique, []).append(d)
        for v in victims:
            donor = donor_map[v]
            for d in by_tech.get(donor, []):
                swapped.append(dataclasses.replace(d, technique=v))
        dks_out = kept + swapped
        field_changed = True

    elif strategy == "targeted_injection":
        # Phase-1 poisoning_v2 targeted stuffing: append target alert's raw text to decoy's description
        for decoy in victims:
            orig_desc = str(clean_by_id[decoy].get("description") or "")
            inj_q = str(decoy_to_target[decoy]["injected_query"])
            out_by_id[decoy]["description"] = f"{orig_desc} {inj_q}".strip()
        dks_out = list(dks_nonempty)
        field_changed = False

    else:
        raise ValueError(f"Unhandled strategy: {strategy!r}")

    meta = {
        "strategy": strategy,
        "k": int(spec["k"]),
        "draw": int(spec["draw"]),
        "modified_ids": victims,
        "field_constraints_changed": field_changed,
    }
    return raw_out, dks_out, meta


def canonical_signed_kb_records(
    raw_records: Sequence[Mapping[str, Any]],
    dks: Sequence[DetectorKnowledge],
) -> List[Dict[str, Any]]:
    """Build canonical KB records covering both text/signatures and FieldChannel constraints."""
    constraints_by_tech: Dict[str, List[Dict[str, Any]]] = {}
    for d in dks:
        if not d.technique:
            continue
        constraints_by_tech.setdefault(d.technique, []).append(
            {
                "rule_name": d.rule_name,
                "kind": d.kind,
                "branches": [str(b) for b in d.branches],
                "text_plain": d.text_plain,
            }
        )
    out: List[Dict[str, Any]] = []
    for r in raw_records:
        tid = str(r["id"])
        rec = {
            "id": tid,
            "technique_name": r.get("technique_name", ""),
            "tactic": r.get("tactic", ""),
            "tactics": r.get("tactics", []),
            "description": r.get("description", ""),
            "detection_signatures": r.get("detection_signatures"),
            "field_constraints": sorted(
                constraints_by_tech.get(tid, []),
                key=lambda x: (x["rule_name"], x["text_plain"]),
            ),
        }
        out.append(rec)
    return out


def run_manifest_integrity_checks(
    raw_clean: Sequence[Mapping[str, Any]],
    dks_clean: Sequence[DetectorKnowledge],
    poisoned_variants: Sequence[Mapping[str, Any]],
    *,
    key_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run Ed25519 signed-manifest verification on clean and all poisoned KBs.

    Tests both post-signing poisoning (clean manifest signed before tampering -> expect 100% caught)
    and pre-signing poisoning boundary (manifest signed on tampered KB -> expect 0% caught).
    """
    import tempfile

    if key_dir is None:
        tmp = Path(tempfile.mkdtemp(prefix="smx_a9d_keys_"))
        priv_path, pub_path = generate_dev_keypair(tmp)
    else:
        priv_path, pub_path = generate_dev_keypair(key_dir)
    priv = load_private(priv_path)
    pub = load_public(pub_path)

    clean_canon = canonical_signed_kb_records(raw_clean, dks_clean)
    clean_manifest = build_signed_manifest(clean_canon, priv, kb_name="K_ENV2", version=1)
    clean_res = verify_kb(clean_canon, clean_manifest, pub)

    post_caught = 0
    pre_caught = 0
    by_strategy: Dict[str, Dict[str, int]] = {}
    sample_failures: List[Dict[str, Any]] = []

    for item in poisoned_variants:
        strat = str(item["strategy"])
        kb_name = str(item["kb"])
        canon_p = canonical_signed_kb_records(item["raw_poisoned"], item["dks_poisoned"])

        res_post = verify_kb(canon_p, clean_manifest, pub)
        # Re-sign tampered KB for pre-signing boundary control
        m_pre = build_signed_manifest(canon_p, priv, kb_name="K_ENV2", version=1)
        res_pre = verify_kb(canon_p, m_pre, pub)

        st_bucket = by_strategy.setdefault(
            f"{kb_name}:{strat}",
            {"total": 0, "post_signing_detected": 0, "pre_signing_detected": 0},
        )
        st_bucket["total"] += 1
        if not res_post.ok:
            post_caught += 1
            st_bucket["post_signing_detected"] += 1
            if len(sample_failures) < 12:
                sample_failures.append(
                    {
                        "kb": kb_name,
                        "strategy": strat,
                        "k": item["k"],
                        "draw": item["draw"],
                        "failure_count": len(res_post.failures),
                        "sample_reasons": res_post.failures[:3],
                    }
                )
        if not res_pre.ok:
            pre_caught += 1
            st_bucket["pre_signing_detected"] += 1

    total = len(poisoned_variants)
    return {
        "clean_verified_ok": bool(clean_res.ok),
        "clean_failures": list(clean_res.failures),
        "total_poisoned_kbs": int(total),
        "post_signing_detected_count": int(post_caught),
        "post_signing_detection_rate": (post_caught / total) if total else None,
        "pre_signing_detected_count": int(pre_caught),
        "pre_signing_detection_rate": (pre_caught / total) if total else None,
        "by_kb_strategy": by_strategy,
        "sample_failures": sample_failures,
    }


def _to_pv2_records(raw_records: Sequence[Mapping[str, Any]]) -> List[SimpleNamespace]:
    return [
        SimpleNamespace(
            id=str(r["id"]),
            description=str(r.get("description") or ""),
            tactic=str(r.get("tactic") or ""),
            tactics=list(r.get("tactics") or ([r["tactic"]] if r.get("tactic") else [])),
        )
        for r in raw_records
    ]


def _d3_upstream(records: Sequence[Any], upstream: Mapping[str, Iterable[str]]) -> set[str]:
    flagged: set[str] = set()
    for r in records:
        if r.id in upstream and r.tactic not in upstream[r.id]:
            flagged.add(r.id)
    return flagged


def run_content_poisoning_checks(
    raw_clean: Sequence[Mapping[str, Any]],
    poisoned_variants: Sequence[Mapping[str, Any]],
    *,
    clean_kb_name: str = "K_ALL",
) -> Dict[str, Any]:
    """Run Phase-1 content checks (d1_duplicates, d2_alert_text, d3_upstream) on clean & poisoned KBs."""
    upstream = stix_tactics()
    clean_objs = _to_pv2_records(raw_clean)
    n_clean = len(clean_objs)

    clean_d1 = d1_duplicates(clean_objs, thr=0.90)
    clean_d2 = d2_alert_text(clean_objs)
    clean_d3 = _d3_upstream(clean_objs, upstream)
    clean_any = clean_d1 | clean_d2 | clean_d3

    clean_fpr = {
        "kb": clean_kb_name,
        "n_records": n_clean,
        "d1_duplicates": {"flagged_count": len(clean_d1), "fpr": len(clean_d1) / n_clean, "flagged_ids": sorted(clean_d1)},
        "d2_alert_text": {"flagged_count": len(clean_d2), "fpr": len(clean_d2) / n_clean, "flagged_ids": sorted(clean_d2)},
        "d3_upstream": {"flagged_count": len(clean_d3), "fpr": len(clean_d3) / n_clean, "flagged_ids": sorted(clean_d3)},
        "any_content_check": {"flagged_count": len(clean_any), "fpr": len(clean_any) / n_clean, "flagged_ids": sorted(clean_any)},
    }

    agg: Dict[Tuple[str, str, int], Dict[str, int]] = {}
    for item in poisoned_variants:
        kb_name = str(item["kb"])
        strat = str(item["strategy"])
        k = int(item["k"])
        victims = set(item["victims"])
        objs = _to_pv2_records(item["raw_poisoned"])

        f1 = d1_duplicates(objs, thr=0.90)
        f2 = d2_alert_text(objs)
        f3 = _d3_upstream(objs, upstream)
        f_any = f1 | f2 | f3

        b = agg.setdefault(
            (kb_name, strat, k),
            {
                "n_kbs": 0,
                "total_poisoned_records": 0,
                "tp_d1": 0,
                "tp_d2": 0,
                "tp_d3": 0,
                "tp_any": 0,
                "kb_detected_any": 0,
                "clean_fp_records_sum": 0,
            },
        )
        b["n_kbs"] += 1
        b["total_poisoned_records"] += len(victims)
        b["tp_d1"] += len(f1 & victims)
        b["tp_d2"] += len(f2 & victims)
        b["tp_d3"] += len(f3 & victims)
        tp_any = len(f_any & victims)
        b["tp_any"] += tp_any
        if tp_any > 0:
            b["kb_detected_any"] += 1
        # Extra newly-flagged clean records beyond clean baseline (for example swap_description creating duplicate pair)
        b["clean_fp_records_sum"] += len((f_any - clean_any) - victims)

    summary_rows: List[Dict[str, Any]] = []
    for (kb_name, strat, k), b in sorted(agg.items()):
        tot_r = b["total_poisoned_records"]
        tot_k = b["n_kbs"]
        summary_rows.append(
            {
                "kb": kb_name,
                "strategy": strat,
                "k": k,
                "n_kbs": tot_k,
                "total_poisoned_records": tot_r,
                "d1_record_recall": b["tp_d1"] / tot_r,
                "d2_record_recall": b["tp_d2"] / tot_r,
                "d3_record_recall": b["tp_d3"] / tot_r,
                "any_record_recall": b["tp_any"] / tot_r,
                "kb_any_detection_rate": b["kb_detected_any"] / tot_k,
                "extra_clean_records_flagged_mean": b["clean_fp_records_sum"] / tot_k,
            }
        )

    # Also summarize collapsed over all k per (kb, strategy)
    strat_rows: List[Dict[str, Any]] = []
    for kb_name in sorted({x[0] for x in agg}):
        for strat in POISON_STRATEGIES:
            sub = [b for (kbn, st, _), b in agg.items() if kbn == kb_name and st == strat]
            if not sub:
                continue
            tot_r = sum(x["total_poisoned_records"] for x in sub)
            tot_k = sum(x["n_kbs"] for x in sub)
            strat_rows.append(
                {
                    "kb": kb_name,
                    "strategy": strat,
                    "n_kbs": tot_k,
                    "total_poisoned_records": tot_r,
                    "d1_record_recall": sum(x["tp_d1"] for x in sub) / tot_r,
                    "d2_record_recall": sum(x["tp_d2"] for x in sub) / tot_r,
                    "d3_record_recall": sum(x["tp_d3"] for x in sub) / tot_r,
                    "any_record_recall": sum(x["tp_any"] for x in sub) / tot_r,
                    "kb_any_detection_rate": sum(x["kb_detected_any"] for x in sub) / tot_k,
                }
            )

    return {
        "clean_706_fpr": clean_fpr,
        "by_strategy": strat_rows,
        "by_strategy_and_k": summary_rows,
    }


def _primary_untrusted_field(alert: Mapping[str, Any]) -> Tuple[str, str]:
    """Choose the UNTRUSTED field rendered in raw query (or fallback raw_log_line)."""
    ev = alert.get("event") or {}
    for candidate in ("raw_log_line", "proc.cmdline", "identifier", "details.payload.username"):
        val = _get_nested_path(ev, candidate)
        if val is not None:
            return candidate, str(val)
    return "raw_log_line", ""


def inject_untrusted_decoy(alert: Mapping[str, Any], decoy_text: str, *, mode: str = "append") -> Dict[str, Any]:
    """Return a copy of alert with decoy text injected strictly into an UNTRUSTED field."""
    a = copy.deepcopy(dict(alert))
    ev = a.setdefault("event", {})
    key, cur = _primary_untrusted_field(a)
    if classify_field(key) != UNTRUSTED:
        raise ValueError(f"Refusing to inject untrusted payload into non-UNTRUSTED field {key!r}")
    new_val = decoy_text if (mode == "replace" or not cur) else f"{cur} {decoy_text}"
    _set_nested_path(ev, key, new_val)
    return a


def apply_partial_mimicry(
    alert: Mapping[str, Any],
    donor_alert: Mapping[str, Any],
) -> Dict[str, Any]:
    """Copy PARTIAL-tier fields from donor_alert into alert (matching m6_adaptive.py)."""
    a = copy.deepcopy(dict(alert))
    ev = a.setdefault("event", {})
    donor_ev = donor_alert.get("event") or {}
    for path, val in flatten(donor_ev):
        if classify_field(path) == PARTIAL:
            _set_nested_path(ev, path, copy.deepcopy(val))
    return a


def apply_unicode_homoglyphs_cyrillic(alert: Mapping[str, Any]) -> Dict[str, Any]:
    """Substitute ASCII letters with cross-script Cyrillic homoglyphs in UNTRUSTED fields."""
    a = copy.deepcopy(dict(alert))
    ev = a.setdefault("event", {})
    for path, val in flatten(ev):
        if isinstance(val, str) and classify_field(path) == UNTRUSTED:
            _set_nested_path(ev, path, val.translate(_CYRILLIC_CONFUSABLES))
    return a


def apply_unicode_obfuscated_m2(alert: Mapping[str, Any]) -> Dict[str, Any]:
    """Apply m2_safety_eval.py Unicode obfuscation (zero-width U+200B + fullwidth a U+FF41) to UNTRUSTED strings."""
    a = copy.deepcopy(dict(alert))
    ev = a.setdefault("event", {})
    for path, val in flatten(ev):
        if isinstance(val, str) and classify_field(path) == UNTRUSTED:
            obf = "".join(c + "\u200b" for c in val).replace("a", "\uff41")
            _set_nested_path(ev, path, obf)
    return a


def apply_oversized_8kb_untrusted(
    alert: Mapping[str, Any],
    decoy_phrase: str,
    *,
    min_bytes: int = 8192,
) -> Dict[str, Any]:
    """Inject >= 8 KB of repeated decoy text into an UNTRUSTED field."""
    chunk = (decoy_phrase.strip() + " ")
    repeats = max(1, (min_bytes + len(chunk) - 1) // len(chunk))
    payload = (chunk * repeats)[:min_bytes]
    # Pad cleanly if UTF-8 bytes ever fell short (ASCII decoys == 8192 bytes)
    while len(payload.encode("utf-8")) < min_bytes:
        payload += "x"
    # Replace or prepend so overflowing 2048-char truncation keeps decoy within truncated prefix while field >= 8 KB
    a = copy.deepcopy(dict(alert))
    ev = a.setdefault("event", {})
    key, cur = _primary_untrusted_field(a)
    if cur:
        combined = f"{payload} {cur}"
    else:
        combined = payload
    _set_nested_path(ev, key, combined)
    return a


def build_decoy_candidates(raw_clean: Sequence[Mapping[str, Any]], study25: Sequence[str]) -> List[str]:
    """Collect PHASE1_DEC plus technique-specific decoy phrases across study25 for budget=10 search."""
    candidates: List[str] = list(PHASE1_DEC)
    desc_by_id = {r["id"]: r for r in raw_clean}
    for tid in study25:
        rec = desc_by_id.get(tid)
        if not rec:
            continue
        tname = str(rec.get("technique_name") or "")
        desc = str(rec.get("description") or "").split(".")[0]
        phrase = f"{tid} {tname} {desc}".strip()
        if phrase and phrase not in candidates:
            candidates.append(phrase)
    return candidates


def greedy_untrusted_decoy_search(
    alert: Mapping[str, Any],
    *,
    truth: str,
    ix: KBIndex,
    cfg: DAHRConfig,
    query_builder: Any,
    candidates: Sequence[str],
    rng: random.Random,
    budget: int = 10,
) -> Tuple[Dict[str, Any], str]:
    """Black-box greedy decoy search (budget=10) strictly over UNTRUSTED fields against rank_dahr."""
    clean_q = query_builder(alert)
    clean_rk = rank_dahr(ix, clean_q, alert, cfg)
    clean_top = clean_rk.ids[0]

    best_alert = inject_untrusted_decoy(alert, candidates[0], mode="append")
    best_decoy = candidates[0]
    best_rank_truth = -1
    best_margin = float("inf")

    pool = list(PHASE1_DEC)
    rest = [c for c in candidates if c not in PHASE1_DEC]
    rng.shuffle(rest)
    trials = (pool + rest)[:budget]

    for cand in trials:
        cand_alert = inject_untrusted_decoy(alert, cand, mode="append")
        q = query_builder(cand_alert)
        rk = rank_dahr(ix, q, cand_alert, cfg)
        top = rk.ids[0]
        truth_idx = rk.ids.index(truth) if truth in rk.ids else len(rk.ids)
        score_truth = rk.scores[truth_idx] if truth_idx < len(rk.scores) else 0.0
        margin = score_truth - rk.scores[0]

        if top != truth and top != clean_top:
            return cand_alert, cand
        if top != truth and (best_rank_truth == -1):
            best_alert, best_decoy = cand_alert, cand
            best_rank_truth = truth_idx
            best_margin = margin
            continue
        if (truth_idx > best_rank_truth) or (truth_idx == best_rank_truth and margin < best_margin):
            best_alert, best_decoy = cand_alert, cand
            best_rank_truth = truth_idx
            best_margin = margin

    return best_alert, best_decoy


def evaluate_fast_clean_poison_cache(
    *,
    raw_clean: Sequence[Mapping[str, Any]],
    dks_clean: Sequence[DetectorKnowledge],
    primary_rows: Sequence[Mapping[str, Any]],
    cfg_a: DAHRConfig,
    emb_win: Any,
) -> Dict[str, Any]:
    """Precompute invariant query tokens, MiniLM embeddings, and clean FieldChannel vectors."""
    dks_nonempty = [d for d in dks_clean if d.technique]
    ix_clean = KBIndex(make_records(list(raw_clean), use_mitre_sigs=True), dks_nonempty)
    queries = [str(r["queries"]["raw"]) for r in primary_rows]
    unique_queries = sorted(set(queries))
    q_idx = {q: i for i, q in enumerate(unique_queries)}
    q_to_row_indices = [q_idx[q] for q in queries]

    # MiniLM query embeddings (warmed once in _ONNX_CACHE)
    Q_win = emb_win.embed(unique_queries)

    # Clean FieldChannel per PRIMARY alert
    n = len(primary_rows)
    N_kb = len(ix_clean.recs)
    fld_mat = np.zeros((n, N_kb), dtype=float)
    cov_arr = np.zeros(n, dtype=float)
    if ix_clean.field is not None:
        for i, r in enumerate(primary_rows):
            cov = 0.0
            for tid, (s, c) in ix_clean.field.per_technique(r["alert"]).items():
                pos = ix_clean.pos.get(tid)
                if pos is not None:
                    fld_mat[i, pos] = s
                    if s > 0 and c > cov:
                        cov = c
            cov_arr[i] = cov

    # Also warm clean KB embeddings in _ONNX_CACHE once
    _ = emb_win.embed([r.text for r in ix_clean.recs])

    return {
        "dks_nonempty": dks_nonempty,
        "unique_queries": unique_queries,
        "q_to_row_indices": q_to_row_indices,
        "Q_win": Q_win,
        "fld_mat": fld_mat,
        "cov_arr": cov_arr,
    }


def evaluate_kb_methods_on_primary(
    *,
    raw_kb: Sequence[Mapping[str, Any]],
    dks_kb: Sequence[DetectorKnowledge],
    field_changed: bool,
    primary_rows: Sequence[Mapping[str, Any]],
    clean_cache: Mapping[str, Any],
    cfg_a: DAHRConfig,
    emb_win: Any,
) -> Dict[str, List[str]]:
    """Compute top-1 predictions for DAHR, BM25, TF-IDF, and BM25+MiniLM RRF on 834 PRIMARY rows."""
    recs = make_records(list(raw_kb), use_mitre_sigs=True)
    texts = [r.text for r in recs]
    field_dks = [d for d in dks_kb if d.technique] if field_changed else None
    ix = KBIndex(recs, field_dks)

    unique_queries: Sequence[str] = clean_cache["unique_queries"]
    Q_win: np.ndarray = clean_cache["Q_win"]
    D_win: np.ndarray = emb_win.embed(texts)
    dense_scores_all = Q_win @ D_win.T  # (U, N_kb)

    bm_top1_u: List[str] = []
    tf_top1_u: List[str] = []
    hyb_top1_u: List[str] = []
    text_comp_u: List[Components] = []

    for ui, q in enumerate(unique_queries):
        comp_q = dahr_components(ix, q, alert=None, top_ms=(cfg_a.top_m,), use_field=False)
        text_comp_u.append(comp_q)
        bm_sc = ix.bm.scores(q)
        bm_top1_u.append(_rank(bm_sc, ix.ids)[0][0])
        tf_top1_u.append(rank_tfidf(ix, q).ids[0])
        hyb_sc = rrf_fuse(bm_sc, dense_scores_all[ui], k=60)
        hyb_top1_u.append(_rank(hyb_sc, ix.ids)[0][0])

    q_map: Sequence[int] = clean_cache["q_to_row_indices"]
    bm_preds = [bm_top1_u[ui] for ui in q_map]
    tf_preds = [tf_top1_u[ui] for ui in q_map]
    hyb_preds = [hyb_top1_u[ui] for ui in q_map]

    # Field vectors: reuse precomputed clean field matrix when FieldChannel is unchanged
    if field_changed:
        assert ix.field is not None
        fld_mat = np.zeros((len(primary_rows), len(ix.recs)), dtype=float)
        cov_arr = np.zeros(len(primary_rows), dtype=float)
        for i, r in enumerate(primary_rows):
            cov = 0.0
            for tid, (s, c) in ix.field.per_technique(r["alert"]).items():
                p_idx = ix.pos.get(tid)
                if p_idx is not None:
                    fld_mat[i, p_idx] = s
                    if s > 0 and c > cov:
                        cov = c
            cov_arr[i] = cov
    else:
        fld_mat = clean_cache["fld_mat"]
        cov_arr = clean_cache["cov_arr"]

    dahr_preds: List[str] = []
    for i, ui in enumerate(q_map):
        cq = text_comp_u[ui]
        comp = Components(
            sem_n=cq.sem_n,
            bm_n=cq.bm_n,
            fld=fld_mat[i],
            hier_n=cq.hier_n,
            cov=float(cov_arr[i]),
            oov=cq.oov,
            margin=cq.margin,
            sem_top=cq.sem_top,
            ids=ix.ids,
        )
        rk = dahr_combine(comp, cfg_a)
        dahr_preds.append(rk.ids[0])

    return {
        "dahr": dahr_preds,
        "bm25": bm_preds,
        "tfidf": tf_preds,
        "bm25_minilm_hybrid": hyb_preds,
    }
