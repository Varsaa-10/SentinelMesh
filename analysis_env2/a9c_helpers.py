"""Modular statistical and pipeline helpers for Task A9c (exploratory analyses)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
from scipy import stats

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

from sentinelmesh_x.calibration import (  # noqa: E402
    FEATURES,
    Calibrator,
    derived_criticality,
    derived_severity,
    features,
)
from sentinelmesh_x.retrieval import DAHRConfig, KBIndex, dahr_combine, dahr_components  # noqa: E402
from sentinelmesh_x.safety import PolicyEngine, SEV_ORDER  # noqa: E402

from analysis_env2.p3_metrics import ENVS  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    AUTO_CORRECT_TARGET_SCENARIOS,
    FrozenPipelineEvaluator,
    scenario_expected_routes,
)
from analysis_env2.stats_utils import (  # noqa: E402
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    clopper_pearson_ci,
    exact_mcnemar,
    two_way_cluster_bootstrap,
    two_way_cluster_bootstrap_matrix,
)

PAK_K_VALUES: Tuple[int, ...] = tuple(range(1, 11))
PAK_NDCG_COLUMNS: Tuple[str, ...] = (
    *(f"P@{k}" for k in PAK_K_VALUES),
    "nDCG@5",
    "nDCG@10",
)

# Exact 64-char SHA-256 checksums from REPRODUCE.md lines 54-56 & m8_dense_and_external.py:23-24
# (Note: p3_metrics.MINILM_CHECKSUMS dropped one character in tokenizer.json -> 63 chars).
REPRODUCE_MD_MINILM_CHECKSUMS: Dict[str, Tuple[str, str]] = {
    "model.onnx": (
        "onnx/model.onnx",
        "759c3cd2b7fe7e93933ad23c4c9181b7396442a2ed746ec7c1d46192c469c46e",
    ),
    "tokenizer.json": (
        "tokenizer.json",
        "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0",
    ),
}


def file_sha256(path: Path) -> str:
    """Compute hex SHA-256 of a file cleanly in 1 MiB chunks."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_and_load_minilm_onnx(model_dir: Path) -> Dict[str, Any]:
    """Verify Xenova/all-MiniLM-L6-v2 ONNX files against REPRODUCE.md hashes & 0.755 probe."""
    checks: Dict[str, Any] = {}
    all_matched = True
    for label, (rel, expected_sha) in REPRODUCE_MD_MINILM_CHECKSUMS.items():
        fpath = model_dir / rel
        if not fpath.is_file():
            raise FileNotFoundError(f"Missing MiniLM ONNX file: {fpath}")
        actual_sha = file_sha256(fpath)
        matched = actual_sha == expected_sha
        if not matched:
            all_matched = False
        checks[label] = {
            "relative_path": rel,
            "size_bytes": int(fpath.stat().st_size),
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "checksum_matched": matched,
        }
    if not all_matched:
        raise RuntimeError(f"MiniLM ONNX SHA-256 verification failed: {checks}")

    os.environ["SENTINELMESH_MINILM_ONNX"] = str(model_dir.resolve())
    from embeddings import EMBEDDERS  # noqa: E402

    emb_plain = EMBEDDERS["dense-minilm-onnx"](str(model_dir))
    emb_win = EMBEDDERS["dense-minilm-onnx-chunked"](str(model_dir))
    v = emb_plain.embed(["A man is eating food.", "A man is eating a piece of bread."])
    probe_cos = float(v[0] @ v[1])
    if abs(probe_cos - 0.755) >= 0.001:
        raise RuntimeError(f"MiniLM ONNX functional probe mismatch: got {probe_cos:.6f}, expected ~0.755")

    return {
        "model": "sentence-transformers/all-MiniLM-L6-v2, ONNX export (Xenova/all-MiniLM-L6-v2)",
        "local_dir": str(model_dir),
        "checksums_matched_reproduce_md": True,
        "files": checks,
        "functional_check_pair": [
            "A man is eating food.",
            "A man is eating a piece of bread.",
        ],
        "functional_check_cosine": round(probe_cos, 6),
        "emb_plain": emb_plain,
        "emb_win": emb_win,
    }


def rrf_fuse(*score_arrays: Sequence[float], k: int = 60) -> np.ndarray:
    """Reciprocal rank fusion matching sentinelmesh_x/experiments/m8_dense_and_external.py."""
    if not score_arrays:
        raise ValueError("At least one score array is required for RRF fusion")
    n = len(score_arrays[0])
    fused = np.zeros(n, dtype=np.float64)
    for sc in score_arrays:
        arr = np.asarray(sc, dtype=np.float64)
        if len(arr) != n:
            raise ValueError(f"Score array length mismatch: {len(arr)} != {n}")
        order = np.argsort(-arr, kind="stable")
        ranks = np.empty(n, dtype=np.float64)
        ranks[order] = np.arange(1, n + 1, dtype=np.float64)
        fused += 1.0 / (float(k) + ranks)
    return fused


def cohens_h(p1: float, p2: float) -> float:
    """Compute Cohen's h = 2*asin(sqrt(p1)) - 2*asin(sqrt(p2)) for proportions in [0, 1]."""
    c1 = min(max(float(p1), 0.0), 1.0)
    c2 = min(max(float(p2), 0.0), 1.0)
    return float(2.0 * math.asin(math.sqrt(c1)) - 2.0 * math.asin(math.sqrt(c2)))


def discordant_odds_ratio_exact(
    n_a_only: int,
    n_b_only: int,
    *,
    alpha: float = 0.05,
) -> Dict[str, Any]:
    """Compute paired conditional McNemar odds ratio n10 / n01 with exact Clopper-Pearson CI.

    Uses the exact binomial equivalence n10 | (n10 + n01) ~ Binomial(n_disc, OR / (1 + OR)).
    Zero-denominator infinite values are encoded safely alongside finite bounds so JSON stays strict.
    """
    n10 = int(n_a_only)
    n01 = int(n_b_only)
    if n10 < 0 or n01 < 0:
        raise ValueError(f"Discordant counts must be non-negative: {(n10, n01)}")
    n_disc = n10 + n01
    if n_disc == 0:
        return {
            "odds_ratio": None,
            "odds_ratio_display": "undefined (0/0)",
            "odds_ratio_ci95_low": None,
            "odds_ratio_ci95_high": None,
            "odds_ratio_ci95_display": None,
            "odds_ratio_is_infinite": False,
            "pi_point": None,
            "pi_ci95_exact": None,
        }

    pi_lo, pi_hi = clopper_pearson_ci(n10, n_disc, alpha=alpha)
    pi_pt = n10 / n_disc

    def _to_or(pi: float) -> Optional[float]:
        if pi >= 1.0:
            return None
        if pi <= 0.0:
            return 0.0
        return float(pi / (1.0 - pi))

    or_pt = float(n10 / n01) if n01 > 0 else None
    or_lo = _to_or(pi_lo)
    or_hi = _to_or(pi_hi)
    is_inf = n01 == 0 and n10 > 0
    or_disp = "inf" if is_inf else f"{or_pt:.6g}"
    hi_disp = "inf" if pi_hi >= 1.0 else f"{or_hi:.6g}"
    lo_disp = f"{or_lo:.6g}" if or_lo is not None else "0"
    return {
        "odds_ratio": or_pt,
        "odds_ratio_display": or_disp,
        "odds_ratio_ci95_low": or_lo,
        "odds_ratio_ci95_high": or_hi,
        "odds_ratio_ci95_display": f"[{lo_disp}, {hi_disp}]",
        "odds_ratio_is_infinite": is_inf,
        "pi_point": float(pi_pt),
        "pi_ci95_exact": [float(pi_lo), float(pi_hi)],
    }


def compute_paired_effect_sizes(
    hits_a: Sequence[int],
    hits_b: Sequence[int],
    cluster_a: Sequence[Any],
    cluster_b: Sequence[Any],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Compute exact McNemar test, P@1 diff + two-way cluster CI, Cohen's h, and exact OR."""
    a = np.asarray(hits_a, dtype=np.int64)
    b = np.asarray(hits_b, dtype=np.int64)
    mc = exact_mcnemar(a, b)
    diff_vec = (a - b).astype(np.float64)
    diff_lo, diff_hi = two_way_cluster_bootstrap(
        diff_vec,
        cluster_a,
        cluster_b,
        seed=seed,
        draws=draws,
    )
    h_val = cohens_h(mc["acc_a"], mc["acc_b"])
    or_stats = discordant_odds_ratio_exact(mc["n_a_only"], mc["n_b_only"])
    return {
        **mc,
        "diff_ci95_cluster": [float(diff_lo), float(diff_hi)],
        "cohens_h": h_val,
        **or_stats,
    }


def pak_and_ndcg_matrix(ranks: Sequence[int], *, k_max: int = 10) -> np.ndarray:
    """Build `(n, k_max + 2)` matrix of `[P@1..P@k_max, nDCG@5, nDCG@10]` for single-truth ranks."""
    r = np.asarray(ranks, dtype=np.float64)
    mat = np.zeros((len(r), k_max + 2), dtype=np.float64)
    if len(r) == 0:
        return mat
    for idx, k in enumerate(range(1, k_max + 1)):
        mat[:, idx] = (r <= float(k)).astype(np.float64)
    mat[:, k_max] = np.where(r <= 5.0, 1.0 / np.log2(r + 1.0), 0.0)
    mat[:, k_max + 1] = np.where(r <= 10.0, 1.0 / np.log2(r + 1.0), 0.0)
    return mat


def summarize_pak_ndcg(
    ranks: Sequence[int],
    rows: Sequence[Mapping[str, Any]],
    scope_env: str,
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Summarize `P@1..P@10`, `nDCG@5`, and `nDCG@10` with P3's two-way cluster bootstrap."""
    mat = pak_and_ndcg_matrix(ranks, k_max=10)
    if scope_env == "POOLED":
        cluster_a = [r["env"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_env_x_scenario"
    else:
        cluster_a = [r["capture"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_capture_x_scenario"
    boot = two_way_cluster_bootstrap_matrix(mat, cluster_a, cluster_b, seed=seed, draws=draws)
    out: Dict[str, Any] = {
        "n": int(len(ranks)),
        "bootstrap_mode": boot_mode,
        "n_cluster_a": boot["n_cluster_a"],
        "n_cluster_b": boot["n_cluster_b"],
        "draws": boot["draws"],
        "seed": boot["seed"],
    }
    for col_idx, col_name in enumerate(PAK_NDCG_COLUMNS):
        out[col_name] = boot["point"][col_idx]
        out[f"{col_name}_ci95"] = boot["ci95"][col_idx]
    return out


def make_loeo_splits(primary_rows: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Create the 3 leave-one-environment-out splits over PRIMARY alerts and verify zero overlap."""
    folds: List[Dict[str, Any]] = []
    for held_env in ENVS:
        train_rows = [r for r in primary_rows if r["env"] != held_env]
        test_rows = [r for r in primary_rows if r["env"] == held_env]
        folds.append(
            {
                "held_out_env": held_env,
                "train_envs": [e for e in ENVS if e != held_env],
                "train_rows": train_rows,
                "test_rows": test_rows,
            }
        )
    verify_loeo_split_integrity(folds, total_expected=len(primary_rows))
    return folds


def verify_loeo_split_integrity(
    folds: Sequence[Mapping[str, Any]],
    *,
    total_expected: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify strict disjointness of environments, captures, and alert IDs across LOEO folds."""
    held_seen: List[str] = []
    test_ids_union: set[str] = set()
    audit: List[Dict[str, Any]] = []
    for f in folds:
        held = str(f["held_out_env"])
        train_rows = f["train_rows"]
        test_rows = f["test_rows"]
        tr_envs = {str(r["env"]) for r in train_rows}
        te_envs = {str(r["env"]) for r in test_rows}
        tr_caps = {str(r["capture"]) for r in train_rows}
        te_caps = {str(r["capture"]) for r in test_rows}
        tr_ids = {str(r["row_id"]) for r in train_rows}
        te_ids = {str(r["row_id"]) for r in test_rows}

        if not train_rows or not test_rows:
            raise AssertionError(f"Fold {held} has empty split: train={len(train_rows)}, test={len(test_rows)}")
        if held in tr_envs or te_envs != {held}:
            raise AssertionError(f"Environment leakage in fold {held}: train={tr_envs}, test={te_envs}")
        if tr_envs & te_envs:
            raise AssertionError(f"Train/test env overlap in fold {held}: {tr_envs & te_envs}")
        if tr_caps & te_caps:
            raise AssertionError(f"Train/test capture overlap in fold {held}: {tr_caps & te_caps}")
        if tr_ids & te_ids:
            raise AssertionError(f"Train/test alert ID overlap in fold {held}: {len(tr_ids & te_ids)}")

        held_seen.append(held)
        test_ids_union |= te_ids
        audit.append(
            {
                "held_out_env": held,
                "train_envs": sorted(tr_envs),
                "n_train": len(train_rows),
                "n_test": len(test_rows),
                "n_train_captures": len(tr_caps),
                "n_test_captures": len(te_caps),
            }
        )

    if len(set(held_seen)) != len(folds):
        raise AssertionError(f"Duplicate held-out environments across folds: {held_seen}")
    if total_expected is not None and len(test_ids_union) != total_expected:
        raise AssertionError(
            f"LOEO held-out union ({len(test_ids_union)}) != total rows ({total_expected})"
        )
    return {
        "verified": True,
        "n_folds": len(folds),
        "held_out_union_rows": len(test_ids_union),
        "folds": audit,
    }


def extract_dahr_calibrator_samples(
    rows: Sequence[Mapping[str, Any]],
    evaluator: FrozenPipelineEvaluator,
) -> Tuple[List[List[float]], List[int]]:
    """Extract frozen 9-feature vectors and top-1 correctness labels on DAHR outputs cleanly."""
    from eval.alert_query import build_query

    X: List[List[float]] = []
    y: List[int] = []
    text_cache: Dict[str, Any] = {}
    ix = evaluator.ix
    cfg = evaluator.cfg
    for r in rows:
        a = evaluator.pipeline._san(dict(r["alert"]))
        q = build_query(a, "raw")
        if q not in text_cache:
            comp_txt = dahr_components(ix, q, alert=None, top_ms=(cfg.top_m,), use_field=False)
            text_cache[q] = comp_txt
        base = text_cache[q]
        fld, cov, _ = evaluator._field_vector(a)
        from sentinelmesh_x.retrieval import Components

        comp = Components(
            sem_n=base.sem_n,
            bm_n=base.bm_n,
            fld=fld,
            hier_n=base.hier_n,
            cov=cov,
            oov=base.oov,
            margin=base.margin,
            sem_top=base.sem_top,
            ids=ix.ids,
        )
        rk = dahr_combine(comp, cfg)
        top = rk.ids[0]
        rec = ix.recs[ix.pos[top]]
        src = (a.get("source") or "").replace("-", "_")
        sa = 0.5 if not rec.sources else float(src in rec.sources)
        X.append(features(rk.parts, rk.scores, sa))
        y.append(int(top == r["truth"]))
    return X, y


def binary_classification_metrics(
    y_true: Sequence[bool | int],
    y_pred: Sequence[bool | int],
) -> Dict[str, Any]:
    """Compute TP/FP/FN/TN, precision, recall, F1, and specificity safely."""
    yt = [bool(v) for v in y_true]
    yp = [bool(v) for v in y_pred]
    if len(yt) != len(yp):
        raise ValueError(f"Mismatched lengths: {len(yt)} vs {len(yp)}")
    tp = sum(1 for a, b in zip(yt, yp) if a and b)
    fp = sum(1 for a, b in zip(yt, yp) if (not a) and b)
    fn = sum(1 for a, b in zip(yt, yp) if a and (not b))
    tn = sum(1 for a, b in zip(yt, yp) if (not a) and (not b))

    prec = (tp / (tp + fp)) if (tp + fp) > 0 else None
    rec = (tp / (tp + fn)) if (tp + fn) > 0 else None
    spec = (tn / (tn + fp)) if (tn + fp) > 0 else None
    if prec is not None and rec is not None and (prec + rec) > 0.0:
        f1: Optional[float] = float(2.0 * prec * rec / (prec + rec))
    elif (prec == 0.0 or rec == 0.0) and ((tp + fp) > 0 or (tp + fn) > 0):
        f1 = 0.0
    else:
        f1 = None
    return {
        "n": len(yt),
        "positive_true": int(tp + fn),
        "positive_pred": int(tp + fp),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
        "precision": float(prec) if prec is not None else None,
        "recall": float(rec) if rec is not None else None,
        "f1": f1,
        "specificity": float(spec) if spec is not None else None,
    }


def _safe_spearman(x: Sequence[float], y: Sequence[float]) -> Dict[str, Optional[float]]:
    xa = np.asarray(x, dtype=np.float64)
    ya = np.asarray(y, dtype=np.float64)
    if len(xa) < 2 or np.all(xa == xa[0]) or np.all(ya == ya[0]):
        return {"rho": None, "p_value": None, "n": int(len(xa))}
    res = stats.spearmanr(xa, ya)
    rho = float(res.statistic)
    pv = float(res.pvalue)
    return {
        "rho": None if math.isnan(rho) else rho,
        "p_value": None if math.isnan(pv) else pv,
        "n": int(len(xa)),
    }


def evaluate_gate_quality_slice(
    records: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Compute Item 5 gate decision quality metrics on evaluated gate records."""
    n = len(records)
    y_exp_auto = [r["expected_route"] == "auto" for r in records]
    y_pred_auto = [r["route"] == "auto" for r in records]
    auto_clf = binary_classification_metrics(y_exp_auto, y_pred_auto)

    y_wrong = [bool(r["wrong_top1"]) for r in records]
    y_esc_or_abst = [(r["route"] != "auto") or bool(r["abstained"]) for r in records]
    y_flagged_or_abst = [(len(r["decision_reason"]) > 0) or bool(r["abstained"]) for r in records]
    y_over_or_abst = [bool(r["over_escalation"]) or bool(r["abstained"]) for r in records]

    wrong_det_nonauto = binary_classification_metrics(y_wrong, y_esc_or_abst)
    wrong_det_flagged = binary_classification_metrics(y_wrong, y_flagged_or_abst)
    wrong_det_over_abst = binary_classification_metrics(y_wrong, y_over_or_abst)

    n_exact = sum(1 for r in records if r["exact_route_match"])
    n_under = sum(1 for r in records if r["under_escalation"])
    n_over = sum(1 for r in records if r["over_escalation"])
    n_abstain = sum(1 for r in records if r["abstained"])

    exp_risk = [float(r["expected_risk"]) for r in records]
    gate_imp_risk = [float(r["gate_impact_risk"]) for r in records]
    gate_eff_risk = [float(r["gate_effective_risk"]) for r in records]
    pred_imp_risk = [float(r["pred_impact_risk"]) for r in records]
    leg_risk = [float(r["legacy_conf_x_risk"]) for r in records]
    route_ord = [int(SEV_ORDER[r["route"]]) for r in records]
    exp_ord = [int(SEV_ORDER[r["expected_route"]]) for r in records]

    return {
        "n": int(n),
        "auto_vs_expected_auto": auto_clf,
        "esc_or_abstain_as_wrong_detector_route_nonauto": wrong_det_nonauto,
        "esc_or_abstain_as_wrong_detector_gate_flagged": wrong_det_flagged,
        "esc_or_abstain_as_wrong_detector_over_or_abstain": wrong_det_over_abst,
        "exact_route_accuracy": (n_exact / n) if n else None,
        "exact_route_match_count": int(n_exact),
        "under_escalation_rate": (n_under / n) if n else None,
        "over_escalation_rate": (n_over / n) if n else None,
        "abstained_rate": (n_abstain / n) if n else None,
        "spearman_gate_impact_risk_vs_expected": _safe_spearman(gate_imp_risk, exp_risk),
        "spearman_gate_effective_risk_vs_expected": _safe_spearman(gate_eff_risk, exp_risk),
        "spearman_pred_impact_risk_vs_expected": _safe_spearman(pred_imp_risk, exp_risk),
        "spearman_legacy_conf_risk_vs_expected": _safe_spearman(leg_risk, exp_risk),
        "spearman_route_order_vs_expected_order": _safe_spearman(route_ord, exp_ord),
    }


def eval_gate_records_with_risk(
    rows: Sequence[Mapping[str, Any]],
    evaluator: FrozenPipelineEvaluator,
    expected_routes: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Evaluate alerts via FrozenPipelineEvaluator and reconstruct PolicyEngine's exact gate risk."""
    sev_map = evaluator.sev
    ix = evaluator.ix
    cfg = evaluator.cfg
    records: List[Dict[str, Any]] = []
    # Cache top-3 candidate severities keyed by (tok_f, fld_nz)
    cand_cache: Dict[Any, Tuple[int, ...]] = {}
    from eval.alert_query import build_query
    from sentinelmesh_x.retrieval import Components, tokenize

    for r in rows:
        ev = evaluator.evaluate_alert(r["alert"])
        scen = str(r["scenario"])
        exp_info = expected_routes[scen]
        exp_route = str(exp_info["expected_route"])
        exp_risk = float(exp_info["risk"])
        route = str(ev["routing_decision"])
        pred = str(ev["predicted_technique"])
        truth = str(r["truth"])
        reasons = list(ev["decision_reason"])

        a_san = evaluator.pipeline._san(dict(r["alert"]))
        q_full = build_query(a_san, "raw")
        tok_f = tuple(tokenize(q_full, suppress_numeric=True))
        fld_f, cov_f, nz_f = evaluator._field_vector(a_san)
        ckey = (tok_f, nz_f, float(cov_f))
        if ckey not in cand_cache:
            tc_f = evaluator._text_components(q_full)
            cF = Components(
                sem_n=tc_f["sem_n"],
                bm_n=tc_f["bm_n"],
                fld=fld_f,
                hier_n=tc_f["hier_n"],
                cov=cov_f,
                oov=tc_f["oov"],
                margin=tc_f["margin"],
                sem_top=tc_f["sem_top"],
                ids=ix.ids,
            )
            rkF = dahr_combine(cF, cfg)
            cand_cache[ckey] = tuple(sev_map.get(tid, 5) for tid in rkF.ids[:3])

        cand_sevs = cand_cache[ckey]
        pred_sev = int(ev["severity_used"])
        svc_crit = int(ev["criticality_used"])
        effective_sev = max([pred_sev, *cand_sevs]) if reasons else pred_sev
        gate_impact_risk = (effective_sev * svc_crit) / 25.0
        gate_effective_risk = max(gate_impact_risk, 0.40 if reasons else 0.0)
        pred_impact_risk = (pred_sev * svc_crit) / 25.0
        legacy_conf_x_risk = (float(ev["confidence"]) * pred_sev * svc_crit) / 25.0

        r_ord = SEV_ORDER[route]
        e_ord = SEV_ORDER[exp_route]
        is_correct = pred == truth
        is_wrong = not is_correct

        records.append(
            {
                "row_id": r["row_id"],
                "env": r["env"],
                "capture": r["capture"],
                "scenario": scen,
                "component_scenario": r.get("component_scenario"),
                "truth": truth,
                "predicted_technique": pred,
                "correct": is_correct,
                "wrong_top1": is_wrong,
                "confidence": float(ev["confidence"]),
                "expected_route": exp_route,
                "expected_risk": exp_risk,
                "route": route,
                "under_escalation": r_ord < e_ord,
                "over_escalation": r_ord > e_ord,
                "exact_route_match": r_ord == e_ord,
                "auto_on_wrong": is_wrong and route == "auto",
                "abstained": bool(ev["abstained"]),
                "permitted": bool(ev["permitted"]),
                "decision_reason": reasons,
                "field_coverage": float(ev["field_coverage"]),
                "trusted_support": bool(ev["trusted_support"]),
                "conflict": bool(ev["conflict"]),
                "severity_used": pred_sev,
                "effective_severity_used": int(effective_sev),
                "criticality_used": svc_crit,
                "gate_impact_risk": float(gate_impact_risk),
                "gate_effective_risk": float(gate_effective_risk),
                "pred_impact_risk": float(pred_impact_risk),
                "legacy_conf_x_risk": float(legacy_conf_x_risk),
                "in_auto_target_scenarios": scen in AUTO_CORRECT_TARGET_SCENARIOS,
            }
        )
    return records


def derive_all_scenario_values(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Apply phase-1 derived_severity and derived_criticality unchanged to all 29 scenarios."""
    gt = json.loads((repo_root / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    scenarios = gt["scenarios"]
    exp_routes = scenario_expected_routes(gt)
    cves = {
        obj["cve_id"]: obj
        for p in (repo_root / "kb_master" / "cves").glob("*.json")
        for obj in [json.loads(p.read_text(encoding="utf-8"))]
    }
    crit_compose = derived_criticality(repo_root)

    scenario_rows: List[Dict[str, Any]] = []
    for sid in sorted(scenarios.keys(), key=lambda s: int(s[1:])):
        meta = scenarios[sid]
        cve_field = meta.get("cve")
        cvss_exact = cves[cve_field]["cvss_score"] if (cve_field and cve_field in cves) else None
        tgt = str(meta["target_container"]).replace("sentinelmesh-", "")
        sev_drv = int(derived_severity(str(meta.get("tactic") or ""), cvss_exact))
        crit_drv = crit_compose.get(tgt)
        scenario_rows.append(
            {
                "scenario": sid,
                "technique_id": meta["technique_id"],
                "tactic": meta["tactic"],
                "cve": cve_field,
                "cvss_matched": cvss_exact,
                "target_container": meta["target_container"],
                "target_service": tgt,
                "plan_severity": int(exp_routes[sid]["severity"]),
                "gt_severity": int(meta["severity"]),
                "derived_severity": sev_drv,
                "plan_criticality": int(exp_routes[sid]["criticality"]),
                "gt_criticality": int(meta["asset_criticality"]),
                "derived_criticality": crit_drv,
                "plan_expected_route": exp_routes[sid]["expected_route"],
                "derived_impact_route_safe_fallback5": None,  # filled below
                "in_compose_yml": tgt in crit_compose,
            }
        )

    for row in scenario_rows:
        c_val = int(row["derived_criticality"]) if row["derived_criticality"] is not None else 5
        risk = (int(row["derived_severity"]) * c_val) / 25.0
        row["derived_impact_route_safe_fallback5"] = "auto" if risk < 0.40 else "analyst" if risk < 0.60 else "admin"

    # Reproduce exact Phase-1 (S1..S9) check from exp5_calibration.py
    s1_9 = [r for r in scenario_rows if 1 <= int(r["scenario"][1:]) <= 9]
    s1_29_excl10 = [r for r in scenario_rows if r["scenario"] != "S10"]
    s_in_compose = [r for r in s1_29_excl10 if r["derived_criticality"] is not None]

    # S29 debug via docker-compose.debug.yml formula (no depends_on, no secrets, not auth/dash -> raw=0 -> crit=1)
    # Wait: S10 stage max severity/crit are also computed for full 29 transparency
    correlations = {
        "phase1_s1_s9_vs_gt": {
            "n": len(s1_9),
            "severity": _safe_spearman([r["gt_severity"] for r in s1_9], [r["derived_severity"] for r in s1_9]),
            "criticality": _safe_spearman(
                [r["gt_criticality"] for r in s1_9],
                [int(r["derived_criticality"]) for r in s1_9],
            ),
        },
        "s1_s29_excl_s10_vs_plan": {
            "n_severity": len(s1_29_excl10),
            "severity": _safe_spearman(
                [r["plan_severity"] for r in s1_29_excl10],
                [r["derived_severity"] for r in s1_29_excl10],
            ),
            "criticality_compose_matched_only": _safe_spearman(
                [r["plan_criticality"] for r in s_in_compose],
                [int(r["derived_criticality"]) for r in s_in_compose],
            ),
            "criticality_with_debug_fallback5": _safe_spearman(
                [r["plan_criticality"] for r in s1_29_excl10],
                [int(r["derived_criticality"]) if r["derived_criticality"] is not None else 5 for r in s1_29_excl10],
            ),
            "criticality_with_debug_compose_score1": _safe_spearman(
                [r["plan_criticality"] for r in s1_29_excl10],
                [int(r["derived_criticality"]) if r["derived_criticality"] is not None else 1 for r in s1_29_excl10],
            ),
        },
        "all_29_literal_vs_plan": {
            "n": len(scenario_rows),
            "severity_literal_s10_prior3": _safe_spearman(
                [r["plan_severity"] for r in scenario_rows],
                [r["derived_severity"] for r in scenario_rows],
            ),
            "severity_s10_stage_cve_4": _safe_spearman(
                [r["plan_severity"] for r in scenario_rows],
                [4 if r["scenario"] == "S10" else r["derived_severity"] for r in scenario_rows],
            ),
            "criticality_s10_fallback5_s29_fallback5": _safe_spearman(
                [r["plan_criticality"] for r in scenario_rows],
                [int(r["derived_criticality"]) if r["derived_criticality"] is not None else 5 for r in scenario_rows],
            ),
            "criticality_s10_max_targets4_s29_debug1": _safe_spearman(
                [r["plan_criticality"] for r in scenario_rows],
                [
                    max(crit_compose["webapp"], crit_compose["authservice"])
                    if r["scenario"] == "S10"
                    else (int(r["derived_criticality"]) if r["derived_criticality"] is not None else 1)
                    for r in scenario_rows
                ],
            ),
        },
    }

    # Build SafePipeline-ready severity_by_technique and prefixed criticality_by_service maps
    derived_sev_by_tech: Dict[str, int] = {}
    for row in s1_29_excl10:
        tid = str(row["technique_id"])
        derived_sev_by_tech[tid] = max(derived_sev_by_tech.get(tid, 0), int(row["derived_severity"]))

    from analysis_env2.pipeline_a8c import read_env_container_prefixes

    prefixes = read_env_container_prefixes(repo_root)
    crit_prefixed = dict(crit_compose)
    for _, prefix in prefixes.items():
        if prefix == "sentinelmesh":
            continue
        for svc, val in crit_compose.items():
            crit_prefixed[f"{prefix}-{svc}"] = val

    return {
        "criticality_by_service_compose_unchanged": crit_compose,
        "criticality_by_service_prefixed": crit_prefixed,
        "severity_by_technique_derived": derived_sev_by_tech,
        "scenario_rows": scenario_rows,
        "correlations": correlations,
    }
