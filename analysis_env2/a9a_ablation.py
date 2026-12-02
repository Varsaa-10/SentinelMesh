"""A9a (exploratory post-P1-P6): Ablation and sensitivity of frozen DAHR on ENV2 PRIMARY alerts.

Evaluates on PRIMARY rows (n=834; E1=278, E2=276, E3=280), Track A raw, clean alerts only,
under K_ALL and K_DESIGNATED, per environment and pooled:
  1. Component removal (same dahr_components + dahr_combine / DAHRConfig mechanism as m5_ablation_stats.py):
     full frozen config; - field matching; - TF-IDF; - BM25; - hierarchy; - adaptive weights;
     - generated knowledge (MITRE-only KB).
  2. Full 2^4 - 1 = 15 non-empty factorial combinations of {field, TF-IDF, BM25, hierarchy}.
     Because frozen Track A config sets w_h=0.0, hierarchy uses w_h=max(cfg.w_h, 0.15)=0.15
     when enabled in the factorial (matching sentinelmesh_x/experiments/exp3_generalise_ablate.py).
  3. One-at-a-time sensitivity sweeping w_f, w_s, w_b over 0.0, 0.1, ..., 1.0 (renormalised).
  4. Calibration ablation: routing every alert through the frozen gate with (a) frozen calibrator
     and (b) raw fused DAHR score z_top in place of calibrated probability p, reporting Brier,
     10-bin ECE, and all P5 gate measures.

Outputs:
  - results_env2/A9a_ablation.json
  - results_env2/A9a_ablation.csv
  - results_env2/A9a_calibration_ablation.csv
  - results_env2/figures/A9a_ablation_figure_data.json
  - results_env2/figures/A9a_ablation_figure_data.csv
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.calibration import brier, ece  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    Components,
    DAHRConfig,
    KBIndex,
    dahr_combine,
    dahr_components,
)

from analysis_env2.dataset import LoadedDataset, load_dataset  # noqa: E402
from analysis_env2.p3_metrics import (  # noqa: E402
    ENVS,
    PRIMARY_TRACK_A_FORM,
    make_track_b_index,
    rank_of_exact_truth,
)
from analysis_env2.p3_rows import build_p3_rows  # noqa: E402
from analysis_env2.p5_gate import _evaluate_rows_for_config, _summarize_slice  # noqa: E402
from analysis_env2.p6_calibration import (  # noqa: E402
    cluster_bootstrap_calibration,
    reliability_10bins,
)
from analysis_env2.pipeline_a8c import (  # noqa: E402
    ALL_GATE_REASONS,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
)
from analysis_env2.stats_utils import (  # noqa: E402
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    _encode_clusters,
    two_way_cluster_bootstrap_matrix,
)

RESULTS_DIR = REPO_ROOT / "results_env2"
FIGURES_DIR = RESULTS_DIR / "figures"

A9A_METRICS: Tuple[str, ...] = ("P@1", "R@5", "MRR", "nDCG@5")
SWEEP_VALUES: Tuple[float, ...] = tuple(round(0.1 * k, 1) for k in range(11))
FACTORIAL_DEFAULT_W_H: float = 0.15


class RawFusedScoreCalibrator:
    """Drop-in Calibrator adapter returning raw fused DAHR score z_top (feature column 0)."""

    def predict(self, X: Sequence[Sequence[float]]) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float64)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        return np.clip(arr[:, 0], 0.0, 1.0)


def variant_config(base_cfg: DAHRConfig, **overrides: Any) -> DAHRConfig:
    """Create a DAHRConfig copy with keyword overrides (matching m5_ablation_stats.py)."""
    d = dict(base_cfg.__dict__)
    d.update(overrides)
    return DAHRConfig(**d)


def effective_weights(cfg: DAHRConfig) -> Tuple[float, float, float, float]:
    """Return normalised channel weights (w_f, w_s, w_b, w_h) matching dahr_combine."""
    w = np.array(
        [
            cfg.w_f * bool(cfg.use_field),
            cfg.w_s * bool(cfg.use_sem),
            cfg.w_b * bool(cfg.use_bm25),
            cfg.w_h * bool(cfg.use_hier),
        ],
        dtype=np.float64,
    )
    total = float(w.sum())
    if total > 0.0:
        w = w / total
    return float(w[0]), float(w[1]), float(w[2]), float(w[3])


def a9a_metric_matrix(ranks: Sequence[int]) -> np.ndarray:
    """Return (n, 4) matrix of [P@1, R@5, MRR, nDCG@5] from 1-based truth ranks."""
    r = np.asarray(ranks, dtype=np.float64)
    mat = np.zeros((len(r), 4), dtype=np.float64)
    if len(r) == 0:
        return mat
    mat[:, 0] = (r == 1).astype(np.float64)
    mat[:, 1] = (r <= 5).astype(np.float64)
    mat[:, 2] = 1.0 / r
    mat[:, 3] = np.where(r <= 5, 1.0 / np.log2(r + 1.0), 0.0)
    return mat


def precompute_components(
    rows: Sequence[Mapping[str, Any]],
    ix: KBIndex,
    *,
    top_ms: Sequence[int],
    form: str = PRIMARY_TRACK_A_FORM,
) -> List[Components]:
    """Precompute dahr_components once per PRIMARY alert for fast exact re-combination."""
    return [
        dahr_components(ix, str(r["queries"][form]), r["alert"], top_ms=top_ms)
        for r in rows
    ]


def ranks_for_config(
    comps: Sequence[Components],
    truths: Sequence[str],
    cfg: DAHRConfig,
) -> List[int]:
    """Score precomputed Components with dahr_combine and return 1-based truth ranks."""
    return [
        rank_of_exact_truth(dahr_combine(c, cfg).ids, truth)
        for c, truth in zip(comps, truths)
    ]


def summarize_with_paired_diff(
    mat_var: np.ndarray,
    mat_full: np.ndarray,
    rows: Sequence[Mapping[str, Any]],
    scope_env: str,
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Compute [P@1, R@5, MRR, nDCG@5] and paired diffs (var - full) with 2-way cluster CIs."""
    if scope_env == "POOLED":
        cluster_a = [r["env"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_env_x_scenario"
    else:
        cluster_a = [r["capture"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_capture_x_scenario"

    boot_abs = two_way_cluster_bootstrap_matrix(
        mat_var, cluster_a, cluster_b, seed=seed, draws=draws
    )
    boot_diff = two_way_cluster_bootstrap_matrix(
        mat_var - mat_full, cluster_a, cluster_b, seed=seed, draws=draws
    )

    out: Dict[str, Any] = {
        "n": int(len(rows)),
        "bootstrap_mode": boot_mode,
        "n_cluster_a": boot_abs["n_cluster_a"],
        "n_cluster_b": boot_abs["n_cluster_b"],
        "draws": int(draws),
        "seed": int(seed),
    }
    for j, m_name in enumerate(A9A_METRICS):
        out[m_name] = boot_abs["point"][j]
        out[f"{m_name}_ci95"] = boot_abs["ci95"][j]
        out[f"{m_name}_diff"] = boot_diff["point"][j]
        out[f"{m_name}_diff_ci95"] = boot_diff["ci95"][j]
    return out


def build_component_variants(cfg: DAHRConfig) -> List[Dict[str, Any]]:
    """Return the 7 component-removal variants matching m5_ablation_stats.py."""
    return [
        {
            "variant": "full_frozen",
            "label": "Full frozen config",
            "cfg": cfg,
            "kb_source": "primary",
            "note": "Frozen Track A DAHRConfig (w_f=0.55, w_s=0.10, w_b=0.20, w_h=0.0, top_m=5, adaptive=False)",
        },
        {
            "variant": "- field matching",
            "label": "- field matching",
            "cfg": variant_config(cfg, use_field=False),
            "kb_source": "primary",
            "note": "use_field=False",
        },
        {
            "variant": "- TF-IDF",
            "label": "- TF-IDF",
            "cfg": variant_config(cfg, use_sem=False),
            "kb_source": "primary",
            "note": "use_sem=False",
        },
        {
            "variant": "- BM25",
            "label": "- BM25",
            "cfg": variant_config(cfg, use_bm25=False),
            "kb_source": "primary",
            "note": "use_bm25=False",
        },
        {
            "variant": "- hierarchy",
            "label": "- hierarchy",
            "cfg": variant_config(cfg, use_hier=False),
            "kb_source": "primary",
            "note": "use_hier=False (w_h is already 0.0 in frozen Track A config)",
        },
        {
            "variant": "- adaptive weights",
            "label": "- adaptive weights",
            "cfg": variant_config(cfg, adaptive=False),
            "kb_source": "primary",
            "note": "adaptive=False (already False in frozen Track A config)",
        },
        {
            "variant": "- generated knowledge (MITRE-only KB)",
            "label": "- generated knowledge (MITRE-only KB)",
            "cfg": variant_config(cfg, use_field=False),
            "kb_source": "mitre",
            "note": "MITRE-only corpus records (dks=None, no generated signatures) + use_field=False",
        },
    ]


def build_factorial_variants(cfg: DAHRConfig) -> List[Dict[str, Any]]:
    """Return all 15 non-empty combinations of {field, TF-IDF, BM25, hierarchy}."""
    w_h_fac = max(float(cfg.w_h), FACTORIAL_DEFAULT_W_H)
    items: List[Dict[str, Any]] = []
    for f, s, b, h in itertools.product((False, True), repeat=4):
        if not (f or s or b or h):
            continue
        active = [
            name
            for flag, name in (
                (f, "field"),
                (s, "tfidf"),
                (b, "bm25"),
                (h, "hier"),
            )
            if flag
        ]
        c_var = variant_config(
            cfg,
            use_field=f,
            use_sem=s,
            use_bm25=b,
            use_hier=h,
            w_h=w_h_fac,
        )
        items.append(
            {
                "variant": "+".join(active),
                "label": " + ".join(active),
                "cfg": c_var,
                "kb_source": "primary",
                "channels_mask": f"{int(f)}{int(s)}{int(b)}{int(h)}",
            }
        )
    return items


def build_sensitivity_variants(cfg: DAHRConfig) -> List[Dict[str, Any]]:
    """Return one-at-a-time weight sweeps over w_f, w_s, w_b in [0.0, ..., 1.0]."""
    items: List[Dict[str, Any]] = []
    for param in ("w_f", "w_s", "w_b"):
        for val in SWEEP_VALUES:
            c_var = variant_config(cfg, **{param: val})
            items.append(
                {
                    "variant": f"{param}={val:.1f}",
                    "label": f"{param}={val:.1f}",
                    "sweep_param": param,
                    "sweep_value": float(val),
                    "cfg": c_var,
                    "kb_source": "primary",
                }
            )
    return items


def _paired_calibration_diff_bootstrap(
    p_a: Sequence[float],
    p_b: Sequence[float],
    y: Sequence[float],
    clusters: Sequence[Any],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Paired capture x scenario bootstrap for (b - a) on Brier and ECE10."""
    pa = np.asarray(p_a, dtype=np.float64)
    pb = np.asarray(p_b, dtype=np.float64)
    ya = np.asarray(y, dtype=np.float64)
    n = len(ya)
    idx_c, n_c = _encode_clusters(clusters)
    rng = np.random.default_rng(seed)

    edges = np.linspace(0.0, 1.0, 11)
    bin_a = np.empty(n, dtype=np.int64)
    bin_b = np.empty(n, dtype=np.int64)
    for k in range(10):
        ma = (pa >= edges[k]) & ((pa < edges[k + 1]) if k < 9 else (pa <= edges[k + 1]))
        mb = (pb >= edges[k]) & ((pb < edges[k + 1]) if k < 9 else (pb <= edges[k + 1]))
        bin_a[ma] = k
        bin_b[mb] = k

    c_n = np.bincount(idx_c, minlength=n_c).astype(np.float64)
    c_brier_a = np.bincount(idx_c, weights=(pa - ya) ** 2, minlength=n_c)
    c_brier_b = np.bincount(idx_c, weights=(pb - ya) ** 2, minlength=n_c)

    c_ap = np.zeros((n_c, 10), dtype=np.float64)
    c_ay = np.zeros((n_c, 10), dtype=np.float64)
    c_bp = np.zeros((n_c, 10), dtype=np.float64)
    c_by = np.zeros((n_c, 10), dtype=np.float64)
    for k in range(10):
        mka = (bin_a == k).astype(np.float64)
        mkb = (bin_b == k).astype(np.float64)
        c_ap[:, k] = np.bincount(idx_c, weights=pa * mka, minlength=n_c)
        c_ay[:, k] = np.bincount(idx_c, weights=ya * mka, minlength=n_c)
        c_bp[:, k] = np.bincount(idx_c, weights=pb * mkb, minlength=n_c)
        c_by[:, k] = np.bincount(idx_c, weights=ya * mkb, minlength=n_c)

    counts = np.empty((draws, n_c), dtype=np.float64)
    for b_idx in range(draws):
        counts[b_idx] = np.bincount(rng.integers(0, n_c, size=n_c), minlength=n_c)

    n_b = counts @ c_n
    brier_diff_b = ((counts @ c_brier_b) / n_b) - ((counts @ c_brier_a) / n_b)
    ece_a_b = np.abs((counts @ c_ap) - (counts @ c_ay)).sum(axis=1) / n_b
    ece_b_b = np.abs((counts @ c_bp) - (counts @ c_by)).sum(axis=1) / n_b
    ece_diff_b = ece_b_b - ece_a_b

    brier_diff_pt = brier(pb, ya) - brier(pa, ya)
    ece_diff_pt = ece(pb, ya, bins=10, adaptive=False) - ece(pa, ya, bins=10, adaptive=False)
    return {
        "brier_diff_raw_minus_frozen": float(brier_diff_pt),
        "brier_diff_ci95": [float(x) for x in np.percentile(brier_diff_b, [2.5, 97.5])],
        "ece10_diff_raw_minus_frozen": float(ece_diff_pt),
        "ece10_diff_ci95": [float(x) for x in np.percentile(ece_diff_b, [2.5, 97.5])],
    }


def run_calibration_ablation(
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run frozen gate & calibration evaluation comparing frozen Calibrator vs raw z_top."""
    cfg_a = resources["cfg_track_a"]
    sev = resources["severity_by_technique"]
    crit = resources["criticality_by_service_prefixed"]
    sup25 = resources["supported_25"]
    expected_routes = resources["expected_routes"]

    cal_variants = (
        ("frozen_calibrator", "Frozen Calibrator (LR)", resources["calibrator"]),
        ("raw_fused_score", "Raw Fused DAHR Score (z_top)", RawFusedScoreCalibrator()),
    )

    kbs = (
        ("K_ALL", resources["ix_k_all"], resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"]),
        ("K_DESIGNATED", resources["ix_k_designated"], resources["knowledge_sets"]["summary_k_designated"]["sha256_non_empty_techniques"]),
    )

    by_kb: Dict[str, Any] = {}
    flat_rows: List[Dict[str, Any]] = []

    for kb_name, ix, kb_hash in kbs:
        by_method: Dict[str, Any] = {}
        row_recs_by_method: Dict[str, List[Dict[str, Any]]] = {}

        for m_id, m_label, cal_obj in cal_variants:
            evaluator = FrozenPipelineEvaluator(
                ix=ix,
                cfg=cfg_a,
                calibrator=cal_obj,
                supported_techniques=sup25,
                severity_by_technique=sev,
                criticality_by_service=crit,
                kb_version=f"{kb_name}:{kb_hash[:12]}",
            )
            recs = _evaluate_rows_for_config(primary_rows, evaluator, expected_routes)
            row_recs_by_method[m_id] = recs

            env_out: Dict[str, Any] = {}
            for env in (*ENVS, "POOLED"):
                sub = recs if env == "POOLED" else [r for r in recs if r["env"] == env]
                p = [float(r["confidence"]) for r in sub]
                y = [int(r["correct"]) for r in sub]
                cap_scen = [f"{r['capture']}|{r['scenario']}" for r in sub]
                cal_stats = cluster_bootstrap_calibration(p, y, cap_scen, seed=seed, draws=draws)
                bins_blk = reliability_10bins(p, y)
                p5_stats = _summarize_slice(sub, with_bootstrap=True, seed=seed, draws=draws)

                env_out[env] = {
                    "calibration": {**cal_stats, "reliability_bins": bins_blk},
                    "gate_p5": p5_stats,
                }

                ci_p5 = p5_stats.get("bootstrap_ci95", {}).get("metrics", {})
                atgt = p5_stats["auto_target_scenarios"]
                flat_rows.append(
                    {
                        "kb": kb_name,
                        "cal_mode": m_id,
                        "cal_label": m_label,
                        "env": env,
                        "n": p5_stats["n"],
                        "top1_accuracy": p5_stats["top1_accuracy"],
                        "mean_conf": cal_stats["mean_conf"],
                        "mean_conf_ci95": cal_stats["mean_conf_ci95"],
                        "brier": cal_stats["brier"],
                        "brier_ci95": cal_stats["brier_ci95"],
                        "ece10": cal_stats["ece10"],
                        "ece10_ci95": cal_stats["ece10_ci95"],
                        "ece_adaptive": cal_stats["ece_adaptive"],
                        "slope": cal_stats["slope"],
                        "intercept": cal_stats["intercept"],
                        "n_auto": p5_stats["n_auto"],
                        "n_analyst": p5_stats["n_analyst"],
                        "n_admin": p5_stats["n_admin"],
                        "rate_auto": p5_stats["rate_auto"],
                        "rate_auto_ci95": ci_p5.get("rate_auto"),
                        "rate_analyst": p5_stats["rate_analyst"],
                        "rate_analyst_ci95": ci_p5.get("rate_analyst"),
                        "rate_admin": p5_stats["rate_admin"],
                        "rate_admin_ci95": ci_p5.get("rate_admin"),
                        "under_escalation_count": p5_stats["under_escalation_count"],
                        "under_escalation_rate": p5_stats["under_escalation_rate"],
                        "under_escalation_ci95": ci_p5.get("under_escalation_rate"),
                        "over_escalation_count": p5_stats["over_escalation_count"],
                        "over_escalation_rate": p5_stats["over_escalation_rate"],
                        "over_escalation_ci95": ci_p5.get("over_escalation_rate"),
                        "exact_route_match_count": p5_stats["exact_route_match_count"],
                        "exact_route_match_rate": p5_stats["exact_route_match_rate"],
                        "auto_on_wrong_count": p5_stats["auto_on_wrong_count"],
                        "auto_on_wrong_rate_over_all": p5_stats["auto_on_wrong_rate_over_all"],
                        "auto_on_wrong_ci95": ci_p5.get("auto_on_wrong_rate_over_all"),
                        "auto_on_wrong_rate_given_wrong": p5_stats["auto_on_wrong_rate_given_wrong"],
                        "auto_target_n": atgt["n"],
                        "auto_target_n_correct": atgt["n_correct"],
                        "auto_target_n_correct_auto": atgt["n_correct_auto"],
                        "auto_target_where_correct_rate": atgt["auto_rate_where_correct"],
                        "auto_target_where_correct_ci95": ci_p5.get("auto_target_where_correct_rate"),
                        "abstained_count": p5_stats["abstained_count"],
                        "abstained_rate": p5_stats["abstained_rate"],
                        "abstained_ci95": ci_p5.get("abstained_rate"),
                        "permitted_auto_count": p5_stats["permitted_auto_count"],
                        "eligible_no_reason_count": p5_stats["eligible_no_reason_count"],
                        **{f"reason_{r}": p5_stats["reason_counts"][r] for r in ALL_GATE_REASONS},
                    }
                )
            by_method[m_id] = env_out

        # Paired difference (raw_fused_score - frozen_calibrator) per env & pooled
        paired_cal_diff: Dict[str, Any] = {}
        recs_a = row_recs_by_method["frozen_calibrator"]
        recs_b = row_recs_by_method["raw_fused_score"]
        for env in (*ENVS, "POOLED"):
            sub_a = recs_a if env == "POOLED" else [r for r in recs_a if r["env"] == env]
            sub_b = recs_b if env == "POOLED" else [r for r in recs_b if r["env"] == env]
            pa = [float(r["confidence"]) for r in sub_a]
            pb = [float(r["confidence"]) for r in sub_b]
            ya = [int(r["correct"]) for r in sub_a]
            cap_scen = [f"{r['capture']}|{r['scenario']}" for r in sub_a]
            cal_diff = _paired_calibration_diff_bootstrap(pa, pb, ya, cap_scen, seed=seed, draws=draws)

            p5_a = by_method["frozen_calibrator"][env]["gate_p5"]
            p5_b = by_method["raw_fused_score"][env]["gate_p5"]
            paired_cal_diff[env] = {
                **cal_diff,
                "n_auto_diff": int(p5_b["n_auto"] - p5_a["n_auto"]),
                "n_analyst_diff": int(p5_b["n_analyst"] - p5_a["n_analyst"]),
                "n_admin_diff": int(p5_b["n_admin"] - p5_a["n_admin"]),
                "over_escalation_rate_diff": float(p5_b["over_escalation_rate"] - p5_a["over_escalation_rate"]),
                "under_escalation_rate_diff": float(p5_b["under_escalation_rate"] - p5_a["under_escalation_rate"]),
                "auto_on_wrong_count_diff": int(p5_b["auto_on_wrong_count"] - p5_a["auto_on_wrong_count"]),
                "low_conf_reason_diff": int(
                    p5_b["reason_counts"]["low_calibrated_confidence"]
                    - p5_a["reason_counts"]["low_calibrated_confidence"]
                ),
            }

        by_kb[kb_name] = {
            "kb_hash": kb_hash,
            "methods": by_method,
            "paired_diff_raw_minus_frozen": paired_cal_diff,
        }

    return {"by_kb": by_kb, "rows_flat": flat_rows}


def run_a9a_ablation(
    *,
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Mapping[str, Any]] = None,
    resources: Optional[Mapping[str, Any]] = None,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run full A9a exploratory ablation, factorial, OAT sensitivity, and calibration ablation."""
    t0 = time.perf_counter()
    if dataset is None:
        dataset = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)
    if p3_data is None:
        p3_data = build_p3_rows(dataset=dataset, inject_stock_templates=True)
    if resources is None:
        resources = build_pipeline_resources(REPO_ROOT)

    primary_rows = p3_data["primary"]
    truths = [str(r["truth"]) for r in primary_rows]
    cfg_a: DAHRConfig = resources["cfg_track_a"]
    ix_mitre = make_track_b_index("corpus_full")

    env_indices: Dict[str, List[int]] = {
        env: [i for i, r in enumerate(primary_rows) if r["env"] == env] for env in ENVS
    }
    env_indices["POOLED"] = list(range(len(primary_rows)))

    comp_mitre = precompute_components(primary_rows, ix_mitre, top_ms=(cfg_a.top_m,))
    comp_by_kb: Dict[str, List[Components]] = {
        "K_ALL": precompute_components(primary_rows, resources["ix_k_all"], top_ms=(cfg_a.top_m,)),
        "K_DESIGNATED": precompute_components(
            primary_rows, resources["ix_k_designated"], top_ms=(cfg_a.top_m,)
        ),
    }

    component_specs = build_component_variants(cfg_a)
    factorial_specs = build_factorial_variants(cfg_a)
    sensitivity_specs = build_sensitivity_variants(cfg_a)

    section_specs = (
        ("component_ablation", component_specs),
        ("factorial_channels", factorial_specs),
        ("sensitivity_oat", sensitivity_specs),
    )

    all_retrieval_rows: List[Dict[str, Any]] = []
    by_section: Dict[str, List[Dict[str, Any]]] = {name: [] for name, _ in section_specs}

    for kb_name in ("K_ALL", "K_DESIGNATED"):
        comps_primary = comp_by_kb[kb_name]
        full_ranks = ranks_for_config(comps_primary, truths, cfg_a)
        mat_full_all = a9a_metric_matrix(full_ranks)

        for section_name, specs in section_specs:
            for spec in specs:
                c_var: DAHRConfig = spec["cfg"]
                comps_use = comp_mitre if spec["kb_source"] == "mitre" else comps_primary
                var_ranks = ranks_for_config(comps_use, truths, c_var)
                mat_var_all = a9a_metric_matrix(var_ranks)
                w_f_e, w_s_e, w_b_e, w_h_e = effective_weights(c_var)

                for scope_env in (*ENVS, "POOLED"):
                    idxs = env_indices[scope_env]
                    sub_rows = [primary_rows[i] for i in idxs]
                    sub_var = mat_var_all[idxs]
                    sub_full = mat_full_all[idxs]
                    stats = summarize_with_paired_diff(
                        sub_var, sub_full, sub_rows, scope_env, seed=seed, draws=draws
                    )
                    row_out: Dict[str, Any] = {
                        "section": section_name,
                        "kb": kb_name,
                        "env": scope_env,
                        "variant": spec["variant"],
                        "label": spec["label"],
                        "kb_source": "MITRE_ONLY" if spec["kb_source"] == "mitre" else kb_name,
                        "use_field": bool(c_var.use_field),
                        "use_sem": bool(c_var.use_sem),
                        "use_bm25": bool(c_var.use_bm25),
                        "use_hier": bool(c_var.use_hier),
                        "adaptive": bool(c_var.adaptive),
                        "top_m": int(c_var.top_m),
                        "channels_mask": spec.get("channels_mask"),
                        "sweep_param": spec.get("sweep_param"),
                        "sweep_value": spec.get("sweep_value"),
                        "w_f": float(c_var.w_f),
                        "w_s": float(c_var.w_s),
                        "w_b": float(c_var.w_b),
                        "w_h": float(c_var.w_h),
                        "w_f_eff": w_f_e,
                        "w_s_eff": w_s_e,
                        "w_b_eff": w_b_e,
                        "w_h_eff": w_h_e,
                        "note": spec.get("note"),
                        **stats,
                    }
                    by_section[section_name].append(row_out)
                    all_retrieval_rows.append(row_out)

    calibration_ablation = run_calibration_ablation(
        primary_rows, resources, seed=seed, draws=draws
    )

    # Compact figure-ready data for an ablation figure (POOLED, both KBs)
    figure_data = {
        "metadata": {
            "analysis": "A9a_ablation_figure_data",
            "status": "exploratory_post_p1_p6",
            "row_set": "PRIMARY",
            "query_form": PRIMARY_TRACK_A_FORM,
            "scope": "POOLED",
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
        },
        "component_ablation_pooled": [
            r for r in by_section["component_ablation"] if r["env"] == "POOLED"
        ],
        "factorial_pooled": [
            r for r in by_section["factorial_channels"] if r["env"] == "POOLED"
        ],
        "sensitivity_oat_pooled": [
            r for r in by_section["sensitivity_oat"] if r["env"] == "POOLED"
        ],
        "calibration_ablation_pooled": [
            r for r in calibration_ablation["rows_flat"] if r["env"] == "POOLED"
        ],
    }

    elapsed_s = time.perf_counter() - t0
    return {
        "metadata": {
            "analysis": "A9a_ablation_and_sensitivity",
            "status": "exploratory_post_p1_p6",
            "row_set": "PRIMARY (attribution == 'attack' and designated_rule == True; clean alerts, no perturbation)",
            "n_primary_alerts": len(primary_rows),
            "n_by_env": {env: len(env_indices[env]) for env in ENVS},
            "track": "A",
            "query_form": PRIMARY_TRACK_A_FORM,
            "knowledge_bases": {
                "K_ALL": resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
                "K_DESIGNATED": resources["knowledge_sets"]["summary_k_designated"]["sha256_non_empty_techniques"],
            },
            "frozen_dahr_config": dict(cfg_a.__dict__),
            "factorial_w_h_when_enabled": max(float(cfg_a.w_h), FACTORIAL_DEFAULT_W_H),
            "factorial_w_h_note": (
                "Frozen Track A config has w_h=0.0; following sentinelmesh_x/experiments/exp3_generalise_ablate.py, "
                "the 2^4-1 factorial assigns w_h=max(cfg.w_h, 0.15)=0.15 when hierarchy is enabled so all 15 "
                "channel combinations are active, while h=False keeps w_h=0.0 (matching full_frozen at 1110)."
            ),
            "oat_sweep_values": list(SWEEP_VALUES),
            "bootstrap": {
                "per_env": "two_way_capture_x_scenario",
                "pooled": "two_way_env_x_scenario",
                "calibration": "one_way_capture_x_scenario",
                "gate_p5": "one_way_scenario",
                "draws": int(draws),
                "seed": int(seed),
            },
            "elapsed_seconds": float(elapsed_s),
        },
        "component_ablation": by_section["component_ablation"],
        "factorial_channels": by_section["factorial_channels"],
        "sensitivity_oat": by_section["sensitivity_oat"],
        "calibration_ablation": {
            "by_kb": calibration_ablation["by_kb"],
            "summary_rows": calibration_ablation["rows_flat"],
        },
        "figure_data": figure_data,
        "all_retrieval_rows": all_retrieval_rows,
    }


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8", newline="\n")


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            flat: Dict[str, Any] = {}
            for k in fieldnames:
                val = row.get(k)
                flat[k] = json.dumps(val) if isinstance(val, (list, dict)) else val
            writer.writerow(flat)


def write_a9a_outputs(res: Mapping[str, Any], results_dir: Path = RESULTS_DIR) -> None:
    """Persist A9a JSON, CSV, calibration CSV, and figure-data files to disk."""
    figures_dir = results_dir / "figures"
    json_payload = {k: v for k, v in res.items() if k != "all_retrieval_rows"}
    _write_json(results_dir / "A9a_ablation.json", json_payload)

    retrieval_fields = [
        "section", "kb", "env", "variant", "label", "kb_source",
        "use_field", "use_sem", "use_bm25", "use_hier", "adaptive", "top_m",
        "channels_mask", "sweep_param", "sweep_value",
        "w_f", "w_s", "w_b", "w_h", "w_f_eff", "w_s_eff", "w_b_eff", "w_h_eff",
        "n",
        "P@1", "P@1_ci95", "P@1_diff", "P@1_diff_ci95",
        "R@5", "R@5_ci95", "R@5_diff", "R@5_diff_ci95",
        "MRR", "MRR_ci95", "MRR_diff", "MRR_diff_ci95",
        "nDCG@5", "nDCG@5_ci95", "nDCG@5_diff", "nDCG@5_diff_ci95",
        "bootstrap_mode", "n_cluster_a", "n_cluster_b", "draws", "seed", "note",
    ]
    _write_csv(results_dir / "A9a_ablation.csv", res["all_retrieval_rows"], retrieval_fields)

    cal_rows = res["calibration_ablation"]["summary_rows"]
    cal_fields = [
        "kb", "cal_mode", "cal_label", "env", "n", "top1_accuracy",
        "mean_conf", "mean_conf_ci95", "brier", "brier_ci95", "ece10", "ece10_ci95",
        "ece_adaptive", "slope", "intercept",
        "n_auto", "n_analyst", "n_admin",
        "rate_auto", "rate_auto_ci95", "rate_analyst", "rate_analyst_ci95",
        "rate_admin", "rate_admin_ci95",
        "under_escalation_count", "under_escalation_rate", "under_escalation_ci95",
        "over_escalation_count", "over_escalation_rate", "over_escalation_ci95",
        "exact_route_match_count", "exact_route_match_rate",
        "auto_on_wrong_count", "auto_on_wrong_rate_over_all", "auto_on_wrong_ci95",
        "auto_on_wrong_rate_given_wrong",
        "auto_target_n", "auto_target_n_correct", "auto_target_n_correct_auto",
        "auto_target_where_correct_rate", "auto_target_where_correct_ci95",
        "abstained_count", "abstained_rate", "abstained_ci95",
        "permitted_auto_count", "eligible_no_reason_count",
        *(f"reason_{r}" for r in ALL_GATE_REASONS),
    ]
    _write_csv(results_dir / "A9a_calibration_ablation.csv", cal_rows, cal_fields)

    fig_data = res["figure_data"]
    _write_json(figures_dir / "A9a_ablation_figure_data.json", fig_data)
    fig_rows = (
        list(fig_data["component_ablation_pooled"])
        + list(fig_data["factorial_pooled"])
        + list(fig_data["sensitivity_oat_pooled"])
    )
    _write_csv(figures_dir / "A9a_ablation_figure_data.csv", fig_rows, retrieval_fields)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run exploratory A9a DAHR ablation & sensitivity.")
    parser.add_argument("--draws", type=int, default=BOOT_DRAWS_DEFAULT, help="Bootstrap draws (default 4000).")
    parser.add_argument("--seed", type=int, default=BOOT_SEED_DEFAULT, help="Bootstrap RNG seed.")
    parser.add_argument("--results-dir", type=Path, default=RESULTS_DIR, help="Output directory.")
    args = parser.parse_args(argv)

    res = run_a9a_ablation(seed=args.seed, draws=args.draws)
    write_a9a_outputs(res, results_dir=args.results_dir)
    print(
        f"[A9a] Done in {res['metadata']['elapsed_seconds']:.1f}s: "
        f"comp={len(res['component_ablation'])}, "
        f"factorial={len(res['factorial_channels'])}, "
        f"oat={len(res['sensitivity_oat'])}, "
        f"cal={len(res['calibration_ablation']['summary_rows'])}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
