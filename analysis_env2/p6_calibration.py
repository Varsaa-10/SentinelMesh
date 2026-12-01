"""P6 Calibration evaluation and reliability figure across E1-E3 PRIMARY alerts (ENV2 A8c)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from sentinelmesh_x import calib_eval  # noqa: E402
from sentinelmesh_x.calibration import brier, ece  # noqa: E402

from analysis_env2.dataset import LoadedDataset  # noqa: E402
from analysis_env2.p3_rows import build_p3_rows  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    ENVS,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
)
from analysis_env2.stats_utils import (  # noqa: E402
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    _encode_clusters,
)


def reliability_10bins(p: Sequence[float], y: Sequence[float]) -> List[Dict[str, Any]]:
    """Compute all 10 fixed-width calibration bins in [0.0, 1.0]."""
    p_arr = np.asarray(p, dtype=np.float64)
    y_arr = np.asarray(y, dtype=np.float64)
    edges = np.linspace(0.0, 1.0, 11)
    rows: List[Dict[str, Any]] = []
    for i in range(10):
        lo = float(edges[i])
        hi = float(edges[i + 1])
        mask = (p_arr >= lo) & ((p_arr < hi) if i < 9 else (p_arr <= hi))
        cnt = int(mask.sum())
        if cnt > 0:
            mc = float(p_arr[mask].mean())
            acc = float(y_arr[mask].mean())
            gap = float(abs(mc - acc))
        else:
            mc = None
            acc = None
            gap = None
        rows.append(
            {
                "bin": i,
                "bin_low": lo,
                "bin_high": hi,
                "bin_label": f"[{lo:.1f}, {hi:.1f}{']' if i == 9 else ')'}",
                "n": cnt,
                "mean_conf": mc,
                "accuracy": acc,
                "abs_gap": gap,
            }
        )
    return rows


def cluster_bootstrap_calibration(
    p: Sequence[float],
    y: Sequence[float],
    clusters: Sequence[Any],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """One-way cluster bootstrap over original-alert (`capture x scenario`) clusters.

    Exactly preserves the non-linear `ece10` functional across resampled clusters because
    `sum_k (N_k / N) * |mean(p_k) - mean(y_k)| = sum_k |sum(p_k) - sum(y_k)| / N`,
    and each observation's fixed 10-bin assignment is invariant under resampling.
    """
    p_arr = np.asarray(p, dtype=np.float64)
    y_arr = np.asarray(y, dtype=np.float64)
    n = len(p_arr)
    if n == 0 or len(y_arr) != n or len(clusters) != n:
        raise ValueError("Invalid p/y/clusters inputs for cluster_bootstrap_calibration")

    idx_c, n_c = _encode_clusters(clusters)
    rng = np.random.default_rng(seed)

    edges = np.linspace(0.0, 1.0, 11)
    bin_idx = np.empty(n, dtype=np.int64)
    for k in range(10):
        m = (p_arr >= edges[k]) & ((p_arr < edges[k + 1]) if k < 9 else (p_arr <= edges[k + 1]))
        bin_idx[m] = k

    c_n = np.bincount(idx_c, minlength=n_c).astype(np.float64)
    c_y = np.bincount(idx_c, weights=y_arr, minlength=n_c)
    c_p = np.bincount(idx_c, weights=p_arr, minlength=n_c)
    c_brier = np.bincount(idx_c, weights=(p_arr - y_arr) ** 2, minlength=n_c)

    c_bin_p = np.zeros((n_c, 10), dtype=np.float64)
    c_bin_y = np.zeros((n_c, 10), dtype=np.float64)
    for k in range(10):
        mk = (bin_idx == k).astype(np.float64)
        c_bin_p[:, k] = np.bincount(idx_c, weights=p_arr * mk, minlength=n_c)
        c_bin_y[:, k] = np.bincount(idx_c, weights=y_arr * mk, minlength=n_c)

    counts = np.empty((draws, n_c), dtype=np.float64)
    for b_idx in range(draws):
        counts[b_idx] = np.bincount(rng.integers(0, n_c, size=n_c), minlength=n_c)

    n_b = counts @ c_n
    acc_b = (counts @ c_y) / n_b
    mean_conf_b = (counts @ c_p) / n_b
    brier_b = (counts @ c_brier) / n_b
    bp_b = counts @ c_bin_p
    by_b = counts @ c_bin_y
    ece10_b = np.abs(bp_b - by_b).sum(axis=1) / n_b

    def _ci(arr: np.ndarray) -> List[float]:
        lo, hi = np.percentile(arr, [2.5, 97.5])
        return [float(lo), float(hi)]

    try:
        si = calib_eval.slope_intercept(p_arr, y_arr)
    except Exception:
        si = {"slope": None, "intercept": None}

    return {
        "n": int(n),
        "n_clusters": int(n_c),
        "draws": int(draws),
        "seed": int(seed),
        "accuracy": float(y_arr.mean()),
        "accuracy_ci95": _ci(acc_b),
        "mean_conf": float(p_arr.mean()),
        "mean_conf_ci95": _ci(mean_conf_b),
        "brier": brier(p_arr, y_arr),
        "brier_ci95": _ci(brier_b),
        "ece10": ece(p_arr, y_arr, bins=10, adaptive=False),
        "ece10_ci95": _ci(ece10_b),
        "ece_adaptive": ece(p_arr, y_arr, bins=10, adaptive=True),
        "slope": si.get("slope"),
        "intercept": si.get("intercept"),
    }


def _evaluate_p6_kb(
    primary_rows: Sequence[Mapping[str, Any]],
    evaluator: FrozenPipelineEvaluator,
    *,
    kb_name: str,
    role: str,
    kb_hash: str,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    records: List[Dict[str, Any]] = []
    for r in primary_rows:
        ev = evaluator.evaluate_alert(r["alert"])
        records.append(
            {
                "row_id": r["row_id"],
                "env": r["env"],
                "capture": r["capture"],
                "scenario": r["scenario"],
                "cluster_id": f"{r['capture']}|{r['scenario']}",
                "conf": float(ev["confidence"]),
                "correct": int(ev["predicted_technique"] == r["truth"]),
            }
        )

    env_results: Dict[str, Any] = {}
    summary_flat: List[Dict[str, Any]] = []
    bins_flat: List[Dict[str, Any]] = []

    for env in (*ENVS, "POOLED"):
        sub = records if env == "POOLED" else [rec for rec in records if rec["env"] == env]
        p = [rec["conf"] for rec in sub]
        y = [rec["correct"] for rec in sub]
        clusters = [rec["cluster_id"] for rec in sub]

        stats_blk = cluster_bootstrap_calibration(p, y, clusters, seed=seed, draws=draws)
        bins_blk = reliability_10bins(p, y)
        env_results[env] = {
            **stats_blk,
            "kb_name": kb_name,
            "role": role,
            "kb_hash": kb_hash,
            "reliability_bins": bins_blk,
        }
        summary_flat.append(
            {
                "kb_name": kb_name,
                "role": role,
                "kb_hash": kb_hash,
                "env": env,
                "n": stats_blk["n"],
                "n_clusters": stats_blk["n_clusters"],
                "accuracy": stats_blk["accuracy"],
                "accuracy_ci95": stats_blk["accuracy_ci95"],
                "mean_conf": stats_blk["mean_conf"],
                "mean_conf_ci95": stats_blk["mean_conf_ci95"],
                "brier": stats_blk["brier"],
                "brier_ci95": stats_blk["brier_ci95"],
                "ece10": stats_blk["ece10"],
                "ece10_ci95": stats_blk["ece10_ci95"],
                "ece_adaptive": stats_blk["ece_adaptive"],
                "slope": stats_blk["slope"],
                "intercept": stats_blk["intercept"],
            }
        )
        for b in bins_blk:
            bins_flat.append({"kb_name": kb_name, "role": role, "env": env, **b})

    return env_results, summary_flat, bins_flat


def plot_p6_reliability(p6_data: Mapping[str, Any], out_path: Path) -> None:
    """Generate clean two-column reliability diagram + bin-count subplot in results_env2/figures/P6_reliability.png."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(
        2,
        2,
        figsize=(11.5, 7.6),
        gridspec_kw={"height_ratios": [2.6, 1.0], "hspace": 0.28, "wspace": 0.24},
        dpi=200,
    )
    ax_env, ax_kb = axes[0]
    ax_env_cnt, ax_kb_cnt = axes[1]

    colors = {"E1": "#1f77b4", "E2": "#ff7f0e", "E3": "#2ca02c", "POOLED": "#111111"}
    markers = {"E1": "o", "E2": "s", "E3": "^", "POOLED": "D"}

    # Left top: K_ALL across environments + M1 dev/test reference
    k_all_env = p6_data["by_kb"]["K_ALL"]["by_env"]
    for ax in (ax_env, ax_kb):
        ax.plot([0, 1], [0, 1], "--", color="#888888", linewidth=1.2, label="Perfect calibration")
        ax.axvline(0.9, color="#d62728", linestyle=":", linewidth=1.3, label=r"$\tau = 0.90$")
        ax.set_xlim(0.0, 1.0)
        ax.set_ylim(0.0, 1.05)
        ax.set_ylabel("Empirical Top-1 Accuracy", fontsize=10)
        ax.grid(alpha=0.25, linewidth=0.6)

    for env in (*ENVS, "POOLED"):
        bins = [b for b in k_all_env[env]["reliability_bins"] if b["n"] > 0]
        xs = [b["mean_conf"] for b in bins]
        ys = [b["accuracy"] for b in bins]
        brier_v = k_all_env[env]["brier"]
        ece_v = k_all_env[env]["ece10"]
        lw = 2.2 if env == "POOLED" else 1.5
        ax_env.plot(
            xs,
            ys,
            marker=markers[env],
            markersize=5.5 if env == "POOLED" else 4.5,
            linewidth=lw,
            color=colors[env],
            label=f"{env} (Brier={brier_v:.3f}, ECE={ece_v:.3f})",
        )

    m1_ref = p6_data["references"]["m1_test_overall"]["reliability"]
    ax_env.plot(
        [b["conf"] for b in m1_ref],
        [b["acc"] for b in m1_ref],
        "-.",
        marker="x",
        markersize=4.5,
        linewidth=1.3,
        color="#7f7f7f",
        label=f"M1 Test Ref (Brier={p6_data['references']['m1_test_overall']['brier']:.3f}, ECE={p6_data['references']['m1_test_overall']['ece10']:.3f})",
    )
    ax_env.set_title("P6 Reliability: Frozen Calibrator under K_ALL (by Env)", fontsize=11, fontweight="bold")
    ax_env.legend(loc="upper left", fontsize=8, frameon=True, framealpha=0.92)

    # Right top: POOLED K_ALL vs POOLED K_DESIGNATED
    k_des_env = p6_data["by_kb"]["K_DESIGNATED"]["by_env"]
    for kb_label, blk, col, mk in (
        ("POOLED K_ALL (main)", k_all_env["POOLED"], "#111111", "D"),
        ("POOLED K_DESIGNATED (sens.)", k_des_env["POOLED"], "#9467bd", "o"),
    ):
        bins = [b for b in blk["reliability_bins"] if b["n"] > 0]
        ax_kb.plot(
            [b["mean_conf"] for b in bins],
            [b["accuracy"] for b in bins],
            marker=mk,
            markersize=5.5,
            linewidth=2.0,
            color=col,
            label=f"{kb_label}\n(Brier={blk['brier']:.3f}, ECE={blk['ece10']:.3f})",
        )
    ax_kb.set_title("P6 Reliability: POOLED K_ALL vs K_DESIGNATED", fontsize=11, fontweight="bold")
    ax_kb.legend(loc="upper left", fontsize=7.6, frameon=True, framealpha=0.92)

    # Bottom row: Bin counts
    bin_centers = np.arange(10) * 0.1 + 0.05
    w = 0.025
    for idx, env in enumerate(ENVS):
        cnts = [b["n"] for b in k_all_env[env]["reliability_bins"]]
        ax_env_cnt.bar(bin_centers + (idx - 1) * w, cnts, width=w, color=colors[env], alpha=0.85, label=env)
    ax_env_cnt.axvline(0.9, color="#d62728", linestyle=":", linewidth=1.2)
    ax_env_cnt.set_xlim(0.0, 1.0)
    ax_env_cnt.set_xlabel("Predicted Confidence Bin", fontsize=10)
    ax_env_cnt.set_ylabel("Alert Count", fontsize=10)
    ax_env_cnt.grid(alpha=0.25, linewidth=0.6)
    ax_env_cnt.legend(loc="upper left", fontsize=8, ncol=3)

    w2 = 0.036
    cnt_all = [b["n"] for b in k_all_env["POOLED"]["reliability_bins"]]
    cnt_des = [b["n"] for b in k_des_env["POOLED"]["reliability_bins"]]
    ax_kb_cnt.bar(bin_centers - w2 / 2, cnt_all, width=w2, color="#111111", alpha=0.82, label="K_ALL")
    ax_kb_cnt.bar(bin_centers + w2 / 2, cnt_des, width=w2, color="#9467bd", alpha=0.82, label="K_DESIGNATED")
    ax_kb_cnt.axvline(0.9, color="#d62728", linestyle=":", linewidth=1.2)
    ax_kb_cnt.set_xlim(0.0, 1.0)
    ax_kb_cnt.set_xlabel("Predicted Confidence Bin", fontsize=10)
    ax_kb_cnt.set_ylabel("Alert Count (POOLED)", fontsize=10)
    ax_kb_cnt.grid(alpha=0.25, linewidth=0.6)
    ax_kb_cnt.legend(loc="upper left", fontsize=8, ncol=2)

    fig.savefig(out_path, bbox_inches="tight", dpi=200)
    plt.close(fig)


def run_p6_evaluation(
    *,
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Mapping[str, Any]] = None,
    resources: Optional[Mapping[str, Any]] = None,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run P6 calibration evaluation (K_ALL main + K_DESIGNATED sensitivity) over capture x scenario clusters."""
    if resources is None:
        resources = build_pipeline_resources()
    if p3_data is None:
        p3_data = build_p3_rows(dataset=dataset, inject_stock_templates=True)

    primary_rows = p3_data["primary"]
    cal = resources["calibrator"]
    cfg_a = resources["cfg_track_a"]
    sev = resources["severity_by_technique"]
    crit = resources["criticality_by_service_prefixed"]
    sup25 = resources["supported_25"]

    summary_rows_flat: List[Dict[str, Any]] = []
    bins_flat: List[Dict[str, Any]] = []
    by_kb: Dict[str, Any] = {}

    for kb_name, role, ix, kb_hash in (
        (
            "K_ALL",
            "main",
            resources["ix_k_all"],
            resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
        ),
        (
            "K_DESIGNATED",
            "sensitivity",
            resources["ix_k_designated"],
            resources["knowledge_sets"]["summary_k_designated"]["sha256_non_empty_techniques"],
        ),
    ):
        ev = FrozenPipelineEvaluator(
            ix=ix,
            cfg=cfg_a,
            calibrator=cal,
            supported_techniques=sup25,
            severity_by_technique=sev,
            criticality_by_service=crit,
            kb_version=f"{kb_name}:{kb_hash[:12]}",
        )
        env_res, s_flat, b_flat = _evaluate_p6_kb(
            primary_rows,
            ev,
            kb_name=kb_name,
            role=role,
            kb_hash=kb_hash,
            seed=seed,
            draws=draws,
        )
        by_kb[kb_name] = {"role": role, "kb_hash": kb_hash, "by_env": env_res}
        summary_rows_flat.extend(s_flat)
        bins_flat.extend(b_flat)

    cal_b = resources["cal_bundle"]
    test_ref = cal_b["test_reference"]
    dev_ref = cal_b["dev_summary"]
    references = {
        "m1_dev_refit_verified": {
            "n_original_alerts": dev_ref["n_dev_original_alerts"],
            "n_observations": dev_ref["n_dev_observations"],
            "accuracy": dev_ref["accuracy"],
            "brier": dev_ref["brier"],
            "ece10": dev_ref["ece10"],
            "slope": dev_ref["slope_intercept"]["slope"],
            "intercept": dev_ref["slope_intercept"]["intercept"],
        },
        "m1_test_overall": {
            "source": test_ref["source_file"],
            "n_original_alerts": test_ref["n_test_original_alerts"],
            "n_observations": test_ref["n_test_observations"],
            "accuracy": test_ref["overall_accuracy"],
            "brier": test_ref["overall_brier"],
            "brier_ci95": test_ref["overall_brier_ci95"],
            "ece10": test_ref["overall_ece10"],
            "ece10_ci95": test_ref["overall_ece10_ci95"],
            "slope": test_ref["overall_slope_intercept"]["slope"],
            "intercept": test_ref["overall_slope_intercept"]["intercept"],
            "reliability": test_ref["overall_reliability"],
        },
        "m1_test_raw_query_form": {
            "source": test_ref["source_file"],
            "accuracy": test_ref["raw_form_accuracy"],
            "brier": test_ref["raw_form_brier"],
            "brier_ci95": test_ref["raw_form_brier_ci95"],
            "ece10": test_ref["raw_form_ece10"],
            "ece10_ci95": test_ref["raw_form_ece10_ci95"],
            "slope": test_ref["raw_form_slope_intercept"]["slope"],
            "intercept": test_ref["raw_form_slope_intercept"]["intercept"],
        },
        "calibrator_reproduction_check": cal_b["reproduction_check"],
    }

    return {
        "metadata": {
            "analysis": "P6_calibration",
            "row_set": "PRIMARY (attribution == 'attack' and designated_rule == True)",
            "query_form": "raw",
            "bootstrap": {"unit": "capture x scenario", "draws": draws, "seed": seed},
            "calibrator_targets_used": cal_b["targets_used"],
            "calibrator_coef_rounded3": cal_b["coef_rounded3"],
        },
        "by_kb": by_kb,
        "references": references,
        "summary_rows_flat": summary_rows_flat,
        "reliability_bins_flat": bins_flat,
    }
