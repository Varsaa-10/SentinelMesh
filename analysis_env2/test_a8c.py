"""Unit tests for Task A8c: calibrator reproduction, Section 3 expected routes,
E2/E3 criticality prefix mapping, bootstrap identities, and SafePipeline equivalence."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.calibration import brier, ece  # noqa: E402
from sentinelmesh_x.safety import impact_route  # noqa: E402

from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.p5_gate import cluster_bootstrap_ratios  # noqa: E402
from analysis_env2.p6_calibration import cluster_bootstrap_calibration, reliability_10bins  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    ORIG_8_PRE_ENV2,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
    build_service_criticality_map,
    expected_route_from_section3,
    make_safe_pipeline,
    refit_and_verify_frozen_calibrator,
    scenario_expected_routes,
)


def test_calibrator_reproduction_exact() -> None:
    bundle = refit_and_verify_frozen_calibrator()
    chk = bundle["reproduction_check"]
    assert bundle["targets_used"] == list(ORIG_8_PRE_ENV2)
    assert chk["verified"] is True
    assert chk["coef_exact_match"] is True
    assert chk["test_overall_acc_diff"] <= 1e-12
    assert chk["test_overall_brier_diff"] <= 1e-12
    assert chk["test_overall_ece10_diff"] <= 1e-12
    assert chk["test_raw_brier_diff"] <= 1e-12
    assert chk["test_raw_ece10_diff"] <= 1e-12
    assert chk["slope_diff"] <= 1e-12
    assert chk["intercept_diff"] <= 1e-12
    assert chk["reliability_bins_count_equal"] is True
    assert chk["reliability_n_exact"] is True
    assert chk["reliability_max_conf_diff"] <= 1e-12
    assert chk["reliability_max_acc_diff"] <= 1e-12


def test_expected_route_section3_all_scenarios() -> None:
    # Exact threshold boundaries and parity with frozen safety.impact_route
    for sev in range(1, 6):
        for crit in range(1, 6):
            assert expected_route_from_section3(sev, crit) == impact_route(sev, crit)

    assert expected_route_from_section3(2, 3) == "auto"    # 0.24 < 0.40
    assert expected_route_from_section3(3, 3) == "auto"    # 0.36 < 0.40
    assert expected_route_from_section3(2, 5) == "analyst" # 0.40 -> analyst
    assert expected_route_from_section3(3, 4) == "analyst" # 0.48 -> analyst
    assert expected_route_from_section3(3, 5) == "admin"   # 0.60 -> admin
    assert expected_route_from_section3(5, 3) == "admin"   # 0.60 -> admin

    gt = json.loads((REPO_ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    routes = scenario_expected_routes(gt)
    assert len(routes) == 29
    auto_scenarios = [sid for sid, info in routes.items() if info["expected_route"] == "auto"]
    analyst_scenarios = [sid for sid, info in routes.items() if info["expected_route"] == "analyst"]
    assert auto_scenarios == ["S15", "S17", "S24", "S25", "S26"]
    assert analyst_scenarios == ["S2", "S6", "S7", "S11"]


def test_criticality_map_prefixes_from_env() -> None:
    gt = json.loads((REPO_ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    bare = build_service_criticality_map(gt, include_env_prefixes=False)
    pref = build_service_criticality_map(gt, include_env_prefixes=True)

    assert bare == {"webapp": 4, "authservice": 5, "database": 5, "logcollector": 3, "dashboard": 3, "debug": 3}
    for prefix in ("smx", "sme3"):
        for svc, val in bare.items():
            assert pref[f"{prefix}-{svc}"] == val
    assert "host" not in pref


def test_cluster_bootstrap_calibration_exact_and_deterministic() -> None:
    rng = np.random.default_rng(7)
    p = np.clip(rng.uniform(0.05, 0.98, size=60), 0.0, 1.0)
    y = (rng.uniform(0.0, 1.0, size=60) < p).astype(float)
    clusters = [f"cap{i // 6}|S{(i % 5) + 1}" for i in range(60)]

    fast = cluster_bootstrap_calibration(p, y, clusters, seed=123, draws=200)
    fast2 = cluster_bootstrap_calibration(p, y, clusters, seed=123, draws=200)
    assert fast == fast2

    # Verify against explicit cluster resampling loop calling sentinelmesh_x.calibration.{brier, ece}.
    uniq = sorted(set(clusters), key=str)
    by_c = {c: [i for i, lab in enumerate(clusters) if lab == c] for c in uniq}
    rng_check = np.random.default_rng(123)
    brier_vals, ece_vals = [], []
    for _ in range(200):
        drawn = rng_check.integers(0, len(uniq), size=len(uniq))
        idxs = [i for c_i in drawn for i in by_c[uniq[int(c_i)]]]
        brier_vals.append(brier(p[idxs], y[idxs]))
        ece_vals.append(ece(p[idxs], y[idxs], bins=10, adaptive=False))
    lo_b, hi_b = np.percentile(brier_vals, [2.5, 97.5])
    lo_e, hi_e = np.percentile(ece_vals, [2.5, 97.5])
    assert fast["brier_ci95"] == pytest.approx([float(lo_b), float(hi_b)], abs=1e-12)
    assert fast["ece10_ci95"] == pytest.approx([float(lo_e), float(hi_e)], abs=1e-12)

    bins = reliability_10bins(p, y)
    assert len(bins) == 10 and sum(b["n"] for b in bins) == 60


def test_cluster_bootstrap_ratios_determinism_and_permutation_invariance() -> None:
    num = np.array([[1, 0], [0, 0], [1, 1], [0, 0], [1, 1], [1, 0]], dtype=float)
    den = np.array([[1, 0], [1, 1], [1, 1], [1, 0], [1, 1], [1, 1]], dtype=float)
    clusters = ["S1", "S1", "S2", "S2", "S3", "S3"]
    a = cluster_bootstrap_ratios(num, den, clusters, seed=99, draws=300)
    perm = [3, 0, 5, 2, 1, 4]
    b = cluster_bootstrap_ratios(num[perm], den[perm], [clusters[i] for i in perm], seed=99, draws=300)
    assert a["point"] == pytest.approx(b["point"], abs=1e-12)
    assert np.allclose(a["ci95"], b["ci95"], atol=1e-12)


def test_cached_evaluator_matches_safe_pipeline_process() -> None:
    res = build_pipeline_resources()
    ev = FrozenPipelineEvaluator(
        ix=res["ix_k_all"],
        cfg=res["cfg_track_a"],
        calibrator=res["calibrator"],
        supported_techniques=res["supported_25"],
        severity_by_technique=res["severity_by_technique"],
        criticality_by_service=res["criticality_by_service_prefixed"],
    )
    sp = make_safe_pipeline(
        ix=res["ix_k_all"],
        cfg=res["cfg_track_a"],
        calibrator=res["calibrator"],
        supported_techniques=res["supported_25"],
        severity_by_technique=res["severity_by_technique"],
        criticality_by_service=res["criticality_by_service_prefixed"],
        kb_version="K_ALL",
    )
    ds = load_dataset(verify_checksums=False)
    samples = []
    for run in ds.runs:
        if run.alerts:
            samples.append(run.alerts[0])
            samples.append(run.alerts[-1])

    for i, alert in enumerate(samples):
        got = ev.evaluate_alert(alert)
        ref = sp.process(copy.deepcopy(alert), f"test-{i}")
        assert got["predicted_technique"] == ref["predicted_technique"]
        assert got["confidence"] == pytest.approx(ref["confidence"], abs=1e-12)
        assert got["routing_decision"] == ref["routing_decision"]
        assert got["abstained"] == ref["abstained"]
        assert got["decision_reason"] == ref["decision_reason"]
