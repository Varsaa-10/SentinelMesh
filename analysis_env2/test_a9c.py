"""Unit tests for Task A9c: LOEO fold disjointness, effect-size formulas,
RRF / P@K / nDCG / gate classification metrics, and phase-1 severity/criticality reproduction."""

from __future__ import annotations

import math
import sys
from pathlib import Path

import numpy as np
import pytest
from scipy import stats

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from analysis_env2.a9c_helpers import (  # noqa: E402
    binary_classification_metrics,
    cohens_h,
    compute_paired_effect_sizes,
    derive_all_scenario_values,
    discordant_odds_ratio_exact,
    make_loeo_splits,
    pak_and_ndcg_matrix,
    rrf_fuse,
    verify_loeo_split_integrity,
)
from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.p3_rows import ENVS, build_p3_rows  # noqa: E402


def test_loeo_fold_splits_disjoint_on_primary_rows() -> None:
    ds = load_dataset(repo_root=REPO_ROOT, verify_checksums=False)
    p3 = build_p3_rows(ds, inject_stock_templates=True)
    primary = p3["primary"]

    folds = make_loeo_splits(primary)
    audit = verify_loeo_split_integrity(folds, total_expected=len(primary))
    assert audit["verified"] is True
    assert audit["n_folds"] == 3
    assert audit["held_out_union_rows"] == len(primary) == 834
    assert [f["held_out_env"] for f in folds] == list(ENVS)

    for f in folds:
        tr_envs = {r["env"] for r in f["train_rows"]}
        te_envs = {r["env"] for r in f["test_rows"]}
        tr_caps = {r["capture"] for r in f["train_rows"]}
        te_caps = {r["capture"] for r in f["test_rows"]}
        tr_ids = {r["row_id"] for r in f["train_rows"]}
        te_ids = {r["row_id"] for r in f["test_rows"]}
        assert not (tr_envs & te_envs)
        assert not (tr_caps & te_caps)
        assert not (tr_ids & te_ids)
        assert f["held_out_env"] not in tr_envs
        assert te_envs == {f["held_out_env"]}
        # All 23 active techniques appear in both train and test folds
        assert len({r["truth"] for r in f["train_rows"]}) == 23
        assert len({r["truth"] for r in f["test_rows"]}) == 23

    # Verify split audit catches an injected single-row leak
    leaky_folds = [
        {**folds[0], "train_rows": [*folds[0]["train_rows"], folds[0]["test_rows"][0]]},
        folds[1],
        folds[2],
    ]
    with pytest.raises(AssertionError):
        verify_loeo_split_integrity(leaky_folds, total_expected=len(primary))


def test_effect_size_formulas_exact_values_and_symmetry() -> None:
    # Cohen's h known values & antisymmetry
    assert cohens_h(0.5, 0.5) == 0.0
    assert cohens_h(1.0, 0.0) == pytest.approx(math.pi, abs=1e-12)
    assert cohens_h(0.0, 1.0) == pytest.approx(-math.pi, abs=1e-12)
    h1 = cohens_h(0.8, 0.2)
    h2 = cohens_h(0.2, 0.8)
    expected_h = 2.0 * math.asin(math.sqrt(0.8)) - 2.0 * math.asin(math.sqrt(0.2))
    assert h1 == pytest.approx(expected_h, abs=1e-12)
    assert h1 == pytest.approx(-h2, abs=1e-12)

    # Discordant OR exact Clopper-Pearson binomial CI vs scipy binomtest
    or_pos = discordant_odds_ratio_exact(20, 5)
    assert or_pos["odds_ratio"] == pytest.approx(4.0, abs=1e-12)
    assert or_pos["odds_ratio_is_infinite"] is False
    bt_ci = stats.binomtest(20, 25).proportion_ci(confidence_level=0.95, method="exact")
    assert or_pos["odds_ratio_ci95_low"] == pytest.approx(bt_ci.low / (1.0 - bt_ci.low), abs=1e-12)
    assert or_pos["odds_ratio_ci95_high"] == pytest.approx(bt_ci.high / (1.0 - bt_ci.high), abs=1e-12)
    assert or_pos["odds_ratio_ci95_low"] < or_pos["odds_ratio"] < or_pos["odds_ratio_ci95_high"]

    # Symmetry under swap (5, 20)
    or_swapped = discordant_odds_ratio_exact(5, 20)
    assert or_swapped["odds_ratio"] == pytest.approx(0.25, abs=1e-12)
    assert or_swapped["odds_ratio_ci95_low"] == pytest.approx(1.0 / or_pos["odds_ratio_ci95_high"], abs=1e-12)
    assert or_swapped["odds_ratio_ci95_high"] == pytest.approx(1.0 / or_pos["odds_ratio_ci95_low"], abs=1e-12)

    # Edge: (0, 0) undefined
    or_zero = discordant_odds_ratio_exact(0, 0)
    assert or_zero["odds_ratio"] is None
    assert or_zero["odds_ratio_ci95_low"] is None
    assert or_zero["odds_ratio_ci95_high"] is None
    assert or_zero["odds_ratio_is_infinite"] is False

    # Edge: (12, 0) infinite OR, exact analytical lower bound from p_lo = 0.025^(1/12)
    or_inf = discordant_odds_ratio_exact(12, 0)
    p_lo_exact = 0.025 ** (1.0 / 12.0)
    assert or_inf["odds_ratio"] is None
    assert or_inf["odds_ratio_is_infinite"] is True
    assert or_inf["odds_ratio_ci95_low"] == pytest.approx(p_lo_exact / (1.0 - p_lo_exact), abs=1e-12)
    assert or_inf["odds_ratio_ci95_high"] is None
    assert or_inf["odds_ratio_ci95_display"].endswith(", inf]")

    # Edge: (0, 12) zero OR, exact finite upper bound
    or_zero_pt = discordant_odds_ratio_exact(0, 12)
    assert or_zero_pt["odds_ratio"] == 0.0
    assert or_zero_pt["odds_ratio_ci95_low"] == 0.0
    p_hi_exact = 1.0 - (0.025 ** (1.0 / 12.0))
    assert or_zero_pt["odds_ratio_ci95_high"] == pytest.approx(p_hi_exact / (1.0 - p_hi_exact), abs=1e-12)

    # Cluster bootstrap effect size determinism & permutation invariance
    a = np.array([1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0])
    b = np.array([0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0])
    ca = ["E1", "E1", "E1", "E1", "E2", "E2", "E2", "E2", "E3", "E3", "E3", "E3"]
    cb = ["S1", "S1", "S2", "S2", "S1", "S1", "S2", "S2", "S1", "S1", "S2", "S2"]
    e1 = compute_paired_effect_sizes(a, b, ca, cb, seed=20261201, draws=400)
    perm = np.array([7, 0, 11, 2, 9, 4, 1, 6, 3, 10, 5, 8])
    e2 = compute_paired_effect_sizes(a[perm], b[perm], [ca[i] for i in perm], [cb[i] for i in perm], seed=20261201, draws=400)
    assert e1["diff"] == pytest.approx(e2["diff"], abs=1e-12)
    assert e1["diff_ci95_cluster"] == pytest.approx(e2["diff_ci95_cluster"], abs=1e-12)
    assert e1["cohens_h"] == pytest.approx(e2["cohens_h"], abs=1e-12)
    assert e1["odds_ratio"] == pytest.approx(e2["odds_ratio"], abs=1e-12)


def test_rrf_pak_ndcg_and_binary_classification() -> None:
    # RRF: rank1=(1,2,3,4), rank2=(2,1,4,3) -> items 0,1 tie at 1/61 + 1/62 > items 2,3 at 1/63 + 1/64
    fused = rrf_fuse([0.9, 0.7, 0.3, 0.1], [0.4, 0.8, 0.1, 0.2], k=60)
    assert fused[0] == pytest.approx(1.0 / 61.0 + 1.0 / 62.0, abs=1e-12)
    assert fused[1] == pytest.approx(1.0 / 61.0 + 1.0 / 62.0, abs=1e-12)
    assert fused[0] > fused[2] == fused[3]

    # P@1..P@10, nDCG@5, nDCG@10 on known ranks
    mat = pak_and_ndcg_matrix([1, 2, 5, 10, 11], k_max=10)
    assert mat.shape == (5, 12)
    means = mat.mean(axis=0)
    assert means[0] == pytest.approx(1.0 / 5.0)   # P@1
    assert means[1] == pytest.approx(2.0 / 5.0)   # P@2
    assert means[4] == pytest.approx(3.0 / 5.0)   # P@5
    assert means[9] == pytest.approx(4.0 / 5.0)   # P@10
    expected_ndcg5 = (1.0 + 1.0 / math.log2(3.0) + 1.0 / math.log2(6.0)) / 5.0
    expected_ndcg10 = (1.0 + 1.0 / math.log2(3.0) + 1.0 / math.log2(6.0) + 1.0 / math.log2(11.0)) / 5.0
    assert means[10] == pytest.approx(expected_ndcg5, abs=1e-12)
    assert means[11] == pytest.approx(expected_ndcg10, abs=1e-12)

    # Binary metrics + zero-predicted-positive edge case
    bm = binary_classification_metrics([1, 1, 1, 1, 1, 0, 0, 0, 0, 0], [1, 1, 1, 0, 0, 1, 0, 0, 0, 0])
    assert (bm["tp"], bm["fp"], bm["fn"], bm["tn"]) == (3, 1, 2, 4)
    assert bm["precision"] == pytest.approx(0.75)
    assert bm["recall"] == pytest.approx(0.6)
    assert bm["f1"] == pytest.approx(2.0 * 0.75 * 0.6 / 1.35)

    bm0 = binary_classification_metrics([1, 1, 0, 0], [0, 0, 0, 0])
    assert bm0["precision"] is None
    assert bm0["recall"] == 0.0
    assert bm0["f1"] == 0.0


def test_independent_sev_crit_reproduces_phase1_spearman() -> None:
    drv = derive_all_scenario_values(REPO_ROOT)
    assert len(drv["scenario_rows"]) == 29
    assert len(drv["severity_by_technique_derived"]) == 25
    assert drv["correlations"]["phase1_s1_s9_vs_gt"]["severity"]["rho"] == pytest.approx(0.4, abs=1e-12)
    assert drv["correlations"]["phase1_s1_s9_vs_gt"]["criticality"]["rho"] == pytest.approx(
        0.5260722588802249, abs=1e-12
    )
