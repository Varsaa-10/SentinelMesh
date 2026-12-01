"""Unit tests for A8b-3 P3 descriptive error analysis invariants."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis_env2.p3_error_analysis import RANK_BUCKETS, T1610_NAMED_RULES, run_p3_error_analysis  # noqa: E402


def test_p3_error_analysis_invariants_and_constraints() -> None:
    res = run_p3_error_analysis(repo_root=REPO_ROOT)

    for key, exp_acc_pooled in (
        ("dahr_k_all", 407),
        ("dahr_k_designated", 760),
        ("bm25_k_all", 486),
    ):
        block = res[key]
        pooled = block["POOLED"]
        assert pooled["n_rows"] == 834
        assert pooled["n_correct"] == exp_acc_pooled
        assert pooled["n_correct"] + pooled["n_errors"] == pooled["n_rows"]

        for env in ("E1", "E2", "E3", "POOLED"):
            sc = block[env]
            rd = sc["truth_rank_distribution"]
            assert sum(rd[b]["count"] for b in RANK_BUCKETS) == sc["n_rows"]
            assert rd["1"]["count"] == sc["n_correct"]

            sh = sc["wrong_t1610_t1611_share"]
            assert sh["wrong_T1610_count"] + sh["wrong_T1611_count"] == sh["wrong_T1610_or_T1611_count"]
            assert sh["wrong_T1610_or_T1611_count"] <= sc["n_errors"]

        # Errors across E1 + E2 + E3 equal POOLED
        assert sum(block[e]["n_errors"] for e in ("E1", "E2", "E3")) == pooled["n_errors"]

    # Check K_ALL top wrong rank-1 T1610 + T1611 share matches 336/834
    dahr_pooled = res["dahr_k_all"]["POOLED"]
    assert dahr_pooled["wrong_t1610_t1611_share"]["wrong_T1610_or_T1611_count"] == 336

    # Check T1610 constraint inspection includes all 4 named rules and S5/S12/S18
    t1610 = res["t1610_constraint_inspection"]
    assert set(t1610.keys()) == {"S5", "S12", "S18"}
    for sid in ("S5", "S12", "S18"):
        sc = t1610[sid]
        rule_names = {r["rule_name"] for r in sc["rules"]}
        assert set(T1610_NAMED_RULES).issubset(rule_names)
        assert sc["winning_T1610_rule_name"] == "Launch Privileged Container"
        assert sc["per_technique_T1610_field_score"] == pytest.approx(sc["winning_T1610_rule_score"])
        for rt in sc["rules"]:
            assert rt["contradicted_count"] >= 0
            assert rt["matched_count"] >= 0
            assert rt["unknown_count"] >= 0
            assert rt["matched_count"] + rt["unknown_count"] + rt["contradicted_count"] > 0
