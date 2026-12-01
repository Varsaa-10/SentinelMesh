"""Evaluation of PLAN_ENV2 Section 8 Predictions 1 and 2 (A8b-2)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from analysis_env2.p3_metrics import ENVS, PRIMARY_TRACK_A_FORM


def evaluate_predictions_1_and_2(
    p3_results: Mapping[str, Any],
    p4_results: Mapping[str, Any],
) -> Dict[str, Any]:
    """Evaluate Section 8 Predictions 1 and 2 using P3 and P4 outputs."""
    summary_rows = p3_results["summary_rows"]
    per_scen_rows = p3_results["per_scenario_rows"]
    meta = p3_results["metadata"]

    # ------------------------------------------------------------------
    # Prediction 1: Track B top-1 stays below 5% in every environment.
    # Decide primarily on DAHR; report every evaluated method as context.
    # ------------------------------------------------------------------
    track_b_primary = [
        r
        for r in summary_rows
        if r["row_set"] == "PRIMARY" and r["filter"] == "all_rows" and r["track"] == "B"
    ]
    by_method_env_b: Dict[str, Dict[str, Mapping[str, Any]]] = {}
    for row in track_b_primary:
        by_method_env_b.setdefault(row["method"], {})[row["env"]] = row

    dahr_b = by_method_env_b["dahr"]
    dahr_b_envs = {
        env: {
            "P@1": float(dahr_b[env]["P@1"]),
            "P@1_ci95": dahr_b[env]["P@1_ci95"],
            "n": int(dahr_b[env]["n"]),
            "below_5pct": bool(float(dahr_b[env]["P@1"]) < 0.05),
        }
        for env in ENVS
    }
    dahr_b_all_envs_below_5pct = all(v["below_5pct"] for v in dahr_b_envs.values())

    all_methods_b_table: Dict[str, Any] = {}
    for m_name, env_map in by_method_env_b.items():
        env_p1s = {e: float(env_map[e]["P@1"]) for e in (*ENVS, "POOLED") if e in env_map}
        all_methods_b_table[m_name] = {
            **env_p1s,
            "max_env_p1": max(env_p1s[e] for e in ENVS if e in env_p1s),
            "all_envs_below_5pct": all(env_p1s[e] < 0.05 for e in ENVS if e in env_p1s),
        }

    p1_verdict = "held" if dahr_b_all_envs_below_5pct else "refuted"

    # ------------------------------------------------------------------
    # Prediction 2: Detector-aware retrieval (DAHR, Track A raw, K_ALL)
    # stays above 90% top-1 for scenarios whose rule parses, and is lower
    # for rules without generated knowledge.
    # ------------------------------------------------------------------
    track_a_main_dahr = {
        r["env"]: r
        for r in summary_rows
        if r["row_set"] == "PRIMARY"
        and r["filter"] == "all_rows"
        and r["track"] == "A"
        and r["kb"] == "K_ALL"
        and r["form"] == PRIMARY_TRACK_A_FORM
        and r["method"] == "dahr"
    }
    dahr_a_envs = {
        env: {
            "P@1": float(track_a_main_dahr[env]["P@1"]),
            "P@1_ci95": track_a_main_dahr[env]["P@1_ci95"],
            "n": int(track_a_main_dahr[env]["n"]),
            "above_90pct": bool(float(track_a_main_dahr[env]["P@1"]) > 0.90),
        }
        for env in (*ENVS, "POOLED")
    }
    parsed_clause_held = all(dahr_a_envs[e]["above_90pct"] for e in ENVS)

    dahr_a_per_scen = [
        r
        for r in per_scen_rows
        if r["row_set"] == "PRIMARY"
        and r["track"] == "A"
        and r["kb"] == "K_ALL"
        and r["form"] == PRIMARY_TRACK_A_FORM
        and r["method"] == "dahr"
    ]
    scen_below_90 = [
        {
            "scenario": r["scenario"],
            "pooled_p1": r["pooled_p1"],
            "pooled_n": r["pooled_n"],
        }
        for r in dahr_a_per_scen
        if r["pooled_p1"] is not None and r["pooled_p1"] <= 0.90
    ]

    p4_dahr = {r["scope"]: r for r in p4_results["summary_rows"] if r["method"] == "dahr"}
    p4_pooled = p4_dahr["POOLED"]

    p2_verdict = (
        "first_clause_held_second_untestable_directly"
        if parsed_clause_held
        else "first_clause_not_met_in_all_envs_second_untestable_directly"
    )

    return {
        "prediction_1": {
            "statement": "Track B top-1 stays below 5% in every environment.",
            "primary_decision_method": "dahr",
            "verdict": p1_verdict,
            "held_on_dahr": dahr_b_all_envs_below_5pct,
            "dahr_by_env": dahr_b_envs,
            "dahr_pooled": {
                "P@1": float(dahr_b["POOLED"]["P@1"]),
                "P@1_ci95": dahr_b["POOLED"]["P@1_ci95"],
                "n": int(dahr_b["POOLED"]["n"]),
            },
            "all_methods_summary": all_methods_b_table,
            "minilm_status": meta["minilm_status"],
        },
        "prediction_2": {
            "statement": (
                "Detector-aware retrieval (DAHR, Track A primary form raw, K_ALL) stays above 90% "
                "top-1 for scenarios whose rule parses, and is lower for rules without generated knowledge."
            ),
            "verdict": p2_verdict,
            "first_clause_above_90pct_all_envs": parsed_clause_held,
            "dahr_track_a_raw_k_all": dahr_a_envs,
            "scenarios_with_pooled_p1_le_90pct": scen_below_90,
            "unknown_leaves_count": 0,
            "second_clause_testable_directly": False,
            "second_clause_note": (
                "Every deployed lab and stock Falco rule parsed with 0 unknown leaves, and all "
                "25 study techniques (all 23 active PRIMARY techniques) have generated knowledge in K_ALL. "
                "The second half ('lower for rules without generated knowledge') therefore cannot be tested "
                "directly via unparsed rules; P4 LOTO (withholding each technique's generated knowledge) is "
                "the closest direct test."
            ),
            "closest_test_p4_loto_dahr": {
                "pooled_P@1": float(p4_pooled["P@1"]),
                "pooled_P@1_ci95": p4_pooled["P@1_ci95"],
                "pooled_n": int(p4_pooled["n"]),
                "delta_vs_k_all_raw": float(p4_pooled["P@1"]) - dahr_a_envs["POOLED"]["P@1"],
            },
        },
    }
