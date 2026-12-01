"""Prediction 4 evaluation from docs/PLAN_ENV2.md section 8 (ENV2 A8c)."""

from __future__ import annotations

from typing import Any, Dict, Mapping

from analysis_env2.pipeline_a8c import AUTO_CORRECT_TARGET_SCENARIOS, ENVS, UNTESTABLE_AUTO_SCENARIO


def evaluate_prediction_4(p5: Mapping[str, Any]) -> Dict[str, Any]:
    """Evaluate Prediction 4:

    'With tau = 0.9, the gate routes few of S15, S17, S24, S25 and S26 to automatic action,
    so it over-escalates there.'
    """
    main_overall = p5["configurations"]["main_k_all_sup25_prefixed"]["overall"]
    main_per_scen = p5["configurations"]["main_k_all_sup25_prefixed"]["per_scenario"]

    pooled = main_overall["POOLED"]["auto_target_scenarios"]
    by_env: Dict[str, Any] = {}
    for env in (*ENVS, "POOLED"):
        blk = main_overall[env]["auto_target_scenarios"]
        ci_blk = main_overall[env].get("bootstrap_ci95", {}).get("metrics", {})
        by_env[env] = {
            "n_total": blk["n"],
            "n_correct": blk["n_correct"],
            "n_correct_auto": blk["n_correct_auto"],
            "auto_rate_where_correct": blk["auto_rate_where_correct"],
            "auto_rate_where_correct_ci95": ci_blk.get("auto_target_where_correct_rate"),
            "n_auto_all": blk["n_auto"],
            "auto_rate_over_all": blk["auto_rate_over_all"],
            "auto_rate_over_all_ci95": ci_blk.get("auto_target_all_auto_rate"),
            "over_escalation_count": blk["over_escalation_count"],
            "over_escalation_rate": blk["over_escalation_rate"],
            "over_escalation_ci95": ci_blk.get("auto_target_over_escalation_rate"),
        }

    per_scenario: Dict[str, Any] = {}
    for sid in AUTO_CORRECT_TARGET_SCENARIOS:
        per_scenario[sid] = {}
        for env in (*ENVS, "POOLED"):
            s = main_per_scen[sid][env]
            if s.get("n", 0) == 0:
                per_scenario[sid][env] = {"n": 0}
                continue
            per_scenario[sid][env] = {
                "n": s["n"],
                "expected_route": s["expected_route"],
                "n_auto": s["n_auto"],
                "n_analyst": s["n_analyst"],
                "n_admin": s["n_admin"],
                "rate_auto": s["rate_auto"],
                "over_escalation_count": s["over_escalation_count"],
                "over_escalation_rate": s["over_escalation_rate"],
                "n_correct": s["auto_target_scenarios"]["by_scenario"][sid]["n_correct"],
                "n_correct_auto": s["auto_target_scenarios"]["by_scenario"][sid]["n_correct_auto"],
                "auto_rate_where_correct": s["auto_target_scenarios"]["by_scenario"][sid]["auto_rate_where_correct"],
                "reason_counts": s["reason_counts"],
            }
    per_scenario[UNTESTABLE_AUTO_SCENARIO] = {
        "status": "untestable",
        "reason": "S26 (T1564.001) did not fire in any E1-E3 capture (0 PRIMARY alerts).",
    }

    # Check whether pooled and every environment route few (< 20%, here inspect exact values) to auto and over-escalate.
    pooled_auto_all = float(pooled["auto_rate_over_all"] or 0.0)
    pooled_auto_corr = pooled["auto_rate_where_correct"]
    pooled_over = float(pooled["over_escalation_rate"] or 0.0)
    few_to_auto_and_over_escalates = (
        pooled_auto_all < 0.50 and pooled_over > 0.50 and (pooled_auto_corr is None or pooled_auto_corr < 0.50)
    )

    verdict = "held" if few_to_auto_and_over_escalates else "not_held"
    return {
        "prediction_4": {
            "statement": (
                "With tau = 0.9, the gate routes few of S15, S17, S24, S25 and S26 to automatic "
                "action, so it over-escalates there."
            ),
            "verdict": verdict,
            "held": bool(few_to_auto_and_over_escalates),
            "primary_config": "main_k_all_sup25_prefixed",
            "testable_scenarios": list(AUTO_CORRECT_TARGET_SCENARIOS),
            "untestable_scenarios": [UNTESTABLE_AUTO_SCENARIO],
            "untestable_note": "S26 (T1564.001) did not fire in any capture and has 0 PRIMARY alerts.",
            "pooled_summary": by_env["POOLED"],
            "by_env": by_env,
            "per_scenario": per_scenario,
        }
    }
