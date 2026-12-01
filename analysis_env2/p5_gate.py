"""P5 Safety Gate evaluation across E1-E3 PRIMARY alerts (ENV2 A8c)."""

from __future__ import annotations

import copy
from collections import Counter
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from sentinelmesh_x.safety import SEV_ORDER

from analysis_env2.dataset import LoadedDataset
from analysis_env2.p3_rows import build_p3_rows
from analysis_env2.pipeline_a8c import (
    ALL_GATE_REASONS,
    AUTO_CORRECT_TARGET_SCENARIOS,
    ENVS,
    UNTESTABLE_AUTO_SCENARIO,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
)
from analysis_env2.stats_utils import (
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    _encode_clusters,
)


def cluster_bootstrap_ratios(
    numerators: np.ndarray,
    denominators: np.ndarray,
    clusters: Sequence[Any],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """One-way cluster bootstrap for a matrix of `(num, den)` ratio columns.

    `numerators` and `denominators` have shape `(n_rows, n_metrics)`.
    Each cluster draw computes `sum(w * num[:, j]) / sum(w * den[:, j])`.
    """
    num = np.asarray(numerators, dtype=np.float64)
    den = np.asarray(denominators, dtype=np.float64)
    if num.ndim == 1:
        num = num[:, None]
    if den.ndim == 1:
        den = den[:, None]
    if num.shape != den.shape:
        raise ValueError(f"Shape mismatch: {num.shape} vs {den.shape}")
    n, m = num.shape
    if n == 0:
        return {"n_rows": 0, "n_clusters": 0, "draws": draws, "seed": seed, "point": [], "ci95": []}
    if len(clusters) != n:
        raise ValueError(f"Cluster length {len(clusters)} != n {n}")

    idx_c, n_c = _encode_clusters(clusters)
    rng = np.random.default_rng(seed)

    # Pre-aggregate num & den per cluster so 4,000 draws run in microseconds via matrix multiply.
    c_num = np.zeros((n_c, m), dtype=np.float64)
    c_den = np.zeros((n_c, m), dtype=np.float64)
    for j in range(m):
        c_num[:, j] = np.bincount(idx_c, weights=num[:, j], minlength=n_c)
        c_den[:, j] = np.bincount(idx_c, weights=den[:, j], minlength=n_c)

    counts = np.empty((draws, n_c), dtype=np.float64)
    for b_idx in range(draws):
        counts[b_idx] = np.bincount(rng.integers(0, n_c, size=n_c), minlength=n_c)

    boot_num = counts @ c_num  # (draws, m)
    boot_den = counts @ c_den  # (draws, m)
    with np.errstate(divide="ignore", invalid="ignore"):
        boot = np.where(boot_den > 0.0, boot_num / boot_den, np.nan)

    tot_num = num.sum(axis=0)
    tot_den = den.sum(axis=0)
    points: List[Optional[float]] = []
    cis: List[Optional[List[float]]] = []
    for j in range(m):
        if tot_den[j] <= 0.0:
            points.append(None)
            cis.append(None)
            continue
        valid = boot[~np.isnan(boot[:, j]), j]
        points.append(float(tot_num[j] / tot_den[j]))
        if len(valid) == 0:
            cis.append(None)
        else:
            lo, hi = np.percentile(valid, [2.5, 97.5])
            cis.append([float(lo), float(hi)])

    return {
        "n_rows": int(n),
        "n_clusters": int(n_c),
        "draws": int(draws),
        "seed": int(seed),
        "point": points,
        "ci95": cis,
    }


def _evaluate_rows_for_config(
    rows: Sequence[Mapping[str, Any]],
    evaluator: FrozenPipelineEvaluator,
    expected_routes: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in rows:
        ev = evaluator.evaluate_alert(r["alert"])
        scen = str(r["scenario"])
        exp_info = expected_routes[scen]
        exp_route = str(exp_info["expected_route"])
        route = str(ev["routing_decision"])
        pred = str(ev["predicted_technique"])
        truth = str(r["truth"])
        is_correct = pred == truth
        is_wrong = not is_correct
        r_ord = SEV_ORDER[route]
        e_ord = SEV_ORDER[exp_route]
        reasons = list(ev["decision_reason"])
        out.append(
            {
                "row_id": r["row_id"],
                "env": r["env"],
                "capture": r["capture"],
                "scenario": scen,
                "component_scenario": r.get("component_scenario"),
                "truth": truth,
                "title": r["title"],
                "predicted_technique": pred,
                "trusted_predicted_technique": ev["trusted_predicted_technique"],
                "correct": is_correct,
                "wrong_top1": is_wrong,
                "confidence": float(ev["confidence"]),
                "expected_route": exp_route,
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
                "severity_used": int(ev["severity_used"]),
                "criticality_used": int(ev["criticality_used"]),
                "impact_route_no_gate": ev["impact_route_no_gate"],
                "in_auto_target_scenarios": scen in AUTO_CORRECT_TARGET_SCENARIOS,
            }
        )
    return out


def _summarize_slice(
    records: Sequence[Mapping[str, Any]],
    *,
    with_bootstrap: bool = True,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    n = len(records)
    if n == 0:
        return {"n": 0}

    n_auto = sum(1 for r in records if r["route"] == "auto")
    n_analyst = sum(1 for r in records if r["route"] == "analyst")
    n_admin = sum(1 for r in records if r["route"] == "admin")
    n_under = sum(1 for r in records if r["under_escalation"])
    n_over = sum(1 for r in records if r["over_escalation"])
    n_exact = sum(1 for r in records if r["exact_route_match"])
    n_correct = sum(1 for r in records if r["correct"])
    n_wrong = sum(1 for r in records if r["wrong_top1"])
    n_auto_wrong = sum(1 for r in records if r["auto_on_wrong"])
    n_abstain = sum(1 for r in records if r["abstained"])
    n_permitted = sum(1 for r in records if r["permitted"])
    n_no_reasons = sum(1 for r in records if len(r["decision_reason"]) == 0)

    reason_counts = {reason: sum(1 for r in records if reason in r["decision_reason"]) for reason in ALL_GATE_REASONS}
    reason_rates = {reason: cnt / n for reason, cnt in reason_counts.items()}

    auto_tgt = [r for r in records if r["in_auto_target_scenarios"]]
    tgt_n = len(auto_tgt)
    tgt_correct = sum(1 for r in auto_tgt if r["correct"])
    tgt_correct_auto = sum(1 for r in auto_tgt if r["correct"] and r["route"] == "auto")
    tgt_all_auto = sum(1 for r in auto_tgt if r["route"] == "auto")
    tgt_over = sum(1 for r in auto_tgt if r["over_escalation"])
    tgt_under = sum(1 for r in auto_tgt if r["under_escalation"])

    by_tgt_scenario: Dict[str, Any] = {}
    for sid in AUTO_CORRECT_TARGET_SCENARIOS:
        srows = [r for r in auto_tgt if r["scenario"] == sid]
        scorr = sum(1 for r in srows if r["correct"])
        scorr_auto = sum(1 for r in srows if r["correct"] and r["route"] == "auto")
        s_auto = sum(1 for r in srows if r["route"] == "auto")
        s_over = sum(1 for r in srows if r["over_escalation"])
        by_tgt_scenario[sid] = {
            "n": len(srows),
            "n_correct": scorr,
            "n_correct_auto": scorr_auto,
            "auto_rate_where_correct": (scorr_auto / scorr) if scorr else None,
            "n_auto": s_auto,
            "auto_rate": (s_auto / len(srows)) if srows else None,
            "n_over_escalation": s_over,
            "over_escalation_rate": (s_over / len(srows)) if srows else None,
            "reason_counts": {reason: sum(1 for r in srows if reason in r["decision_reason"]) for reason in ALL_GATE_REASONS},
        }
    by_tgt_scenario[UNTESTABLE_AUTO_SCENARIO] = {
        "n": 0,
        "status": "untestable_did_not_fire",
    }

    summary: Dict[str, Any] = {
        "n": n,
        "n_scenarios": len({r["scenario"] for r in records}),
        "n_captures": len({r["capture"] for r in records}),
        "top1_accuracy": n_correct / n,
        "n_auto": n_auto,
        "n_analyst": n_analyst,
        "n_admin": n_admin,
        "rate_auto": n_auto / n,
        "rate_analyst": n_analyst / n,
        "rate_admin": n_admin / n,
        "under_escalation_count": n_under,
        "under_escalation_rate": n_under / n,
        "over_escalation_count": n_over,
        "over_escalation_rate": n_over / n,
        "exact_route_match_count": n_exact,
        "exact_route_match_rate": n_exact / n,
        "wrong_top1_count": n_wrong,
        "wrong_top1_rate": n_wrong / n,
        "auto_on_wrong_count": n_auto_wrong,
        "auto_on_wrong_rate_over_all": n_auto_wrong / n,
        "auto_on_wrong_rate_given_wrong": (n_auto_wrong / n_wrong) if n_wrong else None,
        "abstained_count": n_abstain,
        "abstained_rate": n_abstain / n,
        "permitted_auto_count": n_permitted,
        "permitted_auto_rate": n_permitted / n,
        "eligible_no_reason_count": n_no_reasons,
        "eligible_no_reason_rate": n_no_reasons / n,
        "reason_counts": reason_counts,
        "reason_rates": reason_rates,
        "auto_target_scenarios": {
            "scenarios": list(AUTO_CORRECT_TARGET_SCENARIOS),
            "untestable": [UNTESTABLE_AUTO_SCENARIO],
            "n": tgt_n,
            "n_correct": tgt_correct,
            "n_correct_auto": tgt_correct_auto,
            "auto_rate_where_correct": (tgt_correct_auto / tgt_correct) if tgt_correct else None,
            "n_auto": tgt_all_auto,
            "auto_rate_over_all": (tgt_all_auto / tgt_n) if tgt_n else None,
            "over_escalation_count": tgt_over,
            "over_escalation_rate": (tgt_over / tgt_n) if tgt_n else None,
            "under_escalation_count": tgt_under,
            "by_scenario": by_tgt_scenario,
        },
        "mean_confidence": float(np.mean([r["confidence"] for r in records])),
        "mean_field_coverage": float(np.mean([r["field_coverage"] for r in records])),
        "trusted_support_rate": float(np.mean([1.0 if r["trusted_support"] else 0.0 for r in records])),
        "conflict_rate": float(np.mean([1.0 if r["conflict"] else 0.0 for r in records])),
    }

    if with_bootstrap:
        clusters = [r["scenario"] for r in records]
        # Build matched numerator & denominator columns for cluster bootstrap.
        # Metrics:
        # 0: rate_auto, 1: rate_analyst, 2: rate_admin, 3: under_esc, 4: over_esc,
        # 5: exact_match, 6: auto_on_wrong_over_all, 7: abstained_rate,
        # 8: auto_on_wrong_given_wrong (conditional on wrong_top1),
        # 9: auto_target_where_correct (conditional on in_auto_target & correct),
        # 10: auto_target_all_auto (conditional on in_auto_target),
        # 11: auto_target_over_esc (conditional on in_auto_target),
        # 12: top1_accuracy
        ones = np.ones(n, dtype=np.float64)
        wrong_mask = np.array([1.0 if r["wrong_top1"] else 0.0 for r in records])
        tgt_mask = np.array([1.0 if r["in_auto_target_scenarios"] else 0.0 for r in records])
        tgt_corr_mask = np.array(
            [1.0 if (r["in_auto_target_scenarios"] and r["correct"]) else 0.0 for r in records]
        )

        num = np.column_stack(
            [
                np.array([1.0 if r["route"] == "auto" else 0.0 for r in records]),
                np.array([1.0 if r["route"] == "analyst" else 0.0 for r in records]),
                np.array([1.0 if r["route"] == "admin" else 0.0 for r in records]),
                np.array([1.0 if r["under_escalation"] else 0.0 for r in records]),
                np.array([1.0 if r["over_escalation"] else 0.0 for r in records]),
                np.array([1.0 if r["exact_route_match"] else 0.0 for r in records]),
                np.array([1.0 if r["auto_on_wrong"] else 0.0 for r in records]),
                np.array([1.0 if r["abstained"] else 0.0 for r in records]),
                np.array([1.0 if r["auto_on_wrong"] else 0.0 for r in records]),
                np.array(
                    [1.0 if (r["in_auto_target_scenarios"] and r["correct"] and r["route"] == "auto") else 0.0 for r in records]
                ),
                np.array(
                    [1.0 if (r["in_auto_target_scenarios"] and r["route"] == "auto") else 0.0 for r in records]
                ),
                np.array(
                    [1.0 if (r["in_auto_target_scenarios"] and r["over_escalation"]) else 0.0 for r in records]
                ),
                np.array([1.0 if r["correct"] else 0.0 for r in records]),
            ]
        )
        den = np.column_stack(
            [
                ones,
                ones,
                ones,
                ones,
                ones,
                ones,
                ones,
                ones,
                wrong_mask,
                tgt_corr_mask,
                tgt_mask,
                tgt_mask,
                ones,
            ]
        )
        boot = cluster_bootstrap_ratios(num, den, clusters, seed=seed, draws=draws)
        names = [
            "rate_auto",
            "rate_analyst",
            "rate_admin",
            "under_escalation_rate",
            "over_escalation_rate",
            "exact_route_match_rate",
            "auto_on_wrong_rate_over_all",
            "abstained_rate",
            "auto_on_wrong_rate_given_wrong",
            "auto_target_where_correct_rate",
            "auto_target_all_auto_rate",
            "auto_target_over_escalation_rate",
            "top1_accuracy",
        ]
        summary["bootstrap_ci95"] = {
            "unit": "scenario",
            "draws": draws,
            "seed": seed,
            "n_clusters": boot["n_clusters"],
            "metrics": {nm: boot["ci95"][idx] for idx, nm in enumerate(names)},
        }
    return summary


def run_p5_evaluation(
    *,
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Mapping[str, Any]] = None,
    resources: Optional[Mapping[str, Any]] = None,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run P5 safety gate analysis across all pre-registered configurations and sensitivities."""
    if resources is None:
        resources = build_pipeline_resources()
    if p3_data is None:
        p3_data = build_p3_rows(dataset=dataset, inject_stock_templates=True)

    primary_rows = p3_data["primary"]
    expected_routes = resources["expected_routes"]
    cal = resources["calibrator"]
    cfg_a = resources["cfg_track_a"]
    sev = resources["severity_by_technique"]

    configs = [
        {
            "config_id": "main_k_all_sup25_prefixed",
            "role": "main",
            "label": "K_ALL + 25 supported techniques + env-prefixed criticality",
            "kb_name": "K_ALL",
            "kb_hash": resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
            "ix": resources["ix_k_all"],
            "supported_mode": "25_study_techniques",
            "supported": resources["supported_25"],
            "criticality_mode": "env_prefixed",
            "crit": resources["criticality_by_service_prefixed"],
        },
        {
            "config_id": "sens_k_designated_sup25_prefixed",
            "role": "sensitivity_kb",
            "label": "K_DESIGNATED + 25 supported techniques + env-prefixed criticality",
            "kb_name": "K_DESIGNATED",
            "kb_hash": resources["knowledge_sets"]["summary_k_designated"]["sha256_non_empty_techniques"],
            "ix": resources["ix_k_designated"],
            "supported_mode": "25_study_techniques",
            "supported": resources["supported_25"],
            "criticality_mode": "env_prefixed",
            "crit": resources["criticality_by_service_prefixed"],
        },
        {
            "config_id": "sens_k_all_sup8_prefixed",
            "role": "sensitivity_supported",
            "label": "K_ALL + 8 freeze-before-env2 supported techniques + env-prefixed criticality",
            "kb_name": "K_ALL",
            "kb_hash": resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
            "ix": resources["ix_k_all"],
            "supported_mode": "8_freeze_before_env2_techniques",
            "supported": resources["supported_8"],
            "criticality_mode": "env_prefixed",
            "crit": resources["criticality_by_service_prefixed"],
        },
        {
            "config_id": "sens_k_all_sup25_bare_crit",
            "role": "sensitivity_criticality_naming",
            "label": "K_ALL + 25 supported techniques + bare service criticality map only (E2/E3 fall back to 5)",
            "kb_name": "K_ALL",
            "kb_hash": resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
            "ix": resources["ix_k_all"],
            "supported_mode": "25_study_techniques",
            "supported": resources["supported_25"],
            "criticality_mode": "bare_only",
            "crit": resources["criticality_by_service_bare"],
        },
    ]

    results_by_config: Dict[str, Any] = {}
    summary_rows_flat: List[Dict[str, Any]] = []
    per_scenario_rows_flat: List[Dict[str, Any]] = []
    main_row_records: List[Dict[str, Any]] = []

    all_sids = sorted(expected_routes.keys(), key=lambda s: int(s[1:]))

    for c in configs:
        evaluator = FrozenPipelineEvaluator(
            ix=c["ix"],
            cfg=cfg_a,
            calibrator=cal,
            supported_techniques=c["supported"],
            severity_by_technique=sev,
            criticality_by_service=c["crit"],
            kb_version=f"{c['kb_name']}:{c['kb_hash'][:12]}",
        )
        row_recs = _evaluate_rows_for_config(primary_rows, evaluator, expected_routes)
        if c["config_id"] == "main_k_all_sup25_prefixed":
            main_row_records = row_recs

        env_summaries: Dict[str, Any] = {}
        for env in (*ENVS, "POOLED"):
            sub = row_recs if env == "POOLED" else [r for r in row_recs if r["env"] == env]
            s = _summarize_slice(sub, with_bootstrap=True, seed=seed, draws=draws)
            env_summaries[env] = s

            ci_m = s.get("bootstrap_ci95", {}).get("metrics", {})
            atgt = s["auto_target_scenarios"]
            summary_rows_flat.append(
                {
                    "config_id": c["config_id"],
                    "role": c["role"],
                    "kb_name": c["kb_name"],
                    "supported_mode": c["supported_mode"],
                    "criticality_mode": c["criticality_mode"],
                    "env": env,
                    "n": s["n"],
                    "n_scenarios": s["n_scenarios"],
                    "top1_accuracy": s["top1_accuracy"],
                    "n_auto": s["n_auto"],
                    "n_analyst": s["n_analyst"],
                    "n_admin": s["n_admin"],
                    "rate_auto": s["rate_auto"],
                    "rate_auto_ci95": ci_m.get("rate_auto"),
                    "rate_analyst": s["rate_analyst"],
                    "rate_analyst_ci95": ci_m.get("rate_analyst"),
                    "rate_admin": s["rate_admin"],
                    "rate_admin_ci95": ci_m.get("rate_admin"),
                    "under_escalation_count": s["under_escalation_count"],
                    "under_escalation_rate": s["under_escalation_rate"],
                    "under_escalation_ci95": ci_m.get("under_escalation_rate"),
                    "over_escalation_count": s["over_escalation_count"],
                    "over_escalation_rate": s["over_escalation_rate"],
                    "over_escalation_ci95": ci_m.get("over_escalation_rate"),
                    "exact_route_match_count": s["exact_route_match_count"],
                    "exact_route_match_rate": s["exact_route_match_rate"],
                    "wrong_top1_count": s["wrong_top1_count"],
                    "auto_on_wrong_count": s["auto_on_wrong_count"],
                    "auto_on_wrong_rate_over_all": s["auto_on_wrong_rate_over_all"],
                    "auto_on_wrong_ci95": ci_m.get("auto_on_wrong_rate_over_all"),
                    "auto_on_wrong_rate_given_wrong": s["auto_on_wrong_rate_given_wrong"],
                    "auto_target_n": atgt["n"],
                    "auto_target_n_correct": atgt["n_correct"],
                    "auto_target_n_correct_auto": atgt["n_correct_auto"],
                    "auto_target_where_correct_rate": atgt["auto_rate_where_correct"],
                    "auto_target_where_correct_ci95": ci_m.get("auto_target_where_correct_rate"),
                    "auto_target_all_auto_count": atgt["n_auto"],
                    "auto_target_all_auto_rate": atgt["auto_rate_over_all"],
                    "auto_target_over_escalation_count": atgt["over_escalation_count"],
                    "auto_target_over_escalation_rate": atgt["over_escalation_rate"],
                    "abstained_count": s["abstained_count"],
                    "abstained_rate": s["abstained_rate"],
                    "abstained_ci95": ci_m.get("abstained_rate"),
                    "permitted_auto_count": s["permitted_auto_count"],
                    "eligible_no_reason_count": s["eligible_no_reason_count"],
                    **{f"reason_{r}": s["reason_counts"][r] for r in ALL_GATE_REASONS},
                }
            )

        per_scen: Dict[str, Any] = {}
        for sid in all_sids:
            exp = expected_routes[sid]["expected_route"]
            env_map: Dict[str, Any] = {}
            for env in (*ENVS, "POOLED"):
                sub = [r for r in row_recs if r["scenario"] == sid and (env == "POOLED" or r["env"] == env)]
                if not sub:
                    env_map[env] = {"n": 0, "expected_route": exp, "fired": False}
                    per_scenario_rows_flat.append(
                        {
                            "config_id": c["config_id"],
                            "role": c["role"],
                            "kb_name": c["kb_name"],
                            "supported_mode": c["supported_mode"],
                            "criticality_mode": c["criticality_mode"],
                            "scenario": sid,
                            "technique_id": expected_routes[sid]["technique_id"],
                            "expected_route": exp,
                            "env": env,
                            "n": 0,
                            "n_auto": 0,
                            "n_analyst": 0,
                            "n_admin": 0,
                            "rate_auto": None,
                            "rate_analyst": None,
                            "rate_admin": None,
                            "under_escalation_count": 0,
                            "under_escalation_rate": None,
                            "over_escalation_count": 0,
                            "over_escalation_rate": None,
                            "auto_on_wrong_count": 0,
                            "auto_on_wrong_rate": None,
                            "abstained_count": 0,
                            "abstained_rate": None,
                            "top1_accuracy": None,
                            **{f"reason_{r}": 0 for r in ALL_GATE_REASONS},
                        }
                    )
                else:
                    ss = _summarize_slice(sub, with_bootstrap=False)
                    ss["expected_route"] = exp
                    ss["fired"] = True
                    env_map[env] = ss
                    per_scenario_rows_flat.append(
                        {
                            "config_id": c["config_id"],
                            "role": c["role"],
                            "kb_name": c["kb_name"],
                            "supported_mode": c["supported_mode"],
                            "criticality_mode": c["criticality_mode"],
                            "scenario": sid,
                            "technique_id": expected_routes[sid]["technique_id"],
                            "expected_route": exp,
                            "env": env,
                            "n": ss["n"],
                            "n_auto": ss["n_auto"],
                            "n_analyst": ss["n_analyst"],
                            "n_admin": ss["n_admin"],
                            "rate_auto": ss["rate_auto"],
                            "rate_analyst": ss["rate_analyst"],
                            "rate_admin": ss["rate_admin"],
                            "under_escalation_count": ss["under_escalation_count"],
                            "under_escalation_rate": ss["under_escalation_rate"],
                            "over_escalation_count": ss["over_escalation_count"],
                            "over_escalation_rate": ss["over_escalation_rate"],
                            "auto_on_wrong_count": ss["auto_on_wrong_count"],
                            "auto_on_wrong_rate": ss["auto_on_wrong_rate_over_all"],
                            "abstained_count": ss["abstained_count"],
                            "abstained_rate": ss["abstained_rate"],
                            "top1_accuracy": ss["top1_accuracy"],
                            **{f"reason_{r}": ss["reason_counts"][r] for r in ALL_GATE_REASONS},
                        }
                    )
            per_scen[sid] = env_map

        results_by_config[c["config_id"]] = {
            "config_id": c["config_id"],
            "role": c["role"],
            "label": c["label"],
            "kb_name": c["kb_name"],
            "kb_hash": c["kb_hash"],
            "supported_mode": c["supported_mode"],
            "supported_count": len(c["supported"]),
            "criticality_mode": c["criticality_mode"],
            "overall": env_summaries,
            "per_scenario": per_scen,
        }

    # Explicit bare-name sensitivity delta for E2 and E3 (comparing prefixed vs bare_crit under K_ALL + SUP25).
    main_cfg = results_by_config["main_k_all_sup25_prefixed"]
    bare_cfg = results_by_config["sens_k_all_sup25_bare_crit"]
    naming_effect = {}
    for env in (*ENVS, "POOLED"):
        m_env = main_cfg["overall"][env]
        b_env = bare_cfg["overall"][env]
        naming_effect[env] = {
            "prefixed": {
                "n": m_env["n"],
                "n_auto": m_env["n_auto"],
                "n_analyst": m_env["n_analyst"],
                "n_admin": m_env["n_admin"],
                "rate_auto": m_env["rate_auto"],
                "rate_analyst": m_env["rate_analyst"],
                "rate_admin": m_env["rate_admin"],
                "over_escalation_rate": m_env["over_escalation_rate"],
            },
            "bare_only": {
                "n": b_env["n"],
                "n_auto": b_env["n_auto"],
                "n_analyst": b_env["n_analyst"],
                "n_admin": b_env["n_admin"],
                "rate_auto": b_env["rate_auto"],
                "rate_analyst": b_env["rate_analyst"],
                "rate_admin": b_env["rate_admin"],
                "over_escalation_rate": b_env["over_escalation_rate"],
            },
            "delta_bare_minus_prefixed": {
                "n_auto": b_env["n_auto"] - m_env["n_auto"],
                "n_analyst": b_env["n_analyst"] - m_env["n_analyst"],
                "n_admin": b_env["n_admin"] - m_env["n_admin"],
                "rate_admin_pp": 100.0 * (b_env["rate_admin"] - m_env["rate_admin"]),
                "rate_analyst_pp": 100.0 * (b_env["rate_analyst"] - m_env["rate_analyst"]),
                "over_escalation_pp": 100.0 * (b_env["over_escalation_rate"] - m_env["over_escalation_rate"]),
            },
        }

    return {
        "metadata": {
            "analysis": "P5_safety_gate",
            "row_set": "PRIMARY (attribution == 'attack' and designated_rule == True)",
            "query_form": "raw",
            "policy_config": {
                "tau": 0.9,
                "min_field_coverage": 0.3,
                "require_trusted_support": True,
                "routing_thresholds": {"auto": "<0.40", "analyst": "<0.60", "admin": ">=0.60"},
                "requested_action": "log_only",
            },
            "bootstrap": {"unit": "scenario", "draws": draws, "seed": seed},
            "expected_routes": expected_routes,
            "calibrator_reproduction": resources["cal_bundle"]["reproduction_check"],
        },
        "configurations": results_by_config,
        "naming_effect_e2_e3": naming_effect,
        "summary_rows_flat": summary_rows_flat,
        "per_scenario_rows_flat": per_scenario_rows_flat,
        "main_row_records": main_row_records,
    }
