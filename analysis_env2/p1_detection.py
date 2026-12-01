"""P1 detection rate, Clopper-Pearson CIs, prediction agreement, and Fisher/Holm tests."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple

from analysis_env2.dataset import LoadedDataset, LoadedRun
from analysis_env2.stats_utils import (
    clopper_pearson_ci,
    exact_fisher_2x2,
    exact_fisher_rx2,
    holm_bonferroni,
)

ENVS: Tuple[str, ...] = ("E1", "E2", "E3")


def parse_utc_ts(ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string (accepting trailing 'Z')."""
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def scenario_fired_in_run(run: LoadedRun, scenario_id: str) -> Dict[str, Any]:
    """Evaluate P1 firing for one scenario inside one attack capture.

    Firing rule (A8a): fired iff at least one alert inside the scenario's UTC window
    has `attribution == "attack"` and `designated_rule is True`.
    """
    if scenario_id not in run.scenario_windows:
        raise KeyError(f"{run.run_id}: missing window for scenario {scenario_id}")
    win = run.scenario_windows[scenario_id]
    start_dt = parse_utc_ts(win["start"])
    end_dt = parse_utc_ts(win["end"])

    matched: List[Dict[str, Any]] = []
    for alert in run.alerts:
        ts_str = alert.get("timestamp")
        if not ts_str:
            continue
        ts_dt = parse_utc_ts(ts_str)
        if start_dt <= ts_dt <= end_dt:
            if alert.get("attribution") == "attack" and alert.get("designated_rule") is True:
                matched.append(alert)

    fired = len(matched) > 0
    matched_titles = sorted({str(a.get("title", "")) for a in matched})

    # Consistency cross-check against baseline1_results.json
    b1_fired: Optional[bool] = None
    if scenario_id == "S10":
        b1_val = run.baseline1_results.get("s10_chain_all_stages_fired")
        b1_fired = bool(b1_val) if b1_val is not None else None
    else:
        res_map = run.baseline1_results.get("results", {})
        if scenario_id in res_map and "fired" in res_map[scenario_id]:
            b1_fired = bool(res_map[scenario_id]["fired"])
    if b1_fired is not None and fired != b1_fired:
        raise ValueError(
            f"{run.run_id} {scenario_id}: P1 firing ({fired}) disagrees with "
            f"baseline1_results ({b1_fired})"
        )

    return {
        "run_id": run.run_id,
        "env": run.env,
        "subnet": run.subnet,
        "fired": fired,
        "matched_alert_count": len(matched),
        "matched_titles": matched_titles,
        "baseline1_check": b1_fired,
    }


def _sorted_scenario_ids(ground_truth: Mapping[str, Any]) -> List[str]:
    scenarios = ground_truth["scenarios"]
    return sorted(scenarios.keys(), key=lambda sid: int(sid[1:]))


def _cohens_kappa(y_true: List[bool], y_pred: List[bool]) -> float:
    n = len(y_true)
    if n == 0:
        return math.nan
    tp = sum(1 for a, b in zip(y_true, y_pred) if a and b)
    tn = sum(1 for a, b in zip(y_true, y_pred) if (not a) and (not b))
    fp = sum(1 for a, b in zip(y_true, y_pred) if (not a) and b)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a and (not b))
    po = (tp + tn) / n
    pe = (((tp + fp) / n) * ((tp + fn) / n)) + (((tn + fn) / n) * ((tn + fp) / n))
    if pe >= 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1.0 - pe)


def _agreement_summary(
    scenario_rows: List[Dict[str, Any]],
    env: str,
    explicit_only: bool = False,
) -> Dict[str, Any]:
    rows = [
        r for r in scenario_rows if (not explicit_only) or (r["expected_alert_explicit"] is not None)
    ]
    n_scen = len(rows)
    n_cap = sum(r["by_env"][env]["n"] for r in rows)
    cap_agree = 0
    scen_exact = 0
    y_pred: List[bool] = []
    y_obs_majority: List[bool] = []

    for r in rows:
        pred = bool(r["predicted_alert"])
        e = r["by_env"][env]
        fired = int(e["fired"])
        n = int(e["n"])
        cap_agree += fired if pred else (n - fired)
        if (pred and fired == n) or ((not pred) and fired == 0):
            scen_exact += 1
        y_pred.append(pred)
        y_obs_majority.append(fired >= (n / 2.0))

    ci_scen = clopper_pearson_ci(scen_exact, n_scen) if n_scen else (0.0, 0.0)
    ci_cap = clopper_pearson_ci(cap_agree, n_cap) if n_cap else (0.0, 0.0)
    return {
        "scenario_count": n_scen,
        "scenario_exact_agreement_count": scen_exact,
        "scenario_exact_agreement_rate": scen_exact / n_scen if n_scen else 0.0,
        "scenario_ci95": [ci_scen[0], ci_scen[1]],
        "scenario_kappa": _cohens_kappa(y_pred, y_obs_majority),
        "capture_level_total": n_cap,
        "capture_level_agreement_count": cap_agree,
        "capture_level_agreement_rate": cap_agree / n_cap if n_cap else 0.0,
        "capture_level_ci95": [ci_cap[0], ci_cap[1]],
    }


def compute_p1(dataset: LoadedDataset) -> Dict[str, Any]:
    """Compute P1 detection analysis over all attack captures in dataset."""
    attack_runs = [r for r in dataset.runs if r.run_type == "attack"]
    runs_by_env: Dict[str, List[LoadedRun]] = {
        env: [r for r in attack_runs if r.env == env] for env in ENVS
    }

    sids = _sorted_scenario_ids(dataset.ground_truth)
    scenarios_meta = dataset.ground_truth["scenarios"]

    scenario_rows: List[Dict[str, Any]] = []
    raw_between_pvals: List[float] = []

    for sid in sids:
        meta = scenarios_meta[sid]
        explicit_expected = meta.get("expected_alert")
        # S11-S29 carry explicit expected_alert in eval/ground_truth.json;
        # S1-S10 predate ENV2 predictions and all expect alerts.
        predicted_alert = bool(explicit_expected) if explicit_expected is not None else True

        by_env: Dict[str, Dict[str, Any]] = {}
        contingency_rows: List[Tuple[int, int]] = []

        for env in ENVS:
            env_runs = runs_by_env[env]
            per_run = [scenario_fired_in_run(run, sid) for run in env_runs]
            n = len(per_run)
            fired = sum(1 for x in per_run if x["fired"])
            ci_low, ci_high = clopper_pearson_ci(fired, n) if n else (0.0, 0.0)

            # Subnet order preserved as encountered in RUNS.json
            subnet_order: List[str] = []
            subnet_runs: Dict[str, List[Dict[str, Any]]] = {}
            for item in per_run:
                sn = item["subnet"]
                if sn not in subnet_runs:
                    subnet_order.append(sn)
                    subnet_runs[sn] = []
                subnet_runs[sn].append(item)

            per_subnet: List[Dict[str, Any]] = []
            subnet_table: List[Tuple[int, int]] = []
            for sn in subnet_order:
                sn_items = subnet_runs[sn]
                sn_fired = sum(1 for x in sn_items if x["fired"])
                sn_n = len(sn_items)
                sn_ci = clopper_pearson_ci(sn_fired, sn_n) if sn_n else (0.0, 0.0)
                per_subnet.append(
                    {
                        "subnet": sn,
                        "fired": sn_fired,
                        "n": sn_n,
                        "rate": sn_fired / sn_n if sn_n else 0.0,
                        "ci95": [sn_ci[0], sn_ci[1]],
                    }
                )
                subnet_table.append((sn_fired, sn_n - sn_fired))

            within_subnet_p = exact_fisher_rx2(subnet_table) if len(subnet_table) >= 2 else 1.0
            agree_captures = fired if predicted_alert else (n - fired)
            by_env[env] = {
                "fired": fired,
                "n": n,
                "rate": fired / n if n else 0.0,
                "ci95": [ci_low, ci_high],
                "matches_prediction_all_captures": agree_captures == n,
                "prediction_agreement_captures": agree_captures,
                "per_subnet": per_subnet,
                "within_env_subnet_p_exact": within_subnet_p,
                "per_run": per_run,
            }
            contingency_rows.append((fired, n - fired))

        between_p = exact_fisher_rx2(contingency_rows)
        raw_between_pvals.append(between_p)
        pairwise = {
            "E1_vs_E2": exact_fisher_2x2(contingency_rows[0], contingency_rows[1]),
            "E1_vs_E3": exact_fisher_2x2(contingency_rows[0], contingency_rows[2]),
            "E2_vs_E3": exact_fisher_2x2(contingency_rows[1], contingency_rows[2]),
        }

        scenario_rows.append(
            {
                "scenario_id": sid,
                "name": meta["name"],
                "tactic": meta["tactic"],
                "technique_id": meta["technique_id"],
                "target_container": meta["target_container"],
                "source": meta.get("detection", {}).get("source", ""),
                "rule_name": meta.get("detection", {}).get("rule_name")
                or meta.get("detection", {}).get("expected_title")
                or "",
                "expected_alert_explicit": explicit_expected,
                "predicted_alert": predicted_alert,
                "by_env": by_env,
                "between_env_p_exact": between_p,
                "between_env_pairwise_p_exact": pairwise,
            }
        )

    holm_all = holm_bonferroni(raw_between_pvals)
    single_indices = [i for i, r in enumerate(scenario_rows) if r["scenario_id"] != "S10"]
    holm_single = holm_bonferroni([raw_between_pvals[i] for i in single_indices])
    single_pos = {orig_i: pos for pos, orig_i in enumerate(single_indices)}

    for idx, row in enumerate(scenario_rows):
        row["between_env_p_holm_all29"] = holm_all[idx]
        row["between_env_p_holm_single28"] = (
            holm_single[single_pos[idx]] if idx in single_pos else None
        )

    # Also apply Holm within each environment across its 29 scenarios for within-env subnet tests.
    for env in ENVS:
        env_sub_p = [r["by_env"][env]["within_env_subnet_p_exact"] for r in scenario_rows]
        env_sub_holm = holm_bonferroni(env_sub_p)
        for idx, row in enumerate(scenario_rows):
            row["by_env"][env]["within_env_subnet_p_holm"] = env_sub_holm[idx]

    env_summaries = {
        env: {
            "attack_capture_count": len(runs_by_env[env]),
            "attack_run_ids": [r.run_id for r in runs_by_env[env]],
            "agreement_all29": _agreement_summary(scenario_rows, env, explicit_only=False),
            "agreement_explicit19_S11_S29": _agreement_summary(
                scenario_rows, env, explicit_only=True
            ),
        }
        for env in ENVS
    }

    return {
        "analysis": "P1_detection",
        "unit": "captures",
        "firing_rule": "at least one alert inside scenario window with attribution=='attack' and designated_rule is True",
        "alpha": 0.05,
        "correction": "Holm-Bonferroni across scenarios",
        "s1_s10_prediction_note": (
            "S11-S29 carry explicit expected_alert in eval/ground_truth.json; "
            "S1-S10 were unchanged from the earlier E1 study and all 10 are designed/expected to alert."
        ),
        "s10_note": (
            "S10 is the 5-stage composite chain (S1, S3, S4, S9, S8); under P1 window rule it fires iff >=1 "
            "designated attack alert lands in the S10 window; baseline1_results.s10_chain_all_stages_fired is "
            "also True in 6/6 captures per environment."
        ),
        "environment_summaries": env_summaries,
        "scenarios": scenario_rows,
    }


def p1_to_csv_rows(p1_result: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Flatten P1 scenario results into one CSV row per scenario S1-S29."""
    rows: List[Dict[str, Any]] = []
    for s in p1_result["scenarios"]:
        row: Dict[str, Any] = {
            "scenario_id": s["scenario_id"],
            "technique_id": s["technique_id"],
            "name": s["name"],
            "source": s["source"],
            "expected_alert_explicit": (
                "" if s["expected_alert_explicit"] is None else str(s["expected_alert_explicit"])
            ),
            "predicted_alert": str(s["predicted_alert"]),
        }
        for env in ENVS:
            e = s["by_env"][env]
            subnets_str = "; ".join(
                f"{sub['subnet']}:{sub['fired']}/{sub['n']}" for sub in e["per_subnet"]
            )
            row[f"{env}_fired"] = e["fired"]
            row[f"{env}_n"] = e["n"]
            row[f"{env}_rate"] = f"{e['rate']:.4f}"
            row[f"{env}_ci95_low"] = f"{e['ci95'][0]:.6f}"
            row[f"{env}_ci95_high"] = f"{e['ci95'][1]:.6f}"
            row[f"{env}_pred_match_captures"] = e["prediction_agreement_captures"]
            row[f"{env}_subnets"] = subnets_str
            row[f"{env}_within_subnet_p"] = f"{e['within_env_subnet_p_exact']:.6g}"
        row["between_env_fisher_p_exact"] = f"{s['between_env_p_exact']:.6g}"
        row["between_env_fisher_p_holm"] = f"{s['between_env_p_holm_all29']:.6g}"
        rows.append(row)
    return rows
