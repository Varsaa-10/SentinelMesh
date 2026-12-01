"""P2 false-alarm analysis for benign-only captures and attack-run non-scenario alerts."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple

from analysis_env2.dataset import LoadedDataset, LoadedRun
from analysis_env2.stats_utils import exact_poisson_rate_ci

ENVS: Tuple[str, ...] = ("E1", "E2", "E3")
DURATION_SOURCE_FIELD = "baseline1_results.json:benign_minutes"
EXCLUDED_BENIGN_ACTIONS: Tuple[str, ...] = ("pause", "resume")
BENIGN_ACTION_COUNT_RULE = (
    "Count entries in benign_actions.jsonl whose 'action' field is not in {'pause', 'resume'}."
)
POISSON_INTERVAL_LABEL = "within-capture Poisson interval (ignores capture-to-capture variation)"

ATTACK_NON_SCENARIO_ATTRIBUTIONS: Tuple[str, ...] = (
    "benign",
    "attack_collateral",
    "unattributed",
    "infrastructure",
    "setup",
    "ambiguous",
)


def is_host_alert(alert: Mapping[str, Any]) -> bool:
    """Return True if alert came from a host process rather than a lab/helper container."""
    event = alert.get("event") or {}
    cname = event.get("container.name")
    if cname == "host":
        return True
    if cname:
        return False
    return alert.get("service") == "host"


def _parse_ts(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def count_benign_actions(run: LoadedRun) -> int:
    """Count benign actions from benign_actions.jsonl excluding pause/resume entries."""
    return sum(
        1 for entry in run.benign_actions if entry.get("action") not in EXCLUDED_BENIGN_ACTIONS
    )


def _benign_duration_records(run: LoadedRun) -> Dict[str, float]:
    benign_minutes = float(run.baseline1_results["benign_minutes"])
    if benign_minutes <= 0.0:
        raise ValueError(f"{run.run_id}: invalid benign_minutes={benign_minutes}")
    hours = benign_minutes / 60.0
    benign_actions = count_benign_actions(run)
    if benign_actions <= 0:
        raise ValueError(f"{run.run_id}: expected > 0 non-pause/resume benign actions, got {benign_actions}")

    # Cross-check: observed elapsed time from first action start to last action end in benign_actions.jsonl.
    starts = [_parse_ts(a["start"]) for a in run.benign_actions if a.get("start")]
    ends = [_parse_ts(a["end"]) for a in run.benign_actions if a.get("end")]
    span_min = (max(ends) - min(starts)).total_seconds() / 60.0 if (starts and ends) else 0.0
    return {
        "benign_minutes": benign_minutes,
        "benign_hours": hours,
        "benign_actions": float(benign_actions),
        "action_span_minutes": span_min,
        "action_span_hours": span_min / 60.0,
    }


def _count_bucket(alerts: List[Mapping[str, Any]]) -> Dict[str, Any]:
    total = len(alerts)
    container = sum(1 for a in alerts if not is_host_alert(a))
    host = total - container
    infra = [a for a in alerts if a.get("attribution") == "infrastructure"]
    infra_container = sum(1 for a in infra if not is_host_alert(a))
    infra_host = len(infra) - infra_container
    clauses: Dict[str, int] = dict(
        sorted(Counter(str(a.get("infrastructure_clause") or "unknown") for a in infra).items())
    )
    return {
        "total": total,
        "container": container,
        "host": host,
        "infrastructure_total": len(infra),
        "infrastructure_container": infra_container,
        "infrastructure_host": infra_host,
        "infrastructure_clauses": clauses,
        "non_infrastructure_total": total - len(infra),
        "non_infrastructure_container": container - infra_container,
        "non_infrastructure_host": host - infra_host,
    }


def _sample_sd(values: List[float]) -> Optional[float]:
    if len(values) < 2:
        return None
    mean = sum(values) / len(values)
    var = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
    return math.sqrt(var)


def _summarize_rule_bucket(
    env: str,
    rule_title: str,
    per_run_alerts: List[Tuple[LoadedRun, Dict[str, float], List[Mapping[str, Any]]]],
) -> Dict[str, Any]:
    total_hours = sum(dur["benign_hours"] for _, dur, _ in per_run_alerts)
    total_actions = int(sum(dur["benign_actions"] for _, dur, _ in per_run_alerts))
    total_span_hours = sum(dur["action_span_hours"] for _, dur, _ in per_run_alerts)
    merged_alerts: List[Mapping[str, Any]] = [a for _, _, al in per_run_alerts for a in al]
    counts = _count_bucket(merged_alerts)

    per_capture: List[Dict[str, Any]] = []
    cap_rates_hour: List[float] = []
    cap_rates_1k: List[float] = []
    for run, dur, al in per_run_alerts:
        c = _count_bucket(al)
        n_act = int(dur["benign_actions"])
        rate_h = c["total"] / dur["benign_hours"]
        rate_1k = 1000.0 * c["total"] / n_act
        cap_rates_hour.append(rate_h)
        cap_rates_1k.append(rate_1k)
        per_capture.append(
            {
                "run_id": run.run_id,
                "benign_hours": dur["benign_hours"],
                "benign_actions": n_act,
                "total": c["total"],
                "rate_per_hour": rate_h,
                "rate_per_1k_actions": rate_1k,
                "container": c["container"],
                "host": c["host"],
                "infrastructure_total": c["infrastructure_total"],
                "infrastructure_container": c["infrastructure_container"],
                "infrastructure_host": c["infrastructure_host"],
                "infrastructure_clauses": c["infrastructure_clauses"],
                "non_infrastructure_total": c["non_infrastructure_total"],
            }
        )

    ci_low, ci_high = exact_poisson_rate_ci(counts["total"], total_hours)
    return {
        "env": env,
        "rule_title": rule_title,
        "hours": total_hours,
        "benign_actions": total_actions,
        "action_span_hours": total_span_hours,
        "total": counts["total"],
        "rate_per_hour": counts["total"] / total_hours,
        "capture_rates_per_hour": cap_rates_hour,
        "rate_per_hour_capture_range": [min(cap_rates_hour), max(cap_rates_hour)],
        "within_capture_poisson_ci95_label": POISSON_INTERVAL_LABEL,
        "within_capture_poisson_ci95": [ci_low, ci_high],
        "rate_per_1k_actions": 1000.0 * counts["total"] / total_actions,
        "capture_rates_per_1k_actions": cap_rates_1k,
        "rate_per_1k_actions_capture_range": [min(cap_rates_1k), max(cap_rates_1k)],
        "rate_per_hour_action_span": (
            counts["total"] / total_span_hours if total_span_hours > 0 else None
        ),
        "capture_mean_rate_per_hour": sum(cap_rates_hour) / len(cap_rates_hour),
        "capture_sd_rate_per_hour": _sample_sd(cap_rates_hour),
        "capture_mean_rate_per_1k_actions": sum(cap_rates_1k) / len(cap_rates_1k),
        "capture_sd_rate_per_1k_actions": _sample_sd(cap_rates_1k),
        "container": counts["container"],
        "container_rate_per_hour": counts["container"] / total_hours,
        "container_rate_per_1k_actions": 1000.0 * counts["container"] / total_actions,
        "host": counts["host"],
        "host_rate_per_hour": counts["host"] / total_hours,
        "host_rate_per_1k_actions": 1000.0 * counts["host"] / total_actions,
        "infrastructure_total": counts["infrastructure_total"],
        "infrastructure_rate_per_hour": counts["infrastructure_total"] / total_hours,
        "infrastructure_rate_per_1k_actions": (
            1000.0 * counts["infrastructure_total"] / total_actions
        ),
        "infrastructure_container": counts["infrastructure_container"],
        "infrastructure_host": counts["infrastructure_host"],
        "infrastructure_clauses": counts["infrastructure_clauses"],
        "non_infrastructure_total": counts["non_infrastructure_total"],
        "non_infrastructure_rate_per_hour": counts["non_infrastructure_total"] / total_hours,
        "non_infrastructure_rate_per_1k_actions": (
            1000.0 * counts["non_infrastructure_total"] / total_actions
        ),
        "non_infrastructure_container": counts["non_infrastructure_container"],
        "non_infrastructure_host": counts["non_infrastructure_host"],
        "per_capture": per_capture,
    }


def compute_attack_non_scenario(dataset: LoadedDataset) -> Dict[str, Any]:
    """Summarize alerts in attack captures that match no attack scenario (attribution != 'attack')."""
    attack_runs = [r for r in dataset.runs if r.run_type == "attack"]
    per_run_rows: List[Dict[str, Any]] = []
    by_env_runs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for run in attack_runs:
        total_alerts = len(run.alerts)
        attr_counts: Dict[str, int] = {k: 0 for k in ATTACK_NON_SCENARIO_ATTRIBUTIONS}
        attr_container: Dict[str, int] = {k: 0 for k in ATTACK_NON_SCENARIO_ATTRIBUTIONS}
        attr_host: Dict[str, int] = {k: 0 for k in ATTACK_NON_SCENARIO_ATTRIBUTIONS}
        infra_clauses: Counter[str] = Counter()
        attack_count = 0
        non_scenario_alerts: List[Mapping[str, Any]] = []
        rule_breakdown: Dict[Tuple[str, str], List[Mapping[str, Any]]] = defaultdict(list)

        for alert in run.alerts:
            attr = str(alert.get("attribution") or "unattributed")
            if attr == "attack":
                attack_count += 1
                continue
            if attr not in attr_counts:
                raise ValueError(f"{run.run_id}: unexpected attribution {attr!r}")
            non_scenario_alerts.append(alert)
            attr_counts[attr] += 1
            if is_host_alert(alert):
                attr_host[attr] += 1
            else:
                attr_container[attr] += 1
            if attr == "infrastructure":
                infra_clauses[str(alert.get("infrastructure_clause") or "unknown")] += 1
            rule_breakdown[(attr, str(alert.get("title") or ""))].append(alert)

        non_scen_total = len(non_scenario_alerts)
        non_scen_container = sum(1 for a in non_scenario_alerts if not is_host_alert(a))
        non_scen_host = non_scen_total - non_scen_container

        by_rule = [
            {
                "attribution": attr,
                "rule_title": title,
                "total": len(alist),
                "container": sum(1 for a in alist if not is_host_alert(a)),
                "host": sum(1 for a in alist if is_host_alert(a)),
            }
            for (attr, title), alist in sorted(
                rule_breakdown.items(), key=lambda kv: (-len(kv[1]), kv[0][0], kv[0][1])
            )
        ]

        row = {
            "run_id": run.run_id,
            "env": run.env,
            "subnet": run.subnet,
            "total_alerts": total_alerts,
            "attack": attack_count,
            "non_scenario_total": non_scen_total,
            "non_scenario_container": non_scen_container,
            "non_scenario_host": non_scen_host,
            "benign": attr_counts["benign"],
            "benign_container": attr_container["benign"],
            "benign_host": attr_host["benign"],
            "attack_collateral": attr_counts["attack_collateral"],
            "attack_collateral_container": attr_container["attack_collateral"],
            "attack_collateral_host": attr_host["attack_collateral"],
            "unattributed": attr_counts["unattributed"],
            "unattributed_container": attr_container["unattributed"],
            "unattributed_host": attr_host["unattributed"],
            "infrastructure": attr_counts["infrastructure"],
            "infrastructure_container": attr_container["infrastructure"],
            "infrastructure_host": attr_host["infrastructure"],
            "infrastructure_clauses": dict(sorted(infra_clauses.items())),
            "setup": attr_counts["setup"],
            "ambiguous": attr_counts["ambiguous"],
            "by_rule": by_rule,
        }
        per_run_rows.append(row)
        by_env_runs[run.env].append(row)

    env_totals: Dict[str, Any] = {}
    for env in ENVS:
        erows = by_env_runs[env]
        env_clauses: Counter[str] = Counter()
        for r in erows:
            env_clauses.update(r["infrastructure_clauses"])
        env_totals[env] = {
            "run_count": len(erows),
            "total_alerts": sum(r["total_alerts"] for r in erows),
            "attack": sum(r["attack"] for r in erows),
            "non_scenario_total": sum(r["non_scenario_total"] for r in erows),
            "non_scenario_container": sum(r["non_scenario_container"] for r in erows),
            "non_scenario_host": sum(r["non_scenario_host"] for r in erows),
            "benign": sum(r["benign"] for r in erows),
            "benign_container": sum(r["benign_container"] for r in erows),
            "benign_host": sum(r["benign_host"] for r in erows),
            "attack_collateral": sum(r["attack_collateral"] for r in erows),
            "attack_collateral_container": sum(r["attack_collateral_container"] for r in erows),
            "attack_collateral_host": sum(r["attack_collateral_host"] for r in erows),
            "unattributed": sum(r["unattributed"] for r in erows),
            "unattributed_container": sum(r["unattributed_container"] for r in erows),
            "unattributed_host": sum(r["unattributed_host"] for r in erows),
            "infrastructure": sum(r["infrastructure"] for r in erows),
            "infrastructure_container": sum(r["infrastructure_container"] for r in erows),
            "infrastructure_host": sum(r["infrastructure_host"] for r in erows),
            "infrastructure_clauses": dict(sorted(env_clauses.items())),
            "setup": sum(r["setup"] for r in erows),
            "ambiguous": sum(r["ambiguous"] for r in erows),
        }

    return {
        "attack_run_count": len(attack_runs),
        "per_run": per_run_rows,
        "by_env_totals": env_totals,
    }


def compute_p2(dataset: LoadedDataset) -> Dict[str, Any]:
    """Compute P2 false-alarm analysis on benign-only captures + attack non-scenario alerts."""
    benign_runs = [r for r in dataset.runs if r.run_type == "benign-only"]

    benign_captures: List[Dict[str, Any]] = []
    by_env_summary: Dict[str, Any] = {}
    all_rule_rows: List[Dict[str, Any]] = []

    for env in ENVS:
        eruns = [r for r in benign_runs if r.env == env]
        run_durs = [(r, _benign_duration_records(r), r.alerts) for r in eruns]

        for r, dur, al in run_durs:
            c = _count_bucket(al)
            n_act = int(dur["benign_actions"])
            benign_captures.append(
                {
                    "run_id": r.run_id,
                    "env": r.env,
                    "subnet": r.subnet,
                    "benign_minutes": dur["benign_minutes"],
                    "benign_hours": dur["benign_hours"],
                    "benign_actions": n_act,
                    "action_span_minutes": dur["action_span_minutes"],
                    "rate_per_hour": c["total"] / dur["benign_hours"],
                    "rate_per_1k_actions": 1000.0 * c["total"] / n_act,
                    **c,
                }
            )

        # Collect distinct rule titles in this environment's benign-only runs.
        titles = sorted({str(a.get("title") or "") for r in eruns for a in r.alerts})
        env_rule_rows: List[Dict[str, Any]] = []
        for title in titles:
            per_run_title = [
                (r, dur, [a for a in al if str(a.get("title") or "") == title])
                for r, dur, al in run_durs
            ]
            row = _summarize_rule_bucket(env, title, per_run_title)
            env_rule_rows.append(row)
            all_rule_rows.append(row)

        env_rule_rows.sort(key=lambda r: (-r["total"], r["rule_title"]))
        total_row = _summarize_rule_bucket(env, "TOTAL", run_durs)
        all_rule_rows.append(total_row)

        by_env_summary[env] = {
            "total": total_row,
            "rules": env_rule_rows,
        }

    attack_non_scenario = compute_attack_non_scenario(dataset)

    return {
        "analysis": "P2_false_alarms",
        "unit": "captures",
        "duration_source_field": DURATION_SOURCE_FIELD,
        "benign_action_count_rule": BENIGN_ACTION_COUNT_RULE,
        "poisson_interval_label": POISSON_INTERVAL_LABEL,
        "duration_note": (
            "Primary measure is false alarms per hour using baseline1_results.json['benign_minutes'] "
            "(60.0 min = 1.0 h per capture, 2.0 h per environment). Observed elapsed span from "
            "first to last entry in benign_actions.jsonl and false alarms per 1,000 benign actions "
            "(counting benign_actions.jsonl entries excluding 'pause' and 'resume') are reported alongside."
        ),
        "interval_note": (
            "The plan's unit is captures (2 benign-only captures per environment). Each capture's "
            "rate and the range across the 2 captures are the main interval figures; the pooled "
            "interval is retained strictly as the within-capture Poisson interval (ignores capture-to-capture variation)."
        ),
        "scoring_note": (
            "Per PLAN_ENV2.md sections 5 & 7, every alert in benign-only captures counts toward the "
            "false-positive total (including infrastructure-labelled alerts), while container processes, "
            "host processes, and infrastructure breakdowns (clause runtime_process vs gateway_dns) "
            "are reported alongside it. Gate automatic-action share is deferred to A8c."
        ),
        "benign_only_captures": benign_captures,
        "by_env": by_env_summary,
        "rule_rows": sorted(
            all_rule_rows,
            key=lambda r: (
                ENVS.index(r["env"]),
                1 if r["rule_title"] == "TOTAL" else 0,
                -r["total"],
                r["rule_title"],
            ),
        ),
        "attack_non_scenario": attack_non_scenario,
    }


def p2_to_csv_rows(p2_result: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Flatten benign-only P2 rule rows and env TOTAL rows into CSV dicts."""
    rows: List[Dict[str, Any]] = []
    for r in p2_result["rule_rows"]:
        cap_counts = "; ".join(f"{c['run_id']}:{c['total']}" for c in r["per_capture"])
        cap_rates_h = "; ".join(
            f"{c['run_id']}:{c['rate_per_hour']:.4f}" for c in r["per_capture"]
        )
        cap_rates_1k = "; ".join(
            f"{c['run_id']}:{c['rate_per_1k_actions']:.4f}" for c in r["per_capture"]
        )
        clauses_str = "; ".join(f"{k}:{v}" for k, v in r["infrastructure_clauses"].items())
        rows.append(
            {
                "env": r["env"],
                "rule_title": r["rule_title"],
                "hours": f"{r['hours']:.2f}",
                "benign_actions": r["benign_actions"],
                "action_span_hours": f"{r['action_span_hours']:.4f}",
                "total": r["total"],
                "rate_per_hour": f"{r['rate_per_hour']:.4f}",
                "capture_rates_per_hour": cap_rates_h,
                "rate_per_hour_capture_min": f"{r['rate_per_hour_capture_range'][0]:.4f}",
                "rate_per_hour_capture_max": f"{r['rate_per_hour_capture_range'][1]:.4f}",
                "within_capture_poisson_ci95_low": f"{r['within_capture_poisson_ci95'][0]:.4f}",
                "within_capture_poisson_ci95_high": f"{r['within_capture_poisson_ci95'][1]:.4f}",
                "rate_per_1k_actions": f"{r['rate_per_1k_actions']:.4f}",
                "capture_rates_per_1k_actions": cap_rates_1k,
                "rate_per_1k_actions_capture_min": f"{r['rate_per_1k_actions_capture_range'][0]:.4f}",
                "rate_per_1k_actions_capture_max": f"{r['rate_per_1k_actions_capture_range'][1]:.4f}",
                "rate_per_hour_action_span": (
                    ""
                    if r["rate_per_hour_action_span"] is None
                    else f"{r['rate_per_hour_action_span']:.4f}"
                ),
                "capture_mean_rate_per_hour": f"{r['capture_mean_rate_per_hour']:.4f}",
                "capture_sd_rate_per_hour": (
                    ""
                    if r["capture_sd_rate_per_hour"] is None
                    else f"{r['capture_sd_rate_per_hour']:.4f}"
                ),
                "capture_mean_rate_per_1k_actions": f"{r['capture_mean_rate_per_1k_actions']:.4f}",
                "capture_sd_rate_per_1k_actions": (
                    ""
                    if r["capture_sd_rate_per_1k_actions"] is None
                    else f"{r['capture_sd_rate_per_1k_actions']:.4f}"
                ),
                "container": r["container"],
                "container_rate_per_hour": f"{r['container_rate_per_hour']:.4f}",
                "container_rate_per_1k_actions": f"{r['container_rate_per_1k_actions']:.4f}",
                "host": r["host"],
                "host_rate_per_hour": f"{r['host_rate_per_hour']:.4f}",
                "host_rate_per_1k_actions": f"{r['host_rate_per_1k_actions']:.4f}",
                "infrastructure_total": r["infrastructure_total"],
                "infrastructure_container": r["infrastructure_container"],
                "infrastructure_host": r["infrastructure_host"],
                "infrastructure_clauses": clauses_str,
                "non_infrastructure_total": r["non_infrastructure_total"],
                "non_infrastructure_rate_per_hour": f"{r['non_infrastructure_rate_per_hour']:.4f}",
                "non_infrastructure_rate_per_1k_actions": (
                    f"{r['non_infrastructure_rate_per_1k_actions']:.4f}"
                ),
                "per_capture": cap_counts,
            }
        )
    return rows
