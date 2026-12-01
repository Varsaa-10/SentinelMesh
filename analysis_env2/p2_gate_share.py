"""P2 Gate Share evaluation across all alerts in the 6 benign-only captures (ENV2 A8c)."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from analysis_env2.dataset import LoadedDataset, load_dataset
from analysis_env2.p3_rows import ensure_stock_templates_loaded
from analysis_env2.pipeline_a8c import (
    ALL_GATE_REASONS,
    ENVS,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
)


def _summarize_gate_group(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    n = len(rows)
    if n == 0:
        return {
            "n": 0,
            "n_auto": 0,
            "n_analyst": 0,
            "n_admin": 0,
            "auto_share": None,
            "analyst_share": None,
            "admin_share": None,
            "abstained_count": 0,
            "abstained_share": None,
            "permitted_auto_count": 0,
            "reason_counts": {r: 0 for r in ALL_GATE_REASONS},
            "top_predicted_techniques": [],
        }

    n_auto = sum(1 for r in rows if r["route"] == "auto")
    n_analyst = sum(1 for r in rows if r["route"] == "analyst")
    n_admin = sum(1 for r in rows if r["route"] == "admin")
    n_abs = sum(1 for r in rows if r["abstained"])
    n_perm = sum(1 for r in rows if r["permitted"])
    reason_counts = {reason: sum(1 for r in rows if reason in r["decision_reason"]) for reason in ALL_GATE_REASONS}
    pred_counts = Counter(str(r["predicted_technique"]) for r in rows)

    return {
        "n": n,
        "n_auto": n_auto,
        "n_analyst": n_analyst,
        "n_admin": n_admin,
        "auto_share": n_auto / n,
        "analyst_share": n_analyst / n,
        "admin_share": n_admin / n,
        "abstained_count": n_abs,
        "abstained_share": n_abs / n,
        "permitted_auto_count": n_perm,
        "reason_counts": reason_counts,
        "top_predicted_techniques": [
            {"technique": t, "count": int(c)} for t, c in pred_counts.most_common(5)
        ],
    }


def run_p2_gate_share(
    *,
    dataset: Optional[LoadedDataset] = None,
    resources: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Run every alert in the 6 benign-only captures through the frozen SafePipeline wiring.

    Uses `FrozenPipelineEvaluator` for lossless caching over identical canonical pipeline
    inputs and maps every cached evaluation 1-for-1 back to all original benign-only alerts.
    """
    ensure_stock_templates_loaded()
    if dataset is None:
        dataset = load_dataset(verify_checksums=True)
    if resources is None:
        resources = build_pipeline_resources()

    k_all_hash = resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"]
    evaluator = FrozenPipelineEvaluator(
        ix=resources["ix_k_all"],
        cfg=resources["cfg_track_a"],
        calibrator=resources["calibrator"],
        supported_techniques=resources["supported_25"],
        severity_by_technique=resources["severity_by_technique"],
        criticality_by_service=resources["criticality_by_service_prefixed"],
        kb_version=f"K_ALL:{k_all_hash[:12]}",
    )

    benign_runs = [r for r in dataset.runs if r.run_type == "benign-only"]
    evaluated_rows: List[Dict[str, Any]] = []
    for run in benign_runs:
        for idx, alert in enumerate(run.alerts):
            ev = evaluator.evaluate_alert(alert)
            evaluated_rows.append(
                {
                    "row_id": f"{run.run_id}:{idx}",
                    "env": run.env,
                    "capture": run.run_id,
                    "attribution": str(alert.get("attribution") or "unattributed"),
                    "rule": str(alert.get("title") or ""),
                    "source": str(alert.get("source") or ""),
                    "rule_technique": alert.get("rule_technique"),
                    "service": ev["service_extracted"],
                    "predicted_technique": ev["predicted_technique"],
                    "confidence": float(ev["confidence"]),
                    "route": str(ev["routing_decision"]),
                    "abstained": bool(ev["abstained"]),
                    "permitted": bool(ev["permitted"]),
                    "decision_reason": list(ev["decision_reason"]),
                }
            )

    slices: Tuple[Tuple[str, Any], ...] = (
        ("benign_non_infrastructure", lambda r: r["attribution"] != "infrastructure"),
        ("infrastructure", lambda r: r["attribution"] == "infrastructure"),
        ("all_alerts", lambda r: True),
    )

    by_slice: Dict[str, Any] = {}
    csv_rows: List[Dict[str, Any]] = []

    for slice_name, pred_fn in slices:
        srows = [r for r in evaluated_rows if pred_fn(r)]
        overall_by_env: Dict[str, Any] = {}
        per_rule_by_env: Dict[str, Any] = {}
        per_capture: List[Dict[str, Any]] = []

        for env in (*ENVS, "POOLED"):
            erows = srows if env == "POOLED" else [r for r in srows if r["env"] == env]
            ov = _summarize_gate_group(erows)
            overall_by_env[env] = ov
            csv_rows.append(
                {
                    "slice": slice_name,
                    "level": "overall",
                    "env": env,
                    "capture": "ALL",
                    "rule": "__ALL__",
                    **{k: ov[k] for k in ("n", "n_auto", "n_analyst", "n_admin", "auto_share", "analyst_share", "admin_share", "abstained_count", "abstained_share", "permitted_auto_count")},
                    "top_predicted_techniques": ov["top_predicted_techniques"],
                    **{f"reason_{r}": ov["reason_counts"][r] for r in ALL_GATE_REASONS},
                }
            )

            rules = sorted({r["rule"] for r in erows})
            rule_map: Dict[str, Any] = {}
            for rule in rules:
                rrows = [r for r in erows if r["rule"] == rule]
                rs = _summarize_gate_group(rrows)
                rule_map[rule] = rs
                csv_rows.append(
                    {
                        "slice": slice_name,
                        "level": "per_rule",
                        "env": env,
                        "capture": "ALL",
                        "rule": rule,
                        **{k: rs[k] for k in ("n", "n_auto", "n_analyst", "n_admin", "auto_share", "analyst_share", "admin_share", "abstained_count", "abstained_share", "permitted_auto_count")},
                        "top_predicted_techniques": rs["top_predicted_techniques"],
                        **{f"reason_{r}": rs["reason_counts"][r] for r in ALL_GATE_REASONS},
                    }
                )
            per_rule_by_env[env] = rule_map

        for run in benign_runs:
            crows = [r for r in srows if r["capture"] == run.run_id]
            cs = _summarize_gate_group(crows)
            per_capture.append({"env": run.env, "capture": run.run_id, **cs})
            csv_rows.append(
                {
                    "slice": slice_name,
                    "level": "per_capture",
                    "env": run.env,
                    "capture": run.run_id,
                    "rule": "__ALL__",
                    **{k: cs[k] for k in ("n", "n_auto", "n_analyst", "n_admin", "auto_share", "analyst_share", "admin_share", "abstained_count", "abstained_share", "permitted_auto_count")},
                    "top_predicted_techniques": cs["top_predicted_techniques"],
                    **{f"reason_{r}": cs["reason_counts"][r] for r in ALL_GATE_REASONS},
                }
            )

        by_slice[slice_name] = {
            "overall": overall_by_env,
            "per_rule": per_rule_by_env,
            "per_capture": per_capture,
        }

    return {
        "metadata": {
            "analysis": "P2_gate_share",
            "kb": "K_ALL",
            "kb_hash": k_all_hash,
            "supported_techniques_count": len(resources["supported_25"]),
            "criticality_mode": "env_prefixed (host -> default 5)",
            "policy_config": {"tau": 0.9, "min_field_coverage": 0.3, "require_trusted_support": True},
            "n_benign_captures": len(benign_runs),
            "total_alerts_evaluated": len(evaluated_rows),
            "evaluator_cache_stats": dict(evaluator.stats),
        },
        "slices": by_slice,
        "rows_flat": csv_rows,
    }
