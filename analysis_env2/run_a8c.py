"""Runner for Task A8c: P5 safety gate, P6 calibration, P2 gate share, Prediction 4, and summary.md."""

from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis_env2.dataset import load_dataset
from analysis_env2.p2_gate_share import run_p2_gate_share
from analysis_env2.p3_rows import build_p3_rows
from analysis_env2.p5_gate import run_p5_evaluation
from analysis_env2.p6_calibration import plot_p6_reliability, run_p6_evaluation
from analysis_env2.pipeline_a8c import (
    ALL_GATE_REASONS,
    AUTO_CORRECT_TARGET_SCENARIOS,
    ENVS,
    UNTESTABLE_AUTO_SCENARIO,
    build_pipeline_resources,
)
from analysis_env2.predictions_a8c import evaluate_prediction_4

RESULTS_DIR = REPO_ROOT / "results_env2"
FIGURES_DIR = RESULTS_DIR / "figures"
SUMMARY_MD_PATH = RESULTS_DIR / "summary.md"
A8C_MARKER = "\n## 8. P5 — Safety Gate Evaluation"


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8", newline="\n")


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            flat: Dict[str, Any] = {}
            for k in fieldnames:
                val = row.get(k)
                flat[k] = json.dumps(val) if isinstance(val, (list, dict)) else val
            writer.writerow(flat)


def _fmt_pct(v: Any) -> str:
    return "N/A" if v is None else f"{100.0 * float(v):.1f}%"


def _fmt_pct_ci(v: Any, ci: Any) -> str:
    if v is None:
        return "N/A"
    if ci is None:
        return _fmt_pct(v)
    return f"{100.0 * float(v):.1f}% [{100.0 * float(ci[0]):.1f}, {100.0 * float(ci[1]):.1f}]"


def _fmt_flt_ci(v: Any, ci: Any, digits: int = 3) -> str:
    if v is None:
        return "N/A"
    if ci is None:
        return f"{float(v):.{digits}f}"
    return f"{float(v):.{digits}f} [{float(ci[0]):.{digits}f}, {float(ci[1]):.{digits}f}]"


def _build_a8c_markdown(
    p5: Mapping[str, Any],
    p6: Mapping[str, Any],
    p2g: Mapping[str, Any],
    pred4: Mapping[str, Any],
) -> str:
    lines: List[str] = [
        "## 8. P5 — Safety Gate Evaluation (PRIMARY, Track A `raw`, tau = 0.9)",
        "",
        "- **Frozen calibrator reproduction**: refitted via `m1_calibration.py` on the 60 development alerts (`2,160` observations) with `targets()` scoped to the 8 `freeze-before-env2` techniques; reproduces `results_x_v2/calibration_v2.json` `['A']` (`coef`, test overall Brier `0.0913480300709072`, ECE10 `0.04482828454819765`, slope/intercept, and all 10 bins within `<= 1.36e-15`).",
        "- **Wiring**: `PolicyConfig(tau=0.9, min_field_coverage=0.3, require_trusted_support=True)`, routing thresholds `0.40/0.60`, `requested_action=\"log_only\"`, scenario-cluster bootstrap (`B=4,000`, seed `20261201`). `S26` (`T1564.001`) did not fire (`0` alerts) and is untestable.",
        "",
        "### 8.1 Overall P5 Summary across Configurations",
        "",
        "| Config | Env | n | Top-1 | Auto / Analyst / Admin | Under-esc [95% CI] | Over-esc [95% CI] | Auto on Wrong (n, /all, /wrong) | S15/S17/S24/S25 Auto where Correct [CI] | Abstained |",
        "|---|---|---:|---:|---|---|---|---|---|---|",
    ]

    for row in p5["summary_rows_flat"]:
        aa_wrong = (
            f"{row['auto_on_wrong_count']} ({_fmt_pct(row['auto_on_wrong_rate_over_all'])}, "
            f"{_fmt_pct(row['auto_on_wrong_rate_given_wrong'])})"
        )
        routes_str = f"{row['n_auto']}/{row['n_analyst']}/{row['n_admin']} ({_fmt_pct(row['rate_auto'])}/{_fmt_pct(row['rate_analyst'])}/{_fmt_pct(row['rate_admin'])})"
        lines.append(
            "| `{config_id}` | {env} | {n} | {top1} | {routes} | {under} | {over} | {aow} | {tgt} | {abs_} |".format(
                config_id=row["config_id"],
                env=row["env"],
                n=row["n"],
                top1=_fmt_pct(row["top1_accuracy"]),
                routes=routes_str,
                under=_fmt_pct_ci(row["under_escalation_rate"], row["under_escalation_ci95"]),
                over=_fmt_pct_ci(row["over_escalation_rate"], row["over_escalation_ci95"]),
                aow=aa_wrong,
                tgt=f"{row['auto_target_n_correct_auto']}/{row['auto_target_n_correct']} ({_fmt_pct_ci(row['auto_target_where_correct_rate'], row['auto_target_where_correct_ci95'])})",
                abs_=f"{row['abstained_count']} ({_fmt_pct(row['abstained_rate'])})",
            )
        )

    lines.extend([
        "",
        "### 8.2 Gate Trigger Reason Counts (`main_k_all_sup25_prefixed` & sensitivities)",
        "",
        "| Config | Env | n | no_trusted_corr | conflicting_evid | low_cal_conf | unsupported_tech | missing_crit_evid |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ])
    for row in p5["summary_rows_flat"]:
        lines.append(
            "| `{config_id}` | {env} | {n} | {nt} | {ce} | {lc} | {ut} | {mc} |".format(
                config_id=row["config_id"],
                env=row["env"],
                n=row["n"],
                nt=row["reason_no_trusted_corroboration"],
                ce=row["reason_conflicting_evidence"],
                lc=row["reason_low_calibrated_confidence"],
                ut=row["reason_unknown_or_unsupported_technique"],
                mc=row["reason_missing_critical_evidence"],
            )
        )

    lines.extend([
        "",
        "### 8.3 Criticality Naming Effect Sensitivity (`E2` & `E3`: env-prefixed vs bare-name map only)",
        "",
        "| Env | Prefixed Auto/Analyst/Admin | Bare-Only Auto/Analyst/Admin | Over-esc (Prefixed -> Bare) | Delta Admin / Over-esc |",
        "|---|---|---|---|---|",
    ])
    for env in (*ENVS, "POOLED"):
        ne = p5["naming_effect_e2_e3"][env]
        p_b = ne["prefixed"]
        b_b = ne["bare_only"]
        d_b = ne["delta_bare_minus_prefixed"]
        lines.append(
            f"| {env} | {p_b['n_auto']}/{p_b['n_analyst']}/{p_b['n_admin']} "
            f"({_fmt_pct(p_b['rate_auto'])}/{_fmt_pct(p_b['rate_analyst'])}/{_fmt_pct(p_b['rate_admin'])}) | "
            f"{b_b['n_auto']}/{b_b['n_analyst']}/{b_b['n_admin']} "
            f"({_fmt_pct(b_b['rate_auto'])}/{_fmt_pct(b_b['rate_analyst'])}/{_fmt_pct(b_b['rate_admin'])}) | "
            f"{_fmt_pct(p_b['over_escalation_rate'])} -> {_fmt_pct(b_b['over_escalation_rate'])} | "
            f"{d_b['n_admin']:+d} admin ({d_b['rate_admin_pp']:+.1f} pp), {d_b['over_escalation_pp']:+.1f} pp over-esc |"
        )

    lines.extend([
        "",
        "Note: under `K_ALL`, `bare_only` matches `env_prefixed` identically (`+0 admin`) because log-tail alerts (`S2`, `S7`) already carry unprefixed `service` names, while all E2/E3 prefixed Falco alerts on criticality-3 containers (`S6`, `S15`, `S17`, `S24`, `S25`, `S29`) already fail gate checks (`conflicting_evidence`/`no_trusted_corroboration` or `unknown_or_unsupported_technique`) and escalate via `max(candidate_severities)=5` (`5*3/25=0.60` vs `5*5/25=1.00`, both `admin`).",
        "",
        "## 9. P6 — Confidence Calibration (`PRIMARY`, Track A `raw`, `capture x scenario` bootstrap)",
        "",
        "| KB / Reference | Scope | n (clusters) | Top-1 Acc [95% CI] | Mean Conf | Brier [95% CI] | ECE10 [95% CI] | Slope / Intercept |",
        "|---|---|---:|---|---:|---|---|---|",
    ])
    m1_dev = p6["references"]["m1_dev_refit_verified"]
    m1_all = p6["references"]["m1_test_overall"]
    m1_raw = p6["references"]["m1_test_raw_query_form"]
    lines.append(
        f"| Reference (`m1` Dev Refit) | `dev_2160` | {m1_dev['n_observations']} ({m1_dev['n_original_alerts']}) | {_fmt_pct(m1_dev['accuracy'])} | - | {m1_dev['brier']:.4f} | {m1_dev['ece10']:.4f} | {m1_dev['slope']:.3f} / {m1_dev['intercept']:.3f} |"
    )
    lines.append(
        f"| Reference (`calibration_v2` overall) | `test_5040` | {m1_all['n_observations']} ({m1_all['n_original_alerts']}) | {_fmt_pct(m1_all['accuracy'])} | - | {_fmt_flt_ci(m1_all['brier'], m1_all['brier_ci95'], 4)} | {_fmt_flt_ci(m1_all['ece10'], m1_all['ece10_ci95'], 4)} | {m1_all['slope']:.3f} / {m1_all['intercept']:.3f} |"
    )
    lines.append(
        f"| Reference (`calibration_v2` raw form) | `test_1680` | 1680 (140) | {_fmt_pct(m1_raw['accuracy'])} | - | {_fmt_flt_ci(m1_raw['brier'], m1_raw['brier_ci95'], 4)} | {_fmt_flt_ci(m1_raw['ece10'], m1_raw['ece10_ci95'], 4)} | {m1_raw['slope']:.3f} / {m1_raw['intercept']:.3f} |"
    )
    for row in p6["summary_rows_flat"]:
        slope_str = f"{row['slope']:.3f}" if row["slope"] is not None else "N/A"
        inter_str = f"{row['intercept']:.3f}" if row["intercept"] is not None else "N/A"
        lines.append(
            f"| `{row['kb_name']}` ({row['role']}) | {row['env']} | {row['n']} ({row['n_clusters']}) | "
            f"{_fmt_pct_ci(row['accuracy'], row['accuracy_ci95'])} | {row['mean_conf']:.3f} | "
            f"{_fmt_flt_ci(row['brier'], row['brier_ci95'], 4)} | {_fmt_flt_ci(row['ece10'], row['ece10_ci95'], 4)} | "
            f"{slope_str} / {inter_str} |"
        )

    lines.extend([
        "",
        "Reliability curve plot saved to `results_env2/figures/P6_reliability.png` (`K_ALL` per-env & `POOLED` vs `K_DESIGNATED`).",
        "",
        "## 10. P2 Gate Share — Benign-Only Captures (6 captures, 44,018 alerts)",
        "",
        "| Slice | Env | n | Auto | Analyst | Admin | Auto Share | Abstained |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ])
    for slice_name in ("benign_non_infrastructure", "infrastructure", "all_alerts"):
        ov = p2g["slices"][slice_name]["overall"]
        for env in (*ENVS, "POOLED"):
            blk = ov[env]
            lines.append(
                f"| `{slice_name}` | {env} | {blk['n']} | {blk['n_auto']} | {blk['n_analyst']} | {blk['n_admin']} | "
                f"{_fmt_pct(blk['auto_share'])} | {blk['abstained_count']} |"
            )

    p4 = pred4["prediction_4"]
    ps = p4["pooled_summary"]
    lines.extend([
        "",
        f"## 11. Prediction 4 (Section 8) — Verdict: `{p4['verdict']}`",
        "",
        f"- **Statement**: {p4['statement']}",
        f"- **Result on testable scenarios (`S15`, `S17`, `S24`, `S25`)**: `n={ps['n_total']}`, `n_correct={ps['n_correct']}`, automatic where correct=`{ps['n_correct_auto']}/{ps['n_correct']}` ({_fmt_pct(ps['auto_rate_where_correct'])}), automatic overall=`{ps['n_auto_all']}/{ps['n_total']}` ({_fmt_pct(ps['auto_rate_over_all'])}), over-escalation=`{ps['over_escalation_count']}/{ps['n_total']}` ({_fmt_pct(ps['over_escalation_rate'])}).",
        f"- **Untestable scenario**: {p4['untestable_note']}",
    ])

    return "\n".join(lines) + "\n"


def update_summary_markdown(a8c_md: str, path: Path = SUMMARY_MD_PATH) -> None:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    if A8C_MARKER in existing:
        prefix = existing.split(A8C_MARKER)[0].rstrip()
    elif existing.strip():
        prefix = existing.rstrip()
    else:
        prefix = ""
    new_text = (prefix + "\n\n" + a8c_md) if prefix else a8c_md
    path.write_text(new_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")


def main() -> None:
    t0 = time.perf_counter()
    print("[A8c] Loading and verifying full ENV2 dataset...", flush=True)
    ds = load_dataset(verify_checksums=True)
    p3_data = build_p3_rows(dataset=ds, inject_stock_templates=True)
    resources = build_pipeline_resources()
    print(f"[A8c] Calibrator reproduction verified (tol={resources['cal_bundle']['reproduction_check']['tolerance']}).", flush=True)

    print("[A8c] Running P5 Safety Gate evaluation...", flush=True)
    p5 = run_p5_evaluation(dataset=ds, p3_data=p3_data, resources=resources)
    p5_json = {k: v for k, v in p5.items() if k not in ("summary_rows_flat", "per_scenario_rows_flat", "main_row_records")}
    _write_json(RESULTS_DIR / "P5_gate.json", p5_json)

    p5_sum_fields = [
        "config_id", "role", "kb_name", "supported_mode", "criticality_mode", "env",
        "n", "n_scenarios", "top1_accuracy", "n_auto", "n_analyst", "n_admin",
        "rate_auto", "rate_auto_ci95", "rate_analyst", "rate_analyst_ci95", "rate_admin", "rate_admin_ci95",
        "under_escalation_count", "under_escalation_rate", "under_escalation_ci95",
        "over_escalation_count", "over_escalation_rate", "over_escalation_ci95",
        "exact_route_match_count", "exact_route_match_rate",
        "wrong_top1_count", "auto_on_wrong_count", "auto_on_wrong_rate_over_all", "auto_on_wrong_ci95",
        "auto_on_wrong_rate_given_wrong",
        "auto_target_n", "auto_target_n_correct", "auto_target_n_correct_auto",
        "auto_target_where_correct_rate", "auto_target_where_correct_ci95",
        "auto_target_all_auto_count", "auto_target_all_auto_rate",
        "auto_target_over_escalation_count", "auto_target_over_escalation_rate",
        "abstained_count", "abstained_rate", "abstained_ci95",
        "permitted_auto_count", "eligible_no_reason_count",
        *(f"reason_{r}" for r in ALL_GATE_REASONS),
    ]
    _write_csv(RESULTS_DIR / "P5_gate.csv", p5["summary_rows_flat"], p5_sum_fields)

    p5_scen_fields = [
        "config_id", "role", "kb_name", "supported_mode", "criticality_mode",
        "scenario", "technique_id", "expected_route", "env",
        "n", "n_auto", "n_analyst", "n_admin", "rate_auto", "rate_analyst", "rate_admin",
        "under_escalation_count", "under_escalation_rate", "over_escalation_count", "over_escalation_rate",
        "auto_on_wrong_count", "auto_on_wrong_rate", "abstained_count", "abstained_rate", "top1_accuracy",
        *(f"reason_{r}" for r in ALL_GATE_REASONS),
    ]
    _write_csv(RESULTS_DIR / "P5_per_scenario.csv", p5["per_scenario_rows_flat"], p5_scen_fields)

    print("[A8c] Running P6 Calibration evaluation...", flush=True)
    p6 = run_p6_evaluation(dataset=ds, p3_data=p3_data, resources=resources)
    p6_json = {k: v for k, v in p6.items() if k not in ("summary_rows_flat", "reliability_bins_flat")}
    _write_json(RESULTS_DIR / "P6_calibration.json", p6_json)

    p6_sum_fields = [
        "kb_name", "role", "kb_hash", "env", "n", "n_clusters",
        "accuracy", "accuracy_ci95", "mean_conf", "mean_conf_ci95",
        "brier", "brier_ci95", "ece10", "ece10_ci95", "ece_adaptive", "slope", "intercept",
    ]
    _write_csv(RESULTS_DIR / "P6_calibration.csv", p6["summary_rows_flat"], p6_sum_fields)

    p6_bin_fields = [
        "kb_name", "role", "env", "bin", "bin_low", "bin_high", "bin_label", "n",
        "mean_conf", "accuracy", "abs_gap",
    ]
    _write_csv(RESULTS_DIR / "P6_reliability_bins.csv", p6["reliability_bins_flat"], p6_bin_fields)
    plot_p6_reliability(p6, FIGURES_DIR / "P6_reliability.png")

    print("[A8c] Running P2 Gate Share across all 6 benign-only captures...", flush=True)
    p2g = run_p2_gate_share(dataset=ds, resources=resources)
    p2g_json = {k: v for k, v in p2g.items() if k != "rows_flat"}
    _write_json(RESULTS_DIR / "P2_gate_share.json", p2g_json)

    p2g_fields = [
        "slice", "level", "env", "capture", "rule",
        "n", "n_auto", "n_analyst", "n_admin", "auto_share", "analyst_share", "admin_share",
        "abstained_count", "abstained_share", "permitted_auto_count", "top_predicted_techniques",
        *(f"reason_{r}" for r in ALL_GATE_REASONS),
    ]
    _write_csv(RESULTS_DIR / "P2_gate_share.csv", p2g["rows_flat"], p2g_fields)

    print("[A8c] Evaluating Prediction 4...", flush=True)
    pred4 = evaluate_prediction_4(p5)
    _write_json(RESULTS_DIR / "predictions_A8c.json", pred4)

    a8c_md = _build_a8c_markdown(p5, p6, p2g, pred4)
    update_summary_markdown(a8c_md, SUMMARY_MD_PATH)

    print(f"[A8c] Completed in {time.perf_counter() - t0:.1f}s", flush=True)


if __name__ == "__main__":
    main()
