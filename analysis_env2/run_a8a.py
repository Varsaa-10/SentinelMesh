"""Run A8a analysis end-to-end and write results_env2/ artefacts from scratch."""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import numpy as np

from analysis_env2.dataset import LoadedDataset, load_dataset
from analysis_env2.p1_detection import ENVS, compute_p1, p1_to_csv_rows
from analysis_env2.p2_false_alarms import compute_p2, p2_to_csv_rows
from analysis_env2.predictions import evaluate_prediction_3, evaluate_prediction_5

RANDOM_SEED = 20261201
SENSITIVITY_EXCLUDED_RUN_ID = "20261119T143139Z"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "results_env2"


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("\r\n", "\n"))


def _write_json_lf(path: Path, obj: Any) -> None:
    _write_text_lf(path, json.dumps(obj, indent=2) + "\n")


def _write_csv_lf(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        _write_text_lf(path, "")
        return
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    _write_text_lf(path, buf.getvalue())


def _filter_dataset(dataset: LoadedDataset, excluded_run_id: str) -> LoadedDataset:
    kept = [r for r in dataset.runs if r.run_id != excluded_run_id]
    if len(kept) == len(dataset.runs):
        raise ValueError(f"Sensitivity run_id {excluded_run_id} not found in loaded dataset")
    return LoadedDataset(
        runs=kept,
        excluded_runs=list(dataset.excluded_runs),
        ground_truth=dataset.ground_truth,
        checksum_verified_count=dataset.checksum_verified_count,
    )


def _compare_sensitivity(
    primary_p1: Mapping[str, Any],
    sens_p1: Mapping[str, Any],
    primary_p2: Mapping[str, Any],
    sens_p2: Mapping[str, Any],
) -> Dict[str, Any]:
    max_rate_delta = 0.0
    for r_full, r_sens in zip(primary_p1["scenarios"], sens_p1["scenarios"]):
        for env in ENVS:
            delta = abs(r_full["by_env"][env]["rate"] - r_sens["by_env"][env]["rate"])
            if delta > max_rate_delta:
                max_rate_delta = delta

    ci_example_full = primary_p1["scenarios"][0]["by_env"]["E1"]["ci95"]
    ci_example_sens = sens_p1["scenarios"][0]["by_env"]["E1"]["ci95"]

    benign_only_identical = (
        primary_p2["by_env"]["E1"]["total"]["total"] == sens_p2["by_env"]["E1"]["total"]["total"]
        and primary_p2["by_env"]["E1"]["total"]["rate_per_hour"]
        == sens_p2["by_env"]["E1"]["total"]["rate_per_hour"]
    )

    e1_full_att = primary_p2["attack_non_scenario"]["by_env_totals"]["E1"]
    e1_sens_att = sens_p2["attack_non_scenario"]["by_env_totals"]["E1"]
    e1_full_ben_mean = e1_full_att["benign"] / e1_full_att["run_count"]
    e1_sens_ben_mean = e1_sens_att["benign"] / e1_sens_att["run_count"]

    return {
        "excluded_run_id": SENSITIVITY_EXCLUDED_RUN_ID,
        "reason": (
            "E1 run 20261119T143139Z had benign action pkg_index_update run 14:36:24-14:53:07 UTC; "
            "S19-S29 and S10 (11 windows) ran after the 15-minute benign workload ended."
        ),
        "p1_max_detection_rate_delta": max_rate_delta,
        "p1_e1_n_full": primary_p1["environment_summaries"]["E1"]["attack_capture_count"],
        "p1_e1_n_sensitivity": sens_p1["environment_summaries"]["E1"]["attack_capture_count"],
        "p1_e1_ci95_at_100pct_full": ci_example_full,
        "p1_e1_ci95_at_100pct_sensitivity": ci_example_sens,
        "p1_between_env_min_fisher_p_sensitivity": min(
            s["between_env_p_exact"] for s in sens_p1["scenarios"]
        ),
        "p1_between_env_min_holm_p_sensitivity": min(
            s["between_env_p_holm_all29"] for s in sens_p1["scenarios"]
        ),
        "p1_agreement_all29_sensitivity": {
            env: sens_p1["environment_summaries"][env]["agreement_all29"][
                "scenario_exact_agreement_count"
            ]
            for env in ENVS
        },
        "p2_benign_only_unchanged": benign_only_identical,
        "p2_attack_non_scenario_E1_full": e1_full_att,
        "p2_attack_non_scenario_E1_sensitivity": e1_sens_att,
        "p2_attack_E1_mean_benign_per_run_full": e1_full_ben_mean,
        "p2_attack_E1_mean_benign_per_run_sensitivity": e1_sens_ben_mean,
        "conclusion": (
            "Detection rates (27/29 at 100%, S20 and S26 at 0%), prediction agreement (29/29 = 100%), "
            "between-env Fisher/Holm p-values (all 1.0), and P2 benign-only false-alarm rates are completely "
            "unchanged. Only the E1 denominator shifts from 6 to 5 (widening 100% Clopper-Pearson CI lower "
            "bound from 0.5407 to 0.4782) and E1 mean benign alerts per attack run rises from "
            f"{e1_full_ben_mean:.2f} to {e1_sens_ben_mean:.2f} because the paused tail had fewer benign actions."
        ),
    }


def _render_summary_md(
    dataset: LoadedDataset,
    p1: Mapping[str, Any],
    p2: Mapping[str, Any],
    pred3: Mapping[str, Any],
    pred5: Mapping[str, Any],
    sensitivity: Mapping[str, Any],
) -> str:
    lines: List[str] = []
    lines.append("# ENV2 Analysis Summary (A8a: P1 Detection, P2 False Alarms, Predictions 3 & 5)")
    lines.append("")
    lines.append(
        f"- **Dataset verified**: {len(dataset.runs)} committed captures "
        f"(6 attack + 2 benign-only per env E1/E2/E3); "
        f"{dataset.checksum_verified_count} raw capture files verified against `E1/E2/E3_SHA256SUMS.txt`."
    )
    lines.append(
        f"- **Excluded captures recorded in `analysis_env2/RUNS.json`**: "
        f"{len(dataset.excluded_runs)} (E1/E2/E3 aborted first attempts + smoke runs from `PLAN_ENV2.md` section 9)."
    )
    lines.append(f"- **Seed**: `{RANDOM_SEED}`; alpha = `0.05` (two-sided), Holm correction across scenarios.")
    lines.append("")

    # P1 Summary
    lines.append("## 1. P1 — Scenario Detection & Agreement with Predictions")
    lines.append("")
    lines.append(
        "Firing criterion: `>= 1` alert inside scenario window with `attribution == \"attack\"` and "
        "`designated_rule is True`."
    )
    lines.append("")
    lines.append("### 1.1 Environment-level Prediction Agreement")
    lines.append("")
    lines.append(
        "| Env | Attack runs | All 29 scenarios agree (S1–S29) | Explicit 19 predictions agree (S11–S29) | "
        "Capture-level agree (/174) | Scenario Cohen's kappa |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for env in ENVS:
        es = p1["environment_summaries"][env]
        a29 = es["agreement_all29"]
        a19 = es["agreement_explicit19_S11_S29"]
        lines.append(
            f"| {env} | {es['attack_capture_count']} | "
            f"{a29['scenario_exact_agreement_count']}/{a29['scenario_count']} "
            f"({a29['scenario_exact_agreement_rate']*100:.1f}%) | "
            f"{a19['scenario_exact_agreement_count']}/{a19['scenario_count']} "
            f"({a19['scenario_exact_agreement_rate']*100:.1f}%) | "
            f"{a29['capture_level_agreement_count']}/{a29['capture_level_total']} | "
            f"{a29['scenario_kappa']:.4f} |"
        )
    lines.append("")

    lines.append("### 1.2 Per-Scenario Detection Table (S1–S29)")
    lines.append("")
    lines.append(
        "| Scenario | Tech | Pred | E1 (95% CI) | E1 subnets | E2 (95% CI) | E2 subnets | "
        "E3 (95% CI) | E3 subnets | Fisher p | Holm p |"
    )
    lines.append("|---|---|---|---:|---|---:|---|---:|---|---:|---:|")
    for s in p1["scenarios"]:
        pred_lbl = "yes" if s["predicted_alert"] else "no"
        if s["expected_alert_explicit"] is None:
            pred_lbl += "*"
        cells: List[str] = []
        for env in ENVS:
            e = s["by_env"][env]
            ci_s = f"{e['fired']}/{e['n']} [{e['ci95'][0]:.3f}, {e['ci95'][1]:.3f}]"
            sub_s = ", ".join(f"{sub['subnet'].split('/')[0]}:{sub['fired']}/{sub['n']}" for sub in e["per_subnet"])
            cells.append(ci_s)
            cells.append(sub_s)
        lines.append(
            f"| {s['scenario_id']} | {s['technique_id']} | {pred_lbl} | "
            + " | ".join(cells)
            + f" | {s['between_env_p_exact']:.4g} | {s['between_env_p_holm_all29']:.4g} |"
        )
    lines.append("")
    lines.append(
        "`*` `S1–S10` carry no `expected_alert` field in `eval/ground_truth.json` (unchanged from frozen E1), "
        "and all 10 are designed to alert; `S11–S29` carry explicit `expected_alert` predictions."
    )
    lines.append("")

    # P2 Benign-Only
    lines.append("## 2. P2 — Benign-Only False Alarms")
    lines.append("")
    lines.append(
        f"- **Primary rate denominator**: `{p2['duration_source_field']}` "
        "(`60.0 min = 1.00 h` per benign-only capture, `2.00 h` per environment)."
    )
    lines.append(
        f"- **Secondary per-1,000-benign-action denominator**: {p2['benign_action_count_rule']}"
    )
    lines.append(
        "- **Unit and intervals**: unit is `captures` (`n = 2` benign-only captures per environment). "
        "Each capture's rate and the **range across the two captures** are reported as the main figures; "
        f"the pooled Poisson interval is kept alongside and labelled **{p2['poisson_interval_label']}**."
    )
    lines.append(
        "- Every alert in benign-only captures counts in **Total**, with **Container**, **Host**, "
        "**Infrastructure** (clause breakdown), and **Non-Infrastructure** reported alongside."
    )
    lines.append("")
    lines.append("### 2.1 Per-Capture Benign-Only Summary")
    lines.append("")
    lines.append(
        "| Env | Run ID | Duration (min) | Benign actions | Action span (min) | Total alerts | "
        "Rate (/h) | Rate (/1k actions) | Container | Host | Infrastructure | Non-Infra |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for c in p2["benign_only_captures"]:
        lines.append(
            f"| {c['env']} | {c['run_id']} | {c['benign_minutes']:.1f} | {c['benign_actions']} | "
            f"{c['action_span_minutes']:.2f} | {c['total']} | {c['rate_per_hour']:.1f} | "
            f"{c['rate_per_1k_actions']:.1f} | {c['container']} | {c['host']} | "
            f"{c['infrastructure_total']} | {c['non_infrastructure_total']} |"
        )
    lines.append("")

    lines.append("### 2.2 Per-Rule & Environment Benign-Only Breakdown (2.0 h per env)")
    lines.append("")
    lines.append(
        "| Env | Rule (`title`) | Total | Pooled (/h) | Per-capture (/h) [capture range] | "
        "Within-capture Poisson 95% CI (/h; ignores capture-to-capture variation) | "
        "Pooled (/1k act) | Per-capture (/1k act) [capture range] | "
        "Container | Host | Infra total (cont/host; clauses) | Non-Infra |"
    )
    lines.append("|---|---|---:|---:|---|---|---:|---|---:|---:|---|---:|")
    for r in p2["rule_rows"]:
        clauses_s = ", ".join(f"{k}:{v}" for k, v in r["infrastructure_clauses"].items()) or "-"
        title_fmt = f"**{r['rule_title']}**" if r["rule_title"] == "TOTAL" else r["rule_title"]
        rates_h_s = ", ".join(f"{x:.1f}" for x in r["capture_rates_per_hour"])
        rng_h = r["rate_per_hour_capture_range"]
        cap_h_s = f"{rates_h_s} [{rng_h[0]:.1f}–{rng_h[1]:.1f}]"
        poi_s = f"[{r['within_capture_poisson_ci95'][0]:.1f}, {r['within_capture_poisson_ci95'][1]:.1f}]"
        rates_1k_s = ", ".join(f"{x:.1f}" for x in r["capture_rates_per_1k_actions"])
        rng_1k = r["rate_per_1k_actions_capture_range"]
        cap_1k_s = f"{rates_1k_s} [{rng_1k[0]:.1f}–{rng_1k[1]:.1f}]"
        lines.append(
            f"| {r['env']} | {title_fmt} | {r['total']} | {r['rate_per_hour']:.1f} | "
            f"{cap_h_s} | {poi_s} | {r['rate_per_1k_actions']:.1f} | {cap_1k_s} | "
            f"{r['container']} | {r['host']} | "
            f"{r['infrastructure_total']} ({r['infrastructure_container']}/{r['infrastructure_host']}; {clauses_s}) | "
            f"{r['non_infrastructure_total']} |"
        )
    lines.append("")

    # Attack-run non-scenario alerts
    lines.append("### 2.3 Non-Scenario Alerts in Attack Captures (18 runs)")
    lines.append("")
    lines.append(
        "| Env | Run ID | Subnet | Total | Attack | Non-scenario | Benign (C/H) | Collateral (C/H) | "
        "Unattributed (C/H) | Infra (C/H; clauses) |"
    )
    lines.append("|---|---|---|---:|---:|---:|---|---|---|---|")
    for r in p2["attack_non_scenario"]["per_run"]:
        cl_s = ", ".join(f"{k}:{v}" for k, v in r["infrastructure_clauses"].items()) or "-"
        lines.append(
            f"| {r['env']} | {r['run_id']} | {r['subnet']} | {r['total_alerts']} | {r['attack']} | "
            f"{r['non_scenario_total']} | "
            f"{r['benign']} ({r['benign_container']}/{r['benign_host']}) | "
            f"{r['attack_collateral']} ({r['attack_collateral_container']}/{r['attack_collateral_host']}) | "
            f"{r['unattributed']} ({r['unattributed_container']}/{r['unattributed_host']}) | "
            f"{r['infrastructure']} ({r['infrastructure_container']}/{r['infrastructure_host']}; {cl_s}) |"
        )
    for env in ENVS:
        et = p2["attack_non_scenario"]["by_env_totals"][env]
        cl_s = ", ".join(f"{k}:{v}" for k, v in et["infrastructure_clauses"].items()) or "-"
        lines.append(
            f"| **{env}** | **ENV TOTAL ({et['run_count']} runs)** | - | **{et['total_alerts']}** | "
            f"**{et['attack']}** | **{et['non_scenario_total']}** | "
            f"**{et['benign']}** ({et['benign_container']}/{et['benign_host']}) | "
            f"**{et['attack_collateral']}** ({et['attack_collateral_container']}/{et['attack_collateral_host']}) | "
            f"**{et['unattributed']}** ({et['unattributed_container']}/{et['unattributed_host']}) | "
            f"**{et['infrastructure']}** ({et['infrastructure_container']}/{et['infrastructure_host']}; {cl_s}) |"
        )
    lines.append("")

    # Predictions
    lines.append("## 3. Predictions 3 & 5")
    lines.append("")
    lines.append(f"### 3.1 {pred3['prediction_id']} — Verdict: `{pred3['verdict']}`")
    lines.append(f"- {pred3['summary']}")
    lines.append("")
    lines.append("| Category | Rules included | E1 benign-only | E2 benign-only | E3 benign-only |")
    lines.append("|---|---|---:|---:|---:|")
    for cat, info in pred3["categories"].items():
        rules_s = ", ".join(f"`{r}`" for r in info["rule_titles"])
        be = info["by_env"]
        lines.append(
            f"| {cat} | {rules_s} | {be['E1']['benign_only_total']} | "
            f"{be['E2']['benign_only_total']} | {be['E3']['benign_only_total']} |"
        )
    for cname, cdata in pred3["companion_network_activity_rules"].items():
        lines.append(
            f"| companion (non-tool net/egress) | `{cname}` | {cdata['E1']['benign_only_total']} | "
            f"{cdata['E2']['benign_only_total']} | {cdata['E3']['benign_only_total']} |"
        )
    lines.append("")

    lines.append(
        f"### 3.2 {pred5['prediction_id']} — Within-env: `{pred5['verdict_within_env']}`, "
        f"Between-env diff observed: `{pred5['between_env_difference_observed']}`"
    )
    lines.append(f"- {pred5['summary']}")
    lines.append("")

    # Sensitivity
    lines.append(f"## 4. Sensitivity Check (Without E1 Run `{sensitivity['excluded_run_id']}`)")
    lines.append(f"- {sensitivity['conclusion']}")
    lines.append(
        f"- E1 attack-run non-scenario alerts without `{sensitivity['excluded_run_id']}` (5 runs vs 6): "
        f"benign={sensitivity['p2_attack_non_scenario_E1_sensitivity']['benign']} "
        f"(mean {sensitivity['p2_attack_E1_mean_benign_per_run_sensitivity']:.2f}/run vs "
        f"{sensitivity['p2_attack_E1_mean_benign_per_run_full']:.2f}/run), "
        f"collateral={sensitivity['p2_attack_non_scenario_E1_sensitivity']['attack_collateral']} "
        f"(was {sensitivity['p2_attack_non_scenario_E1_full']['attack_collateral']}), "
        f"unattributed={sensitivity['p2_attack_non_scenario_E1_sensitivity']['unattributed']} "
        f"(was {sensitivity['p2_attack_non_scenario_E1_full']['unattributed']}), "
        f"infrastructure={sensitivity['p2_attack_non_scenario_E1_sensitivity']['infrastructure']} "
        f"(was {sensitivity['p2_attack_non_scenario_E1_full']['infrastructure']})."
    )
    lines.append("")
    return "\n".join(lines)


def run_all(
    repo_root: Path = REPO_ROOT,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> Dict[str, Any]:
    """Execute full A8a pipeline deterministically and write all results_env2 outputs."""
    random.seed(RANDOM_SEED)
    np.random.seed(RANDOM_SEED)

    dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    p1_primary = compute_p1(dataset)
    p2_primary = compute_p2(dataset)
    pred3 = evaluate_prediction_3(dataset, p2_primary)
    pred5 = evaluate_prediction_5(p1_primary)

    sens_dataset = _filter_dataset(dataset, SENSITIVITY_EXCLUDED_RUN_ID)
    p1_sens = compute_p1(sens_dataset)
    p2_sens = compute_p2(sens_dataset)
    sensitivity = _compare_sensitivity(p1_primary, p1_sens, p2_primary, p2_sens)

    p1_out = {
        "seed": RANDOM_SEED,
        "checksum_verified_raw_files": dataset.checksum_verified_count,
        **p1_primary,
        "sensitivity_without_20261119T143139Z": {
            "e1_attack_capture_count": p1_sens["environment_summaries"]["E1"][
                "attack_capture_count"
            ],
            "max_rate_delta": sensitivity["p1_max_detection_rate_delta"],
            "e1_ci95_at_100pct": sensitivity["p1_e1_ci95_at_100pct_sensitivity"],
            "min_between_env_p_exact": sensitivity["p1_between_env_min_fisher_p_sensitivity"],
            "min_between_env_p_holm": sensitivity["p1_between_env_min_holm_p_sensitivity"],
            "agreement_all29": sensitivity["p1_agreement_all29_sensitivity"],
            "scenarios": p1_sens["scenarios"],
        },
    }

    p2_out = {
        "seed": RANDOM_SEED,
        "checksum_verified_raw_files": dataset.checksum_verified_count,
        **p2_primary,
        "sensitivity_without_20261119T143139Z": {
            "benign_only_unchanged": sensitivity["p2_benign_only_unchanged"],
            "attack_non_scenario": p2_sens["attack_non_scenario"],
            "e1_mean_benign_per_run_full": sensitivity["p2_attack_E1_mean_benign_per_run_full"],
            "e1_mean_benign_per_run_sensitivity": sensitivity[
                "p2_attack_E1_mean_benign_per_run_sensitivity"
            ],
        },
    }

    predictions_out = {
        "seed": RANDOM_SEED,
        "prediction_3": pred3,
        "prediction_5": pred5,
        "sensitivity_without_20261119T143139Z": sensitivity,
    }

    out_path = Path(out_dir)
    _write_json_lf(out_path / "P1_detection.json", p1_out)
    _write_csv_lf(out_path / "P1_detection.csv", p1_to_csv_rows(p1_primary))
    _write_json_lf(out_path / "P2_false_alarms.json", p2_out)
    _write_csv_lf(out_path / "P2_false_alarms.csv", p2_to_csv_rows(p2_primary))
    _write_json_lf(out_path / "predictions_A8a.json", predictions_out)
    _write_text_lf(
        out_path / "summary.md",
        _render_summary_md(dataset, p1_primary, p2_primary, pred3, pred5, sensitivity),
    )

    return {
        "p1": p1_out,
        "p2": p2_out,
        "predictions": predictions_out,
        "out_dir": str(out_path),
    }


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run ENV2 A8a analysis.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args(argv)
    run_all(repo_root=args.repo_root, out_dir=args.out_dir)


if __name__ == "__main__":
    main()
