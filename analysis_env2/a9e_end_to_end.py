"""Task A9e exploratory end-to-end summary, S10 graph reconstruction, coverage heatmap,
Supplementary Table S9, and A9c self-consistent derived severity/criticality follow-up.

Reads committed ENV2 captures and P1-P5/A9b/A9c outputs without modifying frozen items
or capture files. Writes results_env2/A9e_*.{json,csv} and S9_scenarios.{csv,tex}.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

from graph.pipeline import run_pipeline  # noqa: E402
from sentinelmesh_x.retrieval import rank_dahr  # noqa: E402
from sentinelmesh_x.safety import SEV_ORDER  # noqa: E402

from analysis_env2.a9c_helpers import (  # noqa: E402
    derive_all_scenario_values,
    eval_gate_records_with_risk,
    evaluate_gate_quality_slice,
)
from analysis_env2.dataset import LoadedDataset, load_dataset  # noqa: E402
from analysis_env2.p3_rows import ENVS, build_p3_rows, ensure_stock_templates_loaded  # noqa: E402
from analysis_env2.p5_gate import _summarize_slice  # noqa: E402
from analysis_env2.pipeline_a8c import FrozenPipelineEvaluator, build_pipeline_resources  # noqa: E402
from analysis_env2.stats_utils import BOOT_DRAWS_DEFAULT, BOOT_SEED_DEFAULT  # noqa: E402

RESULTS_DIR = REPO_ROOT / "results_env2"
EXPECTED_S10_CHAIN: Tuple[str, ...] = ("T1190", "T1078", "T1212", "T1003.008", "T1041")
EXP_S10_LIST: List[str] = list(EXPECTED_S10_CHAIN)


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8", newline="\n")


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            flat: Dict[str, Any] = {}
            for k in fieldnames:
                v = row.get(k)
                flat[k] = json.dumps(v) if isinstance(v, (list, dict)) else v
            writer.writerow(flat)


def _tex_escape(s: Any) -> str:
    text = str(s)
    # Remove markdown inline code backticks cleanly before LaTeX escaping
    text = text.replace("`", "")
    repl = (
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
        ("|", r"\textbar{}"),
    )
    for k, v in repl:
        text = text.replace(k, v)
    return text


def evaluate_s10_graph_reconstruction(
    *,
    dataset: LoadedDataset,
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
) -> Dict[str, Any]:
    """Run unchanged Phase-1 graph.pipeline.run_pipeline on S10 PRIMARY alerts per attack capture."""
    ensure_stock_templates_loaded()
    attack_runs = [r for r in dataset.runs if r.run_type == "attack"]
    cfg_a = resources["cfg_track_a"]
    kb_configs = (
        ("K_ALL", resources["ix_k_all"]),
        ("K_DESIGNATED", resources["ix_k_designated"]),
    )

    by_kb: Dict[str, Any] = {}
    summary_rows: List[Dict[str, Any]] = []
    capture_rows: List[Dict[str, Any]] = []

    for kb_label, ix in kb_configs:
        per_cap: List[Dict[str, Any]] = []
        for run in attack_runs:
            s10_rows = [r for r in primary_rows if r["capture"] == run.run_id and r["scenario"] == "S10"]
            alerts_chain: List[Dict[str, Any]] = []
            rag_results: List[Dict[str, Any]] = []
            stage_hits = 0
            first_pred_by_stage: Dict[str, Tuple[str, str]] = {}
            stage_order: List[str] = []

            for r in s10_rows:
                rk = rank_dahr(ix, str(r["queries"]["raw"]), r["alert"], cfg_a)
                pred = str(rk.ids[0])
                truth = str(r["truth"])
                comp = str(r.get("component_scenario") or "")
                if pred == truth:
                    stage_hits += 1
                if comp and comp not in first_pred_by_stage:
                    first_pred_by_stage[comp] = (pred, truth)
                    stage_order.append(comp)
                alerts_chain.append(r["alert"])
                rag_results.append(
                    {
                        "predicted_technique": pred,
                        "confidence": {"composite": float(rk.scores[0])},
                    }
                )

            graph_dict = run_pipeline(alerts_chain, rag_results=rag_results)
            paths = graph_dict.get("paths", []) or []
            s10_paths = [p for p in paths if p.get("scenario_id") == "S10"]
            seqs = [list(p.get("technique_sequence") or []) for p in (s10_paths or paths)]
            ordered_5of5 = any(sq == EXP_S10_LIST for sq in seqs)
            uniq_hits = sum(1 for st in stage_order if first_pred_by_stage[st][0] == first_pred_by_stage[st][1])

            rec = {
                "kb": kb_label,
                "env": run.env,
                "capture": run.run_id,
                "n_s10_alerts": len(s10_rows),
                "stage_alerts_correct": stage_hits,
                "unique_stages_total": len(stage_order),
                "unique_stages_correct": uniq_hits,
                "reconstructed_sequences": seqs,
                "chain_5of5_exact_ordered": bool(ordered_5of5),
            }
            per_cap.append(rec)
            capture_rows.append(rec)

        env_summary: Dict[str, Any] = {}
        for env in (*ENVS, "POOLED"):
            sub = per_cap if env == "POOLED" else [c for c in per_cap if c["env"] == env]
            n_cap = len(sub)
            n_5of5 = sum(1 for c in sub if c["chain_5of5_exact_ordered"])
            tot_al = sum(c["n_s10_alerts"] for c in sub)
            ok_al = sum(c["stage_alerts_correct"] for c in sub)
            tot_uniq = sum(c["unique_stages_total"] for c in sub)
            ok_uniq = sum(c["unique_stages_correct"] for c in sub)
            s_row = {
                "kb": kb_label,
                "env": env,
                "captures_total": n_cap,
                "captures_5of5_count": n_5of5,
                "captures_5of5_rate": n_5of5 / n_cap if n_cap else None,
                "stage_alerts_total": tot_al,
                "stage_alerts_correct": ok_al,
                "stage_alerts_correct_rate": ok_al / tot_al if tot_al else None,
                "unique_stages_total": tot_uniq,
                "unique_stages_correct": ok_uniq,
                "unique_stages_correct_rate": ok_uniq / tot_uniq if tot_uniq else None,
            }
            env_summary[env] = s_row
            summary_rows.append(s_row)

        by_kb[kb_label] = {"by_env": env_summary, "captures": per_cap}

    return {
        "expected_chain": EXP_S10_LIST,
        "by_kb": by_kb,
        "summary_rows": summary_rows,
        "capture_rows": capture_rows,
    }


def build_coverage_heatmap(
    *,
    ground_truth: Mapping[str, Any],
    p1_data: Mapping[str, Any],
) -> Dict[str, Any]:
    """Build 25-technique x 3-env detection matrix and ATT&CK tactic x env coverage heatmap."""
    gt_scenarios = ground_truth["scenarios"]
    p1_by_sc = {sc["scenario_id"]: sc for sc in p1_data["scenarios"]}

    # Collect study techniques (excluding composite S10) mapped to scenarios and single unique tactic each
    tech_meta: Dict[str, Dict[str, Any]] = {}
    for sid in sorted((s for s in gt_scenarios if s != "S10"), key=lambda x: int(x[1:])):
        m = gt_scenarios[sid]
        tid = str(m["technique_id"])
        sc_p1 = p1_by_sc[sid]
        ent = tech_meta.setdefault(
            tid,
            {
                "technique_id": tid,
                "technique_name": str(m["technique_name"]),
                "tactic": str(m["tactic"]),
                "scenarios": [],
                "expected_alert_bools": [],
                "by_env": {e: {"fired": 0, "possible": 0, "per_scenario_fired": []} for e in ENVS},
            },
        )
        if ent["tactic"] != str(m["tactic"]):
            raise ValueError(f"Technique {tid} spans multiple tactics: {ent['tactic']} vs {m['tactic']}")
        ent["scenarios"].append(sid)
        exp_flag = sc_p1.get("expected_alert_explicit")
        if exp_flag is None:
            exp_flag = bool(sc_p1.get("predicted_alert"))
        ent["expected_alert_bools"].append(bool(exp_flag))
        for e in ENVS:
            e_info = sc_p1["by_env"][e]
            ent["by_env"][e]["fired"] += int(e_info["fired"])
            ent["by_env"][e]["possible"] += int(e_info["n"])
            ent["by_env"][e]["per_scenario_fired"].append(int(e_info["fired"]))

    tech_rows: List[Dict[str, Any]] = []
    for tid in sorted(tech_meta.keys()):
        ent = tech_meta[tid]
        row: Dict[str, Any] = {
            "technique_id": tid,
            "technique_name": ent["technique_name"],
            "tactic": ent["tactic"],
            "scenarios": ",".join(ent["scenarios"]),
            "n_scenarios": len(ent["scenarios"]),
            "expected_alert": "yes" if all(ent["expected_alert_bools"]) else "no",
        }
        pool_fired = 0
        pool_possible = 0
        for e in ENVS:
            f_cnt = ent["by_env"][e]["fired"]
            p_cnt = ent["by_env"][e]["possible"]
            per_sc = ent["by_env"][e]["per_scenario_fired"]
            # If every scenario for the technique fired 6/6, status_6of6 is "6/6"; if 0, "0/6"
            all_6 = all(v == 6 for v in per_sc)
            none_0 = all(v == 0 for v in per_sc)
            if all_6:
                st = "6/6"
            elif none_0:
                st = "0/6"
            else:
                st = f"{f_cnt}/{p_cnt}"
            row[f"{e}_detected_captures"] = f_cnt
            row[f"{e}_total_captures"] = p_cnt
            row[f"{e}_status"] = st
            row[f"{e}_detected_bool"] = int(f_cnt > 0)
            pool_fired += f_cnt
            pool_possible += p_cnt
        row["POOLED_detected_captures"] = pool_fired
        row["POOLED_total_captures"] = pool_possible
        row["POOLED_status"] = "18/18" if pool_fired == pool_possible else f"{pool_fired}/{pool_possible}"
        row["detected_any_6of6"] = int(pool_fired > 0)
        tech_rows.append(row)

    # Tactic-level heatmap (11 ATT&CK tactics covering 25 unique study techniques)
    by_tactic: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for tr in tech_rows:
        by_tactic[tr["tactic"]].append(tr)

    tactic_rows: List[Dict[str, Any]] = []
    for tac in sorted(by_tactic.keys()):
        tlist = by_tactic[tac]
        scens = [s for tr in tlist for s in tr["scenarios"].split(",")]
        scens.sort(key=lambda s: int(s[1:]))
        row = {
            "tactic": tac,
            "scenarios": ",".join(scens),
            "n_scenarios": len(scens),
            "study_techniques_covered": ",".join(tr["technique_id"] for tr in tlist),
            "n_techniques_covered": len(tlist),
        }
        for e in ENVS:
            row[f"{e}_techniques_detected"] = sum(tr[f"{e}_detected_bool"] for tr in tlist)
            row[f"{e}_capture_detected"] = sum(tr[f"{e}_detected_captures"] for tr in tlist)
            row[f"{e}_capture_total"] = sum(tr[f"{e}_total_captures"] for tr in tlist)
        row["POOLED_techniques_detected_all3"] = sum(1 for tr in tlist if tr["POOLED_detected_captures"] > 0)
        row["POOLED_capture_detected"] = sum(tr["POOLED_detected_captures"] for tr in tlist)
        row["POOLED_capture_total"] = sum(tr["POOLED_total_captures"] for tr in tlist)
        tactic_rows.append(row)

    totals_row = {
        "tactic": "TOTAL",
        "scenarios": "S1..S9,S11..S29",
        "n_scenarios": sum(r["n_scenarios"] for r in tactic_rows),
        "study_techniques_covered": "25 study techniques",
        "n_techniques_covered": sum(r["n_techniques_covered"] for r in tactic_rows),
    }
    for e in ENVS:
        totals_row[f"{e}_techniques_detected"] = sum(r[f"{e}_techniques_detected"] for r in tactic_rows)
        totals_row[f"{e}_capture_detected"] = sum(r[f"{e}_capture_detected"] for r in tactic_rows)
        totals_row[f"{e}_capture_total"] = sum(r[f"{e}_capture_total"] for r in tactic_rows)
    totals_row["POOLED_techniques_detected_all3"] = sum(r["POOLED_techniques_detected_all3"] for r in tactic_rows)
    totals_row["POOLED_capture_detected"] = sum(r["POOLED_capture_detected"] for r in tactic_rows)
    totals_row["POOLED_capture_total"] = sum(r["POOLED_capture_total"] for r in tactic_rows)

    return {
        "metadata": {
            "analysis": "A9e_coverage_heatmap",
            "status": "exploratory_post_p1_p6",
            "n_study_techniques": len(tech_rows),
            "n_tactics": len(tactic_rows),
            "n_single_scenarios": totals_row["n_scenarios"],
            "note": "Excludes composite S10 chain (tested across 5 component stages). S20 (T1098) and S26 (T1564.001) did not fire (0/6), as predicted before captures.",
        },
        "technique_matrix_25x3": tech_rows,
        "tactic_heatmap_11x3": [*tactic_rows, totals_row],
    }


def build_supplementary_s9(
    *,
    repo_root: Path,
    ground_truth: Mapping[str, Any],
    p1_data: Mapping[str, Any],
    expected_routes: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Build Supplementary Table S9 rows for S11-S29 from PLAN_ENV2.md Section 3 & ground_truth.json."""
    plan_text = (repo_root / "docs" / "PLAN_ENV2.md").read_text(encoding="utf-8")
    p1_by_sc = {sc["scenario_id"]: sc for sc in p1_data["scenarios"]}
    gt_sc = ground_truth["scenarios"]

    # Parse markdown table rows | S11 | ... | splitting strictly on unescaped '|' (so S27's \| stays inside action)
    sec3_rows: Dict[str, Dict[str, Any]] = {}
    for line in plan_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        parts = [c.strip() for c in re.split(r"(?<!\\)\|", stripped.strip("|"))]
        if len(parts) != 8:
            continue
        sid, action, rule_with_file, tech, target, sev, crit, exp_route = parts
        if not re.fullmatch(r"S(?:1\d|2\d)", sid):
            continue
        # Separate "Terminal shell in container (stable)" into rule & file tier
        fm = re.match(r"^(.*)\((stable|incubating|sandbox)\)\s*$", rule_with_file.strip())
        if fm:
            rule_name = fm.group(1).strip()
            rule_file = fm.group(2).strip()
        else:
            rule_name = rule_with_file.strip()
            rule_file = ""
        sec3_rows[sid] = {
            "action": action.replace(r"\|", "|").strip(),
            "rule_with_file": rule_with_file.strip(),
            "targeted_falco_rule": rule_name,
            "falco_rule_file": rule_file,
            "technique": tech.strip(),
            "target_service": target.strip(),
            "severity": int(sev),
            "criticality": int(crit),
            "expected_route": exp_route.strip(),
        }

    if len(sec3_rows) != 19:
        raise RuntimeError(f"Expected 19 rows S11-S29 in docs/PLAN_ENV2.md, parsed {len(sec3_rows)}")

    out: List[Dict[str, Any]] = []
    for i in range(11, 30):
        sid = f"S{i}"
        s3 = sec3_rows[sid]
        gt_row = gt_sc[sid]
        p1_row = p1_by_sc[sid]
        exp_flag = p1_row.get("expected_alert_explicit")
        if exp_flag is None:
            exp_flag = bool(p1_row.get("predicted_alert"))

        # Consistency checks against ground_truth.json & pipeline_a8c expected_routes
        if s3["technique"] != gt_row["technique_id"]:
            raise ValueError(f"{sid}: technique mismatch {s3['technique']} vs {gt_row['technique_id']}")
        if s3["expected_route"] != expected_routes[sid]["expected_route"]:
            raise ValueError(f"{sid}: route mismatch {s3['expected_route']} vs {expected_routes[sid]['expected_route']}")

        out.append(
            {
                "scenario": sid,
                "action": s3["action"].replace(r"\|", "|"),
                "targeted_falco_rule": s3["targeted_falco_rule"],
                "falco_rule_file": s3["falco_rule_file"],
                "technique": s3["technique"],
                "tactic": str(gt_row["tactic"]),
                "target_service": s3["target_service"],
                "severity": s3["severity"],
                "criticality": s3["criticality"],
                "expected_route": s3["expected_route"],
                "expected_alert": "yes" if exp_flag else "no",
            }
        )
    return out


def render_s9_latex(rows: Sequence[Mapping[str, Any]]) -> str:
    """Render clean booktabs LaTeX table for Supplementary Table S9 (S11-S29)."""
    lines = [
        "% Exploratory Table S9: Phase-2 scenarios S11-S29 from docs/PLAN_ENV2.md Section 3",
        r"\begin{table*}[t]",
        r"\centering",
        r"\scriptsize",
        r"\setlength{\tabcolsep}{3.5pt}",
        r"\caption{Supplementary Table S9. Phase-2 expansion scenarios (S11--S29) added for cross-environment evaluation. Expected route reflects the impact tier at full confidence ($r = \text{Sev} \times \text{Crit} / 25$; automatic $< 0.40$, analyst $< 0.60$, admin $\ge 0.60$). Expected alert reflects pre-run predictions recorded before captures.}",
        r"\label{tab:s9-scenarios}",
        r"\begin{tabular}{@{}lp{3.4cm}p{3.4cm}llp{2.0cm}cccl@{}}",
        r"\toprule",
        r"Id & Action & Targeted Falco rule & Technique & Tactic & Service & Sev & Crit & Route & Expected alert \\",
        r"\midrule",
    ]
    for r in rows:
        rule_txt = f"{r['targeted_falco_rule']} ({r['falco_rule_file']})" if r["falco_rule_file"] else r["targeted_falco_rule"]
        vals = [
            _tex_escape(r["scenario"]),
            _tex_escape(r["action"]),
            _tex_escape(rule_txt),
            _tex_escape(r["technique"]),
            _tex_escape(r["tactic"]),
            _tex_escape(r["target_service"]),
            str(r["severity"]),
            str(r["criticality"]),
            _tex_escape(r["expected_route"]),
            _tex_escape(r["expected_alert"]),
        ]
        lines.append(" & ".join(vals) + r" \\")
    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table*}",
        ]
    )
    return "\n".join(lines) + "\n"


def run_a9c_derived_self_consistent_followup(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
    repo_root: Path,
    seed: int,
    draws: int,
) -> Dict[str, Any]:
    """Rerun A9c derived severity/criticality sensitivity against BOTH Plan and self-consistent derived routes."""
    drv = derive_all_scenario_values(repo_root)
    cfg_a = resources["cfg_track_a"]
    cal = resources["calibrator"]
    sup25 = resources["supported_25"]
    plan_expected_routes = resources["expected_routes"]

    crit_with_debug1 = dict(drv["criticality_by_service_prefixed"])
    for pfx in ("", "smx-", "sme3-"):
        crit_with_debug1[f"{pfx}debug"] = 1

    # Construct self-consistent expected_routes dicts for fallback5 and debug1
    def _build_derived_expected_routes(*, debug_crit: int) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for row in drv["scenario_rows"]:
            sid = str(row["scenario"])
            sev = int(row["derived_severity"])
            if row["derived_criticality"] is not None:
                crit = int(row["derived_criticality"])
            elif sid == "S29":
                crit = int(debug_crit)
            else:
                # S10 composite fallback criticality=5 (matches SafePipeline fail-closed fallback)
                crit = 5
            risk = (sev * crit) / 25.0
            exp = "auto" if risk < 0.40 else "analyst" if risk < 0.60 else "admin"
            out[sid] = {
                "scenario": sid,
                "technique_id": row["technique_id"],
                "severity": sev,
                "criticality": crit,
                "risk": risk,
                "expected_route": exp,
                "expected_order": SEV_ORDER[exp],
            }
        return out

    exp_derived_fallback5 = _build_derived_expected_routes(debug_crit=5)
    exp_derived_debug1 = _build_derived_expected_routes(debug_crit=1)

    auto_derived_fallback5 = tuple(
        sid for sid, d in sorted(exp_derived_fallback5.items(), key=lambda x: int(x[0][1:])) if d["expected_route"] == "auto" and sid != "S26"
    )
    auto_derived_debug1 = tuple(
        sid for sid, d in sorted(exp_derived_debug1.items(), key=lambda x: int(x[0][1:])) if d["expected_route"] == "auto" and sid != "S26"
    )

    configs = (
        ("derived_k_all_unchanged", "K_ALL", resources["ix_k_all"], drv["severity_by_technique_derived"], drv["criticality_by_service_prefixed"], exp_derived_fallback5, auto_derived_fallback5),
        ("derived_k_designated_unchanged", "K_DESIGNATED", resources["ix_k_designated"], drv["severity_by_technique_derived"], drv["criticality_by_service_prefixed"], exp_derived_fallback5, auto_derived_fallback5),
        ("derived_k_all_debug1", "K_ALL", resources["ix_k_all"], drv["severity_by_technique_derived"], crit_with_debug1, exp_derived_debug1, auto_derived_debug1),
        ("derived_k_designated_debug1", "K_DESIGNATED", resources["ix_k_designated"], drv["severity_by_technique_derived"], crit_with_debug1, exp_derived_debug1, auto_derived_debug1),
    )

    comparison_rows: List[Dict[str, Any]] = []
    by_config: Dict[str, Any] = {}

    for cid, kb_name, ix, sev_map, crit_map, self_exp_map, self_auto_sids in configs:
        ev = FrozenPipelineEvaluator(
            ix=ix,
            cfg=cfg_a,
            calibrator=cal,
            supported_techniques=sup25,
            severity_by_technique=sev_map,
            criticality_by_service=crit_map,
            kb_version=f"{kb_name}_derived",
        )
        recs_plan = eval_gate_records_with_risk(primary_rows, ev, plan_expected_routes)
        recs_self = eval_gate_records_with_risk(primary_rows, ev, self_exp_map)
        comp_rows = [
            {**r, "scenario": str(r["component_scenario"])} if (r["scenario"] == "S10" and r.get("component_scenario")) else r
            for r in primary_rows
        ]
        recs_self_comp = eval_gate_records_with_risk(comp_rows, ev, self_exp_map)
        for rec, orig in zip(recs_self_comp, primary_rows):
            rec["scenario"] = str(orig["scenario"])

        cfg_entry: Dict[str, Any] = {
            "self_consistent_auto_scenarios_active": list(self_auto_sids),
            "by_eval_mode": {},
        }
        for eval_mode, recs, target_auto_sids in (
            ("plan_expected_routes", recs_plan, ("S15", "S17", "S24", "S25")),
            ("self_consistent_derived_routes", recs_self, self_auto_sids),
            ("self_consistent_component_resolved", recs_self_comp, self_auto_sids),
        ):
            mode_dict: Dict[str, Any] = {}
            for env in (*ENVS, "POOLED"):
                sub = recs if env == "POOLED" else [r for r in recs if r["env"] == env]
                s = _summarize_slice(sub, with_bootstrap=True, seed=seed, draws=draws)
                gq = evaluate_gate_quality_slice(sub)
                ci_m = s.get("bootstrap_ci95", {}).get("metrics", {})

                # Compute auto_target_where_correct specifically over `target_auto_sids`
                tgt_rows = [r for r in sub if r["scenario"] in set(target_auto_sids)]
                tgt_corr = [r for r in tgt_rows if r["correct"]]
                tgt_corr_auto = [r for r in tgt_corr if r["route"] == "auto"]
                auto_where_corr = (len(tgt_corr_auto) / len(tgt_corr)) if tgt_corr else None

                row_flat = {
                    "config_id": cid,
                    "kb": kb_name,
                    "eval_mode": eval_mode,
                    "env": env,
                    "n": s["n"],
                    "top1_accuracy": s["top1_accuracy"],
                    "n_auto": s["n_auto"],
                    "n_analyst": s["n_analyst"],
                    "n_admin": s["n_admin"],
                    "rate_auto": s["rate_auto"],
                    "rate_auto_ci95": ci_m.get("rate_auto"),
                    "rate_analyst": s["rate_analyst"],
                    "rate_admin": s["rate_admin"],
                    "under_escalation_count": s["under_escalation_count"],
                    "under_escalation_rate": s["under_escalation_rate"],
                    "under_escalation_ci95": ci_m.get("under_escalation_rate"),
                    "over_escalation_count": s["over_escalation_count"],
                    "over_escalation_rate": s["over_escalation_rate"],
                    "over_escalation_ci95": ci_m.get("over_escalation_rate"),
                    "exact_route_match_count": s["exact_route_match_count"],
                    "exact_route_match_rate": s["exact_route_match_rate"],
                    "auto_on_wrong_count": s["auto_on_wrong_count"],
                    "auto_expected_scenarios_active": ",".join(target_auto_sids),
                    "auto_target_n_correct": len(tgt_corr),
                    "auto_target_n_correct_auto": len(tgt_corr_auto),
                    "auto_target_where_correct_rate": auto_where_corr,
                    "abstained_count": s["abstained_count"],
                    "abstained_rate": s["abstained_rate"],
                    "spearman_gate_impact_risk": gq["spearman_gate_impact_risk_vs_expected"]["rho"],
                    "spearman_gate_effective_risk": gq["spearman_gate_effective_risk_vs_expected"]["rho"],
                }
                comparison_rows.append(row_flat)
                mode_dict[env] = {"gate_p5": s, "gate_quality": gq, "summary": row_flat}
            cfg_entry["by_eval_mode"][eval_mode] = mode_dict
        by_config[cid] = cfg_entry

    return {
        "metadata": {
            "analysis": "A9e_derived_sev_crit_self_consistent",
            "status": "exploratory_post_p1_p6",
            "note": (
                "Reruns A9c derived severity/criticality P5 sensitivity measured against BOTH "
                "self-consistent expected routes (derived severity x derived criticality / 25) and "
                "the original Plan Section 3 expected routes."
            ),
        },
        "expected_routes_derived_fallback5": exp_derived_fallback5,
        "expected_routes_derived_debug1": exp_derived_debug1,
        "by_config": by_config,
        "comparison_rows": comparison_rows,
    }


def assemble_end_to_end_table(
    *,
    results_dir: Path,
    s10_results: Mapping[str, Any],
) -> Dict[str, Any]:
    """Assemble the unified E1 / E2 / E3 / POOLED End-to-End table from P1, P2, P3, P5, A9b, and S10."""
    p1 = json.loads((results_dir / "P1_detection.json").read_text(encoding="utf-8"))
    p2f = json.loads((results_dir / "P2_false_alarms.json").read_text(encoding="utf-8"))
    p2g = json.loads((results_dir / "P2_gate_share.json").read_text(encoding="utf-8"))
    p3 = json.loads((results_dir / "P3_metrics.json").read_text(encoding="utf-8"))
    p5 = json.loads((results_dir / "P5_gate.json").read_text(encoding="utf-8"))
    a9b = json.loads((results_dir / "A9b_efficiency.json").read_text(encoding="utf-8"))
    a9c_eb = json.loads((results_dir / "A9c_extra_baselines.json").read_text(encoding="utf-8"))

    # Helper lookups in P3 & A9c
    p3_lookup: Dict[Tuple[str, str, str], Mapping[str, Any]] = {}
    for r in p3["summary_rows"]:
        if (
            r.get("row_set") == "PRIMARY"
            and r.get("filter") == "all_rows"
            and r.get("track") == "A"
            and r.get("form") == "raw"
            and r.get("coverage_scope") == "all"
            and r.get("match_level") == "exact"
        ):
            p3_lookup[(str(r["kb"]), str(r["method"]), str(r["env"]))] = r

    a9c_lookup: Dict[Tuple[str, str, str], Mapping[str, Any]] = {}
    for r in a9c_eb.get("summary_rows", []):
        if r.get("row_set") == "PRIMARY" and r.get("track") == "A" and r.get("form") == "raw":
            a9c_lookup[(str(r["kb"]), str(r["method"]), str(r["env"]))] = r

    # Latency numbers from A9b
    dahr_lat = next(m for m in a9b["methods_834_primary"] if m["method"] == "dahr")
    pipe_rows = [r for r in a9b.get("full_pipeline_throughput") or []]
    # Also fallback to reading CSV if JSON key was null
    if not pipe_rows and (results_dir / "A9b_efficiency.csv").is_file():
        with (results_dir / "A9b_efficiency.csv").open("r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row["section"] == "full_pipeline_throughput":
                    pipe_rows.append(row)
    pipe_44k = next((r for r in pipe_rows if int(r["n_alerts"]) == 44018), pipe_rows[-1] if pipe_rows else {})

    rows_out: List[Dict[str, Any]] = []
    for env in (*ENVS, "POOLED"):
        # P1 detection
        if env == "POOLED":
            p1_sc_ok = sum(p1["environment_summaries"][e]["agreement_all29"]["scenario_exact_agreement_count"] for e in ENVS)
            p1_sc_tot = sum(p1["environment_summaries"][e]["agreement_all29"]["scenario_count"] for e in ENVS)
            p1_exp_ok = sum(p1["environment_summaries"][e]["agreement_explicit19_S11_S29"]["scenario_exact_agreement_count"] for e in ENVS)
            p1_exp_tot = sum(p1["environment_summaries"][e]["agreement_explicit19_S11_S29"]["scenario_count"] for e in ENVS)
            p1_cap_ok = sum(p1["environment_summaries"][e]["agreement_all29"]["capture_level_agreement_count"] for e in ENVS)
            p1_cap_tot = sum(p1["environment_summaries"][e]["agreement_all29"]["capture_level_total"] for e in ENVS)
        else:
            es = p1["environment_summaries"][env]
            p1_sc_ok = es["agreement_all29"]["scenario_exact_agreement_count"]
            p1_sc_tot = es["agreement_all29"]["scenario_count"]
            p1_exp_ok = es["agreement_explicit19_S11_S29"]["scenario_exact_agreement_count"]
            p1_exp_tot = es["agreement_explicit19_S11_S29"]["scenario_count"]
            p1_cap_ok = es["agreement_all29"]["capture_level_agreement_count"]
            p1_cap_tot = es["agreement_all29"]["capture_level_total"]

        # P2 benign gate share + non-infra false-alarm rate
        g_all = p2g["slices"]["all_alerts"]["overall"][env]
        g_non = p2g["slices"]["benign_non_infrastructure"]["overall"][env]
        if env == "POOLED":
            fa_hours = sum(p2f["by_env"][e]["total"]["hours"] for e in ENVS)
            fa_actions = sum(p2f["by_env"][e]["total"]["benign_actions"] for e in ENVS)
            fa_non_tot = sum(p2f["by_env"][e]["total"]["non_infrastructure_total"] for e in ENVS)
            fa_all_tot = sum(p2f["by_env"][e]["total"]["total"] for e in ENVS)
        else:
            t_e = p2f["by_env"][env]["total"]
            fa_hours = t_e["hours"]
            fa_actions = t_e["benign_actions"]
            fa_non_tot = t_e["non_infrastructure_total"]
            fa_all_tot = t_e["total"]

        # Retrieval (K_ALL & K_DESIGNATED): DAHR vs best P3 baseline (BM25) + best A9c baseline (POOLED winner)
        dahr_all = p3_lookup[("K_ALL", "dahr", env)]
        bm25_all = p3_lookup[("K_ALL", "bm25", env)]
        dahr_des = p3_lookup[("K_DESIGNATED", "dahr", env)]
        bm25_des = p3_lookup[("K_DESIGNATED", "bm25", env)]
        # Best A9c extra baseline in POOLED: tfidf under K_ALL, hybrid_bm25_dense under K_DESIGNATED
        tfidf_all = a9c_lookup.get(("K_ALL", "tfidf", env), {})
        hyb_des = a9c_lookup.get(("K_DESIGNATED", "hybrid_bm25_dense", env), {})

        # S10 graph correctness
        s10_all = s10_results["by_kb"]["K_ALL"]["by_env"][env]
        s10_des = s10_results["by_kb"]["K_DESIGNATED"]["by_env"][env]

        # P5 routing
        p5_all = p5["configurations"]["main_k_all_sup25_prefixed"]["overall"][env]
        p5_des = p5["configurations"]["sens_k_designated_sup25_prefixed"]["overall"][env]

        rows_out.append(
            {
                "env": env,
                "p1_scenario_agreement": f"{p1_sc_ok}/{p1_sc_tot} ({p1_sc_ok / p1_sc_tot:.3f})",
                "p1_explicit_s11_s29_agreement": f"{p1_exp_ok}/{p1_exp_tot}",
                "p1_capture_agreement": f"{p1_cap_ok}/{p1_cap_tot}",
                "p1_capture_agreement_rate": p1_cap_ok / p1_cap_tot,
                "n_primary_alerts": p5_all["n"],
                "p3_dahr_k_all_p1": dahr_all["P@1"],
                "p3_dahr_k_all_r5": dahr_all["R@5"],
                "p3_best_p3_baseline_k_all_name": "BM25",
                "p3_best_p3_baseline_k_all_p1": bm25_all["P@1"],
                "p3_best_p3_baseline_k_all_r5": bm25_all["R@5"],
                "a9c_tfidf_k_all_p1": tfidf_all.get("P@1"),
                "p3_dahr_k_des_p1": dahr_des["P@1"],
                "p3_dahr_k_des_r5": dahr_des["R@5"],
                "p3_best_p3_baseline_k_des_name": "BM25",
                "p3_best_p3_baseline_k_des_p1": bm25_des["P@1"],
                "p3_best_p3_baseline_k_des_r5": bm25_des["R@5"],
                "a9c_bm25_minilm_k_des_p1": hyb_des.get("P@1"),
                "s10_k_all_captures_5of5": f"{s10_all['captures_5of5_count']}/{s10_all['captures_total']}",
                "s10_k_all_captures_5of5_rate": s10_all["captures_5of5_rate"],
                "s10_k_all_stage_alerts_correct": f"{s10_all['stage_alerts_correct']}/{s10_all['stage_alerts_total']}",
                "s10_k_all_stage_alerts_rate": s10_all["stage_alerts_correct_rate"],
                "s10_k_des_captures_5of5": f"{s10_des['captures_5of5_count']}/{s10_des['captures_total']}",
                "s10_k_des_captures_5of5_rate": s10_des["captures_5of5_rate"],
                "s10_k_des_stage_alerts_correct": f"{s10_des['stage_alerts_correct']}/{s10_des['stage_alerts_total']}",
                "s10_k_des_stage_alerts_rate": s10_des["stage_alerts_correct_rate"],
                "s10_k_des_unique_stages_correct": f"{s10_des['unique_stages_correct']}/{s10_des['unique_stages_total']}",
                "p5_k_all_route_accuracy": p5_all["exact_route_match_rate"],
                "p5_k_all_under_escalation": p5_all["under_escalation_rate"],
                "p5_k_all_over_escalation": p5_all["over_escalation_rate"],
                "p5_k_all_auto_on_wrong": p5_all["auto_on_wrong_count"],
                "p5_k_des_route_accuracy": p5_des["exact_route_match_rate"],
                "p5_k_des_under_escalation": p5_des["under_escalation_rate"],
                "p5_k_des_over_escalation": p5_des["over_escalation_rate"],
                "p5_k_des_auto_on_wrong": p5_des["auto_on_wrong_count"],
                "p2_benign_non_infra_alerts": g_non["n"],
                "p2_benign_all_alerts": g_all["n"],
                "p2_false_auto_responses": g_all["n_auto"],
                "p2_benign_non_infra_rate_per_hour": fa_non_tot / fa_hours,
                "p2_benign_non_infra_rate_per_1k_actions": 1000.0 * fa_non_tot / fa_actions,
                "p2_benign_all_rate_per_hour": fa_all_tot / fa_hours,
                "dahr_retrieval_p50_ms": float(dahr_lat["p50_ms"]),
                "dahr_retrieval_p95_ms": float(dahr_lat["p95_ms"]),
                "safe_pipeline_44k_p50_ms": float(pipe_44k.get("p50_ms")) if pipe_44k else None,
                "safe_pipeline_44k_p95_ms": float(pipe_44k.get("p95_ms")) if pipe_44k else None,
                "safe_pipeline_44k_alerts_per_s": float(pipe_44k.get("alerts_per_s")) if pipe_44k else None,
            }
        )

    return {
        "metadata": {
            "analysis": "A9e_end_to_end_summary",
            "status": "exploratory_post_p1_p6",
            "notes": [
                "Latency numbers are measured single-threaded on CPU in A9b (hardware: i5-1135G7 4c/8t, 16 GiB RAM, no GPU).",
                "S10 graph reconstruction runs Phase-1 graph.pipeline.run_pipeline unchanged on each attack capture's S10 PRIMARY alerts.",
            ],
        },
        "rows": rows_out,
    }


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run A9e end-to-end, coverage, Supplementary S9, and A9c follow-up.")
    parser.add_argument("--seed", type=int, default=BOOT_SEED_DEFAULT)
    parser.add_argument("--draws", type=int, default=BOOT_DRAWS_DEFAULT)
    parser.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    dataset = load_dataset()
    p3_bundle = build_p3_rows(dataset=dataset, inject_stock_templates=True)
    primary_rows = p3_bundle["primary"]
    resources = build_pipeline_resources(REPO_ROOT)
    p1_data = json.loads((args.results_dir / "P1_detection.json").read_text(encoding="utf-8"))

    # 1. S10 graph reconstruction + End-to-End table
    s10_results = evaluate_s10_graph_reconstruction(
        dataset=dataset,
        primary_rows=primary_rows,
        resources=resources,
    )
    e2e_payload = assemble_end_to_end_table(results_dir=args.results_dir, s10_results=s10_results)
    _write_json(args.results_dir / "A9e_end_to_end.json", {"end_to_end": e2e_payload, "s10_graph": s10_results})
    _write_csv(args.results_dir / "A9e_end_to_end.csv", e2e_payload["rows"], list(e2e_payload["rows"][0].keys()))
    _write_csv(args.results_dir / "A9e_s10_graph.csv", s10_results["summary_rows"], list(s10_results["summary_rows"][0].keys()))

    # 2. Coverage heatmap (25 techniques x 3 envs + 11 tactics x 3 envs)
    cov_payload = build_coverage_heatmap(ground_truth=resources["ground_truth"], p1_data=p1_data)
    _write_json(args.results_dir / "A9e_coverage.json", cov_payload)
    _write_csv(
        args.results_dir / "A9e_coverage.csv",
        cov_payload["technique_matrix_25x3"],
        list(cov_payload["technique_matrix_25x3"][0].keys()),
    )
    _write_csv(
        args.results_dir / "A9e_coverage_tactics.csv",
        cov_payload["tactic_heatmap_11x3"],
        list(cov_payload["tactic_heatmap_11x3"][0].keys()),
    )

    # 3. Supplementary Table S9 (S11-S29)
    s9_rows = build_supplementary_s9(
        repo_root=REPO_ROOT,
        ground_truth=resources["ground_truth"],
        p1_data=p1_data,
        expected_routes=resources["expected_routes"],
    )
    _write_csv(args.results_dir / "S9_scenarios.csv", s9_rows, list(s9_rows[0].keys()))
    (args.results_dir / "S9_scenarios.tex").write_text(render_s9_latex(s9_rows), encoding="utf-8", newline="\n")

    # 4. A9c self-consistent derived severity/criticality follow-up
    sc_followup = run_a9c_derived_self_consistent_followup(
        primary_rows=primary_rows,
        resources=resources,
        repo_root=REPO_ROOT,
        seed=args.seed,
        draws=args.draws,
    )
    _write_json(args.results_dir / "A9e_derived_sev_crit_self_consistent.json", sc_followup)
    _write_csv(
        args.results_dir / "A9e_derived_sev_crit_self_consistent.csv",
        sc_followup["comparison_rows"],
        list(sc_followup["comparison_rows"][0].keys()),
    )

    print(f"A9e complete in {time.perf_counter() - t0:.1f}s -> {args.results_dir}")


if __name__ == "__main__":
    main()
