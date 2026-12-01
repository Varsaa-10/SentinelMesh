"""Runner for Task A8b-2: P3 retrieval metrics, P4 LOTO, Predictions 1 & 2, and summary.md."""

from __future__ import annotations

import argparse
import csv
import json
import pickle
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analysis_env2.dataset import load_dataset
from analysis_env2.p3_metrics import ALL_SCENARIOS, ENVS, PRIMARY_TRACK_A_FORM, run_p3_evaluation
from analysis_env2.p3_rows import build_p3_rows
from analysis_env2.p4_loto import run_p4_loto
from analysis_env2.predictions_a8b import evaluate_predictions_1_and_2
from analysis_env2.secondary_rules import build_secondary_knowledge_sets

RESULTS_DIR = REPO_ROOT / "results_env2"
SUMMARY_MD_PATH = RESULTS_DIR / "summary.md"
A8B2_MARKER = "\n## 5. P3 — Retrieval Performance"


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
                if isinstance(val, (list, dict)):
                    flat[k] = json.dumps(val)
                else:
                    flat[k] = val
            writer.writerow(flat)


def _fmt_pct(v: Any) -> str:
    if v is None:
        return "N/A"
    return f"{100.0 * float(v):.1f}%"


def _fmt_metric_ci(val: float, ci: Sequence[float], *, pct: bool = True) -> str:
    if pct:
        return f"{100.0 * val:.1f}% [{100.0 * ci[0]:.1f}, {100.0 * ci[1]:.1f}]"
    return f"{val:.3f} [{ci[0]:.3f}, {ci[1]:.3f}]"


def _fmt_p(p: Any) -> str:
    if p is None:
        return "-"
    pv = float(p)
    if pv == 0.0:
        return "<1e-300"
    if pv < 1e-4:
        return f"{pv:.2e}"
    return f"{pv:.4f}"


def _build_a8b2_markdown(
    p3: Mapping[str, Any],
    p4: Mapping[str, Any],
    preds: Mapping[str, Any],
) -> str:
    meta = p3["metadata"]
    p4_meta = p4["metadata"]
    summary_rows = p3["summary_rows"]
    paired_rows = p3["paired_rows"]
    per_scen_rows = p3["per_scenario_rows"]
    cross = p3["cross_env_3x3"]

    lines: List[str] = [
        "## 5. P3 — Retrieval Performance (Track A & Track B)",
        "",
        f"- **Primary Track A query form**: `{PRIMARY_TRACK_A_FORM}` ({meta['primary_track_a_form_justification']}).",
        f"- **Track A knowledge (`K_ALL` main)**: `{meta['k_all_rules_used_for_dahr']}` rules with ATT&CK technique mapped (`{meta['k_all_excluded_empty_technique_rules']}` stock rules without ATT&CK tag excluded; SHA-256 `{meta['k_all_hash_used']}`). Sensitivity `K_DESIGNATED`: `{meta['k_designated_rules_used']}` rules.",
        f"- **Row sets**: `PRIMARY` (`834` alerts: E1=`278`, E2=`276`, E3=`280`) main; `SECONDARY` (`1,431` alerts: E1=`503`, E2=`407`, E3=`521`) sensitivity.",
        f"- **Bootstrap & tests**: per-env 95% CIs via two-way cluster bootstrap (`capture x scenario`, `B={meta['bootstrap_draws']}`, seed `{meta['bootstrap_seed']}`); pooled 95% CIs via two-way cluster bootstrap (`env x scenario`, `B={meta['bootstrap_draws']}`, seed `{meta['bootstrap_seed']}`). Exact McNemar two-sided tests with Holm-Bonferroni correction across P3.",
        f"- **MiniLM ONNX status**: **not run** ({meta['minilm_status']['reason']}).",
        f"- **Rewrite normalizer finding**: `alert_normalizer.py` only covers `S1–S10` and misfired on `{meta['normalizer_misfire_finding']['secondary_s11_s29_misfired']}/{meta['normalizer_misfire_finding']['secondary_s11_s29_total']}` `S11–S29` SECONDARY alerts (`{meta['normalizer_misfire_finding']['primary_s11_s29_misfired']}/{meta['normalizer_misfire_finding']['primary_s11_s29_total']}` in PRIMARY); `rewrite` results are therefore reported on `S1–S10` rows only.",
        f"- **`<NA>[N]` bracketed output artifact**: present in `{meta['bracket_na_counts']['SECONDARY_with_na_bracket']}` SECONDARY alerts (`{meta['bracket_na_counts']['PRIMARY_with_na_bracket']}` PRIMARY alerts); main results include them and sensitivity runs exclude them (`results_env2/P3_metrics.csv`).",
        f"- **TRAM class coverage**: `{meta['tram_coverage_active_23']['exact_count']}/23` active PRIMARY techniques exact (`{meta['tram_coverage_active_23']['parent_count']}/23` parent-level; `{meta['tram_coverage_active_23']['not_covered_count']}` uncovered).",
        "",
        "### 5.1 Main P3 Table (`PRIMARY`, Track A `raw` + `K_ALL` and Track B `indep` + `mitre`)",
        "",
        "| Track | Form / KB | Method | Env | n | P@1 [95% CI] | R@3 | R@5 | MRR | nDCG@5 | McNemar p vs DAHR | Holm p (P3 main) |",
        "|---|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]

    paired_lookup = {
        (pr["track"], pr["kb"], pr["form"], pr["env"], pr["method_b"]): pr
        for pr in paired_rows
        if pr["row_set"] == "PRIMARY" and pr["filter"] == "all_rows"
    }

    method_order = [
        "dahr",
        "bm25",
        "attack_bert",
        "attack_bert_windowed",
        "tram_exact_all",
        "tram_exact_covered",
        "tram_parent_all",
        "tram_parent_covered",
    ]

    for track, kb_lbl, form_lbl in (("A", "K_ALL", PRIMARY_TRACK_A_FORM), ("B", "mitre", "indep")):
        for m_name in method_order:
            for env in (*ENVS, "POOLED"):
                row = next(
                    (
                        r
                        for r in summary_rows
                        if r["row_set"] == "PRIMARY"
                        and r["filter"] == "all_rows"
                        and r["track"] == track
                        and r["kb"] == kb_lbl
                        and r["form"] == form_lbl
                        and r["method"] == m_name
                        and r["env"] == env
                    ),
                    None,
                )
                if row is None:
                    continue
                pr = paired_lookup.get((track, kb_lbl, form_lbl, env, m_name))
                p_raw = "-" if pr is None else _fmt_p(pr["p_mcnemar_exact"])
                p_holm = "-" if pr is None else _fmt_p(pr["p_holm_p3_main"])
                lines.append(
                    f"| Track {track} | `{form_lbl}` / `{kb_lbl}` | `{m_name}` | {env} | {row['n']} | "
                    f"{_fmt_metric_ci(row['P@1'], row['P@1_ci95'])} | {_fmt_pct(row['R@3'])} | {_fmt_pct(row['R@5'])} | "
                    f"{row['MRR']:.3f} | {row['nDCG@5']:.3f} | {p_raw} | {p_holm} |"
                )

    lines.extend(
        [
            "",
            "### 5.1b Key Sensitivity Analyses (`POOLED` `dahr` & `bm25` across KB, Form, Filter & Row Set)",
            "",
            "- **Finding (`K_ALL` vs `K_DESIGNATED`)**: Extending DAHR's field channel from `K_DESIGNATED` (`28` scenario-designated rules, POOLED `P@1 = 91.1%`) to `K_ALL` (`91` ATT&CK-tagged rules across 45 techniques, POOLED `P@1 = 48.8%`) introduces broad non-designated stock rules (notably `T1610` container rules scoring `0.92–0.94` on container alerts across unrelated scenarios), pulling `P@1` below text-only `bm25` (`58.3%`) while retaining `R@5 = 86.9%` (`91.2%` capture-matched).",
            "",
            "| Row Set | Filter | Track | KB | Form | Method | n | P@1 [95% CI] | R@3 | R@5 | MRR | nDCG@5 |",
            "|---|---|---|---|---|---|---:|---|---:|---:|---:|---:|",
        ]
    )
    sens_slices = [
        ("PRIMARY", "all_rows", "A", "K_DESIGNATED", "raw"),
        ("PRIMARY", "all_rows", "A", "K_ALL", "title_raw"),
        ("PRIMARY", "s1_s10_only", "A", "K_ALL", "rewrite"),
        ("PRIMARY", "without_bracket_na", "A", "K_ALL", "raw"),
        ("PRIMARY", "without_bracket_na", "A", "K_ALL", "title_raw"),
        ("SECONDARY", "all_rows", "A", "K_ALL", "raw"),
        ("SECONDARY", "without_bracket_na", "A", "K_ALL", "raw"),
        ("SECONDARY", "all_rows", "A", "K_DESIGNATED", "raw"),
        ("SECONDARY", "all_rows", "B", "mitre", "indep"),
    ]
    for rs, flt, tr, kb_l, fm in sens_slices:
        for m_name in ("dahr", "bm25"):
            row = next(
                (
                    r
                    for r in summary_rows
                    if r["row_set"] == rs
                    and r["filter"] == flt
                    and r["track"] == tr
                    and r["kb"] == kb_l
                    and r["form"] == fm
                    and r["method"] == m_name
                    and r["env"] == "POOLED"
                ),
                None,
            )
            if row is None:
                continue
            lines.append(
                f"| {rs} | `{flt}` | Track {tr} | `{kb_l}` | `{fm}` | `{m_name}` | {row['n']} | "
                f"{_fmt_metric_ci(row['P@1'], row['P@1_ci95'])} | {_fmt_pct(row['R@3'])} | {_fmt_pct(row['R@5'])} | "
                f"{row['MRR']:.3f} | {row['nDCG@5']:.3f} |"
            )

    lines.extend(
        [
            "",
            "### 5.2 Per-Scenario `dahr` P@1 (`PRIMARY`, Track A `raw`/`K_ALL` & Track B `indep`/`mitre`)",
            "",
            "| Scenario | Truth(s) | Primary n (E1/E2/E3/Tot) | Track A DAHR P@1 (E1 / E2 / E3 / Pooled) | Track B DAHR P@1 (E1 / E2 / E3 / Pooled) |",
            "|---|---|---:|---|---|",
        ]
    )

    scen_a = {
        r["scenario"]: r
        for r in per_scen_rows
        if r["row_set"] == "PRIMARY"
        and r["track"] == "A"
        and r["kb"] == "K_ALL"
        and r["form"] == PRIMARY_TRACK_A_FORM
        and r["method"] == "dahr"
    }
    scen_b = {
        r["scenario"]: r
        for r in per_scen_rows
        if r["row_set"] == "PRIMARY"
        and r["track"] == "B"
        and r["method"] == "dahr"
    }
    for sid in ALL_SCENARIOS:
        ra = scen_a[sid]
        rb = scen_b[sid]
        n_str = f"{ra['e1_n']}/{ra['e2_n']}/{ra['e3_n']}/{ra['pooled_n']}"
        a_str = f"{_fmt_pct(ra['e1_p1'])} / {_fmt_pct(ra['e2_p1'])} / {_fmt_pct(ra['e3_p1'])} / {_fmt_pct(ra['pooled_p1'])}"
        b_str = f"{_fmt_pct(rb['e1_p1'])} / {_fmt_pct(rb['e2_p1'])} / {_fmt_pct(rb['e3_p1'])} / {_fmt_pct(rb['pooled_p1'])}"
        truths_disp = ra["truths"] or ("T1098" if sid == "S20" else "T1564.001" if sid == "S26" else "-")
        lines.append(f"| {sid} | `{truths_disp}` | {n_str} | {a_str} | {b_str} |")

    if cross is not None:
        lines.extend(
            [
                "",
                "### 5.3 Secondary Cross-Environment `3×3` Matrix (Track A `raw`, regenerated `(X, subnet)` `K_ALL` -> `Y` `PRIMARY`)",
                "",
                "| Method | KB Env X \\ Alert Env Y | E1 P@1 mean [min–max] | E2 P@1 mean [min–max] | E3 P@1 mean [min–max] |",
                "|---|---|---|---|---|",
            ]
        )
        cell_map = {
            (c["method"], c["kb_env_X"], c["alert_env_Y"]): c for c in cross["matrix_3x3"]
        }
        for method in ("dahr", "bm25"):
            for x_env in ENVS:
                cols = []
                for y_env in ENVS:
                    c = cell_map[(method, x_env, y_env)]
                    cols.append(
                        f"{_fmt_pct(c['P@1_mean'])} [{_fmt_pct(c['P@1_min'])}–{_fmt_pct(c['P@1_max'])}]"
                    )
                lines.append(f"| `{method}` | {x_env} | {cols[0]} | {cols[1]} | {cols[2]} |")

        lines.extend(
            [
                "",
                "**Capture-matched diagonal** (each capture scored using its own deployed `(env, subnet)` rule set):",
                "",
                "| Method | Env | n | P@1 [95% CI] | R@5 | MRR | nDCG@5 |",
                "|---|---|---:|---|---:|---:|---:|",
            ]
        )
        for drow in cross["diagonal_capture_matched"]:
            lines.append(
                f"| `{drow['method']}` | {drow['env']} | {drow['n']} | "
                f"{_fmt_metric_ci(drow['P@1'], drow['P@1_ci95'])} | {_fmt_pct(drow['R@5'])} | "
                f"{drow['MRR']:.3f} | {drow['nDCG@5']:.3f} |"
            )

    lines.extend(
        [
            "",
            "## 6. P4 — Leave-One-Technique-Out (LOTO)",
            "",
            f"- **Coverage**: `{p4_meta['active_techniques_count']}` active techniques in `PRIMARY` (`S20`/`T1098` and `S26`/`T1564.001` have 0 PRIMARY rows). For each held-out technique `t`, all rules for `t` are removed from `K_ALL` (`{p4_meta['kb_base_hash']}`), reverting `t`'s KB record to base MITRE corpus text with zero FieldChannel rules.",
            f"- **Track B**: {p4_meta['track_b_note']}",
            f"- **Pooled summary** (`one_way_technique_clusters` bootstrap, `B={p4_meta['bootstrap_draws']}`, seed `{p4_meta['bootstrap_seed']}`):",
            "",
            "| Scope | Method | n (techs) | P@1 [95% CI] | R@3 [95% CI] | R@5 [95% CI] | MRR [95% CI] | nDCG@5 [95% CI] |",
            "|---|---|---:|---|---|---|---|---|",
        ]
    )

    for srow in p4["summary_rows"]:
        lines.append(
            f"| {srow['scope']} | `{srow['method']}` | {srow['n']} ({srow['n_techniques']}) | "
            f"{_fmt_metric_ci(srow['P@1'], srow['P@1_ci95'])} | "
            f"{_fmt_metric_ci(srow['R@3'], srow['R@3_ci95'])} | "
            f"{_fmt_metric_ci(srow['R@5'], srow['R@5_ci95'])} | "
            f"{_fmt_metric_ci(srow['MRR'], srow['MRR_ci95'], pct=False)} | "
            f"{_fmt_metric_ci(srow['nDCG@5'], srow['nDCG@5_ci95'], pct=False)} |"
        )

    lines.extend(
        [
            "",
            "### 6.1 Per-Technique LOTO Summary (23 techniques, Track A `raw`)",
            "",
            "| Technique | Scenario(s) | n | Rules removed | DAHR P@1 | DAHR R@5 | DAHR MRR | BM25 P@1 | BM25 MRR |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )

    by_tech_p4 = {(r["technique"], r["method"]): r for r in p4["per_technique_rows"]}
    for tech in p4_meta["active_techniques"]:
        rd = by_tech_p4[(tech, "dahr")]
        rb = by_tech_p4[(tech, "bm25")]
        lines.append(
            f"| `{tech}` | {rd['scenarios']} | {rd['n']} | {rd['n_rules_removed']} | "
            f"{_fmt_pct(rd['P@1'])} | {_fmt_pct(rd['R@5'])} | {rd['MRR']:.3f} | "
            f"{_fmt_pct(rb['P@1'])} | {rb['MRR']:.3f} |"
        )

    p1 = preds["prediction_1"]
    p2 = preds["prediction_2"]
    lines.extend(
        [
            "",
            "## 7. Predictions 1 & 2 (Section 8)",
            "",
            f"### 7.1 Prediction 1 — Verdict: `{p1['verdict']}`",
            f"- Statement: {p1['statement']}",
            f"- Decided on `dahr` (Track B, `mitre` + `indep`, `PRIMARY`): E1=`{_fmt_pct(p1['dahr_by_env']['E1']['P@1'])}`, E2=`{_fmt_pct(p1['dahr_by_env']['E2']['P@1'])}`, E3=`{_fmt_pct(p1['dahr_by_env']['E3']['P@1'])}`, Pooled=`{_fmt_pct(p1['dahr_pooled']['P@1'])}`.",
            "",
            "| Track B Method | E1 P@1 | E2 P@1 | E3 P@1 | Pooled P@1 | All Envs < 5% |",
            "|---|---:|---:|---:|---:|:---:|",
        ]
    )
    for m_name, m_info in p1["all_methods_summary"].items():
        lines.append(
            f"| `{m_name}` | {_fmt_pct(m_info.get('E1'))} | {_fmt_pct(m_info.get('E2'))} | "
            f"{_fmt_pct(m_info.get('E3'))} | {_fmt_pct(m_info.get('POOLED'))} | {m_info['all_envs_below_5pct']} |"
        )

    lines.extend(
        [
            "",
            f"### 7.2 Prediction 2 — Verdict: `{p2['verdict']}`",
            f"- Statement: {p2['statement']}",
            f"- Parsed-rules clause (`DAHR` Track A `raw`, `K_ALL`, `PRIMARY` > 90%): E1=`{_fmt_pct(p2['dahr_track_a_raw_k_all']['E1']['P@1'])}`, E2=`{_fmt_pct(p2['dahr_track_a_raw_k_all']['E2']['P@1'])}`, E3=`{_fmt_pct(p2['dahr_track_a_raw_k_all']['E3']['P@1'])}`, Pooled=`{_fmt_pct(p2['dahr_track_a_raw_k_all']['POOLED']['P@1'])}` (`above_90pct_all_envs={p2['first_clause_above_90pct_all_envs']}`).",
            f"- Unparsed-rules clause: {p2['second_clause_note']} Closest empirical test (P4 LOTO DAHR): pooled `P@1 = {_fmt_pct(p2['closest_test_p4_loto_dahr']['pooled_P@1'])}` (delta `{100.0 * p2['closest_test_p4_loto_dahr']['delta_vs_k_all_raw']:+.1f} pp`).",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run ENV2 A8b-2 (P3, P4, Predictions 1 & 2).")
    parser.add_argument(
        "--export-secondary-cache",
        type=Path,
        default=None,
        help="Rebuild/verify the 9 secondary (env, subnet) knowledge sets, save cache file, and exit.",
    )
    parser.add_argument(
        "--secondary-cache",
        type=Path,
        default=None,
        help="Load pre-verified secondary (env, subnet) knowledge sets cache instead of spawning bash.",
    )
    parser.add_argument(
        "--model-cache",
        type=Path,
        default=None,
        help="Optional scratch pickle path to checkpoint/resume ATTACK-BERT & TRAM unique computations.",
    )
    args = parser.parse_args(argv)

    dataset = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)
    if args.export_secondary_cache is not None:
        sec_map = build_secondary_knowledge_sets(dataset=dataset, repo_root=REPO_ROOT)
        args.export_secondary_cache.parent.mkdir(parents=True, exist_ok=True)
        with args.export_secondary_cache.open("wb") as fh:
            pickle.dump(sec_map, fh)
        print(f"Exported verified secondary knowledge sets ({len(sec_map)}) to {args.export_secondary_cache}")
        return 0

    sec_map = None
    if args.secondary_cache is not None:
        with args.secondary_cache.open("rb") as fh:
            sec_map = pickle.load(fh)

    p3_data = build_p3_rows(dataset, inject_stock_templates=True)

    p3_results = run_p3_evaluation(
        dataset=dataset,
        p3_data=p3_data,
        repo_root=REPO_ROOT,
        secondary_kb_map=sec_map,
        model_cache_path=args.model_cache,
    )
    p4_results = run_p4_loto(dataset=dataset, p3_data=p3_data, repo_root=REPO_ROOT)
    preds = evaluate_predictions_1_and_2(p3_results, p4_results)

    # Write P3 outputs
    _write_json(
        RESULTS_DIR / "P3_metrics.json",
        {
            "metadata": p3_results["metadata"],
            "summary_rows": p3_results["summary_rows"],
        },
    )
    _write_csv(
        RESULTS_DIR / "P3_metrics.csv",
        p3_results["summary_rows"],
        [
            "row_set",
            "filter",
            "track",
            "kb",
            "form",
            "method",
            "match_level",
            "coverage_scope",
            "env",
            "n",
            "P@1",
            "P@1_ci95",
            "R@3",
            "R@3_ci95",
            "R@5",
            "R@5_ci95",
            "MRR",
            "MRR_ci95",
            "nDCG@5",
            "nDCG@5_ci95",
            "bootstrap_mode",
            "n_cluster_a",
            "n_cluster_b",
            "draws",
            "seed",
        ],
    )

    _write_json(
        RESULTS_DIR / "P3_paired_stats.json",
        {
            "metadata": {
                "paired_main_family_size": p3_results["metadata"]["paired_main_family_size"],
                "paired_all_family_size": p3_results["metadata"]["paired_all_family_size"],
            },
            "comparisons": p3_results["paired_rows"],
        },
    )
    _write_csv(
        RESULTS_DIR / "P3_paired_stats.csv",
        p3_results["paired_rows"],
        [
            "row_set",
            "filter",
            "track",
            "kb",
            "form",
            "env",
            "method_a",
            "method_b",
            "match_level_b",
            "coverage_scope_b",
            "n",
            "acc_a",
            "acc_b",
            "diff",
            "n_a_only",
            "n_b_only",
            "n_discordant",
            "p_mcnemar_exact",
            "in_p3_main_family",
            "p_holm_p3_main",
            "p_holm_p3_all",
        ],
    )

    _write_json(
        RESULTS_DIR / "P3_per_scenario.json",
        {"rows": p3_results["per_scenario_rows"]},
    )
    _write_csv(
        RESULTS_DIR / "P3_per_scenario.csv",
        p3_results["per_scenario_rows"],
        [
            "row_set",
            "filter",
            "track",
            "kb",
            "form",
            "scenario",
            "truths",
            "method",
            "e1_n",
            "e1_p1",
            "e2_n",
            "e2_p1",
            "e3_n",
            "e3_p1",
            "pooled_n",
            "pooled_p1",
        ],
    )

    if p3_results["cross_env_3x3"] is not None:
        _write_json(RESULTS_DIR / "P3_cross_env_3x3.json", p3_results["cross_env_3x3"])
        _write_csv(
            RESULTS_DIR / "P3_cross_env_3x3.csv",
            p3_results["cross_env_3x3"]["matrix_3x3"],
            [
                "method",
                "form",
                "kb_env_X",
                "alert_env_Y",
                "n_alerts",
                "n_subnets_X",
                "subnets_X",
                "P@1_mean",
                "P@1_min",
                "P@1_max",
                "R@3_mean",
                "R@3_min",
                "R@3_max",
                "R@5_mean",
                "R@5_min",
                "R@5_max",
                "MRR_mean",
                "MRR_min",
                "MRR_max",
                "nDCG@5_mean",
                "nDCG@5_min",
                "nDCG@5_max",
            ],
        )

    # Write P4 outputs
    _write_json(RESULTS_DIR / "P4_loto.json", p4_results)
    _write_csv(
        RESULTS_DIR / "P4_loto.csv",
        p4_results["summary_rows"],
        [
            "scope",
            "method",
            "track",
            "kb",
            "form",
            "row_set",
            "n",
            "n_techniques",
            "P@1",
            "P@1_ci95",
            "R@3",
            "R@3_ci95",
            "R@5",
            "R@5_ci95",
            "MRR",
            "MRR_ci95",
            "nDCG@5",
            "nDCG@5_ci95",
            "bootstrap_mode",
            "draws",
            "seed",
        ],
    )
    _write_csv(
        RESULTS_DIR / "P4_per_technique.csv",
        p4_results["per_technique_rows"],
        [
            "technique",
            "scenarios",
            "method",
            "form",
            "n",
            "n_rules_removed",
            "removed_rules",
            "P@1",
            "R@3",
            "R@5",
            "MRR",
            "nDCG@5",
            "e1_n",
            "e1_p1",
            "e2_n",
            "e2_p1",
            "e3_n",
            "e3_p1",
        ],
    )

    _write_json(RESULTS_DIR / "predictions_A8b.json", preds)

    # Append/replace A8b-2 sections in summary.md cleanly
    existing = SUMMARY_MD_PATH.read_text(encoding="utf-8") if SUMMARY_MD_PATH.exists() else ""
    if A8B2_MARKER in existing:
        base_md = existing.split(A8B2_MARKER, 1)[0].rstrip() + "\n\n"
    elif existing:
        base_md = existing.rstrip() + "\n\n"
    else:
        base_md = ""
    updated_md = base_md + _build_a8b2_markdown(p3_results, p4_results, preds)
    SUMMARY_MD_PATH.write_text(updated_md, encoding="utf-8", newline="\n")

    print(
        f"A8b-2 done: P3 rows={len(p3_results['summary_rows'])}, "
        f"paired={len(p3_results['paired_rows'])}, "
        f"P4 techs={p4_results['metadata']['active_techniques_count']}, "
        f"Pred1={preds['prediction_1']['verdict']}, "
        f"Pred2={preds['prediction_2']['verdict']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
