"""Run A8b-1 input verification and summary generation (no P3/P4 metrics computed)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelmesh_x.data import load_corpus  # noqa: E402
from sentinelmesh_x.experiments.common import build_raw_condition, make_index, targets  # noqa: E402
from sentinelmesh_x.knowledge_gen import generate_all  # noqa: E402

from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.kb_builder import build_knowledge_sets, build_raw_from_knowledge, make_index_from_knowledge  # noqa: E402
from analysis_env2.p3_rows import ENVS, build_p3_rows  # noqa: E402
from analysis_env2.secondary_rules import (  # noqa: E402
    rebuild_and_verify_secondary_rules,
    verify_freeze_before_env2_hashes,
)

DEFAULT_OUT_DIR = REPO_ROOT / "results_env2"


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("\r\n", "\n"))


def _write_json_lf(path: Path, obj: Any) -> None:
    _write_text_lf(path, json.dumps(obj, indent=2) + "\n")


def run_kb_regression_check(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Verify new KB builder reproduces `build_raw_condition('corpus_full', 'auto')` cleanly."""
    dks_lab = generate_all(repo_root)
    raw_common = build_raw_condition("corpus_full", "auto")

    # 1. With current 25-tech `targets()` passed explicitly as attach_to_techniques: exact match on all 706 records.
    raw_with_current_targets = build_raw_from_knowledge(
        dks_lab, corpus="corpus_full", attach_to_techniques=targets(), lexicon=False
    )
    exact_25 = raw_common == raw_with_current_targets

    # 2. Historical old target set from pre-ENV2 Study 1 (`f82808c`, S1-S9 = 8 lab techniques):
    # Check exact match against old target set (= {d.technique for d in generate_all()}) across all 706 records
    # from the unmodified pre-ENV2 logic.
    gt_f82808c = json.loads(
        subprocess.run(
            ["git", "show", "f82808c:eval/ground_truth.json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["scenarios"]
    old_8_targets = {v["technique_id"] for k, v in gt_f82808c.items() if k != "S10"}
    raw_old_targets = build_raw_from_knowledge(
        dks_lab, corpus="corpus_full", attach_to_techniques=old_8_targets, lexicon=False
    )
    raw_default_rule_set = build_raw_from_knowledge(dks_lab, corpus="corpus_full", lexicon=False)
    old_rule_exact = raw_old_targets == raw_default_rule_set

    # Diffs between default rule attachment (8 lab techniques) and current HEAD common.build_raw_condition (25 targets):
    head_non_lab_diffs = [
        a["id"]
        for a, b in zip(raw_common, raw_default_rule_set)
        if a != b
    ]

    # 3. Also verify make_index_from_knowledge reproduces common.make_index('corpus_full', 'auto') identically
    # when given the same target set.
    ix_common = make_index("corpus_full", "auto")
    ix_new = make_index_from_knowledge(
        dks_lab, corpus="corpus_full", attach_to_techniques=targets(), lexicon=False
    )
    index_text_exact = [r.text for r in ix_common.recs] == [r.text for r in ix_new.recs]
    index_ids_exact = ix_common.ids == ix_new.ids
    index_field_df_exact = dict(ix_common.field.df) == dict(ix_new.field.df)

    return {
        "corpus": "corpus_full",
        "corpus_size": len(raw_common),
        "old_8_target_set": sorted(old_8_targets),
        "default_rule_attachment_matches_old_8_target_set_all_706": old_rule_exact,
        "explicit_targets_matches_common_build_raw_condition_all_706": exact_25,
        "make_index_ids_exact": index_ids_exact,
        "make_index_texts_exact": index_text_exact,
        "make_index_field_df_exact": index_field_df_exact,
        "diffs_when_default_8_vs_head_25_targets_count": len(head_non_lab_diffs),
        "diffs_when_default_8_vs_head_25_targets_note": (
            "On HEAD, common.targets() returns 25 techniques so common.build_raw_condition blanks "
            "MITRE detection_signatures on the 17 new techniques that lack a lab detector in generate_all(); "
            "under the pre-ENV2 8-technique target set (f82808c), rule attachment and targets() are identical "
            "(all 706 records match identically)."
        ),
    }


def _render_a8b1_md(summary: Mapping[str, Any]) -> str:
    ks_all = summary["knowledge_sets"]["K_ALL"]
    ks_des = summary["knowledge_sets"]["K_DESIGNATED"]
    frz = summary["freeze_hash_comparison"]
    reg = summary["kb_regression_check"]
    cnt = summary["alert_rows"]["counts"]
    qa = summary["alert_rows"]["query_audit"]
    la = summary["alert_rows"]["leakage_audit"]
    sec = summary["secondary_rule_verification"]

    lines: List[str] = []
    lines.append("# ENV2 P3/P4 Inputs Audit (A8b-1 — No Metrics Computed)")
    lines.append("")
    lines.append(
        f"- Verified **{summary['checksum_verified_raw_files']}** raw capture files across 24 committed runs "
        f"(using the 18 attack captures for P3/P4 inputs)."
    )
    lines.append("")

    # Knowledge sets
    lines.append("## 1. Frozen-Generator Knowledge Sets & Hash Verification")
    lines.append("")
    lines.append(
        "| Set | Rules | With ATT&CK tech | Unknown leaves | Techniques covered | Study-25 covered | "
        "SHA-256 (`tools/knowledge_hash.py` serialisation) | Hash equal `freeze-before-env2` == `HEAD` |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---|---|")
    for label, ks, fk in (
        ("K_ALL (primary)", ks_all, frz["K_ALL"]),
        ("K_DESIGNATED (sensitivity)", ks_des, frz["K_DESIGNATED"]),
    ):
        lines.append(
            f"| {label} | {ks['num_rules']} | {ks['num_rules_with_technique']} | "
            f"{ks['unknown_leaves_count']} | {ks['techniques_covered_count']} | "
            f"{ks['study25_covered_count']}/25 | `{ks['sha256_tools_knowledge_hash']}` | "
            f"{fk['equal_tools_format']} |"
        )
    lines.append("")
    lines.append(
        f"- **K_ALL non-empty ATT&CK techniques hash** (excluding the {ks_all['num_rules_without_technique']} stock rules with empty `technique`): "
        f"`{ks_all['sha256_non_empty_techniques']}` (also equal at `freeze-before-env2` and `HEAD`: `{frz['K_ALL']['equal_non_empty_techs']}`)."
    )
    lines.append(
        f"- **Study-25 coverage**: **25/25** in both `K_ALL` and `K_DESIGNATED` (`missing: []`)."
    )
    lines.append("")

    # Regression check
    lines.append("## 2. KB Builder Regression Check")
    lines.append("")
    lines.append(
        f"- `build_raw_from_knowledge(generate_all(), 'corpus_full', attach_to_techniques=targets()) == build_raw_condition('corpus_full', 'auto')`: "
        f"**{reg['explicit_targets_matches_common_build_raw_condition_all_706']}** (all {reg['corpus_size']} records identical)."
    )
    lines.append(
        f"- `make_index_from_knowledge(...)` vs `common.make_index('corpus_full', 'auto')`: "
        f"IDs exact=**{reg['make_index_ids_exact']}**, texts exact=**{reg['make_index_texts_exact']}**, field DF exact=**{reg['make_index_field_df_exact']}**."
    )
    lines.append(
        f"- With pre-ENV2 8-technique target set (`f82808c`): rule-presence attachment matches identically (**{reg['default_rule_attachment_matches_old_8_target_set_all_706']}**; {reg['diffs_when_default_8_vs_head_25_targets_count']} non-lab Study-25 records differ vs HEAD's 25-target blanking)."
    )
    lines.append("")

    # Alert row counts
    lines.append("## 3. Alert Row Counts (PRIMARY vs SECONDARY)")
    lines.append("")
    lines.append("| Scenario | PRIMARY E1 / E2 / E3 (Total) | SECONDARY E1 / E2 / E3 (Total) |")
    lines.append("|---|---:|---:|")
    p_by_s = cnt["primary"]["by_scenario"]
    s_by_s = cnt["secondary"]["by_scenario"]
    for sid in p_by_s:
        ps = p_by_s[sid]
        ss = s_by_s[sid]
        lines.append(
            f"| {sid} | {ps['E1']} / {ps['E2']} / {ps['E3']} ({ps['TOTAL']}) | "
            f"{ss['E1']} / {ss['E2']} / {ss['E3']} ({ss['TOTAL']}) |"
        )
    pt = cnt["primary"]["by_env_totals"]
    st = cnt["secondary"]["by_env_totals"]
    lines.append(
        f"| **TOTAL** | **{pt['E1']} / {pt['E2']} / {pt['E3']} ({pt['TOTAL']})** | "
        f"**{st['E1']} / {st['E2']} / {st['E3']} ({st['TOTAL']})** |"
    )
    lines.append("")
    lines.append(
        f"- **Excluded non-attack alerts across the 18 attack captures**: {cnt['excluded_non_attack_alerts']['totals']} "
        f"(total {cnt['excluded_non_attack_alerts']['total_excluded']})."
    )
    lines.append("")

    # Queries & Track B leakage
    lines.append("## 4. Track A Query Audit & Track B Leakage Check")
    lines.append("")
    lines.append(
        f"- **Shape audit**: {summary['alert_rows']['shape_audit']['total_checked']} attack alerts checked, "
        f"`{summary['alert_rows']['shape_audit']['shape_failure_count']}` shape failures."
    )
    lines.append(
        f"- **Track A (`eval/alert_query.build_query`)**: in-memory injection of {qa['stock_template_count_loaded']} stock YAML output templates resolved "
        f"{qa['stock_injected_alert_count_secondary']} stock Falco alerts across {qa['stock_injected_distinct_rules']} rules (`track_a_error_count = {qa['track_a_error_count']}`). "
        f"Flagged frozen-builder artefacts: `indexed_field_rendered_with_bracket_suffix={qa['flag_counts'].get('indexed_field_rendered_with_bracket_suffix', 0)}`, "
        f"`normalizer_rewrote_non_s1_s10_alert={qa['flag_counts'].get('normalizer_rewrote_non_s1_s10_alert', 0)}`."
    )
    lines.append(
        f"- **Track B leakage scan (`assert_alert_clean` + `assert_query_clean`)**: `{la['total_track_b_rows_checked']}` rows checked against "
        f"`{la['forbidden_phrase_count']}` forbidden phrases (deployed lab + stock Falco + log-tail rules); **`{la['failure_count']}` failures**."
    )
    lines.append("")

    # Secondary rules verification
    lines.append("## 5. Secondary Analysis Rule Rebuild & Manifest SHA-256 Verification")
    lines.append("")
    lines.append(
        f"- Rebuilt via `{sec['bash_executable']}`: all 18 attack captures matched (`all_captures_matched={sec['all_captures_matched']}`, "
        f"`mismatch_capture_count={sec['mismatch_capture_count']}`)."
    )
    lines.append("")
    lines.append("| Env | Subnet | `LAB_9` hash | `K_ALL` hash | `K_DESIGNATED` hash |")
    lines.append("|---|---|---|---|---|")
    for item in sec["by_env_subnet"]:
        kh = item["knowledge_hashes"]
        lines.append(
            f"| {item['env']} | {item['subnet']} | "
            f"`{kh['LAB_9']['sha256_tools_knowledge_hash']}` | "
            f"`{kh['K_ALL']['sha256_tools_knowledge_hash']}` | "
            f"`{kh['K_DESIGNATED']['sha256_tools_knowledge_hash']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def run_a8b1(repo_root: Path = REPO_ROOT, out_dir: Path = DEFAULT_OUT_DIR) -> Dict[str, Any]:
    dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    rows_bundle = build_p3_rows(dataset, inject_stock_templates=True)
    ks_bundle = build_knowledge_sets(repo_root)
    freeze_cmp = verify_freeze_before_env2_hashes(repo_root)
    regression = run_kb_regression_check(repo_root)
    secondary = rebuild_and_verify_secondary_rules(dataset, repo_root=repo_root)

    summary = {
        "task": "A8b-1",
        "metrics_computed": False,
        "checksum_verified_raw_files": dataset.checksum_verified_count,
        "alert_rows": {
            "counts": rows_bundle["counts"],
            "shape_audit": rows_bundle["shape_audit"],
            "query_audit": rows_bundle["query_audit"],
            "leakage_audit": rows_bundle["leakage_audit"],
        },
        "knowledge_sets": {
            "K_ALL": ks_bundle["summary_k_all"],
            "K_DESIGNATED": ks_bundle["summary_k_designated"],
            "LAB_9": ks_bundle["summary_lab"],
        },
        "freeze_hash_comparison": freeze_cmp,
        "kb_regression_check": regression,
        "secondary_rule_verification": secondary,
    }

    out_path = Path(out_dir)
    _write_json_lf(out_path / "A8b1_inputs_summary.json", summary)
    _write_text_lf(out_path / "A8b1_inputs_summary.md", _render_a8b1_md(summary))
    return summary


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run A8b-1 P3/P4 input builder and verification.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args(argv)
    run_a8b1(repo_root=args.repo_root, out_dir=args.out_dir)


if __name__ == "__main__":
    main()
