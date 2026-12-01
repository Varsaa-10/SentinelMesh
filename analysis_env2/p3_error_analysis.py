"""Descriptive error analysis of P3 PRIMARY results under K_ALL and K_DESIGNATED (ENV2 A8b-3).

Read-only diagnostic script: evaluates no new retrieval methods and modifies no frozen components.
Reproduces exact DAHR (Track A raw, K_ALL & K_DESIGNATED) and BM25 (Track A raw, K_ALL)
rank-1 predictions and truth ranks on the 834 PRIMARY rows, and writes:
  - results_env2/P3_error_analysis.json
  - results_env2/P3_error_analysis.md
"""

from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.falco_cond import eval_leaf, score as falco_score  # noqa: E402
from sentinelmesh_x.knowledge_gen import DetectorKnowledge  # noqa: E402
from sentinelmesh_x.retrieval import KBIndex, rank_bm25, rank_dahr  # noqa: E402

from analysis_env2.dataset import LoadedDataset, load_dataset
from analysis_env2.kb_builder import build_knowledge_sets, make_index_from_knowledge
from analysis_env2.p3_metrics import (
    CORPUS_NAME,
    PRIMARY_TRACK_A_FORM,
    load_frozen_dahr_configs,
    rank_of_exact_truth,
)
from analysis_env2.p3_rows import ENVS, build_p3_rows

RESULTS_DIR = REPO_ROOT / "results_env2"

T1610_NAMED_RULES: Tuple[str, ...] = (
    "Launch Privileged Container",
    "Launch Excessively Capable Container",
    "Launch Sensitive Mount Container",
    "Launch Disallowed Container",
)
RANK_BUCKETS: Tuple[str, ...] = ("1", "2", "3", "4", "5", ">5")


def _rank_bucket(rank: int) -> str:
    return str(rank) if 1 <= rank <= 5 else ">5"


def _summarize_rule_names_by_technique(
    dks: Sequence[DetectorKnowledge],
) -> Dict[str, List[str]]:
    by_tech: Dict[str, List[str]] = defaultdict(list)
    for dk in dks:
        if not dk.technique:
            continue
        label = dk.rule_name.strip() if dk.rule_name else dk.detector_id
        if dk.kind == "log_tail" and dk.detector_id:
            label = f"{label} ({dk.detector_id})"
        by_tech[dk.technique].append(label)
    return {t: sorted(set(names)) for t, names in sorted(by_tech.items())}


def _trace_falco_ast_active_leaves(
    node: Any,
    event: Mapping[str, Any],
    weight_fn: Any,
) -> Tuple[float, float, float, List[Dict[str, Any]]]:
    """Trace Falco AST evaluation identically to `falco_cond.score` (selecting best OR branch)."""
    if node[0] == "cmp":
        _, field, op, val, neg = node
        w = float(weight_fn(node))
        ev_dict = dict(event)
        r = eval_leaf(node, ev_dict)
        if r is True:
            status = "matched"
        elif r is False:
            status = "contradicted"
        else:
            status = "unknown"
        if op == "exists":
            raw_val = field in ev_dict
        else:
            raw_val = ev_dict.get(field)
        leaf_rec = {
            "field": field,
            "op": op,
            "value": val,
            "negated": bool(neg),
            "weight": round(w, 6),
            "status": status,
            "alert_field_present": field in ev_dict,
            "alert_field_value": raw_val if isinstance(raw_val, (str, int, float, bool)) or raw_val is None else repr(raw_val),
        }
        m = w if r else 0.0
        c = w if r is not None else 0.0
        return m, c, w, [leaf_rec]

    if node[0] == "and":
        tm = tc = tt = 0.0
        all_leaves: List[Dict[str, Any]] = []
        for child in node[1]:
            m, c, t, ch_leaves = _trace_falco_ast_active_leaves(child, event, weight_fn)
            tm += m
            tc += c
            tt += t
            all_leaves.extend(ch_leaves)
        return tm, tc, tt, all_leaves

    # OR node: replicate falco_cond.score lines 380-381 exactly
    branches = [_trace_falco_ast_active_leaves(child, event, weight_fn) for child in node[1]]
    best = max(branches, key=lambda p: (p[0] / p[2] if p[2] else 0.0, p[1]))
    total_or_t = max(b[2] for b in branches) if branches else 0.0
    return best[0], best[1], total_or_t, best[3]


def _analyze_predictions(
    rows: Sequence[Mapping[str, Any]],
    preds_and_ranks: Sequence[Tuple[str, int]],
    *,
    method: str,
    kb_label: str,
    ix: KBIndex,
    k_all_rules_by_tech: Mapping[str, Sequence[str]],
) -> Dict[str, Any]:
    """Compute top-1 errors, T1610/T1611 share, and rank distribution per env and pooled."""
    rec_name_by_id = {r.id: r.name for r in ix.recs}
    scopes: List[Tuple[str, List[int]]] = [
        (env, [i for i, r in enumerate(rows) if r["env"] == env]) for env in ENVS
    ]
    scopes.append(("POOLED", list(range(len(rows)))))

    by_scope: Dict[str, Any] = {}
    for scope_name, indices in scopes:
        n_rows = len(indices)
        correct_count = 0
        wrong_indices: List[int] = []
        wrong_pred_counts: Counter = Counter()
        wrong_pred_scenarios: Dict[str, Counter] = defaultdict(Counter)
        bucket_counts: Counter = Counter({b: 0 for b in RANK_BUCKETS})
        max_rank = 0

        wrong_t1610 = 0
        wrong_t1611 = 0
        wrong_t1610_or_t1611 = 0

        for idx in indices:
            row = rows[idx]
            pred_1, rk = preds_and_ranks[idx]
            truth = str(row["truth"])
            scen = str(row["scenario"])
            max_rank = max(max_rank, rk)
            bucket_counts[_rank_bucket(rk)] += 1

            if pred_1 == truth:
                correct_count += 1
            else:
                wrong_indices.append(idx)
                wrong_pred_counts[pred_1] += 1
                wrong_pred_scenarios[pred_1][scen] += 1
                if pred_1 == "T1610":
                    wrong_t1610 += 1
                    wrong_t1610_or_t1611 += 1
                elif pred_1 == "T1611":
                    wrong_t1611 += 1
                    wrong_t1610_or_t1611 += 1

        n_err = len(wrong_indices)
        top10_wrong: List[Dict[str, Any]] = []
        for rank_pos, (tech_id, cnt) in enumerate(
            sorted(wrong_pred_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10],
            start=1,
        ):
            rules_in_k_all = list(k_all_rules_by_tech.get(tech_id, []))
            scen_breakdown = [
                {"scenario": s, "count": c}
                for s, c in sorted(
                    wrong_pred_scenarios[tech_id].items(),
                    key=lambda kv: (-kv[1], int(kv[0][1:]) if kv[0][1:].isdigit() else 999),
                )
            ]
            top10_wrong.append(
                {
                    "rank": rank_pos,
                    "technique": tech_id,
                    "technique_name": rec_name_by_id.get(tech_id, ""),
                    "count": int(cnt),
                    "share_of_errors": float(cnt / n_err) if n_err else 0.0,
                    "share_of_all_rows": float(cnt / n_rows) if n_rows else 0.0,
                    "deployed_rules_in_k_all": rules_in_k_all,
                    "true_scenarios": scen_breakdown,
                }
            )

        rank_dist = {
            b: {
                "count": int(bucket_counts[b]),
                "share": float(bucket_counts[b] / n_rows) if n_rows else 0.0,
            }
            for b in RANK_BUCKETS
        }

        by_scope[scope_name] = {
            "method": method,
            "kb": kb_label,
            "env": scope_name,
            "n_rows": int(n_rows),
            "n_correct": int(correct_count),
            "n_errors": int(n_err),
            "top1_accuracy": float(correct_count / n_rows) if n_rows else 0.0,
            "error_rate": float(n_err / n_rows) if n_rows else 0.0,
            "top10_wrong_rank1": top10_wrong,
            "wrong_t1610_t1611_share": {
                "wrong_T1610_count": int(wrong_t1610),
                "wrong_T1610_share": float(wrong_t1610 / n_rows) if n_rows else 0.0,
                "wrong_T1611_count": int(wrong_t1611),
                "wrong_T1611_share": float(wrong_t1611 / n_rows) if n_rows else 0.0,
                "wrong_T1610_or_T1611_count": int(wrong_t1610_or_t1611),
                "wrong_T1610_or_T1611_share": float(wrong_t1610_or_t1611 / n_rows) if n_rows else 0.0,
            },
            "truth_rank_distribution": rank_dist,
            "max_truth_rank": int(max_rank),
        }

    return by_scope


def _inspect_t1610_rules_on_scenarios(
    primary_rows: Sequence[Mapping[str, Any]],
    k_all_dks: Sequence[DetectorKnowledge],
    ix_k_all: KBIndex,
) -> Dict[str, Any]:
    """Trace constraint matching of T1610 rules on typical S5, S12, and S18 PRIMARY alerts."""
    fc = ix_k_all.field
    assert fc is not None
    t1610_dks = [dk for dk in k_all_dks if dk.technique == "T1610"]
    dk_by_name = {dk.rule_name: dk for dk in t1610_dks}

    all_t1610_rule_names = list(T1610_NAMED_RULES) + [
        dk.rule_name for dk in t1610_dks if dk.rule_name not in T1610_NAMED_RULES
    ]

    scenarios_out: Dict[str, Any] = {}
    for sid in ("S5", "S12", "S18"):
        matching_rows = [r for r in primary_rows if r["scenario"] == sid]
        # Verify whether all PRIMARY alerts for this scenario get identical T1610 rule scores
        score_signatures = Counter()
        for r in matching_rows:
            sig = tuple(
                (rname, round(fc.score_dk(dk_by_name[rname], r["alert"])[0], 6))
                for rname in all_t1610_rule_names
            )
            score_signatures[sig] += 1

        # Pick first E1 PRIMARY alert as canonical representative (and verify pattern consistency)
        rep_row = next(r for r in matching_rows if r["env"] == "E1")
        ev = dict(rep_row["alert"].get("event") or {})

        rule_traces: List[Dict[str, Any]] = []
        best_rule_name = None
        best_score = -1.0

        for rname in all_t1610_rule_names:
            dk = dk_by_name[rname]
            score_val, cov_val = fc.score_dk(dk, rep_row["alert"])
            m_tr, c_tr, t_tr, active_leaves = _trace_falco_ast_active_leaves(
                dk.cond_ast, ev, fc._w_falco
            )
            expected_score = max(0.0, (m_tr - fc.gamma * (c_tr - m_tr)) / t_tr) if t_tr > 0 else 0.0
            if not math.isclose(score_val, expected_score, rel_tol=1e-9, abs_tol=1e-9):
                raise AssertionError(
                    f"Trace score mismatch for {sid}/{rname}: {score_val} vs {expected_score}"
                )

            if score_val > best_score:
                best_score = score_val
                best_rule_name = rname

            matched_leaves = [l for l in active_leaves if l["status"] == "matched"]
            unknown_leaves = [l for l in active_leaves if l["status"] == "unknown"]
            contradicted_leaves = [l for l in active_leaves if l["status"] == "contradicted"]

            rule_traces.append(
                {
                    "rule_name": rname,
                    "is_in_prompt_4_named": rname in T1610_NAMED_RULES,
                    "field_score": float(score_val),
                    "checkable_fraction": float(cov_val),
                    "matched_weight": float(m_tr),
                    "checkable_weight": float(c_tr),
                    "total_weight": float(t_tr),
                    "matched_count": len(matched_leaves),
                    "unknown_count": len(unknown_leaves),
                    "contradicted_count": len(contradicted_leaves),
                    "matched_leaves": matched_leaves,
                    "unknown_leaves": unknown_leaves,
                    "contradicted_leaves": contradicted_leaves,
                }
            )

        # Also record per_technique T1610 score (which is max over all T1610 rules)
        per_tech_t1610 = fc.per_technique(rep_row["alert"]).get("T1610", (0.0, 0.0))

        scenarios_out[sid] = {
            "scenario": sid,
            "truth_technique": str(rep_row["truth"]),
            "representative_capture": str(rep_row["capture"]),
            "representative_env": str(rep_row["env"]),
            "representative_rule_title": str(rep_row["title"]),
            "representative_source": str(rep_row["source"]),
            "representative_event_keys": sorted(ev.keys()),
            "n_primary_alerts_in_scenario": len(matching_rows),
            "distinct_t1610_score_profiles_across_scenario": len(score_signatures),
            "per_technique_T1610_field_score": float(per_tech_t1610[0]),
            "per_technique_T1610_checkable_fraction": float(per_tech_t1610[1]),
            "winning_T1610_rule_name": best_rule_name,
            "winning_T1610_rule_score": float(best_score),
            "rules": rule_traces,
        }

    return scenarios_out


def _pct(v: float) -> str:
    return f"{100.0 * v:.1f}%"


def _fmt_constraint_list(leaves_list: Sequence[Mapping[str, Any]]) -> str:
    if not leaves_list:
        return "none"
    parts = []
    for l in leaves_list:
        val_str = str(l["value"])
        if len(val_str) > 36:
            val_str = val_str[:33] + "..."
        prefix = "not " if l["negated"] else ""
        parts.append(f"`{prefix}{l['field']} {l['op']} {val_str}` (w={l['weight']:.2f})")
    return "; ".join(parts)


def _render_markdown(analysis: Mapping[str, Any]) -> str:
    dahr_all = analysis["dahr_k_all"]
    dahr_des = analysis["dahr_k_designated"]
    bm25_all = analysis["bm25_k_all"]
    t1610_diag = analysis["t1610_constraint_inspection"]

    lines: List[str] = [
        "# P3 Descriptive Error Analysis (A8b-3)",
        "",
        "- **Scope**: `PRIMARY` attack alerts (`834` total: `E1=278`, `E2=276`, `E3=280`), Track A `raw` query form.",
        "- **Evaluated settings (no method changes)**: DAHR under `K_ALL` (`91` non-empty-technique rules; SHA-256 `38d1d3deff261b990d3b5fd94bc0e8b0bdfc4601ddcdee8b74f3bf4dcc230baa`), DAHR under `K_DESIGNATED` (`28` designated rules), and BM25 under `K_ALL`.",
        "",
        "## 1. Summary & Share of PRIMARY Rows Misclassified at Rank 1 as `T1610` or `T1611`",
        "",
        "| Method / KB | Env | n | Correct (Rank 1) | Errors (Rank 1 != Truth) | Wrong `T1610` | Wrong `T1611` | Wrong `T1610` or `T1611` |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]

    for label, block in (
        ("DAHR (`K_ALL`)", dahr_all),
        ("DAHR (`K_DESIGNATED`)", dahr_des),
        ("BM25 (`K_ALL`)", bm25_all),
    ):
        for env in (*ENVS, "POOLED"):
            s = block[env]
            sh = s["wrong_t1610_t1611_share"]
            lines.append(
                f"| {label} | {env} | {s['n_rows']} | "
                f"{s['n_correct']} ({_pct(s['top1_accuracy'])}) | "
                f"{s['n_errors']} ({_pct(s['error_rate'])}) | "
                f"{sh['wrong_T1610_count']} ({_pct(sh['wrong_T1610_share'])}) | "
                f"{sh['wrong_T1611_count']} ({_pct(sh['wrong_T1611_share'])}) | "
                f"{sh['wrong_T1610_or_T1611_count']} ({_pct(sh['wrong_T1610_or_T1611_share'])}) |"
            )

    lines.extend(
        [
            "",
            "*Note*: `0` PRIMARY alerts have ground truth `T1610`; `18` PRIMARY alerts (`6` per env, `S29`) have ground truth `T1611` (`T1611` predicted on `S29` counts as correct and is excluded from the wrong-rank-1 counts above).",
            "",
            "## 2. True Technique Rank Distribution (`1`, `2`, `3`, `4`, `5`, `>5`)",
            "",
            "| Method / KB | Env | n | Rank 1 | Rank 2 | Rank 3 | Rank 4 | Rank 5 | Rank >5 | Max Rank |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )

    for label, block in (
        ("DAHR (`K_ALL`)", dahr_all),
        ("DAHR (`K_DESIGNATED`)", dahr_des),
        ("BM25 (`K_ALL`)", bm25_all),
    ):
        for env in (*ENVS, "POOLED"):
            s = block[env]
            rd = s["truth_rank_distribution"]
            cols = [f"{rd[b]['count']} ({_pct(rd[b]['share'])})" for b in RANK_BUCKETS]
            lines.append(
                f"| {label} | {env} | {s['n_rows']} | " + " | ".join(cols) + f" | {s['max_truth_rank']} |"
            )

    lines.extend(
        [
            "",
            "## 3. Top-1 Error Breakdown (Top 10 Wrong Rank-1 Techniques)",
            "",
        ]
    )

    for title, block in (
        ("3.1 DAHR under `K_ALL`", dahr_all),
        ("3.2 DAHR under `K_DESIGNATED`", dahr_des),
        ("3.3 BM25 under `K_ALL`", bm25_all),
    ):
        lines.append(f"### {title}")
        lines.append("")
        for env in (*ENVS, "POOLED"):
            s = block[env]
            lines.append(f"#### {env} (`{s['n_errors']}` errors out of `{s['n_rows']}` rows)")
            lines.append("")
            lines.append("| # | Wrong Rank-1 Technique | Name | Errors | % of Errors | % of Rows | Deployed Rule(s) in `K_ALL` | Misclassified True Scenarios |")
            lines.append("|---:|---|---|---:|---:|---:|---|---|")
            for item in s["top10_wrong_rank1"]:
                rules_txt = ", ".join(f"`{rn}`" for rn in item["deployed_rules_in_k_all"]) or "_none (MITRE corpus text only)_"
                scens_txt = ", ".join(f"{x['scenario']} ({x['count']})" for x in item["true_scenarios"])
                lines.append(
                    f"| {item['rank']} | `{item['technique']}` | {item['technique_name']} | "
                    f"{item['count']} | {_pct(item['share_of_errors'])} | {_pct(item['share_of_all_rows'])} | "
                    f"{rules_txt} | {scens_txt} |"
                )
            lines.append("")

    lines.extend(
        [
            "## 4. Constraint Breakdown for `T1610` Rules on Typical `S5`, `S12`, and `S18` Alerts",
            "",
            "In `FieldChannel` (`gamma = 1.0`), each rule computes `score = max(0, (matched_w - (checkable_w - matched_w)) / total_w)`, where absent alert fields (`None`) evaluate to **unknown** (`checkable_w` unchanged, `0` contradiction penalty) and `per_technique['T1610']` takes the **maximum** over all 6 `T1610` rules in `K_ALL` (`4` requested container-launch rules plus `Kubernetes Client Tool Launched in Container` and `Container Run as Root User`). On typical `S5`, `S12`, and `S18` container alerts, **`Launch Privileged Container`** wins `per_technique['T1610']` with **`0.9261`** (`S5`) and **`0.9354`** (`S12`, `S18`), followed by **`Launch Excessively Capable Container`** (**`0.9174–0.9269`**) and **`Launch Sensitive Mount Container`** (**`0.8214–0.8419`**). This happens because each rule expands Falco's `user_known_*` macros into 12–32 negated `container.image.repository` allowlist predicates (e.g., `not container.image.repository endswith /logging-deployment`, `not container.image.repository startswith ...dkr.ecr`), all of which match (`0` contradictions) on lab containers, while the defining trigger constraints (`container.privileged = true`, `thread.cap_permitted contains CAP_SYS_ADMIN`, `not container.mount.dest[/proc*] in ['<NA>', 'N/A']`) are absent from `S5`/`S12`/`S18` alert payloads and evaluate as `unknown` with zero penalty. Only **`Launch Disallowed Container`** scores `0.0000`, because `not container.id exists None` directly evaluates to contradicted (`False`, `w = 4.37`) whenever `container.id` is present.",
            "",
        ]
    )

    for sid in ("S5", "S12", "S18"):
        sc = t1610_diag[sid]
        lines.extend(
            [
                f"### {sid} (`{sc['truth_technique']}`, rule `{sc['representative_rule_title']}`, `{sc['n_primary_alerts_in_scenario']}` PRIMARY alerts)",
                "",
                f"- Representative alert: `{sc['representative_env']}` capture `{sc['representative_capture']}`; event fields present ({len(sc['representative_event_keys'])}): `{', '.join(sc['representative_event_keys'])}`.",
                f"- Across all `{sc['n_primary_alerts_in_scenario']}` PRIMARY `{sid}` alerts: `{sc['distinct_t1610_score_profiles_across_scenario']}` distinct `T1610` rule-score vector(s); `per_technique['T1610'] = {sc['per_technique_T1610_field_score']:.4f}` (winner: `{sc['winning_T1610_rule_name']}`).",
                "",
                "| `T1610` Rule (`K_ALL`) | Score | Checkable (`c/t`) | `m` / `c` / `t` | M / U / C | Matched Constraints | Unknown Constraints | Contradicted Constraints |",
                "|---|---:|---:|:---:|:---:|---|---|---|",
            ]
        )

        for rt in sc["rules"]:
            lines.append(
                f"| `{rt['rule_name']}` | {rt['field_score']:.4f} | {_pct(rt['checkable_fraction'])} | "
                f"{rt['matched_weight']:.2f} / {rt['checkable_weight']:.2f} / {rt['total_weight']:.2f} | "
                f"{rt['matched_count']} / {rt['unknown_count']} / {rt['contradicted_count']} | "
                f"{_fmt_constraint_list(rt['matched_leaves'])} | "
                f"{_fmt_constraint_list(rt['unknown_leaves'])} | "
                f"{_fmt_constraint_list(rt['contradicted_leaves'])} |"
            )
        lines.append("")

    return "\n".join(lines)


def run_p3_error_analysis(
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Dict[str, Any]] = None,
    *,
    repo_root: Path = REPO_ROOT,
) -> Dict[str, Any]:
    """Run descriptive P3 error analysis without modifying any frozen items or methods."""
    if dataset is None:
        dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    if p3_data is None:
        p3_data = build_p3_rows(dataset, inject_stock_templates=True)

    primary_rows = p3_data["primary"]
    ks = build_knowledge_sets(repo_root)
    k_all_dks: List[DetectorKnowledge] = [d for d in ks["dks_k_all"] if d.technique]
    k_des_dks: List[DetectorKnowledge] = [d for d in ks["dks_k_designated"] if d.technique]

    k_all_hash = ks["summary_k_all"]["sha256_non_empty_techniques"]
    k_all_rules_by_tech = _summarize_rule_names_by_technique(k_all_dks)

    cfg_a = load_frozen_dahr_configs(repo_root)["track_a"]
    ix_k_all = make_index_from_knowledge(k_all_dks, corpus=CORPUS_NAME, with_field=True, lexicon=False)
    ix_k_des = make_index_from_knowledge(k_des_dks, corpus=CORPUS_NAME, with_field=True, lexicon=False)

    dahr_all_pr: List[Tuple[str, int]] = []
    dahr_des_pr: List[Tuple[str, int]] = []
    bm25_all_pr: List[Tuple[str, int]] = []

    bm25_cache: Dict[str, List[str]] = {}
    for row in primary_rows:
        q = str(row["queries"][PRIMARY_TRACK_A_FORM])
        al = row["alert"]
        truth = str(row["truth"])

        ord_da = rank_dahr(ix_k_all, q, al, cfg_a).ids
        dahr_all_pr.append((ord_da[0], rank_of_exact_truth(ord_da, truth)))

        ord_dd = rank_dahr(ix_k_des, q, al, cfg_a).ids
        dahr_des_pr.append((ord_dd[0], rank_of_exact_truth(ord_dd, truth)))

        if q not in bm25_cache:
            bm25_cache[q] = rank_bm25(ix_k_all, q).ids
        ord_bm = bm25_cache[q]
        bm25_all_pr.append((ord_bm[0], rank_of_exact_truth(ord_bm, truth)))

    return {
        "metadata": {
            "row_set": "PRIMARY",
            "n_primary_rows": len(primary_rows),
            "track": "A",
            "form": PRIMARY_TRACK_A_FORM,
            "k_all_rules": len(k_all_dks),
            "k_all_hash": k_all_hash,
            "k_designated_rules": len(k_des_dks),
            "k_designated_hash": ks["summary_k_designated"]["sha256_tools_knowledge_hash"],
            "dahr_config": cfg_a.__dict__,
            "t1610_all_rules_in_k_all": k_all_rules_by_tech.get("T1610", []),
            "t1611_all_rules_in_k_all": k_all_rules_by_tech.get("T1611", []),
        },
        "dahr_k_all": _analyze_predictions(
            primary_rows,
            dahr_all_pr,
            method="dahr",
            kb_label="K_ALL",
            ix=ix_k_all,
            k_all_rules_by_tech=k_all_rules_by_tech,
        ),
        "dahr_k_designated": _analyze_predictions(
            primary_rows,
            dahr_des_pr,
            method="dahr",
            kb_label="K_DESIGNATED",
            ix=ix_k_des,
            k_all_rules_by_tech=k_all_rules_by_tech,
        ),
        "bm25_k_all": _analyze_predictions(
            primary_rows,
            bm25_all_pr,
            method="bm25",
            kb_label="K_ALL",
            ix=ix_k_all,
            k_all_rules_by_tech=k_all_rules_by_tech,
        ),
        "t1610_constraint_inspection": _inspect_t1610_rules_on_scenarios(
            primary_rows, k_all_dks, ix_k_all
        ),
    }


def main() -> int:
    analysis = run_p3_error_analysis(repo_root=REPO_ROOT)
    json_path = RESULTS_DIR / "P3_error_analysis.json"
    md_path = RESULTS_DIR / "P3_error_analysis.md"

    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(analysis, indent=2) + "\n", encoding="utf-8", newline="\n")
    md_path.write_text(_render_markdown(analysis) + "\n", encoding="utf-8", newline="\n")

    print(
        f"A8b-3 error analysis written: {md_path.name}, {json_path.name} "
        f"(DAHR K_ALL errors={analysis['dahr_k_all']['POOLED']['n_errors']}/{analysis['dahr_k_all']['POOLED']['n_rows']}, "
        f"wrong T1610/T1611={analysis['dahr_k_all']['POOLED']['wrong_t1610_t1611_share']['wrong_T1610_or_T1611_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
