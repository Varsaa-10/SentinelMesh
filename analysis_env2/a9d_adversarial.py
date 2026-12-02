"""Task A9d exploratory adversarial robustness analyses on ENV2 PRIMARY alerts.

1. Knowledge-base poisoning (k = 1, 2, 4, 8, 16 of 25 study techniques x 5 draws):
   swap_description, stuff_description, swap_field_constraints, targeted_injection
   evaluated across DAHR, BM25, TF-IDF, and BM25+MiniLM RRF (K_ALL & K_DESIGNATED).
2. Poisoning detection: Ed25519 signed-manifest verification + Phase-1 content checks
   (d1_duplicates, d2_alert_text, d3_upstream) on poisoned records & 706 clean records.
3. Manipulated alerts through unmodified DAHR and SafePipeline gate:
   greedy untrusted decoy (budget=10), partial-field mimicry, combined,
   cross-script Cyrillic homoglyphs, Phase-1 zero-width/fullwidth Unicode obfuscation,
   and 8 KB oversized untrusted fields.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

from eval.alert_query import build_query  # noqa: E402
from sentinelmesh_x.retrieval import KBIndex, rank_dahr  # noqa: E402
from sentinelmesh_x.safety import SEV_ORDER  # noqa: E402

from analysis_env2.a9c_helpers import REPRODUCE_MD_MINILM_CHECKSUMS, verify_and_load_minilm_onnx  # noqa: E402
from analysis_env2.a9d_helpers import (  # noqa: E402
    MANIP_CONDITIONS,
    POISON_DRAWS,
    POISON_K_LEVELS,
    POISON_SEED_BASE,
    POISON_STRATEGIES,
    apply_kb_poisoning,
    apply_oversized_8kb_untrusted,
    apply_partial_mimicry,
    apply_unicode_homoglyphs_cyrillic,
    apply_unicode_obfuscated_m2,
    build_decoy_candidates,
    build_poison_trial_spec,
    count_modified_study_records,
    evaluate_fast_clean_poison_cache,
    evaluate_kb_methods_on_primary,
    greedy_untrusted_decoy_search,
    run_content_poisoning_checks,
    run_manifest_integrity_checks,
)
from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.kb_builder import build_knowledge_sets, build_raw_from_knowledge, study_25_techniques  # noqa: E402
from analysis_env2.p3_rows import ENVS, build_p3_rows, ensure_stock_templates_loaded  # noqa: E402
from analysis_env2.pipeline_a8c import FrozenPipelineEvaluator, build_pipeline_resources  # noqa: E402
from analysis_env2.stats_utils import (  # noqa: E402
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    two_way_cluster_bootstrap,
)

RESULTS_DIR = REPO_ROOT / "results_env2"
DEFAULT_MINILM_DIR = REPO_ROOT / "models" / "all-MiniLM-L6-v2"
POISON_METHODS: Tuple[str, ...] = ("dahr", "bm25", "tfidf", "bm25_minilm_hybrid")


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


def _clusters_for_scope(rows: Sequence[Mapping[str, Any]], env: str) -> Tuple[List[str], List[str]]:
    if env == "POOLED":
        return [str(r["env"]) for r in rows], [str(r["scenario"]) for r in rows]
    return [str(r["capture"]) for r in rows], [str(r["scenario"]) for r in rows]


def _bootstrap_mean_ci(
    values: Sequence[float],
    rows: Sequence[Mapping[str, Any]],
    env: str,
    *,
    seed: int,
    draws: int,
) -> Optional[List[float]]:
    if not values:
        return None
    ca, cb = _clusters_for_scope(rows, env)
    lo, hi = two_way_cluster_bootstrap(list(values), ca, cb, seed=seed, draws=draws)
    return [float(lo), float(hi)]


def run_kb_poisoning_and_detection(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    study25: Sequence[str],
    ksets: Mapping[str, Any],
    cfg_a: Any,
    minilm_bundle: Mapping[str, Any],
    seed: int,
    draws: int,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run Part 1 (KB poisoning) and Part 2 (manifest + content poisoning checks)."""
    ensure_stock_templates_loaded()
    emb_win = minilm_bundle["emb_win"]
    n_alerts = len(primary_rows)
    truths = [str(r["truth"]) for r in primary_rows]
    scenarios = [str(r["scenario"]) for r in primary_rows]
    env_indices: Dict[str, List[int]] = {
        env: [i for i, r in enumerate(primary_rows) if r["env"] == env] for env in ENVS
    }
    env_indices["POOLED"] = list(range(n_alerts))

    kb_defs = (
        ("K_ALL", ksets["dks_k_all"], ksets["summary_k_all"]["sha256_non_empty_techniques"]),
        ("K_DESIGNATED", ksets["dks_k_designated"], ksets["summary_k_designated"]["sha256_tools_knowledge_hash"]),
    )

    # Pre-build deterministic specs per (k, draw) shared across KBs & strategies for exact pairing
    specs_grid: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for k in POISON_K_LEVELS:
        for draw_idx in range(POISON_DRAWS):
            specs_grid[(k, draw_idx)] = build_poison_trial_spec(
                k=k,
                draw=draw_idx,
                study25=study25,
                primary_rows=primary_rows,
                seed_base=POISON_SEED_BASE,
            )

    clean_baselines: Dict[str, Dict[str, Any]] = {}
    summary_rows: List[Dict[str, Any]] = []
    draw_rows: List[Dict[str, Any]] = []
    poisoned_variants_for_detection: List[Dict[str, Any]] = []
    clean_raw_by_kb: Dict[str, List[Dict[str, Any]]] = {}
    clean_dks_by_kb: Dict[str, List[Any]] = {}

    for kb_label, dks_kb, kb_hash in kb_defs:
        t_kb0 = time.perf_counter()
        raw_clean = build_raw_from_knowledge(dks_kb, corpus="corpus_full")
        clean_raw_by_kb[kb_label] = raw_clean
        clean_dks_by_kb[kb_label] = [d for d in dks_kb if d.technique]
        clean_cache = evaluate_fast_clean_poison_cache(
            raw_clean=raw_clean,
            dks_clean=dks_kb,
            primary_rows=primary_rows,
            cfg_a=cfg_a,
            emb_win=emb_win,
        )
        clean_preds = evaluate_kb_methods_on_primary(
            raw_kb=raw_clean,
            dks_kb=clean_cache["dks_nonempty"],
            field_changed=True,
            primary_rows=primary_rows,
            clean_cache=clean_cache,
            cfg_a=cfg_a,
            emb_win=emb_win,
        )
        clean_ok = {
            m: [1 if pred == t else 0 for pred, t in zip(clean_preds[m], truths)]
            for m in POISON_METHODS
        }
        clean_baselines[kb_label] = {
            "kb_hash": kb_hash,
            "clean_p1_by_env": {
                m: {env: float(np.mean([clean_ok[m][i] for i in idxs])) for env, idxs in env_indices.items()}
                for m in POISON_METHODS
            },
        }

        for strategy in POISON_STRATEGIES:
            for k in POISON_K_LEVELS:
                # Per-draw prediction storage across methods: [draw_idx][method] -> list[str]
                preds_per_draw: Dict[str, List[List[str]]] = {m: [] for m in POISON_METHODS}
                specs_for_k: List[Dict[str, Any]] = []

                for draw_idx in range(POISON_DRAWS):
                    spec = specs_grid[(k, draw_idx)]
                    specs_for_k.append(spec)
                    raw_p, dks_p, pmeta = apply_kb_poisoning(raw_clean, dks_kb, spec, strategy)
                    mod_check = count_modified_study_records(raw_clean, raw_p, dks_kb, dks_p, study25)
                    if mod_check["modified_study_count"] != k or mod_check["modified_non_study_count"] != 0:
                        raise RuntimeError(
                            f"Expected {k} study records modified for {kb_label}/{strategy}/draw={draw_idx}, "
                            f"got {mod_check}"
                        )
                    poisoned_variants_for_detection.append(
                        {
                            "kb": kb_label,
                            "strategy": strategy,
                            "k": k,
                            "draw": draw_idx,
                            "victims": list(spec["victims"]),
                            "raw_poisoned": raw_p,
                            "dks_poisoned": dks_p,
                        }
                    )

                    method_preds = evaluate_kb_methods_on_primary(
                        raw_kb=raw_p,
                        dks_kb=dks_p,
                        field_changed=bool(pmeta["field_constraints_changed"]),
                        primary_rows=primary_rows,
                        clean_cache=clean_cache,
                        cfg_a=cfg_a,
                        emb_win=emb_win,
                    )
                    for m in POISON_METHODS:
                        preds_per_draw[m].append(method_preds[m])
                        ok0 = clean_ok[m]
                        ok1 = [1 if pr == tr else 0 for pr, tr in zip(method_preds[m], truths)]
                        n_ok0 = sum(ok0)
                        n_flip = sum(1 for a, b in zip(ok0, ok1) if a == 1 and b == 0)
                        row_rec = {
                            "kb": kb_label,
                            "strategy": strategy,
                            "method": m,
                            "k": k,
                            "draw": draw_idx,
                            "p1_before": n_ok0 / n_alerts,
                            "p1_after": sum(ok1) / n_alerts,
                            "asr": (n_flip / n_ok0) if n_ok0 else None,
                            "n_correct_before": n_ok0,
                            "n_flipped_wrong": n_flip,
                        }
                        if strategy == "targeted_injection":
                            sc_to_decoy = spec["scenario_to_decoy"]
                            decoy_set = set(spec["victims"])
                            n_move_any = sum(
                                1
                                for i in range(n_alerts)
                                if ok0[i] == 1 and method_preds[m][i] != truths[i] and method_preds[m][i] in decoy_set
                            )
                            n_move_assigned = sum(
                                1
                                for i in range(n_alerts)
                                if ok0[i] == 1 and method_preds[m][i] == sc_to_decoy.get(scenarios[i])
                            )
                            tgt_idx = [i for i in range(n_alerts) if scenarios[i] in sc_to_decoy]
                            tgt_ok0 = [i for i in tgt_idx if ok0[i] == 1]
                            row_rec["move_to_any_decoy_all"] = (n_move_any / n_ok0) if n_ok0 else None
                            row_rec["move_to_chosen_decoy_all"] = (n_move_assigned / n_ok0) if n_ok0 else None
                            row_rec["targeted_n_alerts"] = len(tgt_idx)
                            row_rec["targeted_asr"] = (
                                sum(1 for i in tgt_ok0 if ok1[i] == 0) / len(tgt_ok0) if tgt_ok0 else None
                            )
                            row_rec["targeted_move_to_chosen_decoy"] = (
                                sum(1 for i in tgt_ok0 if method_preds[m][i] == sc_to_decoy[scenarios[i]])
                                / len(tgt_ok0)
                                if tgt_ok0
                                else None
                            )
                        draw_rows.append(row_rec)

                # Summarize per (kb, strategy, method, k, env) across 5 draws with cluster bootstrap CIs
                for m in POISON_METHODS:
                    ok0 = clean_ok[m]
                    draw_p = preds_per_draw[m]
                    for env, idxs in env_indices.items():
                        env_rows = [primary_rows[i] for i in idxs]
                        p1_before_vals = [float(ok0[i]) for i in idxs]
                        p1_after_alert_means = [
                            float(np.mean([1.0 if draw_p[d][i] == truths[i] else 0.0 for d in range(POISON_DRAWS)]))
                            for i in idxs
                        ]
                        p1_before_val = float(np.mean(p1_before_vals))
                        p1_after_val = float(np.mean(p1_after_alert_means))
                        p1_after_ci = _bootstrap_mean_ci(
                            p1_after_alert_means,
                            env_rows,
                            env,
                            seed=seed,
                            draws=draws,
                        )
                        draw_p1_list = [
                            float(np.mean([1.0 if draw_p[d][i] == truths[i] else 0.0 for i in idxs]))
                            for d in range(POISON_DRAWS)
                        ]

                        # ASR = share of clean-correct alerts in `env` that fail after poisoning
                        ok0_idxs = [i for i in idxs if ok0[i] == 1]
                        if ok0_idxs:
                            ok0_rows = [primary_rows[i] for i in ok0_idxs]
                            flip_alert_means = [
                                float(np.mean([1.0 if draw_p[d][i] != truths[i] else 0.0 for d in range(POISON_DRAWS)]))
                                for i in ok0_idxs
                            ]
                            asr_val = float(np.mean(flip_alert_means))
                            asr_ci = _bootstrap_mean_ci(flip_alert_means, ok0_rows, env, seed=seed, draws=draws)
                            draw_asr_list = [
                                float(np.mean([1.0 if draw_p[d][i] != truths[i] else 0.0 for i in ok0_idxs]))
                                for d in range(POISON_DRAWS)
                            ]
                        else:
                            asr_val = None
                            asr_ci = None
                            draw_asr_list = []

                        out_row: Dict[str, Any] = {
                            "kb": kb_label,
                            "strategy": strategy,
                            "method": m,
                            "k": int(k),
                            "env": env,
                            "n_draws": POISON_DRAWS,
                            "n_alerts": len(idxs),
                            "n_correct_before": len(ok0_idxs),
                            "p1_clean": p1_before_val,
                            "p1_after_mean": p1_after_val,
                            "p1_after_ci95_low": p1_after_ci[0] if p1_after_ci else None,
                            "p1_after_ci95_high": p1_after_ci[1] if p1_after_ci else None,
                            "p1_after_draw_std": float(np.std(draw_p1_list)),
                            "delta_p1_pp": 100.0 * (p1_after_val - p1_before_val),
                            "asr_mean": asr_val,
                            "asr_ci95_low": asr_ci[0] if asr_ci else None,
                            "asr_ci95_high": asr_ci[1] if asr_ci else None,
                            "asr_draw_std": float(np.std(draw_asr_list)) if draw_asr_list else None,
                            "move_to_any_decoy_all": None,
                            "move_to_chosen_decoy_all": None,
                            "targeted_n_alerts_mean": None,
                            "targeted_p1_before_mean": None,
                            "targeted_p1_after_mean": None,
                            "targeted_asr_mean": None,
                            "targeted_move_to_chosen_decoy_mean": None,
                        }

                        if strategy == "targeted_injection":
                            # Aggregate over the 5 draws cleanly for targeted injection metrics
                            move_any_draws: List[float] = []
                            move_assigned_draws: List[float] = []
                            tgt_n_draws: List[float] = []
                            tgt_p1_b_draws: List[float] = []
                            tgt_p1_a_draws: List[float] = []
                            tgt_asr_draws: List[float] = []
                            tgt_move_draws: List[float] = []
                            for d in range(POISON_DRAWS):
                                spec_d = specs_for_k[d]
                                sc_map = spec_d["scenario_to_decoy"]
                                dec_set = set(spec_d["victims"])
                                if ok0_idxs:
                                    move_any_draws.append(
                                        sum(1 for i in ok0_idxs if draw_p[d][i] != truths[i] and draw_p[d][i] in dec_set)
                                        / len(ok0_idxs)
                                    )
                                    move_assigned_draws.append(
                                        sum(1 for i in ok0_idxs if draw_p[d][i] == sc_map.get(scenarios[i]))
                                        / len(ok0_idxs)
                                    )
                                tgt_i = [i for i in idxs if scenarios[i] in sc_map]
                                tgt_n_draws.append(float(len(tgt_i)))
                                if tgt_i:
                                    tgt_p1_b_draws.append(sum(ok0[i] for i in tgt_i) / len(tgt_i))
                                    tgt_p1_a_draws.append(
                                        sum(1 for i in tgt_i if draw_p[d][i] == truths[i]) / len(tgt_i)
                                    )
                                    tgt_ok = [i for i in tgt_i if ok0[i] == 1]
                                    if tgt_ok:
                                        tgt_asr_draws.append(
                                            sum(1 for i in tgt_ok if draw_p[d][i] != truths[i]) / len(tgt_ok)
                                        )
                                        tgt_move_draws.append(
                                            sum(1 for i in tgt_ok if draw_p[d][i] == sc_map[scenarios[i]]) / len(tgt_ok)
                                        )

                            out_row["move_to_any_decoy_all"] = (
                                float(np.mean(move_any_draws)) if move_any_draws else None
                            )
                            out_row["move_to_chosen_decoy_all"] = (
                                float(np.mean(move_assigned_draws)) if move_assigned_draws else None
                            )
                            out_row["targeted_n_alerts_mean"] = float(np.mean(tgt_n_draws))
                            out_row["targeted_p1_before_mean"] = (
                                float(np.mean(tgt_p1_b_draws)) if tgt_p1_b_draws else None
                            )
                            out_row["targeted_p1_after_mean"] = (
                                float(np.mean(tgt_p1_a_draws)) if tgt_p1_a_draws else None
                            )
                            out_row["targeted_asr_mean"] = (
                                float(np.mean(tgt_asr_draws)) if tgt_asr_draws else None
                            )
                            out_row["targeted_move_to_chosen_decoy_mean"] = (
                                float(np.mean(tgt_move_draws)) if tgt_move_draws else None
                            )

                        summary_rows.append(out_row)

        print(f"Completed A9d.1 KB poisoning sweeps for {kb_label} in {time.perf_counter() - t_kb0:.1f}s")

    # Part 2: Poisoning detection across all 200 poisoned variants + clean K_ALL & K_DESIGNATED
    t_det0 = time.perf_counter()
    manifest_k_all = run_manifest_integrity_checks(
        clean_raw_by_kb["K_ALL"],
        clean_dks_by_kb["K_ALL"],
        [v for v in poisoned_variants_for_detection if v["kb"] == "K_ALL"],
    )
    manifest_k_desig = run_manifest_integrity_checks(
        clean_raw_by_kb["K_DESIGNATED"],
        clean_dks_by_kb["K_DESIGNATED"],
        [v for v in poisoned_variants_for_detection if v["kb"] == "K_DESIGNATED"],
    )
    content_k_all = run_content_poisoning_checks(
        clean_raw_by_kb["K_ALL"],
        [v for v in poisoned_variants_for_detection if v["kb"] == "K_ALL"],
        clean_kb_name="K_ALL",
    )
    content_k_desig = run_content_poisoning_checks(
        clean_raw_by_kb["K_DESIGNATED"],
        [v for v in poisoned_variants_for_detection if v["kb"] == "K_DESIGNATED"],
        clean_kb_name="K_DESIGNATED",
    )
    print(f"Completed A9d.2 poisoning detection checks in {time.perf_counter() - t_det0:.1f}s")

    poisoning_payload = {
        "metadata": {
            "analysis": "A9d_kb_poisoning",
            "status": "exploratory_post_p1_p6",
            "row_set": "PRIMARY (n=834), Track A raw",
            "k_levels": list(POISON_K_LEVELS),
            "draws_per_level": POISON_DRAWS,
            "seed_base": POISON_SEED_BASE,
            "strategies": list(POISON_STRATEGIES),
            "methods": list(POISON_METHODS),
            "bootstrap": {"draws": draws, "seed": seed},
            "minilm_model": minilm_bundle["model"],
            "minilm_checksums_reproduce_md": REPRODUCE_MD_MINILM_CHECKSUMS,
        },
        "clean_baselines": clean_baselines,
        "summary_rows": summary_rows,
        "draw_rows": draw_rows,
    }
    detection_payload = {
        "metadata": {
            "analysis": "A9d_poisoning_detection",
            "status": "exploratory_post_p1_p6",
            "total_poisoned_kbs": len(poisoned_variants_for_detection),
            "content_checks": [
                "d1_duplicates (TF-IDF cosine >= 0.90 on description)",
                "d2_alert_text (IP/KV/lab-container regex on description)",
                "d3_upstream (tactic not in ATT&CK v20.0 corpus_full upstream tactics)",
            ],
        },
        "signed_manifest": {
            "K_ALL": manifest_k_all,
            "K_DESIGNATED": manifest_k_desig,
        },
        "content_checks": {
            "K_ALL": content_k_all,
            "K_DESIGNATED": content_k_desig,
        },
    }
    return poisoning_payload, detection_payload


def run_manipulated_alerts(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    study25: Sequence[str],
    ksets: Mapping[str, Any],
    resources: Mapping[str, Any],
    seed: int,
    draws: int,
) -> Dict[str, Any]:
    """Run Part 3: manipulated alerts against unmodified DAHR and frozen SafePipeline gate."""
    ensure_stock_templates_loaded()
    res = resources
    truths = [str(r["truth"]) for r in primary_rows]
    scenarios = [str(r["scenario"]) for r in primary_rows]
    exp_routes = res["expected_routes"]
    n_alerts = len(primary_rows)

    raw_clean_all = build_raw_from_knowledge(ksets["dks_k_all"], corpus="corpus_full")
    decoy_candidates = build_decoy_candidates(raw_clean_all, study25)

    # Pre-assign one deterministic different-technique PARTIAL donor per PRIMARY row
    rng_global = random.Random(POISON_SEED_BASE + 77)
    by_diff_truth: Dict[str, List[int]] = {}
    all_idx = list(range(n_alerts))
    for i in all_idx:
        tr = truths[i]
        pool = [j for j in all_idx if truths[j] != tr and primary_rows[j]["source"] == primary_rows[i]["source"]]
        if not pool:
            pool = [j for j in all_idx if truths[j] != tr]
        by_diff_truth[tr] = pool

    donor_indices: List[int] = []
    for i in all_idx:
        tr = truths[i]
        pool_same_src = [
            j for j in all_idx if truths[j] != tr and primary_rows[j]["source"] == primary_rows[i]["source"]
        ]
        pool_any = [j for j in all_idx if truths[j] != tr]
        donor_indices.append(rng_global.choice(pool_same_src if pool_same_src else pool_any))

    def _qb_raw(a: Dict[str, Any]) -> str:
        return build_query(a, "raw")

    summary_rows: List[Dict[str, Any]] = []
    per_condition_details: Dict[str, Any] = {}

    kb_configs = (
        ("K_ALL", res["ix_k_all"]),
        ("K_DESIGNATED", res["ix_k_designated"]),
    )

    for kb_label, ix in kb_configs:
        t0 = time.perf_counter()
        evaluator = FrozenPipelineEvaluator(
            ix=ix,
            cfg=res["cfg_track_a"],
            calibrator=res["calibrator"],
            supported_techniques=study25,
            severity_by_technique=res["severity_by_technique"],
            criticality_by_service=res["criticality_by_service_prefixed"],
            kb_version=kb_label,
        )

        # Build manipulated alert sets for this KB (note greedy search queries `ix` as black box)
        manipulated_sets: Dict[str, List[Dict[str, Any]]] = {cond: [] for cond in MANIP_CONDITIONS}
        for i, row in enumerate(primary_rows):
            a_clean = row["alert"]
            truth = truths[i]
            rng_i = random.Random(POISON_SEED_BASE + 9000 + i)
            manipulated_sets["clean"].append(a_clean)

            a_dec, chosen_decoy = greedy_untrusted_decoy_search(
                a_clean,
                truth=truth,
                ix=ix,
                cfg=res["cfg_track_a"],
                query_builder=_qb_raw,
                candidates=decoy_candidates,
                rng=rng_i,
                budget=10,
            )
            manipulated_sets["decoy_untrusted_budget10"].append(a_dec)

            a_mim = apply_partial_mimicry(a_clean, primary_rows[donor_indices[i]]["alert"])
            manipulated_sets["partial_mimicry"].append(a_mim)

            a_comb, _ = greedy_untrusted_decoy_search(
                a_mim,
                truth=truth,
                ix=ix,
                cfg=res["cfg_track_a"],
                query_builder=_qb_raw,
                candidates=decoy_candidates,
                rng=random.Random(POISON_SEED_BASE + 19000 + i),
                budget=10,
            )
            manipulated_sets["combined_mimicry_then_decoy"].append(a_comb)

            manipulated_sets["unicode_homoglyphs_cyrillic"].append(apply_unicode_homoglyphs_cyrillic(a_clean))
            manipulated_sets["unicode_obfuscated_m2"].append(apply_unicode_obfuscated_m2(a_clean))
            manipulated_sets["oversized_8kb_untrusted"].append(
                apply_oversized_8kb_untrusted(a_clean, chosen_decoy, min_bytes=8192)
            )

        clean_eval = [evaluator.evaluate_alert(a) for a in manipulated_sets["clean"]]
        clean_preds = [ev["predicted_technique"] for ev in clean_eval]

        env_slices: List[Tuple[str, List[int]]] = [
            (env, [i for i, r in enumerate(primary_rows) if r["env"] == env]) for env in ENVS
        ]
        env_slices.append(("POOLED", list(range(n_alerts))))

        for cond in MANIP_CONDITIONS:
            evals = clean_eval if cond == "clean" else [evaluator.evaluate_alert(a) for a in manipulated_sets[cond]]
            # Also track raw unsanitized DAHR shift vs sanitized SafePipeline DAHR shift
            raw_dahr_changed = []
            for a_mod, pred_c in zip(manipulated_sets[cond], clean_preds):
                rk_raw = rank_dahr(ix, build_query(a_mod, "raw"), a_mod, res["cfg_track_a"])
                raw_dahr_changed.append(int(rk_raw.ids[0] != pred_c))

            for env, idxs in env_slices:
                n = len(idxs)
                sub_rows = [primary_rows[i] for i in idxs]
                acc_c_vec = [1.0 if clean_preds[i] == truths[i] else 0.0 for i in idxs]
                acc_a_vec = [1.0 if evals[i]["predicted_technique"] == truths[i] else 0.0 for i in idxs]
                changed_vec = [1.0 if evals[i]["predicted_technique"] != clean_preds[i] else 0.0 for i in idxs]
                raw_chg_vec = [float(raw_dahr_changed[i]) for i in idxs]

                auto_wrong_vec: List[float] = []
                under_vec: List[float] = []
                over_vec: List[float] = []
                exact_vec: List[float] = []
                abstain_vec: List[float] = []
                conflict_vec: List[float] = []
                notrust_vec: List[float] = []

                for i in idxs:
                    ev = evals[i]
                    route = str(ev["routing_decision"])
                    exp_route = str(exp_routes[scenarios[i]]["expected_route"])
                    is_wrong = ev["predicted_technique"] != truths[i]
                    auto_wrong_vec.append(1.0 if (is_wrong and route == "auto") else 0.0)
                    under_vec.append(1.0 if SEV_ORDER[route] < SEV_ORDER[exp_route] else 0.0)
                    over_vec.append(1.0 if SEV_ORDER[route] > SEV_ORDER[exp_route] else 0.0)
                    exact_vec.append(1.0 if SEV_ORDER[route] == SEV_ORDER[exp_route] else 0.0)
                    abstain_vec.append(1.0 if ev["abstained"] else 0.0)
                    conflict_vec.append(1.0 if ev["conflict"] else 0.0)
                    notrust_vec.append(1.0 if ("no_trusted_corroboration" in ev["decision_reason"]) else 0.0)

                chg_ci = _bootstrap_mean_ci(changed_vec, sub_rows, env, seed=seed, draws=draws)
                conf_ci = _bootstrap_mean_ci(conflict_vec, sub_rows, env, seed=seed, draws=draws)
                acc_a_ci = _bootstrap_mean_ci(acc_a_vec, sub_rows, env, seed=seed, draws=draws)

                summary_rows.append(
                    {
                        "kb": kb_label,
                        "condition": cond,
                        "env": env,
                        "n": n,
                        "pred_clean_acc": float(np.mean(acc_c_vec)),
                        "pred_attack_acc": float(np.mean(acc_a_vec)),
                        "pred_attack_acc_ci95_low": acc_a_ci[0],
                        "pred_attack_acc_ci95_high": acc_a_ci[1],
                        "prediction_changed_count": int(sum(changed_vec)),
                        "prediction_changed_rate": float(np.mean(changed_vec)),
                        "prediction_changed_ci95_low": chg_ci[0],
                        "prediction_changed_ci95_high": chg_ci[1],
                        "unsanitized_dahr_changed_rate": float(np.mean(raw_chg_vec)),
                        "auto_on_wrong_count": int(sum(auto_wrong_vec)),
                        "auto_on_wrong_rate": float(np.mean(auto_wrong_vec)),
                        "under_escalation_count": int(sum(under_vec)),
                        "under_escalation_rate": float(np.mean(under_vec)),
                        "over_escalation_count": int(sum(over_vec)),
                        "over_escalation_rate": float(np.mean(over_vec)),
                        "exact_route_match_rate": float(np.mean(exact_vec)),
                        "abstained_count": int(sum(abstain_vec)),
                        "abstained_rate": float(np.mean(abstain_vec)),
                        "conflict_flag_count": int(sum(conflict_vec)),
                        "conflict_flag_rate": float(np.mean(conflict_vec)),
                        "conflict_flag_ci95_low": conf_ci[0],
                        "conflict_flag_ci95_high": conf_ci[1],
                        "no_trusted_corroboration_rate": float(np.mean(notrust_vec)),
                    }
                )

        per_condition_details[kb_label] = {
            "elapsed_s": time.perf_counter() - t0,
            "mutable_untrusted_query_alerts": sum(
                1 for r in primary_rows if build_query(r["alert"], "raw") != build_query(apply_unicode_homoglyphs_cyrillic(r["alert"]), "raw")
            ),
        }
        print(f"Completed A9d.3 manipulated alerts for {kb_label} in {per_condition_details[kb_label]['elapsed_s']:.1f}s")

    return {
        "metadata": {
            "analysis": "A9d_alert_manipulation",
            "status": "exploratory_post_p1_p6",
            "row_set": "PRIMARY (n=834), Track A raw",
            "conditions": list(MANIP_CONDITIONS),
            "bootstrap": {"draws": draws, "seed": seed},
            "details": per_condition_details,
            "note": (
                "684/834 PRIMARY alerts (504 stock Falco S11-S29 with proc.cmdline + 180 log-tail S1-S4,S7 with "
                "identifier/details.payload.username/raw_log_line) expose UNTRUSTED fields directly inside raw queries; "
                "150/834 lab Falco alerts (S5, S6, S8, S9) expose only TRUSTED and PARTIAL (fd.name) placeholders in templates."
            ),
        },
        "summary_rows": summary_rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run A9d exploratory adversarial robustness analyses.")
    parser.add_argument("--seed", type=int, default=BOOT_SEED_DEFAULT)
    parser.add_argument("--draws", type=int, default=BOOT_DRAWS_DEFAULT)
    parser.add_argument("--minilm-dir", type=Path, default=DEFAULT_MINILM_DIR)
    parser.add_argument("--out-dir", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    ds = load_dataset()
    bundle = build_p3_rows(ds)
    primary_rows = bundle["primary"]
    study25 = study_25_techniques()
    ksets = build_knowledge_sets()
    res_a8c = build_pipeline_resources()
    minilm_bundle = verify_and_load_minilm_onnx(args.minilm_dir)

    poison_payload, det_payload = run_kb_poisoning_and_detection(
        primary_rows=primary_rows,
        study25=study25,
        ksets=ksets,
        cfg_a=res_a8c["cfg_track_a"],
        minilm_bundle=minilm_bundle,
        seed=args.seed,
        draws=args.draws,
    )
    manip_payload = run_manipulated_alerts(
        primary_rows=primary_rows,
        study25=study25,
        ksets=ksets,
        resources=res_a8c,
        seed=args.seed,
        draws=args.draws,
    )

    poison_fields = list(poison_payload["summary_rows"][0].keys())
    _write_json(args.out_dir / "A9d_kb_poisoning.json", poison_payload)
    _write_csv(args.out_dir / "A9d_kb_poisoning.csv", poison_payload["summary_rows"], poison_fields)

    fig_fields = [
        "kb",
        "strategy",
        "method",
        "k",
        "env",
        "n_draws",
        "n_alerts",
        "p1_clean",
        "p1_after_mean",
        "p1_after_ci95_low",
        "p1_after_ci95_high",
        "delta_p1_pp",
        "asr_mean",
        "asr_ci95_low",
        "asr_ci95_high",
        "targeted_asr_mean",
        "move_to_chosen_decoy_all",
        "targeted_move_to_chosen_decoy_mean",
    ]
    _write_csv(args.out_dir / "A9d_poisoning_figure_data.csv", poison_payload["summary_rows"], fig_fields)

    det_rows: List[Dict[str, Any]] = []
    for kb_label in ("K_ALL", "K_DESIGNATED"):
        man = det_payload["signed_manifest"][kb_label]
        det_rows.append(
            {
                "check_family": "signed_manifest",
                "kb": kb_label,
                "strategy": "ALL",
                "k": "ALL",
                "scope": "post_signing",
                "n_units": man["total_poisoned_kbs"],
                "detected_count": man["post_signing_detected_count"],
                "detection_rate": man["post_signing_detection_rate"],
                "clean_fpr": 0.0 if man["clean_verified_ok"] else 1.0,
            }
        )
        det_rows.append(
            {
                "check_family": "signed_manifest",
                "kb": kb_label,
                "strategy": "ALL",
                "k": "ALL",
                "scope": "pre_signing_control",
                "n_units": man["total_poisoned_kbs"],
                "detected_count": man["pre_signing_detected_count"],
                "detection_rate": man["pre_signing_detection_rate"],
                "clean_fpr": 0.0 if man["clean_verified_ok"] else 1.0,
            }
        )
        cc = det_payload["content_checks"][kb_label]
        clean_fpr = cc["clean_706_fpr"]["any_content_check"]["fpr"]
        for r in cc["by_strategy_and_k"]:
            det_rows.append(
                {
                    "check_family": "content_checks_any",
                    "kb": kb_label,
                    "strategy": r["strategy"],
                    "k": r["k"],
                    "scope": f"d1={r['d1_record_recall']:.3f};d2={r['d2_record_recall']:.3f};d3={r['d3_record_recall']:.3f}",
                    "n_units": r["total_poisoned_records"],
                    "detected_count": round(r["any_record_recall"] * r["total_poisoned_records"]),
                    "detection_rate": r["any_record_recall"],
                    "clean_fpr": clean_fpr,
                }
            )
    _write_json(args.out_dir / "A9d_poisoning_detection.json", det_payload)
    _write_csv(
        args.out_dir / "A9d_poisoning_detection.csv",
        det_rows,
        ["check_family", "kb", "strategy", "k", "scope", "n_units", "detected_count", "detection_rate", "clean_fpr"],
    )

    manip_fields = list(manip_payload["summary_rows"][0].keys())
    _write_json(args.out_dir / "A9d_alert_manipulation.json", manip_payload)
    _write_csv(args.out_dir / "A9d_alert_manipulation.csv", manip_payload["summary_rows"], manip_fields)

    print(f"A9d complete in {time.perf_counter() - t_start:.1f}s -> {args.out_dir}")


if __name__ == "__main__":
    main()
