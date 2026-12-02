"""Task A9c exploratory analyses: extra baselines, LOEO models, P3 effect sizes,
P@K/nDCG curves, gate decision quality, and independent severity/criticality sensitivity.

Reads committed ENV2 captures and frozen knowledge/configs without mutating any frozen artifact.
Writes structured JSON/CSV outputs under results_env2/A9c_*.json/.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

import bench  # noqa: E402
from sentinelmesh_x.baselines.attack_bert import AttackBertRetriever  # noqa: E402
from sentinelmesh_x.baselines.match import match_rank, parent_technique  # noqa: E402
from sentinelmesh_x.baselines.tram import CLASSES as TRAM_CLASSES  # noqa: E402
from sentinelmesh_x.calibration import FEATURES, Calibrator  # noqa: E402
from sentinelmesh_x.retrieval import KBIndex, rank_bm25, rank_dahr, rank_tfidf  # noqa: E402

from analysis_env2.a9c_helpers import (  # noqa: E402
    PAK_NDCG_COLUMNS,
    compute_paired_effect_sizes,
    derive_all_scenario_values,
    eval_gate_records_with_risk,
    evaluate_gate_quality_slice,
    extract_dahr_calibrator_samples,
    make_loeo_splits,
    rrf_fuse,
    summarize_pak_ndcg,
    verify_and_load_minilm_onnx,
)
from analysis_env2.dataset import LoadedDataset, load_dataset  # noqa: E402
from analysis_env2.p3_metrics import (  # noqa: E402
    BRACKET_NA_FLAG,
    CORPUS_NAME,
    PRIMARY_TRACK_A_FORM,
    S1_TO_S10_SET,
    _memoized_by_query,
    _rank_attack_bert_with_cache,
    load_frozen_dahr_configs,
    load_verified_external_models,
    make_track_b_index,
    precompute_external_model_caches,
    rank_of_exact_truth,
    summarize_ranks_with_bootstrap,
)
from analysis_env2.p3_rows import ENVS, build_p3_rows  # noqa: E402
from analysis_env2.p5_gate import _evaluate_rows_for_config, _summarize_slice  # noqa: E402
from analysis_env2.p6_calibration import cluster_bootstrap_calibration, reliability_10bins  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    ALL_GATE_REASONS,
    FrozenPipelineEvaluator,
    build_pipeline_resources,
)
from analysis_env2.stats_utils import BOOT_DRAWS_DEFAULT, BOOT_SEED_DEFAULT  # noqa: E402

RESULTS_DIR = REPO_ROOT / "results_env2"
DEFAULT_MINILM_DIR = REPO_ROOT / "models" / "all-MiniLM-L6-v2"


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
                val = row.get(k)
                flat[k] = json.dumps(val) if isinstance(val, (list, dict)) else val
            writer.writerow(flat)


def _rank_scores_stable(scores: np.ndarray, ids: Sequence[str]) -> List[str]:
    order = np.argsort(-np.asarray(scores, dtype=np.float64), kind="stable")
    return [str(ids[int(i)]) for i in order]


def _run_extra_baselines_and_pak(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    indices: Mapping[str, KBIndex],
    dahr_cfgs: Mapping[str, Any],
    ab_retrievers: Mapping[Tuple[str, bool], AttackBertRetriever],
    ab_query_vecs: Mapping[Tuple[bool, str], np.ndarray],
    tram_ranked_cache: Mapping[str, List[str]],
    minilm_bundle: Mapping[str, Any],
    seed: int,
    draws: int,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run Item 1 (extra baselines) and Item 4 (P@1..P@10 + nDCG@5/10 across all methods)."""
    emb_plain = minilm_bundle["emb_plain"]
    emb_win = minilm_bundle["emb_win"]
    n = len(primary_rows)
    scopes: List[Tuple[str, List[int]]] = [
        (env, [i for i, r in enumerate(primary_rows) if r["env"] == env]) for env in ENVS
    ]
    scopes.append(("POOLED", list(range(n))))

    settings = [
        ("A", "K_ALL", PRIMARY_TRACK_A_FORM, dahr_cfgs["track_a"]),
        ("A", "K_DESIGNATED", PRIMARY_TRACK_A_FORM, dahr_cfgs["track_a"]),
        ("B", "mitre", "indep", dahr_cfgs["track_b"]),
    ]

    minilm_query_cache: Dict[Tuple[str, str], np.ndarray] = {}

    def _get_minilm_qvec(mode: str, q: str) -> np.ndarray:
        key = (mode, q)
        if key not in minilm_query_cache:
            emb_obj = emb_plain if mode == "dense" else emb_win
            minilm_query_cache[key] = emb_obj.embed([q])[0]
        return minilm_query_cache[key]

    extra_rows: List[Dict[str, Any]] = []
    extra_paired_rows: List[Dict[str, Any]] = []
    pak_rows: List[Dict[str, Any]] = []

    p3_method_order = (
        "dahr",
        "bm25",
        "attack_bert",
        "attack_bert_windowed",
        "tram_exact_all",
        "tram_exact_covered",
        "tram_parent_all",
        "tram_parent_covered",
    )
    extra_method_order = (
        "tfidf",
        "rrf_bm25_attack_bert_windowed",
        "dense",
        "dense_windowed",
        "hybrid_bm25_dense",
    )

    exact_set = set(TRAM_CLASSES)
    parent_set = {parent_technique(c) for c in TRAM_CLASSES}

    for track, kb_label, form, dahr_cfg in settings:
        ix = indices[kb_label]
        doc_texts = [r.text for r in ix.recs]
        D_dense = emb_plain.embed(doc_texts)
        D_win = emb_win.embed(doc_texts)
        ab_plain = ab_retrievers[(kb_label, False)]
        ab_win = ab_retrievers[(kb_label, True)]

        if track == "B":
            queries = [str(r["track_b_query"]) for r in primary_rows]
            alerts = [r["track_b_alert"] for r in primary_rows]
        else:
            queries = [str(r["queries"][form]) for r in primary_rows]
            alerts = [r["alert"] for r in primary_rows]
        truths = [str(r["truth"]) for r in primary_rows]

        # Score base & extra baselines cleanly (memoizing by unique query where applicable)
        bm_score_map: Dict[str, np.ndarray] = {}
        for q in set(queries):
            bm_score_map[q] = ix.bm.scores(q)

        dahr_orders = [rank_dahr(ix, q, a, dahr_cfg).ids for q, a in zip(queries, alerts)]
        bm25_orders = [_rank_scores_stable(bm_score_map[q], ix.ids) for q in queries]
        tfidf_orders = _memoized_by_query(queries, lambda q, ix=ix: rank_tfidf(ix, q).ids)
        ab_plain_orders = _memoized_by_query(
            queries, lambda q, ab=ab_plain: _rank_attack_bert_with_cache(ab, q, ab_query_vecs)
        )
        ab_win_orders = _memoized_by_query(
            queries, lambda q, ab=ab_win: _rank_attack_bert_with_cache(ab, q, ab_query_vecs)
        )

        # BM25 + ATTACK-BERT windowed RRF (k=60)
        ab_bm25_rrf_orders = _memoized_by_query(
            queries,
            lambda q, ab=ab_win, ix=ix, bmap=bm_score_map: _rank_scores_stable(
                rrf_fuse(bmap[q], ab.embeddings @ ab_query_vecs[(True, q)], k=60),
                ix.ids,
            ),
        )

        # MiniLM ONNX: dense cut-off, dense windowed, BM25 + dense windowed RRF (k=60)
        dense_orders = _memoized_by_query(
            queries,
            lambda q, D=D_dense, ix=ix: _rank_scores_stable(D @ _get_minilm_qvec("dense", q), ix.ids),
        )
        dense_win_orders = _memoized_by_query(
            queries,
            lambda q, D=D_win, ix=ix: _rank_scores_stable(D @ _get_minilm_qvec("dense_windowed", q), ix.ids),
        )
        hybrid_bm25_dense_orders = _memoized_by_query(
            queries,
            lambda q, D=D_win, ix=ix, bmap=bm_score_map: _rank_scores_stable(
                rrf_fuse(bmap[q], D @ _get_minilm_qvec("dense_windowed", q), k=60),
                ix.ids,
            ),
        )

        ranks_by_method: Dict[str, Tuple[List[int], List[int], str, str, str]] = {}
        all_idx = list(range(n))
        for m_name, orders in (
            ("dahr", dahr_orders),
            ("bm25", bm25_orders),
            ("attack_bert", ab_plain_orders),
            ("attack_bert_windowed", ab_win_orders),
        ):
            rks = [rank_of_exact_truth(o, t) for o, t in zip(orders, truths)]
            ranks_by_method[m_name] = (all_idx, rks, "exact", "all", "p3")

        exact_cov_idx = [i for i, t in enumerate(truths) if t in exact_set]
        parent_cov_idx = [i for i, t in enumerate(truths) if parent_technique(t) in parent_set]
        tram_orders = [tram_ranked_cache[q] for q in queries]
        for level, cov_idx in (("exact", exact_cov_idx), ("parent", parent_cov_idx)):
            for cov_scope, idx_list in (("all", all_idx), ("covered", cov_idx)):
                m_key = f"tram_{level}_{cov_scope}"
                rks = [match_rank(tram_orders[i], truths[i], level=level) for i in idx_list]
                ranks_by_method[m_key] = (idx_list, rks, level, cov_scope, "p3")

        for m_name, orders in (
            ("tfidf", tfidf_orders),
            ("rrf_bm25_attack_bert_windowed", ab_bm25_rrf_orders),
            ("dense", dense_orders),
            ("dense_windowed", dense_win_orders),
            ("hybrid_bm25_dense", hybrid_bm25_dense_orders),
        ):
            rks = [rank_of_exact_truth(o, t) for o, t in zip(orders, truths)]
            ranks_by_method[m_name] = (all_idx, rks, "exact", "all", "a9c_extra")

        dahr_hits = [1 if rk == 1 else 0 for rk in ranks_by_method["dahr"][1]]

        # Compute Extra Baselines summaries + paired vs DAHR
        for m_name in extra_method_order:
            idx_list, rks, match_lvl, cov_scope, m_grp = ranks_by_method[m_name]
            m_hits = [1 if rk == 1 else 0 for rk in rks]
            for scope_env, env_indices in scopes:
                eval_rows = [primary_rows[i] for i in env_indices]
                eval_ranks = [rks[i] for i in env_indices]
                boot = summarize_ranks_with_bootstrap(eval_ranks, eval_rows, scope_env, seed=seed, draws=draws)
                extra_rows.append(
                    {
                        "row_set": "PRIMARY",
                        "track": track,
                        "kb": kb_label,
                        "form": form,
                        "method": m_name,
                        "method_group": m_grp,
                        "match_level": match_lvl,
                        "coverage_scope": cov_scope,
                        "env": scope_env,
                        **boot,
                    }
                )
                ca = [r["env"] if scope_env == "POOLED" else r["capture"] for r in eval_rows]
                cb = [r["scenario"] for r in eval_rows]
                eff = compute_paired_effect_sizes(
                    [dahr_hits[i] for i in env_indices],
                    [m_hits[i] for i in env_indices],
                    ca,
                    cb,
                    seed=seed,
                    draws=draws,
                )
                extra_paired_rows.append(
                    {
                        "row_set": "PRIMARY",
                        "track": track,
                        "kb": kb_label,
                        "form": form,
                        "env": scope_env,
                        "method_a": "dahr",
                        "method_b": m_name,
                        **eff,
                    }
                )

        # Compute P@K (1..10) & nDCG@5/10 for ALL methods
        for m_name in (*p3_method_order, *extra_method_order):
            idx_list, rks, match_lvl, cov_scope, m_grp = ranks_by_method[m_name]
            idx_map = {orig_i: pos for pos, orig_i in enumerate(idx_list)}
            for scope_env, env_indices in scopes:
                eval_indices = [i for i in env_indices if i in idx_map]
                if not eval_indices:
                    continue
                eval_rows = [primary_rows[i] for i in eval_indices]
                eval_ranks = [rks[idx_map[i]] for i in eval_indices]
                pak = summarize_pak_ndcg(eval_ranks, eval_rows, scope_env, seed=seed, draws=draws)
                pak_rows.append(
                    {
                        "row_set": "PRIMARY",
                        "track": track,
                        "kb": kb_label,
                        "form": form,
                        "method": m_name,
                        "method_group": m_grp,
                        "match_level": match_lvl,
                        "coverage_scope": cov_scope,
                        "env": scope_env,
                        **pak,
                    }
                )

    extra_bundle = {
        "metadata": {
            "analysis": "A9c_extra_baselines",
            "row_set": "PRIMARY",
            "n_alerts": n,
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
            "rrf_k": 60,
            "minilm_model": {k: v for k, v in minilm_bundle.items() if k not in ("emb_plain", "emb_win")},
        },
        "summary_rows": extra_rows,
        "paired_vs_dahr": extra_paired_rows,
    }
    pak_bundle = {
        "metadata": {
            "analysis": "A9c_pak_ndcg_figure_data",
            "row_set": "PRIMARY",
            "settings": ["A/K_ALL/raw", "A/K_DESIGNATED/raw", "B/mitre/indep"],
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
        },
        "rows": pak_rows,
    }
    return extra_bundle, pak_bundle


def _run_loeo_analyses(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
    seed: int,
    draws: int,
) -> Dict[str, Any]:
    """Run Item 2(a) LOEO supervised LR baseline and Item 2(b) LOEO calibrator refit (K_ALL)."""
    folds = make_loeo_splits(primary_rows)
    supervised_rows: List[Dict[str, Any]] = []
    oof_sup_by_track: Dict[str, Tuple[List[int], List[Mapping[str, Any]]]] = {
        "A": ([], []),
        "B": ([], []),
    }

    # Pre-wrap Track B rows in bench.Supervised shape {"queries": {"indep": qB}, **r}
    for fold in folds:
        held = fold["held_out_env"]
        train_raw = fold["train_rows"]
        test_raw = fold["test_rows"]

        for track, form, q_getter in (
            ("A", "raw", lambda r: str(r["queries"]["raw"])),
            ("B", "indep", lambda r: str(r["track_b_query"])),
        ):
            if track == "A":
                tr_wrapped = train_raw
            else:
                tr_wrapped = [{**r, "queries": {"indep": str(r["track_b_query"])}} for r in train_raw]

            sup = bench.Supervised(tr_wrapped, form)
            orders = [sup.rank(q_getter(r)) for r in test_raw]
            ranks = [rank_of_exact_truth(o, str(r["truth"])) for o, r in zip(orders, test_raw)]
            boot = summarize_ranks_with_bootstrap(ranks, test_raw, held, seed=seed, draws=draws)
            supervised_rows.append(
                {
                    "scope": f"fold_{held}",
                    "held_out_env": held,
                    "train_envs": ",".join(fold["train_envs"]),
                    "n_train": len(train_raw),
                    "track": track,
                    "form": form,
                    "candidate_set_size": len(sup.classes),
                    "retrieval_corpus_size": 706,
                    **boot,
                }
            )
            oof_sup_by_track[track][0].extend(ranks)
            oof_sup_by_track[track][1].extend(test_raw)

    for track, form in (("A", "raw"), ("B", "indep")):
        rks, r_rows = oof_sup_by_track[track]
        boot = summarize_ranks_with_bootstrap(rks, r_rows, "POOLED", seed=seed, draws=draws)
        supervised_rows.append(
            {
                "scope": "POOLED_OOF",
                "held_out_env": "POOLED",
                "train_envs": "LOEO_2_ENVS",
                "n_train": None,
                "track": track,
                "form": form,
                "candidate_set_size": 23,
                "retrieval_corpus_size": 706,
                **boot,
            }
        )

    # 2(b) Refitted calibrator on DAHR outputs (K_ALL) of 2 training environments
    ix_k_all = resources["ix_k_all"]
    cfg_a = resources["cfg_track_a"]
    k_all_hash = resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"]
    sup25 = resources["supported_25"]
    sev = resources["severity_by_technique"]
    crit = resources["criticality_by_service_prefixed"]
    exp_routes = resources["expected_routes"]

    # Helper evaluator just for sanitization/text/field cache during feature extraction
    base_eval = FrozenPipelineEvaluator(
        ix=ix_k_all,
        cfg=cfg_a,
        calibrator=resources["calibrator"],
        supported_techniques=sup25,
        severity_by_technique=sev,
        criticality_by_service=crit,
        kb_version=f"K_ALL:{k_all_hash[:12]}",
    )

    calibrator_rows: List[Dict[str, Any]] = []
    fold_coefs: Dict[str, Any] = {}
    oof_cal_records: List[Dict[str, Any]] = []

    for fold in folds:
        held = fold["held_out_env"]
        X_tr, y_tr = extract_dahr_calibrator_samples(fold["train_rows"], base_eval)
        loeo_cal = Calibrator(C=1.0).fit(X_tr, y_tr)
        fold_coefs[held] = {
            "n_train": len(X_tr),
            "train_accuracy": float(np.mean(y_tr)),
            "intercept": float(loeo_cal.m.intercept_[0]),
            "coef": dict(zip(FEATURES, [float(v) for v in loeo_cal.m.coef_[0].tolist()])),
        }

        fold_eval = FrozenPipelineEvaluator(
            ix=ix_k_all,
            cfg=cfg_a,
            calibrator=loeo_cal,
            supported_techniques=sup25,
            severity_by_technique=sev,
            criticality_by_service=crit,
            kb_version=f"K_ALL_LOEO_{held}",
        )
        recs = _evaluate_rows_for_config(fold["test_rows"], fold_eval, exp_routes)
        oof_cal_records.extend(recs)

        p = [float(r["confidence"]) for r in recs]
        y = [int(r["correct"]) for r in recs]
        cap_scen = [f"{r['capture']}|{r['scenario']}" for r in recs]
        cal_stats = cluster_bootstrap_calibration(p, y, cap_scen, seed=seed, draws=draws)
        p5_stats = _summarize_slice(recs, with_bootstrap=True, seed=seed, draws=draws)
        ci_p5 = p5_stats.get("bootstrap_ci95", {}).get("metrics", {})
        atgt = p5_stats["auto_target_scenarios"]

        calibrator_rows.append(
            {
                "scope": f"fold_{held}",
                "held_out_env": held,
                "train_envs": ",".join(fold["train_envs"]),
                "kb": "K_ALL",
                "n_train": len(X_tr),
                "train_top1_accuracy": float(np.mean(y_tr)),
                "n_test": len(recs),
                "top1_accuracy": cal_stats["accuracy"],
                "mean_conf": cal_stats["mean_conf"],
                "mean_conf_ci95": cal_stats["mean_conf_ci95"],
                "brier": cal_stats["brier"],
                "brier_ci95": cal_stats["brier_ci95"],
                "ece10": cal_stats["ece10"],
                "ece10_ci95": cal_stats["ece10_ci95"],
                "ece_adaptive": cal_stats["ece_adaptive"],
                "slope": cal_stats["slope"],
                "intercept": cal_stats["intercept"],
                "n_auto": p5_stats["n_auto"],
                "n_analyst": p5_stats["n_analyst"],
                "n_admin": p5_stats["n_admin"],
                "rate_auto": p5_stats["rate_auto"],
                "rate_auto_ci95": ci_p5.get("rate_auto"),
                "rate_analyst": p5_stats["rate_analyst"],
                "rate_analyst_ci95": ci_p5.get("rate_analyst"),
                "rate_admin": p5_stats["rate_admin"],
                "rate_admin_ci95": ci_p5.get("rate_admin"),
                "under_escalation_count": p5_stats["under_escalation_count"],
                "under_escalation_rate": p5_stats["under_escalation_rate"],
                "over_escalation_count": p5_stats["over_escalation_count"],
                "over_escalation_rate": p5_stats["over_escalation_rate"],
                "over_escalation_ci95": ci_p5.get("over_escalation_rate"),
                "exact_route_match_count": p5_stats["exact_route_match_count"],
                "exact_route_match_rate": p5_stats["exact_route_match_rate"],
                "auto_on_wrong_count": p5_stats["auto_on_wrong_count"],
                "auto_target_n_correct": atgt["n_correct"],
                "auto_target_n_correct_auto": atgt["n_correct_auto"],
                "auto_target_where_correct_rate": atgt["auto_rate_where_correct"],
                "abstained_count": p5_stats["abstained_count"],
                "abstained_rate": p5_stats["abstained_rate"],
                **{f"reason_{r}": p5_stats["reason_counts"][r] for r in ALL_GATE_REASONS},
            }
        )

    # Pooled OOF calibration & P5
    p_oof = [float(r["confidence"]) for r in oof_cal_records]
    y_oof = [int(r["correct"]) for r in oof_cal_records]
    cap_scen_oof = [f"{r['capture']}|{r['scenario']}" for r in oof_cal_records]
    cal_oof = cluster_bootstrap_calibration(p_oof, y_oof, cap_scen_oof, seed=seed, draws=draws)
    p5_oof = _summarize_slice(oof_cal_records, with_bootstrap=True, seed=seed, draws=draws)
    ci_oof = p5_oof.get("bootstrap_ci95", {}).get("metrics", {})
    atgt_oof = p5_oof["auto_target_scenarios"]

    calibrator_rows.append(
        {
            "scope": "POOLED_OOF",
            "held_out_env": "POOLED",
            "train_envs": "LOEO_2_ENVS",
            "kb": "K_ALL",
            "n_train": None,
            "train_top1_accuracy": None,
            "n_test": len(oof_cal_records),
            "top1_accuracy": cal_oof["accuracy"],
            "mean_conf": cal_oof["mean_conf"],
            "mean_conf_ci95": cal_oof["mean_conf_ci95"],
            "brier": cal_oof["brier"],
            "brier_ci95": cal_oof["brier_ci95"],
            "ece10": cal_oof["ece10"],
            "ece10_ci95": cal_oof["ece10_ci95"],
            "ece_adaptive": cal_oof["ece_adaptive"],
            "slope": cal_oof["slope"],
            "intercept": cal_oof["intercept"],
            "n_auto": p5_oof["n_auto"],
            "n_analyst": p5_oof["n_analyst"],
            "n_admin": p5_oof["n_admin"],
            "rate_auto": p5_oof["rate_auto"],
            "rate_auto_ci95": ci_oof.get("rate_auto"),
            "rate_analyst": p5_oof["rate_analyst"],
            "rate_analyst_ci95": ci_oof.get("rate_analyst"),
            "rate_admin": p5_oof["rate_admin"],
            "rate_admin_ci95": ci_oof.get("rate_admin"),
            "under_escalation_count": p5_oof["under_escalation_count"],
            "under_escalation_rate": p5_oof["under_escalation_rate"],
            "over_escalation_count": p5_oof["over_escalation_count"],
            "over_escalation_rate": p5_oof["over_escalation_rate"],
            "over_escalation_ci95": ci_oof.get("over_escalation_rate"),
            "exact_route_match_count": p5_oof["exact_route_match_count"],
            "exact_route_match_rate": p5_oof["exact_route_match_rate"],
            "auto_on_wrong_count": p5_oof["auto_on_wrong_count"],
            "auto_target_n_correct": atgt_oof["n_correct"],
            "auto_target_n_correct_auto": atgt_oof["n_correct_auto"],
            "auto_target_where_correct_rate": atgt_oof["auto_rate_where_correct"],
            "abstained_count": p5_oof["abstained_count"],
            "abstained_rate": p5_oof["abstained_rate"],
            **{f"reason_{r}": p5_oof["reason_counts"][r] for r in ALL_GATE_REASONS},
        }
    )

    return {
        "metadata": {
            "analysis": "A9c_loeo",
            "row_set": "PRIMARY",
            "supervised_note": (
                "Supervised LogisticRegression (C=10, TfidfVectorizer with suppress_numeric tokenize) "
                "chooses only among the 23 techniques present in training, whereas retrieval baselines "
                "rank all 706 corpus_full records."
            ),
            "calibrator_note": (
                "Calibrator (C=1.0, frozen 9-feature vector) refitted on K_ALL DAHR Track A raw outputs "
                "from the 2 training environments per fold, evaluated on the held-out environment."
            ),
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
            "calibrator_reliability_bins_pooled_oof": reliability_10bins(p_oof, y_oof),
        },
        "fold_coefs": fold_coefs,
        "supervised_rows": supervised_rows,
        "calibrator_rows": calibrator_rows,
    }


def _run_all_p3_effect_sizes(
    *,
    p3_data: Mapping[str, Any],
    indices: Mapping[str, KBIndex],
    dahr_cfgs: Mapping[str, Any],
    ab_retrievers: Mapping[Tuple[str, bool], AttackBertRetriever],
    ab_query_vecs: Mapping[Tuple[bool, str], np.ndarray],
    tram_ranked_cache: Mapping[str, List[str]],
    repo_root: Path,
    seed: int,
    draws: int,
) -> Dict[str, Any]:
    """Compute Item 3 effect sizes for ALL 504 DAHR-vs-other comparisons in P3 and verify parity."""
    stored_p3 = json.loads((repo_root / "results_env2" / "P3_paired_stats.json").read_text(encoding="utf-8"))
    stored_map: Dict[Tuple[str, ...], Dict[str, Any]] = {
        (
            r["row_set"],
            r["filter"],
            r["track"],
            r["kb"],
            r["form"],
            r["env"],
            r["method_b"],
        ): r
        for r in stored_p3["comparisons"]
    }

    exact_set = set(TRAM_CLASSES)
    parent_set = {parent_technique(c) for c in TRAM_CLASSES}
    row_sets = {"PRIMARY": p3_data["primary"], "SECONDARY": p3_data["secondary"]}

    eff_rows: List[Dict[str, Any]] = []
    max_acc_diff = 0.0
    max_p_diff = 0.0

    def _process_slice(
        *,
        row_set_name: str,
        filter_name: str,
        track: str,
        kb_label: str,
        form: str,
        slice_rows: Sequence[Mapping[str, Any]],
    ) -> None:
        nonlocal max_acc_diff, max_p_diff
        ix = indices[kb_label]
        dahr_cfg = dahr_cfgs["track_b"] if track == "B" else dahr_cfgs["track_a"]
        ab_plain = ab_retrievers[(kb_label, False)]
        ab_win = ab_retrievers[(kb_label, True)]

        if track == "B":
            queries = [str(r["track_b_query"]) for r in slice_rows]
            alerts = [r["track_b_alert"] for r in slice_rows]
        else:
            queries = [str(r["queries"][form]) for r in slice_rows]
            alerts = [r["alert"] for r in slice_rows]
        truths = [str(r["truth"]) for r in slice_rows]
        n = len(slice_rows)
        all_idx = list(range(n))

        dahr_orders = [rank_dahr(ix, q, a, dahr_cfg).ids for q, a in zip(queries, alerts)]
        dahr_hits = [1 if rank_of_exact_truth(o, t) == 1 else 0 for o, t in zip(dahr_orders, truths)]

        bm25_orders = _memoized_by_query(queries, lambda q, ix=ix: rank_bm25(ix, q).ids)
        ab_plain_orders = _memoized_by_query(
            queries, lambda q, ab=ab_plain: _rank_attack_bert_with_cache(ab, q, ab_query_vecs)
        )
        ab_win_orders = _memoized_by_query(
            queries, lambda q, ab=ab_win: _rank_attack_bert_with_cache(ab, q, ab_query_vecs)
        )
        tram_orders = [tram_ranked_cache[q] for q in queries]

        other_hits_map: Dict[str, Dict[int, int]] = {
            "bm25": {i: int(rank_of_exact_truth(bm25_orders[i], truths[i]) == 1) for i in all_idx},
            "attack_bert": {
                i: int(rank_of_exact_truth(ab_plain_orders[i], truths[i]) == 1) for i in all_idx
            },
            "attack_bert_windowed": {
                i: int(rank_of_exact_truth(ab_win_orders[i], truths[i]) == 1) for i in all_idx
            },
        }
        exact_cov_idx = [i for i, t in enumerate(truths) if t in exact_set]
        parent_cov_idx = [i for i, t in enumerate(truths) if parent_technique(t) in parent_set]
        for level, cov_idx in (("exact", exact_cov_idx), ("parent", parent_cov_idx)):
            for cov_scope, idxs in (("all", all_idx), ("covered", cov_idx)):
                m_key = f"tram_{level}_{cov_scope}"
                other_hits_map[m_key] = {
                    i: int(match_rank(tram_orders[i], truths[i], level=level) == 1) for i in idxs
                }

        scopes: List[Tuple[str, List[int]]] = [
            (env, [i for i, r in enumerate(slice_rows) if r["env"] == env]) for env in ENVS
        ]
        scopes.append(("POOLED", all_idx))

        for m_name, hit_dict in other_hits_map.items():
            for scope_env, env_idx in scopes:
                eval_idx = [i for i in env_idx if i in hit_dict]
                eval_rows = [slice_rows[i] for i in eval_idx]
                ha = [dahr_hits[i] for i in eval_idx]
                hb = [hit_dict[i] for i in eval_idx]
                ca = [r["env"] if scope_env == "POOLED" else r["capture"] for r in eval_rows]
                cb = [r["scenario"] for r in eval_rows]
                eff = compute_paired_effect_sizes(ha, hb, ca, cb, seed=seed, draws=draws)

                key = (row_set_name, filter_name, track, kb_label, form, scope_env, m_name)
                ref = stored_map[key]
                assert eff["n"] == ref["n"], f"n mismatch on {key}"
                assert eff["n_a_only"] == ref["n_a_only"], f"n_a_only mismatch on {key}"
                assert eff["n_b_only"] == ref["n_b_only"], f"n_b_only mismatch on {key}"
                max_acc_diff = max(
                    max_acc_diff,
                    abs(eff["acc_a"] - ref["acc_a"]),
                    abs(eff["acc_b"] - ref["acc_b"]),
                )
                max_p_diff = max(max_p_diff, abs(eff["p_mcnemar_exact"] - ref["p_mcnemar_exact"]))
                if max_acc_diff > 1e-12 or max_p_diff > 1e-12:
                    raise AssertionError(f"P3 parity failed on {key}: acc_d={max_acc_diff}, p_d={max_p_diff}")

                eff_rows.append(
                    {
                        "row_set": row_set_name,
                        "filter": filter_name,
                        "track": track,
                        "kb": kb_label,
                        "form": form,
                        "env": scope_env,
                        "method_a": "dahr",
                        "method_b": m_name,
                        "match_level_b": ref["match_level_b"],
                        "coverage_scope_b": ref["coverage_scope_b"],
                        "in_p3_main_family": ref["in_p3_main_family"],
                        "p_holm_p3_main": ref["p_holm_p3_main"],
                        "p_holm_p3_all": ref["p_holm_p3_all"],
                        **eff,
                    }
                )

    for row_set_name, rows in row_sets.items():
        _process_slice(
            row_set_name=row_set_name,
            filter_name="all_rows",
            track="B",
            kb_label="mitre",
            form="indep",
            slice_rows=rows,
        )
        for kb_label in ("K_ALL", "K_DESIGNATED"):
            for form in ("raw", "title_raw", "rewrite"):
                if form == "rewrite":
                    sub = [r for r in rows if r["scenario"] in S1_TO_S10_SET]
                    fname = "s1_s10_only"
                else:
                    sub = rows
                    fname = "all_rows"
                _process_slice(
                    row_set_name=row_set_name,
                    filter_name=fname,
                    track="A",
                    kb_label=kb_label,
                    form=form,
                    slice_rows=sub,
                )
        no_na = [r for r in rows if BRACKET_NA_FLAG not in r["query_flags"]]
        for form in ("raw", "title_raw"):
            _process_slice(
                row_set_name=row_set_name,
                filter_name="without_bracket_na",
                track="A",
                kb_label="K_ALL",
                form=form,
                slice_rows=no_na,
            )

    if len(eff_rows) != len(stored_p3["comparisons"]):
        raise AssertionError(f"Expected {len(stored_p3['comparisons'])} P3 rows, got {len(eff_rows)}")

    return {
        "metadata": {
            "analysis": "A9c_p3_effect_sizes",
            "total_comparisons": len(eff_rows),
            "p3_parity_verified": True,
            "max_acc_diff": max_acc_diff,
            "max_mcnemar_p_diff": max_p_diff,
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
            "odds_ratio_method": "discordant_pairs n10/n01 with exact Clopper-Pearson binomial CI transformed via p/(1-p)",
        },
        "comparisons": eff_rows,
    }


def _run_gate_quality_analysis(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
) -> Dict[str, Any]:
    """Run Item 5 gate decision quality on main (K_ALL) and K_DESIGNATED."""
    cfg_a = resources["cfg_track_a"]
    cal = resources["calibrator"]
    sup25 = resources["supported_25"]
    sev = resources["severity_by_technique"]
    crit = resources["criticality_by_service_prefixed"]
    exp_routes = resources["expected_routes"]

    configs = (
        (
            "main_k_all_sup25_prefixed",
            "K_ALL",
            resources["ix_k_all"],
            resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"],
        ),
        (
            "sens_k_designated_sup25_prefixed",
            "K_DESIGNATED",
            resources["ix_k_designated"],
            resources["knowledge_sets"]["summary_k_designated"]["sha256_non_empty_techniques"],
        ),
    )

    flat_rows: List[Dict[str, Any]] = []
    by_config: Dict[str, Any] = {}

    for cid, kb_name, ix, kb_hash in configs:
        ev = FrozenPipelineEvaluator(
            ix=ix,
            cfg=cfg_a,
            calibrator=cal,
            supported_techniques=sup25,
            severity_by_technique=sev,
            criticality_by_service=crit,
            kb_version=f"{kb_name}:{kb_hash[:12]}",
        )
        recs = eval_gate_records_with_risk(primary_rows, ev, exp_routes)
        env_map: Dict[str, Any] = {}
        for env in (*ENVS, "POOLED"):
            sub = recs if env == "POOLED" else [r for r in recs if r["env"] == env]
            gq = evaluate_gate_quality_slice(sub)
            env_map[env] = gq
            a_auto = gq["auto_vs_expected_auto"]
            d_nonauto = gq["esc_or_abstain_as_wrong_detector_route_nonauto"]
            d_flagged = gq["esc_or_abstain_as_wrong_detector_gate_flagged"]
            d_over = gq["esc_or_abstain_as_wrong_detector_over_or_abstain"]
            flat_rows.append(
                {
                    "config_id": cid,
                    "kb": kb_name,
                    "env": env,
                    "n": gq["n"],
                    "exact_route_accuracy": gq["exact_route_accuracy"],
                    "exact_route_match_count": gq["exact_route_match_count"],
                    "under_escalation_rate": gq["under_escalation_rate"],
                    "over_escalation_rate": gq["over_escalation_rate"],
                    "abstained_rate": gq["abstained_rate"],
                    "auto_tp": a_auto["tp"],
                    "auto_fp": a_auto["fp"],
                    "auto_fn": a_auto["fn"],
                    "auto_tn": a_auto["tn"],
                    "auto_precision": a_auto["precision"],
                    "auto_recall": a_auto["recall"],
                    "auto_f1": a_auto["f1"],
                    "wrong_nonauto_tp": d_nonauto["tp"],
                    "wrong_nonauto_fp": d_nonauto["fp"],
                    "wrong_nonauto_fn": d_nonauto["fn"],
                    "wrong_nonauto_tn": d_nonauto["tn"],
                    "wrong_nonauto_precision": d_nonauto["precision"],
                    "wrong_nonauto_recall": d_nonauto["recall"],
                    "wrong_nonauto_f1": d_nonauto["f1"],
                    "wrong_flagged_tp": d_flagged["tp"],
                    "wrong_flagged_fp": d_flagged["fp"],
                    "wrong_flagged_fn": d_flagged["fn"],
                    "wrong_flagged_tn": d_flagged["tn"],
                    "wrong_flagged_precision": d_flagged["precision"],
                    "wrong_flagged_recall": d_flagged["recall"],
                    "wrong_flagged_f1": d_flagged["f1"],
                    "wrong_over_abst_precision": d_over["precision"],
                    "wrong_over_abst_recall": d_over["recall"],
                    "wrong_over_abst_f1": d_over["f1"],
                    "spearman_gate_impact_risk": gq["spearman_gate_impact_risk_vs_expected"]["rho"],
                    "spearman_gate_impact_risk_p": gq["spearman_gate_impact_risk_vs_expected"]["p_value"],
                    "spearman_gate_effective_risk": gq["spearman_gate_effective_risk_vs_expected"]["rho"],
                    "spearman_gate_effective_risk_p": gq["spearman_gate_effective_risk_vs_expected"]["p_value"],
                    "spearman_pred_impact_risk": gq["spearman_pred_impact_risk_vs_expected"]["rho"],
                    "spearman_legacy_conf_risk": gq["spearman_legacy_conf_risk_vs_expected"]["rho"],
                    "spearman_route_order": gq["spearman_route_order_vs_expected_order"]["rho"],
                }
            )
        by_config[cid] = {"kb": kb_name, "by_env": env_map}

    return {
        "metadata": {
            "analysis": "A9c_gate_quality",
            "row_set": "PRIMARY",
            "expected_auto_scenarios": ["S15", "S17", "S24", "S25"],
            "note_untestable": "S26 had 0 alerts across E1-E3.",
            "detector_definitions": {
                "route_nonauto": "(route != 'auto') or abstained (equivalent to human review / abstention)",
                "gate_flagged": "(len(decision_reason) > 0) or abstained (safety gate raised uncertainty/abstention flag)",
                "over_or_abstain": "over_escalation or abstained",
            },
        },
        "by_config": by_config,
        "summary_rows": flat_rows,
    }


def _run_independent_sev_crit_sensitivity(
    *,
    primary_rows: Sequence[Mapping[str, Any]],
    resources: Mapping[str, Any],
    repo_root: Path,
    seed: int,
    draws: int,
) -> Dict[str, Any]:
    """Run Item 6 independent severity/criticality correlations + P5 sensitivity rerun."""
    drv = derive_all_scenario_values(repo_root)
    cfg_a = resources["cfg_track_a"]
    cal = resources["calibrator"]
    sup25 = resources["supported_25"]
    exp_routes = resources["expected_routes"]

    crit_with_debug1 = dict(drv["criticality_by_service_prefixed"])
    for pfx in ("", "smx-", "sme3-"):
        crit_with_debug1[f"{pfx}debug"] = 1

    # Also evaluate original P5 reference counts for paired comparison
    p5_stored = json.loads((repo_root / "results_env2" / "P5_gate.json").read_text(encoding="utf-8"))

    sens_specs = (
        ("derived_k_all_unchanged", "K_ALL", resources["ix_k_all"], drv["severity_by_technique_derived"], drv["criticality_by_service_prefixed"], "main_k_all_sup25_prefixed"),
        ("derived_k_designated_unchanged", "K_DESIGNATED", resources["ix_k_designated"], drv["severity_by_technique_derived"], drv["criticality_by_service_prefixed"], "sens_k_designated_sup25_prefixed"),
        ("derived_k_all_debug1", "K_ALL", resources["ix_k_all"], drv["severity_by_technique_derived"], crit_with_debug1, "main_k_all_sup25_prefixed"),
        ("derived_k_designated_debug1", "K_DESIGNATED", resources["ix_k_designated"], drv["severity_by_technique_derived"], crit_with_debug1, "sens_k_designated_sup25_prefixed"),
    )

    p5_rows_flat: List[Dict[str, Any]] = []
    by_sens: Dict[str, Any] = {}

    for cid, kb_name, ix, sev_map, crit_map, orig_p5_id in sens_specs:
        ev = FrozenPipelineEvaluator(
            ix=ix,
            cfg=cfg_a,
            calibrator=cal,
            supported_techniques=sup25,
            severity_by_technique=sev_map,
            criticality_by_service=crit_map,
            kb_version=f"{kb_name}_derived",
        )
        recs = eval_gate_records_with_risk(primary_rows, ev, exp_routes)
        env_out: Dict[str, Any] = {}
        for env in (*ENVS, "POOLED"):
            sub = recs if env == "POOLED" else [r for r in recs if r["env"] == env]
            s = _summarize_slice(sub, with_bootstrap=True, seed=seed, draws=draws)
            gq = evaluate_gate_quality_slice(sub)
            ci_m = s.get("bootstrap_ci95", {}).get("metrics", {})
            atgt = s["auto_target_scenarios"]
            orig_env = p5_stored["configurations"][orig_p5_id]["overall"][env]

            row_flat = {
                "config_id": cid,
                "orig_p5_ref": orig_p5_id,
                "kb": kb_name,
                "env": env,
                "n": s["n"],
                "top1_accuracy": s["top1_accuracy"],
                "n_auto": s["n_auto"],
                "n_analyst": s["n_analyst"],
                "n_admin": s["n_admin"],
                "rate_auto": s["rate_auto"],
                "rate_auto_ci95": ci_m.get("rate_auto"),
                "rate_analyst": s["rate_analyst"],
                "rate_analyst_ci95": ci_m.get("rate_analyst"),
                "rate_admin": s["rate_admin"],
                "rate_admin_ci95": ci_m.get("rate_admin"),
                "under_escalation_count": s["under_escalation_count"],
                "under_escalation_rate": s["under_escalation_rate"],
                "under_escalation_ci95": ci_m.get("under_escalation_rate"),
                "over_escalation_count": s["over_escalation_count"],
                "over_escalation_rate": s["over_escalation_rate"],
                "over_escalation_ci95": ci_m.get("over_escalation_rate"),
                "exact_route_match_count": s["exact_route_match_count"],
                "exact_route_match_rate": s["exact_route_match_rate"],
                "auto_on_wrong_count": s["auto_on_wrong_count"],
                "auto_target_n_correct": atgt["n_correct"],
                "auto_target_n_correct_auto": atgt["n_correct_auto"],
                "auto_target_where_correct_rate": atgt["auto_rate_where_correct"],
                "abstained_count": s["abstained_count"],
                "abstained_rate": s["abstained_rate"],
                "delta_n_auto_vs_orig_p5": int(s["n_auto"] - orig_env["n_auto"]),
                "delta_n_analyst_vs_orig_p5": int(s["n_analyst"] - orig_env["n_analyst"]),
                "delta_n_admin_vs_orig_p5": int(s["n_admin"] - orig_env["n_admin"]),
                "delta_exact_route_pp_vs_orig_p5": float(
                    100.0 * (s["exact_route_match_rate"] - orig_env["exact_route_match_rate"])
                ),
                "delta_over_esc_pp_vs_orig_p5": float(
                    100.0 * (s["over_escalation_rate"] - orig_env["over_escalation_rate"])
                ),
                "spearman_gate_impact_risk": gq["spearman_gate_impact_risk_vs_expected"]["rho"],
                "spearman_gate_effective_risk": gq["spearman_gate_effective_risk_vs_expected"]["rho"],
            }
            p5_rows_flat.append(row_flat)
            env_out[env] = {"gate_p5": s, "gate_quality": gq, "summary": row_flat}
        by_sens[cid] = env_out

    return {
        "metadata": {
            "analysis": "A9c_independent_sev_crit",
            "note": (
                "Applies phase-1 sentinelmesh_x/calibration.py derived_severity (CVSS v3 NVD bands or "
                "TACTIC_IMPACT prior) and derived_criticality(docker-compose.yml) unchanged across all "
                "29 scenarios and reruns P5 as a sensitivity analysis."
            ),
            "s29_note": (
                "S29 targets sentinelmesh-debug, which is defined in docker-compose.debug.yml rather than "
                "docker-compose.yml; SafePipeline defaults unmapped services to criticality=5 (fail-closed), "
                "while docker-compose.debug.yml would yield derived_criticality=1. Both are reported."
            ),
        },
        **drv,
        "p5_sensitivity_by_config": by_sens,
        "p5_sensitivity_rows": p5_rows_flat,
    }


def run_a9c_all(
    *,
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Mapping[str, Any]] = None,
    resources: Optional[Mapping[str, Any]] = None,
    minilm_dir: Path = DEFAULT_MINILM_DIR,
    model_cache_path: Optional[Path] = None,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run all 6 Task A9c exploratory analyses and return structured results."""
    t0 = time.perf_counter()
    if dataset is None:
        dataset = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)
    if p3_data is None:
        p3_data = build_p3_rows(dataset=dataset, inject_stock_templates=True)
    if resources is None:
        resources = build_pipeline_resources(REPO_ROOT)

    dahr_cfgs = load_frozen_dahr_configs(REPO_ROOT)
    ix_k_all = resources["ix_k_all"]
    ix_k_des = resources["ix_k_designated"]
    ix_mitre = make_track_b_index(CORPUS_NAME)
    indices = {"K_ALL": ix_k_all, "K_DESIGNATED": ix_k_des, "mitre": ix_mitre}

    print("[A9c] Verifying MiniLM ONNX & loading ATTACK-BERT / TRAM...", flush=True)
    minilm_bundle = verify_and_load_minilm_onnx(minilm_dir)
    ext_models = load_verified_external_models()
    ab_model = ext_models["ab_model"]

    all_unique_queries = sorted(
        {str(r["queries"]["raw"]) for r in p3_data["secondary"]}
        | {str(r["queries"]["title_raw"]) for r in p3_data["secondary"]}
        | {str(r["queries"]["rewrite"]) for r in p3_data["secondary"] if r["scenario"] in S1_TO_S10_SET}
        | {str(r["track_b_query"]) for r in p3_data["secondary"]}
    )
    print(f"[A9c] Precomputing/loading model caches for {len(all_unique_queries)} unique queries...", flush=True)
    ab_query_vecs, tram_ranked_cache = precompute_external_model_caches(
        indices,
        all_unique_queries,
        ext_models,
        cache_path=model_cache_path,
    )
    ab_retrievers: Dict[Tuple[str, bool], AttackBertRetriever] = {}
    for kb_label, ix in indices.items():
        texts = [r.text for r in ix.recs]
        ids = list(ix.ids)
        ab_retrievers[(kb_label, False)] = AttackBertRetriever(
            texts, ids, device="cpu", windowed=False, model=ab_model
        )
        ab_retrievers[(kb_label, True)] = AttackBertRetriever(
            texts, ids, device="cpu", windowed=True, model=ab_model
        )

    print("[A9c] Step 1 & 4: Extra baselines + P@K/nDCG curves...", flush=True)
    extra_baselines, pak_figure_data = _run_extra_baselines_and_pak(
        primary_rows=p3_data["primary"],
        indices=indices,
        dahr_cfgs=dahr_cfgs,
        ab_retrievers=ab_retrievers,
        ab_query_vecs=ab_query_vecs,
        tram_ranked_cache=tram_ranked_cache,
        minilm_bundle=minilm_bundle,
        seed=seed,
        draws=draws,
    )

    print("[A9c] Step 2: Leave-one-environment-out supervised & calibrator...", flush=True)
    loeo = _run_loeo_analyses(
        primary_rows=p3_data["primary"],
        resources=resources,
        seed=seed,
        draws=draws,
    )

    print("[A9c] Step 3: P3 paired effect sizes (504 comparisons)...", flush=True)
    effect_sizes = _run_all_p3_effect_sizes(
        p3_data=p3_data,
        indices=indices,
        dahr_cfgs=dahr_cfgs,
        ab_retrievers=ab_retrievers,
        ab_query_vecs=ab_query_vecs,
        tram_ranked_cache=tram_ranked_cache,
        repo_root=REPO_ROOT,
        seed=seed,
        draws=draws,
    )

    print("[A9c] Step 5: Gate decision quality...", flush=True)
    gate_quality = _run_gate_quality_analysis(
        primary_rows=p3_data["primary"],
        resources=resources,
    )

    print("[A9c] Step 6: Independent severity & criticality + P5 sensitivity...", flush=True)
    indep_sev_crit = _run_independent_sev_crit_sensitivity(
        primary_rows=p3_data["primary"],
        resources=resources,
        repo_root=REPO_ROOT,
        seed=seed,
        draws=draws,
    )

    elapsed = time.perf_counter() - t0
    print(f"[A9c] All computations finished in {elapsed:.1f}s.", flush=True)
    return {
        "extra_baselines": extra_baselines,
        "loeo": loeo,
        "effect_sizes": effect_sizes,
        "pak_figure_data": pak_figure_data,
        "gate_quality": gate_quality,
        "indep_sev_crit": indep_sev_crit,
        "elapsed_seconds": round(elapsed, 3),
    }


def write_a9c_outputs(res: Mapping[str, Any], results_dir: Path = RESULTS_DIR) -> List[Path]:
    """Write all A9c JSON and CSV deliverables under results_env2/A9c_*.{json,csv}."""
    written: List[Path] = []

    def _save_json(name: str, obj: Any) -> None:
        p = results_dir / name
        _write_json(p, obj)
        written.append(p)

    def _save_csv(name: str, rows: Sequence[Mapping[str, Any]], cols: Sequence[str]) -> None:
        p = results_dir / name
        _write_csv(p, rows, cols)
        written.append(p)

    # 1. Extra baselines
    _save_json("A9c_extra_baselines.json", res["extra_baselines"])
    _save_csv(
        "A9c_extra_baselines.csv",
        res["extra_baselines"]["summary_rows"],
        [
            "row_set", "track", "kb", "form", "method", "method_group", "match_level", "coverage_scope", "env",
            "n", "P@1", "P@1_ci95", "R@3", "R@3_ci95", "R@5", "R@5_ci95", "MRR", "MRR_ci95", "nDCG@5", "nDCG@5_ci95",
            "bootstrap_mode", "n_cluster_a", "n_cluster_b", "draws", "seed",
        ],
    )
    _save_csv(
        "A9c_extra_baselines_vs_dahr.csv",
        res["extra_baselines"]["paired_vs_dahr"],
        [
            "row_set", "track", "kb", "form", "env", "method_a", "method_b", "n",
            "acc_a", "acc_b", "diff", "diff_ci95_cluster", "cohens_h",
            "n_a_only", "n_b_only", "n_discordant", "p_mcnemar_exact",
            "odds_ratio", "odds_ratio_display", "odds_ratio_ci95_low", "odds_ratio_ci95_high",
            "odds_ratio_ci95_display", "odds_ratio_is_infinite",
        ],
    )

    # 2. LOEO supervised & calibrator
    _save_json("A9c_loeo.json", res["loeo"])
    _save_csv(
        "A9c_loeo_supervised.csv",
        res["loeo"]["supervised_rows"],
        [
            "scope", "held_out_env", "train_envs", "n_train", "track", "form",
            "candidate_set_size", "retrieval_corpus_size", "n",
            "P@1", "P@1_ci95", "R@3", "R@3_ci95", "R@5", "R@5_ci95",
            "MRR", "MRR_ci95", "nDCG@5", "nDCG@5_ci95",
            "bootstrap_mode", "n_cluster_a", "n_cluster_b", "draws", "seed",
        ],
    )
    _save_csv(
        "A9c_loeo_calibrator.csv",
        res["loeo"]["calibrator_rows"],
        [
            "scope", "held_out_env", "train_envs", "kb", "n_train", "train_top1_accuracy", "n_test",
            "top1_accuracy", "mean_conf", "mean_conf_ci95", "brier", "brier_ci95",
            "ece10", "ece10_ci95", "ece_adaptive", "slope", "intercept",
            "n_auto", "n_analyst", "n_admin", "rate_auto", "rate_auto_ci95",
            "rate_analyst", "rate_analyst_ci95", "rate_admin", "rate_admin_ci95",
            "under_escalation_count", "under_escalation_rate",
            "over_escalation_count", "over_escalation_rate", "over_escalation_ci95",
            "exact_route_match_count", "exact_route_match_rate", "auto_on_wrong_count",
            "auto_target_n_correct", "auto_target_n_correct_auto", "auto_target_where_correct_rate",
            "abstained_count", "abstained_rate",
            *(f"reason_{r}" for r in ALL_GATE_REASONS),
        ],
    )

    # 3. P3 effect sizes
    _save_json("A9c_effect_sizes.json", res["effect_sizes"])
    _save_csv(
        "A9c_effect_sizes.csv",
        res["effect_sizes"]["comparisons"],
        [
            "row_set", "filter", "track", "kb", "form", "env", "method_a", "method_b",
            "match_level_b", "coverage_scope_b", "in_p3_main_family", "p_holm_p3_main", "p_holm_p3_all",
            "n", "acc_a", "acc_b", "diff", "diff_ci95_cluster", "cohens_h",
            "n_a_only", "n_b_only", "n_discordant", "p_mcnemar_exact",
            "odds_ratio", "odds_ratio_display", "odds_ratio_ci95_low", "odds_ratio_ci95_high",
            "odds_ratio_ci95_display", "odds_ratio_is_infinite",
        ],
    )

    # 4. P@K & nDCG figure data
    _save_json("A9c_pak_ndcg_figure_data.json", res["pak_figure_data"])
    _save_csv(
        "A9c_pak_ndcg_figure_data.csv",
        res["pak_figure_data"]["rows"],
        [
            "row_set", "track", "kb", "form", "method", "method_group", "match_level", "coverage_scope", "env", "n",
            *PAK_NDCG_COLUMNS,
            *(f"{c}_ci95" for c in PAK_NDCG_COLUMNS),
            "bootstrap_mode", "n_cluster_a", "n_cluster_b", "draws", "seed",
        ],
    )

    # 5. Gate decision quality
    _save_json("A9c_gate_quality.json", res["gate_quality"])
    _save_csv(
        "A9c_gate_quality.csv",
        res["gate_quality"]["summary_rows"],
        [
            "config_id", "kb", "env", "n", "exact_route_accuracy", "exact_route_match_count",
            "under_escalation_rate", "over_escalation_rate", "abstained_rate",
            "auto_tp", "auto_fp", "auto_fn", "auto_tn", "auto_precision", "auto_recall", "auto_f1",
            "wrong_nonauto_tp", "wrong_nonauto_fp", "wrong_nonauto_fn", "wrong_nonauto_tn",
            "wrong_nonauto_precision", "wrong_nonauto_recall", "wrong_nonauto_f1",
            "wrong_flagged_tp", "wrong_flagged_fp", "wrong_flagged_fn", "wrong_flagged_tn",
            "wrong_flagged_precision", "wrong_flagged_recall", "wrong_flagged_f1",
            "wrong_over_abst_precision", "wrong_over_abst_recall", "wrong_over_abst_f1",
            "spearman_gate_impact_risk", "spearman_gate_impact_risk_p",
            "spearman_gate_effective_risk", "spearman_gate_effective_risk_p",
            "spearman_pred_impact_risk", "spearman_legacy_conf_risk", "spearman_route_order",
        ],
    )

    # 6. Independent severity & criticality
    _save_json("A9c_independent_sev_crit.json", res["indep_sev_crit"])
    _save_csv(
        "A9c_independent_sev_crit_scenarios.csv",
        res["indep_sev_crit"]["scenario_rows"],
        [
            "scenario", "technique_id", "tactic", "cve", "cvss_matched",
            "target_container", "target_service", "in_compose_yml",
            "plan_severity", "gt_severity", "derived_severity",
            "plan_criticality", "gt_criticality", "derived_criticality",
            "plan_expected_route", "derived_impact_route_safe_fallback5",
        ],
    )
    _save_csv(
        "A9c_independent_sev_crit_p5.csv",
        res["indep_sev_crit"]["p5_sensitivity_rows"],
        [
            "config_id", "orig_p5_ref", "kb", "env", "n", "top1_accuracy",
            "n_auto", "n_analyst", "n_admin", "rate_auto", "rate_auto_ci95",
            "rate_analyst", "rate_analyst_ci95", "rate_admin", "rate_admin_ci95",
            "under_escalation_count", "under_escalation_rate", "under_escalation_ci95",
            "over_escalation_count", "over_escalation_rate", "over_escalation_ci95",
            "exact_route_match_count", "exact_route_match_rate", "auto_on_wrong_count",
            "auto_target_n_correct", "auto_target_n_correct_auto", "auto_target_where_correct_rate",
            "abstained_count", "abstained_rate",
            "delta_n_auto_vs_orig_p5", "delta_n_analyst_vs_orig_p5", "delta_n_admin_vs_orig_p5",
            "delta_exact_route_pp_vs_orig_p5", "delta_over_esc_pp_vs_orig_p5",
            "spearman_gate_impact_risk", "spearman_gate_effective_risk",
        ],
    )

    return written


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run ENV2 Task A9c exploratory analyses.")
    parser.add_argument(
        "--model-cache",
        type=Path,
        default=None,
        help="Optional scratch pickle path to cache/resume ATTACK-BERT & TRAM unique outputs.",
    )
    parser.add_argument(
        "--minilm-dir",
        type=Path,
        default=DEFAULT_MINILM_DIR,
        help="Directory holding MiniLM ONNX model files (onnx/model.onnx, tokenizer.json).",
    )
    args = parser.parse_args(argv)

    res = run_a9c_all(
        minilm_dir=args.minilm_dir,
        model_cache_path=args.model_cache,
    )
    paths = write_a9c_outputs(res, RESULTS_DIR)
    print(f"A9c wrote {len(paths)} output files under {RESULTS_DIR}:")
    for p in paths:
        print(f"  - {p.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
